// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
)

func TestAgentAliveForRepublish_noServiceTCP_requiresHeartbeat(t *testing.T) {
	aid, err := a2al.ParseAddress(strings.ToLower("A0" + strings.Repeat("cd", 20)))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{
		heartbeatAt: make(map[a2al.Address]time.Time),
	}
	e := &registry.Entry{AID: aid, ServiceTCP: ""}
	if d.agentAliveForRepublish(e) {
		t.Fatal("empty service_tcp and no heartbeat: want false")
	}
	d.heartbeatAt[aid] = time.Now()
	if !d.agentAliveForRepublish(e) {
		t.Fatal("empty service_tcp with fresh heartbeat: want true")
	}
}

func TestAgentAliveForRepublish_staleHeartbeat(t *testing.T) {
	aid, err := a2al.ParseAddress(strings.ToLower("A0" + strings.Repeat("ab", 20)))
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{
		heartbeatAt: make(map[a2al.Address]time.Time),
	}
	e := &registry.Entry{AID: aid, ServiceTCP: ""}
	d.heartbeatAt[aid] = time.Now().Add(-2 * heartbeatTTL)
	if d.agentAliveForRepublish(e) {
		t.Fatal("stale heartbeat: want false")
	}
}

func TestPublishNodeOnce_ConcurrentMonotonicAndNonBlockingStatus(t *testing.T) {
	dir := t.TempDir()
	d := &Daemon{
		dataDir: dir,
		cfg:     &config.Config{AutoPublish: true},
	}

	firstInFlight := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32
	var seenMu sync.Mutex
	var seenSeqs []uint64

	d.testBuildEndpointPayload = func(context.Context) (protocol.EndpointPayload, error) {
		return protocol.EndpointPayload{Endpoints: []string{"quic://1.2.3.4:4121"}}, nil
	}
	d.testPublishEndpointBuilt = func(_ context.Context, _ protocol.EndpointPayload, seq uint64, _ uint32) error {
		n := callNum.Add(1)
		if n == 1 {
			close(firstInFlight)
			<-releaseFirst
		}
		seenMu.Lock()
		seenSeqs = append(seenSeqs, seq)
		seenMu.Unlock()
		return nil
	}

	const workers = 4
	var wg sync.WaitGroup
	wg.Add(workers)
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			errs <- d.publishNodeOnce(context.Background())
		}()
	}

	<-firstInFlight

	// While publish #1 is blocked in network I/O, reading nodePublishSeq
	// (the lock GET /status takes) must NOT block.
	readDone := make(chan uint64, 1)
	go func() {
		d.nodePublishMu.Lock()
		s := d.nodePublishSeq
		d.nodePublishMu.Unlock()
		readDone <- s
	}()
	select {
	case <-readDone:
	case <-time.After(200 * time.Millisecond):
		close(releaseFirst)
		t.Fatal("nodePublishMu blocked while publishNodeOnce was in network I/O (would freeze /status)")
	}

	close(releaseFirst)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("publishNodeOnce err: %v", err)
		}
	}

	want := []uint64{1, 2, 3, 4}
	if !slices.Equal(seenSeqs, want) {
		t.Fatalf("published seqs = %v, want strictly monotonic %v", seenSeqs, want)
	}
	diskSeq, err := d.loadNodePublishState()
	if err != nil {
		t.Fatalf("loadNodePublishState: %v", err)
	}
	if diskSeq != 4 {
		t.Fatalf("disk seq = %d, want 4", diskSeq)
	}
}

func TestRecoverSeqFromNetwork_FloorAndDiskNoRegression(t *testing.T) {
	dir := t.TempDir()
	nodeAddr, _ := a2al.ParseAddress(strings.ToLower("A0" + strings.Repeat("12", 20)))
	d := &Daemon{
		dataDir:  dir,
		nodeAddr: nodeAddr,
		cfg:      &config.Config{AutoPublish: true},
	}

	inFlight := make(chan struct{})
	releaseInFlight := make(chan struct{})
	var seenMu sync.Mutex
	var seenSeqs []uint64
	var calls atomic.Int32

	d.testBuildEndpointPayload = func(context.Context) (protocol.EndpointPayload, error) {
		return protocol.EndpointPayload{Endpoints: []string{"quic://1.2.3.4:4121"}}, nil
	}
	d.testPublishEndpointBuilt = func(_ context.Context, _ protocol.EndpointPayload, seq uint64, _ uint32) error {
		if calls.Add(1) == 1 {
			close(inFlight)
			<-releaseInFlight
		}
		seenMu.Lock()
		seenSeqs = append(seenSeqs, seq)
		seenMu.Unlock()
		return nil
	}
	d.testResolveEndpoint = func(context.Context, a2al.Address) (*protocol.EndpointRecord, error) {
		return &protocol.EndpointRecord{Seq: 50}, nil
	}

	// Start an in-flight publish (seq=1) and overlap recoverSeqFromNetwork (network=50).
	pubDone := make(chan error, 1)
	go func() {
		pubDone <- d.publishNodeOnce(context.Background())
	}()
	<-inFlight

	recDone := make(chan struct{})
	go func() {
		defer close(recDone)
		d.recoverSeqFromNetwork(context.Background())
	}()
	// Give recoverSeqFromNetwork time to resolve and queue on nodePublishRunMu.
	time.Sleep(30 * time.Millisecond)

	close(releaseInFlight)
	if err := <-pubDone; err != nil {
		t.Fatalf("in-flight publish err: %v", err)
	}
	select {
	case <-recDone:
	case <-time.After(2 * time.Second):
		t.Fatal("recoverSeqFromNetwork deadlocked or timed out")
	}

	want := []uint64{1, 51}
	if !slices.Equal(seenSeqs, want) {
		t.Fatalf("published seqs = %v, want %v", seenSeqs, want)
	}
	d.nodePublishMu.Lock()
	memSeq := d.nodePublishSeq
	d.nodePublishMu.Unlock()
	if memSeq != 51 {
		t.Fatalf("memory seq = %d, want 51", memSeq)
	}
	diskSeq, err := d.loadNodePublishState()
	if err != nil {
		t.Fatalf("loadNodePublishState: %v", err)
	}
	if diskSeq != 51 {
		t.Fatalf("disk seq = %d, want 51 (must not regress)", diskSeq)
	}
}

func TestMaybeRepublishNodeOnEndpointChange_CascadeSkipAndDedupLatest(t *testing.T) {
	t.Run("skips during running cascade without clearing deferred flag", func(t *testing.T) {
		var buildCalls atomic.Int32
		d := &Daemon{
			cfg:                  &config.Config{AutoPublish: true},
			netCascadeRunning:    true,
			deferredEndpointEval: true,
			testBuildEndpointPayload: func(context.Context) (protocol.EndpointPayload, error) {
				buildCalls.Add(1)
				return protocol.EndpointPayload{}, nil
			},
		}
		d.maybeRepublishNodeOnEndpointChange(context.Background())
		if got := buildCalls.Load(); got != 0 {
			t.Fatalf("build called %d times during cascade, want 0", got)
		}
		if !d.deferredEndpointEval {
			t.Fatal("deferredEndpointEval must remain true while cascade owns publish")
		}
	})

	t.Run("skips redundant publish when preceding publish already pushed latest state", func(t *testing.T) {
		d := &Daemon{
			dataDir:         t.TempDir(),
			cfg:             &config.Config{AutoPublish: true},
			lastEndpointsFP: endpointPayloadFingerprint(protocol.EndpointPayload{Endpoints: []string{"quic://1.1.1.1:4121"}}),
		}
		latest := protocol.EndpointPayload{Endpoints: []string{"quic://2.2.2.2:4121"}}

		firstInFlight := make(chan struct{})
		releaseFirst := make(chan struct{})
		var pubCalls atomic.Int32

		d.testBuildEndpointPayload = func(context.Context) (protocol.EndpointPayload, error) {
			return latest, nil
		}
		d.testPublishEndpointBuilt = func(_ context.Context, _ protocol.EndpointPayload, _ uint64, _ uint32) error {
			if pubCalls.Add(1) == 1 {
				close(firstInFlight)
				<-releaseFirst
			}
			return nil
		}

		// Publish #1 starts pushing `latest`.
		p1Done := make(chan error, 1)
		go func() {
			p1Done <- d.publishNodeOnce(context.Background())
		}()
		<-firstInFlight

		// Concurrently, watch/guard sees old lastEndpointsFP != latest and enters maybeRepublish.
		mDone := make(chan struct{})
		go func() {
			defer close(mDone)
			d.maybeRepublishNodeOnEndpointChange(context.Background())
		}()
		time.Sleep(30 * time.Millisecond)

		close(releaseFirst)
		if err := <-p1Done; err != nil {
			t.Fatalf("p1 err: %v", err)
		}
		<-mDone

		if got := pubCalls.Load(); got != 1 {
			t.Fatalf("publish calls = %d, want 1 (redundant watch publish must be coalesced)", got)
		}
	})
}

func TestExecAgentPublish_AndTryRepublishAgent_SerializedNoFalseMigration(t *testing.T) {
	d := newTestDaemon(t)
	aid := newTestAgent(t, d)

	// Seed agent with Seq=1 and active heartbeat so tryRepublishAgent is eligible.
	d.regMu.Lock()
	e := d.reg.Get(aid)
	e.Seq = 1
	_ = d.reg.Put(e)
	d.regMu.Unlock()
	d.heartbeatMu.Lock()
	if d.heartbeatAt == nil {
		d.heartbeatAt = make(map[a2al.Address]time.Time)
	}
	d.heartbeatAt[aid] = time.Now()
	d.heartbeatMu.Unlock()
	// Make agentLastPublish stale so execAgentPublish's touchHeartbeat triggers background tryRepublishAgent.
	d.publishMetaMu.Lock()
	d.agentLastPublish[aid] = time.Now().Add(-2 * republishPeriod)
	d.publishMetaMu.Unlock()

	manualInFlight := make(chan struct{})
	releaseManual := make(chan struct{})
	var seenMu sync.Mutex
	var maxPublished uint64
	var seqs []uint64
	var staleErrs atomic.Int32

	d.testPublishEndpointForAgent = func(_ context.Context, _ a2al.Address, seq uint64, _ uint32) error {
		seenMu.Lock()
		if seq <= maxPublished {
			seenMu.Unlock()
			staleErrs.Add(1)
			return dht.ErrStaleRecord
		}
		seenMu.Unlock()
		if seq == 2 {
			close(manualInFlight)
			<-releaseManual
		}
		seenMu.Lock()
		maxPublished = seq
		seqs = append(seqs, seq)
		seenMu.Unlock()
		return nil
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {}

	manualDone := make(chan uint64, 1)
	go func() {
		s, err := d.execAgentPublish(context.Background(), aid.String())
		if err != nil {
			t.Errorf("execAgentPublish err: %v", err)
		}
		manualDone <- s
	}()
	<-manualInFlight

	// Explicit concurrent tryRepublishAgent while manual publish holds per-AID lock must skip cleanly.
	d.tryRepublishAgent(context.Background(), aid)

	close(releaseManual)
	gotSeq := <-manualDone
	if gotSeq != 2 {
		t.Fatalf("manual publish seq = %d, want 2", gotSeq)
	}
	// Give any goroutine spawned by touchHeartbeat a moment to settle.
	time.Sleep(30 * time.Millisecond)

	if got := staleErrs.Load(); got != 0 {
		t.Fatalf("unexpected ErrStaleRecord self-collisions: %d", got)
	}
	d.heartbeatMu.Lock()
	hb := d.heartbeatAt[aid]
	d.heartbeatMu.Unlock()
	if hb.IsZero() {
		t.Fatal("heartbeat sentinel was falsely zeroed (false migration disable)")
	}
	if !slices.Equal(seqs, []uint64{2}) {
		t.Fatalf("published seqs = %v, want [2]", seqs)
	}
}

func TestTryRepublishAgent_ReleasesLockBeforeSlowServiceFanout(t *testing.T) {
	d := newTestDaemon(t)
	aid := newTestAgent(t, d)

	d.regMu.Lock()
	e := d.reg.Get(aid)
	e.Seq = 1
	_ = d.reg.Put(e)
	d.regMu.Unlock()
	d.heartbeatMu.Lock()
	if d.heartbeatAt == nil {
		d.heartbeatAt = make(map[a2al.Address]time.Time)
	}
	d.heartbeatAt[aid] = time.Now()
	d.heartbeatMu.Unlock()

	svcStarted := make(chan struct{})
	svcRelease := make(chan struct{})
	var svcCalls atomic.Int32

	d.testPublishEndpointForAgent = func(_ context.Context, _ a2al.Address, _ uint64, _ uint32) error {
		return nil
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {
		if svcCalls.Add(1) == 1 {
			close(svcStarted)
			<-svcRelease
		}
	}

	autoDone := make(chan struct{})
	go func() {
		defer close(autoDone)
		d.tryRepublishAgent(context.Background(), aid)
	}()

	// Wait until tryRepublishAgent has persisted seq=2 and entered slow service fanout.
	<-svcStarted

	// Manual POST /publish must NOT block on slow service fanout and must mint seq=3 immediately.
	manualDone := make(chan uint64, 1)
	go func() {
		s, err := d.execAgentPublish(context.Background(), aid.String())
		if err != nil {
			t.Errorf("execAgentPublish err: %v", err)
		}
		manualDone <- s
	}()

	select {
	case got := <-manualDone:
		if got != 3 {
			t.Fatalf("manual publish seq = %d, want 3", got)
		}
	case <-time.After(500 * time.Millisecond):
		close(svcRelease)
		t.Fatal("execAgentPublish blocked behind tryRepublishAgent's service fanout")
	}

	close(svcRelease)
	<-autoDone
}
