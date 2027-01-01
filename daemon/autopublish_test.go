// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/custody"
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

func TestTryInitialPublishCustodyHost_FailClosedAndZeroFakeHeartbeat(t *testing.T) {
	d := newTestDaemon(t)
	custAgent := newTestAgent(t, d)
	ordinaryAgent := newTestAgent(t, d)
	migratedCustAgent := newTestAgent(t, d)

	// Enable Offline Post directly on HostStore without triggering async execAgentPublish
	// (simulates an enable whose one-shot publish failed while offline/bootstrapping,
	// leaving persisted e.Seq == 0).
	enabled := true
	for _, aid := range []a2al.Address{custAgent, migratedCustAgent} {
		hs, err := d.custodyHostStoreFor(aid)
		if err != nil {
			t.Fatalf("custodyHostStoreFor: %v", err)
		}
		if _, err := hs.UpdateConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
			t.Fatalf("enable host store: %v", err)
		}
	}

	var mu sync.Mutex
	pubSeqs := make(map[a2al.Address][]uint64)
	staleTargets := map[a2al.Address]bool{migratedCustAgent: true}
	var resolveCalls atomic.Int32

	d.testPublishEndpointForAgent = func(_ context.Context, aid a2al.Address, seq uint64, _ uint32) error {
		mu.Lock()
		pubSeqs[aid] = append(pubSeqs[aid], seq)
		isStale := staleTargets[aid]
		mu.Unlock()
		if isStale {
			return dht.ErrStaleRecord
		}
		return nil
	}
	d.testResolveEndpoint = func(context.Context, a2al.Address) (*protocol.EndpointRecord, error) {
		resolveCalls.Add(1)
		return &protocol.EndpointRecord{Seq: 42}, nil
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {}

	ctx := context.Background()

	// 1. tryRepublishAgent MUST preserve its strict e.Seq==0 -> return contract
	//    even for active custody hosts (so touchHeartbeat can never leak Seq==0).
	d.tryRepublishAgent(ctx, custAgent)
	d.tryRepublishAgent(ctx, ordinaryAgent)
	mu.Lock()
	if len(pubSeqs[custAgent]) != 0 || len(pubSeqs[ordinaryAgent]) != 0 {
		t.Fatalf("tryRepublishAgent must skip e.Seq==0: got %+v", pubSeqs)
	}
	mu.Unlock()

	// 2. Ordinary unpublished agent must never be published by background sweep.
	d.tryInitialPublishCustodyHost(ctx, ordinaryAgent)
	mu.Lock()
	if len(pubSeqs[ordinaryAgent]) != 0 {
		t.Fatalf("ordinary Seq==0 agent leaked: %+v", pubSeqs[ordinaryAgent])
	}
	mu.Unlock()

	// 3. First republishRegisteredAgents sweep:
	//    - custAgent heals 0→1 once (no double publish) and records NO fake heartbeat;
	//    - ordinaryAgent remains untouched at Seq==0;
	//    - migratedCustAgent hits ErrStaleRecord at seq=1, sets zero sentinel,
	//      and NEVER resolves/steals networkSeq+1.
	d.republishRegisteredAgents(ctx)

	mu.Lock()
	gotCust := append([]uint64(nil), pubSeqs[custAgent]...)
	gotOrd := append([]uint64(nil), pubSeqs[ordinaryAgent]...)
	gotMig := append([]uint64(nil), pubSeqs[migratedCustAgent]...)
	mu.Unlock()

	if !slices.Equal(gotCust, []uint64{1}) {
		t.Fatalf("custAgent seqs after first sweep = %v, want [1]", gotCust)
	}
	if len(gotOrd) != 0 {
		t.Fatalf("ordinaryAgent seqs = %v, want empty", gotOrd)
	}
	if !slices.Equal(gotMig, []uint64{1}) {
		t.Fatalf("migratedCustAgent seqs = %v, want [1] (must not retry/steal)", gotMig)
	}
	if got := resolveCalls.Load(); got != 0 {
		t.Fatalf("background 0→1 must not resolve/steal network seq, resolveCalls=%d", got)
	}

	d.heartbeatMu.Lock()
	_, custHasHB := d.heartbeatAt[custAgent]
	migHB, migHasHB := d.heartbeatAt[migratedCustAgent]
	d.heartbeatMu.Unlock()
	if custHasHB {
		t.Fatal("tryInitialPublishCustodyHost must not record fake heartbeat")
	}
	if !migHasHB || !migHB.IsZero() {
		t.Fatalf("migratedCustAgent must have zero migration sentinel, got ok=%v t=%v", migHasHB, migHB)
	}
	d.regMu.RLock()
	if s := d.reg.Get(custAgent).Seq; s != 1 {
		d.regMu.RUnlock()
		t.Fatalf("custAgent persisted Seq=%d, want 1", s)
	}
	if s := d.reg.Get(migratedCustAgent).Seq; s != 0 {
		d.regMu.RUnlock()
		t.Fatalf("migratedCustAgent persisted Seq=%d, want 0", s)
	}
	d.regMu.RUnlock()

	// 4. Second sweep:
	//    - custAgent (now Seq==1) advances cleanly 1→2 once via tryRepublishAgent (still no fake heartbeat);
	//    - migratedCustAgent stays halted by zero sentinel (no further publish attempts);
	//    - ordinaryAgent remains untouched.
	d.republishRegisteredAgents(ctx)

	mu.Lock()
	gotCust2 := append([]uint64(nil), pubSeqs[custAgent]...)
	gotMig2 := append([]uint64(nil), pubSeqs[migratedCustAgent]...)
	gotOrd2 := append([]uint64(nil), pubSeqs[ordinaryAgent]...)
	mu.Unlock()
	if !slices.Equal(gotCust2, []uint64{1, 2}) {
		t.Fatalf("custAgent seqs after second sweep = %v, want [1 2]", gotCust2)
	}
	if !slices.Equal(gotMig2, []uint64{1}) {
		t.Fatalf("migratedCustAgent must stay halted by zero sentinel, got %v", gotMig2)
	}
	if len(gotOrd2) != 0 {
		t.Fatalf("ordinaryAgent must stay unpublished, got %v", gotOrd2)
	}
	d.heartbeatMu.Lock()
	_, custHasHB2 := d.heartbeatAt[custAgent]
	d.heartbeatMu.Unlock()
	if custHasHB2 {
		t.Fatal("background republish of custody host must never synthesize heartbeat")
	}
}

func TestAutoPublishFalse_InitialAndNetChangeStillRefreshAgentsNotNode(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.AutoPublish = false
	d.testAgentStartupDelay = 15 * time.Millisecond
	d.testMaybeRebootstrapFn = func(context.Context) {}

	publishedAlive := newTestAgent(t, d)
	custZero := newTestAgent(t, d)
	ordinaryZero := newTestAgent(t, d)

	d.regMu.Lock()
	ePub := d.reg.Get(publishedAlive)
	ePub.Seq = 2
	if err := d.reg.Put(ePub); err != nil {
		d.regMu.Unlock()
		t.Fatal(err)
	}
	d.regMu.Unlock()
	d.heartbeatMu.Lock()
	if d.heartbeatAt == nil {
		d.heartbeatAt = make(map[a2al.Address]time.Time)
	}
	d.heartbeatAt[publishedAlive] = time.Now()
	d.heartbeatMu.Unlock()

	// Enable Offline Post directly on disk for custZero (Seq==0, no heartbeat)
	// and on nodeAddr (must STILL respect AutoPublish==false).
	enabled := true
	hsCust, err := d.custodyHostStoreFor(custZero)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hsCust.UpdateConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	var nodePubCalls atomic.Int32
	d.testBuildEndpointPayload = func(context.Context) (protocol.EndpointPayload, error) {
		return protocol.EndpointPayload{Endpoints: []string{"quic://127.0.0.1:4121"}}, nil
	}
	d.testPublishEndpointBuilt = func(context.Context, protocol.EndpointPayload, uint64, uint32) error {
		nodePubCalls.Add(1)
		return nil
	}
	d.testPublishEndpointForAgent = func(context.Context, a2al.Address, uint64, uint32) error {
		return nil
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {}

	// Enabling Offline Post on nodeAddr while AutoPublish==false must NOT publish node AID.
	if _, err := d.execCustodyHostConfigFor(d.nodeAddr, custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable node custody host: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if got := nodePubCalls.Load(); got != 0 {
		t.Fatalf("node custody host enable bypassed AutoPublish=false: nodePubCalls=%d", got)
	}

	// 1. Cold-start initialAutoPublish with AutoPublish=false must still refresh
	//    alive published agents (2→3) and heal Seq==0 custody host agents (0→1)
	//    without publishing Node AID or touching ordinary Seq==0 agents.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.initialAutoPublish(ctx)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.regMu.RLock()
		sPub := d.reg.Get(publishedAlive).Seq
		sCust := d.reg.Get(custZero).Seq
		d.regMu.RUnlock()
		if sPub == 3 && sCust == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	d.regMu.RLock()
	sPub := d.reg.Get(publishedAlive).Seq
	sCust := d.reg.Get(custZero).Seq
	sOrd := d.reg.Get(ordinaryZero).Seq
	d.regMu.RUnlock()
	if sPub != 3 || sCust != 1 || sOrd != 0 {
		t.Fatalf("after initialAutoPublish(AutoPublish=false): publishedAlive=%d(want 3) custZero=%d(want 1) ordinaryZero=%d(want 0)", sPub, sCust, sOrd)
	}
	if got := nodePubCalls.Load(); got != 0 {
		t.Fatalf("initialAutoPublish published Node AID despite AutoPublish=false: calls=%d", got)
	}
	d.heartbeatMu.Lock()
	_, custHasHB := d.heartbeatAt[custZero]
	d.heartbeatMu.Unlock()
	if custHasHB {
		t.Fatal("initialAutoPublish custody 0→1 must not create fake heartbeat")
	}

	// 2. Network-change cascade with AutoPublish=false must still run
	//    republishRegisteredAgents (3→4, 1→2) while keeping Node unpublished.
	d.handleNetworkChangeCascade(ctx)
	d.regMu.RLock()
	sPub2 := d.reg.Get(publishedAlive).Seq
	sCust2 := d.reg.Get(custZero).Seq
	sOrd2 := d.reg.Get(ordinaryZero).Seq
	d.regMu.RUnlock()
	if sPub2 != 4 || sCust2 != 2 || sOrd2 != 0 {
		t.Fatalf("after handleNetworkChangeCascade(AutoPublish=false): publishedAlive=%d(want 4) custZero=%d(want 2) ordinaryZero=%d(want 0)", sPub2, sCust2, sOrd2)
	}
	if got := nodePubCalls.Load(); got != 0 {
		t.Fatalf("handleNetworkChangeCascade published Node AID despite AutoPublish=false: calls=%d", got)
	}
}

func TestAutoPublish_ErrStaleRecordRemovesRepSet_ManualPublishStillRecovers(t *testing.T) {
	d := newTestDaemon(t)
	d2 := newTestDaemon(t)
	d.h.Node().Start()
	d2.h.Node().Start()
	d.h.ObserveFromPeers(context.Background(), []net.Addr{d2.h.DHTLocalAddr()})

	aid := newTestAgent(t, d)
	d.regMu.RLock()
	e0 := d.reg.Get(aid)
	d.regMu.RUnlock()
	if err := d.h.RegisterDelegatedAgent(aid, e0.OpPriv, e0.DelegationCBOR); err != nil {
		t.Fatalf("RegisterDelegatedAgent: %v", err)
	}

	// Seed a real remote replica in repSets for aid by publishing seq=1 through
	// the real host/DHT node to peer d2.
	if err := d.h.PublishEndpointForAgent(context.Background(), aid, 1, 3600); err != nil {
		t.Fatalf("initial PublishEndpointForAgent: %v", err)
	}
	d.regMu.Lock()
	e := d.reg.Get(aid)
	e.Seq = 1
	if err := d.reg.Put(e); err != nil {
		d.regMu.Unlock()
		t.Fatal(err)
	}
	d.regMu.Unlock()
	d.touchHeartbeat(aid)

	key := a2al.NodeIDFromAddress(aid)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, total := d.h.Node().RepSetCounts(key, key); total > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, total := d.h.Node().RepSetCounts(key, key); total == 0 {
		t.Fatal("expected initial PublishEndpointForAgent to populate remote repSet (total > 0)")
	}

	// 1. Background auto-republish hitting ErrStaleRecord sets zero migration sentinel
	//    AND removes publisher repSets cleanly.
	d.testPublishEndpointForAgent = func(_ context.Context, _ a2al.Address, _ uint64, _ uint32) error {
		return dht.ErrStaleRecord
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {}
	d.tryRepublishAgent(context.Background(), aid)

	d.heartbeatMu.Lock()
	hb, hasHB := d.heartbeatAt[aid]
	d.heartbeatMu.Unlock()
	if !hasHB || !hb.IsZero() {
		t.Fatalf("expected zero migration sentinel after background ErrStaleRecord, got has=%v hb=%v", hasHB, hb)
	}
	if active, total := d.h.Node().RepSetCounts(key, key); active != 0 || total != 0 {
		t.Fatalf("expected repSet cleared after migration sentinel, got (%d,%d)", active, total)
	}

	// 2. Manual POST /publish (execAgentPublish) hitting ErrStaleRecord must STILL recover
	//    via networkSeq+1 (must NOT stop or lose manual publish capability).
	var manualSeqs []uint64
	d.testPublishEndpointForAgent = func(_ context.Context, _ a2al.Address, seq uint64, _ uint32) error {
		manualSeqs = append(manualSeqs, seq)
		if len(manualSeqs) == 1 {
			return dht.ErrStaleRecord
		}
		return nil
	}
	d.testResolveEndpoint = func(_ context.Context, _ a2al.Address) (*protocol.EndpointRecord, error) {
		return &protocol.EndpointRecord{Seq: 10}, nil
	}
	gotSeq, err := d.execAgentPublish(context.Background(), aid.String())
	if err != nil {
		t.Fatalf("execAgentPublish recovery failed: %v", err)
	}
	if gotSeq != 11 || len(manualSeqs) != 2 || manualSeqs[1] != 11 {
		t.Fatalf("execAgentPublish gotSeq=%d seqs=%v, want 11 [<first> 11]", gotSeq, manualSeqs)
	}
}

func TestInitialAutoPublish_StartupGateDedupPreservesColdRepublish(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.AutoPublish = true
	d.testAgentStartupDelay = 120 * time.Millisecond

	coldAgent := newTestAgent(t, d)
	watchAgent := newTestAgent(t, d)
	custZero := newTestAgent(t, d)

	d.regMu.Lock()
	for aid, seq := range map[a2al.Address]uint64{coldAgent: 2, watchAgent: 5, custZero: 0} {
		e := d.reg.Get(aid)
		e.Seq = seq
		if err := d.reg.Put(e); err != nil {
			d.regMu.Unlock()
			t.Fatal(err)
		}
	}
	d.regMu.Unlock()

	d.heartbeatMu.Lock()
	d.heartbeatAt[coldAgent] = time.Now()
	d.heartbeatAt[watchAgent] = time.Now()
	d.heartbeatMu.Unlock()

	// Simulate pre-bootstrap cold-start heartbeats having published both agents
	// before runBootstrapChain/initialAutoPublish completed.
	preBootstrap := time.Now().Add(-5 * time.Second)
	d.publishMetaMu.Lock()
	d.agentLastPublish[coldAgent] = preBootstrap
	d.agentLastPublish[watchAgent] = preBootstrap
	d.publishMetaMu.Unlock()

	enabled := true
	hsCust, err := d.custodyHostStoreFor(custZero)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hsCust.UpdateConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	publishedSeqs := make(map[a2al.Address][]uint64)
	d.testBuildEndpointPayload = func(context.Context) (protocol.EndpointPayload, error) {
		return protocol.EndpointPayload{Endpoints: []string{"quic://127.0.0.1:4121"}}, nil
	}
	d.testPublishEndpointBuilt = func(context.Context, protocol.EndpointPayload, uint64, uint32) error {
		return nil
	}
	d.testPublishEndpointForAgent = func(_ context.Context, aid a2al.Address, seq uint64, _ uint32) error {
		mu.Lock()
		publishedSeqs[aid] = append(publishedSeqs[aid], seq)
		mu.Unlock()
		return nil
	}
	d.testRepublishAgentServices = func(context.Context, *registry.Entry) {}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.initialAutoPublish(ctx)

	// Simulate post-bootstrap endpointWatch / republishRegisteredAgents refreshing
	// watchAgent before the delayed initialAutoPublish goroutine fires.
	time.Sleep(20 * time.Millisecond)
	d.tryRepublishAgent(ctx, watchAgent)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.regMu.RLock()
		sCold := d.reg.Get(coldAgent).Seq
		sCust := d.reg.Get(custZero).Seq
		d.regMu.RUnlock()
		if sCold == 3 && sCust == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Give any stray goroutine a moment to prove watchAgent is NOT double-published.
	time.Sleep(80 * time.Millisecond)

	d.regMu.RLock()
	sCold := d.reg.Get(coldAgent).Seq
	sWatch := d.reg.Get(watchAgent).Seq
	sCust := d.reg.Get(custZero).Seq
	d.regMu.RUnlock()

	if sCold != 3 {
		t.Fatalf("coldAgent (pre-bootstrap lastPub) must still get warm republish: seq=%d want 3", sCold)
	}
	if sWatch != 6 {
		t.Fatalf("watchAgent (post-bootstrap lastPub) must be skipped by startup delay: seq=%d want 6", sWatch)
	}
	if sCust != 1 {
		t.Fatalf("custZero must still heal 0->1: seq=%d want 1", sCust)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(publishedSeqs[coldAgent], []uint64{3}) ||
		!slices.Equal(publishedSeqs[watchAgent], []uint64{6}) ||
		!slices.Equal(publishedSeqs[custZero], []uint64{1}) {
		t.Fatalf("unexpected publish seqs: cold=%v watch=%v cust=%v",
			publishedSeqs[coldAgent], publishedSeqs[watchAgent], publishedSeqs[custZero])
	}
}
