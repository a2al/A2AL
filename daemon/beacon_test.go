// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/protocol"
)

func TestBeaconCooldown_ThresholdBurstCoalesceAndJitter(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	b := newBeaconManager(nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.nowFn = func() time.Time { return now }

	dead := &net.UDPAddr{IP: net.IPv4(35, 200, 71, 159), Port: 4121}
	alive := &net.UDPAddr{IP: net.IPv4(34, 84, 88, 16), Port: 4121}
	all := []net.Addr{alive, dead}

	// 1st failure (e.g. single UDP packet loss): must NOT enter cooldown.
	b.recordFailure(dead)
	if got := b.filterReady(all); len(got) != 2 {
		t.Fatalf("after 1 failure want 2 ready, got %d", len(got))
	}

	// Burst of concurrent failures within < beaconFailCoalesceWindow (3s):
	// must coalesce into the same failure event and still NOT enter cooldown.
	now = now.Add(1 * time.Second)
	b.recordFailure(dead)
	now = now.Add(1 * time.Second)
	b.recordFailure(dead)
	if got := b.filterReady(all); len(got) != 2 {
		t.Fatalf("after burst within 3s want 2 ready, got %d", len(got))
	}

	// 2nd distinct failure (>= 3s after 1st): fails==2 < 3, still NOT cooling.
	now = now.Add(2 * time.Second) // t = +4s
	b.recordFailure(dead)
	if got := b.filterReady(all); len(got) != 2 {
		t.Fatalf("after 2 distinct failures want 2 ready, got %d", len(got))
	}

	// 3rd distinct failure (>= 3s after 2nd): fails==3 → enters jittered cooldown [45s, 75s].
	now = now.Add(4 * time.Second) // t = +8s
	b.recordFailure(dead)
	b.mu.RLock()
	coolUntil := b.health[dead.String()].coolUntil
	b.mu.RUnlock()
	dur := coolUntil.Sub(now)
	if dur < 45*time.Second || dur > 75*time.Second {
		t.Fatalf("cooldown duration %v outside [45s, 75s]", dur)
	}

	// During cooldown, dead is skipped and alive remains ready.
	got := b.filterReady(all)
	if len(got) != 1 || got[0].String() != alive.String() {
		t.Fatalf("during cooldown want [%s], got %v", alive, got)
	}

	// After cooldown expires, dead becomes ready again for natural re-probe.
	now = coolUntil.Add(time.Second)
	if got := b.filterReady(all); len(got) != 2 {
		t.Fatalf("after cooldown expiry want 2 ready, got %d", len(got))
	}
}

func TestBeaconCooldown_AllCoolingReturnsEmptyAndSuccessResets(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	d := newTestDaemon(t)
	cfg := config.Default()
	b := newBeaconManager(d.h.Node(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.nowFn = func() time.Time { return now }
	b.cooldownFn = func() time.Duration { return 60 * time.Second }

	a1 := &net.UDPAddr{IP: net.IPv4(35, 200, 71, 159), Port: 4121}
	a2 := &net.UDPAddr{IP: net.IPv4(34, 84, 88, 16), Port: 4121}
	b.mu.Lock()
	b.addrs = []net.Addr{a1, a2}
	b.mu.Unlock()

	// Push both into cooldown via 3 spaced failures.
	for i := 0; i < beaconFailThreshold; i++ {
		b.recordFailure(a1)
		b.recordFailure(a2)
		now = now.Add(4 * time.Second)
	}

	// Option A: when all listed peers are cooling, FindRecords returns nil immediately without blocking.
	t0 := time.Now()
	recs, err := b.FindRecords(context.Background(), a2al.NodeID{1}, protocol.RecTypeMailbox)
	if err != nil || len(recs) != 0 {
		t.Fatalf("all cooling: recs=%v err=%v", recs, err)
	}
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("all cooling FindRecords stalled for %v", elapsed)
	}

	// Any success (e.g. StoreAll or empty read reply) immediately clears fails and cooldown.
	b.recordSuccess(a1)
	ready := b.filterReady([]net.Addr{a1, a2})
	if len(ready) != 1 || ready[0].String() != a1.String() {
		t.Fatalf("after recordSuccess(a1) want [%s], got %v", a1, ready)
	}

	// A single subsequent failure on a1 starts fresh at fails=1 (no immediate cooldown).
	b.recordFailure(a1)
	if ready := b.filterReady([]net.Addr{a1, a2}); len(ready) != 1 || ready[0].String() != a1.String() {
		t.Fatalf("single failure after reset must not cool down a1, got %v", ready)
	}
}

func TestBeaconFindRecords_EmptyReplyResetsAndSkipsCooledDeadAddr(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	clientD := newTestDaemon(t)
	beaconD := newTestDaemon(t)
	cfg := config.Default()
	b := newBeaconManager(clientD.h.Node(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.nowFn = func() time.Time { return now }
	b.cooldownFn = func() time.Duration { return 60 * time.Second }

	liveAddr := beaconD.h.Node().LocalAddr()
	// Bind an unserved UDP socket on loopback so packets drop silently (timeout).
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	deadAddr := blackhole.LocalAddr()

	b.mu.Lock()
	b.addrs = []net.Addr{liveAddr, deadAddr}
	b.mu.Unlock()

	// Pre-cool deadAddr (3 consecutive spaced failures) and give liveAddr 2 failures.
	for i := 0; i < beaconFailThreshold; i++ {
		b.recordFailure(deadAddr)
		if i < 2 {
			b.recordFailure(liveAddr)
		}
		now = now.Add(4 * time.Second)
	}

	// Query 10 different keys (exercising key-hash rotation): must skip deadAddr
	// every time (completing well under 3s) and clear liveAddr's 2 prior failures
	// even though liveAddr returns empty records.
	t0 := time.Now()
	for i := byte(0); i < 10; i++ {
		var k a2al.NodeID
		k[0] = i
		k[1] = i * 7
		if _, err := b.FindRecords(context.Background(), k, protocol.RecTypeMailbox); err != nil {
			t.Fatalf("FindRecords(%d): %v", i, err)
		}
	}
	if elapsed := time.Since(t0); elapsed >= 2*time.Second {
		t.Fatalf("FindRecords took %v; deadAddr was likely not skipped", elapsed)
	}

	b.mu.RLock()
	_, hasLiveHealth := b.health[liveAddr.String()]
	b.mu.RUnlock()
	if hasLiveHealth {
		t.Fatal("empty response from liveAddr must clear its prior failure count")
	}
}

// TestResolveFromBeacon_FeedsBackLocalStoreAndClearsPeerObs verifies item #6:
//   - a verified 0x01 returned by resolveFromBeacon is written into LocalStorePut
//     (sharing record + pubkey with subsequent Resolve/LocalStoreGet callers and
//     clearing peerObs ErrNoEndpoint backoff via notifyEndpointObserved);
//   - an empty auxiliary reply returns ErrNoEndpoint without writing negative state;
//   - a stale auxiliary record (lower seq) cannot overwrite a fresher local record.
func TestResolveFromBeacon_FeedsBackLocalStoreAndClearsPeerObs(t *testing.T) {
	clientD := newTestDaemon(t)
	beaconD := newTestDaemon(t)

	cfg := config.Default()
	b := newBeaconManager(clientD.h.Node(), &cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	b.mu.Lock()
	b.addrs = []net.Addr{beaconD.h.Node().LocalAddr()}
	b.mu.Unlock()
	clientD.beacon = b

	// Create a target AID and sign seq=5 0x01 stored ONLY on beaconD.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	targetAID, err := acrypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	targetKey := a2al.NodeIDFromAddress(targetAID)
	now := time.Now().Truncate(time.Second)

	sr5, err := protocol.SignEndpointRecord(priv, targetAID, protocol.EndpointPayload{
		Endpoints: []string{"quic://203.0.113.55:4242"},
		NatType:   protocol.NATFullCone,
	}, 5, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := beaconD.h.Node().LocalStorePut(targetKey, sr5); err != nil {
		t.Fatal(err)
	}

	// Pre-seed peerObs absence backoff on clientD as if prior DHT resolves missed.
	clientD.peerObs.observeNoEndpoint(targetAID)
	if !clientD.peerObs.noEndpointInBackoff(targetAID, true) {
		t.Fatal("expected peerObs noEndpoint backoff before beacon feedback")
	}

	// 1. resolveFromBeacon must return seq=5 AND feed it back into LocalStorePut + peerObs.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	er, err := clientD.resolveFromBeacon(ctx, targetAID)
	if err != nil || er == nil || er.Seq != 5 {
		t.Fatalf("resolveFromBeacon: er=%+v err=%v", er, err)
	}
	stored := clientD.h.Node().LocalStoreGet(targetKey, protocol.RecTypeEndpoint)
	if len(stored) != 1 || stored[0].Seq != 5 || len(stored[0].Pubkey) == 0 {
		t.Fatalf("expected verified 0x01 seq=5 with pubkey in local store, got %+v", stored)
	}
	if clientD.peerObs.noEndpointInBackoff(targetAID, true) {
		t.Fatal("beacon positive feedback must clear peerObs noEndpoint backoff via LocalStorePut")
	}

	// Subsequent h.Resolve must hit the shared local store directly.
	er2, err := clientD.h.Resolve(ctx, targetAID)
	if err != nil || er2 == nil || er2.Seq != 5 {
		t.Fatalf("subsequent h.Resolve from shared local store: er=%+v err=%v", er2, err)
	}

	// 2. Empty auxiliary reply returns ErrNoEndpoint without polluting local store.
	absentPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	absentAID, err := acrypto.AddressFromPublicKey(absentPub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientD.resolveFromBeacon(ctx, absentAID); !errors.Is(err, dht.ErrNoEndpoint) {
		t.Fatalf("absent resolveFromBeacon: err=%v, want ErrNoEndpoint", err)
	}
	if got := clientD.h.Node().LocalStoreGet(a2al.NodeIDFromAddress(absentAID), protocol.RecTypeEndpoint); len(got) != 0 {
		t.Fatalf("empty beacon lookup must not populate store, got %d records", len(got))
	}

	// 3. Stale auxiliary record (seq=3) must NOT overwrite fresher local record (seq=5).
	beaconStaleD := newTestDaemon(t)
	sr3, err := protocol.SignEndpointRecord(priv, targetAID, protocol.EndpointPayload{
		Endpoints: []string{"quic://203.0.113.33:4242"},
		NatType:   protocol.NATFullCone,
	}, 3, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := beaconStaleD.h.Node().LocalStorePut(targetKey, sr3); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	b.addrs = []net.Addr{beaconStaleD.h.Node().LocalAddr()}
	b.mu.Unlock()

	_, err = clientD.resolveFromBeacon(ctx, targetAID)
	if err != nil {
		t.Fatalf("stale resolveFromBeacon: %v", err)
	}
	storedAfter := clientD.h.Node().LocalStoreGet(targetKey, protocol.RecTypeEndpoint)
	if len(storedAfter) != 1 || storedAfter[0].Seq != 5 {
		t.Fatalf("stale beacon seq=3 must not overwrite fresher local seq=5, got %+v", storedAfter)
	}
}
