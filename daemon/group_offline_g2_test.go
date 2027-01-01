// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
)

func resetAlignCooldowns(d *Daemon) {
	d.alignMu.Lock()
	for _, st := range d.alignPeers {
		if !st.lastSync.IsZero() {
			st.lastSync = time.Now().Add(-5 * time.Second)
		}
	}
	d.alignMu.Unlock()
}

// TestGroupOfflineG1_AnchoredDecouplingAndDHTTxDrop verifies G1:
//   - 4-member room (Alice, Bob, Carol online + Dave offline with ErrNoEndpoint).
//   - Online peers converge 100%; Alice's room backoff advances cleanly
//     (5s → 10s → 30s → 1m → 2m) instead of staying stuck at 5s forever.
//   - Wasted DHT Resolve TX for absent Dave drops sharply (0 TX on backoff rounds,
//     and 0 extra TX even during active authored chat while Dave is in backoff).
//   - Explicit SyncGroupWith still calls DHT Resolve honestly (no silent cache).
func TestGroupOfflineG1_AnchoredDecouplingAndDHTTxDrop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	m := []benchMember{
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx), // offline Dave
	}
	gid := seedBenchGroup(t, m)

	// Seed Alice's DHT routing table with Bob & Carol so any Resolve on offline
	// Dave sends real UDP FIND_VALUE packets (exact match to 3b9f3be G1 baseline).
	_, _ = m[0].d.h.Node().PingIdentity(ctx, m[1].d.h.DHTLocalAddr())
	_, _ = m[0].d.h.Node().PingIdentity(ctx, m[2].d.h.DHTLocalAddr())
	publishDirectRecordInto(t, m[1], m[0].d, 1)
	publishDirectRecordInto(t, m[2], m[0].d, 1)
	// Dave (m[3]) has NO 0x01 record in DHT.

	peerMap := map[a2al.Address]benchMember{m[1].aid: m[1], m[2].aid: m[2]}
	var aliceDials atomic.Int64
	wireDirectPool(m[0], peerMap, &aliceDials, nil)

	appendBenchMsg(t, m[0], gid, "hello-online")
	txBefore := m[0].d.h.Node().DebugStatsData().TxPackets

	// Run 4 consecutive align rounds (exact comparison against 3b9f3be baseline).
	for round := 0; round < 4; round++ {
		m[0].d.alignRound(ctx, m[0].aid, gid)
		resetAlignCooldowns(m[0].d)
	}
	txDelta4 := m[0].d.h.Node().DebugStatsData().TxPackets - txBefore

	m[0].d.alignMu.Lock()
	roomBackoff := m[0].d.alignGroups[alignGroupKey{m[0].aid, gid}].backoff
	m[0].d.alignMu.Unlock()

	s0, _ := m[0].d.groups.Open(m[0].aid, gid)
	s1, _ := m[1].d.groups.Open(m[1].aid, gid)
	s2, _ := m[2].d.groups.Open(m[2].aid, gid)
	waitStoreEntries(t, s1, s0.EntryCount())
	waitStoreEntries(t, s2, s0.EntryCount())

	t.Logf("[PR-G2 G1] onlineConverged=%v (%d/%d/%d) roomBackoffAfter4Rounds=%v aliceDHTTx=%d aliceDials=%d",
		s1.EntryCount() == s0.EntryCount() && s2.EntryCount() == s0.EntryCount(),
		s0.EntryCount(), s1.EntryCount(), s2.EntryCount(),
		roomBackoff, txDelta4, aliceDials.Load())

	if roomBackoff < alignProbeMax {
		t.Fatalf("G1 room backoff stuck at %v, want %v (5s->10s->30s->1m->2m)", roomBackoff, alignProbeMax)
	}
	// Expect Dave to be resolved once on round 1 (<=2 TX) and emit 0 TX on rounds 2..4.
	if txDelta4 > 2 {
		t.Fatalf("G1 wasted DHT TX=%d across 4 rounds, want <=2 (baseline 3b9f3be was 8)", txDelta4)
	}

	// Active authored chat: writing 3 more messages while Dave is in ErrNoEndpoint
	// backoff must deliver to Bob & Carol with 0 additional DHT TX on Dave.
	txBeforeChat := m[0].d.h.Node().DebugStatsData().TxPackets
	for k := 0; k < 3; k++ {
		appendBenchMsg(t, m[0], gid, fmt.Sprintf("active-chat-%d", k))
		m[0].d.kickAlignAuthored(m[0].aid, gid)
		m[0].d.alignRound(ctx, m[0].aid, gid)
		resetAlignCooldowns(m[0].d)
	}
	waitStoreEntries(t, s1, s0.EntryCount())
	waitStoreEntries(t, s2, s0.EntryCount())
	txChatDelta := m[0].d.h.Node().DebugStatsData().TxPackets - txBeforeChat
	if txChatDelta != 0 {
		t.Fatalf("G1 active chat while Dave in backoff emitted %d DHT TX, want 0", txChatDelta)
	}

	// Explicit SyncGroupWith must remain 100% honest (NEVER silently gated).
	txBeforeExplicit := m[0].d.h.Node().DebugStatsData().TxPackets
	_, explicitErr := m[0].d.SyncGroupWith(ctx, gid, m[0].aid, m[3].aid)
	if !errors.Is(explicitErr, dht.ErrNoEndpoint) {
		t.Fatalf("explicit SyncGroupWith err=%v, want dht.ErrNoEndpoint", explicitErr)
	}
	if m[0].d.h.Node().DebugStatsData().TxPackets <= txBeforeExplicit {
		t.Fatalf("explicit SyncGroupWith was silently suppressed instead of running DHT Resolve")
	}

	// Over a simulated 10-minute anchored window (12 rounds with advancing clock),
	// verify absent Dave only triggers ~4 probes (at 0s, 15s, 45s, 105s, 225s, 525s)
	// vs 120 in 3b9f3be (>95% DHT TX drop).
	cur := time.Now()
	m[0].d.peerObs.nowFn = func() time.Time { return cur }
	m[0].d.peerObs.clearBackoffs()
	txStart10m := m[0].d.h.Node().DebugStatsData().TxPackets
	for sec := 0; sec < 600; sec += 5 {
		cur = cur.Add(5 * time.Second)
		m[0].d.alignRound(ctx, m[0].aid, gid)
		resetAlignCooldowns(m[0].d)
	}
	tx10m := m[0].d.h.Node().DebugStatsData().TxPackets - txStart10m
	obs10m, _ := m[0].d.peerObs.snapshot(m[3].aid)
	t.Logf("[PR-G2 G1 10m] 120 ticks simulated: noEndpointProbes=%d (vs 120 baseline = %.1f%% drop) aliceDHTTx=%d (baseline 3b9f3be ~240)",
		obs10m.noEndpointFails, 100.0*(1.0-float64(obs10m.noEndpointFails)/120.0), tx10m)
	if obs10m.noEndpointFails > 6 {
		t.Fatalf("G1 10m noEndpointProbes=%d, want <=6 (15s->30s->60s->2m->5m)", obs10m.noEndpointFails)
	}
	if tx10m > 24 {
		t.Fatalf("G1 10m DHT TX=%d, want <=24 (>=90%% drop vs ~240 baseline)", tx10m)
	}
}

// TestGroupOfflineG2_SoloHeldRecoveryAndSlowTierNeverStops verifies G2:
//   - 2-member room where Alice writes a solo-held message while Bob has ErrNoEndpoint.
//   - During the first 90s grace window, Alice keeps full 5s probe cadence (0 suppression)
//     so Bob silently re-publishing 0x01 at t=20s is discovered on the very next probe.
//   - Beyond 90s continuous ErrNoEndpoint, solo-held probes ramp smoothly
//     (15s -> 30s -> 60s -> 2m cap) and NEVER stop, even after hours.
//   - An authored write or netchange immediately exits the slow tier.
func TestGroupOfflineG2_SoloHeldRecoveryAndSlowTierNeverStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	alice := newBenchDaemonWithAgent(t, ctx)
	bob := newBenchDaemonWithAgent(t, ctx)
	helper := newBenchDaemonWithAgent(t, ctx) // DHT routing neighbor so Resolve sends real packets
	gid := seedBenchGroup(t, []benchMember{alice, bob})

	_, _ = alice.d.h.Node().PingIdentity(ctx, helper.d.h.DHTLocalAddr())
	wireDirectPool(alice, map[a2al.Address]benchMember{bob.aid: bob}, nil, nil)

	cur := time.Now()
	alice.d.peerObs.nowFn = func() time.Time { return cur }

	// Alice writes solo-held message while Bob has NO 0x01.
	appendBenchMsg(t, alice, gid, "solo-held-msg")
	alice.d.kickAlignAuthored(alice.aid, gid)

	// Part A: 20s silent recovery — every 5s tick during first 90s MUST probe DHT!
	for _, sec := range []int{0, 5, 10, 15} {
		if sec > 0 {
			cur = cur.Add(5 * time.Second)
		}
		txBefore := alice.d.h.Node().DebugStatsData().TxPackets
		alice.d.alignRound(ctx, alice.aid, gid)
		if alice.d.h.Node().DebugStatsData().TxPackets <= txBefore {
			t.Fatalf("G2 solo-held at t=%ds was wrongly suppressed during 90s grace window", sec)
		}
		alice.d.alignMu.Lock()
		bo := alice.d.alignGroups[alignGroupKey{alice.aid, gid}].backoff
		alice.d.alignMu.Unlock()
		if bo != alignProbeStart {
			t.Fatalf("G2 unanchored room backoff=%v at t=%ds, want %v", bo, sec, alignProbeStart)
		}
	}

	// At t=20s Bob silently publishes 0x01 into helper (DHT neighbor) without dialing Alice!
	cur = cur.Add(5 * time.Second)
	publishDirectRecordInto(t, bob, helper.d, 1)
	alice.d.alignRound(ctx, alice.aid, gid)

	sA, _ := alice.d.groups.Open(alice.aid, gid)
	sB, _ := bob.d.groups.Open(bob.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())
	t.Logf("[PR-G2 G2a] 20s silent recovery delivered=true (%d/%d)", sB.EntryCount(), sA.EntryCount())

	// Part B: Long-offline solo-held slow-tier ramp & NEVER-STOP invariant.
	bob2 := newBenchDaemonWithAgent(t, ctx)
	gid2 := seedBenchGroup(t, []benchMember{alice, bob2})
	appendBenchMsg(t, alice, gid2, "solo-long-offline")

	cur2 := time.Now()
	alice.d.peerObs.nowFn = func() time.Time { return cur2 }
	alice.d.peerObs.clearBackoffs()

	// Seed initial ErrNoEndpoint at t=0.
	alice.d.alignRound(ctx, alice.aid, gid2)

	// At t=85s (inside 90s grace): must NOT be in backoff.
	cur2 = cur2.Add(85 * time.Second)
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held wrongly entered backoff before 90s grace elapsed")
	}
	alice.d.alignRound(ctx, alice.aid, gid2) // lastNoEndpointAt = t+85s

	// At t=95s (elapsed=95s >= 90s, wait=15s, sinceLast=10s < 15s): IN backoff (0 TX!).
	cur2 = cur2.Add(10 * time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held should be in 15s ramp backoff at elapsed=95s, sinceLast=10s")
	}
	txBefore := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid2)
	if alice.d.h.Node().DebugStatsData().TxPackets != txBefore {
		t.Fatal("G2b emitted DHT TX while inside solo-held slow-tier window")
	}

	// At t~10m35s (6m..15m tier): short-term solo cap stays 2m.
	cur2 = cur2.Add(9 * time.Minute)
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held should exit 15s backoff by t=10m35s")
	}
	txBefore10m := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid2)
	if alice.d.h.Node().DebugStatsData().TxPackets <= txBefore10m {
		t.Fatal("G2b did not send probe at t=10m35s")
	}
	// +119s: still inside 2m short-term tier -> in backoff.
	cur2 = cur2.Add(119 * time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held short-term tier should be 2m (expected backoff at +119s)")
	}
	// +2s (total 121s >= 2m): exits 2m tier -> probes again!
	cur2 = cur2.Add(2 * time.Second)
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held should probe again once 2m short-term tier elapses")
	}

	// Fast-forward 2 hours: long-term solo cold cap is 30m, so after 30m since
	// last probe it MUST probe again (NEVER stops!), and right after probing it
	// skips for 29m59s before probing again at +30m01s.
	cur2 = cur2.Add(2 * time.Hour)
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held stopped probing at t=2h (must cap at 30m and never stop)")
	}
	txBefore2h := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid2)
	if alice.d.h.Node().DebugStatsData().TxPackets <= txBefore2h {
		t.Fatal("G2b did not send cap-interval probe at t=2h")
	}
	// 29m59s later: still inside 30m cold cap -> in backoff.
	cur2 = cur2.Add(29*time.Minute + 59*time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held cold cap should be 30m (expected backoff at +29m59s)")
	}
	// +2s (total 30m01s >= 30m): exits cold cap -> probes again!
	cur2 = cur2.Add(2 * time.Second)
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("G2b solo-held should probe again once 30m cold cap elapses")
	}

	// Authoring a brand-new solo-held message bypasses the 30m cold cap once.
	alice.d.alignRound(ctx, alice.aid, gid2) // arms 30m cap
	cur2 = cur2.Add(10 * time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("expected solo-held cold cap active at +10s")
	}
	appendBenchMsg(t, alice, gid2, "fresh-solo-write")
	alice.d.kickAlignAuthored(alice.aid, gid2)
	txBeforeAuthored := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid2)
	if alice.d.h.Node().DebugStatsData().TxPackets <= txBeforeAuthored {
		t.Fatal("G2b authored write in unanchored room did not trigger fresh Resolve")
	}

	// netchange (clearBackoffs) immediately exits cold cap for 1 fresh probe,
	// while preserving noEndpointFirstAt so a still-absent peer resumes the 30m
	// cold cap instead of re-entering the 90s rapid burst.
	cur2 = cur2.Add(5 * time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("expected cold cap active before netchange")
	}
	alice.d.peerObs.clearBackoffs()
	if alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("netchange clearBackoffs failed to allow fresh probe")
	}
	alice.d.alignRound(ctx, alice.aid, gid2) // fresh probe still returns ErrNoEndpoint
	cur2 = cur2.Add(10 * time.Second)
	if !alice.d.peerObs.noEndpointInBackoff(bob2.aid, false) {
		t.Fatal("netchange should preserve noEndpointFirstAt and resume cold cap instead of 90s rapid burst")
	}
	t.Logf("[PR-G2 G2b] solo-held 90s grace -> 2m short -> 30m cold cap never-stop + authored/netchange wake PASS")
}

// TestGroupOfflineG3_FaultyNetworkConcurrentDAG_AB verifies G3:
// 4-member real-QUIC room with 30% deterministic dial faults (seed=42) and
// concurrent writes converges 100% cleanly without prematurely backing off on a
// first transient dial error (failCount=1).
func TestGroupOfflineG3_FaultyNetworkConcurrentDAG_AB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	m := []benchMember{
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
	}
	gid := seedBenchGroup(t, m)
	allPeers := map[a2al.Address]benchMember{}
	for _, x := range m {
		allPeers[x.aid] = x
	}
	rng := rand.New(rand.NewSource(42))
	var rngMu sync.Mutex
	for i := range m {
		for j := range m {
			if i != j {
				publishDirectRecordInto(t, m[j], m[i].d, 1)
			}
		}
		wireDirectPool(m[i], allPeers, nil, func(a2al.Address) error {
			rngMu.Lock()
			drop := rng.Float64() < 0.30
			rngMu.Unlock()
			if drop {
				return errors.New("injected 30% transient dial fault")
			}
			return nil
		})
	}
	for i := range m {
		appendBenchMsg(t, m[i], gid, fmt.Sprintf("g3-concurrent-%d", i))
	}
	s0, _ := m[0].d.groups.Open(m[0].aid, gid)
	wantTotal := s0.EntryCount() + 3

	convergedRound := -1
	for round := 1; round <= 12; round++ {
		for i := range m {
			m[i].d.connPool.ClearBackoffs()
			m[i].d.alignMu.Lock()
			for _, st := range m[i].d.alignPeers {
				st.lastSync = time.Time{}
			}
			m[i].d.alignMu.Unlock()
			m[i].d.alignRound(ctx, m[i].aid, gid)
		}
		allOK := true
		for i := range m {
			s, _ := m[i].d.groups.Open(m[i].aid, gid)
			if s.EntryCount() != wantTotal {
				allOK = false
				break
			}
		}
		if allOK {
			convergedRound = round
			break
		}
	}
	if convergedRound < 0 {
		t.Fatalf("G3 failed to converge to %d entries within 12 rounds", wantTotal)
	}
	t.Logf("[PR-G2 G3] 4-member 30%% fault convergedRound=%d wantEntries=%d (baseline 3b9f3be=1)", convergedRound, wantTotal)

	// Verify a first transient dial error (failCount=1) on an online peer keeps
	// room backoff frozen at 5s instead of prematurely advancing.
	a := newBenchDaemonWithAgent(t, ctx)
	b := newBenchDaemonWithAgent(t, ctx)
	c := newBenchDaemonWithAgent(t, ctx)
	gidT := seedBenchGroup(t, []benchMember{a, b, c})
	publishDirectRecordInto(t, b, a.d, 1)
	publishDirectRecordInto(t, c, a.d, 1)
	wireDirectPool(a, map[a2al.Address]benchMember{b.aid: b, c.aid: c}, nil, func(remote a2al.Address) error {
		if remote == c.aid {
			return errors.New("single transient dial glitch")
		}
		return nil
	})
	a.d.alignRound(ctx, a.aid, gidT)
	a.d.alignMu.Lock()
	bo := a.d.alignGroups[alignGroupKey{a.aid, gidT}].backoff
	a.d.alignMu.Unlock()
	if bo != alignProbeStart {
		t.Fatalf("G3 single transient dial failure wrongly advanced room backoff to %v, want %v", bo, alignProbeStart)
	}
}

// TestGroupOfflineG5_LargeRoomMultiLeaderOfflineAndJitter verifies G5:
//   - 12-member real-QUIC room with C0, C1, C2 offline (2 ErrNoEndpoint + 1 ErrNoAgent)
//     plus 30% transient dial jitter among the 9 online members.
//   - Concurrent writes from 4 surviving members converge 100% identically across all 9.
//   - Absent leaders C0..C2 sink behind healthy backup centers C3/C4 without dropping them,
//     keeping per-round dials O(1) (<=2) instead of O(N^2), and room backoff advances cleanly.
func TestGroupOfflineG5_LargeRoomMultiLeaderOfflineAndJitter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	const nMembers = 12
	m := make([]benchMember, nMembers)
	for i := 0; i < nMembers; i++ {
		m[i] = newBenchDaemonWithAgent(t, ctx)
	}
	gid := seedBenchGroup(t, m)

	roles := make(map[a2al.Address]group.MemberRole, nMembers)
	byAID := make(map[a2al.Address]benchMember, nMembers)
	for _, x := range m {
		roles[x.aid] = group.RoleMember
		byAID[x.aid] = x
	}
	chain := centerChain(gid, roles)
	offlineNoEP := map[a2al.Address]bool{chain[0]: true, chain[1]: true}
	offlineNoAgent := chain[2]
	isDown := func(a a2al.Address) bool { return offlineNoEP[a] || a == offlineNoAgent }

	var online []benchMember
	onlineMap := make(map[a2al.Address]benchMember)
	for _, x := range m {
		if !isDown(x.aid) {
			online = append(online, x)
			onlineMap[x.aid] = x
		}
	}

	rng := rand.New(rand.NewSource(99))
	var rngMu sync.Mutex
	var jitterEnabled atomic.Bool
	jitterEnabled.Store(true)
	var offlineDialsAfterStabilize atomic.Int64
	var postStabilize atomic.Bool

	for _, x := range online {
		// Publish 0x01 for all online peers + offlineNoAgent (stale 0x01 whose dial returns ErrNoAgent).
		// C0 & C1 have NO 0x01 (ErrNoEndpoint).
		for _, target := range m {
			if target.aid == x.aid || offlineNoEP[target.aid] {
				continue
			}
			publishDirectRecordInto(t, target, x.d, 1)
		}
		wireDirectPool(x, onlineMap, nil, func(remote a2al.Address) error {
			if remote == offlineNoAgent {
				if postStabilize.Load() {
					offlineDialsAfterStabilize.Add(1)
				}
				return errors.Join(errors.New("direct dial failed"), host.ErrNoAgent)
			}
			if offlineNoEP[remote] {
				if postStabilize.Load() {
					offlineDialsAfterStabilize.Add(1)
				}
				return errors.New("offline no-ep")
			}
			if jitterEnabled.Load() {
				rngMu.Lock()
				drop := rng.Float64() < 0.30
				rngMu.Unlock()
				if drop {
					return errors.New("injected 30% jitter")
				}
			}
			return nil
		})
	}

	// 4 different surviving members write concurrent messages.
	for k := 0; k < 4; k++ {
		appendBenchMsg(t, online[k], gid, fmt.Sprintf("g5-msg-%d", k))
	}
	sRef, _ := online[0].d.groups.Open(online[0].aid, gid)
	wantTotal := sRef.EntryCount() + 3

	convergedRound := -1
	for round := 1; round <= 12; round++ {
		for _, x := range online {
			// Clear only online peer backoffs between accelerated rounds so offline C2 stays in backoff.
			for _, onPeer := range online {
				if onPeer.aid != x.aid {
					x.d.connPool.clearBackoffFor(onPeer.aid)
				}
			}
			x.d.alignMu.Lock()
			for _, st := range x.d.alignPeers {
				st.lastSync = time.Time{}
			}
			x.d.alignMu.Unlock()
			x.d.alignRound(ctx, x.aid, gid)
		}
		allOK := true
		for _, x := range online {
			sx, _ := x.d.groups.Open(x.aid, gid)
			if sx.EntryCount() != wantTotal {
				allOK = false
				break
			}
		}
		if allOK {
			convergedRound = round
			break
		}
	}
	if convergedRound < 0 {
		t.Fatalf("G5 12-member room (C0/C1/C2 offline + 30%% jitter) failed to converge to %d entries", wantTotal)
	}

	// Stabilized rounds: disable jitter, run 4 quiet rounds on a non-center online member
	// (e.g. chain[11]), verify 0 offline dials, candidate order puts C3/C4 ahead of C0..C2,
	// and room backoff advances cleanly to alignProbeMax.
	jitterEnabled.Store(false)
	probe := byAID[chain[11]]
	postStabilize.Store(true)
	for r := 0; r < 4; r++ {
		resetAlignCooldowns(probe.d)
		probe.d.alignRound(ctx, probe.aid, gid)
	}
	if offlineDialsAfterStabilize.Load() != 0 {
		t.Fatalf("G5 dialed offline leaders %d times after stabilization, want 0", offlineDialsAfterStabilize.Load())
	}
	others := alignMemberList(roles, probe.aid)
	probe.d.alignMu.Lock()
	cool := probe.d.coolingPeersLocked(probe.aid, gid, others)
	probe.d.alignMu.Unlock()
	cool = probe.d.augmentCoolingPeers(probe.aid, others, false, cool)
	order := alignCandidateOrder(others, chain, 0, a2al.Address{}, cool)
	picks := pickAlignTargets(order)
	if len(picks) != 2 || isDown(picks[0]) || isDown(picks[1]) {
		t.Fatalf("G5 picked offline leader(s): picks=%v", picks)
	}
	if len(order) != len(others) {
		t.Fatalf("G5 dropped absent peers from order: got %d, want %d", len(order), len(others))
	}
	// Clear only transient jitter lastFail on online peers to verify C0..C2 stay sunk
	// behind healthy backup centers C3/C4 solely via daemon-wide peerObs/connPool facts.
	probe.d.alignMu.Lock()
	for _, on := range online {
		if st := probe.d.alignPeers[alignPeerKey{probe.aid, on.aid, gid}]; st != nil {
			st.lastFail = time.Time{}
		}
	}
	coolClean := probe.d.coolingPeersLocked(probe.aid, gid, others)
	probe.d.alignMu.Unlock()
	coolClean = probe.d.augmentCoolingPeers(probe.aid, others, false, coolClean)
	cleanPicks := pickAlignTargets(alignCandidateOrder(others, chain, 0, a2al.Address{}, coolClean))
	if len(cleanPicks) != 2 || cleanPicks[0] != chain[3] || cleanPicks[1] != chain[4] {
		t.Fatalf("G5 backup center targets=%v, want [%s %s] ahead of offline C0..C2",
			cleanPicks, chain[3], chain[4])
	}
	probe.d.alignMu.Lock()
	probeBackoff := probe.d.alignGroups[alignGroupKey{probe.aid, gid}].backoff
	probe.d.alignMu.Unlock()
	if probeBackoff <= alignProbeStart {
		t.Fatalf("G5 anchored large-room backoff stuck at %v, want >%v", probeBackoff, alignProbeStart)
	}
	t.Logf("[PR-G2 G5] 12-member (3 leaders offline + 30%% jitter) convergedRound=%d want=%d backupTargets=C3/C4 backoff=%v offlineDialsAfterStabilize=0",
		convergedRound, wantTotal, probeBackoff)
}

// TestGroupOfflineG6_LongOfflineComebackAndResidualSoloDelay verifies G6:
//   - Case A: Peer offline 30m (deep ErrNoEndpoint + connPool backoff) reconnects via Mode A:
//     notePathLive immediately clears peerObs + connPool backoff and settleGroupLive syncs
//     all missed entries with 0 outbound dials.
//   - Case B: Peer publishes new verified 0x01 seq+1 via DHT LocalStorePut/STORE:
//     onEndpointObserved immediately clears ErrNoEndpoint state and connPool backoff.
func TestGroupOfflineG6_LongOfflineComebackAndResidualSoloDelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	alice := newBenchDaemonWithAgent(t, ctx)
	bob := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{alice, bob})

	for k := 0; k < 4; k++ {
		appendBenchMsg(t, alice, gid, fmt.Sprintf("missed-30m-%d", k))
	}

	// Put Bob deep into ErrNoEndpoint + connPool backoff on Alice.
	cur := time.Now()
	alice.d.peerObs.nowFn = func() time.Time { return cur }
	for i := 0; i < 6; i++ {
		alice.d.peerObs.observeNoEndpoint(bob.aid)
	}
	alice.d.connPool.mu.Lock()
	alice.d.connPool.pool[connPoolKey{alice.aid, bob.aid, false}] = &connPoolEntry{
		failCount:  4,
		lastFailAt: time.Now(),
	}
	alice.d.connPool.mu.Unlock()
	if !alice.d.peerObs.noEndpointInBackoff(bob.aid, true) || !alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("precondition: Bob should be in both ErrNoEndpoint and connPool backoff")
	}

	// Block Alice's outbound dial so delivery MUST use inbound hitchhike.
	var aliceDials atomic.Int64
	wireDirectPool(alice, map[a2al.Address]benchMember{}, &aliceDials, func(a2al.Address) error {
		return errors.New("outbound blocked")
	})

	// Case A: Bob comes back and dials Alice -> notePathLive clears peerObs + connPool backoff
	// and settleGroupLive syncs all 4 missed entries automatically.
	wireDirectPool(bob, map[a2al.Address]benchMember{alice.aid: alice}, nil, nil)
	connB, _, err := bob.d.connPool.acquire(ctx, bob.aid, alice.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("G6 Bob->Alice acquire: %v", err)
	}
	defer connB.CloseWithError(0, "done")

	sA, _ := alice.d.groups.Open(alice.aid, gid)
	sB, _ := bob.d.groups.Open(bob.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())

	if aliceDials.Load() != 0 {
		t.Fatalf("G6a Alice dialed outbound %d times, want 0", aliceDials.Load())
	}
	if alice.d.peerObs.noEndpointInBackoff(bob.aid, true) {
		t.Fatal("G6a notePathLive did not clear peerObs ErrNoEndpoint state")
	}
	if alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("G6a notePathLive did not clear connPool backoff")
	}
	t.Logf("[PR-G2 G6a] 30m-offline comeback via notePathLive synced (%d/%d) with 0 outbound dials",
		sB.EntryCount(), sA.EntryCount())

	// Case B: Long-offline peer in solo-held 2-member room publishes a new 0x01
	// without dialing us and outside our local DHT store -> recovers on next cold-ramp probe.
	carol := newBenchDaemonWithAgent(t, ctx)
	helper := newBenchDaemonWithAgent(t, ctx)
	gidSolo := seedBenchGroup(t, []benchMember{alice, carol})
	_, _ = alice.d.h.Node().PingIdentity(ctx, helper.d.h.DHTLocalAddr())
	wireDirectPool(alice, map[a2al.Address]benchMember{carol.aid: carol}, nil, nil)

	curSolo := time.Now()
	alice.d.peerObs.nowFn = func() time.Time { return curSolo }
	appendBenchMsg(t, alice, gidSolo, "solo-residual-check")
	alice.d.alignRound(ctx, alice.aid, gidSolo) // initial ErrNoEndpoint
	curSolo = curSolo.Add(30 * time.Minute)
	alice.d.alignRound(ctx, alice.aid, gidSolo) // enters 15m cold tier at t=30m
	// Carol silently publishes 0x01 into helper without dialing Alice.
	publishDirectRecordInto(t, carol, helper.d, 1)
	// Within 15m cold tier (+14m): still suppressed.
	curSolo = curSolo.Add(14 * time.Minute)
	if !alice.d.peerObs.noEndpointInBackoff(carol.aid, false) {
		t.Fatal("G6b expected solo-held 15m tier active at t=30m +14m")
	}
	// Once 15m tier elapses (+61s, total 15m01s): next probe discovers Carol and delivers 100%!
	curSolo = curSolo.Add(61 * time.Second)
	alice.d.alignRound(ctx, alice.aid, gidSolo)
	sASolo, _ := alice.d.groups.Open(alice.aid, gidSolo)
	sCSolo, _ := carol.d.groups.Open(carol.aid, gidSolo)
	waitStoreEntries(t, sCSolo, sASolo.EntryCount())
	t.Logf("[PR-G2 G6b] 30m-offline solo-held silent comeback delivered after 15m cold tier (%d/%d)",
		sCSolo.EntryCount(), sASolo.EntryCount())
}

// TestGroupOfflineG7_ErrNoAgent_SeqClearOnce_NoPeerHealthPollution verifies G7:
//   - Dial failing with wrapped host.ErrNoAgent records lastNoAgentAt in peerObs
//     and enters connPool backoff, while leaving control-plane dht.peerHealth (NodeID)
//     100% untouched (PeerHealthGood stays PeerHealthGood!).
//   - Re-observing the same 0x01 seq does NOT clear connPool backoff.
//   - Observing a strictly newer verified 0x01 seq+1 clears connPool backoff AT MOST ONCE;
//     if seq+1 still fails dial, re-observing seq+1 does NOT flap/clear backoff again.
func TestGroupOfflineG7_ErrNoAgent_SeqClearOnce_NoPeerHealthPollution(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	alice := newBenchDaemonWithAgent(t, ctx)
	bob := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{alice, bob})

	// Establish PeerHealthGood on Alice's DHT control plane for Bob's node!
	bobNodeID := a2al.NodeIDFromAddress(bob.d.nodeAddr)
	if _, err := alice.d.h.Node().PingIdentity(ctx, bob.d.h.DHTLocalAddr()); err != nil {
		t.Fatalf("PingIdentity Bob: %v", err)
	}
	if st := alice.d.h.Node().PeerHealthOf(bobNodeID); st != dht.PeerHealthGood {
		t.Fatalf("precondition: Bob node PeerHealth=%v, want PeerHealthGood", st)
	}

	// Publish Bob's initial 0x01 seq=1 into Alice's local store.
	publishDirectRecordInto(t, bob, alice.d, 1)

	var dials atomic.Int64
	wireDirectPool(alice, map[a2al.Address]benchMember{}, &dials, func(a2al.Address) error {
		return errors.Join(errors.New("direct udp refused"), host.ErrNoAgent)
	})

	// 1. Background sync fails with host.ErrNoAgent -> connPool enters backoff + peerObs records lastNoAgentAt.
	if _, err := alice.d.syncGroupWithOpts(ctx, gid, alice.aid, bob.aid, groupSyncOpts{background: true, anchored: true}); err == nil {
		t.Fatal("expected ErrNoAgent dial failure")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials=%d, want 1", dials.Load())
	}
	if !alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("expected connPool backoff after ErrNoAgent")
	}
	obs, ok := alice.d.peerObs.snapshot(bob.aid)
	if !ok || obs.lastNoAgentAt.IsZero() {
		t.Fatalf("expected peerObs.lastNoAgentAt to be set, got %+v", obs)
	}
	// Control-plane dht.peerHealth must have ZERO pollution from application-layer AID failures!
	if st := alice.d.h.Node().PeerHealthOf(bobNodeID); st != dht.PeerHealthGood {
		t.Fatalf("G7 VIOLATION: AID ErrNoAgent polluted dht.peerHealth (%v != PeerHealthGood)", st)
	}

	// 2. Observing the SAME seq=1 again must NOT clear connPool backoff!
	alice.d.observeEndpointRecord(bob.aid, 1)
	if !alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("G7 VIOLATION: same 0x01 seq=1 wrongly cleared connPool backoff")
	}
	// Background sync must hit errGroupPeerInBackoff without dialing.
	if _, err := alice.d.syncGroupWithOpts(ctx, gid, alice.aid, bob.aid, groupSyncOpts{background: true, anchored: true}); !errors.Is(err, errGroupPeerInBackoff) {
		t.Fatalf("expected errGroupPeerInBackoff while in backoff, got %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("expected 0 dials during backoff, got %d", dials.Load())
	}

	// 3. Publishing strictly newer signed 0x01 seq=2 via DHT LocalStorePut triggers
	//    onEndpointObserved -> clears connPool backoff ONCE!
	publishDirectRecordInto(t, bob, alice.d, 2)
	if alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("G7: strictly newer verified 0x01 seq=2 failed to clear connPool backoff")
	}
	// Re-dial executes once on seq=2 and fails again -> re-enters backoff.
	if _, err := alice.d.syncGroupWithOpts(ctx, gid, alice.aid, bob.aid, groupSyncOpts{background: true, anchored: true}); err == nil || errors.Is(err, errGroupPeerInBackoff) {
		t.Fatalf("expected real dial attempt after seq=2 clear, got %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected dials=2 after seq=2 clear, got %d", dials.Load())
	}
	if !alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("expected connPool backoff to re-arm after seq=2 dial failure")
	}

	// 4. Re-observing seq=2 MUST NOT clear backoff a second time (no flapping!).
	alice.d.observeEndpointRecord(bob.aid, 2)
	if !alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("G7 VIOLATION: repeated 0x01 seq=2 cleared backoff twice (flapping!)")
	}

	// 5. Publishing seq=3 clears backoff once again; now let Bob be reachable and deliver!
	wireDirectPool(alice, map[a2al.Address]benchMember{bob.aid: bob}, &dials, nil)
	publishDirectRecordInto(t, bob, alice.d, 3)
	if alice.d.connPool.inBackoff(alice.aid, bob.aid, false) {
		t.Fatal("G7: strictly newer 0x01 seq=3 failed to clear backoff")
	}
	appendBenchMsg(t, alice, gid, "recovered-on-seq-3")
	if _, err := alice.d.syncGroupWithOpts(ctx, gid, alice.aid, bob.aid, groupSyncOpts{background: true, anchored: true}); err != nil {
		t.Fatalf("G7 sync after seq=3 failed: %v", err)
	}
	sA, _ := alice.d.groups.Open(alice.aid, gid)
	sB, _ := bob.d.groups.Open(bob.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())

	// Final control-plane isolation assertion.
	if st := alice.d.h.Node().PeerHealthOf(bobNodeID); st != dht.PeerHealthGood {
		t.Fatalf("G7 VIOLATION: dht.peerHealth polluted at end (%v)", st)
	}
	t.Logf("[PR-G2 G7] ErrNoAgent + seq+1 once-only clear + zero dht.peerHealth pollution PASS")
}

// TestGroupOfflineG8_RealQUICZeroHotConnBiasAndSuddenCenterCrash verifies:
//   - G8a: Inject real live outbound & inbound QUIC connections for low-rank peers
//     and verify augmentCoolingPeers + alignCandidateOrder + pickAlignTargets yields
//     the EXACT same target list as having zero hot connections.
//   - G8c: 8-member real-QUIC room where all members establish real hot conns to C0/C1,
//     then C0 & C1 hard-crash mid-flight; all 6 surviving real daemons converge 100%.
func TestGroupOfflineG8_RealQUICZeroHotConnBiasAndSuddenCenterCrash(t *testing.T) {
	origHS := groupSyncHandshakeTimeout
	groupSyncHandshakeTimeout = 600 * time.Millisecond
	t.Cleanup(func() { groupSyncHandshakeTimeout = origHS })

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	const nMembers = 8
	m := make([]benchMember, nMembers)
	for i := 0; i < nMembers; i++ {
		m[i] = newBenchDaemonWithAgent(t, ctx)
	}
	gid := seedBenchGroup(t, m)

	roles := make(map[a2al.Address]group.MemberRole, nMembers)
	byAID := make(map[a2al.Address]benchMember, nMembers)
	for _, x := range m {
		roles[x.aid] = group.RoleMember
		byAID[x.aid] = x
	}
	chain := centerChain(gid, roles)

	// G8a: Inject real hot outbound conn (probe -> chain[6]) and real hot inbound conn
	// (chain[5] -> probe) on probe=chain[7], and verify target selection STILL picks [C0, C1].
	probe := byAID[chain[7]]
	lowOut := byAID[chain[6]]
	lowIn := byAID[chain[5]]
	others := alignMemberList(roles, probe.aid)

	// Baseline order with ZERO hot connections.
	cool0 := probe.d.augmentCoolingPeers(probe.aid, others, false, nil)
	targetsWithoutHot := pickAlignTargets(alignCandidateOrder(others, chain, 0, a2al.Address{}, cool0))

	// Create real hot outbound conn probe -> lowOut and real hot inbound conn lowIn -> probe.
	wireDirectPool(probe, byAID, nil, nil)
	wireDirectPool(lowIn, byAID, nil, nil)
	cOut, _, err := probe.d.connPool.acquire(ctx, probe.aid, lowOut.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("G8a hot outbound acquire: %v", err)
	}
	cIn, _, err := lowIn.d.connPool.acquire(ctx, lowIn.aid, probe.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("G8a hot inbound acquire: %v", err)
	}
	waitForInbound(t, probe.d, probe.aid, lowIn.aid)
	if probe.d.connPool.getLive(probe.aid, lowOut.aid) == nil || probe.d.inboundConns.getLive(probe.aid, lowIn.aid) == nil {
		t.Fatal("G8a precondition: expected both real hot outbound and inbound conns")
	}

	coolHot := probe.d.augmentCoolingPeers(probe.aid, others, false, nil)
	targetsWithHot := pickAlignTargets(alignCandidateOrder(others, chain, 0, a2al.Address{}, coolHot))
	if len(targetsWithHot) != 2 || len(targetsWithoutHot) != 2 ||
		targetsWithHot[0] != targetsWithoutHot[0] || targetsWithHot[1] != targetsWithoutHot[1] ||
		targetsWithHot[0] != chain[0] || targetsWithHot[1] != chain[1] {
		t.Fatalf("G8a VIOLATION: hot conns altered target order! withoutHot=%v withHot=%v want=[%s %s]",
			targetsWithoutHot, targetsWithHot, chain[0], chain[1])
	}
	_ = cOut.CloseWithError(0, "cleanup g8a")
	_ = cIn.CloseWithError(0, "cleanup g8a")

	// G8c: Wire all 8 real daemons; Round 1 builds real hot connections to C0 & C1.
	var c0c1Dead atomic.Bool
	for _, x := range m {
		for _, target := range m {
			if target.aid != x.aid {
				publishDirectRecordInto(t, target, x.d, 1)
			}
		}
		wireDirectPool(x, byAID, nil, func(remote a2al.Address) error {
			if c0c1Dead.Load() && (remote == chain[0] || remote == chain[1]) {
				return errors.New("center crashed")
			}
			return nil
		})
	}

	appendBenchMsg(t, byAID[chain[4]], gid, "before-c0-c1-crash")
	for round := 0; round < 3; round++ {
		for _, x := range m {
			resetAlignCooldowns(x.d)
			x.d.alignRound(ctx, x.aid, gid)
		}
	}

	// Hard-kill C0 and C1 mid-flight!
	c0c1Dead.Store(true)
	_ = byAID[chain[0]].d.h.Close()
	_ = byAID[chain[1]].d.h.Close()
	time.Sleep(50 * time.Millisecond)

	survivors := make([]benchMember, 0, nMembers-2)
	for i := 2; i < nMembers; i++ {
		survivors = append(survivors, byAID[chain[i]])
	}
	// 3 surviving members append fresh concurrent messages after C0 & C1 vanish.
	for k := 0; k < 3; k++ {
		appendBenchMsg(t, survivors[k], gid, fmt.Sprintf("after-crash-%d", k))
	}
	sBase, _ := survivors[0].d.groups.Open(survivors[0].aid, gid)
	wantCount := sBase.EntryCount() + 2

	convergedRound := -1
	for round := 1; round <= 8; round++ {
		var wg sync.WaitGroup
		for _, x := range survivors {
			x := x
			wg.Add(1)
			go func() {
				defer wg.Done()
				resetAlignCooldowns(x.d)
				x.d.alignRound(ctx, x.aid, gid)
			}()
		}
		wg.Wait()
		allOK := true
		for _, x := range survivors {
			sx, _ := x.d.groups.Open(x.aid, gid)
			if sx.EntryCount() != wantCount {
				allOK = false
				break
			}
		}
		if allOK {
			convergedRound = round
			break
		}
	}
	if convergedRound < 0 {
		t.Fatalf("G8c real-QUIC 8-member room failed to converge after sudden C0/C1 crash (want %d)", wantCount)
	}
	t.Logf("[PR-G2 G8] real-QUIC zero-hot-conn-bias + 8-member sudden C0/C1 crash convergedRound=%d want=%d",
		convergedRound, wantCount)
}
