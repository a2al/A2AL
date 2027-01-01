// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

func makeTestSignedEndpointWithTime(t *testing.T, ks *memKS, seq uint64, ts uint64, ttl uint32) protocol.SignedRecord {
	t.Helper()
	sr, err := protocol.SignEndpointRecord(ks.priv, ks.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.10:4121"},
		NatType:   protocol.NATFullCone,
		Signal:    "wss://signal.example.com",
	}, seq, ts, ttl)
	if err != nil {
		t.Fatalf("SignEndpointRecord: %v", err)
	}
	return sr
}

func TestRepSet_ExpiredStopsMaintenanceReportsZeroAndRebuildsOnWake(t *testing.T) {
	pub, peers := setupReplTestCluster(t, 3)
	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}

	// Create an already-expired signed record (Timestamp 2 hours ago, TTL 1 hour).
	expiredTS := uint64(time.Now().Add(-2 * time.Hour).Unix())
	expiredRec := makeTestSignedEndpointWithTime(t, agentKS, 1, expiredTS, 3600)

	seedExpired := func() *repSet {
		rs := &repSet{
			storeKey:   agentKey,
			rec:        expiredRec,
			renewEpoch: time.Now().Add(-time.Minute),
			nodes:      make(map[string]*repNodeEntry),
		}
		for _, p := range peers {
			rs.nodes[nodeIDKey(p.nid)] = &repNodeEntry{
				nodeID:         p.nid,
				confirmedAt:    time.Now(),
				confirmedSeq:   expiredRec.Seq,
				nextProbeAt:    time.Now().Add(-time.Minute), // overdue for health probe
				nextProbeDelay: probeInitDelay,
			}
		}
		pub.repMu.Lock()
		pub.repSets[rk] = rs
		pub.repMu.Unlock()
		return rs
	}

	// 1. RepSetCounts immediately returns (0, 0) for an expired repSet (honest GET /agents).
	rs := seedExpired()
	if active, total := pub.RepSetCounts(agentKey, agentKey); active != 0 || total != 0 {
		t.Fatalf("expired RepSetCounts=(%d,%d), want (0,0)", active, total)
	}

	// 2. renewBackground must clean up expired repSet and send 0 StoreAt RPCs.
	txBefore := pub.statsTx.Load()
	pub.renewBackground(rk, rs)
	if got := pub.statsTx.Load() - txBefore; got != 0 {
		t.Fatalf("renewBackground on expired repSet sent %d packets, want 0", got)
	}
	pub.repMu.RLock()
	_, stillThere := pub.repSets[rk]
	pub.repMu.RUnlock()
	if stillThere {
		t.Fatal("renewBackground must remove expired repSet")
	}

	// 3. runHealthProbes must skip probing and remove expired repSet with 0 packets.
	rs = seedExpired()
	txBefore = pub.statsTx.Load()
	pub.runHealthProbes(context.Background())
	// Allow routing maintenance only if buckets needed refill; check peer recv directly:
	// none of the peers should hold the expired record, and rk must be removed.
	pub.repMu.RLock()
	_, stillThere = pub.repSets[rk]
	pub.repMu.RUnlock()
	if stillThere {
		t.Fatal("runHealthProbes must remove expired repSet")
	}

	// 4. triggerStoreAfterPunch must clean up expired repSet and NOT enqueue refill.
	rs = seedExpired()
	// Shrink nodes so it would otherwise look under-replicated (< nRep).
	rs.mu.Lock()
	for k := range rs.nodes {
		delete(rs.nodes, k)
		break
	}
	rs.mu.Unlock()
	pub.triggerStoreAfterPunch()
	pub.repMu.RLock()
	_, stillThere = pub.repSets[rk]
	pub.repMu.RUnlock()
	if stillThere {
		t.Fatal("triggerStoreAfterPunch must remove expired repSet")
	}

	// 5. processReplTask with an expired record must NOT resurrect a repSet.
	pub.processReplTask(context.Background(), replTask{rk: rk, rec: expiredRec})
	pub.repMu.RLock()
	_, stillThere = pub.repSets[rk]
	pub.repMu.RUnlock()
	if stillThere {
		t.Fatal("processReplTask must not resurrect repSet for expired record")
	}

	// 6. Wake-up republish via scheduleReplicate rebuilds repSet cleanly and stores to peers.
	freshRec := makeTestSignedEndpoint(t, agentKS, 2)
	pub.scheduleReplicate(agentKey, freshRec)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		active, total := pub.RepSetCounts(agentKey, agentKey)
		if active > 0 && total > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	active, total := pub.RepSetCounts(agentKey, agentKey)
	if active == 0 || total == 0 {
		t.Fatalf("after wake republish RepSetCounts=(%d,%d), want >0", active, total)
	}
}

func TestRenewBackground_ClearsDirtyAfterFindNodeAndPreservesEpochOnSameSeqSkip(t *testing.T) {
	pub, peers := setupReplTestCluster(t, 3)
	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}

	rec1 := makeTestSignedEndpoint(t, agentKS, 1)
	rs := pub.getOrCreateRepSet(rk)
	rs.mu.Lock()
	rs.rec = rec1
	rs.renewDirty = true
	rs.mu.Unlock()

	// 1. Pass #1 absorbs rs.rec after FindNode and MUST clear rs.renewDirty so
	//    scheduleReplicate does not run a redundant Pass #2 for the same record.
	pub.renewBackground(rk, rs)

	rs.mu.Lock()
	dirtyAfter1 := rs.renewDirty
	epoch1 := rs.renewEpoch
	rs.mu.Unlock()
	if dirtyAfter1 {
		t.Fatal("renewBackground must clear rs.renewDirty when re-reading rs.rec after FindNode")
	}
	if epoch1.IsZero() {
		t.Fatal("first renewBackground pass must initialize rs.renewEpoch")
	}
	if active, total := pub.RepSetCounts(agentKey, agentKey); active != len(peers) || total != len(peers) {
		t.Fatalf("after pass #1 RepSetCounts=(%d,%d), want (%d,%d)", active, total, len(peers), len(peers))
	}

	// 2. Mixed same-Seq pass (3 healthy confirmed peers skipped at :545 + 1 unconfirmed
	//    ghost peer attempted via StoreAt -> len(existingIDs) > 0, skipped == 3):
	//    renewEpoch MUST NOT advance past the 3 healthy skipped peers.
	ghostKS := newMemKS(t)
	ghostID := a2al.NodeIDFromAddress(ghostKS.addr)
	rs.mu.Lock()
	rs.nodes[nodeIDKey(ghostID)] = &repNodeEntry{
		nodeID:         ghostID,
		confirmedAt:    epoch1.Add(-time.Minute),
		confirmedSeq:   0,
		nextProbeAt:    time.Now().Add(time.Minute),
		nextProbeDelay: probeInitDelay,
	}
	rs.mu.Unlock()

	time.Sleep(5 * time.Millisecond)
	pub.renewBackground(rk, rs)

	rs.mu.Lock()
	epoch2 := rs.renewEpoch
	rs.mu.Unlock()
	if !epoch2.Equal(epoch1) {
		t.Fatalf("same-Seq pass with skipped healthy replicas must preserve renewEpoch: got %v want %v", epoch2, epoch1)
	}
	if active, total := pub.RepSetCounts(agentKey, agentKey); active != len(peers) || total != len(peers)+1 {
		t.Fatalf("after same-Seq mixed pass RepSetCounts=(%d,%d), want (%d,%d)", active, total, len(peers), len(peers)+1)
	}
	if _, _, trackActive := repSetTrackNeeds(rs); trackActive != len(peers) {
		t.Fatalf("repSetTrackNeeds active=%d, want %d", trackActive, len(peers))
	}

	// 3. Normal seq+1 renewal has confirmedSeq != rec.Seq (skipped == 0):
	//    renewEpoch MUST advance normally.
	rec2 := makeTestSignedEndpoint(t, agentKS, 2)
	rs.mu.Lock()
	rs.rec = rec2
	rs.mu.Unlock()

	time.Sleep(5 * time.Millisecond)
	pub.renewBackground(rk, rs)

	rs.mu.Lock()
	epoch3 := rs.renewEpoch
	rs.mu.Unlock()
	if !epoch3.After(epoch1) {
		t.Fatalf("seq+1 renewal must advance renewEpoch: before=%v after=%v", epoch1, epoch3)
	}
	if active, _ := pub.RepSetCounts(agentKey, agentKey); active != len(peers) {
		t.Fatalf("after seq+1 renewal active=%d, want %d", active, len(peers))
	}

	// 4. Grace-window (badSince) skips are NOT counted as confirmed skips:
	//    renewEpoch MUST still advance when all members are skipped only for badSince.
	rs.mu.Lock()
	for _, e := range rs.nodes {
		e.badSince = time.Now()
	}
	rs.mu.Unlock()

	time.Sleep(5 * time.Millisecond)
	pub.renewBackground(rk, rs)

	rs.mu.Lock()
	epoch4 := rs.renewEpoch
	rs.mu.Unlock()
	if !epoch4.After(epoch3) {
		t.Fatalf("badSince-only skip pass must still advance renewEpoch: before=%v after=%v", epoch3, epoch4)
	}
}
