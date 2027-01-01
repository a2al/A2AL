// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
	"github.com/a2al/a2al/transport"
)

func makeTestSignedEndpoint(t *testing.T, ks *memKS, seq uint64) protocol.SignedRecord {
	t.Helper()
	now := uint64(time.Now().Unix())
	sr, err := protocol.SignEndpointRecord(ks.priv, ks.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.10:4121"},
		NatType:   protocol.NATFullCone,
		Signal:    "wss://signal.example.com",
	}, seq, now, 3600)
	if err != nil {
		t.Fatalf("SignEndpointRecord: %v", err)
	}
	return sr
}

func makeTestSignedProfile(t *testing.T, ks *memKS, seq uint64) protocol.SignedRecord {
	t.Helper()
	now := uint64(time.Now().Unix())
	payload, err := protocol.MarshalAgentProfilePayload(protocol.AgentProfilePayload{
		Version: 1,
		Name:    "test-agent",
		Brief:   "repkey-isolation",
	})
	if err != nil {
		t.Fatalf("MarshalAgentProfilePayload: %v", err)
	}
	sr, err := protocol.SignRecord(ks.priv, ks.addr, protocol.RecTypeAgentProfile, payload, seq, now, 3600)
	if err != nil {
		t.Fatalf("SignRecord 0x02: %v", err)
	}
	return sr
}

func makeTestSignedTopic(t *testing.T, ks *memKS, topic string, seq uint64) (a2al.NodeID, protocol.SignedRecord) {
	t.Helper()
	now := uint64(time.Now().Unix())
	tk := a2al.NodeID(sha256.Sum256([]byte("topic:" + topic)))
	payload, err := protocol.MarshalTopicPayload(protocol.TopicPayload{
		Version: 1,
		Topic:   topic,
		Brief:   "repkey-topic",
	})
	if err != nil {
		t.Fatalf("MarshalTopicPayload: %v", err)
	}
	sr, err := protocol.SignRecord(ks.priv, ks.addr, protocol.RecTypeTopic, payload, seq, now, 3600)
	if err != nil {
		t.Fatalf("SignRecord 0x10: %v", err)
	}
	return tk, sr
}

func setupReplTestCluster(t *testing.T, numPeers int) (*Node, []*Node) {
	t.Helper()
	netw := transport.NewMemNetwork()
	trPub, err := netw.NewTransport("pub")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trPub.Close() })

	pub := newTestNode(t, trPub, nil)
	pub.Start()
	t.Cleanup(func() { _ = pub.Close() })

	peers := make([]*Node, numPeers)
	for i := 0; i < numPeers; i++ {
		tr, err := netw.NewTransport(fmt.Sprintf("peer-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tr.Close() })
		p := newTestNode(t, tr, nil)
		p.Start()
		t.Cleanup(func() { _ = p.Close() })
		peers[i] = p

		pid := p.NodeID()
		pub.BindPeerAddr(pid, tr.LocalAddr())
		ni := protocol.NodeInfo{
			Address: append([]byte(nil), p.addr[:]...),
			NodeID:  append([]byte(nil), pid[:]...),
			IP:      net.IPv4(127, 0, 0, 1).To4(),
			Port:    uint16(12000 + i),
		}
		pub.tabAdd(ni, routing.EntryMeta{}, tr.LocalAddr())
		pub.recordSuccess(pid, tr.LocalAddr(), 5*time.Millisecond)
	}
	return pub, peers
}

func waitUntil(t *testing.T, timeout time.Duration, pred func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pred() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", msg)
}

// TestRepKeyIsolation_EndpointAndProfileCoexist verifies A1: publishing 0x01
// Endpoint and 0x02 AgentProfile concurrently for the same AID maintains two
// independent repSets and RepSetCounts reports only 0x01 Endpoint replicas.
func TestRepKeyIsolation_EndpointAndProfileCoexist(t *testing.T) {
	const numPeers = 6
	pub, peers := setupReplTestCluster(t, numPeers)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	epRec := makeTestSignedEndpoint(t, agentKS, 10)
	profRec := makeTestSignedProfile(t, agentKS, 11)

	if err := pub.LocalStorePut(agentKey, epRec); err != nil {
		t.Fatal(err)
	}
	if err := pub.LocalStorePut(agentKey, profRec); err != nil {
		t.Fatal(err)
	}
	pub.scheduleReplicate(agentKey, epRec)
	pub.scheduleReplicate(agentKey, profRec)

	waitUntil(t, 4*time.Second, func() bool {
		epOK, profOK := 0, 0
		for _, p := range peers {
			if recs := p.LocalStoreGet(agentKey, protocol.RecTypeEndpoint); len(recs) > 0 && recs[0].Seq == 10 {
				epOK++
			}
			if recs := p.LocalStoreGet(agentKey, protocol.RecTypeAgentProfile); len(recs) > 0 && recs[0].Seq == 11 {
				profOK++
			}
		}
		_, epTotal := pub.RepSetCounts(agentKey, agentKey)
		return epOK == numPeers && profOK == numPeers && epTotal == numPeers
	}, "all peers and publisher RepSetCounts to confirm both 0x01(seq=10) and 0x02(seq=11)")

	// RepSetCounts must report the 0x01 Endpoint repSet specifically, not 0x02.
	_, epTotal := pub.RepSetCounts(agentKey, agentKey)
	if epTotal != numPeers {
		t.Fatalf("RepSetCounts total=%d, want %d", epTotal, numPeers)
	}

	pub.repMu.RLock()
	rk01 := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}
	rk02 := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeAgentProfile}
	rs01, ok01 := pub.repSets[rk01]
	rs02, ok02 := pub.repSets[rk02]
	pub.repMu.RUnlock()
	if !ok01 || !ok02 || rs01 == rs02 {
		t.Fatalf("expected two distinct repSets for 0x01 and 0x02: ok01=%v ok02=%v same=%v", ok01, ok02, rs01 == rs02)
	}
}

// TestScheduleReplicate_RapidSeqConvergesToLatest verifies A1-R1: rapid
// sequential updates seq=1 -> 2 -> 3 while renewBackground is in flight never
// drop the tail update.
func TestScheduleReplicate_RapidSeqConvergesToLatest(t *testing.T) {
	const numPeers = 6
	pub, peers := setupReplTestCluster(t, numPeers)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)

	for seq := uint64(1); seq <= 3; seq++ {
		rec := makeTestSignedEndpoint(t, agentKS, seq)
		if err := pub.LocalStorePut(agentKey, rec); err != nil {
			t.Fatal(err)
		}
		pub.scheduleReplicate(agentKey, rec)
		time.Sleep(15 * time.Millisecond)
	}

	waitUntil(t, 4*time.Second, func() bool {
		seq3 := 0
		for _, p := range peers {
			if recs := p.LocalStoreGet(agentKey, protocol.RecTypeEndpoint); len(recs) > 0 && recs[0].Seq == 3 {
				seq3++
			}
		}
		return seq3 == numPeers
	}, "all peers to converge to latest seq=3")
}

// TestRepSet_MultiTypeRemoveRecreateGenerationalGuard verifies A1-R2:
//   - 0x01, 0x02, and 0x10 Topic coexist cleanly;
//   - RemoveRepSetsForPublisher clears all types for the publisher;
//   - A stale refill-only task does not resurrect a removed repSet;
//   - Re-publishing after removal converges cleanly on the new repSet generation.
func TestRepSet_MultiTypeRemoveRecreateGenerationalGuard(t *testing.T) {
	const numPeers = 6
	pub, peers := setupReplTestCluster(t, numPeers)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	topicKey, topicRec := makeTestSignedTopic(t, agentKS, "pr1-guard-topic", 1)

	ep1 := makeTestSignedEndpoint(t, agentKS, 1)
	prof1 := makeTestSignedProfile(t, agentKS, 1)
	for _, item := range []struct {
		k a2al.NodeID
		r protocol.SignedRecord
	}{
		{agentKey, ep1},
		{agentKey, prof1},
		{topicKey, topicRec},
	} {
		if err := pub.LocalStorePut(item.k, item.r); err != nil {
			t.Fatal(err)
		}
		pub.scheduleReplicate(item.k, item.r)
	}

	waitUntil(t, 4*time.Second, func() bool {
		got := 0
		for _, p := range peers {
			if len(p.LocalStoreGet(topicKey, protocol.RecTypeTopic)) > 0 &&
				len(p.LocalStoreGet(agentKey, protocol.RecTypeEndpoint)) > 0 &&
				len(p.LocalStoreGet(agentKey, protocol.RecTypeAgentProfile)) > 0 {
				got++
			}
		}
		return got == numPeers
	}, "all three record types replicated")

	// Remove all repSets for this publisher and verify stale refill task does not resurrect.
	pub.RemoveRepSetsForPublisher(agentKey)
	rk01 := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}
	pub.processReplTask(context.Background(), replTask{rk: rk01})
	pub.repMu.RLock()
	_, resurrected := pub.repSets[rk01]
	pub.repMu.RUnlock()
	if resurrected {
		t.Fatal("refill-only processReplTask resurrected a removed repSet")
	}

	// Re-publish seq=20 and verify new repSet generation converges cleanly.
	ep20 := makeTestSignedEndpoint(t, agentKS, 20)
	if err := pub.LocalStorePut(agentKey, ep20); err != nil {
		t.Fatal(err)
	}
	pub.scheduleReplicate(agentKey, ep20)

	waitUntil(t, 4*time.Second, func() bool {
		seq20 := 0
		for _, p := range peers {
			if recs := p.LocalStoreGet(agentKey, protocol.RecTypeEndpoint); len(recs) > 0 && recs[0].Seq == 20 {
				seq20++
			}
		}
		return seq20 == numPeers
	}, "recreated repSet to converge to seq=20")
}

// TestProcessReplTask_SingleFlightDirtyCoalescing verifies that concurrent
// processReplTask calls for the same repKey coalesce under single-flight and
// execute a follow-up pass when a newer record arrives mid-flight.
func TestProcessReplTask_SingleFlightDirtyCoalescing(t *testing.T) {
	netw := transport.NewMemNetwork()
	trPub, _ := netw.NewTransport("sf-pub")
	defer trPub.Close()
	trPeer, _ := netw.NewTransport("sf-peer")
	defer trPeer.Close()

	pub := newTestNode(t, trPub, nil)
	peer := newTestNode(t, trPeer, nil)
	pub.Start()
	peer.Start()
	defer pub.Close()
	defer peer.Close()

	pid := peer.NodeID()
	pub.BindPeerAddr(pid, trPeer.LocalAddr())
	pub.tabAdd(protocol.NodeInfo{
		Address: append([]byte(nil), peer.addr[:]...),
		NodeID:  append([]byte(nil), pid[:]...),
		IP:      net.IPv4(127, 0, 0, 1).To4(),
		Port:    12345,
	}, routing.EntryMeta{}, trPeer.LocalAddr())
	pub.recordSuccess(pid, trPeer.LocalAddr(), 5*time.Millisecond)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}

	// Fire 8 concurrent tasks with increasing seq 1..8.
	var wg sync.WaitGroup
	for seq := uint64(1); seq <= 8; seq++ {
		rec := makeTestSignedEndpoint(t, agentKS, seq)
		wg.Add(1)
		go func(r protocol.SignedRecord) {
			defer wg.Done()
			pub.processReplTask(context.Background(), replTask{rk: rk, rec: r})
		}(rec)
	}
	wg.Wait()

	// Ensure replRunning is cleanly released and latest rec seq=8 is held in rs.rec.
	pub.repMu.RLock()
	rs := pub.repSets[rk]
	pub.repMu.RUnlock()
	if rs == nil {
		t.Fatal("expected repSet to exist")
	}
	rs.mu.Lock()
	running := rs.replRunning
	gotSeq := rs.rec.Seq
	rs.mu.Unlock()
	if running {
		t.Fatal("replRunning must be false after all tasks return")
	}
	if gotSeq != 8 {
		t.Fatalf("rs.rec.Seq=%d, want 8", gotSeq)
	}
	recs := peer.LocalStoreGet(agentKey, protocol.RecTypeEndpoint)
	if len(recs) == 0 || recs[0].Seq < 1 {
		t.Fatalf("expected peer to store replicated record, got %+v", recs)
	}
}
