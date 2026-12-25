// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
	"github.com/a2al/a2al/transport"
)

// TestExchangeAfterPunch verifies that after a successful punch, nodeA can
// discover nodeC through nodeB via exchangeAfterPunch.
//
// Setup:
//   nodeA ──(punch)──► nodeB  (both on MemTransport)
//   nodeB already has nodeC in its routing table (direct-verified)
//
// Expected result:
//   After exchangeAfterPunch completes, nodeC appears in nodeA's routing
//   table (main bucket or pending list, as hearsay from nodeB).
func TestExchangeAfterPunch(t *testing.T) {
	netw := transport.NewMemNetwork()
	trA, err := netw.NewTransport("exchA")
	if err != nil {
		t.Fatal(err)
	}
	trB, err := netw.NewTransport("exchB")
	if err != nil {
		t.Fatal(err)
	}
	defer trA.Close()
	defer trB.Close()

	ksA, ksB := newMemKS(t), newMemKS(t)
	nodeA, err := NewNode(Config{Transport: trA, Keystore: ksA})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewNode(Config{Transport: trB, Keystore: ksB})
	if err != nil {
		t.Fatal(err)
	}
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	// Give nodeB a "third node" (nodeC) it directly knows.
	// Use a real keypair so Address/NodeID pass protocol.nodeInfoCheck.
	ksC := newMemKS(t)
	nodeCAddr := ksC.addr
	nodeCID := a2al.NodeIDFromAddress(nodeCAddr)
	nodeC_ni := protocol.NodeInfo{
		Address: append([]byte(nil), nodeCAddr[:]...),
		NodeID:  append([]byte(nil), nodeCID[:]...),
		IP:      []byte{10, 0, 0, 3},
		Port:    9003,
	}
	// Add nodeC to nodeB as a directly-verified contact.
	nodeB.tabAdd(nodeC_ni, routing.EntryMeta{VerifiedAt: time.Now()}, nil)

	// Wire nodeA → nodeB for lookup (simulates the punch result).
	nodeA.BindPeerAddr(a2al.NodeIDFromAddress(ksB.addr), trB.LocalAddr())
	nodeBID := a2al.NodeIDFromAddress(ksB.addr)

	// Run the exchange synchronously (it's normally in a goroutine).
	nodeA.exchangeAfterPunch(nodeBID, trB.LocalAddr())

	// nodeC should now be discoverable by nodeA (routing table or pending list).
	nodeA.tabMu.RLock()
	found := nodeA.table.Contains(nodeCID)
	nodeA.tabMu.RUnlock()

	if !found {
		// It might be in the pending list if the main bucket filled up —
		// check via NearestN which includes main bucket only, but for this
		// test nodeA's table is nearly empty so it should be in main.
		t.Errorf("nodeC not found in nodeA's routing table after exchangeAfterPunch")
	}
}

// TestExchangeAfterPunch_badNodeFiltered verifies that nodes in PeerHealthBad
// state are NOT absorbed during the exchange (§6.2 anti-poisoning rule).
func TestExchangeAfterPunch_badNodeFiltered(t *testing.T) {
	netw := transport.NewMemNetwork()
	trA, err := netw.NewTransport("exchA2")
	if err != nil {
		t.Fatal(err)
	}
	trB, err := netw.NewTransport("exchB2")
	if err != nil {
		t.Fatal(err)
	}
	defer trA.Close()
	defer trB.Close()

	ksA, ksB := newMemKS(t), newMemKS(t)
	nodeA, err := NewNode(Config{Transport: trA, Keystore: ksA})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewNode(Config{Transport: trB, Keystore: ksB})
	if err != nil {
		t.Fatal(err)
	}
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	// Give nodeB a third node (nodeD).
	ksD := newMemKS(t)
	nodeDAddr := ksD.addr
	nodeDID := a2al.NodeIDFromAddress(nodeDAddr)
	nodeD_ni := protocol.NodeInfo{
		Address: append([]byte(nil), nodeDAddr[:]...),
		NodeID:  append([]byte(nil), nodeDID[:]...),
		IP:      []byte{10, 0, 0, 4},
		Port:    9004,
	}
	nodeB.tabAdd(nodeD_ni, routing.EntryMeta{VerifiedAt: time.Now()}, nil)

	// Pre-mark nodeD as Bad on nodeA — it should be filtered during absorption.
	nodeDNetAddr := &net.UDPAddr{IP: []byte{10, 0, 0, 4}, Port: 9004}
	for i := 0; i < badHealthThreshold; i++ {
		nodeA.recordFailure(nodeDID, nodeDNetAddr)
	}
	if nodeA.PeerHealthOf(nodeDID) != PeerHealthBad {
		t.Fatal("pre-condition: nodeDID should be Bad on nodeA")
	}

	nodeBID := a2al.NodeIDFromAddress(ksB.addr)
	nodeA.BindPeerAddr(nodeBID, trB.LocalAddr())
	nodeA.exchangeAfterPunch(nodeBID, trB.LocalAddr())

	// nodeD must NOT appear in nodeA's routing table.
	nodeA.tabMu.RLock()
	found := nodeA.table.Contains(nodeDID)
	nodeA.tabMu.RUnlock()
	if found {
		t.Error("nodeD (PeerHealthBad) should NOT be absorbed during exchange")
	}
}

// TestTriggerStoreAfterPunch_perTrackGate is a regression test for the bug
// where triggerStoreAfterPunch computed need = nRep - len(rs.nodes) and
// skipped a repSet that had total=nRep nodes but open slots in both tracks.
//
// Example: 4 direct + 4 punched = 8 total = nRep.
// Old gate: nRep - 8 = 0 → skip.  ← BUG: both tracks still need 4 more each.
// New gate: directCount(4) < nRep(8) → trigger.
func TestTriggerStoreAfterPunch_perTrackGate(t *testing.T) {
	netw := transport.NewMemNetwork()
	tr, _ := netw.NewTransport("trig-gate")
	defer tr.Close()
	// Do NOT call n.Start() — we want replCh to accumulate items without the
	// background replMaintainer consuming them mid-test.
	n := newTestNode(t, tr, nil)

	_, _, rec := makeSignedEndpointRecord(t, "ws://sig/test")

	rk := repKey{}
	rs := &repSet{
		storeKey: rk.storeKey,
		rec:      rec,
		nodes:    make(map[string]*repNodeEntry),
	}
	// 4 direct + 4 punched = nRep total; both tracks have 4 open slots.
	for i := 0; i < 4; i++ {
		var id a2al.NodeID
		id[31] = byte(i + 1)
		rs.nodes[nodeIDKey(id)] = &repNodeEntry{nodeID: id, isPunched: false}
	}
	for i := 0; i < 4; i++ {
		var id a2al.NodeID
		id[31] = byte(i + 50)
		rs.nodes[nodeIDKey(id)] = &repNodeEntry{nodeID: id, isPunched: true}
	}

	n.repMu.Lock()
	n.repSets[rk] = rs
	n.repMu.Unlock()

	n.triggerStoreAfterPunch()

	select {
	case <-n.replCh:
		// expected
	default:
		t.Error("triggerStoreAfterPunch must enqueue a task when either track has room (4+4=8 nodes, both tracks need 4 more)")
	}
}

// TestTriggerStoreAfterPunch_fullBothTracks verifies that triggerStoreAfterPunch
// does NOT enqueue when both direct and punched tracks are at nRep capacity.
func TestTriggerStoreAfterPunch_fullBothTracks(t *testing.T) {
	netw := transport.NewMemNetwork()
	tr, _ := netw.NewTransport("trig-full")
	defer tr.Close()
	n := newTestNode(t, tr, nil) // no Start() — avoid race with replMaintainer

	_, _, rec := makeSignedEndpointRecord(t, "ws://sig/test")

	rk := repKey{}
	rs := &repSet{
		storeKey: rk.storeKey,
		rec:      rec,
		nodes:    make(map[string]*repNodeEntry),
	}
	// nRep direct + nRep punched = repHardCap total; both tracks are full.
	for i := 0; i < nRep; i++ {
		var id a2al.NodeID
		id[31] = byte(i + 1)
		rs.nodes[nodeIDKey(id)] = &repNodeEntry{nodeID: id, isPunched: false}
	}
	for i := 0; i < nRep; i++ {
		var id a2al.NodeID
		id[30] = byte(i + 1)
		rs.nodes[nodeIDKey(id)] = &repNodeEntry{nodeID: id, isPunched: true}
	}

	n.repMu.Lock()
	n.repSets[rk] = rs
	n.repMu.Unlock()

	n.triggerStoreAfterPunch()

	select {
	case <-n.replCh:
		t.Error("triggerStoreAfterPunch must NOT enqueue when both tracks are at nRep capacity")
	default:
		// expected: no task enqueued
	}
}

type mainSocketFakePunch struct {
	*FakePunchTransport
	onMain atomic.Bool
}

func (m *mainSocketFakePunch) IsMainSocketConn(a2al.NodeID) bool {
	return m.onMain.Load()
}

// TestObservedAddrGatedByMainSocketPunchConn verifies that Mode B DHT RPCs
// routed over a non-main-socket QUIC connection (e.g. pion/ice ephemeral UDP
// socket) do NOT feed observed_addr into OnObservedAddr / PeerIdentity, while
// main-socket Mode B connections (DCUtR punch) continue to report observed_addr.
func TestObservedAddrGatedByMainSocketPunchConn(t *testing.T) {
	netw := transport.NewMemNetwork()
	trA, err := netw.NewTransport("obs-gate-A")
	if err != nil {
		t.Fatal(err)
	}
	trB, err := netw.NewTransport("obs-gate-B")
	if err != nil {
		t.Fatal(err)
	}
	defer trA.Close()
	defer trB.Close()

	ksA, ksB := newMemKS(t), newMemKS(t)
	nidA := a2al.NodeIDFromAddress(ksA.addr)
	nidB := a2al.NodeIDFromAddress(ksB.addr)

	punchNet := NewFakePunchNetwork()
	ptA := &mainSocketFakePunch{FakePunchTransport: punchNet.NewTransport(nidA, trA.LocalAddr())}
	ptB := punchNet.NewTransport(nidB, trB.LocalAddr())

	var observedCount atomic.Int32
	nodeA, err := NewNode(Config{
		Transport:      trA,
		Keystore:       ksA,
		PunchTransport: ptA,
		OnObservedAddr: func(_ a2al.NodeID, _ []byte) {
			observedCount.Add(1)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewNode(Config{
		Transport:      trB,
		Keystore:       ksB,
		PunchTransport: ptB,
	})
	if err != nil {
		t.Fatal(err)
	}
	ptA.Bind(nodeA)
	ptB.Bind(nodeB)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	// FakePunchTransport.HasConn is already true once both sides are bound.
	nodeA.BindPeerAddr(nidB, trB.LocalAddr())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Non-main-socket (pion/ice ephemeral UDP socket): must NOT notifyObserved.
	ptA.onMain.Store(false)
	pi, err := nodeA.pingIdentityForID(ctx, nidB, trB.LocalAddr())
	if err != nil {
		t.Fatalf("pingIdentityForID (non-main): %v", err)
	}
	if len(pi.ObservedWire) != 0 {
		t.Fatalf("non-main-socket PingIdentity returned ObservedWire=%x, want empty", pi.ObservedWire)
	}
	if _, err := nodeA.findNodeForID(ctx, nidB, trB.LocalAddr(), nidA); err != nil {
		t.Fatalf("findNodeForID (non-main): %v", err)
	}
	if _, _, err := nodeA.findValueWithNodesForID(ctx, nidB, trB.LocalAddr(), nidA, 0, false); err != nil {
		t.Fatalf("findValueWithNodesForID (non-main): %v", err)
	}
	nodeA.exchangeAfterPunch(nidB, trB.LocalAddr())
	if got := observedCount.Load(); got != 0 {
		t.Fatalf("non-main-socket QUIC RPCs invoked OnObservedAddr %d times, want 0", got)
	}

	// 2. Main-socket (DCUtR punch): MUST still notifyObserved and return ObservedWire.
	ptA.onMain.Store(true)
	pi2, err := nodeA.pingIdentityForID(ctx, nidB, trB.LocalAddr())
	if err != nil {
		t.Fatalf("pingIdentityForID (main): %v", err)
	}
	if len(pi2.ObservedWire) == 0 {
		t.Fatal("main-socket PingIdentity returned empty ObservedWire, want non-empty")
	}
	if got := observedCount.Load(); got == 0 {
		t.Fatal("main-socket PingIdentity did not invoke OnObservedAddr")
	}
}
