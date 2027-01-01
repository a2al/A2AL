// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
	"github.com/a2al/a2al/transport"
)

type perIDMockPunch struct {
	mu             sync.Mutex
	conns          map[a2al.NodeID]bool
	gens           map[a2al.NodeID]uint64
	sentTo         map[a2al.NodeID]int
	invalidated    map[a2al.NodeID]int
	invalidatedGen map[a2al.NodeID][]uint64
	onSend         func(id a2al.NodeID, gen uint64)
}

func newPerIDMockPunch() *perIDMockPunch {
	return &perIDMockPunch{
		conns:          make(map[a2al.NodeID]bool),
		gens:           make(map[a2al.NodeID]uint64),
		sentTo:         make(map[a2al.NodeID]int),
		invalidated:    make(map[a2al.NodeID]int),
		invalidatedGen: make(map[a2al.NodeID][]uint64),
	}
}

func (m *perIDMockPunch) HasConn(id a2al.NodeID) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.conns[id]
}

func (m *perIDMockPunch) SendTo(_ context.Context, id a2al.NodeID, _ []byte) (bool, uint64, error) {
	m.mu.Lock()
	if !m.conns[id] {
		m.mu.Unlock()
		return false, 0, nil
	}
	gen := m.gens[id]
	if gen == 0 {
		gen = 1
	}
	m.sentTo[id]++
	hook := m.onSend
	m.mu.Unlock()
	if hook != nil {
		hook(id, gen)
	}
	return true, gen, nil
}

func (m *perIDMockPunch) Punch(_ a2al.NodeID, _ *protocol.EndpointRecord, _ int) {}

func (m *perIDMockPunch) InvalidateConn(id a2al.NodeID, connGen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.invalidatedGen[id] = append(m.invalidatedGen[id], connGen)
	curGen := m.gens[id]
	if curGen == 0 {
		curGen = 1
	}
	if connGen == 0 || connGen != curGen {
		return
	}
	m.invalidated[id]++
	delete(m.conns, id)
}

func newBlackholeTestNode(t *testing.T, punch PunchTransport) *Node {
	t.Helper()
	netw := transport.NewMemNetwork()
	baseTr, err := netw.NewTransport("blackhole")
	if err != nil {
		t.Fatal(err)
	}
	ctr := &countingTransport{Transport: baseTr}
	ks := newMemKS(t)
	n, err := NewNode(Config{
		Transport:      ctr,
		Keystore:       ks,
		PunchTransport: punch,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close(); baseTr.Close() })
	return n
}

// TestRPCForID_AttributesFailureAndProtectsSiblingModeB verifies that when
// multiple NodeIDs share one UDP IP:port (e.g. a live Mode B peer plus dead
// ghosts), RPCs targeting a ghost:
//  1. do not hijack or invalidate the sibling live peer's Mode B connection;
//  2. attribute UDP failure and backoff directly to the targeted ghost NodeID;
//  3. when targeting the Mode B peer itself and timing out, invalidate only
//     that peer's Mode B connection even if addrToID points elsewhere.
func TestRPCForID_AttributesFailureAndProtectsSiblingModeB(t *testing.T) {
	origMinWait := rpcMinWaitForInvalidate
	rpcMinWaitForInvalidate = 10 * time.Millisecond
	t.Cleanup(func() { rpcMinWaitForInvalidate = origMinWait })

	mp := newPerIDMockPunch()
	n := newBlackholeTestNode(t, mp)
	n.SetLearnedPathFirst(true)

	sharedAddr := &net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121}
	liveID := closeHearsayID(n.nid, 0x11)
	ghost1 := closeHearsayID(n.nid, 0x12)
	ghost2 := closeHearsayID(n.nid, 0x13)
	ghost3 := closeHearsayID(n.nid, 0x14)

	// Live peer has a verified address and an active Mode B session.
	n.BindPeerAddr(liveID, sharedAddr)
	mp.mu.Lock()
	mp.conns[liveID] = true
	mp.mu.Unlock()

	// Ghosts are absorbed on the exact same IP:port via hearsay.
	n.bindPeerLive(ghost1, sharedAddr, rankHearsay)
	n.bindPeerLive(ghost2, sharedAddr, rankHearsay)
	n.bindPeerLive(ghost3, sharedAddr, rankHearsay)

	_, _, dummyRec := makeSignedEndpointRecord(t, "wss://signal.example.com")

	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _ = n.findNodeForID(ctx1, ghost1, sharedAddr, n.nid)
	cancel1()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _, _ = n.findValueWithNodesForID(ctx2, ghost2, sharedAddr, n.nid, 0, false)
	cancel2()

	ctx3, cancel3 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _, _, _, _ = n.storeAtForID(ctx3, ghost3, sharedAddr, n.nid, dummyRec)
	cancel3()

	// Each ghost must have its own v4 failure recorded and be gated by lookupPeerHealthAware.
	for _, gid := range []a2al.NodeID{ghost1, ghost2, ghost3} {
		if _, ok := n.lookupPeerHealthAware(gid); ok {
			t.Fatalf("expected ghost %x to be gated in v4 backoff by lookupPeerHealthAware", gid[:4])
		}
		n.healthMu.RLock()
		gh := n.health[nodeIDKey(gid)]
		n.healthMu.RUnlock()
		if gh == nil || gh.v4.pendingFailCount != 1 || gh.v4.nextRetryAt.IsZero() {
			t.Fatalf("expected ghost %x v4 pendingFailCount=1 and non-zero nextRetryAt, got %+v", gid[:4], gh)
		}
	}

	// Sibling liveID must have zero UDP failures and its Mode B session intact.
	n.healthMu.RLock()
	liveHealth := n.health[nodeIDKey(liveID)]
	n.healthMu.RUnlock()
	if liveHealth != nil {
		t.Fatalf("liveID must not receive ghost UDP failures, got %+v", liveHealth)
	}
	mp.mu.Lock()
	liveSent := mp.sentTo[liveID]
	liveInv := mp.invalidated[liveID]
	liveConn := mp.conns[liveID]
	mp.mu.Unlock()
	if liveSent != 0 || liveInv != 0 || !liveConn {
		t.Fatalf("ghost RPCs touched liveID Mode B conn: sent=%d invalidated=%d hasConn=%v", liveSent, liveInv, liveConn)
	}

	// Now overwrite addrToID at rankVerified with another verified ID, then
	// verify that a timed-out Mode B RPC targeting liveID still routes over and
	// invalidates liveID's connection rather than the addrToID occupant.
	otherVerified := closeHearsayID(n.nid, 0x15)
	n.BindPeerAddr(otherVerified, sharedAddr)
	mp.mu.Lock()
	mp.conns[otherVerified] = true
	mp.mu.Unlock()

	ctxLive, cancelLive := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _ = n.findNodeForID(ctxLive, liveID, sharedAddr, n.nid)
	cancelLive()

	mp.mu.Lock()
	defer mp.mu.Unlock()
	if mp.sentTo[liveID] != 1 || mp.invalidated[liveID] != 1 {
		t.Fatalf("expected liveID Mode B send+invalidate (1,1), got (%d,%d)", mp.sentTo[liveID], mp.invalidated[liveID])
	}
	if mp.invalidated[otherVerified] != 0 || !mp.conns[otherVerified] {
		t.Fatalf("otherVerified Mode B conn must remain untouched, invalidated=%d hasConn=%v", mp.invalidated[otherVerified], mp.conns[otherVerified])
	}
}

// TestCorrelatedFailPeers_DeduplicatesByRemoteIP verifies that multiple
// failing NodeIDs on the same remote IP (including different ports and
// IPv4-mapped IPv6 forms) count as a single vote and never falsely trigger
// SetOfflineSuspect(true), whereas 4 distinct remote IPs after ≥15s without
// success do trigger SetOfflineSuspect(true).
func TestCorrelatedFailPeers_DeduplicatesByRemoteIP(t *testing.T) {
	n := newHealthTestNode(t)

	// Simulate prior connectivity followed by >15s silence.
	n.lastAnySuccessAt.Store(time.Now().Add(-20 * time.Second).UnixNano())

	sameHostAddrs := []net.Addr{
		&net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121},
		&net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121},
		&net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4122},
		&net.UDPAddr{IP: net.ParseIP("::ffff:94.74.88.1"), Port: 4123},
		&net.UDPAddr{IP: net.IPv4(94, 74, 88, 1), Port: 4124}, // 16-byte v4 slice
		&net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4125},
	}

	ghostIDs := make([]a2al.NodeID, len(sameHostAddrs))
	for i, a := range sameHostAddrs {
		ghostIDs[i] = closeHearsayID(n.nid, byte(0x20+i))
		n.recordFailure(ghostIDs[i], a)
	}

	if n.localOutageSuspect.Load() {
		t.Fatal("same-IP failures across multiple NodeIDs/ports must NOT trigger SetOfflineSuspect")
	}
	for i, gid := range ghostIDs {
		n.healthMu.RLock()
		gh := n.health[nodeIDKey(gid)]
		n.healthMu.RUnlock()
		if gh == nil || gh.v4.pendingFailCount != 1 || gh.v4.nextRetryAt.IsZero() {
			t.Fatalf("ghost %d v4 backoff was unexpectedly wiped: %+v", i, gh)
		}
	}

	// Add 3 more distinct remote IPs (bringing distinct remote hosts to 4).
	otherHostAddrs := []net.Addr{
		&net.UDPAddr{IP: net.IPv4(203, 0, 113, 10).To4(), Port: 4121},
		&net.UDPAddr{IP: net.IPv4(198, 51, 100, 20).To4(), Port: 4121},
		&net.UDPAddr{IP: net.ParseIP("2001:db8::42"), Port: 4121},
	}
	for i, a := range otherHostAddrs {
		id := closeHearsayID(n.nid, byte(0x40+i))
		n.recordFailure(id, a)
	}

	if !n.localOutageSuspect.Load() {
		t.Fatal("expected 4 distinct remote IPs failing after >15s silence to trigger SetOfflineSuspect")
	}
	// Once offline suspect triggers, accumulated pendingFailCount and nextRetryAt are cleared.
	for i, gid := range ghostIDs {
		n.healthMu.RLock()
		gh := n.health[nodeIDKey(gid)]
		n.healthMu.RUnlock()
		if gh == nil || gh.v4.pendingFailCount != 0 || !gh.v4.nextRetryAt.IsZero() {
			t.Fatalf("expected backoff to be cleared upon genuine local-outage suspect for peer %d, got %+v", i, gh)
		}
	}
}

// TestAddrToID_RankGuardAndBoundaryRules checks:
//  1. rankHearsay cannot overwrite rankVerified (even if the verified peer is
//     currently PeerHealthBad), preventing NotePeerDialSuccess from crediting
//     a hearsay ghost via resolveRoutingPeer;
//  2. inboundChannelQUIC does not write ICE RemoteAddr into addrToID;
//  3. OnPunchComplete with isDirect=false (prflx ephemeral port) does not weld
//     addrToID at rankVerified.
func TestAddrToID_RankGuardAndBoundaryRules(t *testing.T) {
	n := newHealthTestNode(t)

	sharedAddr := &net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121}
	ksLive := newMemKS(t)
	liveID := a2al.NodeIDFromAddress(ksLive.addr)
	ksGhost := newMemKS(t)
	ghostID := a2al.NodeIDFromAddress(ksGhost.addr)

	liveNI := protocol.NodeInfo{
		Address: ksLive.addr[:],
		NodeID:  liveID[:],
		IP:      sharedAddr.IP,
		Port:    uint16(sharedAddr.Port),
	}
	ghostNI := protocol.NodeInfo{
		Address: ksGhost.addr[:],
		NodeID:  ghostID[:],
		IP:      sharedAddr.IP,
		Port:    uint16(sharedAddr.Port),
	}

	// Register liveID as verified and present in the routing table.
	n.AddContact(sharedAddr, liveNI)
	// Even if liveID temporarily enters PeerHealthBad on UDP, hearsay must not
	// take over its reverse-index entry.
	for i := 0; i < badHealthThreshold; i++ {
		n.recordFailure(liveID, sharedAddr)
	}
	if n.PeerHealthOf(liveID) != PeerHealthBad {
		t.Fatal("precondition: expected liveID to be Bad")
	}

	// Absorb unverified ghost claiming the same IP:port.
	n.tabAdd(ghostNI, routing.EntryMeta{}, nil)
	n.bindPeerLive(ghostID, sharedAddr, rankHearsay)

	if got, ok := n.lookupPeerID(sharedAddr); !ok || got != liveID {
		t.Fatalf("hearsay overwrote rankVerified addrToID: got (%x, %v), want %x", got[:4], ok, liveID[:4])
	}

	// Upper-layer QUIC dial success to a hosted business AID on sharedAddr must
	// credit liveID (not ghostID) via resolveRoutingPeer.
	ksHostedAID := newMemKS(t)
	hostedKey := a2al.NodeIDFromAddress(ksHostedAID.addr)
	n.NotePeerDialSuccess(hostedKey, sharedAddr, 8*time.Millisecond)
	if n.PeerHealthOf(liveID) != PeerHealthGood {
		t.Fatalf("expected NotePeerDialSuccess to recover liveID to Good, got %v", n.PeerHealthOf(liveID))
	}
	if n.PeerHealthOf(ghostID) != PeerHealthUnknown {
		t.Fatalf("ghostID must remain Unknown, got %v", n.PeerHealthOf(ghostID))
	}

	// Inbound Mode B QUIC message must NOT register ICE RemoteAddr in addrToID.
	iceAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77).To4(), Port: 61000}
	dec := &protocol.DecodedMessage{
		Header:     protocol.Header{MsgType: protocol.MsgFindNode},
		SenderAddr: ksLive.addr,
	}
	n.remember(iceAddr, inboundChannelQUIC, dec)
	if _, ok := n.lookupPeerID(iceAddr); ok {
		t.Fatal("inboundChannelQUIC must not register ICE RemoteAddr in addrToID")
	}

	// OnPunchComplete(isDirect=false) uses non-verified rank: must neither
	// overwrite an existing rankVerified socket nor lock out a later hearsay/verified update.
	prflxAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 88).To4(), Port: 54321}
	n.OnPunchComplete(ghostID, ksGhost.addr, sharedAddr, true, false, PunchFailNone)
	if got, _ := n.lookupPeerID(sharedAddr); got != liveID {
		t.Fatal("prflx punch (isDirect=false) must not overwrite rankVerified addrToID")
	}
	n.OnPunchComplete(ghostID, ksGhost.addr, prflxAddr, true, false, PunchFailNone)
	otherHearsay := closeHearsayID(n.nid, 0x77)
	n.bindPeerLive(otherHearsay, prflxAddr, rankHearsay)
	if got, _ := n.lookupPeerID(prflxAddr); got != otherHearsay {
		t.Fatal("prflx punch (isDirect=false) must not weld addrToID at rankVerified")
	}
}

// TestExecRepProbe_CollidedAddrDoesNotPenalizeSibling verifies that a failed
// dedicated replication probe on a collided IP:port applies and undoes its
// temporary failure count on the probed NodeID, leaving the addrToID occupant
// completely untouched.
func TestExecRepProbe_CollidedAddrDoesNotPenalizeSibling(t *testing.T) {
	n := newBlackholeTestNode(t, nil)

	sharedAddr := &net.UDPAddr{IP: net.IPv4(94, 74, 88, 1).To4(), Port: 4121}
	liveID := closeHearsayID(n.nid, 0x61)
	probedID := closeHearsayID(n.nid, 0x62)

	// liveID holds addrToID[sharedAddr] at rankVerified.
	n.BindPeerAddr(liveID, sharedAddr)
	// probedID only has hearsay pointing to sharedAddr.
	n.bindPeerLive(probedID, sharedAddr, rankHearsay)

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	out := n.execRepProbe(ctx, probedID)
	if out.err == nil {
		t.Fatal("expected timeout error from blackhole transport")
	}

	n.healthMu.RLock()
	liveH := n.health[nodeIDKey(liveID)]
	probedH := n.health[nodeIDKey(probedID)]
	n.healthMu.RUnlock()

	if liveH != nil {
		t.Fatalf("execRepProbe on collided addr must not touch liveID health, got %+v", liveH)
	}
	if probedH == nil || probedH.v4.pendingFailCount != 0 {
		t.Fatalf("expected probedID failure to be undone by recordProbeFailure, got %+v", probedH)
	}
}

// TestWaitRPCAttempt_CrossGenTimeoutDoesNotInvalidateNewConn verifies that
// waitRPCAttempt passes the exact connGen returned by SendTo to InvalidateConn:
// if Mode B connection C1 (gen=1) is replaced by C2 (gen=2) while an RPC sent
// on C1 is in flight, C1's late timeout invalidates gen=1 and leaves C2 intact,
// whereas a timeout sent on C2 (gen=2) still invalidates C2.
func TestWaitRPCAttempt_CrossGenTimeoutDoesNotInvalidateNewConn(t *testing.T) {
	origMinWait := rpcMinWaitForInvalidate
	rpcMinWaitForInvalidate = 10 * time.Millisecond
	t.Cleanup(func() { rpcMinWaitForInvalidate = origMinWait })

	mp := newPerIDMockPunch()
	n := newBlackholeTestNode(t, mp)
	n.SetLearnedPathFirst(true)

	peerID := closeHearsayID(n.nid, 0x91)
	peerAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 91).To4(), Port: 4121}
	n.BindPeerAddr(peerID, peerAddr)

	mp.mu.Lock()
	mp.conns[peerID] = true
	mp.gens[peerID] = 1
	mp.onSend = func(id a2al.NodeID, gen uint64) {
		if id == peerID && gen == 1 {
			mp.mu.Lock()
			mp.gens[peerID] = 2
			mp.mu.Unlock()
		}
	}
	mp.mu.Unlock()

	// 1. RPC sent on gen=1; C2 (gen=2) replaces C1 while RPC is in flight.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, err := n.findNodeForID(ctx1, peerID, peerAddr, n.nid)
	cancel1()
	if err == nil {
		t.Fatal("expected timeout on blackhole transport")
	}

	mp.mu.Lock()
	gensAfter1 := append([]uint64(nil), mp.invalidatedGen[peerID]...)
	evictsAfter1 := mp.invalidated[peerID]
	hasAfter1 := mp.conns[peerID]
	mp.onSend = nil
	mp.mu.Unlock()

	if len(gensAfter1) == 0 || gensAfter1[0] != 1 {
		t.Fatalf("expected waitRPCAttempt to pass connGen=1, got %v", gensAfter1)
	}
	if evictsAfter1 != 0 || !hasAfter1 {
		t.Fatalf("stale gen=1 timeout must not evict replacement gen=2: evicts=%d hasConn=%v", evictsAfter1, hasAfter1)
	}

	// 2. Subsequent RPC sent on gen=2 times out -> matching gen=2 MUST evict C2.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, err = n.findNodeForID(ctx2, peerID, peerAddr, n.nid)
	cancel2()
	if err == nil {
		t.Fatal("expected timeout on blackhole transport")
	}

	mp.mu.Lock()
	gensAfter2 := append([]uint64(nil), mp.invalidatedGen[peerID]...)
	evictsAfter2 := mp.invalidated[peerID]
	hasAfter2 := mp.conns[peerID]
	mp.mu.Unlock()

	if len(gensAfter2) < 2 || gensAfter2[len(gensAfter2)-1] != 2 {
		t.Fatalf("expected second timeout to pass connGen=2, got %v", gensAfter2)
	}
	if evictsAfter2 != 1 || hasAfter2 {
		t.Fatalf("matching gen=2 timeout must evict C2: evicts=%d hasConn=%v", evictsAfter2, hasAfter2)
	}
}
