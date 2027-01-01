// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

// udpSimPacket is one routed packet on an in-memory *net.UDPAddr switch.
type udpSimPacket struct {
	from *net.UDPAddr
	data []byte
}

// udpSimSwitch routes real routable *net.UDPAddr (public IPv4 & IPv6) in-memory
// so warm-path anchor fallback tests exercise real isRoutableUDP/stableDialOK
// logic deterministically without requiring OS WAN/IPv6 interfaces.
type udpSimSwitch struct {
	mu    sync.RWMutex
	ports map[string]*udpSimPort
	onTx  func(from, to *net.UDPAddr)
}

func newUDPSimSwitch() *udpSimSwitch {
	return &udpSimSwitch{ports: make(map[string]*udpSimPort)}
}

type udpSimPort struct {
	sw     *udpSimSwitch
	addr   *net.UDPAddr
	ch     chan udpSimPacket
	closed atomic.Bool
}

func (sw *udpSimSwitch) bind(addr *net.UDPAddr) *udpSimPort {
	p := &udpSimPort{
		sw:   sw,
		addr: addr,
		ch:   make(chan udpSimPacket, 128),
	}
	sw.mu.Lock()
	sw.ports[addr.String()] = p
	sw.mu.Unlock()
	return p
}

func (p *udpSimPort) Send(dst net.Addr, data []byte) error {
	ua, ok := dst.(*net.UDPAddr)
	if !ok || ua == nil {
		return nil
	}
	p.sw.mu.RLock()
	hook := p.sw.onTx
	target := p.sw.ports[ua.String()]
	p.sw.mu.RUnlock()
	if hook != nil {
		hook(p.addr, ua)
	}
	if target == nil || target.closed.Load() {
		return nil // simulate dead/blackholed UDP port
	}
	cp := append([]byte(nil), data...)
	select {
	case target.ch <- udpSimPacket{from: p.addr, data: cp}:
	default:
	}
	return nil
}

func (p *udpSimPort) Receive() ([]byte, net.Addr, error) {
	pkt, ok := <-p.ch
	if !ok {
		return nil, nil, io.EOF
	}
	return pkt.data, pkt.from, nil
}

func (p *udpSimPort) Close() error {
	if p.closed.CompareAndSwap(false, true) {
		p.sw.mu.Lock()
		delete(p.sw.ports, p.addr.String())
		p.sw.mu.Unlock()
		close(p.ch)
	}
	return nil
}

func (p *udpSimPort) LocalAddr() net.Addr { return p.addr }

// TestStoreAndRecord_WarmSameFamilyAnchorFallbackAndUsedAddr verifies A2:
//   - Dead warm v4 port fails → retries same-family live v4 anchor (despite fresh
//     family back-off from dead warm failure), WITHOUT touching v6!
//   - Routing table receives usedAddr (the v4 anchor port), NOT the dead warm port.
func TestStoreAndRecord_WarmSameFamilyAnchorFallbackAndUsedAddr(t *testing.T) {
	sw := newUDPSimSwitch()
	pubAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1).To4(), Port: 4121}
	deadWarmV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20).To4(), Port: 1133}
	liveAnchorV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 20).To4(), Port: 4121}
	liveAnchorV6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::20"), Port: 4121}

	var deadWarmHits, v4AnchorHits, v6Hits atomic.Int32
	sw.onTx = func(from, to *net.UDPAddr) {
		if from.String() != pubAddr.String() {
			return
		}
		switch to.String() {
		case deadWarmV4.String():
			deadWarmHits.Add(1)
		case liveAnchorV4.String():
			v4AnchorHits.Add(1)
		case liveAnchorV6.String():
			v6Hits.Add(1)
		}
	}

	pubTr := sw.bind(pubAddr)
	defer pubTr.Close()
	peerV4Tr := sw.bind(liveAnchorV4)
	defer peerV4Tr.Close()
	peerV6Tr := sw.bind(liveAnchorV6)
	defer peerV6Tr.Close()

	pub := newTestNode(t, pubTr, nil)
	pub.SetLearnedPathFirst(true)
	pub.Start()
	defer pub.Close()

	peerKS := newMemKS(t)
	peerV4, err := NewNode(Config{Keystore: peerKS, Transport: peerV4Tr})
	if err != nil {
		t.Fatal(err)
	}
	peerV4.Start()
	defer peerV4.Close()
	peerV6, err := NewNode(Config{Keystore: peerKS, Transport: peerV6Tr})
	if err != nil {
		t.Fatal(err)
	}
	peerV6.Start()
	defer peerV6.Close()

	peerID := peerV4.NodeID()
	// Bind v4 anchor and publish an EndpointRecord advertising both v4 and v6
	// anchors (so v6 is available for cross-family fallback if v4 fails, while
	// initial lookupPeerHealthAware selects the warm verified-live v4 family).
	now := uint64(time.Now().Unix())
	srPeer, err := protocol.SignEndpointRecord(peerKS.priv, peerKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.20:4121", "quic://[2001:db8::20]:4121"},
		NatType:   protocol.NATFullCone,
	}, 1, now, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.LocalStorePut(peerID, srPeer); err != nil {
		t.Fatal(err)
	}
	pub.BindPeerAnchor(peerID, liveAnchorV4)
	// Warm verified-live v4 points to a dead ephemeral port :1133.
	pub.recordSuccess(peerID, deadWarmV4, 5*time.Millisecond)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rec := makeTestSignedEndpoint(t, agentKS, 7)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}
	rs := pub.getOrCreateRepSet(rk)
	rs.mu.Lock()
	rs.nodes[nodeIDKey(peerID)] = &repNodeEntry{nodeID: peerID, confirmedAt: time.Now()}
	rs.mu.Unlock()

	ni := protocol.NodeInfo{
		Address: append([]byte(nil), peerV4.addr[:]...),
		NodeID:  append([]byte(nil), peerID[:]...),
		IP:      liveAnchorV4.IP.To4(),
		Port:    uint16(liveAnchorV4.Port),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	pub.storeAndRecord(ctx, []protocol.NodeInfo{ni}, rk, rec, rs)

	if len(peerV4.LocalStoreGet(agentKey, protocol.RecTypeEndpoint)) == 0 {
		t.Fatalf("expected same-family v4 anchor to store record; deadWarmHits=%d v4AnchorHits=%d v6Hits=%d",
			deadWarmHits.Load(), v4AnchorHits.Load(), v6Hits.Load())
	}
	if deadWarmHits.Load() == 0 {
		t.Fatal("expected initial warm attempt on deadWarmV4")
	}
	if v6Hits.Load() != 0 {
		t.Fatalf("expected v6Hits=0 when same-family v4 anchor succeeds, got %d", v6Hits.Load())
	}

	// Verify routing table absorbed usedAddr (liveAnchorV4 :4121), NOT deadWarmV4 (:1133).
	foundAnchorPort := false
	for _, row := range pub.tabDebugPeers() {
		if row.Port == uint16(liveAnchorV4.Port) {
			foundAnchorPort = true
		}
	}
	if !foundAnchorPort {
		t.Fatalf("expected routing table to record usedAddr port %d (not dead warm %d)", liveAnchorV4.Port, deadWarmV4.Port)
	}
}

// TestStoreAndRecord_DualV4FailFallsBackToV6AndRecordsUsedAddr verifies A2-DualFail:
// when both warm v4 and v4 anchor fail, cross-family retry succeeds on live v6 anchor
// and records the v6 usedAddr.
func TestStoreAndRecord_DualV4FailFallsBackToV6AndRecordsUsedAddr(t *testing.T) {
	sw := newUDPSimSwitch()
	pubAddr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4121}
	deadWarmV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 30).To4(), Port: 1133}
	deadAnchorV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 30).To4(), Port: 4121}
	liveAnchorV6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::30"), Port: 4121}

	var deadWarmHits, deadAnchorHits, v6Hits atomic.Int32
	sw.onTx = func(from, to *net.UDPAddr) {
		if from.String() != pubAddr.String() {
			return
		}
		switch to.String() {
		case deadWarmV4.String():
			deadWarmHits.Add(1)
		case deadAnchorV4.String():
			deadAnchorHits.Add(1)
		case liveAnchorV6.String():
			v6Hits.Add(1)
		}
	}

	pubTr := sw.bind(pubAddr)
	defer pubTr.Close()
	peerV6Tr := sw.bind(liveAnchorV6)
	defer peerV6Tr.Close()

	pub := newTestNode(t, pubTr, nil)
	pub.SetLearnedPathFirst(true)
	pub.Start()
	defer pub.Close()

	peerKS := newMemKS(t)
	peerV6, err := NewNode(Config{Keystore: peerKS, Transport: peerV6Tr})
	if err != nil {
		t.Fatal(err)
	}
	peerV6.Start()
	defer peerV6.Close()

	peerID := peerV6.NodeID()
	now := uint64(time.Now().Unix())
	srPeer, err := protocol.SignEndpointRecord(peerKS.priv, peerKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.30:4121", "quic://[2001:db8::30]:4121"},
		NatType:   protocol.NATFullCone,
	}, 1, now, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.LocalStorePut(peerID, srPeer); err != nil {
		t.Fatal(err)
	}
	pub.BindPeerAnchor(peerID, deadAnchorV4)
	pub.recordSuccess(peerID, deadWarmV4, 5*time.Millisecond)

	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rec := makeTestSignedEndpoint(t, agentKS, 9)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}
	rs := pub.getOrCreateRepSet(rk)
	rs.mu.Lock()
	rs.nodes[nodeIDKey(peerID)] = &repNodeEntry{nodeID: peerID, confirmedAt: time.Now()}
	rs.mu.Unlock()

	ni := protocol.NodeInfo{
		Address: append([]byte(nil), peerV6.addr[:]...),
		NodeID:  append([]byte(nil), peerID[:]...),
		IP:      deadAnchorV4.IP.To4(),
		Port:    uint16(deadAnchorV4.Port),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pub.storeAndRecord(ctx, []protocol.NodeInfo{ni}, rk, rec, rs)

	if len(peerV6.LocalStoreGet(agentKey, protocol.RecTypeEndpoint)) == 0 {
		t.Fatalf("expected cross-family v6 fallback to store record; deadWarm=%d deadAnchor=%d v6=%d",
			deadWarmHits.Load(), deadAnchorHits.Load(), v6Hits.Load())
	}
	if deadWarmHits.Load() == 0 || deadAnchorHits.Load() == 0 || v6Hits.Load() == 0 {
		t.Fatalf("expected warm→sameAnchor→crossFamily progression, got warm=%d anchor=%d v6=%d",
			deadWarmHits.Load(), deadAnchorHits.Load(), v6Hits.Load())
	}
}

// TestSameFamilyAnchorDialAddr_HealthGateAndGuards verifies A2-R1 & A2-R2:
//   - checkHealth=true blocks both stored anchor and advertised EndpointRecord
//     when the family is in health back-off;
//   - normal non-warm failure still enforces 30s familyContactOK back-off;
//   - healthy warm path sends exactly 1 StoreAt packet (zero fallback packets).
func TestSameFamilyAnchorDialAddr_HealthGateAndGuards(t *testing.T) {
	sw := newUDPSimSwitch()
	pubAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1).To4(), Port: 4121}
	liveWarmV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 40).To4(), Port: 51234}
	anchorV4 := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 40).To4(), Port: 4121}
	anchorV6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::40"), Port: 4121}

	var warmHits, anchorV4Hits, anchorV6Hits atomic.Int32
	sw.onTx = func(from, to *net.UDPAddr) {
		if from.String() != pubAddr.String() {
			return
		}
		switch to.String() {
		case liveWarmV4.String():
			warmHits.Add(1)
		case anchorV4.String():
			anchorV4Hits.Add(1)
		case anchorV6.String():
			anchorV6Hits.Add(1)
		}
	}

	pubTr := sw.bind(pubAddr)
	defer pubTr.Close()
	warmTr := sw.bind(liveWarmV4)
	defer warmTr.Close()

	pub := newTestNode(t, pubTr, nil)
	pub.SetLearnedPathFirst(true)
	pub.Start()
	defer pub.Close()

	peerKS := newMemKS(t)
	peerNode, err := NewNode(Config{Keystore: peerKS, Transport: warmTr})
	if err != nil {
		t.Fatal(err)
	}
	peerNode.Start()
	defer peerNode.Close()
	peerID := peerNode.NodeID()

	// Seed an advertised EndpointRecord containing both v4 and v6 anchors.
	now := uint64(time.Now().Unix())
	srPeer, err := protocol.SignEndpointRecord(peerKS.priv, peerKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.40:4121", "quic://[2001:db8::40]:4121"},
		NatType:   protocol.NATFullCone,
	}, 1, now, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.LocalStorePut(peerID, srPeer); err != nil {
		t.Fatal(err)
	}
	pub.BindPeerAnchor(peerID, anchorV4)
	pub.BindPeerAnchor(peerID, anchorV6)

	// A2-R1: Failing v6 puts v6 in health back-off; checkHealth=true MUST return nil
	// even though srPeer advertises v6 AND v4 is healthy (strictly same-family!).
	pub.recordFailure(peerID, anchorV6)
	if pub.familyContactOK(peerID, true) {
		t.Fatal("A2-R1: v6 failure must put v6 family in health back-off")
	}
	if got := pub.sameFamilyAnchorDialAddr(peerID, true, true); got != nil {
		t.Fatalf("checkHealth=true must return nil for backed-off v6 (even with advertised record), got %v", got)
	}
	// One-shot checkHealth=false still resolves strictly v6 anchor (never v4).
	if got := pub.sameFamilyAnchorDialAddr(peerID, true, false); got == nil || got.String() != anchorV6.String() {
		t.Fatalf("checkHealth=false want %v, got %v", anchorV6, got)
	}

	// A2-R2: Healthy warm v4 sends strictly 1 packet to liveWarmV4 (zero anchor/v6 fallback).
	pub.recordSuccess(peerID, liveWarmV4, 5*time.Millisecond)
	agentKS := newMemKS(t)
	agentKey := a2al.NodeIDFromAddress(agentKS.addr)
	rec := makeTestSignedEndpoint(t, agentKS, 3)
	rk := repKey{storeKey: agentKey, publisher: agentKey, recType: protocol.RecTypeEndpoint}
	rs := pub.getOrCreateRepSet(rk)
	rs.mu.Lock()
	rs.nodes[nodeIDKey(peerID)] = &repNodeEntry{nodeID: peerID, confirmedAt: time.Now()}
	rs.mu.Unlock()
	ni := protocol.NodeInfo{
		Address: append([]byte(nil), peerNode.addr[:]...),
		NodeID:  append([]byte(nil), peerID[:]...),
		IP:      anchorV4.IP.To4(),
		Port:    uint16(anchorV4.Port),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pub.storeAndRecord(ctx, []protocol.NodeInfo{ni}, rk, rec, rs)

	if warmHits.Load() != 1 || anchorV4Hits.Load() != 0 || anchorV6Hits.Load() != 0 {
		t.Fatalf("A2-R2 FAIL: healthy warm must send exactly 1 packet; warm=%d anchorV4=%d anchorV6=%d",
			warmHits.Load(), anchorV4Hits.Load(), anchorV6Hits.Load())
	}
}
