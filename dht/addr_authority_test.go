// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/a2al/a2al"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
	"github.com/a2al/a2al/transport"
)

func TestAddrAuthority_AnchorWinsOverLive(t *testing.T) {
	pa := &peerAddrs{}
	anchor := addrV4(4121)
	live := addrV4(57691)

	if !pa.tryAnchor(anchor) {
		t.Fatal("tryAnchor failed")
	}
	pa.tryLive(live, rankHearsay)

	if got := pa.preferred(); got.String() != anchor.String() {
		t.Fatalf("preferred = %v, want anchor %v", got, anchor)
	}
}

func TestAddrAuthority_HearsayCannotOverwriteVerifiedLive(t *testing.T) {
	pa := &peerAddrs{}
	verified := addrV4(4121)
	hearsay := addrV4(57691)

	if !pa.tryLive(hearsay, rankHearsay) {
		t.Fatal("hearsay should fill empty live slot")
	}
	if !pa.tryLive(verified, rankVerified) {
		t.Fatal("verified should upgrade hearsay live")
	}
	if pa.tryLive(hearsay, rankHearsay) {
		t.Fatal("hearsay must not overwrite verified live")
	}
	if got := pa.preferred(); got.String() != verified.String() {
		t.Fatalf("preferred = %v, want verified %v", got, verified)
	}
}

func TestAddrAuthority_HearsayCannotTouchAnchor(t *testing.T) {
	pa := &peerAddrs{}
	anchor := addrV4(4121)
	hearsay := addrV4(57691)

	pa.tryAnchor(anchor)
	pa.tryLive(hearsay, rankHearsay)

	if got := pa.preferred(); got.String() != anchor.String() {
		t.Fatalf("preferred = %v, want anchor %v", got, anchor)
	}
}

func TestAddrAuthority_VerifiedUpgradesHearsayLive(t *testing.T) {
	pa := &peerAddrs{}
	hearsay := addrV4(57691)
	verified := addrV4(4121)

	pa.tryLive(hearsay, rankHearsay)
	pa.tryLive(verified, rankVerified)

	if got := pa.preferred(); got.String() != verified.String() {
		t.Fatalf("preferred = %v, want verified %v", got, verified)
	}
}

func TestBindPeerAnchorSurvivesHearsayAbsorb(t *testing.T) {
	n := newHealthTestNode(t)
	var peerID [32]byte
	peerID[0] = 0x01

	anchor := &net.UDPAddr{IP: net.IPv4(34, 97, 51, 15), Port: 4121}
	n.BindPeerAnchor(peerID, anchor)

	ni := protocol.NodeInfo{
		NodeID: append([]byte(nil), peerID[:]...),
		IP:     net.IPv4(34, 97, 51, 15).To4(),
		Port:   57691,
	}
	n.absorbNodeInfo(ni, [32]byte{})

	got, ok := n.lookupPeer(peerID)
	if !ok {
		t.Fatal("lookupPeer failed")
	}
	if got.String() != anchor.String() {
		t.Fatalf("lookupPeer = %v, want anchor %v", got, anchor)
	}
}

// TestAddrAuthority_FreshVerifiedLiveBeatsAnchor verifies the core "my observation
// > peer claim" rule: a freshly-verified live address is preferred over anchor.
func TestAddrAuthority_FreshVerifiedLiveBeatsAnchor(t *testing.T) {
	pa := &peerAddrs{}
	anchor := addrV4(4121)
	live := addrV4(57691)

	pa.tryAnchor(anchor)
	pa.tryLive(live, rankVerified) // liveAt = now

	if got := pa.preferred(); got.String() != live.String() {
		t.Fatalf("preferred = %v, want fresh verified live %v", got, live)
	}
}

// TestAddrAuthority_ExpiredVerifiedLiveFallsBackToAnchor checks that once the
// fresh window elapses the anchor reasserts without any other action.
func TestAddrAuthority_ExpiredVerifiedLiveFallsBackToAnchor(t *testing.T) {
	pa := &peerAddrs{}
	anchor := addrV4(4121)
	live := addrV4(57691)

	pa.tryAnchor(anchor)
	pa.tryLive(live, rankVerified)
	// Back-date liveAt beyond the freshness window.
	pa.v4.liveAt = time.Now().Add(-(liveVerifiedFreshWindow + time.Second))

	if got := pa.preferred(); got.String() != anchor.String() {
		t.Fatalf("preferred = %v, want anchor %v after live expired", got, anchor)
	}
}

// TestAddrAuthority_HearsayLiveNeverBeatsAnchor confirms that even a very
// recent hearsay live cannot displace anchor — only rankVerified may.
func TestAddrAuthority_HearsayLiveNeverBeatsAnchor(t *testing.T) {
	pa := &peerAddrs{}
	anchor := addrV4(4121)
	hearsay := addrV4(57691)

	pa.tryAnchor(anchor)
	pa.tryLive(hearsay, rankHearsay) // liveAt is still set, but rank is too low

	if got := pa.preferred(); got.String() != anchor.String() {
		t.Fatalf("preferred = %v, want anchor %v; hearsay must not beat anchor", got, anchor)
	}
}

func TestTabAdd_NonUDPDirectFrom_DoesNotWriteAnchor(t *testing.T) {
	n := newHealthTestNode(t)
	_, peerID, sr := makeSignedEndpointRecord(t, "wss://signal.example.com")
	if err := n.LocalStorePut(peerID, sr); err != nil {
		t.Fatal(err)
	}

	netw := transport.NewMemNetwork()
	memTr, err := netw.NewTransport("mem-peer")
	if err != nil {
		t.Fatal(err)
	}
	defer memTr.Close()

	ni := protocol.NodeInfo{
		NodeID: append([]byte(nil), peerID[:]...),
		IP:     net.IPv4(127, 0, 0, 1).To4(),
		Port:   0,
	}
	n.tabAdd(ni, routing.EntryMeta{VerifiedAt: time.Now()}, memTr.LocalAddr())

	got, ok := n.lookupPeer(peerID)
	if ok && got.String() == "10.0.0.1:4242" {
		t.Fatalf("non-UDP tabAdd must not bind endpoint anchor, got %v", got)
	}
}

func TestTabAdd_UDPDirectFrom_BindsEndpointAnchor(t *testing.T) {
	n := newHealthTestNode(t)
	_, peerID, sr := makeSignedEndpointRecord(t, "wss://signal.example.com")
	if err := n.LocalStorePut(peerID, sr); err != nil {
		t.Fatal(err)
	}

	udpFrom := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 57691}
	ni := protocol.NodeInfo{
		NodeID: append([]byte(nil), peerID[:]...),
		IP:     append([]byte(nil), udpFrom.IP...),
		Port:   uint16(udpFrom.Port),
	}
	n.tabAdd(ni, routing.EntryMeta{VerifiedAt: time.Now()}, udpFrom)

	got, ok := n.lookupPeer(peerID)
	if !ok {
		t.Fatal("expected anchor dial address")
	}
	want := "10.0.0.1:4242"
	if got.String() != want {
		t.Fatalf("lookupPeer = %v, want endpoint anchor %s", got, want)
	}
}

func TestHearsayLoopbackNotDialTarget(t *testing.T) {
	n := newHealthTestNode(t)
	var peerID [32]byte
	peerID[0] = 0x7F

	discard := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	n.absorbNodeInfo(protocol.NodeInfo{
		NodeID: append([]byte(nil), peerID[:]...),
		IP:     net.IPv4(127, 0, 0, 1).To4(),
		Port:   9,
	}, [32]byte{})

	if _, ok := n.lookupPeer(peerID); ok {
		t.Fatal("hearsay 127.0.0.1:9 must not be a dial target")
	}
	if _, ok := n.lookupPeerHealthAware(peerID); ok {
		t.Fatal("lookupPeerHealthAware must skip discard loopback")
	}

	n.BindPeerAnchor(peerID, discard)
	if _, ok := n.lookupPeer(peerID); ok {
		t.Fatal("loopback must not become an anchor")
	}

	local := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4121}
	n.BindPeerAddr(peerID, local)
	got, ok := n.lookupPeerHealthAware(peerID)
	if !ok || got.String() != local.String() {
		t.Fatalf("verified loopback dial = %v ok=%v, want %v", got, ok, local)
	}
}

func TestHearsayLoopbackDoesNotBeatVerifiedV6(t *testing.T) {
	n := newHealthTestNode(t)
	var peerID [32]byte
	peerID[0] = 0x76
	v6 := addrV6(4121)
	n.BindPeerAddr(peerID, v6)

	n.absorbNodeInfo(protocol.NodeInfo{
		NodeID: append([]byte(nil), peerID[:]...),
		IP:     net.IPv4(127, 0, 0, 1).To4(),
		Port:   9,
	}, [32]byte{})

	got, ok := n.lookupPeerHealthAware(peerID)
	if !ok || got.String() != v6.String() {
		t.Fatalf("got %v ok=%v, want verified v6 %v", got, ok, v6)
	}
}

func TestTryLiveRejectsUnverifiedScopeLocal(t *testing.T) {
	pa := &peerAddrs{}
	loop := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4121}
	if pa.tryLive(loop, rankHearsay) {
		t.Fatal("hearsay loopback must not fill live")
	}
	if !pa.tryLive(loop, rankVerified) {
		t.Fatal("verified loopback must fill live")
	}
	if pa.tryAnchor(loop) {
		t.Fatal("loopback must not become anchor")
	}
	if pa.tryLive(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}, rankVerified) {
		t.Fatal("discard port must not fill live")
	}
}

func TestFirstEndpointAddrForFamily_SkipsNonRoutable(t *testing.T) {
	er := &protocol.EndpointRecord{
		Endpoints: []string{
			"quic://127.0.0.1:9",
			"quic://127.0.0.1:4121",
			"quic://[fe80::1]:4121",
			"quic://0.0.0.0:4121",
			"quic://203.0.113.5:4121",
			"quic://[2408:8207::1]:4121",
		},
	}
	v4Ref := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	v6Ref := &net.UDPAddr{IP: net.IPv6loopback}

	if got := firstEndpointAddrForFamily(er, v4Ref); got == nil || got.String() != "203.0.113.5:4121" {
		t.Fatalf("v4 endpoint = %v, want 203.0.113.5:4121", got)
	}
	if got := firstEndpointAddrForFamily(er, v6Ref); got == nil || got.String() != "[2408:8207::1]:4121" {
		t.Fatalf("v6 endpoint = %v, want [2408:8207::1]:4121", got)
	}

	onlyBad := &protocol.EndpointRecord{
		Endpoints: []string{
			"quic://127.0.0.1:9",
			"quic://127.0.0.1:4121",
			"quic://[fe80::1]:54384",
		},
	}
	if got := firstEndpointAddrForFamily(onlyBad, v4Ref); got != nil {
		t.Fatalf("expected nil for bad-only v4 endpoints, got %v", got)
	}
	if got := firstEndpointAddrForFamily(onlyBad, v6Ref); got != nil {
		t.Fatalf("expected nil for bad-only v6 endpoints, got %v", got)
	}
}

func TestAbsorbNodeInfo_RejectsNonRoutableKeepsPortZeroAndPrivateRoutable(t *testing.T) {
	n := newHealthTestNode(t)

	mkID := func(b byte) a2al.NodeID {
		var id a2al.NodeID
		id[0] = b
		return id
	}
	tableHas := func(id a2al.NodeID) bool {
		n.tabMu.RLock()
		defer n.tabMu.RUnlock()
		return n.table.Contains(id)
	}

	// Non-routable port-bearing hearsay must be rejected before table insertion.
	badCases := []struct {
		name string
		id   a2al.NodeID
		ip   net.IP
		port uint16
	}{
		{"discard", mkID(0x11), net.IPv4(127, 0, 0, 1).To4(), 9},
		{"loopback", mkID(0x12), net.IPv4(127, 0, 0, 1).To4(), 4121},
		{"linklocal", mkID(0x13), net.ParseIP("fe80::db69:d016:64ce:1507").To16(), 54384},
		{"unspecified", mkID(0x14), net.IPv4zero.To4(), 4121},
	}
	for _, tc := range badCases {
		n.absorbNodeInfo(protocol.NodeInfo{
			NodeID: append([]byte(nil), tc.id[:]...),
			IP:     tc.ip,
			Port:   tc.port,
		}, a2al.NodeID{})
		if tableHas(tc.id) {
			t.Fatalf("%s hearsay must not enter routing table", tc.name)
		}
		if _, ok := n.lookupPeer(tc.id); ok {
			t.Fatalf("%s hearsay must not enter peer table", tc.name)
		}
	}

	// Identity-only / MemTransport sentinel (Port == 0) still enters table without peer bind.
	memID := mkID(0x21)
	n.absorbNodeInfo(protocol.NodeInfo{
		NodeID: append([]byte(nil), memID[:]...),
		IP:     net.IPv4(127, 0, 0, 1).To4(),
		Port:   0,
	}, a2al.NodeID{})
	if !tableHas(memID) {
		t.Fatal("port-0 MemTransport/identity hearsay must remain allowed in table")
	}
	if _, ok := n.lookupPeer(memID); ok {
		t.Fatal("port-0 hearsay must not bind a UDP peer addr")
	}

	// Private routable networks (RFC1918 and IPv6 ULA such as Tailscale) remain allowed.
	goodCases := []struct {
		name string
		id   a2al.NodeID
		ip   net.IP
		port uint16
	}{
		{"rfc1918", mkID(0x31), net.IPv4(10, 0, 0, 5).To4(), 4121},
		{"ula", mkID(0x32), net.ParseIP("fd7a:115c:a1e0::1").To16(), 4121},
	}
	for _, tc := range goodCases {
		n.absorbNodeInfo(protocol.NodeInfo{
			NodeID: append([]byte(nil), tc.id[:]...),
			IP:     tc.ip,
			Port:   tc.port,
		}, a2al.NodeID{})
		if !tableHas(tc.id) {
			t.Fatalf("%s hearsay must enter routing table", tc.name)
		}
		if _, ok := n.lookupPeer(tc.id); !ok {
			t.Fatalf("%s hearsay must bind peer dial addr", tc.name)
		}
	}
}

func TestRememberQUIC_DoesNotLeakLinkLocalAndUpgradesEndpoint(t *testing.T) {
	n := newHealthTestNode(t)
	iceLinkLocal := &net.UDPAddr{IP: net.ParseIP("fe80::db69:d016:64ce:1507"), Port: 54384}

	findEntry := func(id a2al.NodeID) (protocol.NodeInfo, bool) {
		n.tabMu.RLock()
		defer n.tabMu.RUnlock()
		for _, s := range n.table.IntroSamples() {
			if len(s.Info.NodeID) == len(id) && string(s.Info.NodeID) == string(id[:]) {
				return s.Info, true
			}
		}
		return protocol.NodeInfo{}, false
	}

	// 1. Mode B QUIC from ICE fe80:: without EndpointRecord must not store fe80:: in table.
	var addrA a2al.Address
	addrA[0] = 0xA1
	idA := a2al.NodeIDFromAddress(addrA)
	n.remember(iceLinkLocal, inboundChannelQUIC, &protocol.DecodedMessage{SenderAddr: addrA})
	gotA, ok := findEntry(idA)
	if !ok {
		t.Fatal("expected QUIC peer A in routing table")
	}
	if len(gotA.IP) != 0 || gotA.Port != 0 {
		t.Fatalf("QUIC ICE fe80:: leaked into routing table: ip=%v port=%d", net.IP(gotA.IP), gotA.Port)
	}

	// 2. Existing valid table IP must be preserved when later QUIC traffic arrives over ICE fe80::.
	var addrB a2al.Address
	addrB[0] = 0xB2
	idB := a2al.NodeIDFromAddress(addrB)
	pubB := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 4121}
	n.remember(pubB, inboundChannelUDP, &protocol.DecodedMessage{SenderAddr: addrB})
	n.remember(iceLinkLocal, inboundChannelQUIC, &protocol.DecodedMessage{SenderAddr: addrB})
	gotB, ok := findEntry(idB)
	if !ok || !net.IP(gotB.IP).Equal(pubB.IP) || gotB.Port != uint16(pubB.Port) {
		t.Fatalf("existing valid table IP overwritten by QUIC fe80::: got ip=%v port=%d", net.IP(gotB.IP), gotB.Port)
	}

	// 3. Mode B QUIC from ICE fe80:: WITH a cached routable EndpointRecord upgrades to that anchor.
	senderC, idC, srC := makeSignedEndpointRecord(t, "wss://signal.example.com")
	if err := n.LocalStorePut(idC, srC); err != nil {
		t.Fatal(err)
	}
	n.remember(iceLinkLocal, inboundChannelQUIC, &protocol.DecodedMessage{SenderAddr: senderC})
	gotC, ok := findEntry(idC)
	if !ok || !net.IP(gotC.IP).Equal(net.IPv4(10, 0, 0, 1)) || gotC.Port != 4242 {
		t.Fatalf("QUIC fe80:: with v4-only EndpointRecord = ip=%v port=%d, want 10.0.0.1:4242", net.IP(gotC.IP), gotC.Port)
	}

	// 3b. Mode B QUIC from v6 ICE fe80:: WITH a dual-stack EndpointRecord prefers the v6 anchor over v4.
	pubDual, privDual, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dualAddr, err := acrypto.AddressFromPublicKey(pubDual)
	if err != nil {
		t.Fatal(err)
	}
	dualID := a2al.NodeIDFromAddress(dualAddr)
	dualEP := protocol.EndpointPayload{
		Endpoints: []string{"quic://203.0.113.55:4121", "quic://[2408:8207::55]:4121"},
		NatType:   protocol.NATFullCone,
	}
	dualSR, err := protocol.SignEndpointRecord(privDual, dualAddr, dualEP, 1, uint64(time.Now().Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.LocalStorePut(dualID, dualSR); err != nil {
		t.Fatal(err)
	}
	n.remember(iceLinkLocal, inboundChannelQUIC, &protocol.DecodedMessage{SenderAddr: dualAddr})
	gotDual, ok := findEntry(dualID)
	if !ok || !net.IP(gotDual.IP).Equal(net.ParseIP("2408:8207::55")) || gotDual.Port != 4121 {
		t.Fatalf("QUIC v6 ICE with dual-stack EndpointRecord = ip=%v port=%d, want [2408:8207::55]:4121", net.IP(gotDual.IP), gotDual.Port)
	}

	// 4. Native direct UDP over link-local fe80::%eth0 remains fully legal for private L2 deployments.
	var addrD a2al.Address
	addrD[0] = 0xD4
	idD := a2al.NodeIDFromAddress(addrD)
	directLL := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 4121, Zone: "eth0"}
	n.remember(directLL, inboundChannelUDP, &protocol.DecodedMessage{SenderAddr: addrD})
	gotD, ok := findEntry(idD)
	if !ok || !net.IP(gotD.IP).Equal(directLL.IP) || gotD.Port != 4121 {
		t.Fatalf("direct UDP link-local table entry = ip=%v port=%d, want fe80::1:4121", net.IP(gotD.IP), gotD.Port)
	}
	if dialD, ok := n.lookupPeer(idD); !ok || dialD.String() != directLL.String() {
		t.Fatalf("direct UDP link-local dial = %v ok=%v, want %v", dialD, ok, directLL)
	}
}
