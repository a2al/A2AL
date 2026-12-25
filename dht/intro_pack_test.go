// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"net"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
)

// addSyntheticTableEntry inserts a synthetic peer directly into n.table with
// exact NodeID bit placement and VerifiedAt timestamp for deterministic scoring tests.
func addSyntheticTableEntry(n *Node, id a2al.NodeID, ip net.IP, port uint16, verifiedAt time.Time) protocol.NodeInfo {
	var addr a2al.Address
	copy(addr[:], id[:21])
	var ipBytes []byte
	if ip4 := ip.To4(); ip4 != nil {
		ipBytes = append([]byte(nil), ip4...)
	} else if ip16 := ip.To16(); ip16 != nil {
		ipBytes = append([]byte(nil), ip16...)
	}
	ni := protocol.NodeInfo{
		Address: addr[:],
		NodeID:  append([]byte(nil), id[:]...),
		IP:      ipBytes,
		Port:    port,
	}
	n.tabMu.Lock()
	n.table.Add(ni, routing.EntryMeta{VerifiedAt: verifiedAt}, time.Now())
	n.tabMu.Unlock()
	return ni
}

// idWithCPL constructs a NodeID sharing exact cpl leading bits with base, with
// the remaining bits determined by suffixSeed so distinct peers at the same CPL
// stay distinct.
func idWithCPL(base a2al.NodeID, cpl int, suffixSeed uint16) a2al.NodeID {
	out := base
	if cpl >= 256 {
		return out
	}
	// Flip bit cpl (MSB-first: bit 0 is mask 0x80 of byte 0).
	byteIdx := cpl / 8
	bitMask := byte(0x80 >> uint(cpl%8))
	out[byteIdx] ^= bitMask

	// Write suffixSeed into the last two bytes (unless cpl touches them, in which
	// case only touch bits strictly after cpl).
	if cpl < 240 {
		out[30] = byte(suffixSeed >> 8)
		out[31] = byte(suffixSeed)
	} else if cpl < 248 {
		out[31] = byte(suffixSeed)
	}
	return out
}

func containsNodeID(list []protocol.NodeInfo, want a2al.NodeID) bool {
	for _, ni := range list {
		if len(ni.NodeID) == len(want) && string(ni.NodeID) == string(want[:]) {
			return true
		}
	}
	return false
}

func TestIntroClosenessBits_StrictlyMonotone(t *testing.T) {
	var target a2al.NodeID
	if got := introClosenessBits(target, target); got != 256.0 {
		t.Fatalf("identical ID closeness = %v, want 256.0", got)
	}

	// Build strictly decreasing XOR distances and assert strictly increasing closeness.
	dists := []a2al.NodeID{
		{0xFF, 0xFF, 0xFF},
		{0xFF, 0x00, 0x00},
		{0x80, 0xFF, 0x00},
		{0x80, 0x00, 0x00},
		{0x7F, 0xFF, 0xFF},
		{0x40, 0x00, 0x00},
		{0x01, 0x80, 0x00},
		{0x01, 0x00, 0x00},
		{0x00, 0x01, 0x00},
	}
	prev := -1.0
	for i, d := range dists {
		c := introClosenessBits(d, target)
		if c <= prev {
			t.Fatalf("step %d: closeness(%x) = %v <= prev %v", i, d[:3], c, prev)
		}
		prev = c
	}
}

func TestSelectIntroNodes_ExcludesAskerAndSelf(t *testing.T) {
	n := newHealthTestNode(t)
	now := time.Now()

	askerID := idWithCPL(n.nid, 4, 1)
	peerID := idWithCPL(n.nid, 4, 2)
	addSyntheticTableEntry(n, askerID, net.IPv4(203, 0, 113, 1), 4121, now)
	addSyntheticTableEntry(n, peerID, net.IPv4(203, 0, 113, 2), 4121, now)

	// Even when asker queries FIND_NODE(self = askerID), asker itself must not
	// occupy a slot in the response.
	askerUDP := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 4121}
	got := n.selectIntroNodes(askerID, askerID, askerUDP, routing.K)
	if containsNodeID(got, askerID) {
		t.Fatal("selectIntroNodes must not echo asker back to itself")
	}
	if containsNodeID(got, n.nid) {
		t.Fatal("selectIntroNodes must not include self")
	}
	if !containsNodeID(got, peerID) {
		t.Fatal("expected legitimate neighbor peerID in response")
	}
}

func TestSelectIntroNodes_PassiveBeaconFreshBeatsStaleAndCollapsesSocketGhosts(t *testing.T) {
	n := newHealthTestNode(t)
	now := time.Now()
	// Place target at CPL 24 to n.nid so CPL-5 and CPL-4 candidates relative to
	// target map to distinct local buckets (buckets 5 and 4) without overflowing K=16.
	target := idWithCPL(n.nid, 24, 0x99)
	askerID := idWithCPL(n.nid, 0, 0x55)
	askerUDP := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 99), Port: 4121}

	ghostIP := net.IPv4(94, 74, 88, 1)
	// 12 historical dead incarnations on 94.74.88.1:4121 (verified 48h ago on
	// a passive auxiliary peer; PeerHealthUnknown because that peer never outbound-dialed them).
	staleGhosts := make([]a2al.NodeID, 12)
	for i := range staleGhosts {
		staleGhosts[i] = idWithCPL(target, 5, uint16(0x100+i))
		addSyntheticTableEntry(n, staleGhosts[i], ghostIP, 4121, now.Add(-48*time.Hour))
	}
	// 1 live incarnation on 94.74.88.1:4121 that spoke 5s ago, slightly farther
	// (CPL 4 vs CPL 5) to verify freshness (+3 bits) beats stale ghosts (+0 bits).
	liveOnSameSocket := idWithCPL(target, 4, 0x200)
	addSyntheticTableEntry(n, liveOnSameSocket, ghostIP, 4121, now.Add(-5*time.Second))

	// 15 diverse fresh inbound peers on distinct IPs at CPL 4.
	diversePeers := make([]a2al.NodeID, 15)
	for i := range diversePeers {
		diversePeers[i] = idWithCPL(target, 4, uint16(0x300+i))
		addSyntheticTableEntry(n, diversePeers[i], net.IPv4(203, 0, 113, byte(10+i)), 4121, now.Add(-15*time.Second))
	}

	got := n.selectIntroNodes(target, askerID, askerUDP, routing.K)
	if len(got) != routing.K {
		t.Fatalf("len(got) = %d, want %d", len(got), routing.K)
	}
	if !containsNodeID(got, liveOnSameSocket) {
		t.Fatal("expected fresh live instance on 94.74.88.1:4121 to win its socket seat")
	}
	for i, gid := range staleGhosts {
		if containsNodeID(got, gid) {
			t.Fatalf("stale ghost %d on 94.74.88.1:4121 must be squeezed out by fresh + socket friction", i)
		}
	}
}

func TestSelectIntroNodes_SecondHandHearsayTargetLookupFindsLiveInstance(t *testing.T) {
	n := newHealthTestNode(t)
	askerID := idWithCPL(n.nid, 0, 0x77)
	askerUDP := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 77), Port: 4121}

	ghostIP := net.IPv4(94, 74, 88, 1)
	// Node only heard 10 entries on 94.74.88.1:4121 via 2nd-hand hearsay
	// (VerifiedAt == 0 for all 10). Make liveID have a large leading byte so
	// min(NodeID) deadlock would have silenced it.
	var target a2al.NodeID
	target[0] = 0xFE
	target[1] = 0xDC

	liveID := idWithCPL(target, 20, 0x01) // very close to target
	addSyntheticTableEntry(n, liveID, ghostIP, 4121, time.Time{})
	for i := 0; i < 9; i++ {
		var gid a2al.NodeID
		gid[0] = byte(0x01 + i) // lexicographically smaller than liveID
		gid[31] = byte(i + 1)
		addSyntheticTableEntry(n, gid, ghostIP, 4121, time.Time{})
	}
	// Add 15 diverse unverified neighbors so socket crowding suppresses duplicates.
	for i := 0; i < 15; i++ {
		did := idWithCPL(target, 3, uint16(0x400+i))
		addSyntheticTableEntry(n, did, net.IPv4(192, 0, 2, byte(10+i)), 4121, time.Time{})
	}

	got := n.selectIntroNodes(target, askerID, askerUDP, routing.K)
	if !containsNodeID(got, liveID) {
		t.Fatal("targeted query near liveID must surface liveID even when all same-socket entries are unverified")
	}
	sameSocketCount := 0
	for _, ni := range got {
		if net.IP(ni.IP).Equal(ghostIP) && ni.Port == 4121 {
			sameSocketCount++
		}
	}
	if sameSocketCount != 1 {
		t.Fatalf("expected exactly 1 seat for collided socket when diverse peers exist, got %d", sameSocketCount)
	}
}

func TestSelectIntroNodes_CloseHearsayNotMaskedBy16FarGoodPeers(t *testing.T) {
	n := newHealthTestNode(t)
	now := time.Now()

	target := idWithCPL(n.nid, 2, 0xAA)
	askerID := idWithCPL(n.nid, 0, 0xBB)
	askerUDP := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 88), Port: 4121}

	// 16 Good peers all sitting at CPL 0 to target (opposite side of the ring).
	for i := 0; i < 16; i++ {
		gid := idWithCPL(target, 0, uint16(0x500+i))
		ip := net.IPv4(203, 0, 113, byte(30+i))
		addSyntheticTableEntry(n, gid, ip, 4121, now)
		n.recordSuccess(gid, &net.UDPAddr{IP: ip, Port: 4121}, 10*time.Millisecond)
	}

	// 1 unverified close lead right next to target (CPL 12 >> CPL 0 + 4.5 Good bonus).
	closeLead := idWithCPL(target, 12, 0x01)
	addSyntheticTableEntry(n, closeLead, net.IPv4(198, 51, 100, 12), 4121, time.Time{})

	got := n.selectIntroNodes(target, askerID, askerUDP, routing.K)
	if !containsNodeID(got, closeLead) {
		t.Fatal("finite Good bonus must not blind response to a much closer CPL-12 target lead")
	}
}

func TestSelectIntroNodes_DualDistanceAndLinearSameIPFriction(t *testing.T) {
	n := newHealthTestNode(t)
	var target, askerID a2al.NodeID
	target[0] = 0xF0
	askerID[0] = 0x0F
	askerUDP := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 4121}

	// 1. Primary target leads (CPL 10 to target, CPL 0 to asker) must rank ahead
	//    of asker-close fillers (CPL 0 to target, CPL 16 to asker: 0 + 0.25*16 = 4 < 10).
	targetLead := idWithCPL(target, 10, 1)
	askerNearFiller := idWithCPL(askerID, 16, 2)
	irrelevantFiller := idWithCPL(target, 0, 3) // CPL 0 to target, low CPL to asker
	irrelevantFiller[0] = 0x55                  // distant from both 0xF0 and 0x0F

	addSyntheticTableEntry(n, targetLead, net.IPv4(203, 0, 113, 1), 4121, time.Time{})
	addSyntheticTableEntry(n, askerNearFiller, net.IPv4(203, 0, 113, 2), 4121, time.Time{})
	addSyntheticTableEntry(n, irrelevantFiller, net.IPv4(203, 0, 113, 3), 4121, time.Time{})

	got3 := n.selectIntroNodes(target, askerID, askerUDP, 2)
	if len(got3) != 2 {
		t.Fatalf("len(got3) = %d, want 2", len(got3))
	}
	if string(got3[0].NodeID) != string(targetLead[:]) {
		t.Fatal("target-close lead must take first seat ahead of asker-close filler")
	}
	if string(got3[1].NodeID) != string(askerNearFiller[:]) {
		t.Fatal("asker-close peer must beat irrelevant filler for remaining spare capacity")
	}

	// 2. Linear same-IP cross-port resistance (-1.0 * c, with ::ffff: unmapping):
	//    16 ports on 94.74.88.1 at CPL 5 (bucket 5) vs 14 diverse IPs at CPL 4 (bucket 4):
	//    first ~2-3 ports on 94.74.88.1 enter, while remaining ports lose to diverse CPL-4 IPs.
	n2 := newHealthTestNode(t)
	target2 := idWithCPL(n2.nid, 24, 0x88)
	crowdedV4 := net.IPv4(94, 74, 88, 1)
	crowdedMapped := net.ParseIP("::ffff:94.74.88.1")
	for i := 0; i < 16; i++ {
		cid := idWithCPL(target2, 5, uint16(0x600+i))
		ip := crowdedV4
		if i%2 == 1 {
			ip = crowdedMapped
		}
		addSyntheticTableEntry(n2, cid, ip, uint16(4121+i), time.Time{})
	}
	for i := 0; i < 14; i++ {
		did := idWithCPL(target2, 4, uint16(0x700+i))
		addSyntheticTableEntry(n2, did, net.IPv4(192, 0, 2, byte(20+i)), 4121, time.Time{})
	}
	if gotLen := n2.table.Len(); gotLen != 30 {
		t.Fatalf("precondition: expected 30 main-bucket entries, got %d", gotLen)
	}

	gotMix := n2.selectIntroNodes(target2, askerID, askerUDP, routing.K)
	sameIPCount := 0
	for _, ni := range gotMix {
		if net.IP(ni.IP).Equal(crowdedV4) {
			sameIPCount++
		}
	}
	if sameIPCount < 2 || sameIPCount > 4 {
		t.Fatalf("expected 2..4 distinct-port seats from crowded IP under linear -1.0*c resistance, got %d", sameIPCount)
	}

	// 3. Confirmed Bad peer (-2.0, no VerifiedAt bonus) trails untried Unknown at same CPL.
	n3 := newHealthTestNode(t)
	now := time.Now()
	badPeer := idWithCPL(target, 6, 0x11)
	unknownPeer := idWithCPL(target, 6, 0x12)
	badIP := net.IPv4(203, 0, 113, 90)
	addSyntheticTableEntry(n3, badPeer, badIP, 4121, now.Add(-1*time.Minute))
	for i := 0; i < badHealthThreshold; i++ {
		n3.recordFailure(badPeer, &net.UDPAddr{IP: badIP, Port: 4121})
	}
	addSyntheticTableEntry(n3, unknownPeer, net.IPv4(203, 0, 113, 91), 4121, time.Time{})

	gotBad := n3.selectIntroNodes(target, askerID, askerUDP, 2)
	if len(gotBad) != 2 || string(gotBad[0].NodeID) != string(unknownPeer[:]) {
		t.Fatal("confirmed Bad peer must trail untried Unknown peer at same CPL even if Bad peer had recent VerifiedAt")
	}
}

func TestSelectIntroNodes_ScopeMatching(t *testing.T) {
	n := newHealthTestNode(t)
	target := idWithCPL(n.nid, 24, 0x99)
	askerID := idWithCPL(n.nid, 2, 0xAA)
	now := time.Now()

	idPublic := idWithCPL(target, 6, 0x01)
	idRFC1918 := idWithCPL(target, 6, 0x02)
	idULA := idWithCPL(target, 6, 0x03)
	idLoopback := idWithCPL(target, 6, 0x04)
	idLinkLocal := idWithCPL(target, 6, 0x05)
	idDiscard := idWithCPL(target, 6, 0x06)
	idEmpty := idWithCPL(target, 6, 0x07)

	addSyntheticTableEntry(n, idPublic, net.IPv4(198, 51, 100, 10), 4121, now)
	addSyntheticTableEntry(n, idRFC1918, net.IPv4(192, 168, 1, 10), 4121, now)
	addSyntheticTableEntry(n, idULA, net.ParseIP("fd7a:115c:a1e0::1"), 4121, now)
	addSyntheticTableEntry(n, idLoopback, net.IPv4(127, 0, 0, 1), 4122, now)
	addSyntheticTableEntry(n, idLinkLocal, net.ParseIP("fe80::1"), 4121, now)
	addSyntheticTableEntry(n, idDiscard, net.IPv4(127, 0, 0, 1), 9, now)
	addSyntheticTableEntry(n, idEmpty, nil, 0, now)

	toSet := func(list []protocol.NodeInfo) map[a2al.NodeID]bool {
		m := make(map[a2al.NodeID]bool, len(list))
		for _, ni := range list {
			var id a2al.NodeID
			copy(id[:], ni.NodeID)
			m[id] = true
		}
		return m
	}

	assertScope := func(label string, asker net.Addr, wantIncluded []a2al.NodeID, wantExcluded []a2al.NodeID) {
		t.Helper()
		got := toSet(n.selectIntroNodes(target, askerID, asker, routing.K))
		for _, id := range wantIncluded {
			if !got[id] {
				t.Fatalf("%s: expected peer %x to be included", label, id[:4])
			}
		}
		for _, id := range wantExcluded {
			if got[id] {
				t.Fatalf("%s: expected peer %x to be excluded", label, id[:4])
			}
		}
	}

	// Public UDP asker and signaling proxy (asker == nil): routable (public, RFC1918, ULA) only.
	for _, tc := range []struct {
		name  string
		asker net.Addr
	}{
		{"public-v4", &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 4121}},
		{"public-v6", &net.UDPAddr{IP: net.ParseIP("2408:8207::1"), Port: 4121}},
		{"signal-proxy", nil},
	} {
		assertScope(tc.name, tc.asker,
			[]a2al.NodeID{idPublic, idRFC1918, idULA},
			[]a2al.NodeID{idLoopback, idLinkLocal, idDiscard, idEmpty},
		)
	}

	// Loopback asker: loopback allowed, fe80:: / discard / empty excluded.
	assertScope("loopback", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4121},
		[]a2al.NodeID{idPublic, idRFC1918, idULA, idLoopback},
		[]a2al.NodeID{idLinkLocal, idDiscard, idEmpty},
	)

	// Link-local asker: fe80:: allowed, loopback / discard / empty excluded.
	assertScope("link-local", &net.UDPAddr{IP: net.ParseIP("fe80::2"), Port: 4121},
		[]a2al.NodeID{idPublic, idRFC1918, idULA, idLinkLocal},
		[]a2al.NodeID{idLoopback, idDiscard, idEmpty},
	)
}
