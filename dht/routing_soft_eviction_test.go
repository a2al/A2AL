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

func makeBucketPeer(self a2al.NodeID, msbXor byte, tag byte) (a2al.NodeID, protocol.NodeInfo) {
	id := self
	id[0] ^= msbXor
	id[31] ^= tag
	ni := protocol.NodeInfo{
		NodeID: append([]byte(nil), id[:]...),
		IP:     net.IPv4(198, 51, 100, tag).To4(),
		Port:   4121,
	}
	return id, ni
}

func markPeerBad(n *Node, id a2al.NodeID, port int) {
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: port}
	for i := 0; i < badHealthThreshold; i++ {
		n.recordFailure(id, addr)
	}
}

func markPeerGood(n *Node, id a2al.NodeID, port int) {
	addr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: port}
	n.recordSuccess(id, addr, 10*time.Millisecond)
}

func TestTabAdd_FullBucketEvictionPriority(t *testing.T) {
	n := newHealthTestNode(t)
	now := time.Now()
	verified := routing.EntryMeta{VerifiedAt: now}
	hearsay := routing.EntryMeta{} // VerifiedAt zero

	// Fill bucket (MSB ^ 0x80) to K=16:
	//   slot 0 (LRU): live verified direct node
	//   slot 1: verified node that later becomes PeerHealthBad
	//   slot 2: verified punched node
	//   slot 3: unverified hearsay node
	//   slots 4..15: verified direct nodes
	liveLRU, niLiveLRU := makeBucketPeer(n.nid, 0x80, 1)
	badID, niBad := makeBucketPeer(n.nid, 0x80, 2)
	punchedID, niPunched := makeBucketPeer(n.nid, 0x80, 3)
	unvID, niUnv := makeBucketPeer(n.nid, 0x80, 4)

	n.tabAdd(niLiveLRU, verified, nil)
	n.tabAdd(niBad, verified, nil)
	n.tabAddPunched(niPunched, verified)
	n.tabAdd(niUnv, hearsay, nil)
	for i := byte(5); i <= routing.K; i++ {
		_, ni := makeBucketPeer(n.nid, 0x80, i)
		n.tabAdd(ni, verified, nil)
	}
	markPeerBad(n, badID, 5002)

	// Re-hearsay on unvID must NOT push unvID ahead of verified entries or prevent eviction.
	n.tabAdd(niUnv, hearsay, nil)

	// 1) First verified newcomer must evict unvID (unverified hearsay), preserving liveLRU, badID, punchedID.
	new1, niNew1 := makeBucketPeer(n.nid, 0x80, 101)
	n.tabAdd(niNew1, verified, nil)
	n.tabMu.RLock()
	hasNew1 := n.table.Contains(new1)
	hasUnv := n.table.Contains(unvID)
	hasBad := n.table.Contains(badID)
	hasPunched := n.table.Contains(punchedID)
	hasLiveLRU := n.table.Contains(liveLRU)
	n.tabMu.RUnlock()
	if !hasNew1 || hasUnv || !hasBad || !hasPunched || !hasLiveLRU {
		t.Fatalf("step 1 want new1=true unv=false bad=true punched=true liveLRU=true; got %v %v %v %v %v",
			hasNew1, hasUnv, hasBad, hasPunched, hasLiveLRU)
	}

	// 2) Second verified newcomer (no unverified left) must evict badID before punchedID and liveLRU.
	new2, niNew2 := makeBucketPeer(n.nid, 0x80, 102)
	n.tabAdd(niNew2, verified, nil)
	n.tabMu.RLock()
	hasNew2 := n.table.Contains(new2)
	hasBad = n.table.Contains(badID)
	hasPunched = n.table.Contains(punchedID)
	hasLiveLRU = n.table.Contains(liveLRU)
	n.tabMu.RUnlock()
	if !hasNew2 || hasBad || !hasPunched || !hasLiveLRU {
		t.Fatalf("step 2 want new2=true bad=false punched=true liveLRU=true; got %v %v %v %v",
			hasNew2, hasBad, hasPunched, hasLiveLRU)
	}

	// 3) Third verified newcomer (no unverified, no Bad) must evict punchedID before liveLRU.
	new3, niNew3 := makeBucketPeer(n.nid, 0x80, 103)
	n.tabAdd(niNew3, verified, nil)
	n.tabMu.RLock()
	hasNew3 := n.table.Contains(new3)
	hasPunched = n.table.Contains(punchedID)
	hasLiveLRU = n.table.Contains(liveLRU)
	n.tabMu.RUnlock()
	if !hasNew3 || hasPunched || !hasLiveLRU {
		t.Fatalf("step 3 want new3=true punched=false liveLRU=true; got %v %v %v",
			hasNew3, hasPunched, hasLiveLRU)
	}
}

func TestTabNearestHealthy_UnblockedByOver64BadPeers(t *testing.T) {
	n := newHealthTestNode(t)
	target := n.nid
	now := time.Now()
	verified := routing.EntryMeta{VerifiedAt: now}

	// Insert 70 Bad peers across close buckets (MSB xor 0x01..0x05 → closer to target than 0x80).
	badCount := 0
	for b := byte(1); b <= 5 && badCount < 70; b++ {
		for slot := byte(1); slot <= routing.K && badCount < 70; slot++ {
			id := target
			id[0] ^= b
			id[31] ^= slot
			ni := protocol.NodeInfo{NodeID: append([]byte(nil), id[:]...), IP: net.IPv4(198, 51, 100, slot).To4(), Port: 4121}
			n.tabAdd(ni, verified, nil)
			markPeerBad(n, id, 6000+badCount)
			badCount++
		}
	}

	// Insert 5 Good peers farther from target (MSB xor 0x80).
	goodIDs := make(map[a2al.NodeID]bool)
	for i := byte(1); i <= 5; i++ {
		id, ni := makeBucketPeer(target, 0x80, i)
		n.tabAdd(ni, verified, nil)
		markPeerGood(n, id, 7000+int(i))
		goodIDs[id] = true
	}

	// 1) With 5 Good + 70 Bad: all 5 Good peers MUST appear first, followed by 11 Bad peers (soft tail).
	res := n.tabNearestHealthy(target, routing.K)
	if len(res) != routing.K {
		t.Fatalf("want %d peers, got %d", routing.K, len(res))
	}
	for i := 0; i < 5; i++ {
		var id a2al.NodeID
		copy(id[:], res[i].NodeID)
		if !goodIDs[id] {
			t.Fatalf("slot %d should be Good peer, got %x", i, id[:4])
		}
	}
	for i := 5; i < routing.K; i++ {
		var id a2al.NodeID
		copy(id[:], res[i].NodeID)
		if n.PeerHealthOf(id) != PeerHealthBad {
			t.Fatalf("slot %d should softly trail with Bad peer, got health=%v", i, n.PeerHealthOf(id))
		}
	}

	// 2) Add 11 more Good peers (total 16 Good) → Good peers completely squeeze out all Bad peers.
	for i := byte(6); i <= routing.K; i++ {
		id, ni := makeBucketPeer(target, 0x80, i)
		n.tabAdd(ni, verified, nil)
		markPeerGood(n, id, 7000+int(i))
		goodIDs[id] = true
	}
	res = n.tabNearestHealthy(target, routing.K)
	if len(res) != routing.K {
		t.Fatalf("want %d peers, got %d", routing.K, len(res))
	}
	for i, ni := range res {
		var id a2al.NodeID
		copy(id[:], ni.NodeID)
		if !goodIDs[id] {
			t.Fatalf("slot %d should be Good peer when 16 Good exist, got %x", i, id[:4])
		}
	}
}

func TestTabNearestSeed_UnblockedByOver64BadPeersAndKeepsBadTrack(t *testing.T) {
	n := newHealthTestNode(t)
	target := n.nid
	now := time.Now()
	verified := routing.EntryMeta{VerifiedAt: now}

	// 70 XOR-close Bad peers.
	badCount := 0
	for b := byte(1); b <= 5 && badCount < 70; b++ {
		for slot := byte(1); slot <= routing.K && badCount < 70; slot++ {
			id := target
			id[0] ^= b
			id[31] ^= slot
			ni := protocol.NodeInfo{NodeID: append([]byte(nil), id[:]...), IP: net.IPv4(198, 51, 100, slot).To4(), Port: 4121}
			n.tabAdd(ni, verified, nil)
			markPeerBad(n, id, 8000+badCount)
			badCount++
		}
	}

	// 6 farther Good peers.
	for i := byte(1); i <= 6; i++ {
		id, ni := makeBucketPeer(target, 0x80, i)
		n.tabAdd(ni, verified, nil)
		markPeerGood(n, id, 9000+int(i))
	}

	seeds := n.tabNearestSeed(target, routing.K)
	var nGood, nBad int
	for _, ni := range seeds {
		var id a2al.NodeID
		copy(id[:], ni.NodeID)
		switch n.PeerHealthOf(id) {
		case PeerHealthGood:
			nGood++
		case PeerHealthBad:
			nBad++
		}
	}
	if nGood != 6 || nBad != routing.K {
		t.Fatalf("tabNearestSeed: got good=%d bad=%d, want good=6 bad=%d", nGood, nBad, routing.K)
	}
}
