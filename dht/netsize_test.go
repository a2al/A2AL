// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
)

// makeNodeIDInBucket constructs a deterministic NodeID at exact BucketIndex b
// relative to self (all zeros self => bit (255-b) set, higher bits zero).
func makeNodeIDInBucket(self a2al.NodeID, b int, seq uint32) a2al.NodeID {
	var dist a2al.NodeID
	byteIdx := b / 8
	bitInByte := uint(7 - (b % 8))
	dist[byteIdx] = 1 << bitInByte
	// Mix deterministic lower-order bits below the leading 1 bit without
	// affecting the leading zero bit count.
	h := sha256.Sum256([]byte{byte(b), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq)})
	if bitInByte > 0 {
		mask := byte((1 << bitInByte) - 1)
		dist[byteIdx] |= h[byteIdx] & mask
	}
	for i := byteIdx + 1; i < len(dist); i++ {
		dist[i] = h[i]
	}
	var nid a2al.NodeID
	for i := range nid {
		nid[i] = self[i] ^ dist[i]
	}
	return nid
}

func makeSourceID(tag byte) a2al.NodeID {
	var id a2al.NodeID
	id[0] = 0x55
	id[31] = tag
	return id
}

func ipv4Bytes(a, b, c, d byte) []byte { return []byte{a, b, c, d} }

func TestEstimateNetworkSize24h_SmallNetworkNoExtrapolation(t *testing.T) {
	var self a2al.NodeID
	now := time.Now()
	var seen []a2al.NodeID
	for i := uint32(0); i < 5; i++ {
		seen = append(seen, makeNodeIDInBucket(self, 10, i))
	}
	got := estimateNetworkSize24h(self, nil, seen, now, 1.0)
	if got != 5 {
		t.Fatalf("small network (<8 nodes) got %d, want 5 (no wild extrapolation)", got)
	}
}

func TestEstimateNetworkSize24h_RealNATProfileAndWeightScaling(t *testing.T) {
	// Mirrors live_routing.json after cleaning:
	//   b=10: 1 verified (Tailscale outlier — must NOT explode to 2048)
	//   b=6 : 1 hearsay
	//   b=5 : 2 hearsay
	//   b=4 : 9 hearsay (from 3 distinct honest sources, <=4 each)
	// => b* = 4, C_ver = 1, C_hearsay = 12.
	var self a2al.NodeID
	now := time.Now()
	sources := []a2al.NodeID{makeSourceID(1), makeSourceID(2), makeSourceID(3)}

	var samples []routing.NetSizeSample
	samples = append(samples, routing.NetSizeSample{
		Bucket:     10,
		NodeID:     makeNodeIDInBucket(self, 10, 1),
		IP:         net.ParseIP("fd7a:115c:a1e0::e931:bc12").To16(),
		VerifiedAt: now.Add(-time.Minute),
		AddedAt:    now.Add(-time.Hour),
	})

	addHearsay := func(b int, count int, ipBase byte, srcOffset int) {
		for i := 0; i < count; i++ {
			samples = append(samples, routing.NetSizeSample{
				Bucket:      b,
				NodeID:      makeNodeIDInBucket(self, b, uint32(ipBase)*100+uint32(i)),
				IP:          ipv4Bytes(198, 51, ipBase, byte(i+1)),
				LearnedFrom: sources[(srcOffset+i)%len(sources)],
				AddedAt:     now.Add(-2 * time.Hour),
			})
		}
	}
	addHearsay(6, 1, 6, 0)
	addHearsay(5, 2, 5, 1)
	addHearsay(4, 9, 4, 0)

	// Pure uncalibrated (w = 1.0): (1 + 1.0*12) * 2^4 = 208.
	if got := estimateNetworkSize24h(self, samples, nil, now, 1.0); got != 208 {
		t.Fatalf("w=1.0 got %d, want 208", got)
	}
	// Calibrated (w = 2.0): b* stays 4 (unweighted), (1 + 2.0*12) * 2^4 = 400.
	if got := estimateNetworkSize24h(self, samples, nil, now, 2.0); got != 400 {
		t.Fatalf("w=2.0 got %d, want 400", got)
	}
}

func TestEstimateNetworkSize24h_UnverifiedIPFloodDedup(t *testing.T) {
	var self a2al.NodeID
	now := time.Now()
	sources := []a2al.NodeID{makeSourceID(1), makeSourceID(2), makeSourceID(3), makeSourceID(4)}

	var samples []routing.NetSizeSample
	// 34 unverified ghost rows on 94.74.88.1 (including IPv4-mapped IPv6 form)
	// spread across buckets 5..10 — must collapse to 1 single entry.
	for i := 0; i < 34; i++ {
		ip := ipv4Bytes(94, 74, 88, 1)
		if i%2 == 1 {
			ip = net.ParseIP("::ffff:94.74.88.1").To16()
		}
		samples = append(samples, routing.NetSizeSample{
			Bucket:      5 + (i % 6),
			NodeID:      makeNodeIDInBucket(self, 5+(i%6), uint32(i+1)),
			IP:          ip,
			LearnedFrom: sources[i%len(sources)],
			AddedAt:     now.Add(-time.Hour),
		})
	}
	// 8 real verified nodes in bucket 1 (true small-ish population).
	var seen []a2al.NodeID
	for i := uint32(0); i < 8; i++ {
		seen = append(seen, makeNodeIDInBucket(self, 1, i+1))
	}

	got := estimateNetworkSize24h(self, samples, seen, now, 1.0)
	// Only 1 ghost survives IP dedup, so b* cannot be >=5; b* drops to 1 with cum = 1 + 8 = 9 => 18.
	if got != 18 {
		t.Fatalf("IP flood dedup got %d, want 18 (34 same-IP ghosts must collapse to 1)", got)
	}
}

func TestEstimateNetworkSize24h_SingleDishonestSourceCapped(t *testing.T) {
	var self a2al.NodeID
	now := time.Now()
	evil := makeSourceID(99)

	var samples []routing.NetSizeSample
	// One dishonest peer injects 20 fake random-IP nodes into bucket 20.
	// Per-source cap (= 4 < minCum = 8) must prevent b* = 20 (which would explode to ~20M).
	for i := 0; i < 20; i++ {
		samples = append(samples, routing.NetSizeSample{
			Bucket:      20,
			NodeID:      makeNodeIDInBucket(self, 20, uint32(i+1)),
			IP:          ipv4Bytes(203, 0, 113, byte(i+1)),
			LearnedFrom: evil,
			AddedAt:     now.Add(-10 * time.Minute),
		})
	}
	// Honest verified baseline: 8 nodes in bucket 3 => b* = 3 with cum = 4 (evil cap) + 8 = 12 => 96.
	var seen []a2al.NodeID
	for i := uint32(0); i < 8; i++ {
		seen = append(seen, makeNodeIDInBucket(self, 3, i+1))
	}

	got := estimateNetworkSize24h(self, samples, seen, now, 1.0)
	if got != 96 {
		t.Fatalf("dishonest source cap got %d, want 96 (must not trigger b*=20)", got)
	}
}

func TestEstimateNetworkSize24h_ExcludesSeedsStaleAndLocalIPs(t *testing.T) {
	var self a2al.NodeID
	now := time.Now()
	src1, src2 := makeSourceID(1), makeSourceID(2)

	var samples []routing.NetSizeSample
	// 1) Zero LearnedFrom + unverified = seed/cache => excluded.
	for i := 0; i < 10; i++ {
		samples = append(samples, routing.NetSizeSample{
			Bucket:  12,
			NodeID:  makeNodeIDInBucket(self, 12, uint32(i+1)),
			IP:      ipv4Bytes(198, 51, 100, byte(i+1)),
			AddedAt: now.Add(-time.Hour),
		})
	}
	// 2) Stale unverified (AddedAt > 24h) => excluded.
	for i := 0; i < 10; i++ {
		samples = append(samples, routing.NetSizeSample{
			Bucket:      11,
			NodeID:      makeNodeIDInBucket(self, 11, uint32(i+1)),
			IP:          ipv4Bytes(198, 51, 101, byte(i+1)),
			LearnedFrom: src1,
			AddedAt:     now.Add(-25 * time.Hour),
		})
	}
	// 3) Unusable local/link-local/unspecified/multicast IPs => excluded.
	badIPs := [][]byte{
		net.ParseIP("127.0.0.1").To4(),
		net.ParseIP("::1").To16(),
		net.ParseIP("fe80::1").To16(),
		net.ParseIP("169.254.1.2").To4(),
		net.ParseIP("0.0.0.0").To4(),
		net.ParseIP("224.0.0.1").To4(),
	}
	for i, ip := range badIPs {
		samples = append(samples, routing.NetSizeSample{
			Bucket:      10,
			NodeID:      makeNodeIDInBucket(self, 10, uint32(i+1)),
			IP:          ip,
			LearnedFrom: src2,
			AddedAt:     now.Add(-time.Hour),
		})
	}
	// 4) Stale verified entry (VerifiedAt > 24h) => excluded from both C_ver and C_hearsay.
	for i := 0; i < 10; i++ {
		samples = append(samples, routing.NetSizeSample{
			Bucket:     9,
			NodeID:     makeNodeIDInBucket(self, 9, uint32(i+1)),
			IP:         ipv4Bytes(198, 51, 102, byte(i+1)),
			VerifiedAt: now.Add(-48 * time.Hour),
			AddedAt:    now.Add(-48 * time.Hour),
		})
	}

	got := estimateNetworkSize24h(self, samples, nil, now, 1.0)
	if got != 0 {
		t.Fatalf("expected 0 when all entries are seeds/stale/local, got %d", got)
	}
}

func TestEstimateNetworkSize24h_DualStackAndSeenPeersBucketing(t *testing.T) {
	var self a2al.NodeID
	now := time.Now()
	src := makeSourceID(1)

	// Put 8 verified peers in bucket 5 via seen24h (NOT in routing table),
	// AND duplicate 2 of them inside samples (one as unverified hearsay, one as verified).
	// Each NodeID must be counted once in C_ver (total 8 in b=5 => 8 * 32 = 256).
	var seen []a2al.NodeID
	var samples []routing.NetSizeSample
	for i := uint32(0); i < 8; i++ {
		nid := makeNodeIDInBucket(self, 5, i+1)
		seen = append(seen, nid)
		if i == 0 {
			samples = append(samples, routing.NetSizeSample{
				Bucket:      5,
				NodeID:      nid,
				IP:          ipv4Bytes(198, 51, 100, 1),
				LearnedFrom: src,
				AddedAt:     now.Add(-time.Minute),
			})
		}
		if i == 1 {
			samples = append(samples, routing.NetSizeSample{
				Bucket:     5,
				NodeID:     nid,
				IP:         net.ParseIP("2001:db8::2").To16(),
				VerifiedAt: now.Add(-time.Minute),
				AddedAt:    now.Add(-time.Minute),
			})
		}
	}

	// Even with w=2.0, duplicate NodeID #0 is already verified so C_hearsay=0 => 8 * 32 = 256.
	if got := estimateNetworkSize24h(self, samples, seen, now, 2.0); got != 256 {
		t.Fatalf("dual-stack/seen24h dedup got %d, want 256", got)
	}
}

func TestEstimateNetworkSize24h_PublicBootstrapInvariantToHearsayWeight(t *testing.T) {
	now := time.Now()

	// Simulate a bootstrap/public node with 470 uniformly hashed verified 24h peers.
	seen := make([]a2al.NodeID, 0, 470)
	for i := uint32(0); i < 470; i++ {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(i)+1)
		h := sha256.Sum256(buf[:])
		seen = append(seen, a2al.NodeID(h))
	}

	// Evaluate across 21 distinct self NodeIDs: every node must be strictly
	// invariant to hearsayWeight (C_hearsay == 0) and floored at 470, and the
	// median across coordinates must stay tight around 470.
	ests := make([]int, 0, 21)
	for s := byte(0); s < 21; s++ {
		self := a2al.NodeID(sha256.Sum256([]byte{'s', 'e', 'l', 'f', s}))
		estW1 := estimateNetworkSize24h(self, nil, seen, now, 1.0)
		estW2 := estimateNetworkSize24h(self, nil, seen, now, 2.0)
		if estW1 != estW2 {
			t.Fatalf("self=%d: public/bootstrap node must be invariant to hearsayWeight: w=1 -> %d, w=2 -> %d", s, estW1, estW2)
		}
		if estW1 < 470 {
			t.Fatalf("self=%d: estimate = %d, below hard floor 470", s, estW1)
		}
		ests = append(ests, estW1)
	}
	sort.Ints(ests)
	med := ests[len(ests)/2]
	if med < 470 || med > 620 {
		t.Fatalf("median 470-node public estimate across 21 self IDs = %d (all=%v), want within [470, 620]", med, ests)
	}
}

func TestDebugStatsData_SeparatesDisplayAndBackbone(t *testing.T) {
	n := newHealthTestNode(t)

	// Add 1 verified peer in b=10 and 12 clean hearsay peers in b=4..6 (3 sources).
	now := time.Now()
	verID := makeNodeIDInBucket(n.nid, 10, 1)
	n.tabMu.Lock()
	n.table.Add(protocol.NodeInfo{
		NodeID: verID[:],
		IP:     ipv4Bytes(198, 51, 100, 1),
		Port:   4121,
	}, routing.EntryMeta{VerifiedAt: now}, now)
	n.recordPeerSeen(verID)

	sources := []a2al.NodeID{makeSourceID(1), makeSourceID(2), makeSourceID(3)}
	for i := 0; i < 12; i++ {
		b := 4
		if i == 0 {
			b = 6
		} else if i <= 2 {
			b = 5
		}
		hid := makeNodeIDInBucket(n.nid, b, uint32(100+i))
		n.table.Add(protocol.NodeInfo{
			NodeID: hid[:],
			IP:     ipv4Bytes(203, 0, 113, byte(i+1)),
			Port:   4121,
		}, routing.EntryMeta{LearnedFrom: sources[i%len(sources)]}, now)
	}
	n.tabMu.Unlock()

	st := n.DebugStatsData()
	// Display estimate reflects Tail-MLE over verified + cleaned hearsay: (1+12)*16 = 208.
	if st.EstimatedNetworkSize != 208 {
		t.Fatalf("DebugStats.EstimatedNetworkSize = %d, want 208", st.EstimatedNetworkSize)
	}
	// Control-plane backbone estimate & confidence stay strictly on 30m verified buckets:
	// 1 verified bucket (b=10 => 2048, confidence = 1/5 = 0.2 — never inflated by hearsay).
	if st.EstimatedBackboneSize != 2048 {
		t.Fatalf("DebugStats.EstimatedBackboneSize = %d, want 2048", st.EstimatedBackboneSize)
	}
	if st.BackboneEstimateConfidence != 0.2 {
		t.Fatalf("DebugStats.BackboneEstimateConfidence = %v, want 0.2 (hearsay must not pollute confidence)", st.BackboneEstimateConfidence)
	}
}
