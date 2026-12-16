// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"bytes"
	"math"
	"net/netip"
	"sort"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/routing"
)

// Display network-size estimation parameters (Tail-Bucket Poisson MLE).
//
// All tuning constants live here so future adjustments only require editing
// this block. This estimator is strictly read-only display telemetry for
// /debug/stats and MUST NOT feed back into control-plane decisions (such as
// auxiliary fallback retirement, which uses EstimatedNetworkSizeFiltered(30m)).
const (
	// netSizeWindow is the rolling time window for both directly-verified
	// contacts (seenPeers / VerifiedAt) and unverified hearsay freshness
	// (AddedAt).
	netSizeWindow = 24 * time.Hour

	// netSizeMinTailCount is the minimum unweighted cumulative sample count in
	// [0, 2^-b*) before extrapolating with 2^b*. Using K/2 (= 8) absorbs single
	// deep-bucket outliers while stopping above K=16 full-bucket saturation.
	netSizeMinTailCount = routing.K / 2

	// netSizeMaxHearsayPerSource caps how many unverified hearsay entries any
	// single LearnedFrom peer may contribute during the high-to-low tail scan.
	// Strictly smaller than netSizeMinTailCount so no single dishonest peer can
	// unilaterally satisfy minCum in an artificially deep bucket.
	netSizeMaxHearsayPerSource = 4

	// netSizeHearsayWeight calibrates unverified hearsay samples against 24h
	// directly-verified samples when converting the chosen tail bucket b* into
	// a display scale estimate:
	//
	//   est = max(round((C_ver + netSizeHearsayWeight * C_hearsay) * 2^b*), reach_24h)
	//
	// Default 1.0 is the pure uncalibrated Tail-Bucket Poisson MLE.
	// Public/bootstrap nodes have C_hearsay ≈ 0 in their inner tail and are
	// unaffected when this constant is tuned; NAT/mobile nodes scale linearly
	// on their hearsay share without shifting b* (which is always determined by
	// the unweighted count C_ver + C_hearsay >= netSizeMinTailCount).
	netSizeHearsayWeight = 1.0
)

// seenPeersSince returns all unique verified NodeIDs recorded in seenPeers
// whose last_seen timestamp is at or after cutoff.
func (n *Node) seenPeersSince(cutoff time.Time) []a2al.NodeID {
	var out []a2al.NodeID
	n.seenPeers.Range(func(k, v any) bool {
		t := v.(time.Time)
		if !t.Before(cutoff) {
			out = append(out, k.(a2al.NodeID))
		}
		return true
	})
	return out
}

// EstimateDisplayNetworkSize returns the read-only display estimate of 24h
// network scale using Tail-Bucket Poisson MLE over seenPeers(24h) union
// cleaned main routing buckets.
//
// Unlike EstimatedNetworkSizeFiltered (which measures instantaneous/30m
// directly-verified routing backbone density for auxiliary retirement), this
// method includes cleaned hearsay samples so NAT/mobile nodes still get an
// order-of-magnitude view of the wider network without any extra RPCs or wire
// protocol changes.
func (n *Node) EstimateDisplayNetworkSize() int {
	now := time.Now()
	cutoff := now.Add(-netSizeWindow)
	n.tabMu.RLock()
	samples := n.table.NetSizeSamples()
	n.tabMu.RUnlock()
	seen24h := n.seenPeersSince(cutoff)
	return estimateNetworkSize24h(n.nid, samples, seen24h, now, netSizeHearsayWeight)
}

type hearsayCandidate struct {
	nid         a2al.NodeID
	bucket      int
	learnedFrom a2al.NodeID
}

// estimateNetworkSize24h is the pure, side-effect-free Tail-Bucket Poisson MLE
// implementation tested directly by unit tests.
func estimateNetworkSize24h(
	self a2al.NodeID,
	samples []routing.NetSizeSample,
	seen24h []a2al.NodeID,
	now time.Time,
	hearsayWeight float64,
) int {
	if hearsayWeight < 0 || math.IsNaN(hearsayWeight) || math.IsInf(hearsayWeight, 0) {
		hearsayWeight = 1.0
	}
	cutoff := now.Add(-netSizeWindow)

	// 1. Collect all 24h directly-verified unique NodeIDs (seenPeers ∪ table).
	// Dual-stack or repeated entries with the same NodeID collapse to 1 point.
	verifiedSet := make(map[a2al.NodeID]struct{}, len(seen24h))
	for _, nid := range seen24h {
		if nid == self {
			continue
		}
		verifiedSet[nid] = struct{}{}
	}
	for _, s := range samples {
		if s.NodeID == self || s.VerifiedAt.IsZero() || s.VerifiedAt.Before(cutoff) {
			continue
		}
		verifiedSet[s.NodeID] = struct{}{}
	}

	var verByBucket [256]int
	for nid := range verifiedSet {
		bi := routing.BucketIndex(self, nid)
		if bi >= 0 && bi < len(verByBucket) {
			verByBucket[bi]++
		}
	}

	// 2. Collect clean unverified hearsay candidates from main buckets:
	//   - Exclude NodeIDs already counted as verified (verified takes precedence).
	//   - Exclude zero LearnedFrom (cold-start seeds / peers.cache, not FindNode).
	//   - Exclude stale hearsay older than netSizeWindow (AddedAt < cutoff).
	//   - Exclude unroutable / loopback / link-local / multicast IPs.
	//   - Unbiased per-IP dedup: keep lexicographically smallest NodeID per
	//     normalized IP (uncorrelated with XOR distance to self).
	var zeroID a2al.NodeID
	seenUnvID := make(map[a2al.NodeID]struct{})
	byIP := make(map[netip.Addr]hearsayCandidate)
	for _, s := range samples {
		if s.NodeID == self || !s.VerifiedAt.IsZero() {
			continue
		}
		if _, ok := verifiedSet[s.NodeID]; ok {
			continue
		}
		if _, dup := seenUnvID[s.NodeID]; dup {
			continue
		}
		seenUnvID[s.NodeID] = struct{}{}

		if s.LearnedFrom == zeroID {
			continue
		}
		if s.AddedAt.IsZero() || s.AddedAt.Before(cutoff) {
			continue
		}
		ip, ok := usableHearsayIP(s.IP)
		if !ok {
			continue
		}
		bi := routing.BucketIndex(self, s.NodeID)
		if bi < 0 || bi >= 256 {
			continue
		}
		cand := hearsayCandidate{
			nid:         s.NodeID,
			bucket:      bi,
			learnedFrom: s.LearnedFrom,
		}
		if prev, exists := byIP[ip]; !exists || bytes.Compare(cand.nid[:], prev.nid[:]) < 0 {
			byIP[ip] = cand
		}
	}

	var hearsayByBucket [256][]hearsayCandidate
	for _, cand := range byIP {
		hearsayByBucket[cand.bucket] = append(hearsayByBucket[cand.bucket], cand)
	}
	for b := range hearsayByBucket {
		if len(hearsayByBucket[b]) > 1 {
			sort.Slice(hearsayByBucket[b], func(i, j int) bool {
				return bytes.Compare(hearsayByBucket[b][i].nid[:], hearsayByBucket[b][j].nid[:]) < 0
			})
		}
	}

	// 3. High-to-low bucket scan: determine tail bucket b* using unweighted
	// counts only, enforcing the per-source hearsay cap (< minCum).
	var cumVer, cumHearsay int
	sourceCount := make(map[a2al.NodeID]int)
	bStar := -1
	for b := 255; b >= 0; b-- {
		cumVer += verByBucket[b]
		for _, cand := range hearsayByBucket[b] {
			if sourceCount[cand.learnedFrom] >= netSizeMaxHearsayPerSource {
				continue
			}
			sourceCount[cand.learnedFrom]++
			cumHearsay++
		}
		if cumVer+cumHearsay >= netSizeMinTailCount {
			bStar = b
			break
		}
	}

	floorCount := len(verifiedSet)
	if bStar < 0 {
		total := cumVer + cumHearsay
		if total < floorCount {
			return floorCount
		}
		return total
	}

	weighted := float64(cumVer) + hearsayWeight*float64(cumHearsay)
	estF := math.Round(weighted * math.Exp2(float64(bStar)))
	const maxSafeEst = float64(math.MaxInt / 2)
	var est int
	if estF >= maxSafeEst {
		est = math.MaxInt / 2
	} else {
		est = int(estF)
	}
	if est < floorCount {
		est = floorCount
	}
	return est
}

// usableHearsayIP validates and normalizes raw IP bytes for unverified hearsay
// deduplication, rejecting unspecified, loopback, link-local, and multicast IPs.
func usableHearsayIP(raw []byte) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() {
		return netip.Addr{}, false
	}
	return addr, true
}
