// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"math/bits"
	"net"
	"net/netip"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
)

// Introducer packing weights (units: effective bits of log2 XOR closeness).
//
// Scale reference: in any Kademlia ring, the K=16 closest peers around a target
// span ~log2(16) = 4.0 bits of closeness regardless of total network size.
const (
	// introAskerWeight rewards candidates closer to the asker itself so spare
	// response capacity passively enriches the asker's sparse deep K-buckets
	// without starving convergence toward the primary lookup target.
	introAskerWeight = 0.25

	// introVerifiedBonusMax is the peak bonus for a freshly direct-verified peer
	// (inbound remember or outbound recordSuccess), decaying smoothly with
	// time constant introVerifiedTau (no 30m hard cliff).
	introVerifiedBonusMax = 3.0
	introVerifiedTau      = verifiedFreshWindow // 30m

	// introGoodBonus is added on top of VerifiedAt freshness when outbound RPC
	// health is currently PeerHealthGood.
	introGoodBonus = 1.5

	// introBadPenalty demotes peers confirmed unreachable on UDP (with no fresh
	// inbound suppression) behind untried peers in the same neighborhood while
	// keeping them available as a last-resort tail in sparse networks.
	introBadPenalty = 2.0

	// introSameSocketPenalty strongly resists emitting duplicate NodeIDs sharing
	// the exact same dial IP:Port (typically stale container restarts on one port),
	// letting the freshest / most relevant instance represent that socket.
	introSameSocketPenalty = 12.0

	// introSameIPPenalty applies linear diversity resistance across distinct
	// ports on the same IP, allowing several legitimate CGNAT / multi-container
	// neighbors while preventing one multi-port IP from monopolizing all K seats.
	introSameIPPenalty = 1.0

	// introJitterAmp is the half-width of deterministic keyed tie-breaking jitter
	// hash(nodeID, target) in [-introJitterAmp, +introJitterAmp] bits.
	introJitterAmp = 0.35
)

type introSocketKey struct {
	ip   netip.Addr
	port uint16
}

type introCandidate struct {
	ni         protocol.NodeInfo
	id         a2al.NodeID
	staticBase float64
	ip         netip.Addr
	port       uint16
	hasIP      bool
	hasSocket  bool
	picked     bool
}

// selectIntroNodes selects and adapts up to k peers from the local routing table
// to introduce to an asker querying for target (used by onFindNode, onFindValue,
// and HandleReadRequest).
//
// Results are ordered from highest to lowest effective score so subsequent
// wire-size tail trimming (maxResponsePayload = 1050 B) drops lowest-value
// candidates first.
func (n *Node) selectIntroNodes(target, askerID a2al.NodeID, askerAddr net.Addr, k int) []protocol.NodeInfo {
	if k <= 0 {
		return nil
	}

	n.tabMu.RLock()
	samples := n.table.IntroSamples()
	n.tabMu.RUnlock()
	if len(samples) == 0 {
		return nil
	}

	askerUDP, hasAskerUDP := askerAddr.(*net.UDPAddr)
	askerIsV4 := hasAskerUDP && askerUDP != nil && askerUDP.IP.To4() != nil
	hasAskerID := askerID != (a2al.NodeID{})
	now := time.Now()

	cands := make([]introCandidate, 0, len(samples))
	for _, s := range samples {
		var id a2al.NodeID
		if len(s.Info.NodeID) != len(id) {
			continue
		}
		copy(id[:], s.Info.NodeID)
		if id == n.nid || (hasAskerID && id == askerID) {
			continue
		}

		ni := s.Info
		if hasAskerUDP && askerUDP != nil {
			ni = n.adaptNodeInfoForAsker(ni, id, askerIsV4)
		}

		var candUDP *net.UDPAddr
		if len(ni.IP) == 4 || len(ni.IP) == 16 {
			candUDP = &net.UDPAddr{IP: net.IP(ni.IP), Port: int(ni.Port)}
		}
		if !canIntroduceUDP(candUDP, askerAddr) {
			continue
		}

		topo := introClosenessBits(id, target)
		if hasAskerID {
			topo += introAskerWeight * introClosenessBits(id, askerID)
		}
		health := introHealthScore(n.PeerHealthOf(id), s.VerifiedAt, now)
		jitter := introKeyedJitter(id, target)

		var (
			ipAddr    netip.Addr
			hasIP     bool
			hasSocket bool
		)
		if rawIP, ok := netip.AddrFromSlice(ni.IP); ok {
			ipAddr = rawIP.Unmap()
			hasIP = ipAddr.IsValid()
			hasSocket = hasIP && ni.Port != 0
		}

		cands = append(cands, introCandidate{
			ni:         ni,
			id:         id,
			staticBase: topo + health + jitter,
			ip:         ipAddr,
			port:       ni.Port,
			hasIP:      hasIP,
			hasSocket:  hasSocket,
		})
	}

	if len(cands) == 0 {
		return nil
	}
	limit := min(k, len(cands))
	out := make([]protocol.NodeInfo, 0, limit)
	usedSocket := make(map[introSocketKey]int, limit)
	usedIP := make(map[netip.Addr]int, limit)

	for step := 0; step < limit; step++ {
		bestIdx := -1
		bestScore := math.Inf(-1)

		for i := range cands {
			c := &cands[i]
			if c.picked {
				continue
			}
			score := c.staticBase
			if c.hasIP {
				mSock := 0
				if c.hasSocket {
					mSock = usedSocket[introSocketKey{ip: c.ip, port: c.port}]
				}
				cOtherPort := usedIP[c.ip] - mSock
				if cOtherPort < 0 {
					cOtherPort = 0
				}
				score -= introSameSocketPenalty*float64(mSock) + introSameIPPenalty*float64(cOtherPort)
			}
			if bestIdx < 0 || score > bestScore ||
				(score == bestScore && routing.LessXORDistance(c.id, cands[bestIdx].id, target)) {
				bestIdx = i
				bestScore = score
			}
		}
		if bestIdx < 0 {
			break
		}
		chosen := &cands[bestIdx]
		chosen.picked = true
		if chosen.hasIP {
			usedIP[chosen.ip]++
			if chosen.hasSocket {
				usedSocket[introSocketKey{ip: chosen.ip, port: chosen.port}]++
			}
		}
		out = append(out, chosen.ni)
	}

	return out
}

// introHealthScore computes the continuous liveness adjustment in bits.
func introHealthScore(state PeerHealthState, verifiedAt, now time.Time) float64 {
	if state == PeerHealthBad {
		return -introBadPenalty
	}
	score := 0.0
	if !verifiedAt.IsZero() {
		age := now.Sub(verifiedAt)
		if age < 0 {
			age = 0
		}
		score += introVerifiedBonusMax * math.Exp(-float64(age)/float64(introVerifiedTau))
	}
	if state == PeerHealthGood {
		score += introGoodBonus
	}
	return score
}

// introClosenessBits returns a smooth bit-depth closeness in [0, 256] from
// XOR(a, b): integer leading zero bits (CPL) plus a 16-bit linear fraction from
// the sub-bucket mantissa (monotone to 16 bits past the leading differing bit;
// sub-mantissa ties fall back to full-width LessXORDistance).
func introClosenessBits(a, b a2al.NodeID) float64 {
	for byteIdx := 0; byteIdx < len(a); byteIdx++ {
		diff := a[byteIdx] ^ b[byteIdx]
		if diff == 0 {
			continue
		}
		lead := bits.LeadingZeros8(diff)
		cpl := byteIdx*8 + lead

		var b1, b2 byte
		if byteIdx+1 < len(a) {
			b1 = a[byteIdx+1] ^ b[byteIdx+1]
		}
		if byteIdx+2 < len(a) {
			b2 = a[byteIdx+2] ^ b[byteIdx+2]
		}
		w := uint32(diff)<<16 | uint32(b1)<<8 | uint32(b2)
		remBits := uint(23 - lead) // 16..23 bits follow the first '1' bit
		mant := (w >> (remBits - 16)) & 0xFFFF
		return float64(cpl) + float64(65535-mant)/65536.0
	}
	return 256.0
}

// introKeyedJitter produces deterministic pseudo-random tie-breaking noise in
// [-introJitterAmp, +introJitterAmp] bits keyed on (id, target).
func introKeyedJitter(id, target a2al.NodeID) float64 {
	var buf [64]byte
	copy(buf[:32], id[:])
	copy(buf[32:], target[:])
	sum := sha256.Sum256(buf[:])
	u := binary.LittleEndian.Uint64(sum[:8])
	unit := float64(u>>11) * (1.0 / (1 << 53)) // [0.0, 1.0)
	return (unit*2.0 - 1.0) * introJitterAmp
}
