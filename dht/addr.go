// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"net"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

// peerAddrEphemeralTTL is the validity window for hole-punch derived addresses.
// After this period the ephemeral slot is treated as expired and ignored.
const peerAddrEphemeralTTL = 5 * time.Minute

// liveVerifiedFreshWindow is how long a freshly verified live address (written
// by a successful QUIC handshake or punch) takes priority over the peer's
// long-lived anchor (advertised endpoint).  Within this window "my observation"
// beats "their claim"; outside it the anchor is the safer choice.
const liveVerifiedFreshWindow = 5 * time.Minute

// addrRank orders address evidence strength. Higher rank must not be replaced by
// a lower rank in the Live slot; Anchor is a separate slot for self-/operator-
// declared endpoints and is never written from hearsay or ephemeral sources.
type addrRank uint8

const (
	rankHearsay  addrRank = 2
	rankVerified addrRank = 3
)

// discardPort is IANA Discard (TCP/UDP 9). Never a control-plane listen.
const discardPort = 9

func udpAddrOf(addr net.Addr) *net.UDPAddr {
	u, ok := addr.(*net.UDPAddr)
	if !ok || u == nil {
		return nil
	}
	return u
}

// isNeverDialableUDP reports addresses that must not be used as a control-plane
// dial target at any evidence rank (unspecified, multicast, port 0, discard).
func isNeverDialableUDP(addr net.Addr) bool {
	u := udpAddrOf(addr)
	if u == nil {
		return false
	}
	if u.Port == 0 || u.Port == discardPort {
		return true
	}
	ip := u.IP
	return ip == nil || ip.IsUnspecified() || ip.IsMulticast()
}

// isScopeLocalUDP reports loopback / link-local addresses. These are meaningful
// only as a path on this host (observed or operator-verified), never as hearsay
// about a remote DHT coordinate.
func isScopeLocalUDP(addr net.Addr) bool {
	u := udpAddrOf(addr)
	if u == nil || u.IP == nil {
		return false
	}
	return u.IP.IsLoopback() || u.IP.IsLinkLocalUnicast()
}

// isRoutableUDP reports UDP addresses valid as cross-host DHT coordinates
// (public WAN, RFC1918 private LAN, and IPv6 ULA such as Tailscale). It rejects
// never-dialable addresses (port 0, port 9 discard, unspecified, multicast) and
// scope-local addresses (loopback, fe80::).
func isRoutableUDP(addr net.Addr) bool {
	u := udpAddrOf(addr)
	if u == nil {
		return false
	}
	return !isNeverDialableUDP(u) && !isScopeLocalUDP(u)
}

// canIntroduceUDP reports whether cand may be included in a FIND_NODE /
// FIND_VALUE response sent to asker.
//
//   - Non-UDP askers (MemTransport in unit tests): only reject discard port 9
//     so synthetic 127.0.0.1:0 test contacts remain usable.
//   - UDP askers and signaling-proxy askers (asker == nil): never introduce
//     never-dialable coordinates; allow all routable coordinates (public,
//     RFC1918, IPv6 ULA); scope-match loopback → loopback and fe80:: → fe80::.
func canIntroduceUDP(cand *net.UDPAddr, asker net.Addr) bool {
	if asker != nil {
		if _, isUDP := asker.(*net.UDPAddr); !isUDP {
			return cand == nil || cand.Port != discardPort
		}
	}
	if cand == nil || isNeverDialableUDP(cand) {
		return false
	}
	if isRoutableUDP(cand) {
		return true
	}
	askerUDP := udpAddrOf(asker)
	if askerUDP == nil || askerUDP.IP == nil {
		return false
	}
	if cand.IP.IsLoopback() {
		return askerUDP.IP.IsLoopback()
	}
	if cand.IP.IsLinkLocalUnicast() {
		return askerUDP.IP.IsLinkLocalUnicast()
	}
	return false
}

// stableDialOK reports whether addr may be used for outbound control-plane dial
// given this family's stored evidence. Hearsay/declared scope-local is not a path.
func stableDialOK(addr *net.UDPAddr, fa *familyAddrs) bool {
	if addr == nil || isNeverDialableUDP(addr) {
		return false
	}
	if !isScopeLocalUDP(addr) {
		return true
	}
	return fa != nil && fa.live != nil && addrsEqual(fa.live, addr) && fa.liveRank >= rankVerified
}

// familyAddrs holds dial candidates for one IP family (v4 or v6).
//
// Anchor: long-lived advertised/infra address (endpoint quic://, DNS bootstrap).
// Live: operational address from RPC success or hearsay; rank-guarded writes.
// Ephemeral: short-lived ICE prflx (TTL-bounded); never overwrites Anchor/Live.
//
// Freshness: when live is written at rankVerified (e.g. from a successful QUIC
// handshake) liveAt is updated.  preferred() treats a fresh verified live as
// higher priority than anchor — "my recent observation" beats "their claim".
// Once liveVerifiedFreshWindow elapses the anchor is preferred again.
type familyAddrs struct {
	anchor      *net.UDPAddr
	live        *net.UDPAddr
	liveRank    addrRank
	liveAt      time.Time // last time live was written; zero if never
	ephemeral   *net.UDPAddr
	ephemeralAt time.Time
}

func (fa *familyAddrs) tryAnchor(addr *net.UDPAddr) bool {
	if !isRoutableUDP(addr) {
		return false
	}
	fa.anchor = cloneUDPAddr(addr)
	return true
}

func (fa *familyAddrs) tryLive(addr *net.UDPAddr, rank addrRank) bool {
	if addr == nil || rank < rankHearsay || isNeverDialableUDP(addr) {
		return false
	}
	if rank < rankVerified && !isRoutableUDP(addr) {
		return false
	}
	if fa.live != nil && rank < fa.liveRank {
		return false
	}
	fa.live = cloneUDPAddr(addr)
	fa.liveRank = rank
	fa.liveAt = time.Now()
	return true
}

func (fa *familyAddrs) tryEphemeral(addr *net.UDPAddr) {
	if addr == nil || isNeverDialableUDP(addr) {
		return
	}
	fa.ephemeral = cloneUDPAddr(addr)
	fa.ephemeralAt = time.Now()
}

// preferred returns the best dial address for this family.
//
// Priority order:
//  1. Fresh verified live  – a QUIC-handshake-confirmed address within
//     liveVerifiedFreshWindow; "my observation" beats the peer's published claim.
//  2. Anchor               – long-lived advertised endpoint; once live ages out
//     this is the stable fallback.
//  3. Stale live           – hearsay or expired-verified; still better than nothing.
//  4. Ephemeral            – hole-punch address within peerAddrEphemeralTTL.
func (fa *familyAddrs) preferred() *net.UDPAddr {
	if a := fa.preferredStable(); a != nil {
		return a
	}
	if fa.ephemeral != nil && time.Since(fa.ephemeralAt) < peerAddrEphemeralTTL &&
		!isNeverDialableUDP(fa.ephemeral) {
		return fa.ephemeral
	}
	return nil
}

// preferredStable is preferred() without the ephemeral slot. Control-plane
// Select (query/replication) must not treat ICE punch ports as a stable dial.
func (fa *familyAddrs) preferredStable() *net.UDPAddr {
	if fa.live != nil && fa.liveRank >= rankVerified && !fa.liveAt.IsZero() &&
		time.Since(fa.liveAt) < liveVerifiedFreshWindow && stableDialOK(fa.live, fa) {
		return fa.live
	}
	if fa.anchor != nil && stableDialOK(fa.anchor, fa) {
		return fa.anchor
	}
	if fa.live != nil && stableDialOK(fa.live, fa) {
		return fa.live
	}
	return nil
}

func (fa *familyAddrs) bestStable() *net.UDPAddr {
	if fa.anchor != nil {
		return fa.anchor
	}
	return fa.live
}

// hasSolidEvidence reports whether this family has a trustworthy outbound
// address that justifies preferring it over the other family:
//   - anchor: set from a signed endpoint record (peer declared reachability).
//   - fresh verified live: written by a successful QUIC handshake within
//     liveVerifiedFreshWindow ("my recent observation beats their claim").
//
// Hearsay live (rankHearsay, e.g. absorbed from a FIND_NODE response but never
// directly tested) is intentionally excluded to prevent cold-start churn.
func (fa *familyAddrs) hasSolidEvidence() bool {
	if isRoutableUDP(fa.anchor) {
		return true
	}
	return fa.live != nil && fa.liveRank >= rankVerified &&
		!fa.liveAt.IsZero() && time.Since(fa.liveAt) < liveVerifiedFreshWindow &&
		!isNeverDialableUDP(fa.live)
}

// peerAddrs holds per-family dial addresses for a remote peer.
type peerAddrs struct {
	v4 familyAddrs
	v6 familyAddrs
	// fallback holds a non-UDP dial address (e.g. MemTransport in tests).
	fallback net.Addr
}

func (pa *peerAddrs) familyFor(addr *net.UDPAddr) *familyAddrs {
	if addr.IP.To4() != nil {
		return &pa.v4
	}
	return &pa.v6
}

func (pa *peerAddrs) tryAnchor(addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}
	return pa.familyFor(addr).tryAnchor(addr)
}

func (pa *peerAddrs) tryLive(addr *net.UDPAddr, rank addrRank) bool {
	if addr == nil {
		return false
	}
	return pa.familyFor(addr).tryLive(addr, rank)
}

func (pa *peerAddrs) tryEphemeral(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	pa.familyFor(addr).tryEphemeral(addr)
}

// preferred returns the best dial address available.
//
// Priority: fallback (non-UDP) → v6 with solid evidence → v4 → v6 fallback.
//
// v6 is promoted when hasSolidEvidence() is true for the v6 family: either an
// anchor from a signed endpoint record (covers peers on any version) or a fresh
// verified live from a recent QUIC handshake. This ensures we actively try v6
// regardless of the order the remote published their endpoints. v4 remains the
// fallback so v4-only nodes are unaffected.
func (pa *peerAddrs) preferred() net.Addr {
	if pa.fallback != nil {
		return pa.fallback
	}
	if pa.v6.hasSolidEvidence() {
		if a := pa.v6.preferred(); a != nil {
			return a
		}
	}
	if a := pa.v4.preferred(); a != nil {
		return a
	}
	if a := pa.v6.preferred(); a != nil {
		return a
	}
	return nil
}

// setStable writes addr into the Live slot at Verified rank (legacy/test helper).
func (pa *peerAddrs) setStable(addr *net.UDPAddr) {
	pa.tryLive(addr, rankVerified)
}

// setEphemeral records a hole-punch temporary address in the family ephemeral slot.
func (pa *peerAddrs) setEphemeral(addr *net.UDPAddr) {
	pa.tryEphemeral(addr)
}

// ObservedAddr encodes remote IP:port for PONG / FIND_*_RESP (spec §7.6).
func ObservedAddr(from net.Addr) []byte {
	switch a := from.(type) {
	case *net.UDPAddr:
		b, err := protocol.FormatObservedUDP(a.IP, uint16(a.Port))
		if err == nil {
			return b
		}
	}
	b, _ := protocol.FormatObservedUDP(net.IPv4(127, 0, 0, 1), 0)
	return b
}

func nodeIDKey(id a2al.NodeID) string {
	return string(id[:])
}

func nodeInfoFromMessage(dec *protocol.DecodedMessage, from net.Addr) protocol.NodeInfo {
	nid := a2al.NodeIDFromAddress(dec.SenderAddr)
	ni := protocol.NodeInfo{
		Address: append([]byte(nil), dec.SenderAddr[:]...),
		NodeID:  append([]byte(nil), nid[:]...),
	}
	switch a := from.(type) {
	case *net.UDPAddr:
		if ip4 := a.IP.To4(); ip4 != nil {
			ni.IP = append([]byte(nil), ip4...)
		} else {
			ni.IP = append([]byte(nil), a.IP.To16()...)
		}
		ni.Port = uint16(a.Port)
	default:
		ni.IP = net.IPv4(127, 0, 0, 1).To4()
		ni.Port = 0
	}
	return ni
}
