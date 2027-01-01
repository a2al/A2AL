// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/a2al/a2al"
)

// repSetPunchWait is how long storeAndRecord waits for Mode B after triggering
// ICE for a confirmed repSet neighbor.
const repSetPunchWait = 5 * time.Second

type sendTransport uint8

const (
	sendTransportQUIC sendTransport = iota
	sendTransportUDP
	sendTransportDeferICE
)

type sendPlan struct {
	transport sendTransport
	addr      net.Addr
	reason    string
}

// deliverMeta describes how the most recent deliver attempt was sent. Callers
// use viaQUIC to avoid penalising UDP health when a QUIC-only attempt fails.
type deliverMeta struct {
	viaQUIC        bool
	viaNonMainQUIC bool
	quicPeerID     a2al.NodeID
	quicGen        uint64
	dialAddr       net.Addr
	reason         string // outboundPlan reason; attached to RPC failure logs for troubleshooting

	// senderAddr is the responder's cryptographically-verified Address, set by
	// RPC wrappers (e.g. StoreAt) from dec.SenderAddr on success. NodeID is a
	// one-way hash of Address (a2al.NodeIDFromAddress), so once a caller only
	// has NodeID, Address cannot be recovered — it must be threaded through
	// here at the point of decode, not reconstructed later.
	senderAddr a2al.Address
}

// mainSocketPunchTransport is an optional extension of PunchTransport reporting
// whether the active Mode B connection for nodeID rides on the host's main
// UDP/QUIC mux socket (e.g. DCUtR punch) rather than a separate ephemeral
// socket (e.g. pion/ice). When implemented, observed_addr replies received over
// non-main-socket connections are not fed into the main socket's natsense.
type mainSocketPunchTransport interface {
	IsMainSocketConn(nodeID a2al.NodeID) bool
}

func (n *Node) isMainSocketPunchConn(nodeID a2al.NodeID) bool {
	if c, ok := n.punch.(mainSocketPunchTransport); ok {
		return c.IsMainSocketConn(nodeID)
	}
	return true
}

// DialAddr is the UDP address actually used for the last deliver attempt.
func (m deliverMeta) DialAddr() net.Addr { return m.dialAddr }

// Reason is the outbound plan reason (e.g. l0_explicit_hint, l0_public_anchor).
func (m deliverMeta) Reason() string { return m.reason }

// preferredFamilyIsV6 derives the target address family from addrHint, then
// lookupPeerHealthAware, defaulting to v4 (same priority as L0).
func (n *Node) preferredFamilyIsV6(peerID a2al.NodeID, addrHint net.Addr) bool {
	if v6, ok := addrIsV6(addrHint); ok {
		return v6
	}
	if addr, ok := n.lookupPeerHealthAware(peerID); ok {
		if v6, ok := addrIsV6(addr); ok {
			return v6
		}
	}
	return false
}

// outboundPlan selects the best outbound path for peerID.
// warm=true is used for confirmed repSet members (renewal/probe): in that
// case recently-verified live paths are preferred over the published anchor.
// warm=false preserves the existing cold / discovery behaviour.
func (n *Node) outboundPlan(peerID a2al.NodeID, addrHint net.Addr, warm bool) sendPlan {
	if n.punch != nil && n.punch.HasConn(peerID) {
		return sendPlan{transport: sendTransportQUIC, reason: "has_conn"}
	}

	v6 := n.preferredFamilyIsV6(peerID, addrHint)
	profile := n.reachProfile(peerID)

	if profile.prefersUDPAnchor() {
		if warm {
			// Warm renewal/probe: prefer recently-verified live path over anchor.
			// The peer is a confirmed replica; use the path we know actually works.
			if addr, ok := n.freshVerifiedLiveForFamily(peerID, v6); ok {
				return sendPlan{transport: sendTransportUDP, addr: addr, reason: "l1_warm_live"}
			}
			if addr, ok := n.freshLastInboundForFamily(peerID, v6); ok &&
				!n.isHairpinAddr(addr) && !n.isUnusableControlPlaneReachAddr(addr) {
				return sendPlan{transport: sendTransportUDP, addr: addr, reason: "l1_warm_inbound"}
			}
		}
		if addr := n.publicStableDialAddr(peerID, v6); addr != nil {
			return sendPlan{transport: sendTransportUDP, addr: addr, reason: "l0_public_anchor"}
		}
		// Public-capable peer without a resolvable anchor: fall through to
		// direct-UDP health-aware / stable selection below.
	} else if addr, ok := n.freshLastInboundForFamily(peerID, v6); ok && !n.skipColdForPeer(peerID, addr) && !n.isUnusableControlPlaneReachAddr(addr) {
		return sendPlan{transport: sendTransportUDP, addr: addr, reason: "last_inbound"}
	}

	if n.shouldDeferICEForFamily(peerID, v6) {
		return sendPlan{transport: sendTransportDeferICE, reason: "skip_cold_ice"}
	}

	if addr, ok := n.lookupPeerHealthAware(peerID); ok {
		return sendPlan{transport: sendTransportUDP, addr: addr, reason: "l0_health_aware"}
	}
	if addr, ok := n.lookupPeer(peerID); ok {
		return sendPlan{transport: sendTransportUDP, addr: addr, reason: "l0_stable"}
	}
	return sendPlan{transport: sendTransportUDP, reason: "l0_no_addr"}
}

func (n *Node) deliver(ctx context.Context, peerID a2al.NodeID, addrHint net.Addr, raw []byte) (deliverMeta, error) {
	var meta deliverMeta

	if peerID == (a2al.NodeID{}) {
		meta.dialAddr = addrHint
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, a2al.NodeID{}, addrHint, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err
	}

	// Data-plane QUIC, if live, still wins over any UDP memory/hint.
	if n.learnedPathFirst.Load() && n.punch != nil && n.punch.HasConn(peerID) {
		onMain := n.isMainSocketPunchConn(peerID)
		meta.viaQUIC = true
		meta.viaNonMainQUIC = !onMain
		meta.reason = "has_conn"
		sent, gen, err := n.punch.SendTo(ctx, peerID, raw)
		if sent {
			meta.quicPeerID = peerID
			meta.quicGen = gen
			return meta, err
		}
		meta.viaQUIC = false
		meta.viaNonMainQUIC = false
	}

	// Send: caller already chose a concrete control-plane address. Do not
	// re-Select onto a stale Anchor (auxiliary/bootstrap IP change).
	if n.usableExplicitHint(peerID, addrHint) {
		meta.dialAddr = addrHint
		meta.reason = "l0_explicit_hint"
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, addrHint, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err
	}

	if !n.learnedPathFirst.Load() {
		meta.dialAddr = n.legacyDialAddr(peerID, addrHint)
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, meta.dialAddr, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err
	}

	plan := n.outboundPlan(peerID, addrHint, false)
	meta.reason = plan.reason
	n.logDeliverPlanIfChanged(peerID, plan, addrHint)

	switch plan.transport {
	case sendTransportQUIC:
		if n.punch != nil {
			onMain := n.isMainSocketPunchConn(peerID)
			meta.viaQUIC = true
			meta.viaNonMainQUIC = !onMain
			sent, gen, err := n.punch.SendTo(ctx, peerID, raw)
			if sent {
				meta.quicPeerID = peerID
				meta.quicGen = gen
				return meta, err
			}
		}
		// HasConn/SendTo race: pool dropped between plan and send. Fall back to
		// L0 in the same attempt so the RPC is not aborted (sendAndWait only
		// retries on timeout, not on deliver error).
		meta.viaQUIC = false
		meta.viaNonMainQUIC = false
		meta.dialAddr = n.legacyDialAddr(peerID, addrHint)
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, meta.dialAddr, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err

	case sendTransportUDP:
		addr := plan.addr
		if addr == nil {
			addr = addrHint
		}
		if addr == nil {
			addr = n.legacyDialAddr(peerID, addrHint)
		}
		meta.dialAddr = addr
		if plan.reason == "last_inbound" {
			return meta, n.tr.Send(addr, raw)
		}
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, addr, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err

	case sendTransportDeferICE:
		if er := n.lookupEndpointRecord(peerID); er != nil {
			n.triggerPunch(peerID, er, PunchPriorityLowest)
		}
		meta.dialAddr = n.legacyDialAddr(peerID, addrHint)
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, meta.dialAddr, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err

	default:
		meta.dialAddr = n.legacyDialAddr(peerID, addrHint)
		viaQUIC, onMain, qPeer, qGen, err := n.sendToOrFallbackForID(ctx, peerID, meta.dialAddr, raw)
		meta.viaQUIC = viaQUIC
		meta.viaNonMainQUIC = viaQUIC && !onMain
		meta.quicPeerID = qPeer
		meta.quicGen = qGen
		return meta, err
	}
}

func sendPlanLogSig(plan sendPlan) string {
	addr := ""
	if plan.addr != nil {
		addr = plan.addr.String()
	}
	return fmt.Sprintf("%d|%s|%s", plan.transport, plan.reason, addr)
}

// deliverPathLabel formats outbound deliver meta as "quic/has_conn" or "udp/l0_public_anchor".
func deliverPathLabel(meta deliverMeta) string {
	t := "udp"
	if meta.viaQUIC {
		t = "quic"
	}
	if meta.reason != "" {
		return t + "/" + meta.reason
	}
	return t
}

// deliverPlanWorthLogging reports whether an outbound plan reason indicates a
// path-level problem worth logging during normal operation. Routine L0/L1 paths
// are suppressed; see the commented block in logDeliverPlanIfChanged.
func deliverPlanWorthLogging(reason string) bool {
	switch reason {
	case "skip_cold_ice", "l0_no_addr":
		return true
	default:
		return false
	}
}

// logDeliverPlanIfChanged emits dht deliver plan for blocking path problems
// (skip_cold_ice, l0_no_addr). Routine reasons (has_conn, last_inbound,
// l0_health_aware, l0_stable) are commented out below for future restoration.
func (n *Node) logDeliverPlanIfChanged(peerID a2al.NodeID, plan sendPlan, addrHint net.Addr) {
	if !deliverPlanWorthLogging(plan.reason) {
		// Process logs (disabled): routine outbound paths during normal operation.
		// Restore for learned-path rollout / connectivity debugging.
		//
		// sig := sendPlanLogSig(plan)
		// key := nodeIDKey(peerID)
		// n.deliverPlanLogMu.Lock()
		// prev, seen := n.deliverPlanLogged[key]
		// if seen && prev == sig {
		// 	n.deliverPlanLogMu.Unlock()
		// 	return
		// }
		// n.deliverPlanLogged[key] = sig
		// n.deliverPlanLogMu.Unlock()
		//
		// n.log.Debug("dht deliver plan",
		// 	"peer", peerID,
		// 	"transport", plan.transport,
		// 	"reason", plan.reason,
		// 	"addr", plan.addr,
		// 	"addr_hint", addrHint,
		// )
		return
	}

	sig := sendPlanLogSig(plan)
	key := nodeIDKey(peerID)

	n.deliverPlanLogMu.Lock()
	prev, seen := n.deliverPlanLogged[key]
	if seen && prev == sig {
		n.deliverPlanLogMu.Unlock()
		return
	}
	n.deliverPlanLogged[key] = sig
	n.deliverPlanLogMu.Unlock()

	n.log.Debug("dht deliver plan",
		"peer", peerID,
		"transport", plan.transport,
		"reason", plan.reason,
		"addr", plan.addr,
		"addr_hint", addrHint,
	)
}

func (n *Node) legacyDialAddr(peerID a2al.NodeID, addrHint net.Addr) net.Addr {
	if n.usableExplicitHint(peerID, addrHint) {
		return addrHint
	}
	if addr, ok := n.lookupPeerHealthAware(peerID); ok {
		return addr
	}
	if addr, ok := n.lookupPeer(peerID); ok {
		return addr
	}
	return nil
}

// usableExplicitHint reports whether addrHint is a caller-chosen control-plane
// dial target that must not be replaced by remembered Anchor/live.
func (n *Node) usableExplicitHint(peerID a2al.NodeID, hint net.Addr) bool {
	if hint == nil {
		return false
	}
	udp, ok := hint.(*net.UDPAddr)
	if !ok || udp.Port == 0 {
		return false
	}
	if n.isUnusableControlPlaneReachAddr(hint) {
		return false
	}
	n.peerMu.Lock()
	pa := n.peers[nodeIDKey(peerID)]
	n.peerMu.Unlock()
	if pa != nil {
		fa := pa.familyFor(udp)
		if fa.ephemeral != nil && addrsEqual(fa.ephemeral, udp) &&
			!fa.ephemeralAt.IsZero() && time.Since(fa.ephemeralAt) < peerAddrEphemeralTTL {
			return false
		}
		if isScopeLocalUDP(udp) && !stableDialOK(udp, fa) {
			return false
		}
	} else if isScopeLocalUDP(udp) {
		return false
	}
	return true
}

func addrsEqual(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone
}

// sendToOrFallbackLegacy is the direct-UDP blind-send path for bare
// addresses (peerID == 0): HasConn-by-addr lookup then UDP.
func (n *Node) sendToOrFallbackLegacy(ctx context.Context, to net.Addr, raw []byte) error {
	_, _, _, _, err := n.sendToOrFallbackForID(ctx, a2al.NodeID{}, to, raw)
	return err
}

// sendToOrFallbackForID tries Mode B QUIC delivery for peerID (falling back to
// lookupPeerID(to) ONLY when peerID is zero) and otherwise sends plain UDP to
// to. Keeping non-zero peerID authoritative prevents a dial to a hearsay ghost
// from hijacking another NodeID's Mode B tunnel via a collided addrToID entry.
func (n *Node) sendToOrFallbackForID(ctx context.Context, peerID a2al.NodeID, to net.Addr, raw []byte) (bool, bool, a2al.NodeID, uint64, error) {
	if n.punch != nil {
		nid := peerID
		if nid == (a2al.NodeID{}) && to != nil {
			nid, _ = n.lookupPeerID(to)
		}
		if nid != (a2al.NodeID{}) {
			onMain := n.isMainSocketPunchConn(nid)
			if sent, gen, err := n.punch.SendTo(ctx, nid, raw); sent {
				return true, onMain, nid, gen, err
			}
		}
	}
	if to == nil {
		return false, true, a2al.NodeID{}, 0, nil
	}
	return false, true, a2al.NodeID{}, 0, n.tr.Send(to, raw)
}

// SetLearnedPathFirst toggles learned-path outbound selection at runtime (tests / rollout).
func (n *Node) SetLearnedPathFirst(on bool) {
	n.learnedPathFirst.Store(on)
}

func (n *Node) repSetContains(rs *repSet, id a2al.NodeID) bool {
	rs.mu.Lock()
	_, ok := rs.nodes[nodeIDKey(id)]
	rs.mu.Unlock()
	return ok
}

// maybeWaitRepSetPunch triggers high-priority ICE for confirmed repSet neighbors
// that should not be cold-UDP probed on the target family, then waits for HasConn.
func (n *Node) maybeWaitRepSetPunch(ctx context.Context, id a2al.NodeID, rs *repSet, addrHint net.Addr) {
	if !n.learnedPathFirst.Load() || n.punch == nil {
		return
	}
	if !n.repSetContains(rs, id) {
		return
	}
	if n.punch.HasConn(id) {
		return
	}
	// ReachPublic peers are not excluded: a repSet member with a stable anchor
	// may still need ICE when the anchor is transiently unreachable.
	// shouldDeferICEForFamily gates on skipColdUDP (set only after persistent
	// UDP failures), so this path is a no-op for healthy public peers and only
	// fires when UDP has already proven Bad.
	v6 := n.preferredFamilyIsV6(id, addrHint)
	if !n.shouldDeferICEForFamily(id, v6) {
		return
	}
	er := n.lookupEndpointRecord(id)
	if er == nil {
		return
	}
	n.triggerPunchWithOptions(id, er, PunchPriorityHigh, true)

	waitForHasConn(ctx, func() bool { return n.punch.HasConn(id) }, repSetPunchWait)
}

// freshVerifiedLiveForFamily returns the peer's verified-live address for the
// requested family, but only when it was written within liveVerifiedFreshWindow.
// Used by the warm outbound path to prefer recently-proven reachability over
// the published anchor.  Returns nil,false when no fresh verified live exists.
func (n *Node) freshVerifiedLiveForFamily(peerID a2al.NodeID, v6 bool) (net.Addr, bool) {
	n.peerMu.Lock()
	pa := n.peers[nodeIDKey(peerID)]
	n.peerMu.Unlock()
	if pa == nil {
		return nil, false
	}
	fa := &pa.v4
	if v6 {
		fa = &pa.v6
	}
	if fa.live != nil && fa.liveRank >= rankVerified &&
		!fa.liveAt.IsZero() && time.Since(fa.liveAt) < liveVerifiedFreshWindow {
		return fa.live, true
	}
	return nil, false
}

// waitForHasConn polls until hasConn returns true or timeout elapses.
func waitForHasConn(ctx context.Context, hasConn func() bool, timeout time.Duration) bool {
	if hasConn() {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return hasConn()
		}
		if hasConn() {
			return true
		}
		select {
		case <-ctx.Done():
			return hasConn()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return hasConn()
}
