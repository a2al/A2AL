// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

// punch_exchange.go — post-punch routing-info exchange.
//
// Implements three post-punch exchanges in priority order:
//
//  1. Routing topology (mandatory): FIND_NODE(self.nid) exchange — both sides
//     learn about directly-verified peers they did not know before.
//
//  2. Observed address (zero-cost): PingIdentity carries the
//     peer's observation of our external IP:port (distributed STUN).
//     Because both sides call exchangeAfterPunch concurrently, each side
//     responds to the other's PING with an observed_addr — zero extra RTTs.
//
//  3. STORE replication (on-demand): trigger replication for repSets that have
//     room (< nRep confirmed members). processReplTask finds the newly-
//     routable node via the routing table and sends STORE if it qualifies.
//
// Anti-poisoning guarantees:
//   - The peer applies tabNearestVerified before responding, so it only
//     returns nodes it directly contacted (one-hop, no second-hand data).
//   - We absorb via absorbNodeInfo (VerifiedAt = 0), so they enter the
//     routing table as unverified hearsay — never directly trusted.
//   - We skip the returning node itself (already in the routing table),
//     and skip nodes in PeerHealthBad state.
//
// Side effect: a successful FindNode RPC also calls recordSuccess on the
// peer, upgrading it from "punched" to "verified direct contact", and
// tabAdd with VerifiedAt set clears the isPunched flag.

import (
	"context"
	"net"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

// exchangeTimeout is the per-exchange deadline for the post-punch FIND_NODE.
// It is generous enough to survive a high-latency ICE path but short enough
// to not stall the host goroutine if the peer is unexpectedly unreachable.
const exchangeTimeout = 10 * time.Second

// exchangeAfterPunch performs the full post-punch information exchange with
// nodeID at peerAddr.  It runs synchronously; callers must launch it in a
// dedicated goroutine so OnPunchComplete is not blocked.
//
// Three steps are executed in order; failures in later steps do not abort
// earlier ones — all steps are best-effort except the FIND_NODE (step 1).
func (n *Node) exchangeAfterPunch(nodeID a2al.NodeID, peerAddr net.Addr) {
	ctx, cancel := context.WithTimeout(n.ctx, exchangeTimeout)
	defer cancel()

	// ── Step 1: Routing topology (mandatory) ─────────────────────────────
	nodes, err := n.findNodeForID(ctx, nodeID, peerAddr, n.nid)
	if err != nil {
		n.log.Debug("punch exchange: FindNode failed", "peer", nodeID, "err", err)
		return
	}
	n.log.Debug("punch exchange: absorbing peer nodes", "peer", nodeID, "count", len(nodes))
	absorbed := 0
	for _, ni := range nodes {
		if len(ni.NodeID) != len(n.nid) {
			continue
		}
		var id a2al.NodeID
		copy(id[:], ni.NodeID)
		if id == n.nid {
			continue
		}
		if n.PeerHealthOf(id) == PeerHealthBad {
			continue
		}
		n.absorbNodeInfo(ni, nodeID)
		absorbed++
	}
	n.log.Debug("punch exchange: route absorbed", "peer", nodeID, "count", absorbed)

	// ── Step 2: observed_addr (zero-cost STUN side-effect) ───────────────
	// PingIdentity sends PING → PONG carries the peer's observed_addr of us.
	// Concurrently, the peer's own exchangeAfterPunch also Pings us; our PONG
	// will carry our observation of the peer's external address.
	// Both sides learn their external IP:port from the other — free STUN.
	if pi, pingErr := n.pingIdentityForID(ctx, nodeID, peerAddr); pingErr == nil && pi != nil && len(pi.ObservedWire) > 0 {
		n.notifyObserved(nodeID, pi.ObservedWire)
		n.log.Debug("punch exchange: observed_addr received", "peer", nodeID,
			"observed_len", len(pi.ObservedWire))
	}

	// ── Step 3: STORE replication (on-demand) ────────────────────────────
	// Trigger replication for repSets that have room (< nRep members).
	// processReplTask will find the newly-routable node in the routing table
	// and send STORE if it qualifies by XOR distance.
	n.triggerStoreAfterPunch()
	n.log.Debug("punch exchange: complete", "peer", nodeID)
}

// triggerStoreAfterPunch enqueues a replication task for every locally-owned
// record (repSet) that has room in at least one replication track.
//
// Dual-set replication: the direct track and the punched (XOR-near) track each
// target nRep replicas independently, so both tracks are checked separately
// rather than against total len(rs.nodes). This allows evicted-then-recovered
// peers to rejoin when either track has open slots.
//
// After a successful punch the punched node is in the routing table (marked
// direct or punched depending on isDirect).  processReplTask, run
// asynchronously by the replication maintainer, will discover it via
// tabNearestHealthy/tabNearest and send STORE if it qualifies.
func (n *Node) triggerStoreAfterPunch() {
	now := time.Now()
	n.repMu.Lock()
	defer n.repMu.Unlock()
	for rk, rs := range n.repSets {
		rs.mu.Lock()
		hasRec := len(rs.rec.Address) > 0
		if hasRec && !recordTTLLive(rs.rec, now) {
			rs.mu.Unlock()
			delete(n.repSets, rk)
			delete(n.renewInFlight, rk)
			continue
		}
		var directCount, punchedCount int
		for _, e := range rs.nodes {
			if e.isPunched {
				punchedCount++
			} else {
				directCount++
			}
		}
		rs.mu.Unlock()
		if hasRec && (directCount < nRep || punchedCount < nRep) {
			n.enqueueReplication(rk, protocol.SignedRecord{})
		}
	}
}
