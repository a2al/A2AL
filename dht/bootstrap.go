// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

// storeStagger is the inter-launch delay between successive StoreAt RPCs.
// Staggering avoids blasting all targets simultaneously while still
// advancing quickly when early targets respond promptly.
const storeStagger = 200 * time.Millisecond

// BootstrapAddrs connects to seed nodes by raw network addresses (ip:port only).
// All pings run concurrently; FindNode(self) is launched as soon as the first
// peer responds, without waiting for slower or failing seeds. This ensures the
// routing table starts widening at the earliest possible moment.
func (n *Node) BootstrapAddrs(ctx context.Context, addrs []net.Addr) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	n.Start()

	origN := len(addrs)
	dialable := make([]net.Addr, 0, len(addrs))
	for _, a := range addrs {
		if isNeverDialableUDP(a) {
			n.log.Debug("bootstrap skip never-dialable", "addr", a)
			continue
		}
		dialable = append(dialable, a)
	}
	if origN > 0 && len(dialable) == 0 {
		return errors.New("dht: all bootstrap seeds unreachable")
	}
	addrs = dialable

	type pingResult struct {
		addr net.Addr
		ok   bool
	}
	ch := make(chan pingResult, len(addrs))
	for _, a := range addrs {
		a := a
		go func() {
			// Use ctx directly so sendAndWait's internal retry mechanism
			// (rpcMaxAttempts × rpcAttemptTimeout) can fire. An additional
			// per-ping deadline would cap the inner attempt context and prevent
			// any retry before the outer context expires.
			pi, err := n.PingIdentity(ctx, a)
			if err != nil {
				n.log.Debug("bootstrap ping failed", "addr", a, "err", err)
				ch <- pingResult{addr: a}
				return
			}
			n.log.Debug("bootstrap ping ok", "addr", a, "node_id", hex.EncodeToString(pi.NodeID[:]), "peer_aid", pi.Address.String())
			ch <- pingResult{addr: a, ok: true}
		}()
	}

	// findNodeDone is closed when FindNode(self) completes. It is created before
	// any ping result arrives so BootstrapAddrs can wait on it unconditionally.
	findNodeDone := make(chan struct{})

	// findNodeOnce triggers FindNode on the first successful ping so routing table
	// expansion overlaps with the remaining in-flight pings. BootstrapAddrs waits
	// for completion before returning, ensuring the caller's context (which has a
	// deadline from tryBootstrap) stays alive for the full FindNode traversal.
	var findNodeOnce sync.Once
	launchFindNode := func() {
		findNodeOnce.Do(func() {
			go func() {
				defer close(findNodeDone)
				q := NewQuery(n)
				peers, err := q.FindNode(ctx, n.nid)
				if err != nil {
					n.log.Debug("bootstrap FindNode(self) failed", "err", err)
				} else {
					n.log.Debug("bootstrap FindNode(self) done", "peers_found", len(peers))
				}
			}()
		})
	}

	contacted := 0
	for range addrs {
		r := <-ch
		if r.ok {
			contacted++
			launchFindNode()
		}
	}

	if contacted == 0 && len(addrs) > 0 {
		return errors.New("dht: all bootstrap seeds unreachable")
	}
	// Wait for FindNode to finish. If no peer was contacted the channel is never
	// closed; in that case we already returned the error above, so this select is
	// only reached when contacted > 0 (FindNode was launched).
	select {
	case <-findNodeDone:
	case <-ctx.Done():
	}
	return nil
}

const (
	// fastBootstrapEnoughPeers is the number of directly verified live seeds
	// that makes the routing table immediately usable for iterative Resolve
	// without waiting for an exhaustive FindNode(self) walk.
	fastBootstrapEnoughPeers = 8
	// fastBootstrapFindNodeCap bounds FindNode(self) during BootstrapAddrsFast
	// so NATted/unreachable hearsay peers in a live public DHT cannot stall a
	// short-lived session for the full 15 s outer bootstrap timeout.
	fastBootstrapFindNodeCap = 2 * time.Second
)

// BootstrapAddrsFast is the early-return counterpart of BootstrapAddrs for
// short-lived outbound sessions (e.g. QuickSession / SyncOnce).
//
// Like BootstrapAddrs, all seed pings run concurrently and FindNode(self) is
// launched on the first successful PONG. Unlike BootstrapAddrs, it returns as
// soon as EITHER:
//   - fastBootstrapEnoughPeers (8) directly verified seeds have replied, OR
//   - FindNode(self) completes (bounded by fastBootstrapFindNodeCap = 2 s).
//
// All remaining slow/dead pings and FindNode RPCs are cancelled immediately via
// isolated child contexts (context.Canceled does not penalise peer health in
// pingIdentityForID / findNodeForID).
func (n *Node) BootstrapAddrsFast(ctx context.Context, addrs []net.Addr) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	n.Start()

	origN := len(addrs)
	dialable := make([]net.Addr, 0, len(addrs))
	for _, a := range addrs {
		if isNeverDialableUDP(a) {
			n.log.Debug("bootstrap fast skip never-dialable", "addr", a)
			continue
		}
		dialable = append(dialable, a)
	}
	if origN > 0 && len(dialable) == 0 {
		return errors.New("dht: all bootstrap seeds unreachable")
	}
	addrs = dialable
	if len(addrs) == 0 {
		return nil
	}

	pingCtx, pingCancel := context.WithCancel(ctx)
	defer pingCancel()
	findCtx, findCancel := context.WithCancel(ctx)
	defer findCancel()

	type pingResult struct {
		addr net.Addr
		ok   bool
	}
	ch := make(chan pingResult, len(addrs))
	for _, a := range addrs {
		a := a
		go func() {
			pi, err := n.PingIdentity(pingCtx, a)
			if err != nil {
				n.log.Debug("bootstrap fast ping failed", "addr", a, "err", err)
				ch <- pingResult{addr: a}
				return
			}
			n.log.Debug("bootstrap fast ping ok", "addr", a, "node_id", hex.EncodeToString(pi.NodeID[:]), "peer_aid", pi.Address.String())
			ch <- pingResult{addr: a, ok: true}
		}()
	}

	findNodeDone := make(chan struct{})
	var findNodeOnce sync.Once
	launchFindNode := func() {
		findNodeOnce.Do(func() {
			go func() {
				defer close(findNodeDone)
				fctx, fcancel := context.WithCancel(findCtx)
				capTimer := time.AfterFunc(fastBootstrapFindNodeCap, fcancel)
				defer func() {
					capTimer.Stop()
					fcancel()
				}()
				q := NewQuery(n)
				peers, err := q.FindNode(fctx, n.nid)
				if err != nil {
					n.log.Debug("bootstrap fast FindNode(self) failed", "err", err)
				} else {
					n.log.Debug("bootstrap fast FindNode(self) done", "peers_found", len(peers))
				}
			}()
		})
	}

	contacted := 0
	remaining := len(addrs)
	var findDoneCh <-chan struct{}
	for remaining > 0 {
		select {
		case r := <-ch:
			remaining--
			if r.ok {
				contacted++
				if contacted >= fastBootstrapEnoughPeers {
					pingCancel()
					findCancel()
					return nil
				}
				launchFindNode()
				findDoneCh = findNodeDone
			}
		case <-findDoneCh:
			pingCancel()
			findCancel()
			return nil
		case <-ctx.Done():
			pingCancel()
			findCancel()
			if contacted > 0 {
				return nil
			}
			return ctx.Err()
		}
	}

	if contacted == 0 {
		return errors.New("dht: all bootstrap seeds unreachable")
	}
	select {
	case <-findNodeDone:
	case <-ctx.Done():
	}
	return nil
}

// BootstrapSeed is a known dial address plus wire NodeInfo (legacy; prefer BootstrapAddrs).
type BootstrapSeed struct {
	Addr net.Addr
	Info protocol.NodeInfo
}

// Bootstrap registers seeds with pre-known identity and runs FIND_NODE(self).
// For seeds where only ip:port is known, use BootstrapAddrs instead.
func (n *Node) Bootstrap(ctx context.Context, seeds []BootstrapSeed) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	n.Start()
	for _, s := range seeds {
		n.AddContact(s.Addr, s.Info)
	}
	if len(seeds) == 0 {
		return nil
	}
	q := NewQuery(n)
	_, err := q.FindNode(ctx, n.nid)
	return err
}

// StartWithBootstrap starts the receive loop then bootstraps with raw addresses.
func (n *Node) StartWithBootstrap(ctx context.Context, addrs []net.Addr) error {
	n.Start()
	return n.BootstrapAddrs(ctx, addrs)
}

// PublishEndpointRecord stores the record locally and returns immediately.
// Replication to remote peers is handled asynchronously by
// scheduleReplicate → renewBackground (FindNode + staggered StoreAt).
func (n *Node) PublishEndpointRecord(ctx context.Context, rec protocol.SignedRecord) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	if err := n.store.Put(a2al.NodeID{}, rec, time.Now()); err != nil {
		return err
	}
	var pubAddr a2al.Address
	copy(pubAddr[:], rec.Address)
	n.scheduleReplicate(a2al.NodeIDFromAddress(pubAddr), rec)
	return nil
}

// publishKeyedRecord stores rec at storeKey locally and immediately returns.
// Replication is handled asynchronously (same as PublishEndpointRecord).
// Used for mailbox and topic records.
func (n *Node) publishKeyedRecord(ctx context.Context, storeKey a2al.NodeID, rec protocol.SignedRecord) error {
	if err := n.store.Put(storeKey, rec, time.Now()); err != nil {
		return err
	}
	n.scheduleReplicate(storeKey, rec)
	return nil
}

// PublishMailboxRecord stores the mailbox record at storeKey (recipient NodeID)
// locally and replicates to k-closest reachable peers asynchronously.
func (n *Node) PublishMailboxRecord(ctx context.Context, storeKey a2al.NodeID, rec protocol.SignedRecord) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	if protocol.RecordCategory(rec.RecType) != protocol.CategoryMailbox {
		return errors.New("dht: not a mailbox record")
	}
	return n.publishKeyedRecord(ctx, storeKey, rec)
}

// PublishTopicRecord stores the topic record at storeKey
// (SHA-256("topic:"+topic)) locally and replicates asynchronously.
func (n *Node) PublishTopicRecord(ctx context.Context, storeKey a2al.NodeID, rec protocol.SignedRecord) error {
	if n == nil {
		return errors.New("dht: nil node")
	}
	if protocol.RecordCategory(rec.RecType) != protocol.CategoryTopic {
		return errors.New("dht: not a topic record")
	}
	return n.publishKeyedRecord(ctx, storeKey, rec)
}

// tabNeighbours returns the k-closest healthy routing table peers to target.
// Convenience wrapper used by tests and the query engine.
func (n *Node) tabNeighbours(target a2al.NodeID, k int) []protocol.NodeInfo {
	return n.tabNearestHealthy(target, k)
}
