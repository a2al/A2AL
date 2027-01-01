// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"errors"
	"net"
	"sort"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
)

const (
	// DefaultAlpha is exported for callers that inspect it; the slot engine uses
	// queryAlpha internally.
	DefaultAlpha = 5

	// DefaultStagger is retained for API compatibility but is not used by the
	// slot-based engine.
	DefaultStagger = 200 * time.Millisecond

	// queryPeerTimeout is the per-peer deadline for individual RPCs.
	queryPeerTimeout = 2 * time.Second

	// queryAlpha is the concurrent-slot count for the good (known-reachable) track.
	queryAlpha = 5

	// queryGamma is the concurrent-slot count for the unknown track.
	queryGamma = 3

	// queryBeta is the concurrent-slot count for the bad-node track.
	queryBeta = 3

	// querySlotStagger is the inter-slot delay used only when filling the initial
	// good-track burst, smoothing the UDP send spike.
	querySlotStagger = 50 * time.Millisecond

	// queryUnknownInterval is the cadence at which unknown-track slots are launched.
	// Unknown peers have 2 s timeouts; spacing them at 200 ms limits wasted bandwidth
	// while still probing them in parallel with the good track.
	queryUnknownInterval = 200 * time.Millisecond

	// queryBadInterval is the minimum time between successive bad-track slot launches.
	// Keeps bad-node probing slow and opportunistic.
	queryBadInterval = time.Second
)

// findInflightCeiling bounds a shared in-flight FindRecords query while at
// least one waiter remains attached (preventing unbounded queries when a caller
// passes context.Background()). When the last waiter exits early, the shared
// query is canceled immediately instead of waiting for this ceiling.
var findInflightCeiling = 30 * time.Second

type findRecordsKey struct {
	target  a2al.NodeID
	recType uint8
}

type findRecordsCall struct {
	done         chan struct{}
	cancel       context.CancelFunc
	waiters      int
	recs         []protocol.SignedRecord
	nodesQueried int
	err          error
}

// track constants identify which candidate pool a slotRes came from.
const (
	trackGood    = 0
	trackUnknown = 1
	trackBad     = 2
)

// Query runs iterative FIND_NODE / FIND_VALUE.
type Query struct {
	n       *Node
	Alpha   int           // retained for API compatibility; slot engine uses queryAlpha
	Stagger time.Duration // retained for API compatibility; slot engine uses querySlotStagger

	// nodesQueried is set by runIterQuery when the iterative walk completes.
	// It counts the distinct peers that were actually contacted (i.e. had an RPC
	// dispatched), which is a direct measure of query thoroughness.
	nodesQueried int

	// trace, when non-nil, records per-peer hops. Enable with EnableTrace.
	trace *QueryTrace
}

// NodesContacted returns the number of distinct peers that sent a real reply
// (success or empty-records, not timeout/error) during the most recent
// iterative query.  It is populated after FindRecords, FindNode,
// AggregateRecords, or Resolve returns.
//
// This is the correct measure of query thoroughness: a timed-out or errored
// probe is silence, not evidence of absence.  A value ≥ routing.K + small
// margin (e.g. 20) indicates the K-closest neighbourhood was reached and the
// "no record found" result is authoritative.
func (q *Query) NodesContacted() int { return q.nodesQueried }

// NewQuery builds a querier backed by n.
func NewQuery(n *Node) *Query {
	if n == nil {
		return nil
	}
	return &Query{n: n, Alpha: DefaultAlpha, Stagger: DefaultStagger}
}

// ── Utility helpers ───────────────────────────────────────────────────────────

func infoKey(ni protocol.NodeInfo) string {
	if len(ni.NodeID) != len(a2al.NodeID{}) {
		return ""
	}
	return string(ni.NodeID)
}

func cloneNI(ni protocol.NodeInfo) protocol.NodeInfo {
	return protocol.NodeInfo{
		Address: append([]byte(nil), ni.Address...),
		NodeID:  append([]byte(nil), ni.NodeID...),
		IP:      append([]byte(nil), ni.IP...),
		Port:    ni.Port,
	}
}

func sortedByDistance(c map[string]protocol.NodeInfo, target a2al.NodeID) []protocol.NodeInfo {
	out := make([]protocol.NodeInfo, 0, len(c))
	for _, ni := range c {
		out = append(out, ni)
	}
	sort.Slice(out, func(i, j int) bool {
		var ai, aj a2al.NodeID
		copy(ai[:], out[i].NodeID)
		copy(aj[:], out[j].NodeID)
		return routing.LessXORDistance(ai, aj, target)
	})
	return out
}

// ── Slot-based query engine ───────────────────────────────────────────────────

// slotRes carries the outcome of one in-flight RPC slot.
type slotRes struct {
	nodes []protocol.NodeInfo
	recs  []protocol.SignedRecord
	track int         // trackGood | trackUnknown | trackBad
	from  a2al.NodeID // NodeID of the peer that returned nodes (zero if unknown)
	peer  a2al.NodeID // queried peer (set even on timeout/error)
	dist  a2al.NodeID // XOR(peer, target)
	wave  int
	addr  string
	err   error
	rtt   time.Duration
}

// reachCandItem is a candidate with pre-computed XOR distance (good or unknown track).
type reachCandItem struct {
	ni   protocol.NodeInfo
	dist a2al.NodeID // XOR(nodeID, target)
	wave int
}

// badCandItem is a bad-track candidate.  Health fields are snapshotted at
// insertion time for stable, lock-free sorting.
type badCandItem struct {
	ni            protocol.NodeInfo
	dist          a2al.NodeID
	lastFailure   time.Time
	totalAttempts int
	wave          int
}

// xorLT reports whether XOR distance a is strictly less than b (a is closer).
func xorLT(a, b a2al.NodeID) bool {
	for i := range a {
		if a[i] < b[i] {
			return true
		}
		if a[i] > b[i] {
			return false
		}
	}
	return false
}

// insertReach inserts item into cands, keeping the slice sorted by XOR
// distance ascending (closest to target first).
func insertReach(cands []reachCandItem, item reachCandItem) []reachCandItem {
	idx := sort.Search(len(cands), func(i int) bool {
		return !xorLT(cands[i].dist, item.dist)
	})
	cands = append(cands, reachCandItem{})
	copy(cands[idx+1:], cands[idx:])
	cands[idx] = item
	return cands
}

// badLess defines the priority order for bad-track candidates:
//
//  1. XOR distance ascending (closest first — most likely to hold the record)
//  2. lastFailure ascending (tried least recently = oldest failure first)
//  3. totalAttempts ascending (fewest lifetime attempts first)
func badLess(a, b badCandItem) bool {
	if a.dist != b.dist {
		return xorLT(a.dist, b.dist)
	}
	if !a.lastFailure.Equal(b.lastFailure) {
		return a.lastFailure.Before(b.lastFailure)
	}
	return a.totalAttempts < b.totalAttempts
}

// insertBad inserts item into cands maintaining badLess order.
func insertBad(cands []badCandItem, item badCandItem) []badCandItem {
	idx := sort.Search(len(cands), func(i int) bool {
		return !badLess(cands[i], item)
	})
	cands = append(cands, badCandItem{})
	copy(cands[idx+1:], cands[idx:])
	cands[idx] = item
	return cands
}

// runIterQuery is the slot-based iterative query engine shared by FindNode,
// FindRecords, and AggregateRecords.
//
// Three independent tracks run in a single-goroutine event loop:
//
//	Good track  (PeerHealthGood,    queryAlpha=5 slots, 50 ms stagger on initial burst):
//	  Primary track.  A hit on this track causes immediate return to the caller;
//	  unknown and bad in-flight slots drain in a background goroutine.
//	  Termination: all slots idle AND candidate queue empty (or hit threshold reached).
//
//	Unknown track (PeerHealthUnknown, queryGamma=3 slots, 1 slot/200 ms):
//	  Secondary track.  Runs concurrently with the good track but in its own slot
//	  pool — it cannot steal good-track slots or delay good-track results.
//	  The query only waits for this track when the good track exhausted with no hit.
//	  A hit here causes the same immediate-return behaviour.
//
//	Bad track   (PeerHealthBad,     queryBeta=3 slots, 1 slot/s):
//	  Opportunistic probing.  Never blocks the caller; results are drained in the
//	  background goroutine after the good+unknown tracks finish.
//	  Unlike Good/Unknown, this track may dial through family back-off
//	  (lookupPeer) so XOR-close unreachable peers still get lucky retries.
//
// Parameters:
//
//	findValue=false  → use FindNode RPC (records always nil in output)
//	findValue=true   → use FindValueWithNodes RPC
//	hitThreshold=0   → exhaust good+unknown tracks (AggregateRecords mode)
//	hitThreshold>0   → return immediately once that many distinct records are collected
func (q *Query) runIterQuery(
	ctx context.Context,
	target a2al.NodeID,
	findValue bool,
	recType uint8,
	hitThreshold int,
) (outRecs []protocol.SignedRecord, outNodes []protocol.NodeInfo, err error) {
	n := q.n
	if q.trace != nil {
		q.trace.begin(n, target, findValue, recType, hitThreshold)
	}

	// ── Candidate pools ───────────────────────────────────────────────────
	// All three pools are owned exclusively by the main goroutine; no mutexes
	// are required because every read/write occurs in the main event loop.
	var goodCands []reachCandItem    // PeerHealthGood
	var unknownCands []reachCandItem // PeerHealthUnknown
	var badCands []badCandItem       // PeerHealthBad

	// In-flight slot counts — incremented here, decremented when resultCh receives.
	goodInFlight, unknownInFlight, badInFlight := 0, 0, 0

	// queried prevents the same peer from being contacted by multiple tracks.
	queried := make(map[string]struct{})
	// respondedCount tracks peers that sent a real reply (r.from != zero),
	// regardless of whether they held any records.  This is the measure of
	// query thoroughness: timed-out or errored probes do not count because
	// silence is not evidence of absence.
	var respondedCount int
	defer func() { q.nodesQueried = respondedCount }()
	tryMark := func(k string) bool {
		if _, ok := queried[k]; ok {
			return false
		}
		queried[k] = struct{}{}
		return true
	}

	// addCand classifies ni and appends it to the appropriate pool.
	// Must be called from the main goroutine only.
	addCand := func(ni protocol.NodeInfo, wave int) {
		k := infoKey(ni)
		if k == "" {
			return
		}
		var id a2al.NodeID
		copy(id[:], ni.NodeID)
		if id == n.nid {
			return
		}
		// Exclude nodes with an in-flight punch attempt from all tracks.
		// They are not yet reachable via any path; occupying a slot would block
		// useful candidates and produce guaranteed failures.
		if n.IsPunching(id) {
			if q.trace != nil {
				q.trace.SkipPunch++
			}
			return
		}
		if _, ok := n.lookupPeer(id); !ok {
			if q.trace != nil {
				q.trace.SkipNoAddr++
			}
			return
		}
		if !tryMark(k) {
			return
		}
		dist := xorNodeID(id, target)
		switch n.PeerHealthOf(id) {
		case PeerHealthGood:
			goodCands = insertReach(goodCands, reachCandItem{ni: cloneNI(ni), dist: dist, wave: wave})
		case PeerHealthBad:
			lf, ta := n.peerHealthForSort(id)
			badCands = insertBad(badCands, badCandItem{
				ni: cloneNI(ni), dist: dist, lastFailure: lf, totalAttempts: ta, wave: wave,
			})
		default: // Unknown
			unknownCands = insertReach(unknownCands, reachCandItem{ni: cloneNI(ni), dist: dist, wave: wave})
		}
	}

	// Seed candidate pools from the local routing table with independent per-track
	// caps (Good, Unknown, Bad). This prevents >64 Bad entries from starving the
	// Good/Unknown tracks while still seeding XOR-closest Bad peers for rate-limited
	// retries and speculative ICE punch.
	for _, ni := range n.tabNearestSeed(target, routing.K*2) {
		n.absorbNodeInfo(ni, a2al.NodeID{}) // local table: no specific source
		addCand(ni, 0)
	}
	if q.trace != nil {
		q.trace.Seeded = len(goodCands) + len(unknownCands) + len(badCands)
	}

	// ── Accumulators ──────────────────────────────────────────────────────
	hitMerged := make(map[string]protocol.SignedRecord)

	// For AggregateRecords (hitThreshold==0) seed hitMerged with locally-cached
	// records so they appear in the output alongside network results even when
	// no remote node returns them. The network query always runs without a
	// local-cache fast path so new publishers are discovered.
	if findValue && hitThreshold == 0 {
		now := time.Now()
		for _, rec := range filterRecordsAuth(n, target, n.store.GetAll(target, recType, now), now) {
			hitMerged[aggregateDedupeKey(rec)] = rec
		}
	}

	hitReached := false
	allSeen := make(map[string]protocol.NodeInfo)

	// pathCands accumulates nodes that responded to FindValue but returned no
	// records (sorted by XOR distance ascending).  Used for path caching in
	// FindRecords mode (findValue=true, hitThreshold>0).
	var pathCands []reachCandItem

	// ── RPC helpers ───────────────────────────────────────────────────────
	// Buffered channel: holds results from all in-flight goroutines without blocking.
	resultCh := make(chan slotRes, queryAlpha+queryGamma+queryBeta+4)

	doRPC := func(ni protocol.NodeInfo, track int, wave int, dist a2al.NodeID) {
		var id a2al.NodeID
		copy(id[:], ni.NodeID)
		base := slotRes{track: track, peer: id, dist: dist, wave: wave}
		addr, ok := queryDialAddr(n, id, track)
		if !ok {
			base.err = errNoDialAddr
			resultCh <- base
			return
		}
		base.addr = addr.String()
		pctx, cancel := context.WithTimeout(ctx, queryPeerTimeout)
		defer cancel()
		t0 := time.Now()
		if findValue {
			// subscribe=true only in AggregateRecords mode (hitThreshold==0): request
			// the peer to push future records via MsgDHTPush when they become available.
			recs, nodes, rpcErr := n.findValueWithNodesForID(pctx, id, addr, target, recType, hitThreshold == 0)
			base.rtt = time.Since(t0)
			if rpcErr != nil {
				// Bad-track RPC failure → speculative punch (lowest priority).
				if track == trackBad {
					if er := n.lookupEndpointRecord(id); er != nil {
						n.triggerPunch(id, er, PunchPriorityLowest)
					}
				}
				base.err = rpcErr
				resultCh <- base
				return
			}
			base.recs, base.nodes, base.from = recs, nodes, id
			resultCh <- base
		} else {
			nodes, rpcErr := n.findNodeForID(pctx, id, addr, target)
			base.rtt = time.Since(t0)
			if rpcErr != nil {
				// Bad-track RPC failure → speculative punch (lowest priority).
				if track == trackBad {
					if er := n.lookupEndpointRecord(id); er != nil {
						n.triggerPunch(id, er, PunchPriorityLowest)
					}
				}
				base.err = rpcErr
				resultCh <- base
				return
			}
			base.nodes, base.from = nodes, id
			resultCh <- base
		}
	}

	launchGood := func(item reachCandItem, delay time.Duration) {
		goodInFlight++
		go func(item reachCandItem, delay time.Duration) {
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					var id a2al.NodeID
					copy(id[:], item.ni.NodeID)
					resultCh <- slotRes{track: trackGood, peer: id, dist: item.dist, wave: item.wave, err: ctx.Err()}
					return
				}
			}
			doRPC(item.ni, trackGood, item.wave, item.dist)
		}(item, delay)
	}

	launchUnknown := func(item reachCandItem) {
		unknownInFlight++
		go func() { doRPC(item.ni, trackUnknown, item.wave, item.dist) }()
	}

	launchBad := func(item badCandItem) {
		badInFlight++
		go func() { doRPC(item.ni, trackBad, item.wave, item.dist) }()
	}

	// Initial fill of good slots with stagger to smooth the UDP burst.
	// Subsequent refills happen at the top of the main loop (delay=0).
	{
		fill := min(queryAlpha, len(goodCands))
		for i := 0; i < fill; i++ {
			item := goodCands[0]
			goodCands = goodCands[1:]
			launchGood(item, time.Duration(i)*querySlotStagger)
		}
	}

	unknownTicker := time.NewTicker(queryUnknownInterval)
	defer unknownTicker.Stop()
	badTicker := time.NewTicker(queryBadInterval)
	defer badTicker.Stop()

	processResult := func(r slotRes) {
		if r.from != (a2al.NodeID{}) {
			respondedCount++ // count every peer that sent a real reply
		}
		for _, ni := range r.nodes {
			n.absorbNodeInfo(ni, r.from) // r.from = NodeID of peer that returned ni
			if k := infoKey(ni); k != "" {
				allSeen[k] = cloneNI(ni)
			}
			addCand(ni, r.wave+1)
		}
		var recsOK []protocol.SignedRecord
		if findValue {
			// Track nodes that responded but held no records; used for path caching.
			if hitThreshold > 0 && r.from != (a2al.NodeID{}) && len(r.recs) == 0 {
				dist := xorNodeID(r.from, target)
				pathCands = insertReach(pathCands, reachCandItem{
					ni:   protocol.NodeInfo{NodeID: append([]byte(nil), r.from[:]...)},
					dist: dist,
					wave: r.wave,
				})
			}
			if len(r.recs) > 0 {
				now := time.Now()
				recsOK = filterRecordsAuth(n, target, r.recs, now)
				for _, rec := range recsOK {
					dk := aggregateDedupeKey(rec)
					if prev, ok := hitMerged[dk]; !ok || protocol.RecordIsNewer(rec, prev) {
						hitMerged[dk] = rec
					}
				}
				if hitThreshold > 0 && len(hitMerged) >= hitThreshold {
					hitReached = true
				}
			}
		}
		if q.trace != nil {
			q.trace.recordHop(r, findValue, recsOK)
		}
	}

	// ── Main event loop ───────────────────────────────────────────────────
	// Exit conditions:
	//   hitReached=true  → immediate return (background drain handles in-flight)
	//   goodDone && unknownDone → all reachable candidates exhausted (bad is background)
mainLoop:
	for {
		// Eagerly fill good slots.  Handles both normal slot refill and the case
		// where processResult → addCand grew goodCands from an incoming result.
		for !hitReached && goodInFlight < queryAlpha && len(goodCands) > 0 {
			item := goodCands[0]
			goodCands = goodCands[1:]
			launchGood(item, 0)
		}

		goodDone := goodInFlight == 0 && len(goodCands) == 0
		unknownDone := unknownInFlight == 0 && len(unknownCands) == 0

		if hitReached || (goodDone && unknownDone) {
			break mainLoop
		}
		if ctx.Err() != nil {
			break mainLoop
		}

		select {
		case <-ctx.Done():
			break mainLoop

		case r := <-resultCh:
			switch r.track {
			case trackGood:
				goodInFlight--
			case trackUnknown:
				unknownInFlight--
			case trackBad:
				badInFlight--
			}
			processResult(r)

		case <-unknownTicker.C:
			// Launch one unknown slot when capacity allows and no hit yet.
			if !hitReached && unknownInFlight < queryGamma && len(unknownCands) > 0 {
				item := unknownCands[0]
				unknownCands = unknownCands[1:]
				launchUnknown(item)
			}

		case <-badTicker.C:
			// Launch one bad-track slot opportunistically.
			if !hitReached && badInFlight < queryBeta && len(badCands) > 0 {
				item := badCands[0]
				badCands = badCands[1:]
				launchBad(item)
			}
		}
	}

	// Background drain for any in-flight goroutines that are still running.
	// This covers: (a) early return when hitReached=true, (b) bad-track slots
	// still running when good+unknown tracks finish.
	totalInFlight := goodInFlight + unknownInFlight + badInFlight
	if totalInFlight > 0 {
		go func(total int) {
			deadline := time.NewTimer(queryPeerTimeout + 500*time.Millisecond)
			defer deadline.Stop()
			for drained := 0; drained < total; {
				select {
				case r := <-resultCh:
					drained++
					for _, ni := range r.nodes {
						n.absorbNodeInfo(ni, r.from)
					}
					if findValue {
						for _, rec := range r.recs {
							_ = n.LocalStorePut(target, rec)
						}
					}
				case <-deadline.C:
					return
				}
			}
		}(totalInFlight)
	}

	// Build outputs.
	outRecs = make([]protocol.SignedRecord, 0, len(hitMerged))
	for _, r := range hitMerged {
		outRecs = append(outRecs, r)
	}

	outNodes = sortedByDistance(allSeen, target)
	if len(outNodes) > routing.K {
		outNodes = outNodes[:routing.K]
	}

	if q.trace != nil {
		stop := "exhausted"
		if hitReached {
			stop = "hit"
		}
		if ctx.Err() != nil {
			stop = "deadline"
		}
		q.trace.finish(stop, respondedCount, outNodes, target)
	}

	if findValue && len(outRecs) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, outNodes, err
		}
		return nil, outNodes, ErrNoMatchingRecords
	}

	// Path caching: after a successful FindRecords network query,
	// cache the found records at the XOR-closest path node that responded but
	// had no record.  For sovereign records a publisher Ping verifies the record
	// is still live before spreading it; non-sovereign records are cached directly.
	// A single async StoreAt keeps amplification minimal.
	if findValue && hitThreshold > 0 && len(outRecs) > 0 && len(pathCands) > 0 {
		var pcID a2al.NodeID
		copy(pcID[:], pathCands[0].ni.NodeID)
		recs := outRecs
		go func() {
			pctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
			defer cancel()

			// For sovereign records, verify the publisher is still alive before
			// propagating to a new node.  Prefer the address declared in the record
			// itself so hosted-agent AIDs (not in the routing table) are reachable.
			// Ping failure is softened by a freshness check: a record whose age is
			// less than TTL/2 implies the publisher renewed it recently enough.
			//
			// Endpoint lookup is endpoint-record-only: ownerKey (NodeID of the
			// publishing AID) is not looked up in the routing table because hosted
			// agents are absent from it.  If no endpoint is known and the record is
			// stale, skip path-caching for this record rather than pinging blindly.
			for _, rec := range recs {
				if protocol.RecordCategory(rec.RecType) != protocol.CategorySovereign {
					continue
				}
				ownerKey := a2al.NodeIDFromAddress(func() a2al.Address {
					var a a2al.Address
					copy(a[:], rec.Address)
					return a
				}())
				var pubAddr net.Addr
				if a := recordEndpointAddr(rec); a != nil {
					pubAddr = a
				} else {
					for _, sr := range n.LocalStoreGet(ownerKey, protocol.RecTypeEndpoint) {
						if a := recordEndpointAddr(sr); a != nil {
							pubAddr = a
							break
						}
					}
				}
				recordFresh := time.Since(time.Unix(int64(rec.Timestamp), 0)) < time.Duration(rec.TTL)*time.Second/2
				if recordFresh {
					continue // publisher renewed recently; treat as alive without consuming pctx
				}
				if pubAddr == nil {
					return
				}
				if err := n.Ping(pctx, pubAddr); err != nil {
					return
				}
			}

			addr, ok := n.lookupPeer(pcID)
			if !ok {
				return
			}
			for _, rec := range recs {
				_, _, _, _, _ = n.storeAtForID(pctx, pcID, addr, target, rec)
			}
		}()
	}

	return outRecs, outNodes, nil
}

// ── Public query methods ──────────────────────────────────────────────────────

// FindNode runs iterative FIND_NODE until the good+unknown candidate pools are
// exhausted.  Returns the K XOR-closest nodes discovered.
func (q *Query) FindNode(ctx context.Context, target a2al.NodeID) ([]protocol.NodeInfo, error) {
	if q.n == nil {
		return nil, errors.New("dht: nil node")
	}
	_, nodes, err := q.runIterQuery(ctx, target, false, 0, 0)
	if err != nil && !errors.Is(err, ErrNoMatchingRecords) {
		return nodes, err
	}
	return nodes, nil
}

// ErrNoEndpoint is returned when iterative FIND_VALUE does not yield a valid
// endpoint record.
var ErrNoEndpoint = errors.New("dht: no endpoint record")

// ErrNoMatchingRecords is returned when FindRecords / AggregateRecords find
// nothing for the filter.
var ErrNoMatchingRecords = errors.New("dht: no matching records")

var errNoDialAddr = errors.New("dht: no dial addr")

// queryDialAddr is the control-plane dial gate for one iterative-query slot.
// Good and Unknown honor family back-off. The Bad track may fall back to
// lookupPeer so XOR-close unreachable peers still get rate-limited retries.
func queryDialAddr(n *Node, id a2al.NodeID, track int) (net.Addr, bool) {
	addr, ok := n.lookupPeerHealthAware(id)
	if ok {
		return addr, true
	}
	if track == trackBad {
		return n.lookupPeer(id)
	}
	return nil, false
}

func filterRecordsAuth(n *Node, targetKey a2al.NodeID, recs []protocol.SignedRecord, now time.Time) []protocol.SignedRecord {
	var out []protocol.SignedRecord
	for _, r := range recs {
		if err := protocol.VerifySignedRecord(r, now); err != nil {
			continue
		}
		if n.auth != nil {
			if err := n.auth(targetKey, r, now); err != nil {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

func aggregateDedupeKey(r protocol.SignedRecord) string {
	c := protocol.RecordCategory(r.RecType)
	if c == protocol.CategoryUnknown {
		c = protocol.CategorySovereign
	}
	switch c {
	case protocol.CategoryTopic:
		return "t:" + string(r.Pubkey)
	case protocol.CategoryMailbox:
		return "m:" + string(r.Pubkey) + "\x00" + string(r.Payload)
	default: // sovereign
		return "s:" + string(r.Address) + "\x00" + string([]byte{r.RecType})
	}
}

func mergeAggregate(into map[string]protocol.SignedRecord, recs []protocol.SignedRecord) {
	for _, r := range recs {
		k := aggregateDedupeKey(r)
		prev, ok := into[k]
		if !ok || protocol.RecordIsNewer(r, prev) {
			into[k] = r
		}
	}
}

// FindRecords runs iterative FIND_VALUE (recType 0 = all).
// Returns on the first valid record found (optimistic strategy).
// Local store is checked first; if a valid cached record exists the network is
// not queried.  The cache is transparently invalidated by the host layer when a
// subsequent connection attempt using the cached data fails.
//
// Network-discovered records are written into the local store so that
// subsequent lookupEndpointRecord calls (e.g. from the replication NAT track)
// can find them without another round-trip.
func (q *Query) FindRecords(ctx context.Context, target a2al.NodeID, recType uint8) ([]protocol.SignedRecord, error) {
	if q.n == nil {
		return nil, errors.New("dht: nil node")
	}
	now := time.Now()
	if local := q.n.store.GetAll(target, recType, now); len(local) > 0 {
		if out := filterRecordsAuth(q.n, target, local, now); len(out) > 0 {
			return out, nil
		}
	}
	// Wildcard queries (recType == 0) and traced diagnostics run directly
	// without coalescing so per-hop trace and multi-type results stay exact.
	if recType == 0 || q.trace != nil {
		recs, _, err := q.runIterQuery(ctx, target, true, recType, 1)
		if err == nil {
			for _, rec := range recs {
				_ = q.n.LocalStorePut(target, rec)
			}
		}
		return recs, err
	}
	return q.findRecordsCoalesced(ctx, target, recType)
}

func (q *Query) findRecordsCoalesced(ctx context.Context, target a2al.NodeID, recType uint8) ([]protocol.SignedRecord, error) {
	q.nodesQueried = 0
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n := q.n
	key := findRecordsKey{target: target, recType: recType}

	n.findInflightMu.Lock()
	if n.findInflight == nil {
		n.findInflight = make(map[findRecordsKey]*findRecordsCall)
	}
	call := n.findInflight[key]
	if call != nil {
		call.waiters++
		n.findInflightMu.Unlock()
	} else {
		baseCtx := n.ctx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		sharedCtx, sharedCancel := context.WithTimeout(baseCtx, findInflightCeiling)
		call = &findRecordsCall{
			done:    make(chan struct{}),
			cancel:  sharedCancel,
			waiters: 1,
		}
		n.findInflight[key] = call
		n.findInflightMu.Unlock()

		go func() {
			defer sharedCancel()
			qRun := NewQuery(n)
			recs, _, err := qRun.runIterQuery(sharedCtx, target, true, recType, 1)
			// Persist into the local store BEFORE closing call.done so every
			// woken waiter sees the record (and its pubkey) immediately via
			// LocalStoreGet with strict happens-before ordering.
			if err == nil {
				for _, rec := range recs {
					_ = n.LocalStorePut(target, rec)
				}
			}
			call.recs = recs
			call.nodesQueried = qRun.NodesContacted()
			call.err = err

			n.findInflightMu.Lock()
			if n.findInflight[key] == call {
				delete(n.findInflight, key)
			}
			n.findInflightMu.Unlock()
			close(call.done)
		}()
	}

	select {
	case <-call.done:
		q.nodesQueried = call.nodesQueried
		if call.err != nil {
			return nil, call.err
		}
		out := make([]protocol.SignedRecord, len(call.recs))
		copy(out, call.recs)
		return out, nil
	case <-ctx.Done():
		n.findInflightMu.Lock()
		call.waiters--
		if call.waiters == 0 {
			if n.findInflight[key] == call {
				delete(n.findInflight, key)
			}
			call.cancel()
		}
		n.findInflightMu.Unlock()
		return nil, ctx.Err()
	}
}

// AggregateRecords queries the network until the good+unknown candidate pools are
// exhausted, then merges and deduplicates all discovered records (Topic/Mailbox).
// Unlike FindRecords, there is no local-cache fast path: the network query always
// runs so that newly-joined publishers are discovered. Locally-cached records are
// seeded into the result set and merged with network results.
func (q *Query) AggregateRecords(ctx context.Context, target a2al.NodeID, recType uint8) ([]protocol.SignedRecord, error) {
	if q.n == nil {
		return nil, errors.New("dht: nil node")
	}
	// hitThreshold=0 → exhaust all good+unknown candidates.
	// Local store records are seeded into hitMerged at runIterQuery start.
	recs, _, err := q.runIterQuery(ctx, target, true, recType, 0)
	return recs, err
}

// Resolve runs iterative FIND_VALUE for target NodeID and returns a verified
// endpoint record.
func (q *Query) Resolve(ctx context.Context, target a2al.NodeID) (*protocol.EndpointRecord, error) {
	recs, err := q.FindRecords(ctx, target, protocol.RecTypeEndpoint)
	if err != nil {
		if errors.Is(err, ErrNoMatchingRecords) {
			return nil, ErrNoEndpoint
		}
		return nil, err
	}
	er, _, err := endpointFromRecords(recs)
	return er, err
}

// ResolveNetwork is Resolve without the local-store fast path: it always
// runs iterative FIND_VALUE. Network hits are written into the local store.
func (q *Query) ResolveNetwork(ctx context.Context, target a2al.NodeID) (*protocol.EndpointRecord, protocol.SignedRecord, error) {
	if q.n == nil {
		return nil, protocol.SignedRecord{}, errors.New("dht: nil node")
	}
	recs, _, err := q.runIterQuery(ctx, target, true, protocol.RecTypeEndpoint, 1)
	if err != nil {
		if errors.Is(err, ErrNoMatchingRecords) {
			return nil, protocol.SignedRecord{}, ErrNoEndpoint
		}
		return nil, protocol.SignedRecord{}, err
	}
	for _, rec := range recs {
		_ = q.n.LocalStorePut(target, rec)
	}
	return endpointFromRecords(recs)
}

func endpointFromRecords(recs []protocol.SignedRecord) (*protocol.EndpointRecord, protocol.SignedRecord, error) {
	now := time.Now()
	for _, rec := range recs {
		if rec.RecType != protocol.RecTypeEndpoint {
			continue
		}
		if err := protocol.VerifySignedRecord(rec, now); err != nil {
			continue
		}
		er, err := protocol.ParseEndpointRecord(rec)
		if err == nil {
			return &er, rec, nil
		}
	}
	return nil, protocol.SignedRecord{}, ErrNoEndpoint
}
