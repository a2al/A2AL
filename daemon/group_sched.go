// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/logedge"
)

const (
	alignProbeStart   = 5 * time.Second
	alignProbeMax     = 2 * time.Minute
	alignPeerCooldown = 2 * time.Second
	// alignFailCooldown sinks a peer that just failed to the back of this
	// round's candidate order. Purely local: skipping a center affects only
	// this node, never the room. Deep dial backoff stays in the conn pool.
	alignFailCooldown = 60 * time.Second
	alignSmallRoomMax = 4 // including self
	alignLargeWant    = 2
	alignTickPeriod   = 1 * time.Second
	alignGroupTimeout = 60 * time.Second
	alignSweepPeriod  = 15 * time.Minute
	// alignFailLogRepeat is the Hold pulse for an unchanged align/center fail.
	alignFailLogRepeat = 2 * time.Minute
)

type alignGroupKey struct {
	aid a2al.Address
	gid [32]byte
}

type alignPeerKey struct {
	local, peer a2al.Address
	gid         [32]byte
}

type alignGroupState struct {
	due          time.Time
	backoff      time.Duration
	rotate       uint32
	authored     bool
	running      bool
	lastSyncPeer a2al.Address
	received     bool
	// centerDuty is the last derived push obligation for this replica.
	// Known is false until the first evaluation, so a small room's first
	// "not on duty" does not log as a step-down.
	centerDuty      bool
	centerDutyKnown bool
}

type alignPeerState struct {
	lastSync time.Time
	lastFail time.Time
	// pulledAt is when this peer last dialled us for this group. Push duty
	// follows whoever actually treats us as their rendezvous, so it moves on
	// its own when the chain slides.
	pulledAt time.Time
	// peerEntryCount is what the peer's Have reported last time we aligned:
	// strictly "it had N entries when I last saw it". This is what a writer
	// is shown, so nothing inferred may be mixed into it.
	peerEntryCount uint64
	// peerCoveredCount additionally assumes a completed round left the peer
	// holding everything we advertised. Good enough to decide whether a push
	// would be redundant, too speculative to show anyone as evidence: the
	// final Give is never acknowledged, so this can overshoot.
	peerCoveredCount uint64
	inflight         bool
}

func (d *Daemon) ensureAlignMaps() {
	if d.alignGroups == nil {
		d.alignGroups = make(map[alignGroupKey]*alignGroupState)
	}
	if d.alignPeers == nil {
		d.alignPeers = make(map[alignPeerKey]*alignPeerState)
	}
}

// kickAlignAID marks every local replica of aid due immediately.
// Liveness edges (register, heartbeat, network recovery) call this.
func (d *Daemon) kickAlignAID(aid a2al.Address) {
	if d.groups == nil {
		return
	}
	metas, err := d.groups.List(aid)
	if err != nil || len(metas) == 0 {
		return
	}
	now := time.Now()
	d.alignMu.Lock()
	d.ensureAlignMaps()
	for _, meta := range metas {
		st := d.groupStateLocked(aid, meta.ID())
		st.due = now
		if st.backoff == 0 {
			st.backoff = alignProbeStart
		}
	}
	d.alignMu.Unlock()
}

// wakeAlignGroupsForPeer immediately pulls due=now for every tracked group
// containing remote (and clears remote's local 60s skip cooldown) when a
// strictly newer signed 0x01 seq+1 is observed for remote. Keeps dormant 30m
// cold rooms responsive within one alignTick when a member comes back online.
func (d *Daemon) wakeAlignGroupsForPeer(remote a2al.Address) {
	if d == nil || remote == (a2al.Address{}) {
		return
	}
	var indexed []alignGroupKey
	if d.groups != nil {
		indexed = d.groups.LoadedSharedGroupsForPeer(remote)
	}
	now := time.Now()
	d.alignMu.Lock()
	defer d.alignMu.Unlock()
	if len(d.alignGroups) == 0 {
		return
	}
	for _, k := range indexed {
		if st := d.alignGroups[k]; st != nil {
			st.due = now
			st.backoff = alignProbeStart
		}
		if ps := d.alignPeers[alignPeerKey{k.aid, remote, k.gid}]; ps != nil {
			ps.lastFail = time.Time{}
		}
	}
	for pk, ps := range d.alignPeers {
		if pk.peer == remote {
			ps.lastFail = time.Time{}
			if st := d.alignGroups[alignGroupKey{pk.local, pk.gid}]; st != nil {
				st.due = now
				st.backoff = alignProbeStart
			}
		}
	}
}

// settleGroupLive is the pathLive settler for Group sync: when a Mode A
// connection between (local, remote) becomes live (outbound or borrowable
// bidirectional inbound), opportunistically align any shared group replicas
// over that existing live connection.
//
// Strictly live-only: never calls acquire, never calls resolveEndpoint, never
// dials, and never alters decentralized target-selection order. Protected by
// peerRecentlySynced (alignPeerCooldown) and markPeerInflight to prevent
// live-edge storms or duplicate concurrent streams.
func (d *Daemon) settleGroupLive(ctx context.Context, local, remote a2al.Address) {
	if d.groups == nil || local == remote || local == (a2al.Address{}) || remote == (a2al.Address{}) {
		return
	}
	if d.isLocalAID(remote) {
		return
	}
	if conn, _ := d.liveGroupConn(local, remote); conn == nil {
		return
	}
	gids := d.groups.SharedGroupIDs(local, remote)
	if len(gids) == 0 {
		return
	}
	for _, gid := range gids {
		if ctx.Err() != nil {
			return
		}
		if d.peerRecentlySynced(local, remote, gid) {
			continue
		}
		s, err := d.groups.Open(local, gid)
		if err != nil || s.EntryCount() == 0 {
			continue
		}
		if !d.markPeerInflight(local, remote, gid) {
			continue
		}
		conn, isInbound := d.liveGroupConn(local, remote)
		if conn == nil {
			d.clearPeerInflight(local, remote, gid)
			return
		}
		_, _, _ = d.syncGroupOnLiveConn(ctx, gid, local, remote, s, conn, isInbound)
		d.clearPeerInflight(local, remote, gid)
	}
}

// kickAlignAuthored marks a self-write that must be pushed this round.
func (d *Daemon) kickAlignAuthored(aid a2al.Address, gid [32]byte) {
	now := time.Now()
	d.alignMu.Lock()
	d.ensureAlignMaps()
	st := d.groupStateLocked(aid, gid)
	st.authored = true
	st.due = now
	st.backoff = alignProbeStart
	d.alignMu.Unlock()
}

// noteAlignReceived returns information probing to the fast cadence without
// turning received entries into another fan-out trigger.
func (d *Daemon) noteAlignReceived(aid a2al.Address, gid [32]byte) {
	d.alignMu.Lock()
	d.ensureAlignMaps()
	st := d.groupStateLocked(aid, gid)
	st.backoff = alignProbeStart
	st.received = true
	if !st.authored {
		st.due = time.Now().Add(alignProbeStart)
	}
	d.alignMu.Unlock()
}

func (d *Daemon) groupStateLocked(aid a2al.Address, gid [32]byte) *alignGroupState {
	if d.alignGroups == nil {
		d.alignGroups = make(map[alignGroupKey]*alignGroupState)
	}
	k := alignGroupKey{aid, gid}
	st := d.alignGroups[k]
	if st == nil {
		st = &alignGroupState{backoff: alignProbeStart, due: time.Now()}
		d.alignGroups[k] = st
	}
	return st
}

func (d *Daemon) peerStateLocked(local, peer a2al.Address, gid [32]byte) *alignPeerState {
	if d.alignPeers == nil {
		d.alignPeers = make(map[alignPeerKey]*alignPeerState)
	}
	k := alignPeerKey{local, peer, gid}
	st := d.alignPeers[k]
	if st == nil {
		st = &alignPeerState{}
		d.alignPeers[k] = st
	}
	return st
}

// notePeerSync records that local and peer just completed a successful a2gp
// round, from either direction. Probe rounds skip this pair for 2s.
func (d *Daemon) notePeerSync(local, peer a2al.Address, gid [32]byte) {
	now := time.Now()
	d.alignMu.Lock()
	d.ensureAlignMaps()
	fwd := d.peerStateLocked(local, peer, gid)
	fwd.lastSync = now
	fwd.lastFail = time.Time{}
	rev := d.peerStateLocked(peer, local, gid)
	rev.lastSync = now
	rev.lastFail = time.Time{}
	if st := d.alignGroups[alignGroupKey{local, gid}]; st != nil {
		st.lastSyncPeer = peer
	}
	if st := d.alignGroups[alignGroupKey{peer, gid}]; st != nil {
		st.lastSyncPeer = local
	}
	d.alignMu.Unlock()

	if d.logEdge == nil {
		return
	}
	r := d.logEdge.Clear(alignLogKey(peer))
	if r.Event == logedge.Fall {
		d.log.Debug("group peer recovered",
			"group", hex.EncodeToString(gid[:4]),
			"peer", hex.EncodeToString(peer[:4]),
			"streak", r.Streak)
	}
}

// notePeerRound records what a completed a2gp round taught us about the peer's
// replica. Together these two counts are the whole push condition — no
// generation ledger, and nothing that can be wrongly cleared.
//
// The two are kept apart on purpose. Scheduling may lean on the optimistic
// count, because guessing wrong there only costs a redundant or delayed push.
// Reporting must not, because a writer reading an inferred number as an
// observation is exactly the delivery assumption this design refuses.
func (d *Daemon) notePeerRound(local, peer a2al.Address, gid [32]byte, stats groupSyncStats) {
	d.alignMu.Lock()
	d.ensureAlignMaps()
	st := d.peerStateLocked(local, peer, gid)
	if stats.PeerHave > st.peerEntryCount {
		st.peerEntryCount = stats.PeerHave
	}
	covered := stats.PeerHave
	if stats.LocalHave > covered {
		covered = stats.LocalHave
	}
	if covered > st.peerCoveredCount {
		st.peerCoveredCount = covered
	}
	d.alignMu.Unlock()
}

// notePeerPull records that the peer dialled us for this group.
func (d *Daemon) notePeerPull(local, peer a2al.Address, gid [32]byte) {
	d.alignMu.Lock()
	d.ensureAlignMaps()
	d.peerStateLocked(local, peer, gid).pulledAt = time.Now()
	d.alignMu.Unlock()
}

// replicaHead reports how many entries we last saw peer holding, and when.
// It is strictly an observation; a peer we have never aligned with returns
// false rather than a zero that could be read as "empty" or "not delivered".
func (d *Daemon) replicaHead(local, peer a2al.Address, gid [32]byte) (uint64, time.Time, bool) {
	d.alignMu.Lock()
	defer d.alignMu.Unlock()
	st := d.alignPeers[alignPeerKey{local, peer, gid}]
	if st == nil || st.lastSync.IsZero() {
		return 0, time.Time{}, false
	}
	return st.peerEntryCount, st.lastSync, true
}

// notePeerFail records a local alignment failure. The peer is not dropped,
// only pushed behind the healthy candidates for alignFailCooldown, after which
// it is probed again — recovery needs no announcement from anyone.
func (d *Daemon) notePeerFail(local, peer a2al.Address, gid [32]byte) {
	d.alignMu.Lock()
	d.ensureAlignMaps()
	d.peerStateLocked(local, peer, gid).lastFail = time.Now()
	d.alignMu.Unlock()
}

// coolingPeersLocked returns the subset of peers that failed recently.
func (d *Daemon) coolingPeersLocked(local a2al.Address, gid [32]byte, peers []a2al.Address) map[a2al.Address]struct{} {
	now := time.Now()
	var out map[a2al.Address]struct{}
	for _, p := range peers {
		st := d.alignPeers[alignPeerKey{local, p, gid}]
		if st == nil || st.lastFail.IsZero() || now.Sub(st.lastFail) >= alignFailCooldown {
			continue
		}
		if out == nil {
			out = make(map[a2al.Address]struct{}, len(peers))
		}
		out[p] = struct{}{}
	}
	return out
}

func (d *Daemon) runGroupAlignSweep(ctx context.Context) {
	tick := time.NewTicker(alignTickPeriod)
	sweep := time.NewTicker(alignSweepPeriod)
	defer tick.Stop()
	defer sweep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.alignTick(ctx)
			d.centerPushTick(ctx)
		case <-sweep.C:
			d.alignAliveAIDs(ctx)
		}
	}
}

func (d *Daemon) alignTick(ctx context.Context) {
	now := time.Now()
	type job struct {
		aid a2al.Address
		gid [32]byte
	}
	var jobs []job
	d.alignMu.Lock()
	for k, st := range d.alignGroups {
		// A self-write is itself proof that the local agent is active. Keep
		// heartbeat gating only for daemon-initiated periodic probing.
		hasHeartbeat := false
		if !st.authored {
			hasHeartbeat = d.aidHasHeartbeat(k.aid)
		}
		if !shouldRunAlign(st, now, hasHeartbeat) {
			continue
		}
		st.running = true
		jobs = append(jobs, job{k.aid, k.gid})
	}
	d.alignMu.Unlock()

	for _, j := range jobs {
		go d.alignRound(ctx, j.aid, j.gid)
	}
}

func shouldRunAlign(st *alignGroupState, now time.Time, hasHeartbeat bool) bool {
	if st == nil || st.running {
		return false
	}
	if !st.authored && !hasHeartbeat {
		return false
	}
	return st.authored || !now.Before(st.due)
}

func (d *Daemon) alignRound(ctx context.Context, aid a2al.Address, gid [32]byte) {
	defer func() {
		d.alignMu.Lock()
		if st := d.alignGroups[alignGroupKey{aid, gid}]; st != nil {
			st.running = false
		}
		d.alignMu.Unlock()
	}()

	s, err := d.groups.Open(aid, gid)
	if err != nil {
		d.alignMu.Lock()
		delete(d.alignGroups, alignGroupKey{aid, gid})
		d.alignMu.Unlock()
		return
	}
	// An empty replica is a join that has not pulled yet. Outbound for that
	// state is the join probe, not the regular align loop.
	if s.EntryCount() == 0 {
		d.finishRound(aid, gid, false, true, false, 0)
		return
	}
	ms, err := s.Members()
	if err != nil {
		d.finishRound(aid, gid, false, false, false, 0)
		return
	}
	members := ms.All()
	others := alignMemberList(members, aid)
	chain := centerChain(gid, members)
	localHave := uint64(s.EntryCount())
	needAnchored := 1
	if len(others)+1 > alignSmallRoomMax {
		needAnchored = alignLargeWant
	}
	nr := d.disableRelayDefault()

	d.alignMu.Lock()
	st := d.groupStateLocked(aid, gid)
	authored := st.authored
	st.authored = false
	st.received = false
	rotate := st.rotate
	if len(others)+1 > alignSmallRoomMax {
		st.rotate++
	}
	lastSyncPeer := st.lastSyncPeer
	cooling := d.coolingPeersLocked(aid, gid, others)
	d.alignMu.Unlock()

	// Augment cooling off alignMu with daemon-wide passive absence facts
	// (connPool backoff / ErrNoEndpoint / ErrNoAgent) so large rooms immediately
	// try healthy backup centers first without ever dropping absent peers or
	// biasing candidate order by hot connections.
	cooling = d.augmentCoolingPeers(aid, others, nr, cooling)
	order := alignCandidateOrder(others, chain, rotate, lastSyncPeer, cooling)

	targets := pickAlignTargets(order)
	if len(targets) == 0 {
		d.finishRound(aid, gid, authored, true, false, 0)
		return
	}

	// Derive coldAge from the local replica's latest entry timestamp when not
	// authored this round. Dormant historical rooms (>= peerObsColdRoomAge)
	// skip the 90s rapid solo burst after restart or netchange.
	var coldAge time.Duration
	if !authored {
		if ts := s.LastEntryTS(); ts > 0 {
			obsNow := time.Now()
			if d.peerObs != nil {
				obsNow = d.peerObs.now()
			}
			if age := obsNow.Sub(time.UnixMilli(ts)); age >= peerObsColdRoomAge {
				coldAge = age
			}
		}
	}

	queue := append([]a2al.Address(nil), targets...)
	queued := make(map[a2al.Address]struct{}, len(others))
	for _, peer := range queue {
		queued[peer] = struct{}{}
	}
	tried := make(map[a2al.Address]struct{}, len(others))
	okAll := true
	deferred := false
	received := 0
	succeededPeers := 0
	transientFails := 0
	extra := 0
	gctx, cancel := context.WithTimeout(ctx, alignGroupTimeout)
	defer cancel()

	for qi := 0; qi < len(queue); qi++ {
		peer := queue[qi]
		if _, seen := tried[peer]; seen {
			continue
		}
		tried[peer] = struct{}{}

		if !authored && d.peerRecentlySynced(aid, peer, gid) {
			deferred = true
			continue
		}
		if !d.markPeerInflight(aid, peer, gid) {
			deferred = true
			continue
		}
		anchoredBefore := d.coveredPeerCount(aid, gid, others, localHave) >= needAnchored
		opts := groupSyncOpts{
			background: true,
			anchored:   anchoredBefore,
			authored:   authored,
			coldAge:    coldAge,
		}
		n, serr := d.alignWithPeerOpts(gctx, aid, gid, peer, s, opts)
		d.clearPeerInflight(aid, peer, gid)
		received += n
		if serr != nil {
			okAll = false
			if !errors.Is(serr, errGroupPeerInBackoff) {
				d.notePeerFail(aid, peer, gid)
				d.logAlignPeerFail("group align: peer failed", peer, gid, serr)
				if !d.isAbsentPeerFailure(aid, peer, nr, serr) {
					transientFails++
				}
			}
			if cand, next, ok := nextQueuedCandidate(order, extra, queued); ok {
				extra = next
				queued[cand] = struct{}{}
				queue = append(queue, cand)
			}
			continue
		}
		succeededPeers++
		d.notePeerSync(aid, peer, gid)
		if n > 0 {
			d.log.Info("group align: caught up",
				"aid", hex.EncodeToString(aid[:4]),
				"group", hex.EncodeToString(gid[:4]),
				"peer", hex.EncodeToString(peer[:4]), "new", n)
		}
	}

	// Decouple room cadence from absent members when enough online peers already
	// hold localHave and every failure in this round was an absent/backoff peer
	// (no transient online failures). Solo-held / unanchored rooms keep their
	// fast cadence and never give up.
	coveredNow := d.coveredPeerCount(aid, gid, others, localHave)
	allOthersTried := len(tried) >= len(others)
	anchoredNow := coveredNow >= needAnchored || (coveredNow >= 1 && allOthersTried)
	reqSucceeded := needAnchored
	if allOthersTried && reqSucceeded > 1 {
		reqSucceeded = 1
	}
	roomOK := okAll || (anchoredNow && transientFails == 0 && succeededPeers >= reqSucceeded)
	var minBackoffWait time.Duration
	if !roomOK && !deferred && len(tried) > 0 && allOthersTried && transientFails == 0 && succeededPeers == 0 {
		minBackoffWait = d.minPeerBackoffRemaining(aid, tried, nr, anchoredNow, coldAge)
	}
	d.finishRoundWithMinWait(aid, gid, authored, roomOK, deferred, received, minBackoffWait)
}

func (d *Daemon) minPeerBackoffRemaining(local a2al.Address, peers map[a2al.Address]struct{}, nr, anchored bool, coldAge time.Duration) time.Duration {
	var minRem time.Duration
	for p := range peers {
		var pRem time.Duration
		if d.connPool != nil {
			if r := d.connPool.backoffRemaining(local, p, nr); r > pRem {
				pRem = r
			}
		}
		if d.peerObs != nil {
			if r := d.peerObs.noEndpointRemainingFor(p, anchored, coldAge); r > pRem {
				pRem = r
			}
			if r := d.peerObs.noAgentRemaining(p); r > pRem {
				pRem = r
			}
		}
		if pRem <= 0 {
			return 0
		}
		if minRem == 0 || pRem < minRem {
			minRem = pRem
		}
	}
	if minRem > alignProbeMax {
		minRem = alignProbeMax
	}
	return minRem
}

func (d *Daemon) augmentCoolingPeers(local a2al.Address, peers []a2al.Address, nr bool, cooling map[a2al.Address]struct{}) map[a2al.Address]struct{} {
	for _, p := range peers {
		if _, already := cooling[p]; already {
			continue
		}
		cool := false
		if d.connPool != nil && d.connPool.inBackoff(local, p, nr) {
			cool = true
		} else if d.peerObs != nil && d.peerObs.hasRecentAbsentSignal(p) {
			cool = true
		}
		if !cool {
			continue
		}
		if cooling == nil {
			cooling = make(map[a2al.Address]struct{}, len(peers))
		}
		cooling[p] = struct{}{}
	}
	return cooling
}

func (d *Daemon) coveredPeerCount(local a2al.Address, gid [32]byte, others []a2al.Address, localHave uint64) int {
	if localHave == 0 {
		return 0
	}
	d.alignMu.Lock()
	defer d.alignMu.Unlock()
	covered := 0
	for _, p := range others {
		if st := d.alignPeers[alignPeerKey{local, p, gid}]; st != nil && st.peerCoveredCount >= localHave {
			covered++
		}
	}
	return covered
}

// isAbsentPeerFailure reports whether serr reflects a confirmed/persistent
// absent peer (ErrNoEndpoint, Hub ErrNoAgent, or persistent >=2 consecutive
// dial failures in connPool backoff) as opposed to a first transient glitch.
func (d *Daemon) isAbsentPeerFailure(local, peer a2al.Address, nr bool, serr error) bool {
	if errors.Is(serr, errGroupPeerInBackoff) || errors.Is(serr, dht.ErrNoEndpoint) || errors.Is(serr, host.ErrNoAgent) {
		return true
	}
	if d.connPool != nil && d.connPool.failCountInBackoff(local, peer, nr) >= 2 {
		return true
	}
	return false
}

func (d *Daemon) finishRound(aid a2al.Address, gid [32]byte, authored, okAll, deferred bool, received int) {
	d.finishRoundWithMinWait(aid, gid, authored, okAll, deferred, received, 0)
}

func (d *Daemon) finishRoundWithMinWait(aid a2al.Address, gid [32]byte, authored, okAll, deferred bool, received int, minWait time.Duration) {
	now := time.Now()
	d.alignMu.Lock()
	st := d.groupStateLocked(aid, gid)
	if st.received && received == 0 {
		received = 1
	}
	st.received = false
	st.backoff = nextAlignBackoff(st.backoff, received, authored || st.authored, okAll && !deferred)
	if st.authored {
		st.due = now
	} else if deferred {
		st.due = now.Add(alignTickPeriod)
	} else {
		wait := st.backoff
		if minWait > wait {
			wait = minWait
		}
		st.due = now.Add(wait)
	}
	d.alignMu.Unlock()
}

func (d *Daemon) peerRecentlySynced(local, peer a2al.Address, gid [32]byte) bool {
	d.alignMu.Lock()
	defer d.alignMu.Unlock()
	st := d.alignPeers[alignPeerKey{local, peer, gid}]
	return st != nil && !st.lastSync.IsZero() && time.Since(st.lastSync) < alignPeerCooldown
}

func (d *Daemon) markPeerInflight(local, peer a2al.Address, gid [32]byte) bool {
	d.alignMu.Lock()
	defer d.alignMu.Unlock()
	d.ensureAlignMaps()
	st := d.peerStateLocked(local, peer, gid)
	if st.inflight {
		return false
	}
	st.inflight = true
	return true
}

func (d *Daemon) clearPeerInflight(local, peer a2al.Address, gid [32]byte) {
	d.alignMu.Lock()
	if st := d.alignPeers[alignPeerKey{local, peer, gid}]; st != nil {
		st.inflight = false
	}
	d.alignMu.Unlock()
}

func (d *Daemon) alignWithPeer(ctx context.Context, local a2al.Address, gid [32]byte, peer a2al.Address, localStore *group.Store) (int, error) {
	return d.alignWithPeerOpts(ctx, local, gid, peer, localStore, groupSyncOpts{})
}

func (d *Daemon) alignWithPeerOpts(ctx context.Context, local a2al.Address, gid [32]byte, peer a2al.Address, localStore *group.Store, opts groupSyncOpts) (int, error) {
	d.regMu.RLock()
	isLocal := d.reg != nil && d.reg.Get(peer) != nil
	d.regMu.RUnlock()
	if isLocal {
		peerStore, err := d.groups.Open(peer, gid)
		if err != nil {
			return d.syncGroupWithOpts(ctx, gid, local, peer, opts)
		}
		prevPeer := peerStore.MaxSeq()
		prevLocal := localStore.MaxSeq()
		n, err := syncGroupLocalPipe(localStore, peerStore)
		if err != nil {
			return 0, err
		}
		got := int(localStore.MaxSeq() - prevLocal)
		// Same-daemon rounds hold both stores, so each side's head is a direct
		// observation rather than the peer's own account of itself. Record it
		// both ways: without this, replica_head for a co-resident member stays
		// at zero forever while lastSync keeps ticking, which reads as "peer
		// holds nothing" instead of the truth.
		localHave := uint64(localStore.EntryCount())
		peerHave := uint64(peerStore.EntryCount())
		d.notePeerRound(local, peer, gid, groupSyncStats{PeerHave: peerHave, LocalHave: localHave})
		d.notePeerRound(peer, local, gid, groupSyncStats{PeerHave: localHave, LocalHave: peerHave})
		if peerStore.MaxSeq() > prevPeer {
			d.notifyGroupNewEntries(peer, local, gid, peerStore, prevPeer)
		}
		if localStore.MaxSeq() > prevLocal {
			d.notifyGroupNewEntries(local, peer, gid, localStore, prevLocal)
		}
		_ = n
		return got, nil
	}
	return d.syncGroupWithOpts(ctx, gid, local, peer, opts)
}

func alignMemberList(members map[a2al.Address]group.MemberRole, self a2al.Address) []a2al.Address {
	var out []a2al.Address
	for m, role := range members {
		if m == self || role < group.RoleMember {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	return out
}

// alignCandidateOrder ranks every other member for this round: center chain
// order first (the rendezvous everyone else is converging on too), then the
// last successful peer and a rotating walk as the chainless fallback.
//
// chain may contain this node itself; only members present in others are kept,
// and others already excludes self.
//
// Peers in cooling sink to the back instead of being dropped, so the order
// always covers everyone and a round can never end up with no target. Large
// rooms never fall back to dialling all N-1 members: that is the O(N^2) cost
// centers exist to remove, and it gets worse exactly when the network is bad.
func alignCandidateOrder(others, chain []a2al.Address, rotate uint32, lastSync a2al.Address, cooling map[a2al.Address]struct{}) []a2al.Address {
	n := len(others)
	if n == 0 {
		return nil
	}
	in := make(map[a2al.Address]struct{}, n)
	for _, p := range others {
		in[p] = struct{}{}
	}
	seen := make(map[a2al.Address]struct{}, n)
	hot := make([]a2al.Address, 0, n)
	var cold []a2al.Address
	add := func(p a2al.Address) {
		if _, ok := in[p]; !ok {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		if _, c := cooling[p]; c {
			cold = append(cold, p)
			return
		}
		hot = append(hot, p)
	}
	for _, p := range chain {
		add(p)
	}
	add(lastSync)
	for i := 0; i < n; i++ {
		add(others[int(rotate+uint32(i))%n])
	}
	return append(hot, cold...)
}

// pickAlignTargets takes this round's targets off the candidate order.
// Small rooms take everyone; large rooms take the two leading candidates and
// leave the rest as replacements for failures.
func pickAlignTargets(order []a2al.Address) []a2al.Address {
	if len(order)+1 <= alignSmallRoomMax {
		return append([]a2al.Address(nil), order...)
	}
	if len(order) > alignLargeWant {
		return append([]a2al.Address(nil), order[:alignLargeWant]...)
	}
	return append([]a2al.Address(nil), order...)
}

// nextQueuedCandidate walks further down the candidate order to replace a
// target that just failed.
func nextQueuedCandidate(order []a2al.Address, start int, queued map[a2al.Address]struct{}) (a2al.Address, int, bool) {
	for i := start; i < len(order); i++ {
		cand := order[i]
		if _, exists := queued[cand]; exists {
			continue
		}
		return cand, i + 1, true
	}
	return a2al.Address{}, len(order), false
}

func alignLogKey(peer a2al.Address) string {
	return string(peer[:])
}

func alignFailSig(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, dht.ErrNoEndpoint):
		return "no_endpoint"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "other"
	}
}

func (d *Daemon) logAlignPeerFail(msg string, peer a2al.Address, gid [32]byte, err error) {
	var r logedge.Result
	if d.logEdge == nil {
		r = logedge.Result{Event: logedge.Rise, Streak: 1}
	} else {
		r = d.logEdge.Observe(alignLogKey(peer), alignFailSig(err))
	}
	if r.Event == logedge.Skip {
		return
	}
	d.log.Debug(msg,
		"group", hex.EncodeToString(gid[:4]),
		"peer", hex.EncodeToString(peer[:4]),
		"err", err,
		"streak", r.Streak,
		"suppressed", r.Suppressed)
}

// unknownGroupLogKey is local+gid, prefixed so it cannot collide with
// alignLogKey (raw 21-byte peer AID).
func unknownGroupLogKey(local a2al.Address, gid [32]byte) string {
	var b [2 + 21 + 32]byte
	b[0], b[1] = 'g', '/'
	copy(b[2:23], local[:])
	copy(b[23:], gid[:])
	return string(b[:])
}

func (d *Daemon) logUnknownGroupSync(local a2al.Address, gid [32]byte, err error) {
	var r logedge.Result
	if d.logEdge == nil {
		r = logedge.Result{Event: logedge.Rise, Streak: 1}
	} else {
		r = d.logEdge.Observe(unknownGroupLogKey(local, gid), "unknown_group")
	}
	if r.Event == logedge.Skip {
		return
	}
	d.log.Debug("group sync: unknown group",
		"id", hex.EncodeToString(gid[:4]),
		"aid", hex.EncodeToString(local[:4]),
		"err", err,
		"streak", r.Streak,
		"suppressed", r.Suppressed)
}

func (d *Daemon) clearUnknownGroupLog(local a2al.Address, gid [32]byte) {
	if d.logEdge == nil {
		return
	}
	r := d.logEdge.Clear(unknownGroupLogKey(local, gid))
	if r.Event != logedge.Fall {
		return
	}
	d.log.Debug("group sync: replica present",
		"id", hex.EncodeToString(gid[:4]),
		"aid", hex.EncodeToString(local[:4]),
		"streak", r.Streak)
}

func nextAlignBackoff(cur time.Duration, received int, authored, okAll bool) time.Duration {
	if received > 0 || authored {
		return alignProbeStart
	}
	if !okAll {
		if cur < alignProbeStart {
			return alignProbeStart
		}
		return cur
	}
	switch {
	case cur < 10*time.Second:
		return 10 * time.Second
	case cur < 30*time.Second:
		return 30 * time.Second
	case cur < time.Minute:
		return time.Minute
	default:
		return alignProbeMax
	}
}
