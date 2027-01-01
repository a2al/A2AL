// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"errors"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/host"
)

const (
	// peerObsMaxEntries bounds memory usage of the passive per-AID observation
	// book so long-running nodes that encounter many transient AIDs never leak.
	peerObsMaxEntries = 4096

	// peerObsNoEndpointAnchoredBase / Max bound independent ErrNoEndpoint
	// backoff when a room is already anchored by online peers covering localHave.
	peerObsNoEndpointAnchoredBase = connPoolBackoffBase // 15s
	peerObsNoEndpointAnchoredMax  = connPoolBackoffMax  // 5m

	// peerObsNoAgentBase / Max bound shared daemon-wide background backoff when
	// a signaling hub explicitly replies host.ErrNoAgent (target not registered).
	peerObsNoAgentBase = 30 * time.Second
	peerObsNoAgentMax  = connPoolBackoffMax // 5m

	// peerObsNoEndpointSoloGrace keeps a hot unanchored (solo-held) room on its
	// full 5s probe cadence during the first 90s of continuous ErrNoEndpoint
	// before ramping smoothly (15s→30s→1m→2m→5m→15m→30m cap, never stopping).
	peerObsNoEndpointSoloGrace    = 90 * time.Second
	peerObsNoEndpointSoloShortMax = 2 * time.Minute
	peerObsNoEndpointSoloColdMax  = 30 * time.Minute

	// peerObsColdRoomAge is the quiet-age threshold (from the local replica's
	// latest entry timestamp) above which a non-authored unanchored room skips
	// the initial 90s hot burst after restart/netchange and enters the cold ramp.
	peerObsColdRoomAge = 15 * time.Minute
)

// peerObservation holds pure, passive daemon-layer facts observed for a remote
// AID across ordinary traffic (pathLive, verified 0x01 records, dial failures,
// and DHT ErrNoEndpoint).
//
// Deliberately NOT a state machine: there is no online/offline enum, no boolean
// "isOffline" OR helper, and zero coupling to control-plane dht.peerHealth
// (NodeID). Each caller reads only the specific fact relevant to its own policy.
type peerObservation struct {
	lastPathLiveAt       time.Time
	last0x01Seq          uint64
	has0x01Seq           bool
	backoffClearedForSeq uint64
	hasClearedSeq        bool
	lastDialFailAt       time.Time
	lastNoAgentAt        time.Time
	noAgentFails         int
	lastNoEndpointAt     time.Time
	noEndpointFirstAt    time.Time
	noEndpointFails      int
	lastTouchedAt        time.Time
}

type peerObsBook struct {
	mu    sync.Mutex
	peers map[a2al.Address]*peerObservation
	nowFn func() time.Time // optional clock override for deterministic tests
}

func newPeerObsBook() *peerObsBook {
	return &peerObsBook{
		peers: make(map[a2al.Address]*peerObservation),
	}
}

func (b *peerObsBook) now() time.Time {
	if b != nil && b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *peerObsBook) entryLocked(remote a2al.Address, now time.Time) *peerObservation {
	if b.peers == nil {
		b.peers = make(map[a2al.Address]*peerObservation)
	}
	ent := b.peers[remote]
	if ent != nil {
		ent.lastTouchedAt = now
		return ent
	}
	if len(b.peers) >= peerObsMaxEntries {
		var oldestKey a2al.Address
		var oldestTime time.Time
		first := true
		for k, v := range b.peers {
			if first || v.lastTouchedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.lastTouchedAt
				first = false
			}
		}
		if !first {
			delete(b.peers, oldestKey)
		}
	}
	ent = &peerObservation{lastTouchedAt: now}
	b.peers[remote] = ent
	return ent
}

// observePathLive records that an outbound Mode A path just became live for
// remote and clears all prior failure observations (including noAgent).
func (b *peerObsBook) observePathLive(remote a2al.Address) {
	if b == nil || remote == (a2al.Address{}) {
		return
	}
	now := b.now()
	b.mu.Lock()
	ent := b.entryLocked(remote, now)
	ent.lastPathLiveAt = now
	ent.lastDialFailAt = time.Time{}
	ent.lastNoAgentAt = time.Time{}
	ent.noAgentFails = 0
	ent.lastNoEndpointAt = time.Time{}
	ent.noEndpointFirstAt = time.Time{}
	ent.noEndpointFails = 0
	b.mu.Unlock()
}

// observeInboundPathLive records that a borrowable inbound Mode A connection
// arrived from remote. It clears ErrNoEndpoint and generic dial-failure facts
// while preserving ErrNoAgent outbound backoff: a short-lived pull session
// (e.g. mobile SyncOnce) proves live inbound borrowing now, not that the peer
// resumed persistent hub registration for future background outbound dials.
func (b *peerObsBook) observeInboundPathLive(remote a2al.Address) {
	if b == nil || remote == (a2al.Address{}) {
		return
	}
	now := b.now()
	b.mu.Lock()
	ent := b.entryLocked(remote, now)
	ent.lastPathLiveAt = now
	ent.lastDialFailAt = time.Time{}
	ent.lastNoEndpointAt = time.Time{}
	ent.noEndpointFirstAt = time.Time{}
	ent.noEndpointFails = 0
	b.mu.Unlock()
}

// observeEndpointRecord records a verified signed 0x01 EndpointRecord seq for
// remote. Returns true when this observation should clear connPool backoff for
// remote — at most once per strictly increasing seq so a still-unreachable new
// record cannot cause repeated backoff clearing.
func (b *peerObsBook) observeEndpointRecord(remote a2al.Address, seq uint64) bool {
	if b == nil || remote == (a2al.Address{}) || seq == 0 {
		return false
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	ent := b.entryLocked(remote, now)
	hadFailure := ent.noEndpointFails > 0 || !ent.lastDialFailAt.IsZero() || !ent.lastNoAgentAt.IsZero() || ent.noAgentFails > 0
	isStrictlyNewer := !ent.has0x01Seq || seq > ent.last0x01Seq
	if isStrictlyNewer {
		ent.last0x01Seq = seq
		ent.has0x01Seq = true
	}

	// Seeing a verified 0x01 clears ErrNoEndpoint absence state immediately.
	if ent.noEndpointFails > 0 || !ent.noEndpointFirstAt.IsZero() {
		ent.noEndpointFails = 0
		ent.lastNoEndpointAt = time.Time{}
		ent.noEndpointFirstAt = time.Time{}
	}

	if !isStrictlyNewer {
		return false
	}
	// Strictly newer seq than last seen (or first 0x01 after an earlier
	// failure observation): allow clearing connPool backoff at most once per seq.
	if ent.hasClearedSeq && seq <= ent.backoffClearedForSeq {
		return false
	}
	ent.lastNoAgentAt = time.Time{}
	ent.noAgentFails = 0
	ent.backoffClearedForSeq = seq
	ent.hasClearedSeq = true
	return hadFailure || seq > 1
}

// observeDialFail records a background dial failure from connPool.
// Wraps host.ErrNoAgent separately from generic network/dial failures.
func (b *peerObsBook) observeDialFail(remote a2al.Address, err error) {
	b.observeDialFailAt(remote, err, time.Time{})
}

// observeDialFailAt records a background dial failure whose dial began at
// startedAt. If a path-live event was already observed at or after startedAt,
// the stale failure is ignored so an in-flight dial cannot backflow lastNoAgentAt
// or lastDialFailAt over a fresher recovery.
func (b *peerObsBook) observeDialFailAt(remote a2al.Address, err error, startedAt time.Time) {
	if b == nil || remote == (a2al.Address{}) || err == nil {
		return
	}
	now := b.now()
	b.mu.Lock()
	ent := b.entryLocked(remote, now)
	if !startedAt.IsZero() && !ent.lastPathLiveAt.IsZero() && !startedAt.After(ent.lastPathLiveAt) {
		b.mu.Unlock()
		return
	}
	ent.lastDialFailAt = now
	if errors.Is(err, host.ErrNoAgent) {
		// Guard against concurrent failures from multiple co-resident local AIDs
		// stacking fail count twice within the same active backoff window.
		if ent.noAgentFails == 0 || ent.lastNoAgentAt.IsZero() || now.Sub(ent.lastNoAgentAt) >= noAgentBackoff(ent.noAgentFails) {
			ent.noAgentFails++
		}
		ent.lastNoAgentAt = now
	}
	b.mu.Unlock()
}

// observeNoEndpoint records that DHT Resolve returned dht.ErrNoEndpoint for remote.
// Purely passive: never alters Resolve/ResolveNetwork behavior.
func (b *peerObsBook) observeNoEndpoint(remote a2al.Address) {
	if b == nil || remote == (a2al.Address{}) {
		return
	}
	now := b.now()
	b.mu.Lock()
	ent := b.entryLocked(remote, now)
	// Preserve an existing noEndpointFirstAt across netchange so a single fresh
	// probe that still returns ErrNoEndpoint resumes the cold ramp rather than
	// re-entering the initial 90s rapid burst. Genuine recovery (pathLive or a
	// verified 0x01) clears noEndpointFirstAt.
	if ent.noEndpointFirstAt.IsZero() {
		ent.noEndpointFirstAt = now
	}
	ent.noEndpointFails++
	ent.lastNoEndpointAt = now
	b.mu.Unlock()
}

// noEndpointInBackoff reports whether background Group sync should skip an
// outbound DHT Resolve for remote due to recent ErrNoEndpoint observations.
//
// When anchored is true (online peers already cover localHave), the absent
// member follows independent exponential backoff (15s→30s→60s→2m→5m).
// When anchored is false (solo-held unanchored messages), the first 90s keep
// full 5s probe cadence, then ramp smoothly (15s→30s→60s→2m→5m→15m→30m cap)
// and never stop.
func (b *peerObsBook) noEndpointInBackoff(remote a2al.Address, anchored bool) bool {
	return b.noEndpointInBackoffFor(remote, anchored, 0)
}

// noEndpointInBackoffFor is noEndpointInBackoff with an optional coldAge
// derived from the room's latest entry timestamp. When !anchored and
// coldAge >= peerObsColdRoomAge, coldAge advances the solo ramp so dormant
// historical rooms skip the 90s rapid burst after restart/netchange.
func (b *peerObsBook) noEndpointInBackoffFor(remote a2al.Address, anchored bool, coldAge time.Duration) bool {
	return b.noEndpointRemainingFor(remote, anchored, coldAge) > 0
}

func (b *peerObsBook) noEndpointRemainingFor(remote a2al.Address, anchored bool, coldAge time.Duration) time.Duration {
	if b == nil || remote == (a2al.Address{}) {
		return 0
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	ent := b.peers[remote]
	if ent == nil || ent.noEndpointFails <= 0 || ent.lastNoEndpointAt.IsZero() {
		return 0
	}
	var wait time.Duration
	if anchored {
		wait = noEndpointAnchoredBackoff(ent.noEndpointFails)
	} else {
		elapsed := now.Sub(ent.noEndpointFirstAt)
		if coldAge >= peerObsColdRoomAge && coldAge > elapsed {
			elapsed = coldAge
		}
		wait = noEndpointSoloBackoff(elapsed)
	}
	if wait <= 0 {
		return 0
	}
	rem := wait - now.Sub(ent.lastNoEndpointAt)
	if rem < 0 {
		return 0
	}
	return rem
}

// noAgentInBackoff reports whether background Group sync should skip dialing
// remote because a signaling hub recently replied host.ErrNoAgent (target not
// registered). Shared across co-resident local AIDs without touching connPool's
// per-(local, remote, noRelay) identity key.
func (b *peerObsBook) noAgentInBackoff(remote a2al.Address) bool {
	return b.noAgentRemaining(remote) > 0
}

func (b *peerObsBook) noAgentRemaining(remote a2al.Address) time.Duration {
	if b == nil || remote == (a2al.Address{}) {
		return 0
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	ent := b.peers[remote]
	if ent == nil || ent.noAgentFails <= 0 || ent.lastNoAgentAt.IsZero() {
		return 0
	}
	rem := noAgentBackoff(ent.noAgentFails) - now.Sub(ent.lastNoAgentAt)
	if rem < 0 {
		return 0
	}
	return rem
}

// hasRecentAbsentSignal reports whether remote currently has a strong passive
// absence signal (active ErrNoEndpoint backoff or recent host.ErrNoAgent).
// Used solely to sink candidates behind healthy backup centers in large rooms
// without ever dropping them or introducing hot-connection bias.
func (b *peerObsBook) hasRecentAbsentSignal(remote a2al.Address) bool {
	if b == nil || remote == (a2al.Address{}) {
		return false
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()

	ent := b.peers[remote]
	if ent == nil {
		return false
	}
	if ent.noEndpointFails > 0 && !ent.lastNoEndpointAt.IsZero() {
		if now.Sub(ent.lastNoEndpointAt) < noEndpointAnchoredBackoff(ent.noEndpointFails) {
			return true
		}
	}
	if !ent.lastNoAgentAt.IsZero() {
		win := alignFailCooldown
		if bwait := noAgentBackoff(ent.noAgentFails); bwait > win {
			win = bwait
		}
		if now.Sub(ent.lastNoAgentAt) < win {
			return true
		}
	}
	return false
}

// clearBackoffs clears active failure-backoff timers after a confirmed network
// change so every peer gets one immediate fresh probe on the new network, while
// preserving monotonic 0x01 seq watermarks and noEndpointFirstAt so long-absent
// cold peers do not re-enter the 90s rapid burst if they remain absent.
func (b *peerObsBook) clearBackoffs() {
	if b == nil {
		return
	}
	b.mu.Lock()
	for _, ent := range b.peers {
		ent.lastDialFailAt = time.Time{}
		ent.lastNoAgentAt = time.Time{}
		ent.noAgentFails = 0
		ent.lastNoEndpointAt = time.Time{}
		ent.noEndpointFails = 0
	}
	b.mu.Unlock()
}

// snapshot returns a read-only copy of the observation entry for remote.
func (b *peerObsBook) snapshot(remote a2al.Address) (peerObservation, bool) {
	if b == nil || remote == (a2al.Address{}) {
		return peerObservation{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ent := b.peers[remote]
	if ent == nil {
		return peerObservation{}, false
	}
	return *ent, true
}

func noEndpointAnchoredBackoff(fails int) time.Duration {
	if fails <= 0 {
		return 0
	}
	d := peerObsNoEndpointAnchoredBase
	for i := 1; i < fails; i++ {
		d *= 2
		if d >= peerObsNoEndpointAnchoredMax {
			return peerObsNoEndpointAnchoredMax
		}
	}
	return d
}

func noAgentBackoff(fails int) time.Duration {
	if fails <= 0 {
		return 0
	}
	d := peerObsNoAgentBase
	for i := 1; i < fails; i++ {
		d *= 2
		if d >= peerObsNoAgentMax {
			return peerObsNoAgentMax
		}
	}
	return d
}

func noEndpointSoloBackoff(elapsed time.Duration) time.Duration {
	switch {
	case elapsed < peerObsNoEndpointSoloGrace:
		return 0
	case elapsed < 2*time.Minute:
		return 15 * time.Second
	case elapsed < 3*time.Minute+30*time.Second:
		return 30 * time.Second
	case elapsed < 6*time.Minute:
		return time.Minute
	case elapsed < 15*time.Minute:
		return peerObsNoEndpointSoloShortMax
	case elapsed < 30*time.Minute:
		return 5 * time.Minute
	case elapsed < time.Hour:
		return 15 * time.Minute
	default:
		return peerObsNoEndpointSoloColdMax
	}
}

func (d *Daemon) observePathLive(remote a2al.Address) {
	if d == nil || remote == (a2al.Address{}) {
		return
	}
	if d.peerObs != nil {
		d.peerObs.observePathLive(remote)
	}
	if d.connPool != nil {
		d.connPool.clearBackoffFor(remote)
	}
}

func (d *Daemon) observeInboundPathLive(remote a2al.Address) {
	if d == nil || remote == (a2al.Address{}) {
		return
	}
	if d.peerObs != nil {
		d.peerObs.observeInboundPathLive(remote)
	}
	if d.connPool != nil {
		d.connPool.clearBackoffFor(remote)
	}
}

func (d *Daemon) observeEndpointRecord(remote a2al.Address, seq uint64) {
	if d == nil || d.peerObs == nil || remote == (a2al.Address{}) || seq == 0 {
		return
	}
	if d.peerObs.observeEndpointRecord(remote, seq) {
		if d.connPool != nil {
			d.connPool.clearBackoffFor(remote)
		}
		d.wakeAlignGroupsForPeer(remote)
	}
}

func (d *Daemon) observeDialFail(remote a2al.Address, err error, startedAt time.Time) {
	if d == nil || d.peerObs == nil || remote == (a2al.Address{}) || err == nil {
		return
	}
	d.peerObs.observeDialFailAt(remote, err, startedAt)
}
