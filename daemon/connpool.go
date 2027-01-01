// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

const (
	// connPoolMaxSize caps the number of cached outbound Mode A connections
	// as a safety net against connection leaks. Normal pool size is bounded
	// naturally by idle eviction (connPoolIdleTimeout); this hard cap only
	// fires if something creates connections much faster than they are used.
	connPoolMaxSize = 256

	// connPoolIdleTimeout is the maximum time a cached connection may sit
	// unused before the background evictor closes it. Connections in active
	// use (tunnel, streaming fetch) are never idle, so only genuinely dormant
	// connections are affected.
	connPoolIdleTimeout = 5 * time.Minute

	// connPoolDialTimeout is the independent timeout for a single dial attempt.
	// Deliberately decoupled from the caller's context so that a user hang-up
	// does not set a backoff record or abort in-flight singleflight waiters.
	connPoolDialTimeout = 60 * time.Second

	// connPoolBackoffBase / Max bound the exponential backoff after a network failure.
	connPoolBackoffBase = 15 * time.Second
	connPoolBackoffMax  = 5 * time.Minute

	// connPoolOpenProbeTimeout caps OpenStream on a pooled connection.
	// A live path opens in milliseconds; this only separates "usable" from
	// "object still there". The second open after a redial uses the same cap.
	connPoolOpenProbeTimeout = 8 * time.Second

	// connPoolRepairWait is how long the caller that found a bad cached
	// connection waits for the replacement dial. The dial itself still runs
	// for connPoolDialTimeout and is cached for the next caller.
	connPoolRepairWait = 15 * time.Second
)

var errConnRepairWait = errors.New("a2al/daemon: reconnect still in progress")

// connPoolKey identifies a cached outbound connection.
type connPoolKey struct {
	local   a2al.Address
	remote  a2al.Address
	noRelay bool // when true, only direct (no TURN relay) connections are cached here
}

func (k connPoolKey) String() string {
	if k.noRelay {
		return k.local.String() + "→" + k.remote.String() + "(direct)"
	}
	return k.local.String() + "→" + k.remote.String()
}

// connPoolEntry holds one cached connection or a failure-backoff record.
type connPoolEntry struct {
	conn       quic.Connection // nil when in backoff
	refs       int32           // active long-lived users (tunnels); evictor skips when > 0
	isRelayed  bool            // true when the connection uses a TURN relay path
	lastUsed   time.Time
	failCount  int
	lastFailAt time.Time
}

// dialFunc is the dialing strategy injected at construction.
// noRelay requests a direct-only connection (no TURN relay candidates).
// user marks a user-initiated dial (impression∥network race, no backoff).
// The pool does not import host directly, keeping the dependency direction clean.
type dialFunc func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error)

// modeAConnPool caches outbound data-plane QUIC connections for reuse across
// execConnect, execFetch, and execTunnelOpen calls. Connections are established
// lazily and evicted in three ways:
//   - passively on next acquire when the QUIC context is already dead
//   - proactively by the background idle evictor after connPoolIdleTimeout,
//     but only when refs == 0 (no active tunnels hold the connection)
//   - via LRU when the pool exceeds connPoolMaxSize (safety-net only)
//
// Lifecycle: defaultQUICConfig sends QUIC PING keepalives every 25 s, so
// connections remain live as long as the network path holds. Long-lived users
// (tunnels) call retain/release to increment/decrement refs; the evictor skips
// any connection with refs > 0, preventing premature closure of active tunnels.
type modeAConnPool struct {
	mu          sync.Mutex
	pool        map[connPoolKey]*connPoolEntry
	inFlight    map[a2al.Address]int    // per-remote active dial count
	clearGen    map[a2al.Address]uint64 // bumped by clearBackoffFor while inFlight[remote] > 0
	clearAllGen uint64                  // bumped by ClearBackoffs (network change)
	flight      singleflight.Group
	dial        dialFunc
	log         *slog.Logger
	nowFn       func() time.Time
	// onLive is invoked after a connection is newly written into the pool
	// (including repair replacements). Cache hits do not call it. The
	// callback must not run under p.mu.
	onLive func(local, remote a2al.Address)
	// onConnCached is invoked after a connection is newly written into the
	// pool (off p.mu), giving callers a pure lifecycle hook without coupling
	// the pool to gateway or reverse-stream handling.
	onConnCached func(local, remote a2al.Address, conn quic.Connection)
	// onDialFail is invoked off p.mu when a non-stale auto dial writes a backoff
	// record. startedAt is captured before p.dial starts so peerObs can ignore
	// any late failure racing a concurrent path-live event.
	onDialFail func(remote a2al.Address, err error, startedAt time.Time)
}

func newModeAConnPool(dial dialFunc, log *slog.Logger) *modeAConnPool {
	return &modeAConnPool{
		pool:     make(map[connPoolKey]*connPoolEntry),
		inFlight: make(map[a2al.Address]int),
		clearGen: make(map[a2al.Address]uint64),
		dial:     dial,
		log:      log,
	}
}

func (p *modeAConnPool) now() time.Time {
	if p != nil && p.nowFn != nil {
		return p.nowFn()
	}
	return time.Now()
}

func (p *modeAConnPool) setOnLive(fn func(local, remote a2al.Address)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.onLive = fn
	p.mu.Unlock()
}

func (p *modeAConnPool) setOnConnCached(fn func(local, remote a2al.Address, conn quic.Connection)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.onConnCached = fn
	p.mu.Unlock()
}

func (p *modeAConnPool) setOnDialFail(fn func(remote a2al.Address, err error, startedAt time.Time)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.onDialFail = fn
	p.mu.Unlock()
}

// touchConn refreshes lastUsed for the pooled entry matching conn, if present.
// Used when reverse streams arrive on an outbound connection so the dialer's
// idle evictor does not close an actively used connection.
func (p *modeAConnPool) touchConn(conn quic.Connection) {
	if p == nil || conn == nil {
		return
	}
	p.mu.Lock()
	for _, ent := range p.pool {
		if ent != nil && ent.conn == conn {
			ent.lastUsed = time.Now()
			break
		}
	}
	p.mu.Unlock()
}

// acquire returns a live QUIC connection for (local → remote).
// noRelay=true requests a direct-only connection (relay candidates excluded).
// user=true skips read/write of the failure backoff (user-initiated paths).
// Returns the connection and whether it uses a relay path.
// er is the caller's impression (typically a local Resolve); the dial func
// may race it against a network refresh when user is true.
//
// On a network failure the entry is kept as a backoff record unless user is
// true; subsequent auto calls within the backoff window return immediately
// without dialing. Context cancellation (caller hang-up) does NOT set a
// backoff record.
func (p *modeAConnPool) acquire(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
	key := connPoolKey{local, remote, noRelay}

	// ── Fast path: return a cached live connection ────────────────────────
	p.mu.Lock()
	if ent, ok := p.pool[key]; ok {
		switch {
		case ent.conn != nil && ent.conn.Context().Err() == nil:
			// Alive: update lastUsed and return.
			ent.lastUsed = time.Now()
			conn := ent.conn
			relayed := ent.isRelayed
			p.mu.Unlock()
			return conn, relayed, nil

		case ent.conn != nil:
			// Dead connection: evict and fall through to re-dial.
			p.log.Debug("connpool: evicting dead connection", "key", key.String())
			delete(p.pool, key)

		case !ent.lastFailAt.IsZero():
			if user {
				// User-initiated dial bypasses backoff without wiping accumulated
				// background failCount; success in startDial clears the entry.
				break
			}
			// Backoff entry: check whether the window has elapsed.
			if p.now().Sub(ent.lastFailAt) < connPoolBackoff(ent.failCount) {
				p.mu.Unlock()
				return nil, false, errors.New("a2al/daemon: connect in backoff, try again later")
			}
			// Backoff elapsed: keep ent in pool so consecutive auto failures
			// accumulate failCount (15s→30s→60s→2m→4m→5m) until a dial succeeds
			// or clearBackoffFor / ClearBackoffs resets it.
		}
	}
	p.mu.Unlock()

	ch := p.startDial(ctx, key, local, remote, er, noRelay, user)
	select {
	case res := <-ch:
		return unpackDial(res)
	case <-ctx.Done():
		select {
		case res := <-ch:
			return unpackDial(res)
		default:
			return nil, false, ctx.Err()
		}
	}
}

type dialResult struct {
	conn      quic.Connection
	isRelayed bool
}

// startDial runs one dial per key. The dial context is decoupled from the
// caller: a hang-up must not abort other waiters or be stored as backoff.
// Callers that only need a bounded wait use DoChan and may return early;
// the dial still finishes and fills the pool.
func (p *modeAConnPool) startDial(ctx context.Context, key connPoolKey, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay, user bool) <-chan singleflight.Result {
	return p.flight.DoChan(key.String(), func() (any, error) {
		p.mu.Lock()
		startedAt := p.now()
		p.inFlight[remote]++
		startClearGen := p.clearGen[remote]
		startClearAllGen := p.clearAllGen
		p.mu.Unlock()

		dialCtx, dialCancel := context.WithTimeout(context.WithoutCancel(ctx), connPoolDialTimeout)
		defer dialCancel()
		p.log.Debug("connpool: dialing", "local", local.String(), "remote", remote.String(), "no_relay", noRelay, "user", user)
		conn, isRelayed, dialErr := p.dial(dialCtx, local, remote, er, noRelay, user)

		p.mu.Lock()
		stale := p.clearGen[remote] != startClearGen || p.clearAllGen != startClearAllGen
		if rem := p.inFlight[remote] - 1; rem <= 0 {
			delete(p.inFlight, remote)
			delete(p.clearGen, remote)
		} else {
			p.inFlight[remote] = rem
		}

		if dialErr != nil {
			// Only record backoff for genuine network failures on auto paths that
			// were not superseded by a recovery event (clearBackoffFor /
			// ClearBackoffs / newly live cached conn) while this dial was in flight.
			// Excluded from the backoff penalty:
			//   user-initiated: caller is waiting; do not force a 15s wait.
			//   context.Canceled: our dial was superseded, or an upstream
			//     cancel — not a network failure.
			//   host.ErrControlExchangeIncomplete: QUIC+TLS succeeded (remote
			//     is reachable) but B→A control exchange failed; the broken
			//     connection has already been closed. Do not penalise future
			//     dials — the remote should be retried immediately.
			var onDialFail func(a2al.Address, error, time.Time)
			liveNow := p.pool[key] != nil && p.pool[key].conn != nil && p.pool[key].conn.Context().Err() == nil
			if stale || liveNow {
				p.log.Debug("connpool: stale dial failure ignored after recovery", "key", key.String(), "err", dialErr)
			} else if !user && !errors.Is(dialErr, context.Canceled) && !errors.Is(dialErr, host.ErrControlExchangeIncomplete) {
				prevFails := 0
				if ent := p.pool[key]; ent != nil && ent.conn == nil {
					prevFails = ent.failCount
				}
				ent := &connPoolEntry{
					failCount:  prevFails + 1,
					lastFailAt: p.now(),
				}
				p.pool[key] = ent
				onDialFail = p.onDialFail
				p.log.Debug("connpool: dial failed", "key", key.String(),
					"fail_count", ent.failCount, "backoff", connPoolBackoff(ent.failCount), "err", dialErr)
			}
			p.mu.Unlock()
			if onDialFail != nil {
				onDialFail(remote, dialErr, startedAt)
			}
			return nil, dialErr
		}

		p.evictIfFull()
		p.pool[key] = &connPoolEntry{conn: conn, isRelayed: isRelayed, lastUsed: time.Now()}
		onLive := p.onLive
		onConnCached := p.onConnCached
		p.log.Debug("connpool: connection cached", "key", key.String(), "is_relayed", isRelayed)
		p.mu.Unlock()
		if onConnCached != nil {
			onConnCached(local, remote, conn)
		}
		if onLive != nil {
			onLive(local, remote)
		}
		return dialResult{conn, isRelayed}, nil
	})
}

func unpackDial(res singleflight.Result) (quic.Connection, bool, error) {
	if res.Err != nil {
		return nil, false, res.Err
	}
	dr := res.Val.(dialResult)
	return dr.conn, dr.isRelayed, nil
}

// acquireRepair is acquire for the caller that just dropped a cached
// connection. This caller waits at most connPoolRepairWait (and not past
// its own deadline). The dial keeps the full connPoolDialTimeout.
func (p *modeAConnPool) acquireRepair(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay, user bool) (quic.Connection, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	key := connPoolKey{local, remote, noRelay}
	if conn, relayed, ok := p.cachedLive(key); ok {
		return conn, relayed, nil
	}
	wait := connPoolRepairWait
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < wait {
			wait = rem
		}
	}
	if wait <= 0 {
		return nil, false, ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case res := <-p.startDial(ctx, key, local, remote, er, noRelay, user):
		return unpackDial(res)
	case <-timer.C:
		return nil, false, errConnRepairWait
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
}

func (p *modeAConnPool) cachedLive(key connPoolKey) (quic.Connection, bool, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.pool[key]
	if !ok || ent.conn == nil || ent.conn.Context().Err() != nil {
		return nil, false, false
	}
	ent.lastUsed = time.Now()
	return ent.conn, ent.isRelayed, true
}

// evictIfFull removes the least-recently-used evictable entry when at capacity.
// Entries with active refs (live tunnels) are skipped, so the pool may briefly
// exceed connPoolMaxSize if all entries are in use — protecting active tunnels
// takes precedence over the hard cap. Must be called with p.mu held. The evicted
// connection is closed after the lock is released to avoid holding the mutex
// during I/O.
func (p *modeAConnPool) evictIfFull() {
	if len(p.pool) < connPoolMaxSize {
		return
	}
	var oldest connPoolKey
	var oldestTime time.Time
	found := false
	for k, ent := range p.pool {
		if ent.refs > 0 {
			// Never evict connections with active long-lived users.
			continue
		}
		if ent.conn == nil {
			// Prefer evicting dead/backoff entries first (no I/O needed).
			oldest = k
			found = true
			break
		}
		if !found || ent.lastUsed.Before(oldestTime) {
			oldest = k
			oldestTime = ent.lastUsed
			found = true
		}
	}
	if !found {
		return
	}
	toClose := p.pool[oldest].conn // may be nil for backoff entries
	delete(p.pool, oldest)
	p.log.Debug("connpool: evicted LRU entry", "key", oldest.String())

	// Close outside the lock to avoid holding the mutex during network I/O.
	if toClose != nil {
		go func() { _ = toClose.CloseWithError(0, "pool eviction") }()
	}
}

// startIdleEvictor runs a background goroutine that closes connections that
// have not been used for connPoolIdleTimeout. It returns when ctx is cancelled.
// Call once from the daemon's Run loop.
func (p *modeAConnPool) startIdleEvictor(ctx context.Context) {
	ticker := time.NewTicker(connPoolIdleTimeout / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.evictIdle()
		}
	}
}

func (p *modeAConnPool) evictIdle() {
	p.mu.Lock()
	var toClose []quic.Connection
	for k, ent := range p.pool {
		if ent.conn != nil && ent.refs == 0 && time.Since(ent.lastUsed) > connPoolIdleTimeout {
			toClose = append(toClose, ent.conn)
			delete(p.pool, k)
			p.log.Debug("connpool: evicting idle connection", "key", k.String())
		}
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.CloseWithError(0, "idle timeout")
	}
}

// getLive returns a cached live QUIC connection without dialing.
// Returns nil if no live connection is cached for (local, remote).
// Used by M6 QUIC direct delivery to check before falling back to DHT.
func (p *modeAConnPool) getLive(local, remote a2al.Address) quic.Connection {
	return p.getLiveFor(local, remote, false)
}

// getLiveFor returns a live pooled outbound connection for (local → remote).
// When directOnly is true, connections using a TURN relay (ent.isRelayed) are
// skipped regardless of the pool key they were cached under.
func (p *modeAConnPool) getLiveFor(local, remote a2al.Address, directOnly bool) quic.Connection {
	p.mu.Lock()
	defer p.mu.Unlock()
	order := [2]bool{false, true}
	if directOnly {
		order = [2]bool{true, false}
	}
	for _, noRelay := range order {
		key := connPoolKey{local, remote, noRelay}
		if ent, ok := p.pool[key]; ok && ent.conn != nil && ent.conn.Context().Err() == nil {
			if directOnly && ent.isRelayed {
				continue
			}
			ent.lastUsed = time.Now()
			return ent.conn
		}
	}
	return nil
}

// retain increments the active-user count for the connection identified by
// (local, remote, noRelay). While refs > 0 the background evictor will not close the
// connection. Call once after a successful acquire for any long-lived use.
func (p *modeAConnPool) retain(local, remote a2al.Address, noRelay bool) {
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	if ent, ok := p.pool[key]; ok {
		ent.refs++
	}
	p.mu.Unlock()
}

// forget evicts a cached connection without closing it.
// Used when the peer already rejected the data plane and will close the QUIC.
func (p *modeAConnPool) forget(local, remote a2al.Address, noRelay bool) {
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	delete(p.pool, key)
	p.mu.Unlock()
}

// invalidate closes and evicts the cached QUIC connection for (local → remote, noRelay).
// Unlike a dial failure, invalidate does not write a backoff record — the caller
// explicitly requested the reset, so the next acquire re-dials immediately.
// If no cached connection exists for the key, invalidate is a no-op.
// The connection is closed after the pool lock is released to avoid holding
// the mutex during network I/O.
func (p *modeAConnPool) invalidate(local, remote a2al.Address, noRelay bool) {
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	ent := p.pool[key]
	if ent == nil {
		p.mu.Unlock()
		return
	}
	toClose := ent.conn // may be nil for a backoff-only entry
	delete(p.pool, key)
	p.log.Debug("connpool: invalidating connection", "key", key.String())
	p.mu.Unlock()
	if toClose != nil {
		_ = toClose.CloseWithError(0, "reconnect requested")
	}
}

// evictUnheld closes and removes the pool entry whose conn is this object.
// Matches by connection identity so getLive's noRelay=true/false keys both
// work. refs>0 (a live tunnel) is left alone. No backoff is written.
func (p *modeAConnPool) evictUnheld(conn quic.Connection) bool {
	if p == nil || conn == nil {
		return false
	}
	p.mu.Lock()
	var key connPoolKey
	var found *connPoolEntry
	for k, ent := range p.pool {
		if ent != nil && ent.conn == conn {
			key = k
			found = ent
			break
		}
	}
	if found == nil || found.refs > 0 {
		p.mu.Unlock()
		return false
	}
	delete(p.pool, key)
	p.log.Debug("connpool: evicting unusable connection", "key", key.String())
	p.mu.Unlock()
	_ = conn.CloseWithError(0, "reconnect requested")
	return true
}

// release decrements the active-user count. When refs reaches zero the
// connection becomes eligible for normal idle eviction.
func (p *modeAConnPool) release(local, remote a2al.Address, noRelay bool) {
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	if ent, ok := p.pool[key]; ok && ent.refs > 0 {
		ent.refs--
	}
	p.mu.Unlock()
}

// inBackoff reports whether (local, remote, noRelay) currently has an active
// failure-backoff window in the pool. Strictly read-only: never mutates state.
func (p *modeAConnPool) inBackoff(local, remote a2al.Address, noRelay bool) bool {
	return p.failCountInBackoff(local, remote, noRelay) > 0
}

// failCountInBackoff returns the consecutive failure count if (local, remote,
// noRelay) is currently inside an active backoff window, or 0 otherwise.
func (p *modeAConnPool) failCountInBackoff(local, remote a2al.Address, noRelay bool) int {
	if p == nil {
		return 0
	}
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.pool[key]
	if !ok || ent == nil || ent.conn != nil || ent.lastFailAt.IsZero() {
		return 0
	}
	if p.now().Sub(ent.lastFailAt) < connPoolBackoff(ent.failCount) {
		return ent.failCount
	}
	return 0
}

// backoffRemaining returns how much time remains in the active backoff window
// for (local, remote, noRelay), or 0 when not in backoff.
func (p *modeAConnPool) backoffRemaining(local, remote a2al.Address, noRelay bool) time.Duration {
	if p == nil {
		return 0
	}
	key := connPoolKey{local, remote, noRelay}
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.pool[key]
	if !ok || ent == nil || ent.conn != nil || ent.lastFailAt.IsZero() {
		return 0
	}
	rem := connPoolBackoff(ent.failCount) - p.now().Sub(ent.lastFailAt)
	if rem < 0 {
		return 0
	}
	return rem
}

// clearBackoffFor removes failure-backoff entries (ent.conn == nil) matching
// remote across all local AIDs and noRelay keys without touching any cached
// live connections. Bumps clearGen[remote] while dials to remote are in flight
// so stale failures from before this recovery cannot backflow backoff state.
func (p *modeAConnPool) clearBackoffFor(remote a2al.Address) {
	if p == nil || remote == (a2al.Address{}) {
		return
	}
	p.mu.Lock()
	if p.inFlight[remote] > 0 {
		p.clearGen[remote]++
	}
	for k, ent := range p.pool {
		if k.remote == remote && (ent == nil || ent.conn == nil) {
			delete(p.pool, k)
		}
	}
	p.mu.Unlock()
}

// ClearBackoffs removes failure-backoff entries (ent.conn == nil) from the pool
// without touching any cached connections. Called after a confirmed network
// change so unreachable peers can be retried immediately.
func (p *modeAConnPool) ClearBackoffs() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.clearAllGen++
	for k, ent := range p.pool {
		if ent == nil || ent.conn == nil {
			delete(p.pool, k)
		}
	}
	p.mu.Unlock()
}

// Close shuts down all cached connections and clears the pool.
// It is safe to call concurrently and is idempotent.
func (p *modeAConnPool) Close() {
	p.mu.Lock()
	conns := make([]quic.Connection, 0, len(p.pool))
	for _, ent := range p.pool {
		if ent.conn != nil {
			conns = append(conns, ent.conn)
		}
	}
	p.pool = make(map[connPoolKey]*connPoolEntry)
	p.mu.Unlock()

	for _, c := range conns {
		_ = c.CloseWithError(0, "pool closed")
	}
}

// connPoolBackoff returns the backoff duration for n consecutive failures.
func connPoolBackoff(n int) time.Duration {
	if n <= 0 {
		return connPoolBackoffBase
	}
	d := connPoolBackoffBase
	for i := 1; i < n; i++ {
		d *= 2
		if d >= connPoolBackoffMax {
			return connPoolBackoffMax
		}
	}
	return d
}
