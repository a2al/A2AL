// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

// DHTpunchPool is the host-layer implementation of dht.PunchTransport.
//
// It manages:
//   - The punched-connection pool (nodeID → active Mode B QUIC connection)
//   - Deterministic TLS 1.3 EKM tie-breaking + bounded short draining for
//     concurrent Mode B connections (symmetric DCUtR / multi-hub / sprayed ports)
//   - ICE negotiation as caller (Punch) and as callee (HandleIncomingPunch)
//   - Message injection into the DHT node via InjectReceived
//
// Architecture note (§15, dual-plane):
//   - Connections owned here are Mode B (control-plane QUIC), completely
//     separate from Mode A (data-plane AgentConn). They are never exposed
//     to application code; their sole purpose is carrying DHT messages.
//   - The host layer calls dht.Node.OnPunchComplete and dht.Node.InjectReceived;
//     the dht layer calls PunchTransport.SendTo and PunchTransport.Punch via
//     the injected interface. Dependency direction: host → dht only.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
)

const (
	// maxDHTPunchMsg caps a single DHT message read from a Mode B stream.
	maxDHTPunchMsg = 64 << 10 // 64 KiB
	// punchDialTimeout limits end-to-end ICE+QUIC dial time for a single attempt.
	punchDialTimeout = 60 * time.Second

	// modeBDrainGrace keeps a superseded Mode B connection reading in-flight
	// RPCs briefly before closing it with CloseWithError.
	modeBDrainGrace = 6 * time.Second
	// modeBMaxDrainPerPeer caps concurrent draining connections per peer.
	modeBMaxDrainPerPeer = 3
	// modeBTieBreakWindow limits TLS 1.3 EKM tie-breaking to concurrent punch
	// races (simultaneous DCUtR, multi-hub, or sprayed ports). Connections
	// established after this window represent a new epoch (e.g. peer restart)
	// and unconditionally replace the older connection.
	modeBTieBreakWindow = 15 * time.Second

	modeBEKMLabel = "a2al-dht-tiebreak-v1"
	modeBEKMLen   = 8

	// Layered soft-timeout thresholds for InvalidateConn (RPC timeouts).
	// Hard transport errors (OpenStreamSync/Write failures, dead qc.Context,
	// ProbeAndPrune, EvictAll, Close) evict and close immediately.
	modeBSoftExemptWindow = 2 * time.Second
	modeBSoftBurstWindow  = 1500 * time.Millisecond
	modeBSoftMaxStrikes   = 3
	modeBSoftMinSpan      = 4 * time.Second
	modeBSoftStrikeDecay  = 30 * time.Second
)

// modeBConn is a single Mode B (DHT control-plane) QUIC connection entry.
type modeBConn struct {
	gen          uint64 // monotonic per-pool connection instance ID (>= 1)
	qc           quic.Connection
	cancel       context.CancelFunc // cancels the runReadLoop goroutine
	onMainSocket bool               // true when qc rides on h.quicTr (DCUtR), false for pion/ice ephemeral sockets
	ekm          []byte             // 8-byte TLS 1.3 EKM for deterministic tie-breaking
	createdAt    time.Time
	lastRxAt     atomic.Int64 // unix nano of last non-empty stream payload received
	drainTimer   *time.Timer  // non-nil while in draining state (guarded by p.mu)

	// Soft-timeout strike tracking (guarded by p.mu).
	softStrikes   int
	firstStrikeAt time.Time
	lastStrikeAt  time.Time
}

// DHTpunchPool implements dht.PunchTransport for the host layer.
//
// Lifecycle: create with newDHTpunchPool before dht.NewNode, inject into
// dht.Config.PunchTransport, then call bind(host) after the Host is fully
// initialised. This two-phase setup avoids the dht.Node / Host circular init.
type DHTpunchPool struct {
	log *slog.Logger

	// h is set by bind() after the Host is fully constructed.
	// All methods that need h check for nil and degrade gracefully.
	h *Host

	mu       sync.Mutex
	nextGen  uint64                       // monotonic connection generation counter
	pool     map[a2al.NodeID]*modeBConn   // nodeID → active connection
	draining map[a2al.NodeID][]*modeBConn // nodeID → superseded connections draining before close
	closed   bool
}

// newDHTpunchPool creates an unbound pool. Call bind(host) after host creation.
func newDHTpunchPool(log *slog.Logger) *DHTpunchPool {
	if log == nil {
		log = slog.Default()
	}
	return &DHTpunchPool{
		log:      log,
		pool:     make(map[a2al.NodeID]*modeBConn),
		draining: make(map[a2al.NodeID][]*modeBConn),
	}
}

// bind wires the pool to its owning Host. Called from host.New after the Host
// struct is fully populated.
func (p *DHTpunchPool) bind(h *Host) { p.h = h }

// node returns the DHT node via the host reference, or nil if not yet bound.
func (p *DHTpunchPool) node() interface {
	OnPunchComplete(a2al.NodeID, a2al.Address, net.Addr, bool, bool, dht.PunchFailReason)
	InjectReceived([]byte, net.Addr)
} {
	if p.h == nil {
		return nil
	}
	return p.h.node
}

func modeBConnAlive(qc quic.Connection) bool {
	if qc == nil {
		return false
	}
	ctx := qc.Context()
	return ctx != nil && ctx.Err() == nil
}

func modeBConnTieKey(qc quic.Connection) ([]byte, bool) {
	if qc == nil {
		return nil, false
	}
	st := qc.ConnectionState().TLS
	ekm, err := st.ExportKeyingMaterial(modeBEKMLabel, nil, modeBEKMLen)
	if err != nil || len(ekm) != modeBEKMLen {
		return nil, false
	}
	return ekm, true
}

// closeModeBConn cancels mb's read loop and closes the underlying QUIC
// connection. MUST be called without holding p.mu.
func closeModeBConn(mb *modeBConn, reason string) {
	if mb == nil {
		return
	}
	if mb.cancel != nil {
		mb.cancel()
	}
	if mb.qc != nil {
		_ = mb.qc.CloseWithError(0, reason)
	}
}

// SendTo implements dht.PunchTransport.
// Looks up the Mode B connection for nodeID; if found, opens a QUIC stream and
// writes msg. Returns (false, nil) when no connection is available so the DHT
// falls back to UDP transparently.
func (p *DHTpunchPool) SendTo(ctx context.Context, nodeID a2al.NodeID, msg []byte) (bool, uint64, error) {
	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	var gen uint64
	if ok && mb != nil {
		gen = mb.gen
	}
	p.mu.Unlock()
	if !ok || mb == nil {
		return false, 0, nil
	}
	if !modeBConnAlive(mb.qc) {
		p.evictConn(nodeID, mb.qc)
		return false, 0, nil
	}

	st, err := mb.qc.OpenStreamSync(ctx)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && modeBConnAlive(mb.qc) {
			// Only deadline expiry on a live conn counts as a soft timeout;
			// caller-initiated context.Canceled never penalizes a healthy conn.
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				p.InvalidateConn(nodeID, gen)
			}
		} else {
			p.evictConn(nodeID, mb.qc)
		}
		return false, 0, nil
	}
	defer st.Close()

	if _, err := st.Write(msg); err != nil {
		p.evictConn(nodeID, mb.qc)
		return false, 0, nil
	}
	return true, gen, nil
}

// Punch implements dht.PunchTransport.
// Spawns a goroutine that dials ICE → QUIC (Mode B) and calls OnPunchComplete.
func (p *DHTpunchPool) Punch(nodeID a2al.NodeID, er *protocol.EndpointRecord, priority int) {
	p.log.Debug("dht punch requested", "node", nodeID, "signal", er.Signal, "priority", priority)

	if p.h == nil {
		p.log.Warn("dht punch: pool not bound to host, reporting failure")
		if n := p.node(); n != nil {
			n.OnPunchComplete(nodeID, a2al.Address{}, nil, false, false, dht.PunchFailOther)
		}
		return
	}
	if er.Address == p.h.addr {
		p.log.Debug("dht punch: skipped self endpoint", "node", nodeID)
		if n := p.node(); n != nil {
			n.OnPunchComplete(nodeID, a2al.Address{}, nil, false, false, dht.PunchFailOther)
		}
		return
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), punchDialTimeout)
		defer cancel()

		qc, peerUDP, isDirect, err := p.h.connectViaICEForDHT(ctx, er)
		n := p.node()
		if err != nil {
			reason := dht.PunchFailOther
			if errors.Is(err, ErrNoAgent) {
				reason = dht.PunchFailNoAgent
			}
			p.log.Debug("dht punch ice dial failed", "node", nodeID, "err", err, "reason", reason)
			if n != nil {
				n.OnPunchComplete(nodeID, a2al.Address{}, nil, false, false, reason)
			}
			return
		}

		p.addConn(nodeID, qc)
		if n != nil {
			n.OnPunchComplete(nodeID, er.Address, peerUDP, true, isDirect, dht.PunchFailNone)
		}
	}()
}

// HandleIncomingPunch is called by the daemon ICE listener when a Mode B punch
// incoming is received (fr.Target == nodeAddr). It runs ICE as controlled,
// accepts a QUIC connection, and calls OnPunchComplete on the DHT node.
func (p *DHTpunchPool) HandleIncomingPunch(ctx context.Context, callerNodeID a2al.NodeID, callerLogicalAddr a2al.Address, signalBase, room string) {
	if p.h == nil {
		p.log.Warn("dht punch accept: pool not bound to host")
		return
	}
	if callerLogicalAddr == p.h.addr {
		p.log.Debug("dht punch accept: skipped self caller", "caller", callerLogicalAddr)
		return
	}

	wsURL, err := signaling.AppendRoomToICEURL(signalBase, room)
	if err != nil {
		p.log.Debug("dht punch accept: bad signal url", "base", signalBase, "err", err)
		return
	}

	nodeCert, err := p.h.defaultAgentCert()
	if err != nil {
		p.log.Warn("dht punch accept: no node cert", "err", err)
		return
	}

	qc, peerUDP, isDirect, _, teardown, err := p.h.acceptICEToQUIC(ctx, wsURL, nodeCert, modeBQUICConfig(), callerLogicalAddr, nil, iceRelayPolicy{})
	n := p.node()
	if err != nil {
		p.log.Debug("dht punch accept: ice failed", "caller", callerNodeID, "err", err)
		if n != nil {
			n.OnPunchComplete(callerNodeID, callerLogicalAddr, nil, false, false, dht.PunchFailICETimeout)
		}
		return
	}

	// Tie ICE/transport teardown to qc lifetime BEFORE addConn so teardown
	// still runs even if addConn immediately closes qc (e.g. pool closed).
	if teardown != nil {
		go func() {
			<-qc.Context().Done()
			teardown()
		}()
	}
	p.addConn(callerNodeID, qc)

	if n != nil {
		n.OnPunchComplete(callerNodeID, callerLogicalAddr, peerUDP, true, isDirect, dht.PunchFailNone)
	}
}

// addConnWithTeardown wires teardown to qc.Context().Done() (when non-nil) and
// registers qc in the pool via addConn. Used for secondary Mode B connections
// adopted from punch/ICE drain paths so they undergo EKM tie-break instead of
// mutual kill.
func (p *DHTpunchPool) addConnWithTeardown(nodeID a2al.NodeID, qc quic.Connection, teardown func()) {
	if qc == nil {
		if teardown != nil {
			teardown()
		}
		return
	}
	if teardown != nil {
		go func() {
			<-qc.Context().Done()
			teardown()
		}()
	}
	p.addConn(nodeID, qc)
}

// addConn registers a Mode B QUIC connection and starts its read loop.
// Returns true if qc is owned by the pool (active or draining), or false if
// rejected because qc is nil/dead or the pool is closed.
//
// When an alive connection already exists for nodeID:
//   - Within modeBTieBreakWindow (concurrent punch race / multi-hub / sprayed
//     ports), both sides deterministically pick the exact same winner by
//     comparing 8-byte TLS 1.3 ExportKeyingMaterial ("a2al-dht-tiebreak-v1").
//   - Beyond modeBTieBreakWindow (later reconnect / peer restart), the newer
//     connection replaces the older one.
//
// The losing connection is moved into a bounded draining list (modeBDrainGrace,
// cap modeBMaxDrainPerPeer) with its read loop still active so in-flight RPCs
// complete cleanly; once the drain timer fires it is closed via CloseWithError.
func (p *DHTpunchPool) addConn(nodeID a2al.NodeID, qc quic.Connection) bool {
	if qc == nil {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	onMain := p.h != nil && p.h.isMainQUICConn(qc)
	ekm, okEKM := modeBConnTieKey(qc)
	now := time.Now()
	mb := &modeBConn{
		qc:           qc,
		cancel:       cancel,
		onMainSocket: onMain,
		ekm:          ekm,
		createdAt:    now,
	}

	var toClose []*modeBConn
	var closeReason string
	startLoop := true
	ekmFallbackLog := false
	curEKMLen := 0

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		closeModeBConn(mb, "host closed")
		return false
	}
	if !modeBConnAlive(qc) {
		p.mu.Unlock()
		cancel()
		return false
	}

	// Deduplicate against already-draining entries for the same peer.
	for _, d := range p.draining[nodeID] {
		if d != nil && d.qc == qc {
			p.mu.Unlock()
			cancel()
			return true
		}
	}

	p.nextGen++
	mb.gen = p.nextGen

	cur, exists := p.pool[nodeID]
	switch {
	case !exists || cur == nil:
		p.pool[nodeID] = mb
	case cur.qc == qc:
		// Duplicate registration of the same active connection instance.
		startLoop = false
		cancel()
	case !modeBConnAlive(cur.qc):
		p.pool[nodeID] = mb
		toClose = append(toClose, cur)
		closeReason = "mode-b replaced dead"
	default:
		// Both cur and mb are alive: decide winner deterministically during
		// concurrent punch races, or prefer the newer connection across epochs.
		mbWins := true
		if now.Sub(cur.createdAt) <= modeBTieBreakWindow {
			if okEKM && len(cur.ekm) == modeBEKMLen {
				if bytes.Compare(mb.ekm, cur.ekm) >= 0 {
					mbWins = false
				}
			} else {
				ekmFallbackLog = true
				curEKMLen = len(cur.ekm)
			}
		}
		var loser *modeBConn
		if mbWins {
			p.pool[nodeID] = mb
			loser = cur
		} else {
			loser = mb
		}
		toClose = p.enqueueDrainLocked(nodeID, loser)
		closeReason = "mode-b drain cap"
	}
	p.mu.Unlock()

	if ekmFallbackLog {
		p.log.Debug("dht punch: EKM unavailable during tie-break, falling back to newer conn",
			"node", nodeID, "new_ok", okEKM, "cur_ekm_len", curEKMLen)
	}
	for _, c := range toClose {
		closeModeBConn(c, closeReason)
	}
	if startLoop {
		go p.runReadLoop(ctx, nodeID, mb)
	}
	return true
}

// enqueueDrainLocked places mb in the per-peer draining slice with a bounded
// timer and cap. Returns any evicted connections that the caller MUST close
// after releasing p.mu.
func (p *DHTpunchPool) enqueueDrainLocked(nodeID a2al.NodeID, mb *modeBConn) []*modeBConn {
	if mb == nil {
		return nil
	}
	if p.closed || !modeBConnAlive(mb.qc) {
		return []*modeBConn{mb}
	}
	if p.draining == nil {
		p.draining = make(map[a2al.NodeID][]*modeBConn)
	}
	if mb.drainTimer != nil {
		mb.drainTimer.Stop()
	}
	mb.drainTimer = time.AfterFunc(modeBDrainGrace, func() {
		p.finishDrain(nodeID, mb)
	})
	list := append(p.draining[nodeID], mb)
	var overflow []*modeBConn
	for len(list) > modeBMaxDrainPerPeer {
		old := list[0]
		list = list[1:]
		if old.drainTimer != nil {
			old.drainTimer.Stop()
			old.drainTimer = nil
		}
		overflow = append(overflow, old)
	}
	p.draining[nodeID] = list
	return overflow
}

func (p *DHTpunchPool) finishDrain(nodeID a2al.NodeID, target *modeBConn) {
	var toClose *modeBConn
	p.mu.Lock()
	list := p.draining[nodeID]
	for i, d := range list {
		if d == target {
			d.drainTimer = nil
			list = append(list[:i], list[i+1:]...)
			if len(list) == 0 {
				delete(p.draining, nodeID)
			} else {
				p.draining[nodeID] = list
			}
			toClose = d
			break
		}
	}
	p.mu.Unlock()
	if toClose != nil {
		closeModeBConn(toClose, "mode-b replaced")
	}
}

// AdoptInboundDHTConn adopts an already-accepted QUIC connection on nodeAddr
// (verified via Stream 0 DHT signature matching mTLS peer identity) into the
// Mode B punch pool and notifies the DHT node. Returns true only when the pool
// took ownership of qc; callers must close qc when false is returned.
func (h *Host) AdoptInboundDHTConn(remoteAddr a2al.Address, qc quic.Connection) bool {
	if h == nil || h.punchPool == nil || qc == nil || remoteAddr == (a2al.Address{}) || remoteAddr == h.addr {
		return false
	}
	nid := a2al.NodeIDFromAddress(remoteAddr)
	if !h.punchPool.addConn(nid, qc) {
		return false
	}
	var peerUDP *net.UDPAddr
	if ua, ok := qc.RemoteAddr().(*net.UDPAddr); ok && ua != nil {
		peerUDP = ua
	}
	if n := h.punchPool.node(); n != nil {
		n.OnPunchComplete(nid, remoteAddr, peerUDP, true, false, dht.PunchFailNone)
	}
	return true
}

// IsMainSocketConn reports whether the active Mode B connection for nodeID
// rides on the host's main QUIC socket (DCUtR punch) rather than a separate
// ephemeral pion/ice socket. Implements dht's optional main-socket check so
// ephemeral ICE socket addresses are never fed into main-socket natsense.
func (p *DHTpunchPool) IsMainSocketConn(nodeID a2al.NodeID) bool {
	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	p.mu.Unlock()
	return ok && mb.onMainSocket
}

// removeConn removes a connection from the pool and cancels its read loop.
func (p *DHTpunchPool) removeConn(nodeID a2al.NodeID) {
	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	if ok {
		delete(p.pool, nodeID)
	}
	p.mu.Unlock()
	if ok {
		closeModeBConn(mb, "mode-b evicted")
	}
}

// promoteDrainingLocked promotes the newest still-alive draining connection for
// nodeID into the active pool slot and cancels its drain timer.
// Caller MUST hold p.mu and have already vacated p.pool[nodeID].
func (p *DHTpunchPool) promoteDrainingLocked(nodeID a2al.NodeID) {
	if p.closed {
		return
	}
	list := p.draining[nodeID]
	if len(list) == 0 {
		return
	}
	for i := len(list) - 1; i >= 0; i-- {
		cand := list[i]
		if modeBConnAlive(cand.qc) {
			if cand.drainTimer != nil {
				cand.drainTimer.Stop()
				cand.drainTimer = nil
			}
			list = append(list[:i], list[i+1:]...)
			if len(list) == 0 {
				delete(p.draining, nodeID)
			} else {
				p.draining[nodeID] = list
			}
			cand.softStrikes = 0
			cand.firstStrikeAt = time.Time{}
			cand.lastStrikeAt = time.Time{}
			p.pool[nodeID] = cand
			return
		}
	}
}

// evictConn removes nodeID from the pool only if it still holds qc.
// Used by SendTo to avoid evicting a newer connection that replaced a failed one.
func (p *DHTpunchPool) evictConn(nodeID a2al.NodeID, qc quic.Connection) {
	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	if ok && mb.qc == qc {
		delete(p.pool, nodeID)
		p.promoteDrainingLocked(nodeID)
		p.mu.Unlock()
		closeModeBConn(mb, "mode-b transport error")
		return
	}
	p.mu.Unlock()
}

// runReadLoop accepts QUIC streams from a Mode B connection and injects each
// message into the DHT node via InjectReceived. Exits when ctx is cancelled or
// the QUIC connection closes.
func (p *DHTpunchPool) runReadLoop(ctx context.Context, nodeID a2al.NodeID, mb *modeBConn) {
	qc := mb.qc
	defer func() {
		p.mu.Lock()
		if cur, ok := p.pool[nodeID]; ok && cur == mb {
			delete(p.pool, nodeID)
			// New↔Old interop resilience: if the active conn terminated on its
			// own (e.g. an older peer killed our EKM winner via dropLoserQUIC)
			// rather than via our own mb.cancel, promote the newest alive
			// draining conn back to active and cancel its drain timer.
			// Note: check ctx.Err() == nil instead of !modeBConnAlive(qc),
			// because quic-go can wake AcceptStream with CONNECTION_CLOSE a few
			// microseconds before qc.Context() finishes cancelling.
			if !p.closed && ctx.Err() == nil {
				p.promoteDrainingLocked(nodeID)
			}
		} else if list := p.draining[nodeID]; len(list) > 0 {
			for i, d := range list {
				if d == mb {
					if d.drainTimer != nil {
						d.drainTimer.Stop()
						d.drainTimer = nil
					}
					list = append(list[:i], list[i+1:]...)
					if len(list) == 0 {
						delete(p.draining, nodeID)
					} else {
						p.draining[nodeID] = list
					}
					break
				}
			}
		}
		p.mu.Unlock()
	}()
	for {
		st, err := qc.AcceptStream(ctx)
		if err != nil {
			return
		}
		go func(s quic.Stream) {
			defer s.Close()
			data, err := io.ReadAll(io.LimitReader(s, maxDHTPunchMsg))
			if err != nil || len(data) == 0 {
				return
			}
			mb.lastRxAt.Store(time.Now().UnixNano())
			if n := p.node(); n != nil {
				n.InjectReceived(data, qc.RemoteAddr())
			}
		}(st)
	}
}

// ProbeAndPrune tests each cached Mode B connection and evicts dead ones.
// Called at the start of handleNetworkChangeCascade to eliminate stale
// HasConn entries before they can pollute send-plan decisions.
//
// For each entry:
//   - If qc.Context().Err() != nil: already dead, evict immediately (no I/O).
//   - Otherwise: attempt OpenStreamSync; failure → evict.
//     A successful probe opens and immediately closes an empty stream, which
//     is harmless to the remote's runReadLoop (empty data → handler returns).
//
// All probes run concurrently; total elapsed ≤ timeout regardless of pool size.
// Returns the number of evicted connections.
func (p *DHTpunchPool) ProbeAndPrune(timeout time.Duration) int {
	p.mu.Lock()
	type entry struct {
		id a2al.NodeID
		qc quic.Connection
	}
	snapshot := make([]entry, 0, len(p.pool))
	for id, mb := range p.pool {
		snapshot = append(snapshot, entry{id, mb.qc})
	}
	p.mu.Unlock()

	if len(snapshot) == 0 {
		return 0
	}

	// pruneOne evicts the entry only if pool still holds the same qc instance,
	// guarding against a freshly established connection being removed.
	pruneOne := func(id a2al.NodeID, qc quic.Connection) {
		p.mu.Lock()
		mb, ok := p.pool[id]
		if ok && mb.qc == qc {
			delete(p.pool, id)
		} else {
			ok = false
		}
		p.mu.Unlock()
		if ok {
			closeModeBConn(mb, "mode-b probe failed")
		}
	}

	var pruned atomic.Int32
	var wg sync.WaitGroup
	for _, e := range snapshot {
		if !modeBConnAlive(e.qc) {
			// Fast path: QUIC context already cancelled — dead with no I/O needed.
			pruneOne(e.id, e.qc)
			pruned.Add(1)
			continue
		}
		// Slow path: verify with a stream open under timeout.
		wg.Add(1)
		go func(id a2al.NodeID, qc quic.Connection) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			st, err := qc.OpenStreamSync(ctx)
			if err != nil {
				pruneOne(id, qc)
				pruned.Add(1)
				return
			}
			_ = st.Close()
		}(e.id, e.qc)
	}
	wg.Wait()

	n := int(pruned.Load())
	p.log.Info("wake/netchange: punch pool probed",
		"total", len(snapshot), "evicted", n, "kept", len(snapshot)-n)
	return n
}

// HasConn implements dht.PunchTransport.
// Returns true if an active Mode B QUIC connection exists for nodeID.
func (p *DHTpunchPool) HasConn(nodeID a2al.NodeID) bool {
	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	p.mu.Unlock()
	return ok && mb != nil && modeBConnAlive(mb.qc)
}

// InvalidateConn implements dht.PunchTransport.
// Called by the DHT layer when a QUIC-routed RPC times out (soft timeout).
//
// Generation-scoped: connGen must be non-zero and match the currently active
// modeBConn.gen for nodeID; otherwise the late timeout from a superseded
// connection is ignored so it never penalises the live replacement.
//
// Layered policy:
//   - If the underlying QUIC connection is already dead, evict and close immediately.
//   - Connections younger than modeBSoftExemptWindow (2s) or with valid RX
//     within modeBSoftExemptWindow are exempt from soft-timeout eviction.
//   - Concurrent timeouts within modeBSoftBurstWindow (1.5s) coalesce into one strike.
//   - Evict and close once strikes reach modeBSoftMaxStrikes (3) or 2+ strikes
//     spanning >= modeBSoftMinSpan (4s) without intervening RX (real blackhole
//     evicted within ~5-8s while lossy/jittery links incur zero false evictions).
func (p *DHTpunchPool) InvalidateConn(nodeID a2al.NodeID, connGen uint64) {
	if connGen == 0 {
		return
	}
	now := time.Now()
	var toClose *modeBConn
	reason := ""

	p.mu.Lock()
	mb, ok := p.pool[nodeID]
	if !ok || mb == nil {
		p.mu.Unlock()
		return
	}
	if mb.gen != connGen {
		curGen := mb.gen
		p.mu.Unlock()
		p.log.Debug("dht punch: ignoring stale-gen soft timeout", "node", nodeID, "got_gen", connGen, "active_gen", curGen)
		return
	}
	if !modeBConnAlive(mb.qc) {
		delete(p.pool, nodeID)
		toClose = mb
		reason = "mode-b closed"
		p.mu.Unlock()
		closeModeBConn(toClose, reason)
		return
	}

	if now.Sub(mb.createdAt) < modeBSoftExemptWindow {
		p.mu.Unlock()
		p.log.Debug("dht punch: soft timeout exempt (new conn)", "node", nodeID)
		return
	}
	if rxNano := mb.lastRxAt.Load(); rxNano > 0 {
		lastRx := time.Unix(0, rxNano)
		if now.Sub(lastRx) < modeBSoftExemptWindow {
			mb.softStrikes = 0
			mb.firstStrikeAt = time.Time{}
			mb.lastStrikeAt = time.Time{}
			p.mu.Unlock()
			p.log.Debug("dht punch: soft timeout exempt (recent rx)", "node", nodeID)
			return
		}
		if !mb.firstStrikeAt.IsZero() && lastRx.After(mb.firstStrikeAt) {
			mb.softStrikes = 0
			mb.firstStrikeAt = time.Time{}
			mb.lastStrikeAt = time.Time{}
		}
	}
	if !mb.lastStrikeAt.IsZero() && now.Sub(mb.lastStrikeAt) > modeBSoftStrikeDecay {
		mb.softStrikes = 0
		mb.firstStrikeAt = time.Time{}
		mb.lastStrikeAt = time.Time{}
	}
	if !mb.lastStrikeAt.IsZero() && now.Sub(mb.lastStrikeAt) < modeBSoftBurstWindow {
		p.mu.Unlock()
		return
	}

	mb.softStrikes++
	if mb.softStrikes == 1 {
		mb.firstStrikeAt = now
	}
	mb.lastStrikeAt = now
	shouldEvict := mb.softStrikes >= modeBSoftMaxStrikes ||
		(mb.softStrikes >= 2 && now.Sub(mb.firstStrikeAt) >= modeBSoftMinSpan)
	if shouldEvict {
		delete(p.pool, nodeID)
		toClose = mb
		reason = "mode-b soft timeout"
	}
	strikes := mb.softStrikes
	p.mu.Unlock()

	if toClose != nil {
		p.log.Debug("dht punch: invalidating stale conn after soft timeouts", "node", nodeID, "strikes", strikes)
		closeModeBConn(toClose, reason)
	} else {
		p.log.Debug("dht punch: soft timeout strike recorded", "node", nodeID, "strikes", strikes)
	}
}

// collectAllLocked removes all active and draining connections from the pool,
// stops all drain timers, and returns them so the caller can close them off p.mu.
func (p *DHTpunchPool) collectAllLocked() []*modeBConn {
	total := len(p.pool)
	for _, list := range p.draining {
		total += len(list)
	}
	if total == 0 {
		return nil
	}
	conns := make([]*modeBConn, 0, total)
	for id, mb := range p.pool {
		delete(p.pool, id)
		conns = append(conns, mb)
	}
	for id, list := range p.draining {
		delete(p.draining, id)
		for _, d := range list {
			if d.drainTimer != nil {
				d.drainTimer.Stop()
				d.drainTimer = nil
			}
			conns = append(conns, d)
		}
	}
	return conns
}

// EvictAll closes and evicts all Mode B QUIC connections.
// Called when the network topology changes: ICE-negotiated paths are bound
// to the old interface/NAT mapping and must be treated as invalid wholesale.
// Re-punch happens naturally on the next DHT RPC via deferICE / replication-probe.
func (p *DHTpunchPool) EvictAll() {
	p.mu.Lock()
	conns := p.collectAllLocked()
	p.mu.Unlock()

	for _, mb := range conns {
		closeModeBConn(mb, "mode-b network change")
	}
	if len(conns) > 0 {
		p.log.Info("dht punch: evicted all conns after network change", "count", len(conns))
	}
}

// Close shuts down the pool and immediately closes all active and draining
// Mode B QUIC connections so Host.Close() does not stall waiting for
// quic.Transport.Close() drain.
func (p *DHTpunchPool) Close() {
	p.mu.Lock()
	p.closed = true
	conns := p.collectAllLocked()
	p.mu.Unlock()

	for _, mb := range conns {
		closeModeBConn(mb, "host closed")
	}
}

// ConnCount returns the number of active Mode B connections (for diagnostics).
func (p *DHTpunchPool) ConnCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pool)
}

// Ensure DHTpunchPool satisfies the interface at compile time.
var _ dht.PunchTransport = (*DHTpunchPool)(nil)
