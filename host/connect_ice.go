// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v2"
	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
)

// noAgentRetries is the number of extra attempts after a "noagent" response.
// A noagent reply means the callee is momentarily unregistered (e.g. reconnect
// after keepalive gap). Two retries with a 3 s pause each cover the typical
// 2–5 s reconnect window without significantly delaying callers in the normal
// (non-noagent) path.
const noAgentRetries = 2

// noAgentRetryDelay is the pause between noagent retry attempts.
// Package var so fast unit tests can lower it without waiting 6 s.
var noAgentRetryDelay = 3 * time.Second

// iceHubTimeout caps the time spent on a single ICE signal hub when racing
// multiple hubs in parallel. 30 s is enough for successful ICE negotiation
// (~1–5 s on cooperative NATs) while bounding the wait on stuck hubs so that
// the winner can be returned promptly.
const iceHubTimeout = 30 * time.Second

// punchHeadStartMaxWait caps the brief Happy-Eyeballs head start given to
// single-socket DCUtR Round 1 before multi-socket pion/ice GatherCandidates
// begins on shared-socket NAT hosts. Released immediately once Round 1 fires
// (+20 ms), on punch setup error, or when a non-DCUtR peer sends "eoc" without
// any punch frame; 550 ms is the worst-case ceiling (e.g. TURN relay fallback).
const punchHeadStartMaxWait = 550 * time.Millisecond

// punchHeadStartAbsMax bounds how long a callee-side session (anchorOnPunch)
// holds deferred ICE gathering while it has seen no punch frame at all and no
// "eoc" yet. The 550 ms window above is then counted from the first punch
// frame, so slow signaling cannot expire it before Round 1 can fire.
const punchHeadStartAbsMax = 1500 * time.Millisecond

// shouldDeferICEGather gates deferred pion/ice gathering on:
//
//	shared socket ∧ this session runs punch ∧ non-public bind ∧ no active UPnP.
//
// Does not exempt HasTrustedV4 so multi-tier CGNAT nodes with partial consensus
// are also shielded from ephemeral STUN bursts.
func (h *Host) shouldDeferICEGather(willPunch bool) bool {
	if !willPunch || h.stunProber == nil {
		return false
	}
	if h.hasActiveUPnP() {
		return false
	}
	return h.sense == nil || !h.sense.IsV4BindPublic()
}

// anchorOnPunch (callee side) starts the punchHeadStartMaxWait window at the
// first punch frame instead of at call time; until then only eoc-without-punch,
// ctx, or punchHeadStartAbsMax release the hold. Caller sessions pass false
// and keep the original fixed window.
func waitPunchHeadStart(ctx context.Context, sess *iceSession, deferICE bool, fired <-chan struct{}, anchorOnPunch bool) {
	if !deferICE || fired == nil {
		return
	}
	limit := punchHeadStartMaxWait
	var punchSeen <-chan struct{}
	if anchorOnPunch && sess != nil && sess.punchSeen != nil {
		limit = punchHeadStartAbsMax
		punchSeen = sess.punchSeen
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	var eocCh <-chan struct{}
	if sess != nil {
		eocCh = sess.remoteEOC
	}
	for {
		select {
		case <-fired:
			return
		case <-t.C:
			return
		case <-ctx.Done():
			return
		case <-punchSeen:
			punchSeen = nil
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
			t.Reset(punchHeadStartMaxWait)
		case <-eocCh:
			eocCh = nil
			if sess == nil || !sess.sawPunch.Load() {
				return
			}
		}
	}
}

// closeUnusedICEAfterJoin runs when punch wins and ICE is unused.
// Closes the ICE session immediately (unblocking Dial/Accept) and drains
// leftover QUIC connections concurrently without waiting for pathEnd.
func closeUnusedICEAfterJoin(sess *iceSession, drain func()) {
	go sess.Close()
	go drain()
}

// dropLoserQUIC closes a superseded QUIC and runs teardown if present.
// Agent close is serialized by sess.closeAgent; leftover ICE Transport teardown
// is safe to run after punch already closed the agent.
func dropLoserQUIC(qc quic.Connection, teardown func()) {
	if qc != nil {
		_ = qc.CloseWithError(0, "superseded by faster path")
	}
	if teardown != nil {
		teardown()
	}
}

// hasTURNURLs reports whether the given STUN/TURN URL list contains at least
// one TURN or TURNS entry, determining whether ErrRelayRequired is returned
// when relay is disabled and direct connectivity fails.
func hasTURNURLs(urls []*stun.URI) bool {
	for _, u := range urls {
		if u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS {
			return true
		}
	}
	return false
}

// recordICESession extracts the selected candidate pair and all collected
// trickle candidates from a completed ICE session and writes them into the
// peerICECache for future dial acceleration.
func (h *Host) recordICESession(remote a2al.Address, sess *iceSession) {
	if sess == nil {
		return
	}
	pair, err := sess.selectedCandidatePair()
	if err != nil || pair == nil {
		return
	}
	h.iceCache.Record(remote, pair.Remote, sess.snapshotRemoteCands())
}

// salvageICESession caches remote peer-reflexive endpoints from succeeded
// checklist pairs after a failed session so the next dial to the same peer
// can inject known-good hints without repeating full discovery.
func (h *Host) salvageICESession(remote a2al.Address, sess *iceSession) {
	if sess == nil || remote == (a2al.Address{}) {
		return
	}
	cands := sess.salvageableRemoteCandidates()
	if len(cands) == 0 {
		return
	}
	h.iceCache.Record(remote, cands[0], cands[1:])
}

// connectViaICESignal is the controlling (caller) ICE path:
// WebSocket signaling → ICE pair selection → QUIC over ICE → agent-route.
//
// Signal hub selection: prefer er.Signals (multi-center list); fall back to
// er.Signal for backward compatibility with old peers.
//
// When multiple hubs are available they are raced in parallel (Happy Eyeballs).
// Each hub gets an independent sub-context capped at iceHubTimeout so a slow
// or stuck hub cannot starve the remaining candidates. The first successful
// connection wins; any redundant successes are closed immediately.
//
// Resource lifecycle: the ICE session (agent, WS) and quic.Transport are tied
// to the returned quic.Connection via a background goroutine that cleans them
// up when the connection closes. The caller must NOT close these resources
// separately.
func (h *Host) connectViaICESignal(ctx context.Context, localCert tls.Certificate, localAgent, expectRemote a2al.Address, er *protocol.EndpointRecord, opts DialOptions, hostKey string) (quic.Connection, bool, error) {
	signalURLs := er.Signals
	if len(signalURLs) == 0 && er.Signal != "" {
		signalURLs = []string{er.Signal}
	}
	if len(signalURLs) == 0 {
		return nil, false, errors.New("a2al/host: no signal url in record")
	}

	room := signaling.RoomID(localAgent.String(), expectRemote.String())
	relayPolicy := iceRelayPolicy{
		UseLocalTURN:      !opts.DisableRelay,
		AcceptRemoteRelay: !opts.DisableRelay,
	}
	iceURLs, quotaErr, nonQuotaErr := h.mergeICEURLs(ctx, relayPolicy.UseLocalTURN)

	if len(signalURLs) == 1 {
		conn, relayed, win, err := h.tryICEViaHub(ctx, localCert, localAgent, expectRemote, signalURLs[0], room, iceURLs, relayPolicy, quotaErr, nonQuotaErr, opts.SkipNoAgentRetry)
		if err == nil && win != nil {
			if hostKey != "" {
				win.sess.CloseSignaling()
				h.nodeTransPool.register(hostKey, win, conn)
			} else {
				win.close()
			}
		}
		return conn, relayed, err
	}

	// Race all hubs in parallel; return the first success.
	type res struct {
		conn      quic.Connection
		isRelayed bool
		win       *iceTransportWin // non-nil when ICE (not relay) won this hub
		err       error
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	ch := make(chan res, len(signalURLs))
	for _, hub := range signalURLs {
		hub := hub
		go func() {
			hubCtx, hubCancel := context.WithTimeout(raceCtx, iceHubTimeout)
			defer hubCancel()
			conn, relayed, win, err := h.tryICEViaHub(hubCtx, localCert, localAgent, expectRemote, hub, room, iceURLs, relayPolicy, quotaErr, nonQuotaErr, opts.SkipNoAgentRetry)
			ch <- res{conn, relayed, win, err}
		}()
	}

	var errs []error
	for received := 0; received < len(signalURLs); received++ {
		r := <-ch
		if r.err == nil {
			raceCancel()
			// Register the winner's transport for reuse.
			if hostKey != "" && r.win != nil {
				r.win.sess.CloseSignaling()
				h.nodeTransPool.register(hostKey, r.win, r.conn)
			} else if r.win != nil {
				r.win.close()
			}
			// Drain remaining goroutines; close redundant successes and their transports.
			if remaining := len(signalURLs) - received - 1; remaining > 0 {
				go func(n int) {
					for i := 0; i < n; i++ {
						r2 := <-ch
						if r2.conn != nil {
							_ = r2.conn.CloseWithError(0, "superseded by faster ice hub")
						}
						if r2.win != nil {
							r2.win.close()
						}
					}
				}(remaining)
			}
			return r.conn, r.isRelayed, nil
		}
		errs = append(errs, r.err)
	}
	return nil, false, errors.Join(errs...)
}

// tryICEViaHub attempts an ICE → QUIC handshake through one signal hub.
// ICE connectivity checks race against a DCUtR punch attempt on the same
// WebSocket; the first QUIC connection to be established wins.
// noAgentRetries are applied when the hub reports the callee is not registered.
func (h *Host) tryICEViaHub(ctx context.Context, localCert tls.Certificate, localAgent, expectRemote a2al.Address, signalBase, room string, iceURLs []*stun.URI, relayPolicy iceRelayPolicy, quotaErr, nonQuotaErr error, skipNoAgentRetry bool) (quic.Connection, bool, *iceTransportWin, error) {
	wsURL, err := signaling.AppendRoomToICEURL(signalBase, room)
	if err != nil {
		return nil, false, nil, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}
	wsURL, err = signaling.AppendQuery(wsURL, "target", expectRemote.String())
	if err != nil {
		return nil, false, nil, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}
	wsURL, err = signaling.AppendQuery(wsURL, "caller", localAgent.String())
	if err != nil {
		return nil, false, nil, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}

	hints := h.iceCache.Hints(expectRemote)
	deferICE := h.shouldDeferICEGather(expectRemote != (a2al.Address{}))

	// Retry loop for noagent (callee momentarily reconnecting).
	// Background auto-sync dials pass skipNoAgentRetry=true to avoid burning
	// multiple hubs × 3 rounds on a sleeping peer when an outer backoff handles
	// subsequent probes.
	maxRetries := noAgentRetries
	if skipNoAgentRetry {
		maxRetries = 0
	}
	var (
		sess       *iceSession
		remoteCred [2]string
	)
	for attempt := 0; attempt <= maxRetries; attempt++ {
		h.log.Debug("ice dial attempt", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "attempt", attempt+1, "max_attempts", maxRetries+1)
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, false, nil, ctx.Err()
			case <-time.After(noAgentRetryDelay):
			}
		}
		sess, remoteCred, err = startICESessionOpts(ctx, wsURL, iceURLs, true, false, relayPolicy, h.cfg.ICENetworkTypes, hints, deferICE, h.iceNetFactory)
		if !errors.Is(err, ErrNoAgent) {
			break
		}
		if sess != nil {
			sess.Close()
			sess = nil
		}
		if attempt < maxRetries {
			h.log.Debug("ice dial retry on noagent", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "attempt", attempt+1)
		}
	}
	if err != nil {
		h.log.Warn("ice session start failed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "err", err)
		return nil, false, nil, err
	}

	sessOwned := true
	defer func() {
		if sessOwned {
			sess.Close()
		}
	}()

	// Race ICE completion (QUIC over ICE) against DCUtR punch.
	// pathEnd=true is a sentinel meaning "this goroutine has finished sending connections".
	// Each of the two goroutines (ICE and punch) emits exactly one pathEnd when done.
	// Connections are emitted to ch as they are established (punch may yield 0-2).
	type connResult struct {
		qc        quic.Connection
		teardown  func()
		fromICE   bool
		isRelayed bool
		pathEnd   bool // sentinel: goroutine finished
		err       error
		tr        *quic.Transport // ICE path only; non-nil when ICE won (not relayed)
		ra        *net.UDPAddr    // ICE path only; remote UDP addr of selected pair
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	// ch capacity: 1 ICE conn + 1 ICE pathEnd + N punch conn + 1 punch pathEnd.
	// Punch may forward more than 2 connections (full fire-round budget); buffered
	// at 5 as a reasonable bound — punch goroutine forwards continuously while
	// the race loop drains ch, so momentary overflow is the only risk.
	ch := make(chan connResult, 5)
	round1Fired := make(chan struct{})
	var closeFiredOnce sync.Once
	markRound1Fired := func() { closeFiredOnce.Do(func() { close(round1Fired) }) }

	// ICE goroutine: complete connectivity checks then dial QUIC over ICE.
	go func() {
		waitPunchHeadStart(raceCtx, sess, deferICE, round1Fired, false)
		if err := raceCtx.Err(); err != nil {
			ch <- connResult{pathEnd: true, err: err}
			return
		}
		if iErr := completeICESession(raceCtx, sess, true, remoteCred); iErr != nil {
			h.salvageICESession(expectRemote, sess)
			ch <- connResult{pathEnd: true, err: iErr}
			return
		}
		pconn, pcErr := newIcePacketConn(sess.iceConn)
		if pcErr != nil {
			sess.closeAgent()
			ch <- connResult{pathEnd: true, err: pcErr}
			return
		}
		tr := &quic.Transport{Conn: pconn}
		ra, ok := sess.iceConn.RemoteAddr().(*net.UDPAddr)
		if !ok || ra == nil {
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: fmt.Errorf("a2al/host: ice remote addr is %T", sess.iceConn.RemoteAddr())}
			return
		}
		cliTLS, tlsErr := quicClientTLSWithCert(localCert, expectRemote)
		if tlsErr != nil {
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: tlsErr}
			return
		}
		qc, dialErr := tr.Dial(raceCtx, ra, cliTLS, defaultQUICConfig())
		if dialErr != nil {
			h.log.Debug("quic dial over ice failed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "dst", ra, "err", dialErr)
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: dialErr}
			return
		}
		h.log.Debug("quic dial over ice ok", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "dst", ra)
		ch <- connResult{
			qc:        qc,
			teardown:  func() { closeICETransport(tr, sess); sess.CloseSignaling() },
			fromICE:   true,
			isRelayed: sess.isRelayedCandidate(),
			tr:        tr,
			ra:        ra,
		}
		ch <- connResult{pathEnd: true}
	}()

	// Punch goroutine: DCUtR synchronized hole-punch, runs concurrently with ICE.
	// Forwards all established connections from punchDial for the full fire-round
	// budget, giving onConn maximum fallback candidates.
	go func() {
		punchOutCh := make(chan punchWin, 2)
		punchErr := h.punchDial(raceCtx, sess, true, localCert, expectRemote, defaultQUICConfig(), punchOutCh, markRound1Fired)
		if punchErr != nil {
			ch <- connResult{pathEnd: true, err: punchErr}
			return
		}
		for w := range punchOutCh {
			h.log.Debug("quic dial over punch ok", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase)
			ch <- connResult{qc: w.qc, teardown: w.teardown}
		}
		ch <- connResult{pathEnd: true}
	}()

	// Collect: first established connection wins.
	// Loop until winner found or both goroutines have finished (pathsDone == 2).
	pathsDone := 0
	var winnerR *connResult
	var errs []error

	for winnerR == nil && pathsDone < 2 {
		r := <-ch
		if r.pathEnd {
			pathsDone++
			if r.err != nil {
				errs = append(errs, r.err)
			}
			continue
		}
		// First connection: winner candidate. Stop both goroutines.
		raceCancel()
		if r.fromICE {
			h.recordICESession(expectRemote, sess)
		}
		sessOwned = false
		cp := r
		winnerR = &cp
	}

	if winnerR == nil {
		h.salvageICESession(expectRemote, sess)
		h.log.Warn("ice+punch both failed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "errs", errs)
		joined := errors.Join(errs...)
		if !relayPolicy.UseLocalTURN && !relayPolicy.AcceptRemoteRelay {
			if h.hasConfiguredTURN() || sess.sawRemoteRelay.Load() {
				return nil, false, nil, fmt.Errorf("%w: %w", ErrRelayRequired, joined)
			}
		} else if !hasTURNURLs(iceURLs) && quotaErr != nil && nonQuotaErr == nil {
			return nil, false, nil, fmt.Errorf("%w: %w", quotaErr, joined)
		}
		return nil, false, nil, joined
	}

	remPaths := 2 - pathsDone
	drainLosers := func() {
		for rem := remPaths; rem > 0; {
			r2 := <-ch
			if r2.pathEnd {
				rem--
				continue
			}
			dropLoserQUIC(r2.qc, r2.teardown)
		}
	}
	if winnerR.fromICE {
		go drainLosers()
	} else {
		closeUnusedICEAfterJoin(sess, drainLosers)
	}

	if ctrlErr := h.doDialerControlStream(ctx, winnerR.qc, expectRemote); ctrlErr != nil {
		h.log.Warn("agent-route failed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase, "err", ctrlErr)
		_ = winnerR.qc.CloseWithError(1, "agent-route")
		if winnerR.teardown != nil {
			winnerR.teardown()
		}
		return nil, false, nil, ctrlErr
	}

	// When ICE (not relay, not punch) won, extract resources for potential
	// transport reuse. The returned iceTransportWin transfers ownership of
	// tr and sess to the caller; teardown becomes a no-op.
	var win *iceTransportWin
	if winnerR.fromICE && !winnerR.isRelayed && winnerR.tr != nil {
		win = &iceTransportWin{
			tr:         winnerR.tr,
			sess:       sess,
			remoteAddr: winnerR.ra,
		}
		sessOwned = false
		winnerR.teardown = nil
	}

	go func(td func()) {
		<-winnerR.qc.Context().Done()
		h.log.Debug("ice/punch quic closed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "hub", signalBase)
		if td != nil {
			td()
		}
	}(winnerR.teardown)
	return winnerR.qc, winnerR.isRelayed, win, nil
}

// acceptICEToQUIC runs the controlled (callee) side of ICE signaling, then
// builds a QUIC listener and accepts exactly one incoming connection.
// It returns the raw QUIC connection and the peer's UDP address without
// performing any upper-layer handshake (agent-route or DHT).
//
// qcfg selects the QUIC configuration; pass defaultQUICConfig() for Mode A
// (agent connections) or modeBQUICConfig() for Mode B (DHT control plane).
//
// onConn, when non-nil, is called for each established QUIC connection and
// acts as the winner selector: the first connection for which onConn returns
// nil is returned to the caller; the others are closed. Mode A uses this to
// race the control stream across ICE and punch connections when both complete
// nearly simultaneously so both sides agree on one winner. When nil, the first
// established QUIC connection wins without verification (Mode B).
//
// isDirect is true when the selected ICE candidate pair is host/srflx on both
// local and remote sides (no prflx hole-punch or TURN relay required). When
// true, the peer is admitted to the standard routing bucket (tabAdd) rather
// than the punched zone. Note that srflx still involves NAT; "direct" here
// means no ongoing punch maintenance is required, not NAT-free. DCUtR punch
// paths always yield isDirect=false.
//
// The caller must invoke teardown when the connection is no longer needed.
//
// expectRemote, when non-zero, selects cached ICE hints for the peer and
// records the session outcome into peerICECache. Pass a zero value (e.g. for
// DHT Mode B callers with NodeID-keyed routing) to skip caching.
func (h *Host) acceptICEToQUIC(ctx context.Context, wsURL string, cert tls.Certificate, qcfg *quic.Config, expectRemote a2al.Address, onConn func(context.Context, quic.Connection) error, relayPolicy iceRelayPolicy) (qc quic.Connection, peerUDP *net.UDPAddr, isDirect bool, isRelayed bool, teardown func(), err error) {
	zeroAddr := a2al.Address{}
	var hints []iceHint
	if expectRemote != zeroAddr {
		hints = h.iceCache.Hints(expectRemote)
	}
	iceURLs, _, _ := h.mergeICEURLs(ctx, relayPolicy.UseLocalTURN)
	deferICE := h.shouldDeferICEGather(expectRemote != zeroAddr)

	sess, remoteCred, err := startICESessionOpts(ctx, wsURL, iceURLs, false, false, relayPolicy, h.cfg.ICENetworkTypes, hints, deferICE, h.iceNetFactory)
	if err != nil {
		return nil, nil, false, false, nil, err
	}

	sessOwned := true
	defer func() {
		if sessOwned {
			sess.Close()
		}
	}()

	// Race ICE accept against DCUtR punch.
	// pathEnd=true is a sentinel: goroutine finished sending connections.
	// ICE emits 0-1 connection + 1 pathEnd; punch emits 0-2 connections + 1 pathEnd.
	type connResult struct {
		qc        quic.Connection
		peerUDP   *net.UDPAddr
		isDirect  bool
		isRelayed bool
		fromICE   bool
		teardown  func()
		pathEnd   bool // sentinel: goroutine finished
		err       error
		tr        *quic.Transport // ICE callee path, Mode A only; non-nil signals server registration
		ln        *quic.Listener  // ICE callee path, Mode A only; kept open for server
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	// ch capacity: 1 ICE conn + 1 ICE pathEnd + N punch conn + 1 punch pathEnd.
	// Punch may forward more than 2 connections (full fire-round budget); buffered
	// at 5 as a reasonable bound — punch goroutine forwards continuously while
	// the race loop drains ch, so momentary overflow is the only risk.
	ch := make(chan connResult, 5)
	round1Fired := make(chan struct{})
	var closeFiredOnce sync.Once
	markRound1Fired := func() { closeFiredOnce.Do(func() { close(round1Fired) }) }

	// ICE goroutine: complete controlled-side connectivity checks then accept QUIC.
	go func() {
		waitPunchHeadStart(raceCtx, sess, deferICE, round1Fired, true)
		if err := raceCtx.Err(); err != nil {
			ch <- connResult{pathEnd: true, err: err}
			return
		}
		if iceErr := completeICESession(raceCtx, sess, false, remoteCred); iceErr != nil {
			if expectRemote != zeroAddr {
				h.salvageICESession(expectRemote, sess)
			}
			ch <- connResult{pathEnd: true, err: iceErr}
			return
		}
		if expectRemote != zeroAddr {
			h.recordICESession(expectRemote, sess)
		}
		direct := sess.isDirectCandidate()
		pconn, pcErr := newIcePacketConn(sess.iceConn)
		if pcErr != nil {
			sess.closeAgent()
			ch <- connResult{pathEnd: true, err: pcErr}
			return
		}
		tr := &quic.Transport{Conn: pconn}
		srvTLS := quicServerTLSWithSNI(cert, h.certForSNI)
		ln, lnErr := tr.Listen(srvTLS, qcfg)
		if lnErr != nil {
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: lnErr}
			return
		}
		iqc, acceptErr := ln.Accept(raceCtx)
		if onConn == nil {
			// Mode B (DHT): single-use listener, close immediately.
			_ = ln.Close()
		}
		// Mode A: keep ln open; outer winner selection registers it with the server.
		if acceptErr != nil {
			if onConn != nil {
				_ = ln.Close()
			}
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: acceptErr}
			return
		}
		ra, ok := iqc.RemoteAddr().(*net.UDPAddr)
		if !ok || ra == nil {
			_ = iqc.CloseWithError(1, "non-udp remote")
			if onConn != nil {
				_ = ln.Close()
			}
			closeICETransport(tr, sess)
			ch <- connResult{pathEnd: true, err: fmt.Errorf("a2al/host: ice remote addr is %T", iqc.RemoteAddr())}
			return
		}
		var keptLn *quic.Listener
		if onConn != nil {
			keptLn = ln // Mode A: pass to outer scope for server registration
		}
		ch <- connResult{
			qc:        iqc,
			peerUDP:   ra,
			isDirect:  direct,
			isRelayed: sess.isRelayedCandidate(),
			fromICE:   true,
			teardown:  func() { closeICETransport(tr, sess); sess.CloseSignaling() },
			tr:        tr,
			ln:        keptLn,
		}
		ch <- connResult{pathEnd: true}
	}()

	// Punch goroutine: DCUtR callee side (controlled=false).
	// Requires a known expectRemote for TLS verification; skip when zero.
	// Forwards all established connections for the full fire-round budget.
	// Teardown for each punchWin is a no-op; unused ICE is closed immediately
	// when punch wins (closeUnusedICEAfterJoin).
	go func() {
		if expectRemote == zeroAddr {
			markRound1Fired()
			ch <- connResult{pathEnd: true, err: fmt.Errorf("punch: expectRemote not set")}
			return
		}
		punchOutCh := make(chan punchWin, 2)
		var punchOpts *punchDialOptions
		if onConn == nil && expectRemote != zeroAddr && h.punchPool != nil {
			expectNID := a2al.NodeIDFromAddress(expectRemote)
			punchOpts = &punchDialOptions{
				onStray: func(w punchWin) {
					h.punchPool.addConnWithTeardown(expectNID, w.qc, w.teardown)
				},
			}
		}
		punchErr := h.punchDialWithOptions(raceCtx, sess, false, cert, expectRemote, qcfg, punchOutCh, markRound1Fired, punchOpts)
		if punchErr != nil {
			ch <- connResult{pathEnd: true, err: punchErr}
			return
		}
		for w := range punchOutCh {
			ch <- connResult{
				qc:       w.qc,
				peerUDP:  w.peer,
				teardown: w.teardown,
			}
		}
		ch <- connResult{pathEnd: true}
	}()

	// drainCh waits for rem pathEnds and drops leftover QUIC conns.
	drainCh := func(rem int) {
		for rem > 0 {
			r2 := <-ch
			if r2.pathEnd {
				rem--
				continue
			}
			dropLoserQUIC(r2.qc, r2.teardown)
		}
	}

	if onConn == nil {
		// Mode B (DHT): first established QUIC connection wins, no stream check.
		// Extra Mode B punch connections are handed to DHTpunchPool for
		// deterministic EKM tie-break + bounded drain instead of immediate
		// dropLoserQUIC mutual kill. Unused ICE connections when punch wins are
		// still dropped because closeUnusedICEAfterJoin closes sess immediately.
		drainModeB := func(rem int, winFromICE bool) {
			for rem > 0 {
				r2 := <-ch
				if r2.pathEnd {
					rem--
					continue
				}
				if (!winFromICE && r2.fromICE) || expectRemote == zeroAddr || h.punchPool == nil || r2.qc == nil {
					dropLoserQUIC(r2.qc, r2.teardown)
					continue
				}
				h.punchPool.addConnWithTeardown(a2al.NodeIDFromAddress(expectRemote), r2.qc, r2.teardown)
			}
		}
		pathsDone := 0
		var errs []error
		for pathsDone < 2 {
			r := <-ch
			if r.pathEnd {
				pathsDone++
				if r.err != nil {
					errs = append(errs, r.err)
				}
				continue
			}
			raceCancel()
			sessOwned = false
			rem := 2 - pathsDone
			if !r.fromICE {
				closeUnusedICEAfterJoin(sess, func() { drainModeB(rem, false) })
			} else {
				go drainModeB(rem, true)
			}
			return r.qc, r.peerUDP, r.isDirect, r.isRelayed, r.teardown, nil
		}
		if expectRemote != zeroAddr {
			h.salvageICESession(expectRemote, sess)
		}
		return nil, nil, false, false, nil, errors.Join(errs...)
	}

	// Mode A (agent): race control streams across all established QUIC connections.
	// Winner is the first connection on which onConn succeeds (i.e. the connection
	// the caller is actually using). This prevents the ICE-vs-punch winner mismatch
	// where both sides independently pick different paths.
	//
	// For punch winners: unused ICE is closed immediately
	// (closeUnusedICEAfterJoin), not when the agent QUIC later dies.
	type strmResult struct {
		connResult
		streamErr error
	}
	strmCh := make(chan strmResult, 3) // up to 3 concurrent stream races (1 ICE + 2 punch)
	strmCtx, strmCancel := context.WithCancel(ctx)
	defer strmCancel()

	pathsDone := 0
	strmLaunched := 0
	strmDone := 0
	var pathErrs []error
	var strmErrs []error

	for {
		// Exit when all path goroutines and all stream goroutines have reported.
		// Do NOT select on ctx.Done() here: when ctx is cancelled, raceCtx and
		// strmCtx are also cancelled (they derive from ctx), so all goroutines
		// unblock and send to ch/strmCh naturally. Selecting ctx.Done() directly
		// would return early and leak any QUIC connections already in flight.
		if pathsDone == 2 && strmDone == strmLaunched {
			break
		}
		select {
		case r := <-ch:
			if r.pathEnd {
				pathsDone++
				if r.err != nil {
					pathErrs = append(pathErrs, r.err)
				}
				continue
			}
			// Got a QUIC connection; race the control stream on it.
			strmLaunched++
			go func(r connResult) {
				h.log.Debug("ice stream race: trying path", "component", "ice",
					"path", r.isDirect)
				sErr := onConn(strmCtx, r.qc)
				if sErr != nil {
					h.log.Debug("ice stream race: path rejected", "component", "ice",
						"direct", r.isDirect, "err", sErr)
				}
				strmCh <- strmResult{r, sErr}
			}(r)
		case sr := <-strmCh:
			strmDone++
			if sr.streamErr == nil {
				// Winner: this connection received the caller's stream.
				h.log.Debug("ice stream race: winner selected", "component", "ice",
					"direct", sr.isDirect)
				strmCancel() // stop other stream goroutines
				raceCancel() // stop remaining ICE/punch goroutines
				sessOwned = false

				// Build winner teardown.
				winTD := sr.teardown
				if sr.tr != nil && sr.ln != nil && !sr.isRelayed {
					// ICE winner with transport reuse: register listener with
					// server, transfer ownership of tr, ln, and sess.
					// Close the signaling WebSocket immediately (ICE is done).
					sess.CloseSignaling()
					h.nodeTransServer.register(sr.peerUDP, sr.tr, sr.ln, sess)
					winTD = func() {} // server owns everything
				} else if sr.ln != nil {
					_ = sr.ln.Close()
				}

				remPaths := 2 - pathsDone
				remStrm := strmLaunched - strmDone
				drainLosers := func() {
					drainCh(remPaths)
					for i := 0; i < remStrm; i++ {
						sr2 := <-strmCh
						dropLoserQUIC(sr2.qc, sr2.teardown)
					}
				}
				if sr.tr == nil {
					closeUnusedICEAfterJoin(sess, drainLosers)
				} else {
					go drainLosers()
				}
				return sr.qc, sr.peerUDP, sr.isDirect, sr.isRelayed, winTD, nil
			}
			// This connection's stream failed; close it and try others.
			strmErrs = append(strmErrs, sr.streamErr)
			// Mode A: transport is shared. Do not teardown ICE here.
			_ = sr.qc.CloseWithError(1, "control stream rejected")
			if sr.ln != nil {
				_ = sr.ln.Close()
			}
		}
	}

	if strmLaunched > 0 {
		if expectRemote != zeroAddr {
			h.salvageICESession(expectRemote, sess)
		}
		return nil, nil, false, false, nil, fmt.Errorf("a2al/host: all paths rejected control stream: %w",
			errors.Join(strmErrs...))
	}
	if expectRemote != zeroAddr {
		h.salvageICESession(expectRemote, sess)
	}
	return nil, nil, false, false, nil, errors.Join(pathErrs...)
}

// AcceptICEViaSignal is the controlled (callee) side: WebSocket ICE signaling
// on signalBase, then QUIC-over-ICE. expectRemote is the caller's agent address.
//
// Stream 0 (a2r1/a2r2 agent-route exchange) is consumed internally by
// acceptICEToQUIC's onConn callback for ICE-vs-punch winner selection.
// Callers that feed the returned AgentConn into the gateway MUST use
// daemon.serveResolvedGatewayConn (not serveGatewayConn) to avoid a
// duplicate AcceptStream that would swallow the first data stream.
//
// Same lifetime semantics as connectViaICESignal — resources are freed when
// the AgentConn's underlying QUIC connection closes.
func (h *Host) AcceptICEViaSignal(ctx context.Context, localAgent, expectRemote a2al.Address, signalBase string) (*AgentConn, error) {
	if signalBase == "" {
		return nil, errors.New("a2al/host: empty signal base url")
	}
	h.agentsMu.RLock()
	ag, ok := h.agents[localAgent]
	h.agentsMu.RUnlock()
	if !ok {
		h.log.Debug("ice accept: agent not registered in host",
			"component", "ice",
			"local_aid", localAgent.String(),
			"remote_aid", expectRemote.String())
		return nil, fmt.Errorf("a2al/host: unknown agent %s", localAgent)
	}

	room := signaling.RoomID(localAgent.String(), expectRemote.String())
	wsURL, err := signaling.AppendRoomToICEURL(signalBase, room)
	if err != nil {
		return nil, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}

	// onConn is called for each established QUIC connection and runs the
	// control stream acceptance to determine which connection the caller is
	// actually using. The winning target address is captured via closure.
	var winTarget a2al.Address
	onConn := func(sCtx context.Context, qc quic.Connection) error {
		target, err := h.doAcceptorControlStream(sCtx, qc)
		if err != nil {
			return err
		}
		winTarget = target
		return nil
	}

	qc, _, _, isRelayed, teardown, err := h.acceptICEToQUIC(ctx, wsURL, ag.cert, defaultQUICConfig(), expectRemote, onConn, h.inboundRelayPolicy())
	if err != nil {
		return nil, err
	}

	// Build AgentConn; doAcceptorControlStream already ran inside acceptICEToQUIC.
	ac := &AgentConn{Connection: qc, Local: localAgent, IsRelayed: isRelayed}
	if remote, err := peerAddrFromTLSState(qc.ConnectionState().TLS); err == nil {
		ac.Remote = remote
	}
	if winTarget != (a2al.Address{}) {
		h.agentsMu.RLock()
		_, registered := h.agents[winTarget]
		h.agentsMu.RUnlock()
		if registered {
			ac.Local = winTarget
		}
	}
	if ac.Remote != expectRemote {
		h.log.Warn("ice peer mismatch", "local_aid", localAgent.String(), "expected_remote", expectRemote.String(), "actual_remote", ac.Remote.String())
		_ = qc.CloseWithError(1, "peer mismatch")
		teardown()
		return nil, fmt.Errorf("a2al/host: ICE quic peer want %s got %s", expectRemote, ac.Remote)
	}

	go func() {
		<-qc.Context().Done()
		h.log.Debug("ice quic closed", "local_aid", localAgent.String(), "remote_aid", expectRemote.String(), "close_reason", qc.Context().Err())
		teardown()
	}()
	return ac, nil
}

// modeBQUICConfig returns the QUIC configuration for Mode B (DHT control-plane)
// connections. Key differences from the default (Mode A) config:
//   - KeepAlivePeriod 20s: maintains NAT mappings (<=25s interval)
//   - MaxIdleTimeout 5min: lets transient routing-only peers disconnect naturally when idle
func modeBQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout:  10 * time.Second,
		MaxIdleTimeout:        5 * time.Minute,
		MaxIncomingStreams:    100,
		MaxIncomingUniStreams: 10,
		KeepAlivePeriod:       20 * time.Second,
	}
}

// connectViaICEForDHT performs the controlling (caller) ICE path for Mode B
// (DHT control-plane) connections. Unlike connectViaICESignal it does NOT run
// the agent-route control stream — the returned QUIC connection carries raw DHT
// messages only. The node identity certificate is used for mutual TLS.
//
// When multiple signal hubs are available they are raced in parallel (same as
// connectViaICESignal) so a slow or unreachable hub cannot block the path.
//
// Resource lifetime: teardown is tied to qc.Context() by a background goroutine.
func (h *Host) connectViaICEForDHT(ctx context.Context, er *protocol.EndpointRecord) (qc quic.Connection, peerUDP *net.UDPAddr, isDirect bool, err error) {
	signalURLs := er.Signals
	if len(signalURLs) == 0 && er.Signal != "" {
		signalURLs = []string{er.Signal}
	}
	if len(signalURLs) == 0 {
		return nil, nil, false, errors.New("a2al/host: no signal url in record")
	}
	if er.Address == h.addr {
		return nil, nil, false, errors.New("a2al/host: cannot punch self on control plane")
	}

	nodeCert, certErr := h.defaultAgentCert()
	if certErr != nil {
		return nil, nil, false, certErr
	}

	room := signaling.RoomID(h.addr.String(), er.Address.String())
	iceURLs, _, _ := h.mergeICEURLs(ctx, false)

	if len(signalURLs) == 1 {
		return h.tryICEForDHT(ctx, nodeCert, er.Address, signalURLs[0], room, iceURLs)
	}

	// Race all hubs in parallel; return the first success.
	type res struct {
		qc       quic.Connection
		peerUDP  *net.UDPAddr
		isDirect bool
		err      error
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	ch := make(chan res, len(signalURLs))
	for _, hub := range signalURLs {
		hub := hub
		go func() {
			hubCtx, hubCancel := context.WithTimeout(raceCtx, iceHubTimeout)
			defer hubCancel()
			c, u, d, e := h.tryICEForDHT(hubCtx, nodeCert, er.Address, hub, room, iceURLs)
			ch <- res{c, u, d, e}
		}()
	}

	expectNID := a2al.NodeIDFromAddress(er.Address)
	var errs []error
	for i := 0; i < len(signalURLs); i++ {
		r := <-ch
		if r.err == nil {
			raceCancel()
			// Drain remaining hub goroutine results (exact count = len-i-1 so no
			// goroutine ever blocks permanently when earlier hubs failed) and hand
			// any additional Mode B connections to DHTpunchPool for EKM tie-break.
			if remaining := len(signalURLs) - i - 1; remaining > 0 {
				go func(rem int) {
					for j := 0; j < rem; j++ {
						if r2 := <-ch; r2.err == nil && r2.qc != nil {
							if h.punchPool != nil {
								h.punchPool.addConn(expectNID, r2.qc)
							} else {
								_ = r2.qc.CloseWithError(0, "superseded by faster hub")
							}
						}
					}
				}(remaining)
			}
			return r.qc, r.peerUDP, r.isDirect, nil
		}
		errs = append(errs, r.err)
	}
	return nil, nil, false, errors.Join(errs...)
}

// tryICEForDHT dials one signal hub for Mode B (DHT control-plane).
//
// ICE connectivity checks and DCUtR punch run in parallel; the first
// established QUIC connection wins. No agent-route control stream is opened
// (Mode B carries raw DHT messages only). isDirect is true when the winning
// path uses host/srflx candidates on both sides (no prflx punch, no relay),
// admitting the peer to the standard routing bucket; DCUtR punch paths yield
// isDirect=false.
func (h *Host) tryICEForDHT(ctx context.Context, cert tls.Certificate, expectRemote a2al.Address, signalBase, room string, iceURLs []*stun.URI) (quic.Connection, *net.UDPAddr, bool, error) {
	wsURL, err := signaling.AppendRoomToICEURL(signalBase, room)
	if err != nil {
		return nil, nil, false, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}
	wsURL, err = signaling.AppendQuery(wsURL, "target", expectRemote.String())
	if err != nil {
		return nil, nil, false, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}
	wsURL, err = signaling.AppendQuery(wsURL, "caller", h.addr.String())
	if err != nil {
		return nil, nil, false, fmt.Errorf("a2al/host: ice signal url: %w", err)
	}

	hints := h.iceCache.Hints(expectRemote)
	deferICE := h.shouldDeferICEGather(expectRemote != (a2al.Address{}))

	// startICESessionOpts instead of runICESession so completeICESession can run
	// in parallel with punchDial below.
	var (
		sess       *iceSession
		remoteCred [2]string
		lerr       error
	)
	for attempt := 0; attempt <= noAgentRetries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, false, ctx.Err()
			case <-time.After(noAgentRetryDelay):
			}
		}
		sess, remoteCred, lerr = startICESessionOpts(ctx, wsURL, iceURLs, true, false, iceRelayPolicy{}, h.cfg.ICENetworkTypes, hints, deferICE, h.iceNetFactory)
		if !errors.Is(lerr, ErrNoAgent) {
			break
		}
		if sess != nil {
			sess.Close()
			sess = nil
		}
		h.log.Debug("dht ice retry on noagent", "remote", expectRemote, "hub", signalBase, "attempt", attempt+1)
	}
	if lerr != nil {
		return nil, nil, false, lerr
	}

	sessOwned := true
	defer func() {
		if sessOwned {
			sess.Close()
		}
	}()

	// Race ICE against DCUtR punch. Both use modeBQUICConfig; no stream check needed.
	type dhtResult struct {
		qc       quic.Connection
		peerUDP  *net.UDPAddr
		isDirect bool
		fromICE  bool
		teardown func()
		pathEnd  bool
		err      error
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	ch := make(chan dhtResult, 5)
	round1Fired := make(chan struct{})
	var closeFiredOnce sync.Once
	markRound1Fired := func() { closeFiredOnce.Do(func() { close(round1Fired) }) }

	// ICE goroutine.
	go func() {
		waitPunchHeadStart(raceCtx, sess, deferICE, round1Fired, false)
		if err := raceCtx.Err(); err != nil {
			ch <- dhtResult{pathEnd: true, err: err}
			return
		}
		if iErr := completeICESession(raceCtx, sess, true, remoteCred); iErr != nil {
			h.salvageICESession(expectRemote, sess)
			ch <- dhtResult{pathEnd: true, err: iErr}
			return
		}
		ra, ok := sess.iceConn.RemoteAddr().(*net.UDPAddr)
		if !ok || ra == nil {
			ch <- dhtResult{pathEnd: true, err: fmt.Errorf("a2al/host: dht ice remote addr is %T", sess.iceConn.RemoteAddr())}
			return
		}
		cliTLS, tlsErr := quicClientTLSWithCert(cert, expectRemote)
		if tlsErr != nil {
			ch <- dhtResult{pathEnd: true, err: tlsErr}
			return
		}
		pconn, pcErr := newIcePacketConn(sess.iceConn)
		if pcErr != nil {
			sess.closeAgent()
			ch <- dhtResult{pathEnd: true, err: pcErr}
			return
		}
		tr := &quic.Transport{Conn: pconn}
		qc, dialErr := tr.Dial(raceCtx, ra, cliTLS, modeBQUICConfig())
		if dialErr != nil {
			closeICETransport(tr, sess)
			ch <- dhtResult{pathEnd: true, err: dialErr}
			return
		}
		ch <- dhtResult{
			qc:       qc,
			peerUDP:  ra,
			isDirect: sess.isDirectCandidate(),
			fromICE:  true,
			// Mode B ICE-win: this is the session closer (last-use, not reuse).
			teardown: func() { closeICETransport(tr, sess); sess.CloseSignaling() },
		}
		ch <- dhtResult{pathEnd: true}
	}()

	// Punch goroutine: DCUtR concurrent path via 4121.
	// Uses the same signaling WebSocket as ICE; orthogonal to ICE (different
	// socket, existing natsense-warmed NAT mapping).
	expectNID := a2al.NodeIDFromAddress(expectRemote)
	go func() {
		punchOutCh := make(chan punchWin, 2)
		var punchOpts *punchDialOptions
		if expectRemote != (a2al.Address{}) && h.punchPool != nil {
			punchOpts = &punchDialOptions{
				onStray: func(w punchWin) {
					h.punchPool.addConnWithTeardown(expectNID, w.qc, w.teardown)
				},
			}
		}
		if pErr := h.punchDialWithOptions(raceCtx, sess, true, cert, expectRemote, modeBQUICConfig(), punchOutCh, markRound1Fired, punchOpts); pErr != nil {
			ch <- dhtResult{pathEnd: true, err: pErr}
			return
		}
		for w := range punchOutCh {
			ch <- dhtResult{
				qc:       w.qc,
				peerUDP:  w.peer,
				teardown: w.teardown,
			}
		}
		ch <- dhtResult{pathEnd: true}
	}()

	// Collect: first established QUIC connection wins.
	pathsDone := 0
	var win *dhtResult
	var errs []error
	for win == nil && pathsDone < 2 {
		r := <-ch
		if r.pathEnd {
			pathsDone++
			if r.err != nil {
				errs = append(errs, r.err)
			}
			continue
		}
		raceCancel()
		cp := r
		win = &cp
	}

	if win == nil {
		h.salvageICESession(expectRemote, sess)
		return nil, nil, false, errors.Join(errs...)
	}

	sessOwned = false

	drainLosers := func() {
		for rem := 2 - pathsDone; rem > 0; {
			r := <-ch
			if r.pathEnd {
				rem--
				continue
			}
			if (!win.fromICE && r.fromICE) || h.punchPool == nil || r.qc == nil {
				dropLoserQUIC(r.qc, r.teardown)
				continue
			}
			h.punchPool.addConnWithTeardown(expectNID, r.qc, r.teardown)
		}
	}

	if win.fromICE {
		h.recordICESession(expectRemote, sess)
		go drainLosers()
	} else {
		closeUnusedICEAfterJoin(sess, drainLosers)
	}

	// Mode B: no doDialerControlStream. Tie resource teardown to QUIC lifetime.
	go func() {
		<-win.qc.Context().Done()
		if win.teardown != nil {
			win.teardown()
		}
	}()
	return win.qc, win.peerUDP, win.isDirect, nil
}
