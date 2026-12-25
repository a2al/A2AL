// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/fxamacker/cbor/v2"
	ice "github.com/pion/ice/v3"
	"github.com/pion/stun/v2"

	"github.com/a2al/a2al/signaling"
)

// defaultICECredentialTimeout is the safety-net deadline for receiving remote
// ICE credentials via the signaling WebSocket. If the caller's context already
// carries a deadline, it takes precedence.
const defaultICECredentialTimeout = 30 * time.Second

// ErrNoAgent is returned by runICESession when the signaling hub reports that
// the target agent is not currently registered ("noagent" frame). Callers may
// retry after a brief delay to ride out a callee reconnect window.
var ErrNoAgent = errors.New("a2al/host: target agent not registered")

// iceSession holds resources created during ICE signaling that must outlive the
// signaling exchange. The caller is responsible for calling Close (or
// CloseSignaling + letting the Transport chain handle the rest).
type iceSession struct {
	iceConn *ice.Conn
	ws      *websocket.Conn
	agent   *ice.Agent

	// remoteCands accumulates non-relay remote candidates received via trickle
	// ICE. Written by the read goroutine concurrently with agent.Dial/Accept;
	// mu must be held for all access.
	mu          sync.Mutex
	remoteCands []ice.Candidate

	// wsMu serializes writes to ws. OnCandidate fires in an ICE-internal
	// goroutine while the DCUtR punch protocol may also write; all callers
	// must go through writeFrame.
	wsMu sync.Mutex

	// punchCh receives punch-init/ack/go frames from the read goroutine so
	// that the DCUtR punch protocol can consume them concurrently with ICE
	// Dial/Accept. Buffered to avoid blocking the read goroutine.
	punchCh chan signaling.Frame

	// localSrflx accumulates server-reflexive candidate addresses ("ip:port")
	// as they are gathered. Protected by srflxMu.
	localSrflx []string
	srflxMu    sync.Mutex

	// remoteEOC is closed exactly once when the remote's "eoc" (end-of-candidates)
	// frame is received, signalling that no more remote candidates will arrive
	// via trickle. Used by completeICESession to gate the "checklist exhausted"
	// fast-fail verdict so a remote that is still trickling candidates is not
	// mistaken for a hopeless session.
	remoteEOC     chan struct{}
	remoteEOCOnce sync.Once

	// punchSeen is closed exactly once when the first DCUtR frame arrives. The
	// callee-side deferred-gather window is counted from this moment.
	punchSeen     chan struct{}
	punchSeenOnce sync.Once

	// closeAgentOnce serializes Agent.Close. pion taskloop.Close is not safe
	// for concurrent callers: two Close can both pass Err() then close(done).
	closeAgentOnce sync.Once
	agentClosed    atomic.Bool

	// gatherOnce serializes agent.GatherCandidates so candidate gathering can
	// optionally yield a brief head start to Round-1 DCUtR punch without ever
	// gathering twice. sawPunch records whether any DCUtR frame arrived so a
	// legacy non-DCUtR peer's "eoc" releases deferred gathering immediately.
	gatherOnce sync.Once
	gatherErr  error
	sawPunch   atomic.Bool

	// Unselected candidate pruning (ice_prune.go).
	cnet         *candidateNet
	pruneMu      sync.Mutex
	pruneTimer   *time.Timer
	pruneDone    bool
	iceConnected atomic.Bool
	prunedAt     atomic.Int64
}

// remoteGatherDone reports whether the remote has signalled (via "eoc") that
// its candidate gathering is complete and no more will arrive via trickle.
func (s *iceSession) remoteGatherDone() bool {
	select {
	case <-s.remoteEOC:
		return true
	default:
		return false
	}
}

// snapshotRemoteCands returns a copy of all accumulated trickle remote candidates.
// Safe to call after agent.Dial/Accept returns while the read goroutine is still running.
func (s *iceSession) snapshotRemoteCands() []ice.Candidate {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.remoteCands) == 0 {
		return nil
	}
	cp := make([]ice.Candidate, len(s.remoteCands))
	copy(cp, s.remoteCands)
	return cp
}

// writeFrame encodes f as CBOR and writes it to the signaling WebSocket.
// Safe to call concurrently (serialized via wsMu).
func (s *iceSession) writeFrame(ctx context.Context, f signaling.Frame) error {
	b, err := signaling.EncodeFrame(f)
	if err != nil {
		return err
	}
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	if s.ws == nil {
		return errors.New("a2al/host: ice ws already closed")
	}
	return s.ws.Write(ctx, websocket.MessageBinary, b)
}

// copyLocalSrflx returns a snapshot of the locally gathered server-reflexive
// candidate addresses collected so far.
func (s *iceSession) copyLocalSrflx() []string {
	s.srflxMu.Lock()
	defer s.srflxMu.Unlock()
	out := make([]string, len(s.localSrflx))
	copy(out, s.localSrflx)
	return out
}

// CloseSignaling shuts down the WebSocket only, leaving the ICE data path
// intact. Call this after QUIC is established on top of the ICE connection.
//
// Uses a graceful WebSocket close (sends Close frame with 5 s timeout, waits
// for peer ack) so the hub receives a clean TCP FIN instead of RST. On
// Windows, an abrupt close (CloseNow) triggers WSAECONNABORTED (10053) when
// there is pending send data, which also disrupts the hub's read loop for
// unrelated sessions on the same connection.
func (s *iceSession) CloseSignaling() {
	s.wsMu.Lock()
	ws := s.ws
	s.ws = nil
	s.wsMu.Unlock()
	if ws == nil {
		return
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
}

// candidatePairsStats returns the current ICE candidate pair stats, or nil if
// the session or its underlying pion agent has already been closed.
func (s *iceSession) candidatePairsStats() []ice.CandidatePairStats {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return nil
	}
	return s.agent.GetCandidatePairsStats()
}

// localCandidatesStats returns the local ICE candidate stats, or nil if closed.
func (s *iceSession) localCandidatesStats() []ice.CandidateStats {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return nil
	}
	return s.agent.GetLocalCandidatesStats()
}

// remoteCandidatesStats returns the remote ICE candidate stats, or nil if closed.
func (s *iceSession) remoteCandidatesStats() []ice.CandidateStats {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return nil
	}
	return s.agent.GetRemoteCandidatesStats()
}

// selectedCandidatePair returns the selected ICE candidate pair, or (nil, nil)
// if the session or its underlying pion agent has already been closed.
func (s *iceSession) selectedCandidatePair() (*ice.CandidatePair, error) {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return nil, nil
	}
	return s.agent.GetSelectedCandidatePair()
}

// isRelayedCandidate reports whether the selected ICE candidate pair uses a
// TURN relay on either the local or remote side.
func (s *iceSession) isRelayedCandidate() bool {
	pair, err := s.selectedCandidatePair()
	if err != nil || pair == nil {
		return false
	}
	return pair.Local.Type() == ice.CandidateTypeRelay || pair.Remote.Type() == ice.CandidateTypeRelay
}

// isDirectCandidate reports whether the ICE-selected candidate pair is host
// or server-reflexive on both local and remote sides — no prflx hole-punch
// and no TURN relay was required to establish connectivity.
//
// Used by Phase 8 (误分类纠正): if true the remote is admitted to the standard
// routing bucket (tabAdd + tryLive) rather than the punched zone (AddPunched +
// tryEphemeral). Note: srflx still traverses NAT; "direct" means no ongoing
// hole-punch maintenance is needed, not that the path is NAT-free.
func (s *iceSession) isDirectCandidate() bool {
	pair, err := s.selectedCandidatePair()
	if err != nil || pair == nil {
		return false
	}
	isDirect := func(t ice.CandidateType) bool {
		return t == ice.CandidateTypeHost || t == ice.CandidateTypeServerReflexive
	}
	return isDirect(pair.Local.Type()) && isDirect(pair.Remote.Type())
}

// closeAgent is the only path that may call pion Agent.Close. All other
// teardown (sess.Close, closeICETransport) must go through here.
func (s *iceSession) closeAgent() {
	if s == nil {
		return
	}
	s.closeAgentOnce.Do(func() {
		s.agentClosed.Store(true)
		s.stopPrune()
		if s.agent != nil {
			_ = s.agent.Close()
		}
	})
}

// Close tears down signaling and the ICE agent. Does not close a quic.Transport
// sitting on ice.Conn; that is closeICETransport. See doc-local/ICE与QUIC关闭原则.md.
func (s *iceSession) Close() {
	s.CloseSignaling()
	s.closeAgent()
}

// mergeICEURLs builds a deduplicated list of STUN/TURN URIs from local config.
// Falls back to a public STUN server when no URIs are configured.
//
// Note: er.Turns (callee's TURN server hints from the DHT record) are intentionally
// NOT included. The caller has no credentials for callee's TURN server; callee-pays
// relay candidates arrive via trickle ICE as remote candidates, not as local server URIs.
func (h *Host) mergeICEURLs(ctx context.Context) []*stun.URI {
	seen := make(map[string]struct{})
	var out []*stun.URI

	addURI := func(u *stun.URI) {
		key := u.String()
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, u)
	}
	addRaw := func(s string) {
		if s == "" {
			return
		}
		u, err := stun.ParseURI(s)
		if err != nil {
			return
		}
		addURI(u)
	}

	for _, s := range h.cfg.ICESTUNURLs {
		addRaw(s)
	}
	// Legacy embedded-credential TURN URLs (ICETURNURLs).
	for _, s := range h.cfg.ICETURNURLs {
		addRaw(s)
	}
	// Structured TURN servers with HMAC / REST API credential support.
	for _, ts := range h.cfg.TURNServers {
		u, err := resolveTURNURI(ctx, ts)
		if err != nil {
			h.log.Warn("TURN credential resolution failed, skipping server",
				"url", ts.URL, "err", err)
			continue
		}
		addURI(u)
	}
	if len(out) == 0 {
		// Derive STUN candidates from known-reachable signal hubs (requires coturn
		// co-located on the hub server at port 3478; harmless if not deployed yet).
		for _, signalURL := range h.effectiveICESignalURLs() {
			u, err := url.Parse(signalURL)
			if err == nil && u.Hostname() != "" {
				addRaw("stun:" + u.Hostname() + ":3478")
			}
		}
		// Public fallback, queried in parallel with hub-derived candidates.
		addRaw("stun:stun.l.google.com:19302")
		addRaw("stun:stun.cloudflare.com:3478")
	}
	return out
}

// resolveTURNURI returns a *stun.URI with credentials populated for the given TURNServer.
// For HMAC, credentials are generated locally. For REST API, the credential endpoint
// is called with the configured Authorization header.
func resolveTURNURI(ctx context.Context, ts TURNServer) (*stun.URI, error) {
	u, err := stun.ParseURI(ts.URL)
	if err != nil {
		return nil, fmt.Errorf("invalid TURN URL %q: %w", ts.URL, err)
	}
	switch ts.CredentialType {
	case TURNCredentialStatic:
		u.Username = ts.Username
		u.Password = ts.Credential
	case TURNCredentialHMAC:
		// coturn use-auth-secret: username = unix_expiry:base_user, password = base64(HMAC-SHA1(secret, username)).
		exp := time.Now().Add(time.Hour).Unix()
		username := strconv.FormatInt(exp, 10) + ":" + ts.Username
		mac := hmac.New(sha1.New, []byte(ts.Credential))
		mac.Write([]byte(username))
		u.Username = username
		u.Password = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	case TURNCredentialRESTAPI:
		user, pass, err := fetchTURNRESTCredentials(ctx, ts.CredentialURL, ts.Credential)
		if err != nil {
			return nil, fmt.Errorf("REST API credential fetch for %q: %w", ts.URL, err)
		}
		u.Username = user
		u.Password = pass
	default:
		return nil, fmt.Errorf("unsupported TURN credential type %d for %q", ts.CredentialType, ts.URL)
	}
	return u, nil
}

// fetchTURNRESTCredentials calls a REST endpoint to retrieve short-lived TURN credentials.
// auth is placed verbatim in the Authorization header (e.g. "Basic base64(sid:token)").
// The JSON response must contain "username" and "password" (or "credential") fields.
func fetchTURNRESTCredentials(ctx context.Context, apiURL, auth string) (username, password string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, nil)
	if err != nil {
		return "", "", err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var body struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		Credential string `json:"credential"` // Twilio / some providers use "credential"
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&body); err != nil {
		return "", "", fmt.Errorf("decode response: %w", err)
	}
	if body.Password == "" {
		body.Password = body.Credential
	}
	if body.Username == "" || body.Password == "" {
		return "", "", errors.New("response missing username or password")
	}
	return body.Username, body.Password, nil
}

// hintToRemoteCandidate converts a peerICECache hint into a pion/ice remote
// candidate that can be injected via agent.AddRemoteCandidate. Relay candidates
// are never cached, so only host, server-reflexive, and peer-reflexive types
// are handled.
func hintToRemoteCandidate(h iceHint) (ice.Candidate, error) {
	return candidateFromAddrType(h.addr.IP.String(), h.addr.Port, h.candType)
}

func candidateFromAddrType(ip string, port int, typ ice.CandidateType) (ice.Candidate, error) {
	switch typ {
	case ice.CandidateTypeServerReflexive:
		return ice.NewCandidateServerReflexive(&ice.CandidateServerReflexiveConfig{
			Network: "udp",
			Address: ip,
			Port:    port,
		})
	case ice.CandidateTypePeerReflexive:
		return ice.NewCandidatePeerReflexive(&ice.CandidatePeerReflexiveConfig{
			Network: "udp",
			Address: ip,
			Port:    port,
		})
	default: // CandidateTypeHost and anything else
		return ice.NewCandidateHost(&ice.CandidateHostConfig{
			Network: "udp",
			Address: ip,
			Port:    port,
		})
	}
}

func newICEAgent(urls []*stun.URI, hostOnly, disableRelay bool, networkTypes []ice.NetworkType, cnet *candidateNet) (*ice.Agent, error) {
	cfg := &ice.AgentConfig{
		Urls:             urls,
		NetworkTypes:     networkTypes,
		MulticastDNSMode: ice.MulticastDNSModeDisabled,
		Net:              cnet,
	}
	if hostOnly {
		cfg.CandidateTypes = []ice.CandidateType{ice.CandidateTypeHost}
		cfg.Urls = nil
	} else {
		hasTURN := false
		for _, u := range urls {
			if u.Scheme == stun.SchemeTypeTURN || u.Scheme == stun.SchemeTypeTURNS {
				hasTURN = true
				break
			}
		}
		if hasTURN && !disableRelay {
			cfg.CandidateTypes = []ice.CandidateType{
				ice.CandidateTypeHost,
				ice.CandidateTypeServerReflexive,
				ice.CandidateTypeRelay,
			}
		} else {
			cfg.CandidateTypes = []ice.CandidateType{
				ice.CandidateTypeHost,
				ice.CandidateTypeServerReflexive,
			}
		}
	}
	return ice.NewAgent(cfg)
}

// startICESession performs steps 1–6 of trickle-ICE signaling: WebSocket dial,
// ICE agent creation, local candidate trickle setup, read goroutine startup,
// credential exchange, hint injection, and GatherCandidates.
//
// The returned session has gathering running but agent.Dial/Accept not yet
// called. Call completeICESession to finish (blocking). The session's punchCh
// receives any "punch-init/ack/go" frames so that DCUtR can run concurrently.
//
// Returns the session and the remote ICE credentials needed by completeICESession.
// If the remote hub reports the target is not registered, the error wraps ErrNoAgent.
func (s *iceSession) ensureGathered() error {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return errors.New("a2al/host: ice agent closed before gather")
	}
	s.gatherOnce.Do(func() {
		s.gatherErr = s.agent.GatherCandidates()
	})
	return s.gatherErr
}

func startICESession(ctx context.Context, wsURL string, urls []*stun.URI, controlling, hostOnly, disableRelay bool, networkTypes []ice.NetworkType, hintRemotes []iceHint) (*iceSession, [2]string, error) {
	return startICESessionOpts(ctx, wsURL, urls, controlling, hostOnly, disableRelay, networkTypes, hintRemotes, false)
}

func startICESessionOpts(ctx context.Context, wsURL string, urls []*stun.URI, controlling, hostOnly, disableRelay bool, networkTypes []ice.NetworkType, hintRemotes []iceHint, deferGather bool) (*iceSession, [2]string, error) {
	sess := &iceSession{
		punchCh:   make(chan signaling.Frame, 8),
		remoteEOC: make(chan struct{}),
		punchSeen: make(chan struct{}),
	}
	ok := false
	defer func() {
		if !ok {
			sess.Close()
		}
	}()

	// --- 1. WebSocket ---
	ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{signaling.SubprotocolICE},
	})
	if err != nil {
		return nil, [2]string{}, fmt.Errorf("a2al/host: ice ws dial: %w", err)
	}
	sess.ws = ws

	// slog.Debug("ice agent urls", "controlling", controlling, "count", len(urls), "urls", fmt.Sprintf("%v", urls))

	// --- 2. ICE agent ---
	cnet, err := newCandidateNet()
	if err != nil {
		return nil, [2]string{}, err
	}
	sess.cnet = cnet
	agent, err := newICEAgent(urls, hostOnly, disableRelay, networkTypes, cnet)
	if err != nil {
		return nil, [2]string{}, err
	}
	sess.agent = agent

	_ = agent.OnConnectionStateChange(func(st ice.ConnectionState) {
		slog.Debug("ice state changed", "controlling", controlling, "state", st)
		sess.onICEState(st)
	})
	_ = agent.OnSelectedCandidatePairChange(func(local, remote ice.Candidate) {
		sess.schedulePrune()
		relayed := local.Type() == ice.CandidateTypeRelay || remote.Type() == ice.CandidateTypeRelay
		slog.Debug("ice pair selected",
			"controlling", controlling,
			"local", fmt.Sprintf("%s:%d(%s)", local.Address(), local.Port(), local.Type()),
			"remote", fmt.Sprintf("%s:%d(%s)", remote.Address(), remote.Port(), remote.Type()),
			"relayed", relayed,
		)
	})

	// --- 3. Trickle: send local candidates as they are gathered ---
	if err := agent.OnCandidate(func(c ice.Candidate) {
		if c == nil {
			// Gathering complete – notify remote (informational).
			_ = sess.writeFrame(ctx, signaling.Frame{T: "eoc"})
			return
		}
		// slog.Debug("ice local cand", "controlling", controlling, "type", c.Type(), "addr", c.Address(), "port", c.Port())
		if c.Type() == ice.CandidateTypeServerReflexive {
			sess.srflxMu.Lock()
			sess.localSrflx = append(sess.localSrflx, fmt.Sprintf("%s:%d", c.Address(), c.Port()))
			sess.srflxMu.Unlock()
		}
		_ = sess.writeFrame(ctx, signaling.Frame{T: "cand", C: c.Marshal()})
	}); err != nil {
		return nil, [2]string{}, err
	}

	// --- 4. Read goroutine: remote cred + trickle candidates + punch frames ---
	credCh := make(chan [2]string, 1)
	readErr := make(chan error, 1)
	go func() {
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				select {
				case readErr <- err:
				default:
				}
				return
			}
			var fr signaling.Frame
			if err := cbor.Unmarshal(data, &fr); err != nil {
				select {
				case readErr <- err:
				default:
				}
				return
			}
			switch fr.T {
			case "cred":
				if fr.U != "" && fr.P != "" {
					select {
					case credCh <- [2]string{fr.U, fr.P}:
					default:
					}
				}
			case "cand":
				if fr.C == "" {
					continue
				}
				cand, err := ice.UnmarshalCandidate(fr.C)
				if err != nil {
					continue // best-effort; don't tear down the session
				}
				// slog.Debug("ice remote cand", "controlling", controlling, "type", cand.Type(), "addr", cand.Address(), "port", cand.Port())
				_ = agent.AddRemoteCandidate(cand)
				if cand.Type() != ice.CandidateTypeRelay {
					sess.mu.Lock()
					sess.remoteCands = append(sess.remoteCands, cand)
					sess.mu.Unlock()
				}
			case "eoc":
				// ICE itself needs no action here, but record that the remote
				// will not trickle any more candidates: completeICESession's
				// fast-fail poll uses this to avoid mistaking "remote is still
				// gathering" for "checklist is permanently exhausted".
				sess.remoteEOCOnce.Do(func() { close(sess.remoteEOC) })
			case "noagent":
				// Target agent is not registered on the hub.
				select {
				case readErr <- ErrNoAgent:
				default:
				}
				return
			case "punch-init", "punch-ack", "punch-go":
				sess.sawPunch.Store(true)
				sess.punchSeenOnce.Do(func() { close(sess.punchSeen) })
				// Route punch frames to DCUtR handler (non-blocking; drop if full).
				select {
				case sess.punchCh <- fr:
				default:
				}
			}
		}
	}()

	// --- 5. Exchange credentials ---
	ufrag, pwd, err := agent.GetLocalUserCredentials()
	if err != nil {
		return nil, [2]string{}, err
	}
	if err := sess.writeFrame(ctx, signaling.Frame{T: "cred", U: ufrag, P: pwd}); err != nil {
		return nil, [2]string{}, fmt.Errorf("a2al/host: ice send cred: %w", err)
	}

	credTimer := time.NewTimer(defaultICECredentialTimeout)
	defer credTimer.Stop()

	var remoteCred [2]string
	select {
	case <-ctx.Done():
		return nil, [2]string{}, ctx.Err()
	case err := <-readErr:
		return nil, [2]string{}, fmt.Errorf("a2al/host: signaling read: %w", err)
	case <-credTimer.C:
		return nil, [2]string{}, errors.New("a2al/host: ice credentials timeout")
	case remoteCred = <-credCh:
	}

	// --- 6. Inject cached hints as remote candidates (best-effort) ---
	// Hints from peerICECache represent endpoints that worked in a recent session.
	// Injecting them before GatherCandidates lets connectivity checks start on
	// known-good paths immediately, without waiting for trickle. Failures are
	// silently ignored — fresh trickle candidates still arrive via the read goroutine.
	for _, h := range hintRemotes {
		cand, err := hintToRemoteCandidate(h)
		if err != nil {
			continue
		}
		_ = agent.AddRemoteCandidate(cand)
	}

	// --- 7. Begin candidate gathering (unless yielding a brief head start to Round-1 punch) ---
	if !deferGather {
		if err := sess.ensureGathered(); err != nil {
			return nil, [2]string{}, err
		}
	}

	ok = true
	return sess, remoteCred, nil
}

// checklistPollInterval is how often the candidate-pair checklist is polled
// for a definitive verdict while ICE connectivity checks are running. pion
// fails an individual pair after its own bounded retry budget (~1.4s with
// defaults: 7 attempts x 200ms), so this is set comfortably above that to
// avoid a spurious read mid-retry, while still being short enough that a
// hopeless checklist is not left idling until the caller's much longer
// (e.g. 30s) context deadline.
const checklistPollInterval = 1500 * time.Millisecond

// eocFallbackGrace bounds how long the "checklist exhausted" verdict waits for
// the remote's "eoc" signal before trusting the checklist anyway. A remote
// that is still trickling candidates may turn a currently-all-failed checklist
// into a viable one once its candidates arrive, so the fast-fail path normally
// waits for "eoc" first. This grace period covers older peers that never send
// "eoc" and the rare case of a dropped eoc frame, so a missing signal cannot
// reintroduce the original long idle wait.
const eocFallbackGrace = 5 * time.Second

// errChecklistExhausted is returned by completeICESession when every gathered
// candidate pair has definitively failed connectivity checks before ctx
// expired. This is a certain verdict (not a guess): the gathered addresses
// are already known to be unusable, most commonly because the peer is behind
// a NAT whose external mapping toward this specific peer differs from the one
// discovered via STUN. Waiting out the rest of ctx cannot change that outcome,
// so callers can react immediately (try another hub, or let their own retry/
// backoff run sooner) instead of idling.
var errChecklistExhausted = errors.New("a2al/host: ice checklist exhausted, no viable candidate pair")

// checklistExhausted reports whether the session has gathered at least one
// candidate pair and every pair has definitively reached CandidatePairStateFailed.
// An empty checklist (still gathering, closed agent, or no candidates) is not exhausted.
func (s *iceSession) checklistExhausted() bool {
	return allPairsFailed(s.candidatePairsStats())
}

func allPairsFailed(stats []ice.CandidatePairStats) bool {
	if len(stats) == 0 {
		return false
	}
	for _, s := range stats {
		if s.State != ice.CandidatePairStateFailed {
			return false
		}
	}
	return true
}

func (s *iceSession) candidateStatsByID() map[string]ice.CandidateStats {
	byID := make(map[string]ice.CandidateStats)
	for _, st := range s.localCandidatesStats() {
		byID[st.ID] = st
	}
	for _, st := range s.remoteCandidatesStats() {
		byID[st.ID] = st
	}
	return byID
}

// pairUsesIPv4 reports whether either endpoint of a checklist pair is IPv4.
func pairUsesIPv4(localID, remoteID string, byID map[string]ice.CandidateStats) bool {
	for _, id := range []string{localID, remoteID} {
		st, ok := byID[id]
		if !ok {
			continue
		}
		ip := net.ParseIP(st.IP)
		if ip != nil && ip.To4() != nil {
			return true
		}
	}
	return false
}

// v4PairsExhausted is true when at least one IPv4-involving pair exists and
// every such pair has reached CandidatePairStateFailed.
func v4PairsExhausted(stats []ice.CandidatePairStats, byID map[string]ice.CandidateStats) bool {
	foundV4 := false
	for _, s := range stats {
		if !pairUsesIPv4(s.LocalCandidateID, s.RemoteCandidateID, byID) {
			continue
		}
		foundV4 = true
		if s.State != ice.CandidatePairStateFailed {
			return false
		}
	}
	return foundV4
}

// hasNonFailedV6Pair reports whether any IPv6-only pair is still waiting or
// in progress (not definitively failed).
func hasNonFailedV6Pair(stats []ice.CandidatePairStats, byID map[string]ice.CandidateStats) bool {
	for _, s := range stats {
		if pairUsesIPv4(s.LocalCandidateID, s.RemoteCandidateID, byID) {
			continue
		}
		if s.State != ice.CandidatePairStateFailed {
			return true
		}
	}
	return false
}

// hasUnpairedIPv6HostCandidate reports whether an IPv6 host candidate (ours
// or the remote's) has been observed but has not yet formed any checklist
// pair. Such a candidate may still pair up and succeed via a peer-reflexive
// address shortly after, so its mere presence is reason to wait — unlike a v6
// candidate whose only pair already reached CandidatePairStateFailed, which
// has already had its chance.
func hasUnpairedIPv6HostCandidate(stats []ice.CandidatePairStats, byID map[string]ice.CandidateStats) bool {
	paired := make(map[string]struct{}, 2*len(stats))
	for _, s := range stats {
		paired[s.LocalCandidateID] = struct{}{}
		paired[s.RemoteCandidateID] = struct{}{}
	}
	for id, st := range byID {
		if st.CandidateType != ice.CandidateTypeHost {
			continue
		}
		ip := net.ParseIP(st.IP)
		if ip == nil || ip.To4() != nil {
			continue
		}
		if _, ok := paired[id]; !ok {
			return true
		}
	}
	return false
}

// shouldDeferICEFastFail reports whether the fast-fail verdict should be
// deferred because IPv6 connectivity may still pan out even though every
// IPv4-involving pair has failed: a v6 pair may still be checking, a v6 host
// candidate may not have paired yet, or the remote may not be done trickling
// candidates. Deferral is capped by eocFallbackGrace (like the plain
// checklist-exhausted wait it augments) so a genuinely dead v6 path cannot
// reintroduce the idle wait completeICESession's fast-fail exists to avoid.
func (s *iceSession) shouldDeferICEFastFail(elapsed time.Duration, remoteGatherDone bool) bool {
	if s == nil || s.agent == nil || s.agentClosed.Load() || elapsed > eocFallbackGrace {
		return false
	}
	stats := s.candidatePairsStats()
	byID := s.candidateStatsByID()
	if !v4PairsExhausted(stats, byID) {
		return false
	}
	if hasNonFailedV6Pair(stats, byID) {
		return true
	}
	if hasUnpairedIPv6HostCandidate(stats, byID) {
		return true
	}
	return !remoteGatherDone
}

// salvageableRemoteCandidates returns remote peer-reflexive candidates from
// succeeded checklist pairs. Only pairs that completed a successful connectivity
// check are returned — InProgress/Failed observations are excluded.
func (s *iceSession) salvageableRemoteCandidates() []ice.Candidate {
	if s == nil || s.agent == nil || s.agentClosed.Load() {
		return nil
	}
	byID := s.candidateStatsByID()
	seen := make(map[string]struct{})
	var out []ice.Candidate
	for _, ps := range s.candidatePairsStats() {
		if ps.State != ice.CandidatePairStateSucceeded {
			continue
		}
		st, ok := byID[ps.RemoteCandidateID]
		if !ok || st.CandidateType != ice.CandidateTypePeerReflexive {
			continue
		}
		key := net.JoinHostPort(st.IP, strconv.Itoa(st.Port))
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		cand, err := candidateFromAddrType(st.IP, st.Port, st.CandidateType)
		if err != nil {
			continue
		}
		out = append(out, cand)
	}
	return out
}

// completeICESession calls agent.Dial (controlling) or agent.Accept (!controlling)
// to run ICE connectivity checks and select a candidate pair. On success
// sess.iceConn is set. Designed to run concurrently with punchDial.
//
// While waiting, the checklist is polled every checklistPollInterval (see
// checklistExhausted). If every candidate pair has definitively failed, and
// either the remote has confirmed it is done trickling candidates ("eoc") or
// eocFallbackGrace has elapsed without that confirmation, this returns
// errChecklistExhausted immediately instead of blocking until ctx expires —
// avoiding the idle wait observed when a symmetric-NAT peer's srflx candidates
// never had a working pair to begin with (single-pair checklists fail in
// ~1.4s, then previously sat idle for the remaining ~28s of a 30s budget).
// Gating on "eoc" avoids mistaking a remote that is still gathering (slow STUN
// round trip, high-latency trickle) for one that has definitively failed.
func completeICESession(ctx context.Context, sess *iceSession, controlling bool, remoteCred [2]string) error {
	if err := sess.ensureGathered(); err != nil {
		return err
	}
	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()

	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		start := time.Now()
		t := time.NewTicker(checklistPollInterval)
		defer t.Stop()
		for {
			select {
			case <-dialCtx.Done():
				return
			case <-t.C:
				if sess.agentClosed.Load() {
					return
				}
				if sess.shouldDeferICEFastFail(time.Since(start), sess.remoteGatherDone()) {
					continue
				}
				if !sess.checklistExhausted() {
					continue
				}
				if sess.remoteGatherDone() || time.Since(start) > eocFallbackGrace {
					dialCancel()
					return
				}
			}
		}
	}()

	var err error
	if controlling {
		sess.iceConn, err = sess.agent.Dial(dialCtx, remoteCred[0], remoteCred[1])
	} else {
		sess.iceConn, err = sess.agent.Accept(dialCtx, remoteCred[0], remoteCred[1])
	}
	dialCancel()
	<-pollDone

	if err != nil && ctx.Err() == nil && sess.checklistExhausted() {
		return errChecklistExhausted
	}
	return err
}

// runICESession is a convenience wrapper around startICESession +
// completeICESession. Used by callers that do not race ICE against DCUtR punch
// and by existing tests.
func runICESession(ctx context.Context, wsURL string, urls []*stun.URI, controlling, hostOnly, disableRelay bool, networkTypes []ice.NetworkType, hintRemotes []iceHint) (*iceSession, error) {
	sess, remoteCred, err := startICESession(ctx, wsURL, urls, controlling, hostOnly, disableRelay, networkTypes, hintRemotes)
	if err != nil {
		return nil, err
	}
	if err := completeICESession(ctx, sess, controlling, remoteCred); err != nil {
		sess.Close()
		return nil, err
	}
	return sess, nil
}
