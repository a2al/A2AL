// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/stun/v2"

	"github.com/a2al/a2al/identity"
)

const (
	turnHTTPTimeout      = 5 * time.Second
	turnDefaultHMACTtl   = 3600
	turnDefaultHTTPTtl   = 300 * time.Second
	turnMinCacheTTL      = 15 * time.Second
	turnNegCacheTTL      = 10 * time.Second
	turnMinRetryAfter    = 5 * time.Second
	turnMaxRetryAfter    = 60 * time.Second
	turnMaxRefreshMargin = 60 * time.Second
	turnMaxRespBytes     = 64 << 10
)

type turnCacheEntry struct {
	uris      []*stun.URI
	err       error
	expiresAt time.Time
	refreshAt time.Time
}

type turnInflight struct {
	done chan struct{}
	uris []*stun.URI
	err  error
}

type turnCredCache struct {
	mu           sync.Mutex
	entries      map[string]turnCacheEntry
	inflight     map[string]*turnInflight
	client       *http.Client
	fetchTimeout time.Duration
	nowFn        func() time.Time
}

func newTURNCredCache(client *http.Client) *turnCredCache {
	if client == nil {
		client = &http.Client{Timeout: turnHTTPTimeout}
	}
	return &turnCredCache{
		entries:      make(map[string]turnCacheEntry),
		inflight:     make(map[string]*turnInflight),
		client:       client,
		fetchTimeout: turnHTTPTimeout,
	}
}

func (c *turnCredCache) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *turnCredCache) httpClient() *http.Client {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.client == nil {
		c.client = &http.Client{Timeout: turnHTTPTimeout}
	}
	return c.client
}

func (c *turnCredCache) timeout() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fetchTimeout > 0 {
		return c.fetchTimeout
	}
	return turnHTTPTimeout
}

// getOrFetch returns cached TURN URIs or deduplicates concurrent HTTP fetches
// per key without holding mu across network I/O.
func (c *turnCredCache) getOrFetch(ctx context.Context, key string, fetch func(context.Context) ([]*stun.URI, time.Duration, error)) ([]*stun.URI, error) {
	now := c.now()
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		if e.err == nil && now.Before(e.refreshAt) {
			uris := cloneSTUNURIs(e.uris)
			c.mu.Unlock()
			return uris, nil
		}
		if e.err != nil && now.Before(e.expiresAt) {
			err := e.err
			c.mu.Unlock()
			return nil, err
		}
	}
	if fl, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-fl.done:
			return cloneSTUNURIs(fl.uris), fl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	fl := &turnInflight{done: make(chan struct{})}
	c.inflight[key] = fl
	c.mu.Unlock()

	go func() {
		fctx, cancel := context.WithTimeout(context.Background(), c.timeout())
		defer cancel()

		uris, ttl, err := fetch(fctx)
		doneAt := c.now()

		c.mu.Lock()
		delete(c.inflight, key)
		if err == nil {
			fl.uris = cloneSTUNURIs(uris)
			fl.err = nil
			if ttl <= 0 {
				ttl = turnDefaultHTTPTtl
			}
			if ttl < turnMinCacheTTL {
				ttl = turnMinCacheTTL
			}
			margin := ttl / 5
			if margin > turnMaxRefreshMargin {
				margin = turnMaxRefreshMargin
			}
			c.entries[key] = turnCacheEntry{
				uris:      cloneSTUNURIs(uris),
				expiresAt: doneAt.Add(ttl),
				refreshAt: doneAt.Add(ttl - margin),
			}
		} else if prev, ok := c.entries[key]; ok && prev.err == nil && doneAt.Before(prev.expiresAt) {
			// Refresh failed before cached credentials expired:
			// return the still-valid credentials to caller and all inflight waiters
			// and back off the next refresh attempt without overwriting with a negative entry.
			fl.uris = cloneSTUNURIs(prev.uris)
			fl.err = nil
			nextRefresh := doneAt.Add(turnNegCacheTTL)
			if nextRefresh.After(prev.expiresAt) {
				nextRefresh = prev.expiresAt
			}
			prev.refreshAt = nextRefresh
			c.entries[key] = prev
		} else {
			fl.uris = nil
			fl.err = err
			negTTL := turnNegCacheTTL
			var qErr *RelayQuotaError
			if errors.As(err, &qErr) && qErr.RetryAfter > 0 {
				negTTL = clampDuration(qErr.RetryAfter, turnMinRetryAfter, turnMaxRetryAfter)
			}
			c.entries[key] = turnCacheEntry{
				err:       err,
				expiresAt: doneAt.Add(negTTL),
			}
		}
		close(fl.done)
		c.mu.Unlock()
	}()

	select {
	case <-fl.done:
		return cloneSTUNURIs(fl.uris), fl.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func cloneSTUNURIs(in []*stun.URI) []*stun.URI {
	if len(in) == 0 {
		return nil
	}
	out := make([]*stun.URI, len(in))
	for i, u := range in {
		if u == nil {
			continue
		}
		cp := *u
		out[i] = &cp
	}
	return out
}

func clampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

func cloneTURNServers(in []TURNServer) []TURNServer {
	if len(in) == 0 {
		return nil
	}
	out := make([]TURNServer, len(in))
	for i, ts := range in {
		cp := ts
		if len(ts.URLs) > 0 {
			cp.URLs = append([]string(nil), ts.URLs...)
		}
		if len(ts.Headers) > 0 {
			cp.Headers = make(map[string]string, len(ts.Headers))
			for k, v := range ts.Headers {
				cp.Headers[k] = v
			}
		}
		out[i] = cp
	}
	return out
}

// UpdateTURNConfig atomically hot-reloads the Host's TURN server list and
// inbound relay policy for subsequent ICE sessions. Ongoing sessions are
// unaffected. Existing HTTP cache entries are keyed by static server config
// and expire naturally by TTL (avoiding inflight write-back races).
func (h *Host) UpdateTURNConfig(servers []TURNServer, inbound InboundRelayMode) {
	cp := cloneTURNServers(servers)
	h.turnCfgMu.Lock()
	h.turnCfgInit = true
	h.turnServers = cp
	h.inboundRelay = inbound
	h.turnCfgMu.Unlock()
}

func (h *Host) turnConfigSnapshot() ([]TURNServer, InboundRelayMode) {
	h.turnCfgMu.RLock()
	defer h.turnCfgMu.RUnlock()
	if h.turnCfgInit {
		return cloneTURNServers(h.turnServers), h.inboundRelay
	}
	return cloneTURNServers(h.cfg.TURNServers), h.cfg.InboundRelay
}

// inboundRelayPolicy returns the Host's effective inbound data-plane relay policy.
func (h *Host) inboundRelayPolicy() iceRelayPolicy {
	_, mode := h.turnConfigSnapshot()
	switch mode {
	case InboundRelayProvide:
		return iceRelayPolicy{UseLocalTURN: true, AcceptRemoteRelay: true}
	case InboundRelayReject:
		return iceRelayPolicy{UseLocalTURN: false, AcceptRemoteRelay: false}
	default: // "" or InboundRelayAccept
		return iceRelayPolicy{UseLocalTURN: false, AcceptRemoteRelay: true}
	}
}

// hasConfiguredTURN reports whether the Host has any local TURN server configured
// (either structured TURNServers or legacy ICETURNURLs with turn:/turns: scheme).
func (h *Host) hasConfiguredTURN() bool {
	servers, _ := h.turnConfigSnapshot()
	if len(servers) > 0 {
		return true
	}
	for _, raw := range h.cfg.ICETURNURLs {
		if u, err := stun.ParseURI(raw); err == nil && isTURNScheme(u.Scheme) {
			return true
		}
	}
	return false
}

func isTURNScheme(s stun.SchemeType) bool {
	return s == stun.SchemeTypeTURN || s == stun.SchemeTypeTURNS
}

func (ts TURNServer) allConfiguredURLs() []string {
	var out []string
	seen := make(map[string]struct{}, 1+len(ts.URLs))
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(ts.URL)
	for _, s := range ts.URLs {
		add(s)
	}
	return out
}

func (ts TURNServer) normalizedMethod() string {
	m := strings.ToUpper(strings.TrimSpace(ts.Method))
	if m == "" {
		return http.MethodPost
	}
	return m
}

func sanitizeURLForLog(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// turnHTTPCacheKey derives a stable cache key from static TURNServer HTTP config
// and signing AID. Dynamic per-request headers (X-A2AL-Timestamp, X-A2AL-Nonce,
// X-A2AL-Signature) are excluded.
func turnHTTPCacheKey(ts TURNServer, signingAID string) string {
	h := sha256.New()
	writePart := func(s string) {
		_, _ = h.Write([]byte(strconv.Itoa(len(s))))
		_, _ = h.Write([]byte{':'})
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	writePart(ts.CredentialURL)
	writePart(ts.normalizedMethod())
	writePart(ts.Credential)
	writePart(ts.Body)
	if ts.SignAID {
		writePart("sign:1")
		writePart(signingAID)
	} else {
		writePart("sign:0")
	}
	urls := ts.allConfiguredURLs()
	sort.Strings(urls)
	for _, u := range urls {
		writePart("url=" + u)
	}
	if len(ts.Headers) > 0 {
		keys := make([]string, 0, len(ts.Headers))
		for k := range ts.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writePart("hdr=" + http.CanonicalHeaderKey(k) + ":" + ts.Headers[k])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// mergeICEURLs builds a deduplicated list of STUN/TURN URIs from local config.
// When includeTURN is false (e.g. Mode B control plane, DisableRelay=true, or
// default Caller-Pays inbound accept), TURN servers are completely skipped so
// zero HTTP credential requests or TURN Allocations are performed.
//
// When includeTURN is true, failures on individual TURN servers are logged and
// tracked (quotaErr for HTTP 402 vs nonQuotaErr for all other errors) without
// aborting remaining TURN servers or STUN fallback.
//
// STUN fallback is added whenever no STUN/STUNS URI is present — even when
// TURN servers are configured — so UDP srflx gathering is preserved alongside
// TCP/TLS-only TURN servers.
func (h *Host) mergeICEURLs(ctx context.Context, includeTURN bool) (urls []*stun.URI, quotaErr error, nonQuotaErr error) {
	seen := make(map[string]struct{})
	var out []*stun.URI

	addURI := func(u *stun.URI) {
		if u == nil {
			return
		}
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
	if includeTURN {
		for _, s := range h.cfg.ICETURNURLs {
			addRaw(s)
		}
		servers, _ := h.turnConfigSnapshot()
		for _, ts := range servers {
			resolved, err := h.resolveTURNServer(ctx, ts)
			if err != nil {
				target := ts.URL
				if target == "" && len(ts.URLs) > 0 {
					target = ts.URLs[0]
				}
				if target == "" {
					target = sanitizeURLForLog(ts.CredentialURL)
				}
				h.log.Warn("TURN credential resolution failed, skipping server",
					"target", target, "err", err)
				if errors.Is(err, ErrRelayQuotaExceeded) {
					if quotaErr == nil {
						quotaErr = err
					}
				} else {
					nonQuotaErr = errors.Join(nonQuotaErr, err)
				}
				continue
			}
			for _, u := range resolved {
				addURI(u)
			}
		}
	}

	hasSTUN := false
	for _, u := range out {
		if u.Scheme == stun.SchemeTypeSTUN || u.Scheme == stun.SchemeTypeSTUNS {
			hasSTUN = true
			break
		}
	}
	if !hasSTUN {
		for _, signalURL := range h.effectiveICESignalURLs() {
			u, err := url.Parse(signalURL)
			if err == nil && u.Hostname() != "" {
				addRaw("stun:" + u.Hostname() + ":3478")
			}
		}
		addRaw("stun:stun.l.google.com:19302")
		addRaw("stun:stun.cloudflare.com:3478")
	}
	return out, quotaErr, nonQuotaErr
}

func (h *Host) resolveTURNServer(ctx context.Context, ts TURNServer) ([]*stun.URI, error) {
	rawURLs := ts.allConfiguredURLs()
	now := time.Now()
	if h.turnCache != nil {
		now = h.turnCache.now()
	}

	switch ts.CredentialType {
	case TURNCredentialStatic:
		if len(rawURLs) == 0 {
			return nil, errors.New("TURN server missing url/urls")
		}
		return buildTURNURIs(rawURLs, ts.Username, ts.Credential)

	case TURNCredentialHMAC:
		if len(rawURLs) == 0 {
			return nil, errors.New("HMAC TURN server missing url/urls")
		}
		ttl := ts.TTLSeconds
		if ttl <= 0 {
			ttl = turnDefaultHMACTtl
		}
		baseUser := ts.Username
		if baseUser == "" {
			baseUser = h.addr.String()
		}
		exp := now.Add(time.Duration(ttl) * time.Second).Unix()
		username := strconv.FormatInt(exp, 10) + ":" + baseUser
		mac := hmac.New(sha1.New, []byte(ts.Credential))
		mac.Write([]byte(username))
		password := base64.StdEncoding.EncodeToString(mac.Sum(nil))
		return buildTURNURIs(rawURLs, username, password)

	case TURNCredentialHTTP:
		if ts.CredentialURL == "" {
			return nil, errors.New("HTTP TURN server missing credential_url")
		}
		cache := h.turnCache
		if cache == nil {
			cache = newTURNCredCache(nil)
		}
		signingAID := ""
		if ts.SignAID {
			signingAID = h.addr.String()
		}
		key := turnHTTPCacheKey(ts, signingAID)
		return cache.getOrFetch(ctx, key, func(fctx context.Context) ([]*stun.URI, time.Duration, error) {
			return h.fetchTURNHTTP(fctx, cache, ts, rawURLs)
		})

	default:
		return nil, fmt.Errorf("unsupported TURN credential type %d", ts.CredentialType)
	}
}

func buildTURNURIs(rawURLs []string, username, password string) ([]*stun.URI, error) {
	out := make([]*stun.URI, 0, len(rawURLs))
	for _, raw := range rawURLs {
		u, err := stun.ParseURI(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid TURN URL %q: %w", raw, err)
		}
		if !isTURNScheme(u.Scheme) {
			return nil, fmt.Errorf("non-TURN URL %q", raw)
		}
		u.Username = username
		u.Password = password
		out = append(out, u)
	}
	return out, nil
}

func (h *Host) fetchTURNHTTP(ctx context.Context, cache *turnCredCache, ts TURNServer, fallbackURLs []string) ([]*stun.URI, time.Duration, error) {
	method := ts.normalizedMethod()
	var bodyBytes []byte
	var bodyReader io.Reader
	if ts.Body != "" {
		bodyBytes = []byte(ts.Body)
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, ts.CredentialURL, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("build HTTP credential request: %w", err)
	}
	for k, v := range ts.Headers {
		req.Header.Set(k, v)
	}
	if ts.Credential != "" && req.Header.Get("Authorization") == "" {
		req.Header.Set("Authorization", ts.Credential)
	}
	if len(bodyBytes) > 0 && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if ts.SignAID {
		var nonceBuf [16]byte
		_, _ = rand.Read(nonceBuf[:])
		nonce := hex.EncodeToString(nonceBuf[:])
		signer := identity.HTTPSigner{
			AID:  h.addr,
			Priv: h.priv,
		}
		if err := identity.SignHTTPRequest(req, bodyBytes, signer, cache.now(), nonce); err != nil {
			return nil, 0, fmt.Errorf("sign HTTP credential request: %w", err)
		}
	}

	resp, err := cache.httpClient().Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("HTTP credential fetch: %w", err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, turnMaxRespBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read HTTP credential response: %w", err)
	}
	if len(data) > turnMaxRespBytes {
		return nil, 0, fmt.Errorf("HTTP credential response exceeds %d bytes", turnMaxRespBytes)
	}

	if resp.StatusCode == http.StatusPaymentRequired {
		return nil, 0, parseRelayQuotaError(data, resp.Header.Get("Retry-After"), cache.now())
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	uris, ttl, err := parseTURNHTTPResponse(data, fallbackURLs)
	if err != nil {
		return nil, 0, fmt.Errorf("parse HTTP credential response: %w", err)
	}
	return uris, ttl, nil
}

func parseRelayQuotaError(body []byte, retryAfterHeader string, now time.Time) *RelayQuotaError {
	qErr := &RelayQuotaError{}
	if len(bytes.TrimSpace(body)) > 0 {
		var payload struct {
			Error    string   `json:"error"`
			Message  string   `json:"message"`
			TopupURL string   `json:"topup_url"`
			Pay      []string `json:"pay"`
		}
		if json.Unmarshal(body, &payload) == nil {
			qErr.Message = payload.Message
			if qErr.Message == "" {
				qErr.Message = payload.Error
			}
			qErr.TopupURL = payload.TopupURL
			qErr.Pay = payload.Pay
		}
	}
	if d, ok := parseRetryAfter(retryAfterHeader, now); ok {
		qErr.RetryAfter = d
	}
	return qErr
}

func parseRetryAfter(val string, now time.Time) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs <= 0 {
			return turnMinRetryAfter, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(val); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return turnMinRetryAfter, true
		}
		return d, true
	}
	return 0, false
}

type rawRTCIceServer struct {
	URLs       json.RawMessage `json:"urls"`
	URL        string          `json:"url"`
	Username   string          `json:"username"`
	Password   string          `json:"password"`
	Credential string          `json:"credential"`
	TTL        json.RawMessage `json:"ttl"`
}

// parseTURNHTTPResponse parses common TURN HTTP credential JSON responses:
//  1. W3C RTCIceServer object wrapper: {"iceServers": [...]} or {"iceServers": {...}} (Cloudflare)
//  2. Snake-case wrapper: {"ice_servers": [...], "username": ..., "password": ..., "ttl": "86400"} (Twilio)
//  3. Bare RTCIceServer JSON array: [{"urls": ..., "username": ..., "credential": ...}] (Metered)
//  4. Flat legacy object: {"username": ..., "password"|"credential": ..., "urls": ..., "ttl": ...}
func parseTURNHTTPResponse(data []byte, fallbackURLs []string) ([]*stun.URI, time.Duration, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, 0, errors.New("empty response body")
	}

	var entries []rawRTCIceServer
	var topUser, topPass string
	var ttl time.Duration

	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &entries); err != nil {
			return nil, 0, err
		}
	} else {
		var obj struct {
			ICEServersCamel json.RawMessage `json:"iceServers"`
			ICEServersSnake json.RawMessage `json:"ice_servers"`
			URLs            json.RawMessage `json:"urls"`
			URL             string          `json:"url"`
			Username        string          `json:"username"`
			Password        string          `json:"password"`
			Credential      string          `json:"credential"`
			TTL             json.RawMessage `json:"ttl"`
		}
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, 0, err
		}
		topUser = obj.Username
		topPass = firstNonEmpty(obj.Password, obj.Credential)
		ttl = parseFlexibleTTL(obj.TTL)

		serverRaw := obj.ICEServersCamel
		if len(bytes.TrimSpace(serverRaw)) == 0 {
			serverRaw = obj.ICEServersSnake
		}
		if len(bytes.TrimSpace(serverRaw)) > 0 {
			parsed, err := decodeRTCIceServers(serverRaw)
			if err != nil {
				return nil, 0, err
			}
			entries = parsed
		} else {
			entries = []rawRTCIceServer{{
				URLs:       obj.URLs,
				URL:        obj.URL,
				Username:   obj.Username,
				Password:   obj.Password,
				Credential: obj.Credential,
				TTL:        obj.TTL,
			}}
		}
	}

	var out []*stun.URI
	for _, e := range entries {
		if ttl == 0 {
			ttl = parseFlexibleTTL(e.TTL)
		}
		user := firstNonEmpty(e.Username, topUser)
		pass := firstNonEmpty(e.Password, e.Credential, topPass)

		rawURLs, err := decodeURLList(e.URLs, e.URL)
		if err != nil {
			return nil, 0, err
		}
		if len(rawURLs) == 0 {
			rawURLs = fallbackURLs
		}
		for _, raw := range rawURLs {
			u, err := stun.ParseURI(raw)
			if err != nil {
				continue
			}
			if !isTURNScheme(u.Scheme) {
				// Providers like Metered and Twilio include stun: entries alongside turn: entries.
				continue
			}
			if user == "" || pass == "" {
				continue
			}
			u.Username = user
			u.Password = pass
			out = append(out, u)
		}
	}

	if len(out) == 0 {
		return nil, 0, errors.New("response contained no usable TURN servers with credentials")
	}
	return out, ttl, nil
}

func decodeRTCIceServers(raw json.RawMessage) ([]rawRTCIceServer, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var list []rawRTCIceServer
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single rawRTCIceServer
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []rawRTCIceServer{single}, nil
}

func decodeURLList(urlsRaw json.RawMessage, singleURL string) ([]string, error) {
	var out []string
	trimmed := bytes.TrimSpace(urlsRaw)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if trimmed[0] == '[' {
			var list []string
			if err := json.Unmarshal(trimmed, &list); err != nil {
				return nil, err
			}
			for _, s := range list {
				if s != "" {
					out = append(out, s)
				}
			}
		} else {
			var s string
			if err := json.Unmarshal(trimmed, &s); err != nil {
				return nil, err
			}
			if s != "" {
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 && singleURL != "" {
		out = append(out, singleURL)
	}
	return out, nil
}

func parseFlexibleTTL(raw json.RawMessage) time.Duration {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0
	}
	var num int64
	if err := json.Unmarshal(trimmed, &num); err == nil && num > 0 {
		return time.Duration(num) * time.Second
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(str), 10, 64); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
