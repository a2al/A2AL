// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/stun/v2"
	"github.com/pion/turn/v3"

	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/identity"
)

func newMinimalTURNTestHost(t *testing.T, cfg Config) *Host {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &Host{
		cfg:       cfg,
		log:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		addr:      aid,
		priv:      priv,
		turnCache: newTURNCredCache(nil),
	}
}

func TestTURN_StaticAndHMAC(t *testing.T) {
	now := time.Unix(1798280000, 0).UTC()
	h := newMinimalTURNTestHost(t, Config{})
	h.turnCache.nowFn = func() time.Time { return now }

	// Static with URL + URLs deduplication.
	staticURIs, err := h.resolveTURNServer(context.Background(), TURNServer{
		URL:            "turn:turn.example.com:3478?transport=udp",
		URLs:           []string{"turn:turn.example.com:3478?transport=udp", "turns:turn.example.com:5349?transport=tcp"},
		CredentialType: TURNCredentialStatic,
		Username:       "alice",
		Credential:     "s3cr3t",
	})
	if err != nil {
		t.Fatalf("static resolve: %v", err)
	}
	if len(staticURIs) != 2 {
		t.Fatalf("static URIs len = %d, want 2", len(staticURIs))
	}
	for _, u := range staticURIs {
		if u.Username != "alice" || u.Password != "s3cr3t" {
			t.Fatalf("unexpected static creds: %s / %s", u.Username, u.Password)
		}
	}

	// HMAC with empty Username defaults to node AID and authenticates against pion/turn LongTermTURNRESTAuthHandler.
	secret := "coturn-shared-secret"
	hmacURIs, err := h.resolveTURNServer(context.Background(), TURNServer{
		URLs:           []string{"turn:turn.example.com:3478?transport=udp", "turn:turn.example.com:3478?transport=tcp"},
		CredentialType: TURNCredentialHMAC,
		Credential:     secret,
		TTLSeconds:     600,
	})
	if err != nil {
		t.Fatalf("hmac resolve: %v", err)
	}
	if len(hmacURIs) != 2 {
		t.Fatalf("hmac URIs len = %d, want 2", len(hmacURIs))
	}
	wantPrefix := "1798280600:" + h.addr.String()
	if hmacURIs[0].Username != wantPrefix {
		t.Fatalf("hmac username = %q, want %q", hmacURIs[0].Username, wantPrefix)
	}
	// Verify against pion/turn's real RFC/coturn HMAC validator (uses wall-clock time so check with live clock).
	h.turnCache.nowFn = time.Now
	liveHMAC, err := h.resolveTURNServer(context.Background(), TURNServer{
		URL:            "turn:turn.example.com:3478?transport=udp",
		CredentialType: TURNCredentialHMAC,
		Credential:     secret,
	})
	if err != nil {
		t.Fatalf("live hmac resolve: %v", err)
	}
	authHandler := turn.LongTermTURNRESTAuthHandler(secret, nil)
	key, ok := authHandler(liveHMAC[0].Username, "a2al.test", nil)
	if !ok {
		t.Fatalf("pion/turn LongTermTURNRESTAuthHandler rejected generated username %q", liveHMAC[0].Username)
	}
	wantKey := turn.GenerateAuthKey(liveHMAC[0].Username, "a2al.test", liveHMAC[0].Password)
	if string(key) != string(wantKey) {
		t.Fatalf("HMAC password key mismatch with pion/turn")
	}
}

func TestTURN_HTTP_AllJSONShapes(t *testing.T) {
	cases := []struct {
		name         string
		method       string
		fallbackURLs []string
		body         string
		wantCount    int
		wantUser     string
		wantPass     string
		wantTTL      time.Duration
	}{
		{
			name:   "cloudflare single iceServers object",
			method: "POST",
			body: `{
				"iceServers": {
					"urls": [
						"stun:stun.cloudflare.com:3478",
						"turn:turn.cloudflare.com:3478?transport=udp",
						"turns:turn.cloudflare.com:5349?transport=tcp"
					],
					"username": "cf-user",
					"credential": "cf-pass"
				}
			}`,
			wantCount: 2,
			wantUser:  "cf-user",
			wantPass:  "cf-pass",
		},
		{
			name:   "w3c iceServers array with numeric ttl",
			method: "POST",
			body: `{
				"ttl": 600,
				"iceServers": [
					{"urls": ["turn:a.example.com:3478?transport=udp"], "username": "w3c-u", "credential": "w3c-p"}
				]
			}`,
			wantCount: 1,
			wantUser:  "w3c-u",
			wantPass:  "w3c-p",
			wantTTL:   600 * time.Second,
		},
		{
			name:   "twilio ice_servers snake case with string ttl",
			method: "POST",
			body: `{
				"username": "tw-u",
				"password": "tw-p",
				"ttl": "86400",
				"ice_servers": [
					{"url": "stun:global.stun.twilio.com:3478"},
					{"url": "turn:global.turn.twilio.com:3478?transport=udp", "urls": "turn:global.turn.twilio.com:3478?transport=udp"},
					{"url": "turn:global.turn.twilio.com:443?transport=tcp"}
				]
			}`,
			wantCount: 2,
			wantUser:  "tw-u",
			wantPass:  "tw-p",
			wantTTL:   86400 * time.Second,
		},
		{
			name:   "metered bare RTCIceServer array via GET",
			method: "GET",
			body: `[
				{"urls": "stun:stun.relay.metered.ca:80"},
				{"urls": "turn:global.relay.metered.ca:80", "username": "m-u", "credential": "m-p"},
				{"urls": "turns:global.relay.metered.ca:443?transport=tcp", "username": "m-u", "credential": "m-p"}
			]`,
			wantCount: 2,
			wantUser:  "m-u",
			wantPass:  "m-p",
		},
		{
			name:         "legacy flat object using fallback config url",
			method:       "POST",
			fallbackURLs: []string{"turn:legacy.example.com:3478?transport=udp"},
			body:         `{"username": "leg-u", "password": "leg-p", "ttl": 120}`,
			wantCount:    1,
			wantUser:     "leg-u",
			wantPass:     "leg-p",
			wantTTL:      120 * time.Second,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotMethod string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			h := newMinimalTURNTestHost(t, Config{})
			ts := TURNServer{
				URLs:           tc.fallbackURLs,
				CredentialType: TURNCredentialHTTP,
				CredentialURL:  srv.URL + "/cred",
				Method:         tc.method,
			}
			uris, ttl, err := h.fetchTURNHTTP(context.Background(), h.turnCache, ts, tc.fallbackURLs)
			if err != nil {
				t.Fatalf("fetchTURNHTTP: %v", err)
			}
			if gotMethod != tc.method {
				t.Fatalf("method = %q, want %q", gotMethod, tc.method)
			}
			if len(uris) != tc.wantCount {
				t.Fatalf("got %d URIs, want %d (%v)", len(uris), tc.wantCount, uris)
			}
			for _, u := range uris {
				if u.Username != tc.wantUser || u.Password != tc.wantPass {
					t.Fatalf("uri %s creds = (%q,%q), want (%q,%q)", u, u.Username, u.Password, tc.wantUser, tc.wantPass)
				}
			}
			if tc.wantTTL > 0 && ttl != tc.wantTTL {
				t.Fatalf("ttl = %v, want %v", ttl, tc.wantTTL)
			}
		})
	}
}

func TestTURN_HTTP_SignAID_CacheHitAndRefresh(t *testing.T) {
	now := time.Unix(1798280000, 0).UTC()
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var calls atomic.Int32
	var hostRef *Host
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer provider-key" {
			http.Error(w, "missing auth", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Custom") != "hello" {
			http.Error(w, "missing custom header", http.StatusBadRequest)
			return
		}
		verifiedAID, err := identity.VerifyHTTPRequest(r, body, "http", r.Host, curNow(), identity.DefaultHTTPAuthMaxSkew)
		if err != nil {
			http.Error(w, "bad sig: "+err.Error(), http.StatusUnauthorized)
			return
		}
		if verifiedAID != hostRef.addr {
			http.Error(w, "wrong AID", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = io.WriteString(w, `{"ttl":100,"iceServers":[{"urls":["turn:t.example.com:3478?transport=udp"],"username":"u1","credential":"p1"}]}`)
		} else {
			_, _ = io.WriteString(w, `{"ttl":100,"iceServers":[{"urls":["turn:t.example.com:3478?transport=udp"],"username":"u2","credential":"p2"}]}`)
		}
	}))
	defer srv.Close()

	h := newMinimalTURNTestHost(t, Config{})
	hostRef = h
	h.turnCache.nowFn = curNow

	ts := TURNServer{
		CredentialType: TURNCredentialHTTP,
		CredentialURL:  srv.URL + "/v1/turn/credentials",
		Method:         "POST",
		Credential:     "Bearer provider-key",
		Headers:        map[string]string{"X-Custom": "hello"},
		Body:           `{"ttl":100}`,
		SignAID:        true,
	}

	// First call hits server and verifies a2al-http-v1 offline.
	u1, err := h.resolveTURNServer(context.Background(), ts)
	if err != nil || len(u1) != 1 || u1[0].Username != "u1" {
		t.Fatalf("call 1: uris=%v err=%v", u1, err)
	}
	// Advance 50s (within 80s refresh window): must hit cache even though signing timestamp/nonce would differ.
	advance(50 * time.Second)
	u1Cached, err := h.resolveTURNServer(context.Background(), ts)
	if err != nil || len(u1Cached) != 1 || u1Cached[0].Username != "u1" {
		t.Fatalf("call 2 cached: uris=%v err=%v", u1Cached, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 HTTP call (cache hit), got %d", calls.Load())
	}

	// Advance past 80s refresh window (to +85s): must refresh with a fresh valid signature.
	advance(35 * time.Second)
	u2, err := h.resolveTURNServer(context.Background(), ts)
	if err != nil || len(u2) != 1 || u2[0].Username != "u2" {
		t.Fatalf("call 3 refresh: uris=%v err=%v", u2, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 HTTP calls after refresh window, got %d", calls.Load())
	}
}

func TestTURN_HTTP_SingleflightAndTimeoutNegativeCache(t *testing.T) {
	if def := newTURNCredCache(nil); def.client.Timeout != 5*time.Second {
		t.Fatalf("default TURN HTTP timeout = %v, want 5s", def.client.Timeout)
	}

	// Singleflight deduplication under 8 concurrent callers.
	var sfCalls atomic.Int32
	gate := make(chan struct{})
	sfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sfCalls.Add(1)
		<-gate
		_, _ = io.WriteString(w, `{"iceServers":[{"urls":["turn:sf.example.com:3478"],"username":"u","credential":"p"}]}`)
	}))
	defer sfSrv.Close()

	h := newMinimalTURNTestHost(t, Config{})
	ts := TURNServer{
		CredentialType: TURNCredentialHTTP,
		CredentialURL:  sfSrv.URL + "/cred",
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uris, err := h.resolveTURNServer(context.Background(), ts)
			if err != nil {
				errs <- err
				return
			}
			if len(uris) != 1 || uris[0].Username != "u" {
				errs <- errors.New("unexpected uris")
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("singleflight caller failed: %v", err)
	}
	if sfCalls.Load() != 1 {
		t.Fatalf("singleflight HTTP calls = %d, want 1", sfCalls.Load())
	}

	// Timeout + 10s negative cache.
	now := time.Unix(1798280000, 0).UTC()
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var slowCalls atomic.Int32
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slowCalls.Add(1)
		select {
		case <-time.After(400 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	hSlow := newMinimalTURNTestHost(t, Config{})
	hSlow.turnCache = newTURNCredCache(&http.Client{Timeout: 80 * time.Millisecond})
	hSlow.turnCache.fetchTimeout = 80 * time.Millisecond
	hSlow.turnCache.nowFn = curNow

	slowTS := TURNServer{CredentialType: TURNCredentialHTTP, CredentialURL: slowSrv.URL + "/slow"}
	if _, err := hSlow.resolveTURNServer(context.Background(), slowTS); err == nil {
		t.Fatal("expected timeout error")
	}
	if slowCalls.Load() != 1 {
		t.Fatalf("slowCalls = %d, want 1", slowCalls.Load())
	}
	// Within 10s negative cache: must not hit server again.
	mu.Lock()
	now = now.Add(5 * time.Second)
	mu.Unlock()
	if _, err := hSlow.resolveTURNServer(context.Background(), slowTS); err == nil {
		t.Fatal("expected cached negative error")
	}
	if slowCalls.Load() != 1 {
		t.Fatalf("expected negative cache hit (1 call), got %d", slowCalls.Load())
	}
	// After 10s: retries server.
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	if _, err := hSlow.resolveTURNServer(context.Background(), slowTS); err == nil {
		t.Fatal("expected timeout error on retry")
	}
	if slowCalls.Load() != 2 {
		t.Fatalf("expected retry after 10s negative cache (2 calls), got %d", slowCalls.Load())
	}
}

func TestTURN_HTTP_402QuotaErrorAndRetryAfterClamp(t *testing.T) {
	now := time.Unix(1798280000, 0).UTC()
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var calls atomic.Int32
	retryAfter := "30"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":"relay_quota_exceeded","message":"free tier exhausted","topup_url":"https://pay.example/topup","pay":["lightning:lnbc1test"]}`)
	}))
	defer srv.Close()

	h := newMinimalTURNTestHost(t, Config{})
	h.turnCache.nowFn = curNow
	ts := TURNServer{CredentialType: TURNCredentialHTTP, CredentialURL: srv.URL + "/cred"}

	_, err := h.resolveTURNServer(context.Background(), ts)
	if !errors.Is(err, ErrRelayQuotaExceeded) {
		t.Fatalf("expected ErrRelayQuotaExceeded, got %v", err)
	}
	var qErr *RelayQuotaError
	if !errors.As(err, &qErr) {
		t.Fatalf("expected *RelayQuotaError, got %T", err)
	}
	if qErr.TopupURL != "https://pay.example/topup" || len(qErr.Pay) != 1 || qErr.Pay[0] != "lightning:lnbc1test" || qErr.RetryAfter != 30*time.Second {
		t.Fatalf("unexpected RelayQuotaError fields: %+v", qErr)
	}

	// At +20s (< 30s Retry-After): still negative-cached.
	mu.Lock()
	now = now.Add(20 * time.Second)
	mu.Unlock()
	if _, err := h.resolveTURNServer(context.Background(), ts); !errors.Is(err, ErrRelayQuotaExceeded) {
		t.Fatalf("expected cached ErrRelayQuotaExceeded, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 call during Retry-After cache, got %d", calls.Load())
	}

	// At +31s: retries and gets clamped Retry-After (999s -> 60s).
	retryAfter = "999"
	mu.Lock()
	now = now.Add(11 * time.Second)
	mu.Unlock()
	if _, err := h.resolveTURNServer(context.Background(), ts); !errors.Is(err, ErrRelayQuotaExceeded) {
		t.Fatalf("expected ErrRelayQuotaExceeded on retry, got %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 calls after Retry-After expiry, got %d", calls.Load())
	}
	// At +55s (< 60s clamp): still cached; at +61s: retries!
	mu.Lock()
	now = now.Add(55 * time.Second)
	mu.Unlock()
	_, _ = h.resolveTURNServer(context.Background(), ts)
	if calls.Load() != 2 {
		t.Fatalf("expected 60s max clamp to keep cached at +55s, got %d calls", calls.Load())
	}
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	_, _ = h.resolveTURNServer(context.Background(), ts)
	if calls.Load() != 3 {
		t.Fatalf("expected retry after 60s clamp, got %d calls", calls.Load())
	}
}

func TestMergeICEURLs_STUNFallbackAndIncludeTURN(t *testing.T) {
	var httpHits atomic.Int32
	quotaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":"relay_quota_exceeded"}`)
	}))
	defer quotaSrv.Close()

	err503Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer err503Srv.Close()

	// 1. includeTURN=false skips TURN completely (0 HTTP calls, 0 TURN URIs) and adds STUN fallback.
	h := newMinimalTURNTestHost(t, Config{
		ICETURNURLs: []string{"turn:u:p@legacy.example.com:3478"},
		TURNServers: []TURNServer{
			{CredentialType: TURNCredentialHTTP, CredentialURL: quotaSrv.URL + "/q"},
		},
	})
	urls, qErr, nqErr := h.mergeICEURLs(context.Background(), false)
	if httpHits.Load() != 0 {
		t.Fatalf("includeTURN=false triggered %d HTTP calls, want 0", httpHits.Load())
	}
	if hasTURNURLs(urls) || qErr != nil || nqErr != nil {
		t.Fatalf("includeTURN=false returned TURN/errs: urls=%v qErr=%v nqErr=%v", urls, qErr, nqErr)
	}
	hasSTUN := false
	for _, u := range urls {
		if u.Scheme == stun.SchemeTypeSTUN {
			hasSTUN = true
		}
	}
	if !hasSTUN {
		t.Fatalf("expected fallback STUN URIs, got %v", urls)
	}

	// 2. TCP-only TURN configured with no ICESTUNURLs STILL gets STUN fallback (!hasSTUN fix).
	hTCP := newMinimalTURNTestHost(t, Config{
		TURNServers: []TURNServer{
			{URL: "turns:turn.example.com:5349?transport=tcp", CredentialType: TURNCredentialStatic, Username: "u", Credential: "p"},
		},
	})
	urls, _, _ = hTCP.mergeICEURLs(context.Background(), true)
	var gotTURN, gotSTUN bool
	for _, u := range urls {
		if u.Scheme == stun.SchemeTypeTURNS {
			gotTURN = true
		}
		if u.Scheme == stun.SchemeTypeSTUN {
			gotSTUN = true
		}
	}
	if !gotTURN || !gotSTUN {
		t.Fatalf("expected both TURNS and fallback STUN when ICESTUNURLs empty, got %v", urls)
	}

	// 3. Mixed 402 + 503 tracks both quotaErr and nonQuotaErr without aborting STUN.
	hMix := newMinimalTURNTestHost(t, Config{
		TURNServers: []TURNServer{
			{CredentialType: TURNCredentialHTTP, CredentialURL: quotaSrv.URL + "/q"},
			{CredentialType: TURNCredentialHTTP, CredentialURL: err503Srv.URL + "/e"},
		},
	})
	urls, qErr, nqErr = hMix.mergeICEURLs(context.Background(), true)
	if hasTURNURLs(urls) {
		t.Fatalf("expected no TURN URIs when all failed, got %v", urls)
	}
	if !errors.Is(qErr, ErrRelayQuotaExceeded) {
		t.Fatalf("expected quotaErr=ErrRelayQuotaExceeded, got %v", qErr)
	}
	if nqErr == nil || !strings.Contains(nqErr.Error(), "503") {
		t.Fatalf("expected nonQuotaErr containing 503, got %v", nqErr)
	}
}

func TestTURN_HTTP_RefreshFailurePreservesUnexpiredCred(t *testing.T) {
	now := time.Unix(1798280000, 0).UTC()
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var calls atomic.Int32
	var failMode atomic.Bool
	gate := make(chan struct{})
	var gateActive atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if gateActive.Load() {
			<-gate
		}
		if failMode.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ttl":100,"iceServers":[{"urls":["turn:alive.example.com:3478"],"username":"u-old","credential":"p-old"}]}`)
	}))
	defer srv.Close()

	h := newMinimalTURNTestHost(t, Config{})
	h.turnCache.nowFn = curNow
	ts := TURNServer{CredentialType: TURNCredentialHTTP, CredentialURL: srv.URL + "/cred"}

	// Initial fetch at t=0: ttl=100s -> refreshAt=80s, expiresAt=100s.
	u1, err := h.resolveTURNServer(context.Background(), ts)
	if err != nil || len(u1) != 1 || u1[0].Username != "u-old" {
		t.Fatalf("initial fetch: uris=%v err=%v", u1, err)
	}

	// Advance to t=85s (past refreshAt=80s, before expiresAt=100s) and fail refresh with 503.
	// Verify BOTH leader and concurrent singleflight waiter receive still-valid u-old and nil err!
	advance(85 * time.Second)
	failMode.Store(true)
	gateActive.Store(true)

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uris, err := h.resolveTURNServer(context.Background(), ts)
			if err != nil {
				errs <- err
				return
			}
			if len(uris) != 1 || uris[0].Username != "u-old" {
				errs <- errors.New("expected preserved u-old credentials")
			}
		}()
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent waiter during failed refresh: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	gateActive.Store(false)

	// At t=90s (within 10s backoff from t=85s): serves preserved u-old without hitting server.
	advance(5 * time.Second)
	uCached, err := h.resolveTURNServer(context.Background(), ts)
	if err != nil || len(uCached) != 1 || uCached[0].Username != "u-old" {
		t.Fatalf("backoff hit at t=90s: uris=%v err=%v", uCached, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 calls during backoff, got %d", calls.Load())
	}

	// At t=101s (past expiresAt=100s): old credential truly expired -> refresh error propagates & negative caches.
	advance(11 * time.Second)
	if _, err := h.resolveTURNServer(context.Background(), ts); err == nil {
		t.Fatal("expected error after expiresAt elapsed")
	}
	if calls.Load() != 3 {
		t.Fatalf("expected 3 calls after expiry, got %d", calls.Load())
	}
}

func TestTURN_UpdateTURNConfig_HotReload(t *testing.T) {
	h := newMinimalTURNTestHost(t, Config{})
	h.turnCfgInit = true

	if h.hasConfiguredTURN() {
		t.Fatal("expected no TURN initially")
	}
	if p := h.inboundRelayPolicy(); p.UseLocalTURN || !p.AcceptRemoteRelay {
		t.Fatalf("default inbound policy = %+v, want {false, true}", p)
	}

	servers := []TURNServer{{
		URL:            "turn:hot.example.com:3478?transport=udp",
		CredentialType: TURNCredentialStatic,
		Username:       "u1",
		Credential:     "p1",
		Headers:        map[string]string{"X-Key": "orig"},
	}}
	h.UpdateTURNConfig(servers, InboundRelayProvide)
	// Mutate caller slice/map after UpdateTURNConfig to verify defensive deep copy.
	servers[0].Username = "mutated"
	servers[0].Headers["X-Key"] = "mutated"

	if !h.hasConfiguredTURN() {
		t.Fatal("expected TURN configured after UpdateTURNConfig")
	}
	if p := h.inboundRelayPolicy(); !p.UseLocalTURN || !p.AcceptRemoteRelay {
		t.Fatalf("inbound policy after provide = %+v, want {true, true}", p)
	}
	urls, _, _ := h.mergeICEURLs(context.Background(), true)
	found := false
	for _, u := range urls {
		if u.Host == "hot.example.com" && u.Username == "u1" && u.Password == "p1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hot-reloaded TURN server with u1/p1, got %v", urls)
	}

	// Switch to empty + reject live.
	h.UpdateTURNConfig(nil, InboundRelayReject)
	if h.hasConfiguredTURN() {
		t.Fatal("expected no TURN after clearing via UpdateTURNConfig")
	}
	if p := h.inboundRelayPolicy(); p.UseLocalTURN || p.AcceptRemoteRelay {
		t.Fatalf("inbound policy after reject = %+v, want {false, false}", p)
	}
}
