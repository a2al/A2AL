// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func TestAPI_ConfigMasking_DeepCopyAndSafePatchRestore(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.APIToken = "top-secret-token"
	d.cfg.ICETURNURLs = []string{"turn:legacyuser:legacypass@old.example.com:3478?transport=udp"}
	d.cfg.TURNServers = []config.TURNServerConfig{
		{
			URL:            "turn:a.example.com:3478?transport=udp",
			CredentialType: "hmac",
			Credential:     "secret-a",
			TTLSeconds:     600,
		},
		{
			CredentialType: "http",
			CredentialURL:  "https://metered.example.com/api/v1/turn?apiKey=secret-query-key",
			Method:         "POST",
			Credential:     "Bearer secret-bearer",
			Headers:        map[string]string{"X-API-Key": "secret-hdr"},
			Body:           `{"secret":"body-val"}`,
			SignAID:        true,
		},
	}
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// 1. GET /config masks all TURN secrets + query + ice_turn_urls without mutating live d.cfg.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/config", nil)
	req.Header.Set("Authorization", "Bearer top-secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var got config.Config
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got.APIToken != "***" {
		t.Fatalf("APIToken = %q, want ***", got.APIToken)
	}
	if len(got.ICETURNURLs) != 1 || got.ICETURNURLs[0] != "turn:***@old.example.com:3478?transport=udp" {
		t.Fatalf("ICETURNURLs = %v", got.ICETURNURLs)
	}
	if len(got.TURNServers) != 2 {
		t.Fatalf("TURNServers len = %d", len(got.TURNServers))
	}
	if got.TURNServers[0].Credential != "***" {
		t.Fatalf("ts[0].Credential = %q, want ***", got.TURNServers[0].Credential)
	}
	if got.TURNServers[1].Credential != "***" || got.TURNServers[1].Body != "***" || got.TURNServers[1].Headers["X-API-Key"] != "***" {
		t.Fatalf("ts[1] secrets not masked: %+v", got.TURNServers[1])
	}
	if got.TURNServers[1].CredentialURL != "https://metered.example.com/api/v1/turn?***" {
		t.Fatalf("ts[1].CredentialURL = %q", got.TURNServers[1].CredentialURL)
	}
	// Verify live config was NOT mutated by GET masking (deep copy check).
	if d.cfg.TURNServers[0].Credential != "secret-a" ||
		d.cfg.TURNServers[1].Credential != "Bearer secret-bearer" ||
		d.cfg.TURNServers[1].Headers["X-API-Key"] != "secret-hdr" ||
		d.cfg.TURNServers[1].Body != `{"secret":"body-val"}` ||
		!strings.Contains(d.cfg.TURNServers[1].CredentialURL, "apiKey=secret-query-key") {
		t.Fatalf("GET /config mutated live d.cfg: %+v", d.cfg.TURNServers)
	}

	patchJSON := func(body string) (int, map[string]any) {
		t.Helper()
		pr, _ := http.NewRequest(http.MethodPatch, srv.URL+"/config", strings.NewReader(body))
		pr.Header.Set("Content-Type", "application/json")
		pr.Header.Set("Authorization", "Bearer top-secret-token")
		pResp, err := http.DefaultClient.Do(pr)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(pResp.Body)
		pResp.Body.Close()
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return pResp.StatusCode, out
	}

	// 2. PATCH deleting server 0 while keeping server 1 masked ("***") MUST match server 1 by identity
	//    (NEVER steal server 0's secret!) and hot-reload with empty restart_required.
	code, out := patchJSON(`{"turn_servers":[{
		"credential_type":"http",
		"credential_url":"https://metered.example.com/api/v1/turn?***",
		"method":"POST",
		"credential":"***",
		"headers":{"X-API-Key":"***"},
		"body":"***",
		"sign_aid":false
	}]}`)
	if code != http.StatusOK {
		t.Fatalf("delete+preserve patch status = %d, out=%v", code, out)
	}
	if rr, _ := out["restart_required"].([]any); len(rr) != 0 {
		t.Fatalf("expected hot-reload (empty restart_required), got %v", rr)
	}
	if len(d.cfg.TURNServers) != 1 ||
		d.cfg.TURNServers[0].Credential != "Bearer secret-bearer" ||
		d.cfg.TURNServers[0].Headers["X-API-Key"] != "secret-hdr" ||
		d.cfg.TURNServers[0].Body != `{"secret":"body-val"}` ||
		d.cfg.TURNServers[0].CredentialURL != "https://metered.example.com/api/v1/turn?apiKey=secret-query-key" ||
		d.cfg.TURNServers[0].SignAID != false {
		t.Fatalf("secret restoration failed after delete: %+v", d.cfg.TURNServers)
	}

	// 3. PATCH with brand-new server containing "***" MUST be rejected (400).
	code, _ = patchJSON(`{"turn_servers":[{"url":"turn:brandnew.example.com:3478","credential_type":"hmac","credential":"***"}]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("brand-new server with *** status = %d, want 400", code)
	}

	// 4. PATCH changing transport udp->tcp on same unique host preserves secret via index fallback.
	code, _ = patchJSON(`{"turn_servers":[{"url":"turn:udp.example.com:3478?transport=udp","credential_type":"hmac","credential":"hmac-sec"}]}`)
	if code != http.StatusOK {
		t.Fatalf("seed hmac server failed: %d", code)
	}
	code, _ = patchJSON(`{"turn_servers":[{"url":"turn:udp.example.com:3478?transport=tcp","credential_type":"hmac","credential":"***","ttl_seconds":900}]}`)
	if code != http.StatusOK {
		t.Fatalf("udp->tcp fallback restore failed: %d", code)
	}
	if d.cfg.TURNServers[0].Credential != "hmac-sec" || d.cfg.TURNServers[0].TTLSeconds != 900 {
		t.Fatalf("udp->tcp restore mismatch: %+v", d.cfg.TURNServers[0])
	}

	// 5. Two entries sharing the same masked endpoint key in prev: swapping or sending *** MUST NOT transplant secrets (400).
	code, _ = patchJSON(`{"turn_servers":[
		{"credential_type":"http","credential_url":"https://dup.example.com/turn?apiKey=k1","credential":"c1"},
		{"credential_type":"http","credential_url":"https://dup.example.com/turn?apiKey=k2","credential":"c2"}
	]}`)
	if code != http.StatusOK {
		t.Fatalf("seed duplicate endpoint servers failed: %d", code)
	}
	code, _ = patchJSON(`{"turn_servers":[
		{"credential_type":"http","credential_url":"https://dup.example.com/turn?***","credential":"***"},
		{"credential_type":"http","credential_url":"https://dup.example.com/turn?***","credential":"***"}
	]}`)
	if code != http.StatusBadRequest {
		t.Fatalf("ambiguous duplicate endpoint with *** status = %d, want 400", code)
	}

	// 6. Empty string explicitly clears optional secrets (does not restore).
	code, _ = patchJSON(`{"turn_servers":[{"credential_type":"http","credential_url":"https://clear.example.com/turn","credential":"c-orig","body":"b-orig"}]}`)
	if code != http.StatusOK {
		t.Fatalf("seed clear test failed: %d", code)
	}
	code, _ = patchJSON(`{"turn_servers":[{"credential_type":"http","credential_url":"https://clear.example.com/turn","credential":"","body":""}]}`)
	if code != http.StatusOK {
		t.Fatalf("explicit clear failed: %d", code)
	}
	if d.cfg.TURNServers[0].Credential != "" || d.cfg.TURNServers[0].Body != "" {
		t.Fatalf("expected cleared secrets, got %+v", d.cfg.TURNServers[0])
	}
}

func TestConnPool_GetLiveFor_DirectOnlySkipsRelayed(t *testing.T) {
	d := newTestDaemon(t)
	remote := newTestAddr(t)

	relayedConn := newStubConn()
	defer relayedConn.cancel()
	directConn := newStubConn()
	defer directConn.cancel()

	// 1. Only a relayed connection is live (cached under noRelay=false, isRelayed=true).
	d.connPool.pool[connPoolKey{d.nodeAddr, remote, false}] = &connPoolEntry{
		conn:      relayedConn,
		isRelayed: true,
	}
	if got := d.connPool.getLiveFor(d.nodeAddr, remote, false); got != relayedConn {
		t.Fatalf("getLiveFor(directOnly=false) = %v, want relayedConn", got)
	}
	if got := d.connPool.getLiveFor(d.nodeAddr, remote, true); got != nil {
		t.Fatalf("getLiveFor(directOnly=true) returned relayed conn %v, want nil", got)
	}

	// Background CAS prefetch (liveOnly=true) MUST refuse the relayed live conn!
	var id [32]byte
	id[0] = 0xAB
	err := d.fetchCASToFileLive(context.Background(), d.nodeAddr, remote, id, t.TempDir()+"/out.bin", "", true)
	if err != errCASNoLive {
		t.Fatalf("background fetchCASToFileLive(directOnly=true) on relayed conn: err = %v, want errCASNoLive", err)
	}

	// 2. A direct connection cached under noRelay=false (isRelayed=false) IS allowed by directOnly=true!
	d.connPool.pool[connPoolKey{d.nodeAddr, remote, false}] = &connPoolEntry{
		conn:      directConn,
		isRelayed: false,
	}
	if got := d.connPool.getLiveFor(d.nodeAddr, remote, true); got != directConn {
		t.Fatalf("getLiveFor(directOnly=true) on direct conn under noRelay=false key = %v, want directConn", got)
	}
}

func TestDaemon_OutboundPathsRespectDisableRelayDefault(t *testing.T) {
	d := newTestDaemon(t)
	remote := d.nodeAddr
	if err := d.h.PublishEndpoint(context.Background(), 1, 300); err != nil {
		t.Fatal(err)
	}

	var gotNoRelay atomic.Int32 // 1 = true, 2 = false
	d.connPool = newModeAConnPool(func(_ context.Context, _, _ a2al.Address, _ *protocol.EndpointRecord, noRelay bool, _ bool) (quic.Connection, bool, error) {
		if noRelay {
			gotNoRelay.Store(1)
		} else {
			gotNoRelay.Store(2)
		}
		return nil, false, errEnvelopeUnavailable
	}, d.log)

	// Enable DisableRelay globally and verify dialCAS, chatDial, and execFetch all pass noRelay=true.
	d.cfgMu.Lock()
	d.cfg.DisableRelay = true
	d.cfgMu.Unlock()

	gotNoRelay.Store(0)
	_, _ = d.dialCAS(context.Background(), d.nodeAddr, remote, "")
	if gotNoRelay.Load() != 1 {
		t.Fatalf("dialCAS with DisableRelay=true passed noRelay state=%d, want 1 (true)", gotNoRelay.Load())
	}

	gotNoRelay.Store(0)
	_, _ = d.chatDial(context.Background(), d.nodeAddr, remote)
	if gotNoRelay.Load() != 1 {
		t.Fatalf("chatDial with DisableRelay=true passed noRelay state=%d, want 1 (true)", gotNoRelay.Load())
	}

	// Flip DisableRelay=false -> chatDial passes noRelay=false.
	d.cfgMu.Lock()
	d.cfg.DisableRelay = false
	d.cfgMu.Unlock()
	gotNoRelay.Store(0)
	_, _ = d.chatDial(context.Background(), d.nodeAddr, remote)
	if gotNoRelay.Load() != 2 {
		t.Fatalf("chatDial with DisableRelay=false passed noRelay state=%d, want 2 (false)", gotNoRelay.Load())
	}

	// liveEnvelopeConn and liveChatConn must skip relayed pooled conn when DisableRelay=true.
	relayedConn := newStubConn()
	defer relayedConn.cancel()
	d.connPool.pool[connPoolKey{d.nodeAddr, remote, false}] = &connPoolEntry{
		conn:      relayedConn,
		isRelayed: true,
	}
	d.cfgMu.Lock()
	d.cfg.DisableRelay = true
	d.cfgMu.Unlock()
	if got, _ := d.liveEnvelopeConn(d.nodeAddr, remote); got != nil {
		t.Fatalf("liveEnvelopeConn returned relayed conn when DisableRelay=true: %v", got)
	}
	if got, _ := d.liveChatConn(d.nodeAddr, remote); got != nil {
		t.Fatalf("liveChatConn returned relayed conn when DisableRelay=true: %v", got)
	}
	d.cfgMu.Lock()
	d.cfg.DisableRelay = false
	d.cfgMu.Unlock()
	if got, _ := d.liveChatConn(d.nodeAddr, remote); got != relayedConn {
		t.Fatalf("liveChatConn with DisableRelay=false = %v, want relayedConn", got)
	}
}

func TestConnectResult_JSONIncludesIsRelayed(t *testing.T) {
	b, err := json.Marshal(connectResult{Tunnel: "127.0.0.1:1234", Connected: true, Allowed: true, IsRelayed: true})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["is_relayed"] != true {
		t.Fatalf("connectResult json = %s, want is_relayed=true", b)
	}
}
