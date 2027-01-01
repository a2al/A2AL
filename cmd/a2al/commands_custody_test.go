// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCmdCustody_HelpNoSideEffect(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cli := newClient(srv.URL, "", false)
	cmdCustody(cli, globalOpts{}, []string{"--help"})
	cmdCustody(cli, globalOpts{}, nil)
	if called {
		t.Fatal("a2al custody --help must not call daemon")
	}
}

func TestCmdCustody_HostStatusOnAndUnbind(t *testing.T) {
	var gotMethod, gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/agents" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []map[string]any{{"aid": "a2al1owner"}},
			})
			return
		}
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotBody = nil
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host_aid":      "a2al1test",
			"custodian_uri": "a2al://a2al1test",
			"config":        map[string]any{"enabled": true},
			"clients":       []any{},
			"removed":       true,
		})
	}))
	defer srv.Close()

	cli := newClient(srv.URL, "", false)
	cmdCustody(cli, globalOpts{JSON: true}, []string{"host", "on"})
	if gotMethod != http.MethodPatch || gotPath != "/node/custody" || gotBody["enabled"] != true {
		t.Fatalf("unexpected node PATCH: method=%s path=%s body=%+v", gotMethod, gotPath, gotBody)
	}
	cmdCustody(cli, globalOpts{JSON: true}, []string{"host", "on", "--aid", "a2al1custom"})
	if gotMethod != http.MethodPatch || gotPath != "/agents/a2al1custom/custody/host" || gotBody["enabled"] != true {
		t.Fatalf("unexpected agent PATCH: method=%s path=%s body=%+v", gotMethod, gotPath, gotBody)
	}
	cmdCustody(cli, globalOpts{JSON: true}, []string{"host", "status"})
	if gotMethod != http.MethodGet || gotPath != "/node/custody" {
		t.Fatalf("unexpected GET: method=%s path=%s", gotMethod, gotPath)
	}
	cmdCustody(cli, globalOpts{JSON: true}, []string{"unbind", "a2al://a2al1test", "--aid", "a2al1owner"})
	if gotMethod != http.MethodPost || gotPath != "/agents/a2al1owner/custody/unbind" || gotBody["uri"] != "a2al://a2al1test" {
		t.Fatalf("unexpected unbind POST: method=%s path=%s body=%+v", gotMethod, gotPath, gotBody)
	}
}

func TestFormatChatSendSummary_Staged(t *testing.T) {
	if got := formatChatSendSummary(map[string]any{"seq": float64(3), "status": "local", "staged": true}); got != "seq: 3  status: local (staged)" {
		t.Fatalf("got %q", got)
	}
	if got := formatChatSendSummary(map[string]any{"seq": float64(4), "status": "sent"}); got != "seq: 4  status: sent" {
		t.Fatalf("got %q", got)
	}
}
