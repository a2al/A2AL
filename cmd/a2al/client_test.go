// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDoRequest_mutatingSendsJSONContentType(t *testing.T) {
	var gotCT, gotBody string
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)

	c := newClient(srv.URL, "", false)
	if _, _, err := c.DoRequest(http.MethodDelete, "/tunnel/x", nil, new(map[string]any)); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodDelete || gotCT != "application/json" || gotBody != "{}" {
		t.Fatalf("DELETE method=%s ct=%q body=%q", gotMethod, gotCT, gotBody)
	}

	if _, _, err := c.DoRequest(http.MethodGet, "/status", nil, new(map[string]any)); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodGet || gotCT != "" {
		t.Fatalf("GET method=%s ct=%q", gotMethod, gotCT)
	}
}

func TestNewClient_NormalizesBareHostPort(t *testing.T) {
	if got := newClient("127.0.0.1:2121", "", false).Base; got != "http://127.0.0.1:2121" {
		t.Fatalf("bare host:port got %q", got)
	}
	if got := newClient("https://127.0.0.1:2121/", "", false).Base; got != "https://127.0.0.1:2121" {
		t.Fatalf("https url got %q", got)
	}
	if got := newClient("", "", false).Base; got != "http://127.0.0.1:2121" {
		t.Fatalf("empty got %q", got)
	}
}

func TestHTTPStatusError_IncludesActionableHints(t *testing.T) {
	cases := []struct {
		code int
		body string
		want string
	}{
		{http.StatusUnauthorized, `{"error":"unauthorized"}`, "--token"},
		{http.StatusPaymentRequired, `{"error":"relay_quota_exceeded"}`, "TURN"},
		{http.StatusPreconditionFailed, `{"error":"relay_required"}`, "disable_relay"},
		{http.StatusServiceUnavailable, `{"error":"no inbound"}`, "chat, notes, and rooms still work"},
		{http.StatusBadGateway, `{"error":"inbound unreachable"}`, "HTTP backend"},
		{http.StatusForbidden, `{"error":"forbidden"}`, "do not retry blindly"},
		{http.StatusBadRequest, `{"error":"host header not allowed"}`, "http://127.0.0.1:2121"},
	}
	for _, tc := range cases {
		got := (&httpStatusError{code: tc.code, body: tc.body}).Error()
		if !strings.Contains(got, tc.want) {
			t.Errorf("code=%d body=%s => %q, want hint containing %q", tc.code, tc.body, got, tc.want)
		}
	}
}

func TestHelpFlagHelpers(t *testing.T) {
	if !subcmdWantHelp([]string{"help"}) || !subcmdWantHelp([]string{"send", "--help"}) || !subcmdWantHelp([]string{"-h"}) {
		t.Fatal("expected help flags to be recognized")
	}
	if subcmdWantHelp([]string{"send", "--aid", "x", "--text", "help"}) {
		t.Fatal("positional/flag value 'help' must not falsely trigger help")
	}
	if hasHelpFlag([]string{"--", "--help"}) {
		t.Fatal("--help after -- must not trigger help")
	}
}
