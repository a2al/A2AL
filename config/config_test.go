// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefault(t *testing.T) {
	c := Default()
	if c.ListenAddr != ":4121" {
		t.Fatalf("ListenAddr: got %q", c.ListenAddr)
	}
	if c.APIAddr != "127.0.0.1:2121" {
		t.Fatalf("APIAddr: got %q", c.APIAddr)
	}
	if c.MinObservedPeers != 3 {
		t.Fatalf("MinObservedPeers: got %d", c.MinObservedPeers)
	}
	if c.LogFormat != "text" || c.LogLevel != "info" {
		t.Fatalf("log defaults: format=%q level=%q", c.LogFormat, c.LogLevel)
	}
	if !c.LearnedPathFirst {
		t.Fatal("LearnedPathFirst: want true by default")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	c := Default()
	c.ListenAddr = ""
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "listen_addr") {
		t.Fatalf("want listen_addr error, got %v", err)
	}
	c = Default()
	c.APIAddr = ""
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "api_addr") {
		t.Fatalf("want api_addr error, got %v", err)
	}
	c = Default()
	c.LogFormat = "yaml"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "log_format") {
		t.Fatalf("want log_format error, got %v", err)
	}
}

func TestKeyDirOrDefault(t *testing.T) {
	c := Default()
	if got := c.KeyDirOrDefault("/data"); got != filepath.Join("/data", "keys") {
		t.Fatalf("KeyDirOrDefault: got %q", got)
	}
	c.KeyDir = "/custom/keys"
	if got := c.KeyDirOrDefault("/data"); got != "/custom/keys" {
		t.Fatalf("KeyDirOrDefault custom: got %q", got)
	}
}

func TestLoadFileSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	want := Default()
	want.ListenAddr = ":6001"
	want.APIAddr = "127.0.0.1:9999"
	want.Bootstrap = []string{"1.2.3.4:5001"}
	want.LogFormat = "json"
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ListenAddr != want.ListenAddr || got.APIAddr != want.APIAddr {
		t.Fatalf("round-trip: %+v vs %+v", got.ListenAddr, want.ListenAddr)
	}
	if len(got.Bootstrap) != 1 || got.Bootstrap[0] != "1.2.3.4:5001" {
		t.Fatalf("Bootstrap: %#v", got.Bootstrap)
	}
	if got.LogFormat != "json" {
		t.Fatalf("LogFormat: %q", got.LogFormat)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadFile_mergeOverDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.toml")
	if err := os.WriteFile(path, []byte(`api_addr = "127.0.0.1:1"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":4121" {
		t.Fatalf("merged default listen_addr: got %q", c.ListenAddr)
	}
	if c.APIAddr != "127.0.0.1:1" {
		t.Fatalf("from file: got %q", c.APIAddr)
	}
}

func TestApplyEnv(t *testing.T) {
	t.Setenv("A2AL_LISTEN_ADDR", ":7777")
	t.Setenv("A2AL_API_ADDR", "127.0.0.1:8888")
	t.Setenv("A2AL_API_TOKEN", "secret")
	t.Setenv("A2AL_FALLBACK_HOST", "example.com")
	t.Setenv("A2AL_DISABLE_UPNP", "true")
	c := Default()
	ApplyEnv(&c)
	if c.ListenAddr != ":7777" || c.APIAddr != "127.0.0.1:8888" {
		t.Fatalf("listen/api: %q %q", c.ListenAddr, c.APIAddr)
	}
	if c.APIToken != "secret" || c.FallbackHost != "example.com" {
		t.Fatalf("token/fallback")
	}
	if !c.DisableUPnP {
		t.Fatal("DisableUPnP want true")
	}
}

func TestValidate_TURNAndInboundRelay(t *testing.T) {
	// Valid inbound_relay values.
	for _, mode := range []string{"", "accept", "provide", "reject"} {
		c := Default()
		c.InboundRelay = mode
		if err := c.Validate(); err != nil {
			t.Fatalf("inbound_relay=%q unexpected err: %v", mode, err)
		}
	}
	c := Default()
	c.InboundRelay = "invalid"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "inbound_relay") {
		t.Fatalf("want inbound_relay error, got %v", err)
	}

	// Valid TURNServerConfig cases.
	validCases := []struct {
		name string
		ts   TURNServerConfig
	}{
		{
			name: "static single url",
			ts: TURNServerConfig{
				URL:            "turn:turn.example.com:3478?transport=udp",
				CredentialType: "static",
				Username:       "u",
				Credential:     "p",
			},
		},
		{
			name: "hmac urls with empty username (defaults to node_aid)",
			ts: TURNServerConfig{
				URLs:           []string{"turn:turn.example.com:3478?transport=udp", "turns:turn.example.com:5349?transport=tcp"},
				CredentialType: "hmac",
				Credential:     "shared-secret",
				TTLSeconds:     3600,
			},
		},
		{
			name: "http without static url (returned in json) with sign_aid",
			ts: TURNServerConfig{
				CredentialType: "http",
				CredentialURL:  "https://turn.example.com/v1/cred",
				Method:         "POST",
				Headers:        map[string]string{"Content-Type": "application/json"},
				Body:           `{"ttl":300}`,
				SignAID:        true,
			},
		},
		{
			name: "rest_api legacy alias with GET",
			ts: TURNServerConfig{
				URL:            "turn:turn.example.com:3478",
				CredentialType: "rest_api",
				CredentialURL:  "https://example.metered.live/api/v1/turn/credentials?apiKey=test",
				Method:         "GET",
			},
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.TURNServers = []TURNServerConfig{tc.ts}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}

	// Invalid TURNServerConfig cases.
	invalidCases := []struct {
		name string
		ts   TURNServerConfig
	}{
		{
			name: "static missing creds",
			ts:   TURNServerConfig{URL: "turn:turn.example.com:3478", CredentialType: "static"},
		},
		{
			name: "static embedded credentials",
			ts:   TURNServerConfig{URL: "turn:u:p@turn.example.com:3478", Username: "u", Credential: "p"},
		},
		{
			name: "stun scheme rejected for turn server",
			ts:   TURNServerConfig{URL: "stun:stun.example.com:3478", Username: "u", Credential: "p"},
		},
		{
			name: "hmac missing url",
			ts:   TURNServerConfig{CredentialType: "hmac", Credential: "secret"},
		},
		{
			name: "hmac missing secret",
			ts:   TURNServerConfig{URL: "turn:turn.example.com:3478", CredentialType: "hmac"},
		},
		{
			name: "http missing credential_url",
			ts:   TURNServerConfig{CredentialType: "http"},
		},
		{
			name: "http non-http scheme",
			ts:   TURNServerConfig{CredentialType: "http", CredentialURL: "ftp://turn.example.com/cred"},
		},
		{
			name: "http sign_aid rejects userinfo",
			ts:   TURNServerConfig{CredentialType: "http", CredentialURL: "https://user:pass@turn.example.com/cred", SignAID: true},
		},
		{
			name: "http invalid method",
			ts:   TURNServerConfig{CredentialType: "http", CredentialURL: "https://turn.example.com/cred", Method: "DELETE"},
		},
		{
			name: "negative ttl",
			ts:   TURNServerConfig{URL: "turn:turn.example.com:3478", CredentialType: "hmac", Credential: "sec", TTLSeconds: -1},
		},
		{
			name: "unknown credential_type",
			ts:   TURNServerConfig{URL: "turn:turn.example.com:3478", CredentialType: "oauth"},
		},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.TURNServers = []TURNServerConfig{tc.ts}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %+v", tc.ts)
			}
		})
	}
}
