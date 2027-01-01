// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client talks to a2ald REST API (JSON only).
type Client struct {
	Base   string
	Token  string
	HTTP   *http.Client
	Pretty bool // indent JSON for --json
}

func newClient(base, token string, pretty bool) *Client {
	base = strings.TrimSpace(base)
	if base == "" {
		base = "http://127.0.0.1:2121"
	} else if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	base = strings.TrimRight(base, "/")
	return &Client{
		Base:   base,
		Token:  token,
		Pretty: pretty,
		HTTP:   &http.Client{Timeout: 120 * time.Second},
	}
}

func (c *Client) authHeader(req *http.Request) {
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

// DoRequest performs HTTP; if out != nil, decodes JSON on 2xx.
func (c *Client) DoRequest(method, path string, body any, out any) (status int, bodyText string, err error) {
	var rdr io.Reader
	jsonBody := method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, "", err
		}
		rdr = bytes.NewReader(b)
	} else if jsonBody {
		rdr = bytes.NewReader([]byte("{}"))
	}
	req, err := http.NewRequest(method, c.Base+path, rdr)
	if err != nil {
		return 0, "", err
	}
	c.authHeader(req)
	if jsonBody {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("cannot reach a2ald at %s: %w (hint: start a2ald --no-open-browser or pass --api http://host:port)", c.Base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	bodyText = string(raw)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, bodyText, &httpStatusError{code: resp.StatusCode, body: bodyText}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, bodyText, fmt.Errorf("decode json: %w", err)
		}
	}
	return resp.StatusCode, bodyText, nil
}

// PostStream uploads body as raw octets and decodes the JSON reply.
//
// It bypasses the shared client's request timeout: that timeout covers the
// whole exchange, which is right for control-plane calls but would abort a
// large object partway through. Transfer progress is bounded by the connection
// itself, not by a clock started before the first byte.
func (c *Client) PostStream(path string, body io.Reader, out any) error {
	req, err := http.NewRequest(http.MethodPost, c.Base+path, body)
	if err != nil {
		return err
	}
	c.authHeader(req)
	req.Header.Set("Content-Type", "application/octet-stream")

	streamer := &http.Client{Transport: c.HTTP.Transport}
	resp, err := streamer.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach a2ald at %s: %w (hint: start a2ald --no-open-browser or pass --api http://host:port)", c.Base, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{code: resp.StatusCode, body: string(raw)}
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode json: %w", err)
		}
	}
	return nil
}

type httpStatusError struct {
	code int
	body string
}

func (e *httpStatusError) Error() string {
	msg := extractAPIError(e.body)
	base := fmt.Sprintf("http %d", e.code)
	if msg != "" {
		base = fmt.Sprintf("http %d: %s", e.code, msg)
	}
	if hint := cliErrorHint(e.code, msg); hint != "" {
		return base + "\nhint: " + hint
	}
	return base
}

func cliErrorHint(code int, msg string) string {
	low := strings.ToLower(strings.TrimSpace(msg))
	switch {
	case code == http.StatusUnauthorized:
		return "daemon requires an API token — pass --token <tok> or set A2AL_TOKEN"
	case code == http.StatusPaymentRequired && low == "relay_quota_exceeded":
		return "configured TURN relay quota is exhausted (direct paths are unaffected) — do not tight-loop; switch relay or use a note / Offline Delegation"
	case code == http.StatusPreconditionFailed && low == "relay_required":
		return "direct paths failed while relay was disabled — retry without disable_relay/direct_only or use a note / Offline Delegation"
	case code == http.StatusServiceUnavailable && low == "no inbound":
		return "peer is reachable on A2AL, but has no HTTP service_tcp bound — chat, notes, and rooms still work"
	case code == http.StatusBadGateway && low == "inbound unreachable":
		return "peer is reachable and bound an inbound target, but its local HTTP backend refused or timed out"
	case code == http.StatusForbidden && (low == "forbidden" || low == "access denied"):
		return "rejected by peer ACL or not an active chat/room member — do not retry blindly"
	case strings.Contains(low, "host header not allowed"):
		return "reach the daemon as http://127.0.0.1:2121 through a local forwarder"
	}
	return ""
}

func extractAPIError(body string) string {
	var m struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(body), &m) == nil && m.Error != "" {
		return m.Error
	}
	return strings.TrimSpace(body)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "a2al: %v\n", err)
	os.Exit(1)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "a2al: "+format+"\n", args...)
	os.Exit(1)
}
