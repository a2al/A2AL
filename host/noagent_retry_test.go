// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
)

func newMockNoAgentHub(t *testing.T, hits *atomic.Int64, delay time.Duration, onAccept func()) (string, func()) {
	t.Helper()
	noAgentBytes, err := signaling.EncodeFrame(signaling.Frame{T: "noagent"})
	if err != nil {
		t.Fatalf("encode noagent frame: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols: []string{signaling.SubprotocolICE},
		})
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "")
		hits.Add(1)
		if onAccept != nil {
			onAccept()
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		_ = ws.Write(r.Context(), websocket.MessageBinary, noAgentBytes)
	}))
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	return wsURL, srv.Close
}

// TestConnectViaICESignal_SkipNoAgentRetry_ParallelHubs verifies Layer 1C:
//   - Foreground default (SkipNoAgentRetry=false) preserves noAgentRetries=2
//     (3 total attempts per hub across all hubs in parallel).
//   - Background opt-in (SkipNoAgentRetry=true) performs 0 in-place noagent
//     retries (1 attempt per hub) while preserving multi-hub parallel racing.
func TestConnectViaICESignal_SkipNoAgentRetry_ParallelHubs(t *testing.T) {
	origDelay := noAgentRetryDelay
	noAgentRetryDelay = 15 * time.Millisecond
	t.Cleanup(func() { noAgentRetryDelay = origDelay })

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	localKS := newMemKS(t)
	remoteKS := newMemKS(t)
	h := newHost(t, localKS)

	var hits1, hits2 atomic.Int64
	url1, close1 := newMockNoAgentHub(t, &hits1, 0, nil)
	defer close1()
	url2, close2 := newMockNoAgentHub(t, &hits2, 0, nil)
	defer close2()

	er := &protocol.EndpointRecord{
		Address: remoteKS.addr,
		Signals: []string{url1, url2},
	}

	// 1. Default foreground dial (SkipNoAgentRetry=false): 3 attempts per hub.
	_, _, err := h.connectViaICESignal(ctx, tls.Certificate{}, localKS.addr, remoteKS.addr, er, DialOptions{DisableRelay: true}, "")
	if !errors.Is(err, ErrNoAgent) {
		t.Fatalf("foreground dial err = %v, want wrapping ErrNoAgent", err)
	}
	wantFG := int64(noAgentRetries + 1)
	if hits1.Load() != wantFG || hits2.Load() != wantFG {
		t.Fatalf("foreground hub hits = (%d, %d), want (%d, %d)", hits1.Load(), hits2.Load(), wantFG, wantFG)
	}

	// 2. Background opt-in (SkipNoAgentRetry=true): 1 attempt per hub, still racing in parallel.
	hits1.Store(0)
	hits2.Store(0)
	hub1Done := make(chan struct{})
	hub2ConnectedBeforeHub1Done := atomic.Bool{}

	noAgentBytes, err := signaling.EncodeFrame(signaling.Frame{T: "noagent"})
	if err != nil {
		t.Fatalf("encode noagent frame: %v", err)
	}
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols: []string{signaling.SubprotocolICE},
		})
		if err != nil {
			return
		}
		defer ws.Close(websocket.StatusNormalClosure, "")
		hits1.Add(1)
		time.Sleep(150 * time.Millisecond)
		_ = ws.Write(r.Context(), websocket.MessageBinary, noAgentBytes)
		select {
		case <-hub1Done:
		default:
			close(hub1Done)
		}
	}))
	defer slowSrv.Close()
	slowURL1 := "ws" + strings.TrimPrefix(slowSrv.URL, "http")

	fastURL2, closeFast2 := newMockNoAgentHub(t, &hits2, 0, func() {
		select {
		case <-hub1Done:
		default:
			hub2ConnectedBeforeHub1Done.Store(true)
		}
	})
	defer closeFast2()

	erParallel := &protocol.EndpointRecord{
		Address: remoteKS.addr,
		Signals: []string{slowURL1, fastURL2},
	}
	_, _, err = h.connectViaICESignal(ctx, tls.Certificate{}, localKS.addr, remoteKS.addr, erParallel, DialOptions{
		DisableRelay:     true,
		SkipNoAgentRetry: true,
	}, "")
	if !errors.Is(err, ErrNoAgent) {
		t.Fatalf("background dial err = %v, want wrapping ErrNoAgent", err)
	}
	if hits1.Load() != 1 || hits2.Load() != 1 {
		t.Fatalf("background SkipNoAgentRetry hub hits = (%d, %d), want (1, 1)", hits1.Load(), hits2.Load())
	}
	if !hub2ConnectedBeforeHub1Done.Load() {
		t.Fatal("multi-hub parallel racing broken: hub2 did not connect concurrently with slow hub1")
	}
}
