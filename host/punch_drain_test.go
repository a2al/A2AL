// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al/internal/nodeks"
	"github.com/a2al/a2al/protocol"
)

func newPunchDrainHost(t *testing.T) *Host {
	t.Helper()
	ks, err := nodeks.LoadOrGenerate(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatalf("LoadOrGenerate: %v", err)
	}
	h, err := New(Config{
		KeyStore:    ks,
		ListenAddr:  "127.0.0.1:0",
		DisableUPnP: true,
	})
	if err != nil {
		t.Fatalf("host.New: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// TestAcceptDrain_DeliversPunchExpectAndRejectsUnsolicited verifies the exact
// 8-line QuickSession Accept drain contract:
//  1. When registerPunchExpect is active for remote, h.Accept routes the
//     incoming QUIC connection into punchCh (preserving outbound DCUtR punch).
//  2. When no punchExpect matches, h.Accept returns the AgentConn so the drain
//     loop immediately closes it without serving any inbound handler.
func TestAcceptDrain_DeliversPunchExpectAndRejectsUnsolicited(t *testing.T) {
	qs := newPunchDrainHost(t)
	peer := newPunchDrainHost(t)

	drainCtx, drainCancel := context.WithCancel(context.Background())
	defer drainCancel()

	rejected := make(chan struct{}, 2)
	go func() {
		for {
			ac, err := qs.Accept(drainCtx)
			if err != nil {
				return
			}
			_ = ac.CloseWithError(0, "quick-session")
			select {
			case rejected <- struct{}{}:
			default:
			}
		}
	}()

	qsER := &protocol.EndpointRecord{
		Address:   qs.Address(),
		Endpoints: []string{"quic://" + qs.QUICLocalAddr().String()},
		NatType:   protocol.NATFullCone,
	}

	// 1. Registered punchExpect must receive the reverse QUIC connection cleanly.
	// ConnectFromRecordFor waits for the a2r2 control stream after QUIC handshake,
	// so dial concurrently and assert punchCh receives the raw QUIC connection
	// routed by h.Accept -> h.deliverPunchExpect.
	punchCh := make(chan quic.Connection, 1)
	unreg := qs.registerPunchExpect(peer.Address(), punchCh)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		c, _, _ := peer.ConnectFromRecordFor(ctx, peer.Address(), qs.Address(), qsER, DialOptions{DisableRelay: true})
		if c != nil {
			_ = c.CloseWithError(0, "test done")
		}
	}()
	select {
	case got := <-punchCh:
		if got == nil {
			unreg()
			t.Fatal("punchCh received nil connection")
		}
		_ = got.CloseWithError(0, "test done")
		cancel()
	case <-time.After(3 * time.Second):
		unreg()
		t.Fatal("timed out waiting for Accept drain to deliver punchExpect connection")
	}
	unreg()

	// 2. Unmatched inbound connection must be rejected by the drain loop.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	go func() {
		c, _, _ := peer.ConnectFromRecordFor(ctx2, peer.Address(), qs.Address(), qsER, DialOptions{DisableRelay: true})
		if c != nil {
			_ = c.CloseWithError(0, "cleanup")
		}
	}()
	select {
	case <-rejected:
		cancel2()
	case <-time.After(3 * time.Second):
		t.Fatal("expected Accept drain loop to reject unsolicited inbound connection")
	}
}
