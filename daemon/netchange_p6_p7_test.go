// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/protocol"
)

func TestTriggerNetworkChange_CoalescesAndResetsFingerprint(t *testing.T) {
	var cascades atomic.Int32
	fired := make(chan struct{}, 4)

	d := &Daemon{
		netStableFP:         "old-stable-fp",
		netPendingFP:        "old-pending-fp",
		netPendingAt:        time.Now(),
		netExternalTrigger:  make(chan struct{}, 1),
		netExternalCoalesce: 80 * time.Millisecond,
		testGuardCascadeFn: func(context.Context) {
			cascades.Add(1)
			fired <- struct{}{}
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.runNetworkMonitor(ctx)
	}()

	// Simulate rapid OS callback burst (onLost → onAvailable → onLinkPropertiesChanged).
	for i := 0; i < 4; i++ {
		d.TriggerNetworkChange()
		time.Sleep(20 * time.Millisecond)
	}

	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for coalesced cascade")
	}

	// Ensure no duplicate cascade fires after the single coalesced window.
	time.Sleep(150 * time.Millisecond)
	if got := cascades.Load(); got != 1 {
		t.Fatalf("cascades=%d, want 1", got)
	}

	d.netMu.Lock()
	stable := d.netStableFP
	pending := d.netPendingFP
	flaps := len(d.netChangeTimes)
	d.netMu.Unlock()

	if stable != "" || pending != "" {
		t.Fatalf("expected fingerprint baseline reset, got stable=%q pending=%q", stable, pending)
	}
	if flaps != 0 {
		t.Fatalf("authoritative OS trigger must not increment flap counter, got %d", flaps)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runNetworkMonitor did not exit on cancel")
	}
}

func TestTriggerNetworkChange_OfflineSuspectBehindDebounce(t *testing.T) {
	t.Run("transient handover gap absorbed without OfflineSuspect", func(t *testing.T) {
		var online atomic.Bool // false during initial handover gap
		var suspectCalls atomic.Int32
		fired := make(chan struct{}, 2)

		d := &Daemon{
			netExternalTrigger:  make(chan struct{}, 1),
			netExternalCoalesce: 80 * time.Millisecond,
			netOutboundIPFn: func() (net.IP, net.IP) {
				if !online.Load() {
					return nil, nil
				}
				return net.ParseIP("10.0.0.2"), net.ParseIP("2408:8409::1")
			},
			testSetOfflineSuspectFn: func(v bool) {
				if v {
					suspectCalls.Add(1)
				}
			},
			testGuardCascadeFn: func(context.Context) {
				fired <- struct{}{}
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.runNetworkMonitor(ctx)
		}()

		// First callback arrives during transient no-route gap (e.g. 62ms wlan0 -> ||).
		d.TriggerNetworkChange()
		time.Sleep(25 * time.Millisecond)
		// Second callback arrives once new interface (5G) is up.
		online.Store(true)
		d.TriggerNetworkChange()

		select {
		case <-fired:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for coalesced cascade")
		}

		if got := suspectCalls.Load(); got != 0 {
			t.Fatalf("transient handover gap must not set OfflineSuspect, got %d calls", got)
		}

		cancel()
		<-done
	})

	t.Run("persistent outage sets OfflineSuspect after debounce expiry", func(t *testing.T) {
		var suspectCalls atomic.Int32
		fired := make(chan struct{}, 2)

		d := &Daemon{
			netExternalTrigger:  make(chan struct{}, 1),
			netExternalCoalesce: 60 * time.Millisecond,
			netOutboundIPFn:     func() (net.IP, net.IP) { return nil, nil },
			testSetOfflineSuspectFn: func(v bool) {
				if v {
					suspectCalls.Add(1)
				}
			},
			testGuardCascadeFn: func(context.Context) {
				fired <- struct{}{}
			},
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.runNetworkMonitor(ctx)
		}()

		d.TriggerNetworkChange()
		// Must not be set synchronously at 0ms before debounce expires.
		if got := suspectCalls.Load(); got != 0 {
			t.Fatalf("OfflineSuspect set prematurely at 0ms: %d calls", got)
		}

		select {
		case <-fired:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for coalesced cascade")
		}

		if got := suspectCalls.Load(); got != 1 {
			t.Fatalf("persistent outage must set OfflineSuspect once after coalesce, got %d", got)
		}

		cancel()
		<-done
	})
}

func TestExecResolve_IncludesSignalFields(t *testing.T) {
	seedEndpoint := func(t *testing.T, d *Daemon, ep protocol.EndpointPayload) a2al.Address {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		aid, err := crypto.AddressFromPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		sr, err := protocol.SignEndpointRecord(priv, aid, ep, 12, uint64(now.Unix()), 3600)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.h.Node().LocalStorePut(a2al.NodeIDFromAddress(aid), sr); err != nil {
			t.Fatal(err)
		}
		return aid
	}

	d := newTestDaemon(t)

	t.Run("signal and signals present", func(t *testing.T) {
		target := seedEndpoint(t, d, protocol.EndpointPayload{
			Endpoints: []string{"quic://1.2.3.4:4121"},
			Signal:    "ws://sig1.example:4121",
			Signals:   []string{"ws://sig1.example:4121", "ws://sig2.example:4121"},
			Turns:     []string{"turn:legacy.example:3478"},
			NatType:   protocol.NATRestricted,
		})
		got, err := d.execResolve(context.Background(), target.String())
		if err != nil {
			t.Fatal(err)
		}
		if got["signal"] != "ws://sig1.example:4121" {
			t.Fatalf("signal=%v", got["signal"])
		}
		sigs, ok := got["signals"].([]string)
		if !ok || !slices.Equal(sigs, []string{"ws://sig1.example:4121", "ws://sig2.example:4121"}) {
			t.Fatalf("signals=%v", got["signals"])
		}
		if _, hasTurns := got["turns"]; hasTurns {
			t.Fatalf("deprecated turns field must not be exposed: %v", got["turns"])
		}
	})

	t.Run("legacy signal only", func(t *testing.T) {
		target := seedEndpoint(t, d, protocol.EndpointPayload{
			Endpoints: []string{"quic://1.2.3.4:4121"},
			Signal:    "ws://legacy.example:4121",
		})
		got, err := d.execResolve(context.Background(), target.String())
		if err != nil {
			t.Fatal(err)
		}
		if got["signal"] != "ws://legacy.example:4121" {
			t.Fatalf("signal=%v", got["signal"])
		}
		if _, has := got["signals"]; has {
			t.Fatalf("empty signals must be omitted, got %v", got["signals"])
		}
	})

	t.Run("no signal omits both", func(t *testing.T) {
		target := seedEndpoint(t, d, protocol.EndpointPayload{
			Endpoints: []string{"quic://1.2.3.4:4121"},
		})
		got, err := d.execResolve(context.Background(), target.String())
		if err != nil {
			t.Fatal(err)
		}
		if _, has := got["signal"]; has {
			t.Fatalf("empty signal must be omitted, got %v", got["signal"])
		}
		if _, has := got["signals"]; has {
			t.Fatalf("empty signals must be omitted, got %v", got["signals"])
		}
	})
}
