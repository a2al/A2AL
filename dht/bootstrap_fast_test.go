// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/a2al/a2al/transport"
)

func TestBootstrapAddrsFast_EarlyReturnSkipsDeadSeeds(t *testing.T) {
	netw := transport.NewMemNetwork()

	makeNode := func(name string) (*Node, net.Addr) {
		tr, err := netw.NewTransport(name)
		if err != nil {
			t.Fatalf("NewTransport(%s): %v", name, err)
		}
		n, err := NewNode(Config{
			Transport: tr,
			Keystore:  newMemKS(t),
		})
		if err != nil {
			t.Fatalf("NewNode(%s): %v", name, err)
		}
		n.Start()
		t.Cleanup(func() { n.Close(); tr.Close() })
		return n, tr.LocalAddr()
	}

	seed, seedAddr := makeNode("seed")
	peer2, peer2Addr := makeNode("peer2")

	// Connect peer2 -> seed so FindNode(self) on client discovers peer2 as well.
	ctxSetup, cancelSetup := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSetup()
	if err := peer2.BootstrapAddrs(ctxSetup, []net.Addr{seedAddr}); err != nil {
		t.Fatalf("peer2 bootstrap: %v", err)
	}
	if _, err := seed.PingIdentity(ctxSetup, peer2Addr); err != nil {
		t.Fatalf("seed ping peer2: %v", err)
	}

	client, _ := makeNode("client")

	// Register 5 silent blackhole transports (Send succeeds, no PONG ever returns)
	// alongside 1 live seed. BootstrapAddrs would wait out rpcMaxAttempts x
	// rpcAttemptTimeout (~10-15s) for the dead seeds; BootstrapAddrsFast must
	// return immediately once FindNode(self) finishes.
	makeBlackhole := func(name string) net.Addr {
		btr, err := netw.NewTransport(name)
		if err != nil {
			t.Fatalf("NewTransport(%s): %v", name, err)
		}
		t.Cleanup(func() { btr.Close() })
		return btr.LocalAddr()
	}
	addrs := []net.Addr{
		makeBlackhole("dead-1"),
		makeBlackhole("dead-2"),
		seedAddr,
		makeBlackhole("dead-3"),
		makeBlackhole("dead-4"),
		makeBlackhole("dead-5"),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	start := time.Now()
	if err := client.BootstrapAddrsFast(ctx, addrs); err != nil {
		t.Fatalf("BootstrapAddrsFast: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("BootstrapAddrsFast took %v (expected early return < 2.5s without waiting for dead seeds)", elapsed)
	}
	if got := client.DebugStatsData().TotalPeers; got < 2 {
		t.Fatalf("client TotalPeers = %d, want >= 2 (seed + peer2)", got)
	}
}

func TestPingIdentity_CanceledDoesNotPenalizeHealth(t *testing.T) {
	netw := transport.NewMemNetwork()
	tr, err := netw.NewTransport("caller")
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	n, err := NewNode(Config{
		Transport: tr,
		Keystore:  newMemKS(t),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	n.Start()
	t.Cleanup(func() { n.Close(); tr.Close() })

	var idBytes [32]byte
	idBytes[0] = 0xCC
	peerID := nodeIDFromBytes(idBytes[:])
	silentTr, err := netw.NewTransport("silent-peer")
	if err != nil {
		t.Fatalf("NewTransport(silent-peer): %v", err)
	}
	t.Cleanup(func() { silentTr.Close() })
	silentAddr := silentTr.LocalAddr()
	n.BindPeerAddr(peerID, silentAddr)
	n.recordSuccess(peerID, silentAddr, 5*time.Millisecond)
	if got := n.PeerHealthOf(peerID); got != PeerHealthGood {
		t.Fatalf("initial health = %v, want Good", got)
	}

	// Cancel PingIdentity multiple times (> badHealthThreshold): must NEVER penalize peer health.
	for i := 0; i < badHealthThreshold+2; i++ {
		cctx, ccancel := context.WithCancel(context.Background())
		time.AfterFunc(15*time.Millisecond, ccancel)
		_, err := n.pingIdentityForID(cctx, peerID, silentAddr)
		ccancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iter %d: err = %v, want context.Canceled", i, err)
		}
	}
	if got := n.PeerHealthOf(peerID); got != PeerHealthGood {
		t.Fatalf("health after canceled pings = %v, want Good (context.Canceled must not recordRPCFailure)", got)
	}

	// Real timeouts (context.DeadlineExceeded) must still penalize health as before.
	for i := 0; i < badHealthThreshold; i++ {
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, _ = n.pingIdentityForID(dctx, peerID, silentAddr)
		dcancel()
	}
	if got := n.PeerHealthOf(peerID); got != PeerHealthBad {
		t.Fatalf("health after deadline timeouts = %v, want Bad", got)
	}
}

func TestFindNode_CanceledDoesNotPenalizeHealth(t *testing.T) {
	netw := transport.NewMemNetwork()
	tr, err := netw.NewTransport("fn-caller")
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	n, err := NewNode(Config{
		Transport: tr,
		Keystore:  newMemKS(t),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	n.Start()
	t.Cleanup(func() { n.Close(); tr.Close() })

	silentTr, err := netw.NewTransport("fn-silent")
	if err != nil {
		t.Fatalf("NewTransport(silent): %v", err)
	}
	t.Cleanup(func() { silentTr.Close() })

	var idBytes [32]byte
	idBytes[0] = 0xDD
	peerID := nodeIDFromBytes(idBytes[:])
	n.BindPeerAddr(peerID, silentTr.LocalAddr())
	n.recordSuccess(peerID, silentTr.LocalAddr(), 5*time.Millisecond)

	for i := 0; i < badHealthThreshold+2; i++ {
		cctx, ccancel := context.WithCancel(context.Background())
		time.AfterFunc(15*time.Millisecond, ccancel)
		_, err := n.findNodeForID(cctx, peerID, silentTr.LocalAddr(), n.nid)
		ccancel()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iter %d: err = %v, want context.Canceled", i, err)
		}
	}
	if got := n.PeerHealthOf(peerID); got != PeerHealthGood {
		t.Fatalf("health after canceled FindNode = %v, want Good", got)
	}

	// Real timeouts (context.DeadlineExceeded) must still penalize health as before.
	for i := 0; i < badHealthThreshold; i++ {
		dctx, dcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, _ = n.findNodeForID(dctx, peerID, silentTr.LocalAddr(), n.nid)
		dcancel()
	}
	if got := n.PeerHealthOf(peerID); got != PeerHealthBad {
		t.Fatalf("health after deadline FindNode timeouts = %v, want Bad", got)
	}
}

func TestBootstrapAddrsFast_EnoughLiveSeedsReturnsImmediately(t *testing.T) {
	netw := transport.NewMemNetwork()
	makeNode := func(name string) (*Node, net.Addr) {
		tr, err := netw.NewTransport(name)
		if err != nil {
			t.Fatalf("NewTransport(%s): %v", name, err)
		}
		n, err := NewNode(Config{Transport: tr, Keystore: newMemKS(t)})
		if err != nil {
			t.Fatalf("NewNode(%s): %v", name, err)
		}
		n.Start()
		t.Cleanup(func() { n.Close(); tr.Close() })
		return n, tr.LocalAddr()
	}

	var addrs []net.Addr
	for i := 0; i < fastBootstrapEnoughPeers+2; i++ {
		_, a := makeNode("live-" + string(rune('a'+i)))
		addrs = append(addrs, a)
	}
	for i := 0; i < 6; i++ {
		btr, err := netw.NewTransport("bh-" + string(rune('a'+i)))
		if err != nil {
			t.Fatalf("blackhole: %v", err)
		}
		t.Cleanup(func() { btr.Close() })
		addrs = append(addrs, btr.LocalAddr())
	}

	client, _ := makeNode("fast-client")
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	start := time.Now()
	if err := client.BootstrapAddrsFast(ctx, addrs); err != nil {
		t.Fatalf("BootstrapAddrsFast: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("expected immediate return on >=%d live seeds, took %v", fastBootstrapEnoughPeers, elapsed)
	}
	if got := client.DebugStatsData().TotalPeers; got < fastBootstrapEnoughPeers {
		t.Fatalf("TotalPeers = %d, want >= %d", got, fastBootstrapEnoughPeers)
	}
}
