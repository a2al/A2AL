// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/transport"
)

type hedgeFaultTransport struct {
	inner transport.Transport

	mu          sync.Mutex
	rng         *rand.Rand
	dropRate    float64
	rttDelay    time.Duration
	blockFirstN int
	blackoutEnd time.Time

	txCount atomic.Int64
}

func newHedgeFaultTransport(inner transport.Transport, seed int64) *hedgeFaultTransport {
	return &hedgeFaultTransport{
		inner: inner,
		rng:   rand.New(rand.NewSource(seed)),
	}
}

func (f *hedgeFaultTransport) Send(to net.Addr, data []byte) error {
	f.txCount.Add(1)
	f.mu.Lock()
	if f.blockFirstN > 0 {
		f.blockFirstN--
		f.mu.Unlock()
		return nil
	}
	if !f.blackoutEnd.IsZero() && time.Now().Before(f.blackoutEnd) {
		f.mu.Unlock()
		return nil
	}
	drop := f.dropRate > 0 && f.rng.Float64() < f.dropRate
	delay := f.rttDelay
	f.mu.Unlock()
	if drop {
		return nil
	}
	cp := append([]byte(nil), data...)
	if delay > 0 {
		go func() {
			time.Sleep(delay)
			_ = f.inner.Send(to, cp)
		}()
		return nil
	}
	return f.inner.Send(to, cp)
}

func (f *hedgeFaultTransport) Receive() ([]byte, net.Addr, error) { return f.inner.Receive() }
func (f *hedgeFaultTransport) LocalAddr() net.Addr                { return f.inner.LocalAddr() }
func (f *hedgeFaultTransport) Close() error                       { return f.inner.Close() }

type hedgeMockPunchHasConn struct {
	mockPunch
	hasConn atomic.Bool
}

func (m *hedgeMockPunchHasConn) HasConn(a2al.NodeID) bool { return m.hasConn.Load() }

func TestUDPHedge_GoodLinkZeroOverhead(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("good-a")
	rawB, _ := netw.NewTransport("good-b")
	defer rawA.Close()
	defer rawB.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.rttDelay = 20 * time.Millisecond

	nodeA := newTestNode(t, ftA, nil)
	nodeB := newTestNode(t, rawB, nil)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	const trials = 10
	for i := 0; i < trials; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
		_, err := nodeA.FindNode(ctx, rawB.LocalAddr(), nodeB.NodeID())
		cancel()
		if err != nil {
			t.Fatalf("trial %d failed on healthy link: %v", i, err)
		}
	}
	if got := ftA.txCount.Load(); got != trials {
		t.Fatalf("healthy 20ms link sent %d packets for %d RPCs, want %d (zero hedge overhead)", got, trials, trials)
	}
}

func TestUDPHedge_SlowHealthyLinkSameTxID(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("slow-a")
	rawB, _ := netw.NewTransport("slow-b")
	defer rawA.Close()
	defer rawB.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.rttDelay = 900 * time.Millisecond

	nodeA := newTestNode(t, ftA, nil)
	nodeB := newTestNode(t, rawB, nil)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	const trials = 3
	for i := 0; i < trials; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
		_, err := nodeA.FindNode(ctx, rawB.LocalAddr(), nodeB.NodeID())
		cancel()
		if err != nil {
			t.Fatalf("trial %d failed on slow 900ms link (late reply should match same TxID): %v", i, err)
		}
	}
	// On a 900ms link, +550ms hedge fires once per RPC before the original reply arrives at 900ms.
	if got := ftA.txCount.Load(); got < trials*2 {
		t.Fatalf("expected +550ms hedge to fire on 900ms link, got tx=%d", got)
	}
}

func TestUDPHedge_FirstPacketDropAndBurstRecovery(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("drop-a")
	rawB, _ := netw.NewTransport("drop-b")
	defer rawA.Close()
	defer rawB.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.rttDelay = 10 * time.Millisecond

	nodeA := newTestNode(t, ftA, nil)
	nodeB := newTestNode(t, rawB, nil)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	// First-packet drop: every RPC drops its T=0 packet and must succeed via +550ms hedge.
	for i := 0; i < 5; i++ {
		ftA.mu.Lock()
		ftA.blockFirstN = 1
		ftA.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
		_, err := nodeA.FindNode(ctx, rawB.LocalAddr(), nodeB.NodeID())
		cancel()
		if err != nil {
			t.Fatalf("first-packet drop trial %d failed: %v", i, err)
		}
	}

	// 450ms burst blackout: T=0 packet lost in blackout, +550ms hedge clears it.
	for i := 0; i < 3; i++ {
		ftA.mu.Lock()
		ftA.blackoutEnd = time.Now().Add(450 * time.Millisecond)
		ftA.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
		_, err := nodeA.FindNode(ctx, rawB.LocalAddr(), nodeB.NodeID())
		cancel()
		if err != nil {
			t.Fatalf("450ms burst blackout trial %d failed: %v", i, err)
		}
	}
}

func TestUDPHedge_SeverePacketLossResilience(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("loss-a")
	rawB, _ := netw.NewTransport("loss-b")
	defer rawA.Close()
	defer rawB.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.dropRate = 0.50
	ftA.rttDelay = 10 * time.Millisecond

	nodeA := newTestNode(t, ftA, nil)
	nodeB := newTestNode(t, rawB, nil)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	const trials = 30
	okCount := 0
	for i := 0; i < trials; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
		_, err := nodeA.FindNode(ctx, rawB.LocalAddr(), nodeB.NodeID())
		cancel()
		if err == nil {
			okCount++
		}
	}
	// Baseline without hedging was 11/30 (36.7%) at seed=42. With 4 attempts (0/+550/+1050/+1550ms)
	// expected success is ~93.75%; require >= 24/30 (80%).
	if okCount < 24 {
		t.Fatalf("50%% loss resilience regression: ok=%d/%d (want >= 24/30)", okCount, trials)
	}
}

func TestUDPHedge_DeadSeedBootstrapCappedAtSix(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("dead-boot-a")
	rawDead, _ := netw.NewTransport("dead-boot-seed")
	defer rawA.Close()
	defer rawDead.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.dropRate = 1.0

	nodeA := newTestNode(t, ftA, nil)
	nodeA.Start()
	defer nodeA.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_ = nodeA.BootstrapAddrs(ctx, []net.Addr{rawDead.LocalAddr()})
	cancel()

	tx := ftA.txCount.Load()
	if tx > 6 {
		t.Fatalf("15s dead-seed BootstrapAddrs sent %d packets, want <= 6 (4 on attempt 0 + 1 + 1)", tx)
	}
	if tx < 4 {
		t.Fatalf("15s dead-seed BootstrapAddrs sent only %d packets, expected attempt 0 hedging (>= 4)", tx)
	}
}

func TestUDPHedge_ModeBQUICNeverHedges(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("quic-no-hedge-a")
	defer rawA.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	mock := &hedgeMockPunchHasConn{mockPunch: mockPunch{sendOK: true}}
	mock.hasConn.Store(true)

	nodeA := newTestNode(t, ftA, mock)
	nodeA.SetLearnedPathFirst(true)
	nodeA.Start()
	defer nodeA.Close()

	var peerID a2al.NodeID
	peerID[0] = 0x77
	ctx, cancel := context.WithTimeout(context.Background(), 1800*time.Millisecond)
	_, _ = nodeA.findNodeForID(ctx, peerID, nil, peerID)
	cancel()

	if quicCalls := atomic.LoadInt32(&mock.sendCalls); quicCalls != 1 {
		t.Fatalf("Mode B QUIC sendCalls = %d, want 1 (never hedge on QUIC)", quicCalls)
	}
	if udpTx := ftA.txCount.Load(); udpTx != 0 {
		t.Fatalf("Mode B QUIC triggered %d UDP packets, want 0", udpTx)
	}
}

func TestUDPHedge_IdempotentStoreDuplicate(t *testing.T) {
	t.Parallel()
	netw := transport.NewMemNetwork()
	rawA, _ := netw.NewTransport("store-dup-a")
	rawB, _ := netw.NewTransport("store-dup-b")
	defer rawA.Close()
	defer rawB.Close()

	ftA := newHedgeFaultTransport(rawA, 42)
	ftA.rttDelay = 700 * time.Millisecond

	nodeA := newTestNode(t, ftA, nil)
	nodeB := newTestNode(t, rawB, nil)
	nodeA.Start()
	nodeB.Start()
	defer nodeA.Close()
	defer nodeB.Close()

	ks := newMemKS(t)
	key := a2al.NodeIDFromAddress(ks.addr)
	now := uint64(time.Now().Unix())
	rec, err := protocol.SignEndpointRecord(ks.priv, ks.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://198.51.100.10:4121"},
		NatType:   protocol.NATFullCone,
		Signal:    "wss://signal.example.com",
	}, 7, now, 3600)
	if err != nil {
		t.Fatalf("SignEndpointRecord: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), queryPeerTimeout)
	stored, _, _, _, err := nodeA.StoreAt(ctx, rawB.LocalAddr(), key, rec)
	cancel()
	if err != nil || !stored {
		t.Fatalf("StoreAt with duplicate hedge delivery failed: stored=%v err=%v", stored, err)
	}
	// Let the hedged duplicate arrive and verify storage stays clean with 1 record.
	time.Sleep(800 * time.Millisecond)
	recs := nodeB.LocalStoreGet(key, protocol.RecTypeEndpoint)
	if len(recs) != 1 || recs[0].Seq != 7 {
		t.Fatalf("peer stored %d records (want 1 with seq=7)", len(recs))
	}
	if tx := ftA.txCount.Load(); tx < 2 {
		t.Fatalf("expected hedge duplicate STORE to be sent on 700ms link, got tx=%d", tx)
	}
}
