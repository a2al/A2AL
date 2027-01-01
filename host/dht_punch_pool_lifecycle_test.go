// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"bytes"
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/internal/nodeks"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
)

func newModeBTestHost(t *testing.T, signalURL string) *Host {
	t.Helper()
	ks, err := nodeks.LoadOrGenerate(filepath.Join(t.TempDir(), "node.key"))
	if err != nil {
		t.Fatalf("LoadOrGenerate: %v", err)
	}
	h, err := New(Config{
		KeyStore:         ks,
		ListenAddr:       "127.0.0.1:0",
		DisableUPnP:      true,
		MinObservedPeers: 1,
		FallbackHost:     "127.0.0.1",
		ICESignalURLs:    []string{signalURL},
	})
	if err != nil {
		t.Fatalf("host.New: %v", err)
	}
	if h.sense != nil && h.QUICLocalAddr() != nil {
		h.sense.Record(a2al.NodeID{1}, dht.ObservedAddr(h.QUICLocalAddr()))
	}
	return h
}

func startModeBAcceptLoop(ctx context.Context, h *Host) {
	go func() {
		for {
			ac, err := h.Accept(ctx)
			if err != nil {
				return
			}
			go func(c *AgentConn) {
				allowDHT := c.Local == h.Address() && c.Remote != (a2al.Address{})
				csCtx, csCancel := context.WithTimeout(ctx, 5*time.Second)
				_, rawDHT, rerr := h.ResolveInboundAgentOrDHT(csCtx, c.Connection, allowDHT)
				csCancel()
				if rerr == nil && len(rawDHT) > 0 {
					if dec, verr := protocol.VerifyAndDecode(rawDHT); verr == nil && dec.SenderAddr == c.Remote {
						if h.AdoptInboundDHTConn(c.Remote, c.Connection) {
							h.Node().InjectReceived(rawDHT, c.Connection.RemoteAddr())
							return
						}
					}
					_ = c.CloseWithError(1, "invalid stream 0")
					return
				}
				<-ctx.Done()
				_ = c.CloseWithError(0, "test done")
			}(ac)
		}
	}()
}

func startModeBIncomingListener(t *testing.T, ctx context.Context, h *Host, signalBase string) {
	t.Helper()
	sigURL := strings.TrimRight(signalBase, "/") + "/signal"
	if strings.HasPrefix(sigURL, "http://") {
		sigURL = "ws://" + strings.TrimPrefix(sigURL, "http://")
	} else if strings.HasPrefix(sigURL, "https://") {
		sigURL = "wss://" + strings.TrimPrefix(sigURL, "https://")
	}
	conn, _, err := websocket.Dial(ctx, sigURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial(%s): %v", sigURL, err)
	}
	regBytes, err := signaling.EncodeFrame(signaling.Frame{T: "reg", AID: h.Address().String()})
	if err != nil {
		_ = conn.CloseNow()
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageBinary, regBytes); err != nil {
		_ = conn.CloseNow()
		t.Fatal(err)
	}
	go func() {
		defer conn.CloseNow()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			fr, err := signaling.DecodeFrame(data)
			if err != nil || fr.T != "incoming" || fr.Caller == "" || fr.Target == "" {
				continue
			}
			callerAddr, err := a2al.ParseAddress(fr.Caller)
			if err != nil {
				continue
			}
			room := signaling.RoomID(h.Address().String(), callerAddr.String())
			callerNID := a2al.NodeIDFromAddress(callerAddr)
			go h.punchPool.HandleIncomingPunch(ctx, callerNID, callerAddr, signalBase, room)
		}
	}()
}

func dialRawModeBPair(t *testing.T, ctx context.Context, a, b *Host) (quic.Connection, quic.Connection) {
	t.Helper()
	accepted := make(chan quic.Connection, 1)
	go func() {
		qc, err := b.qListen.Accept(ctx)
		if err == nil {
			accepted <- qc
		}
	}()
	nodeCert, err := a.defaultAgentCert()
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := quicClientTLSWithCert(nodeCert, b.Address())
	if err != nil {
		t.Fatal(err)
	}
	cA, err := a.quicTr.Dial(ctx, b.QUICLocalAddr(), cliTLS, modeBQUICConfig())
	if err != nil {
		t.Fatalf("dial raw Mode B: %v", err)
	}
	select {
	case cB := <-accepted:
		return cA, cB
	case <-time.After(3 * time.Second):
		t.Fatal("timed out accepting raw Mode B conn")
		return nil, nil
	}
}

func assertModeBBidiSingleConn(t *testing.T, a, b *Host) {
	t.Helper()
	bNID := a2al.NodeIDFromAddress(b.Address())
	aNID := a2al.NodeIDFromAddress(a.Address())

	a.punchPool.mu.Lock()
	mbA := a.punchPool.pool[bNID]
	a.punchPool.mu.Unlock()
	b.punchPool.mu.Lock()
	mbB := b.punchPool.pool[aNID]
	b.punchPool.mu.Unlock()

	if mbA == nil || mbB == nil {
		t.Fatalf("missing active Mode B conn: mbA=%v mbB=%v", mbA != nil, mbB != nil)
	}
	ekmA, okA := modeBConnTieKey(mbA.qc)
	ekmB, okB := modeBConnTieKey(mbB.qc)
	if !okA || !okB || !bytes.Equal(ekmA, ekmB) {
		t.Fatalf("endpoints diverged on different Mode B conns: ekmA=%x ekmB=%x", ekmA, ekmB)
	}

	// Bind a dead UDP address so FindNode can ONLY succeed over the shared Mode B QUIC conn.
	deadUDP := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	a.Node().SetLearnedPathFirst(true)
	b.Node().SetLearnedPathFirst(true)
	a.Node().BindPeerAddr(bNID, deadUDP)
	b.Node().BindPeerAddr(aNID, deadUDP)

	ctxAB, cancelAB := context.WithTimeout(context.Background(), 2*time.Second)
	_, errAB := a.Node().FindNode(ctxAB, deadUDP, bNID)
	cancelAB()
	if errAB != nil {
		t.Fatalf("A->B DHT FindNode over Mode B failed: %v", errAB)
	}

	ctxBA, cancelBA := context.WithTimeout(context.Background(), 2*time.Second)
	_, errBA := b.Node().FindNode(ctxBA, deadUDP, aNID)
	cancelBA()
	if errBA != nil {
		t.Fatalf("B->A DHT FindNode over Mode B failed: %v", errBA)
	}
}

// TestModeB_SymmetricDCUtR_NoMutualKillAndBidiReuse verifies that real symmetric
// DCUtR Mode B punches (without any post-win punchExpect linger):
//   - Never mutual-kill and converge via EKM + Stream 0 cryptographic adoption
//     onto the exact same single QUIC connection with bidirectional DHT reuse.
//   - Never hijack an immediate post-punch Mode A (a2r2) connection between the
//     exact same nodeAddr pair (B -> A).
func TestModeB_SymmetricDCUtR_NoMutualKillAndBidiReuse(t *testing.T) {
	hub, err := signaling.ListenHub("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	sigURL := "ws://" + hub.Addr().String()

	const rounds = 10
	for r := 0; r < rounds; r++ {
		ctx, cancel := context.WithCancel(context.Background())
		hA := newModeBTestHost(t, sigURL)
		hB := newModeBTestHost(t, sigURL)
		startModeBAcceptLoop(ctx, hA)
		startModeBAcceptLoop(ctx, hB)
		startModeBIncomingListener(t, ctx, hA, sigURL)
		startModeBIncomingListener(t, ctx, hB, sigURL)
		time.Sleep(60 * time.Millisecond)

		erB := &protocol.EndpointRecord{Address: hB.Address(), Signal: sigURL, Signals: []string{sigURL}}
		aNID := a2al.NodeIDFromAddress(hA.Address())
		bNID := a2al.NodeIDFromAddress(hB.Address())

		hA.punchPool.Punch(bNID, erB, 1)

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if hA.punchPool.HasConn(bNID) && hB.punchPool.HasConn(aNID) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !hA.punchPool.HasConn(bNID) || !hB.punchPool.HasConn(aNID) {
			cancel()
			_ = hA.Close()
			_ = hB.Close()
			t.Fatalf("round %d: missing Mode B conn after punch (A=%v B=%v)",
				r, hA.punchPool.HasConn(bNID), hB.punchPool.HasConn(aNID))
		}

		// Cross-plane guard: IMMEDIATELY after Mode B punch wins (no linger!),
		// a Mode A a2r2 connection B -> A on nodeAddr must succeed promptly
		// without being hijacked into DHTpunchPool.
		modeACtx, modeACancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		modeAConn, modeAErr := hB.Connect(modeACtx, hA.Address(), hA.QUICLocalAddr())
		modeACancel()
		if modeAErr != nil {
			cancel()
			_ = hA.Close()
			_ = hB.Close()
			t.Fatalf("round %d: immediate post-punch Mode A a2r2 B->A was hijacked/failed: %v", r, modeAErr)
		}
		_ = modeAConn.CloseWithError(0, "mode-a done")

		// Wait briefly for exchangeAfterPunch + Stream 0 adoption + EKM tie-break to converge.
		convDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(convDeadline) {
			hA.punchPool.mu.Lock()
			mbA := hA.punchPool.pool[bNID]
			hA.punchPool.mu.Unlock()
			hB.punchPool.mu.Lock()
			mbB := hB.punchPool.pool[aNID]
			hB.punchPool.mu.Unlock()
			if mbA != nil && mbB != nil {
				ekmA, okA := modeBConnTieKey(mbA.qc)
				ekmB, okB := modeBConnTieKey(mbB.qc)
				if okA && okB && bytes.Equal(ekmA, ekmB) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		assertModeBBidiSingleConn(t, hA, hB)

		cancel()
		t0 := time.Now()
		_ = hA.Close()
		_ = hB.Close()
		if dur := time.Since(t0); dur > 500*time.Millisecond {
			t.Fatalf("round %d: Host.Close took %v, want < 500ms", r, dur)
		}
	}
}

// TestModeB_OutOfOrderEKM_DrainExpiry_CapAndHostClose verifies:
//   - Out-of-order concurrent addConn converges on the same EKM winner on both sides.
//   - Losing connection stays readable briefly, then closes cleanly within modeBDrainGrace.
//   - Draining per-peer cap (modeBMaxDrainPerPeer = 3) immediately closes overflow conns.
//   - Host.Close() closes active + draining Mode B conns in < 500ms.
func TestModeB_OutOfOrderEKM_DrainExpiry_CapAndHostClose(t *testing.T) {
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sigURL := relay.BaseURL()

	hA := newModeBTestHost(t, sigURL)
	hB := newModeBTestHost(t, sigURL)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	c1A, c1B := dialRawModeBPair(t, ctx, hA, hB)
	c2A, c2B := dialRawModeBPair(t, ctx, hA, hB)

	aNID := a2al.NodeIDFromAddress(hA.Address())
	bNID := a2al.NodeIDFromAddress(hB.Address())

	// Install in opposite order on A and B.
	hA.punchPool.addConn(bNID, c1A)
	hA.punchPool.addConn(bNID, c2A)
	hB.punchPool.addConn(aNID, c2B)
	hB.punchPool.addConn(aNID, c1B)

	// Immediately after tie-break: same active conn + bidirectional reuse works.
	assertModeBBidiSingleConn(t, hA, hB)

	// After modeBDrainGrace + margin: losing connection must be closed on both sides (0 zombies).
	time.Sleep(modeBDrainGrace + 1200*time.Millisecond)
	aliveA := 0
	if c1A.Context().Err() == nil {
		aliveA++
	}
	if c2A.Context().Err() == nil {
		aliveA++
	}
	aliveB := 0
	if c1B.Context().Err() == nil {
		aliveB++
	}
	if c2B.Context().Err() == nil {
		aliveB++
	}
	if aliveA != 1 || aliveB != 1 {
		t.Fatalf("expected exactly 1 surviving conn per side after drain grace, got aliveA=%d aliveB=%d", aliveA, aliveB)
	}
	assertModeBBidiSingleConn(t, hA, hB)

	// Drain cap check: install 4 additional losing/competing conns so draining exceeds cap (3).
	var extraA []quic.Connection
	for i := 0; i < modeBMaxDrainPerPeer+2; i++ {
		eA, eB := dialRawModeBPair(t, ctx, hA, hB)
		extraA = append(extraA, eA)
		hA.punchPool.addConn(bNID, eA)
		hB.punchPool.addConn(aNID, eB)
	}
	hA.punchPool.mu.Lock()
	drainLen := len(hA.punchPool.draining[bNID])
	hA.punchPool.mu.Unlock()
	if drainLen > modeBMaxDrainPerPeer {
		t.Fatalf("draining len=%d exceeds cap %d", drainLen, modeBMaxDrainPerPeer)
	}
	closedOverflow := 0
	for _, c := range extraA {
		if c.Context().Err() != nil {
			closedOverflow++
		}
	}
	if closedOverflow == 0 && c1A.Context().Err() == nil && c2A.Context().Err() == nil {
		t.Fatalf("expected overflow conns beyond drain cap to be closed immediately")
	}

	// Host.Close() with active + draining Mode B conns must complete in < 500ms.
	t0 := time.Now()
	_ = hA.Close()
	closeA := time.Since(t0)
	t1 := time.Now()
	_ = hB.Close()
	closeB := time.Since(t1)
	if closeA > 500*time.Millisecond || closeB > 500*time.Millisecond {
		t.Fatalf("Host.Close stalled: closeA=%v closeB=%v (want < 500ms)", closeA, closeB)
	}
}

// TestModeB_DrainingPromotionOnPeerClose verifies New<->Old interoperability:
// if an older peer closes our EKM winner while our secondary connection is still
// alive in draining, DHTpunchPool immediately promotes the alive draining conn.
func TestModeB_DrainingPromotionOnPeerClose(t *testing.T) {
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sigURL := relay.BaseURL()

	hA := newModeBTestHost(t, sigURL)
	hB := newModeBTestHost(t, sigURL)
	defer hA.Close()
	defer hB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	c1A, c1B := dialRawModeBPair(t, ctx, hA, hB)
	c2A, c2B := dialRawModeBPair(t, ctx, hA, hB)

	bNID := a2al.NodeIDFromAddress(hB.Address())
	hA.punchPool.addConn(bNID, c1A)
	hA.punchPool.addConn(bNID, c2A)

	// Simulate an old peer B closing whichever connection A chose as active.
	hA.punchPool.mu.Lock()
	activeA := hA.punchPool.pool[bNID].qc
	hA.punchPool.mu.Unlock()
	if activeA == c1A {
		_ = c1B.CloseWithError(0, "old peer dropLoserQUIC")
	} else {
		_ = c2B.CloseWithError(0, "old peer dropLoserQUIC")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		hA.punchPool.mu.Lock()
		cur := hA.punchPool.pool[bNID]
		hA.punchPool.mu.Unlock()
		if cur != nil && cur.qc != activeA && cur.qc.Context().Err() == nil {
			// Promoted successfully! Ensure drain timer was cancelled by waiting past grace?
			// Verify drainTimer is nil and HasConn is true.
			hA.punchPool.mu.Lock()
			dt := cur.drainTimer
			hA.punchPool.mu.Unlock()
			if dt != nil {
				t.Fatalf("promoted conn still has active drainTimer")
			}
			if !hA.punchPool.HasConn(bNID) {
				t.Fatalf("HasConn=false after draining promotion")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected alive draining conn to be promoted when active conn closed by peer")
}

// TestModeB_LayeredInvalidateConn_HasConn_And_EvictAll verifies:
//   - New-conn (<2s) and recent-RX (<2s) exempt soft timeouts.
//   - Burst coalescing collapses concurrent timeouts inside 1.5s into 1 strike.
//   - Real blackhole (3 strikes or 2 strikes spanning >=4s with 0 RX) evicts & closes qc.
//   - HasConn returns false immediately once qc.Context() is cancelled.
//   - EvictAll closes both active and draining QUIC connections immediately.
func TestModeB_LayeredInvalidateConn_HasConn_And_EvictAll(t *testing.T) {
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	sigURL := relay.BaseURL()

	hA := newModeBTestHost(t, sigURL)
	hB := newModeBTestHost(t, sigURL)
	defer hA.Close()
	defer hB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c1A, c1B := dialRawModeBPair(t, ctx, hA, hB)
	defer c1B.CloseWithError(0, "done")
	bNID := a2al.NodeIDFromAddress(hB.Address())
	hA.punchPool.addConn(bNID, c1A)
	hA.punchPool.mu.Lock()
	c1Gen := hA.punchPool.pool[bNID].gen
	hA.punchPool.mu.Unlock()
	if c1Gen == 0 {
		t.Fatal("expected non-zero conn gen")
	}

	// 1. New-conn exemption (<2s): InvalidateConn must NOT evict or count strikes.
	hA.punchPool.InvalidateConn(bNID, c1Gen)
	if !hA.punchPool.HasConn(bNID) {
		t.Fatalf("new conn (<2s) was falsely evicted on 1st soft timeout")
	}

	// Age createdAt past 2s to test recent-RX exemption and strike progression without sleeping.
	hA.punchPool.mu.Lock()
	mb := hA.punchPool.pool[bNID]
	mb.createdAt = time.Now().Add(-10 * time.Second)
	mb.lastRxAt.Store(time.Now().UnixNano())
	hA.punchPool.mu.Unlock()

	// 2. Recent-RX exemption (<2s): must NOT evict.
	hA.punchPool.InvalidateConn(bNID, c1Gen)
	if !hA.punchPool.HasConn(bNID) {
		t.Fatalf("conn with recent RX (<2s) was falsely evicted")
	}

	// Clear recent RX and verify SendTo with context.Canceled records ZERO strikes.
	hA.punchPool.mu.Lock()
	mb.lastRxAt.Store(time.Now().Add(-10 * time.Second).UnixNano())
	hA.punchPool.mu.Unlock()
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if sent, _, _ := hA.punchPool.SendTo(canceledCtx, bNID, []byte("noop")); sent {
		t.Fatalf("SendTo with canceled ctx should return sent=false")
	}
	hA.punchPool.mu.Lock()
	strikesAfterCancel := mb.softStrikes
	hA.punchPool.mu.Unlock()
	if !hA.punchPool.HasConn(bNID) || strikesAfterCancel != 0 {
		t.Fatalf("SendTo(context.Canceled) penalized healthy conn: hasConn=%v strikes=%d", hA.punchPool.HasConn(bNID), strikesAfterCancel)
	}

	// Gen=0 and mismatched gen must be strict no-ops (0 strikes).
	hA.punchPool.InvalidateConn(bNID, 0)
	hA.punchPool.InvalidateConn(bNID, c1Gen+999)
	hA.punchPool.mu.Lock()
	strikesAfterMismatch := mb.softStrikes
	hA.punchPool.mu.Unlock()
	if !hA.punchPool.HasConn(bNID) || strikesAfterMismatch != 0 {
		t.Fatalf("mismatched/zero gen penalized active conn: hasConn=%v strikes=%d", hA.punchPool.HasConn(bNID), strikesAfterMismatch)
	}

	// Test 1.5s burst coalescing: 5 rapid calls with matching gen = only 1 strike.
	for i := 0; i < 5; i++ {
		hA.punchPool.InvalidateConn(bNID, c1Gen)
	}
	hA.punchPool.mu.Lock()
	strikesAfterBurst := mb.softStrikes
	hA.punchPool.mu.Unlock()
	if !hA.punchPool.HasConn(bNID) || strikesAfterBurst != 1 {
		t.Fatalf("burst coalescing failed: hasConn=%v strikes=%d (want true, 1)", hA.punchPool.HasConn(bNID), strikesAfterBurst)
	}

	// 3. Real blackhole: 2nd strike after >= 4s span with 0 RX must evict & close qc!
	hA.punchPool.mu.Lock()
	mb.firstStrikeAt = time.Now().Add(-4500 * time.Millisecond)
	mb.lastStrikeAt = time.Now().Add(-2000 * time.Millisecond)
	hA.punchPool.mu.Unlock()
	hA.punchPool.InvalidateConn(bNID, c1Gen)
	if hA.punchPool.HasConn(bNID) {
		t.Fatalf("expected blackhole conn to be evicted after >=4s 2nd strike")
	}
	if c1A.Context().Err() == nil {
		t.Fatalf("expected evicted Mode B QUIC conn to be closed with CloseWithError")
	}

	// 4. Duplicate addConn for a draining conn is idempotent, and AdoptInboundDHTConn
	// returns false on self-addr or closed pool.
	c2A, c2B := dialRawModeBPair(t, ctx, hA, hB)
	c3A, c3B := dialRawModeBPair(t, ctx, hA, hB)
	defer c2B.CloseWithError(0, "done")
	defer c3B.CloseWithError(0, "done")
	hA.punchPool.addConn(bNID, c2A)
	hA.punchPool.addConn(bNID, c3A) // one active + one draining
	hA.punchPool.mu.Lock()
	drainingConn := hA.punchPool.draining[bNID][0].qc
	hA.punchPool.mu.Unlock()
	if !hA.punchPool.addConn(bNID, drainingConn) {
		t.Fatalf("duplicate addConn on draining conn returned false")
	}
	hA.punchPool.mu.Lock()
	drainCountAfterDup := len(hA.punchPool.draining[bNID])
	hA.punchPool.mu.Unlock()
	if drainCountAfterDup != 1 {
		t.Fatalf("duplicate addConn on draining conn created extra entry: len=%d, want 1", drainCountAfterDup)
	}
	if hA.AdoptInboundDHTConn(hA.Address(), c2A) {
		t.Fatalf("AdoptInboundDHTConn accepted self address")
	}

	// 5. EvictAll must immediately close BOTH active and draining conns.
	hA.punchPool.EvictAll()
	if hA.punchPool.HasConn(bNID) {
		t.Fatalf("HasConn=true after EvictAll")
	}
	if c2A.Context().Err() == nil || c3A.Context().Err() == nil {
		t.Fatalf("EvictAll left Mode B conns open: c2Closed=%v c3Closed=%v",
			c2A.Context().Err() != nil, c3A.Context().Err() != nil)
	}
	// Closed pool must reject adoption cleanly (returns false).
	hA.punchPool.Close()
	c4A, c4B := dialRawModeBPair(t, ctx, hA, hB)
	defer c4B.CloseWithError(0, "done")
	if hA.AdoptInboundDHTConn(hB.Address(), c4A) {
		t.Fatalf("AdoptInboundDHTConn accepted conn on closed pool")
	}
}

// TestModeB_CrossGenerationInvalidateConnDoesNotStrikeReplacement verifies that
// a late soft timeout from a superseded connection C1 (gen1) never strikes or
// evicts the live replacement connection C2 (gen2), while C2's own matching gen2
// timeouts still follow the layered strike/eviction policy.
func TestModeB_CrossGenerationInvalidateConnDoesNotStrikeReplacement(t *testing.T) {
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	hA := newModeBTestHost(t, relay.BaseURL())
	hB := newModeBTestHost(t, relay.BaseURL())
	defer hA.Close()
	defer hB.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	c1A, c1B := dialRawModeBPair(t, ctx, hA, hB)
	defer c1B.CloseWithError(0, "done")
	bNID := a2al.NodeIDFromAddress(hB.Address())
	hA.punchPool.addConn(bNID, c1A)

	// Send over C1 to capture gen1 via the real SendTo API.
	sent, gen1, err := hA.punchPool.SendTo(ctx, bNID, []byte("probe-c1"))
	if err != nil || !sent || gen1 == 0 {
		t.Fatalf("SendTo C1: sent=%v gen=%d err=%v", sent, gen1, err)
	}

	// Age C1 past modeBTieBreakWindow so C2 unconditionally replaces C1 as active.
	hA.punchPool.mu.Lock()
	hA.punchPool.pool[bNID].createdAt = time.Now().Add(-30 * time.Second)
	hA.punchPool.mu.Unlock()

	c2A, c2B := dialRawModeBPair(t, ctx, hA, hB)
	defer c2B.CloseWithError(0, "done")
	hA.punchPool.addConn(bNID, c2A)

	sent2, gen2, err := hA.punchPool.SendTo(ctx, bNID, []byte("probe-c2"))
	if err != nil || !sent2 || gen2 == 0 || gen2 == gen1 {
		t.Fatalf("SendTo C2: sent=%v gen2=%d gen1=%d err=%v", sent2, gen2, gen1, err)
	}

	// Age C2 past new-conn exemption and clear RX so any real strike WOULD count.
	hA.punchPool.mu.Lock()
	mb2 := hA.punchPool.pool[bNID]
	mb2.createdAt = time.Now().Add(-10 * time.Second)
	mb2.lastRxAt.Store(0)
	hA.punchPool.mu.Unlock()

	// Late timeout from C1 (gen1) must record ZERO strikes on C2 and keep C2 live!
	hA.punchPool.InvalidateConn(bNID, gen1)
	hA.punchPool.mu.Lock()
	strikesOnC2 := mb2.softStrikes
	hA.punchPool.mu.Unlock()
	if !hA.punchPool.HasConn(bNID) || strikesOnC2 != 0 {
		t.Fatalf("stale C1 InvalidateConn(%d) struck C2(%d): hasConn=%v strikes=%d", gen1, gen2, hA.punchPool.HasConn(bNID), strikesOnC2)
	}

	// Matching C2 (gen2) timeouts still accumulate strikes and evict on real blackhole.
	hA.punchPool.InvalidateConn(bNID, gen2)
	hA.punchPool.mu.Lock()
	s1 := mb2.softStrikes
	mb2.firstStrikeAt = time.Now().Add(-5 * time.Second)
	mb2.lastStrikeAt = time.Now().Add(-2 * time.Second)
	hA.punchPool.mu.Unlock()
	if s1 != 1 {
		t.Fatalf("expected 1 strike on C2 with matching gen2, got %d", s1)
	}
	hA.punchPool.InvalidateConn(bNID, gen2)
	if hA.punchPool.HasConn(bNID) || c2A.Context().Err() == nil {
		t.Fatalf("expected dead C2 to be evicted with matching gen2")
	}
}
