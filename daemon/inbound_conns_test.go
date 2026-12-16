// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func setupBidiPair(t *testing.T, ctx context.Context, dialerBidi bool) (a, b *Daemon, alice, bob a2al.Address, connA quic.Connection) {
	t.Helper()
	a = newTestDaemon(t)
	b = newTestDaemon(t)
	a.h.SetBidirectionalStreams(dialerBidi)

	alice = a.nodeAddr
	bob = newTestAgent(t, b)
	eb := b.reg.Get(bob)
	if err := b.h.RegisterDelegatedAgent(bob, eb.OpPriv, eb.DelegationCBOR); err != nil {
		t.Fatal(err)
	}

	// Wire A's connPool dialer to dial B's loopback QUIC address directly.
	a.connPool.dial = func(dctx context.Context, _ a2al.Address, remote a2al.Address, _ *protocol.EndpointRecord, _ bool, _ bool) (quic.Connection, bool, error) {
		c, err := a.h.Connect(dctx, remote, b.h.QUICLocalAddr())
		return c, false, err
	}

	go func() {
		ac, err := b.h.Accept(ctx)
		if err != nil {
			return
		}
		b.serveGatewayConn(ctx, ac)
	}()

	var err error
	connA, _, err = a.connPool.acquire(ctx, alice, bob, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("acquire A→B: %v", err)
	}
	t.Cleanup(func() { _ = connA.CloseWithError(0, "test done") })
	return a, b, alice, bob, connA
}

func waitForInbound(t *testing.T, d *Daemon, local, remote a2al.Address) quic.Connection {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if c := d.inboundConns.getLive(local, remote); c != nil {
			return c
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for inboundConns[%s←%s]", local, remote)
	return nil
}

func TestReverseBorrowing_EndToEnd_EnvelopeAndTouchConn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a, b, alice, bob, connA := setupBidiPair(t, ctx, true)
	waitForInbound(t, b, bob, alice)

	// Confirm B has NO outbound connection to A.
	if c := b.connPool.getLive(bob, alice); c != nil {
		t.Fatal("B must not have an outbound conn to A")
	}

	// Age A's pool entry so we can verify touchConn refreshes lastUsed.
	oldTime := time.Now().Add(-3 * time.Minute)
	a.connPool.mu.Lock()
	ent := a.connPool.pool[connPoolKey{local: alice, remote: bob}]
	if ent == nil || ent.conn != connA {
		a.connPool.mu.Unlock()
		t.Fatal("expected A's conn in connPool")
	}
	ent.lastUsed = oldTime
	a.connPool.mu.Unlock()

	var gotLocal, gotRemote a2al.Address
	var gotBody atomic.Value
	a.RegisterEnvelopeConsumer("t.rev", func(local, remote a2al.Address, kind string, body []byte) (bool, EnvelopeResult) {
		gotLocal = local
		gotRemote = remote
		gotBody.Store(string(body))
		return true, EnvelopeResult{Code: protocol.EnvelopeOK}
	})

	// B sends an envelope to A without dialing A (persist=false proves live borrowing).
	res, err := b.SendEnvelope(ctx, bob, alice, "t.rev", []byte("hello-reverse"), false)
	if err != nil {
		t.Fatalf("B SendEnvelope reverse: %v", err)
	}
	if res.Code != protocol.EnvelopeOK {
		t.Fatalf("code=%d, want EnvelopeOK", res.Code)
	}
	if gotLocal != alice || gotRemote != bob || gotBody.Load() != "hello-reverse" {
		t.Fatalf("got local=%s remote=%s body=%v", gotLocal, gotRemote, gotBody.Load())
	}

	// Verify A's lastUsed was refreshed on reverse stream activity.
	a.connPool.mu.Lock()
	refreshed := a.connPool.pool[connPoolKey{local: alice, remote: bob}].lastUsed
	a.connPool.mu.Unlock()
	if !refreshed.After(oldTime) {
		t.Fatalf("expected A's lastUsed to advance past %v, got %v", oldTime, refreshed)
	}

	// Verify B still has NO outbound connection in connPool.
	if c := b.connPool.getLive(bob, alice); c != nil {
		t.Fatal("B must not have opened an outbound conn")
	}
}

func TestReverseBorrowing_DialerWhitelistRejectsServiceAndHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a, b, alice, bob, _ := setupBidiPair(t, ctx, true)
	inConn := waitForInbound(t, b, bob, alice)

	// Give alice (registered or node remote admin) an open TCP listener;
	// reverse borrowing must NEVER bridge a2s1 or bare HTTP to service_tcp.
	var dials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	if e := a.reg.Get(alice); e != nil {
		e.ServiceTCP = ln.Addr().String()
		e.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultPublic}
		_ = a.reg.Put(e)
	}

	// 1) B attempts to open a reverse a2s1 service stream on A's outbound conn.
	str1, err := inConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = str1.Write([]byte(protocol.MagicServiceStream + "xxxx"))
	_ = str1.Close()

	// 2) B attempts to send bare HTTP on a reverse stream.
	str2, err := inConn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = str2.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_ = str2.Close()

	time.Sleep(200 * time.Millisecond)
	if n := dials.Load(); n != 0 {
		t.Fatalf("reverse stream bridged to service_tcp %d times (want 0)", n)
	}
}

func TestReverseBorrowing_ChatBlockStillEnforced(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a, b, alice, bob, _ := setupBidiPair(t, ctx, true)
	waitForInbound(t, b, bob, alice)

	// Establish mutual chat state on both sides.
	stA, err := a.chatStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := b.chatStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if err := stA.SetMutual(bob); err != nil {
		t.Fatal(err)
	}
	if err := stB.SetMutual(alice); err != nil {
		t.Fatal(err)
	}

	// B sends chat.msg over borrowed inbound conn → OK.
	msg1, _ := chat.EncodeMsg(chat.Msg{Seq: 1, TS: time.Now().Unix(), K: chat.MsgText, Body: "hi"})
	res, err := b.chatDeliverReal(ctx, bob, alice, chat.KindMsg, msg1, false)
	if err != nil || res.Code != protocol.EnvelopeOK {
		t.Fatalf("before block: res=%+v err=%v", res, err)
	}

	// A blocks B while the QUIC connection remains open.
	if err := stA.Block(bob); err != nil {
		t.Fatal(err)
	}

	// B sends another chat.msg over the SAME borrowed conn → Denied.
	msg2, _ := chat.EncodeMsg(chat.Msg{Seq: 2, TS: time.Now().Unix(), K: chat.MsgText, Body: "after-block"})
	res, err = b.chatDeliverReal(ctx, bob, alice, chat.KindMsg, msg2, false)
	if err != nil || res.Code != protocol.EnvelopeDenied {
		t.Fatalf("after block: res=%+v err=%v, want EnvelopeDenied", res, err)
	}
}

func TestReverseBorrowing_NotePathLiveFlushesQueuedChat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newTestDaemon(t)
	b := newTestDaemon(t)
	alice := a.nodeAddr
	bob := newTestAgent(t, b)
	eb := b.reg.Get(bob)
	if err := b.h.RegisterDelegatedAgent(bob, eb.OpPriv, eb.DelegationCBOR); err != nil {
		t.Fatal(err)
	}

	stA, err := a.chatStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := b.chatStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if err := stA.SetMutual(bob); err != nil {
		t.Fatal(err)
	}
	if err := stB.SetMutual(alice); err != nil {
		t.Fatal(err)
	}

	// Queue an unsent message on B while A is unreachable (no outbound conn).
	out, err := b.execChatSend(ctx, bob.String(), alice.String(), "queued-for-symmetric-nat", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if out["status"] != chat.StatusLocal {
		t.Fatalf("expected status=local, got %v", out)
	}
	if len(stB.Unsent(alice)) != 1 {
		t.Fatalf("expected 1 unsent message on B")
	}

	// Now A dials B with BidirectionalStreams (0x09).
	a.connPool.dial = func(dctx context.Context, _ a2al.Address, remote a2al.Address, _ *protocol.EndpointRecord, _ bool, _ bool) (quic.Connection, bool, error) {
		c, err := a.h.Connect(dctx, remote, b.h.QUICLocalAddr())
		return c, false, err
	}
	go func() {
		ac, err := b.h.Accept(ctx)
		if err != nil {
			return
		}
		b.serveGatewayConn(ctx, ac)
	}()

	connA, _, err := a.connPool.acquire(ctx, alice, bob, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("acquire A→B: %v", err)
	}
	defer connA.CloseWithError(0, "done")

	// B's notePathLive should automatically flush the queued message over A's inbound conn!
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(stB.Unsent(alice)) == 0 && stA.MaxInSeq(bob) >= 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("queued chat not flushed via reverse borrowing: B unsent=%d, A maxInSeq=%d", len(stB.Unsent(alice)), stA.MaxInSeq(bob))
}

func TestReverseBorrowing_OldDialerWithout0x09NotRegistered(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	_, b, alice, bob, _ := setupBidiPair(t, ctx, false)
	time.Sleep(200 * time.Millisecond)
	if c := b.inboundConns.getLive(bob, alice); c != nil {
		t.Fatal("dialer without 0x09 must NOT be registered in inboundConns")
	}
}
