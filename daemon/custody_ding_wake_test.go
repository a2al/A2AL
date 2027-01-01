// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func setupSingleSidedCustodyPair(t *testing.T) (pc, aliceD, bobD *Daemon, alice, bob a2al.Address) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pc, _ = newRealQUICTestDaemon(t)
	aliceD, _ = newRealQUICTestDaemon(t)
	bobD, _ = newRealQUICTestDaemon(t)

	alice = registerDelegatedTestAgent(t, aliceD)
	bob = registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)

	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable custody host: %v", err)
	}
	vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice"})
	if err != nil {
		t.Fatalf("create voucher: %v", err)
	}
	if _, err := aliceD.execCustodyBind(ctx, alice.String(), vOut["voucher"].(string)); err != nil {
		t.Fatalf("alice bind: %v", err)
	}

	// Establish mutual chat rosters and exchange pubkeys + Alice's custodian route.
	stA, err := aliceD.chatStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	stB, err := bobD.chatStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if err := stA.PutOutPending(bob); err != nil {
		t.Fatal(err)
	}
	if err := stA.SetMutual(bob); err != nil {
		t.Fatal(err)
	}
	if err := stB.PutOutPending(alice); err != nil {
		t.Fatal(err)
	}
	if err := stB.SetMutual(alice); err != nil {
		t.Fatal(err)
	}

	alicePub, err := aliceD.h.AgentPublicKey(alice)
	if err != nil {
		t.Fatal(err)
	}
	bobPub, err := bobD.h.AgentPublicKey(bob)
	if err != nil {
		t.Fatal(err)
	}
	aliceCS, err := aliceD.custodyClientStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	bobCS, err := bobD.custodyClientStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aliceCS.UpsertPeerRoutes(bob, bobPub, 0, nil, false); err != nil {
		t.Fatal(err)
	}
	aliceRoutes, aliceSeq := aliceCS.ExportRoutes()
	if _, err := bobCS.UpsertPeerRoutes(alice, alicePub, aliceSeq, aliceRoutes, false); err != nil {
		t.Fatal(err)
	}
	return pc, aliceD, bobD, alice, bob
}

func stageTextForPeer(t *testing.T, aliceD *Daemon, alice, bob a2al.Address, text string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	stA, err := aliceD.chatStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := stA.AppendOut(bob, chat.Rec{Kind: chat.KindText, Body: text})
	if err != nil {
		t.Fatal(err)
	}
	body, err := aliceD.encodeChatMsg(alice, bob, rec)
	if err != nil {
		t.Fatal(err)
	}
	res, err := aliceD.stageOrDropChatMsg(ctx, alice, bob, rec.Epoch, rec.Seq, body)
	if err != nil || res.Kind != custodyStaged {
		t.Fatalf("stageOrDropChatMsg: res=%+v err=%v", res, err)
	}
}

// TestChatWake_DingPicksUpConcurrentlyWithoutBlockedByFlushOrStalePull verifies
// that an explicit chat.ding (sendPull=true) with no live direct conn picks up
// single-sided staged messages from peer's custodian immediately at t=0,
// without being stalled by either an unsent chatFlush dial OR a slow KindPull
// dial against a stale 1h 0x01 endpoint.
func TestChatWake_DingPicksUpConcurrentlyWithoutBlockedByFlushOrStalePull(t *testing.T) {
	_, aliceD, bobD, alice, bob := setupSingleSidedCustodyPair(t)
	stageTextForPeer(t, aliceD, alice, bob, "hello-while-alice-asleep")

	// Queue an unsent outbound message on Bob to prove chatFlush cannot stall pickup.
	stB, err := bobD.chatStore(bob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stB.AppendOut(alice, chat.Rec{Kind: chat.KindText, Body: "bob-unsent"}); err != nil {
		t.Fatal(err)
	}

	releaseDirect := make(chan struct{})
	defer close(releaseDirect)
	bobD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		select {
		case <-releaseDirect:
		case <-ctx.Done():
			return EnvelopeResult{}, ctx.Err()
		}
		return EnvelopeResult{}, errEnvelopeUnavailable
	}

	evCh, unsub := bobD.bus.Subscribe(Filter{AID: bob, Types: []string{"chat.received"}})
	defer unsub()

	wakeCtx, wakeCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer wakeCancel()
	wakeDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(wakeDone)
		bobD.chatWake(wakeCtx, bob, alice, true)
	}()

	select {
	case <-evCh:
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("pickup took too long (%v); expected immediate concurrent pickup", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for concurrent custodian pickup while chatFlush/KindPull were blocked")
	}

	got, err := bobD.execChatRead(bob.String(), alice.String(), u64ptr(0), 10)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	found := false
	for _, e := range entries {
		if e["body"] == "hello-while-alice-asleep" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected staged message in Bob's log, got %+v", entries)
	}

	// Unblock direct hook and ensure chatWake exits cleanly with zero leaked goroutines.
	wakeCancel()
	select {
	case <-wakeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("chatWake did not return cleanly after context cancel")
	}
}

// TestChatWake_SendPullFalseDoesNotTouchPeerCustodian verifies that non-ding
// wakes (e.g. wakeUnsentChats, onChatPull) never trigger peer custodian pickup.
func TestChatWake_SendPullFalseDoesNotTouchPeerCustodian(t *testing.T) {
	_, aliceD, bobD, alice, bob := setupSingleSidedCustodyPair(t)
	stageTextForPeer(t, aliceD, alice, bob, "must-not-be-picked-without-ding")

	bobD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		return EnvelopeResult{}, errEnvelopeUnavailable
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bobD.chatWake(ctx, bob, alice, false)

	got, err := bobD.execChatRead(bob.String(), alice.String(), u64ptr(0), 10)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got["entries"].([]map[string]any)); n != 0 {
		t.Fatalf("sendPull=false must not touch peer custodian, got %d entries", n)
	}
}

// TestChatWake_LiveDirectConnSkipsConcurrentPickup verifies that when a live
// direct connection already exists, chatWake(sendPull=true) does NOT launch
// concurrent custodian pickup, and direct EnvelopeOK leaves the custodian untouched.
func TestChatWake_LiveDirectConnSkipsConcurrentPickup(t *testing.T) {
	_, aliceD, bobD, alice, bob := setupSingleSidedCustodyPair(t)
	stageTextForPeer(t, aliceD, alice, bob, "custodian-stays-untouched-on-live")

	liveConn := newStubConn()
	defer liveConn.cancel()
	key := connPoolKey{local: bob, remote: alice, noRelay: bobD.disableRelayDefault()}
	bobD.connPool.mu.Lock()
	bobD.connPool.pool[key] = &connPoolEntry{conn: liveConn, lastUsed: time.Now()}
	bobD.connPool.mu.Unlock()

	bobD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	bobD.chatWake(ctx, bob, alice, true)

	got, err := bobD.execChatRead(bob.String(), alice.String(), u64ptr(0), 10)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got["entries"].([]map[string]any)); n != 0 {
		t.Fatalf("live direct conn + EnvelopeOK must not touch peer custodian, got %d entries", n)
	}
}

// TestFlushChatUnsent_CustodyStagedDingsOnceAndDroppedDoesNotDing verifies Gap #2:
// flushChatUnsent triggers exactly one chatDing after the loop when one or more
// messages land in custodyStaged, and zero chatDings when dropped into peer's box.
func TestFlushChatUnsent_CustodyStagedDingsOnceAndDroppedDoesNotDing(t *testing.T) {
	t.Run("staged_dings_once", func(t *testing.T) {
		_, aliceD, _, alice, bob := setupSingleSidedCustodyPair(t)
		stA, err := aliceD.chatStore(alice)
		if err != nil {
			t.Fatal(err)
		}
		rec1, err := stA.AppendOut(bob, chat.Rec{Kind: chat.KindText, Body: "offline-1"})
		if err != nil {
			t.Fatal(err)
		}
		rec2, err := stA.AppendOut(bob, chat.Rec{Kind: chat.KindText, Body: "offline-2"})
		if err != nil {
			t.Fatal(err)
		}

		var dingCalls atomic.Int32
		aliceD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
			if kind == chat.KindDing {
				dingCalls.Add(1)
				return EnvelopeResult{Code: EnvelopePersisted}, nil
			}
			return EnvelopeResult{}, errEnvelopeUnavailable
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		aliceD.flushChatUnsent(ctx, alice, bob, false)

		csA, err := aliceD.custodyClientStore(alice)
		if err != nil {
			t.Fatal(err)
		}
		if !csA.IsStaged(bob, rec1.Epoch, rec1.Seq) || !csA.IsStaged(bob, rec2.Epoch, rec2.Seq) {
			t.Fatalf("expected both unsent messages to be staged")
		}
		if got := dingCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 chatDing after staging 2 messages, got %d", got)
		}
		if !stA.DingFresh(bob) {
			t.Fatal("expected DingFresh=true after flushChatUnsent staged ding")
		}
	})

	t.Run("dropped_does_not_ding", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		pc, _ := newRealQUICTestDaemon(t)
		aliceD, _ := newRealQUICTestDaemon(t)
		bobD, _ := newRealQUICTestDaemon(t)
		alice := registerDelegatedTestAgent(t, aliceD)
		bob := registerDelegatedTestAgent(t, bobD)
		publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)

		enabled := true
		if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
			t.Fatal(err)
		}
		vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Bob"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bobD.execCustodyBind(ctx, bob.String(), vOut["voucher"].(string)); err != nil {
			t.Fatal(err)
		}

		stA, _ := aliceD.chatStore(alice)
		_ = stA.PutOutPending(bob)
		_ = stA.SetMutual(bob)
		bobPub, _ := bobD.h.AgentPublicKey(bob)
		bobCS, _ := bobD.custodyClientStore(bob)
		bobRoutes, bobSeq := bobCS.ExportRoutes()
		aliceCS, _ := aliceD.custodyClientStore(alice)
		if _, err := aliceCS.UpsertPeerRoutes(bob, bobPub, bobSeq, bobRoutes, false); err != nil {
			t.Fatal(err)
		}
		if _, err := stA.AppendOut(bob, chat.Rec{Kind: chat.KindText, Body: "drop-to-bob-box"}); err != nil {
			t.Fatal(err)
		}

		var dingCalls atomic.Int32
		aliceD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
			if kind == chat.KindDing {
				dingCalls.Add(1)
				return EnvelopeResult{Code: EnvelopePersisted}, nil
			}
			return EnvelopeResult{}, errEnvelopeUnavailable
		}

		aliceD.flushChatUnsent(ctx, alice, bob, false)
		if len(stA.Unsent(bob)) != 0 {
			t.Fatalf("expected dropped message to be marked sent, remaining unsent=%d", len(stA.Unsent(bob)))
		}
		if got := dingCalls.Load(); got != 0 {
			t.Fatalf("custodyDropped must not trigger chatDing, got %d", got)
		}
	})
}

// TestChatDing_NoRedundantAcquireAndDeniedDoesNotStageOrDing verifies Gap #3:
//  1. chatDing without a live conn persists directly to DHT mailbox without calling acquire/dial.
//  2. chatDing with a live conn uses it first and does not persist to DHT on EnvelopeDenied.
//  3. execChatSend & flushChatUnsent receiving online EnvelopeDenied do not stage/drop or ding.
func TestChatDing_NoRedundantAcquireAndDeniedDoesNotStageOrDing(t *testing.T) {
	t.Run("no_live_conn_persists_without_acquire", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		aliceD, _ := newRealQUICTestDaemon(t)
		bobD, _ := newRealQUICTestDaemon(t)
		alice := registerDelegatedTestAgent(t, aliceD)
		bob := registerDelegatedTestAgent(t, bobD)
		publishLocalEndpointInto(t, bobD, bob, aliceD)

		// Replace connPool with one that counts dial attempts and always fails.
		var dialCalls atomic.Int32
		aliceD.connPool = newModeAConnPool(func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
			dialCalls.Add(1)
			return nil, false, errors.New("dial must not be called by chatDing")
		}, aliceD.log)

		stA, _ := aliceD.chatStore(alice)
		_ = stA.PutOutPending(bob)
		_ = stA.SetMutual(bob)

		// Seed bob's endpoint/pubkey so chatPersist can encrypt to bob locally.
		aliceD.chatDing(ctx, alice, bob)

		if got := dialCalls.Load(); got != 0 {
			t.Fatalf("chatDing must never call connPool.acquire/dial, got %d dial calls", got)
		}
		if !stA.DingFresh(bob) {
			t.Fatal("expected chatDing to persist directly to DHT mailbox and mark DingFresh=true")
		}
	})

	t.Run("live_conn_denied_does_not_persist", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		aliceD, _ := newRealQUICTestDaemon(t)
		bobD, _ := newRealQUICTestDaemon(t)
		alice := registerDelegatedTestAgent(t, aliceD)
		bob := registerDelegatedTestAgent(t, bobD)
		publishLocalEndpointInto(t, bobD, bob, aliceD)

		// Alice thinks mutual; Bob does NOT have Alice as mutual -> Bob replies EnvelopeDenied.
		stA, _ := aliceD.chatStore(alice)
		_ = stA.PutOutPending(bob)
		_ = stA.SetMutual(bob)

		// Establish a live QUIC connection from Alice to Bob first.
		conn, err := aliceD.chatDial(ctx, alice, bob)
		if err != nil || conn == nil {
			t.Fatalf("chatDial live conn: conn=%v err=%v", conn, err)
		}

		aliceD.chatDing(ctx, alice, bob)
		if stA.DingFresh(bob) {
			t.Fatal("EnvelopeDenied over live conn must not mark DingFresh=true or persist ding")
		}
		if recs := aliceD.h.Node().LocalStoreGet(a2al.NodeIDFromAddress(bob), protocol.RecTypeMailbox); len(recs) != 0 {
			t.Fatalf("EnvelopeDenied over live conn must not write mailbox ding, got %d records", len(recs))
		}
	})

	t.Run("online_denied_does_not_stage_or_ding", func(t *testing.T) {
		_, aliceD, _, alice, bob := setupSingleSidedCustodyPair(t)
		var dingCalls atomic.Int32
		aliceD.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
			if kind == chat.KindDing {
				dingCalls.Add(1)
				return EnvelopeResult{Code: EnvelopePersisted}, nil
			}
			return EnvelopeResult{Code: protocol.EnvelopeDenied}, nil
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		out, err := aliceD.execChatSend(ctx, alice.String(), bob.String(), "hello-denied", "", "", "")
		if err != nil {
			t.Fatalf("execChatSend: %v", err)
		}
		if out["status"] != chat.StatusLocal {
			t.Fatalf("status=%v, want local", out["status"])
		}
		if out["staged"] == true {
			t.Fatalf("online EnvelopeDenied must not set staged=true: %+v", out)
		}
		csA, _ := aliceD.custodyClientStore(alice)
		ep := out["epoch"].(uint64)
		seq := out["seq"].(uint64)
		if csA.IsStaged(bob, ep, seq) {
			t.Fatal("online EnvelopeDenied must not stage message into custodian")
		}
		if dingCalls.Load() != 0 {
			t.Fatalf("online EnvelopeDenied must not call chatDing, got %d", dingCalls.Load())
		}

		// flushChatUnsent hitting online EnvelopeDenied must likewise not stage or ding.
		aliceD.flushChatUnsent(ctx, alice, bob, false)
		if csA.IsStaged(bob, ep, seq) {
			t.Fatal("flushChatUnsent on online EnvelopeDenied must not stage message")
		}
		if dingCalls.Load() != 0 {
			t.Fatalf("flushChatUnsent on online EnvelopeDenied must not call chatDing, got %d", dingCalls.Load())
		}
	})
}
