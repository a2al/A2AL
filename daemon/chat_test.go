// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/protocol"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/quic-go/quic-go"
)

func TestChat_sameDaemonInviteSend(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)

	out, err := d.execChatRequest(context.Background(), a.String(), b.String(), "hi")
	if err != nil {
		t.Fatal(err)
	}
	if out["state"] != chat.StateOutPending {
		t.Fatalf("%v", out)
	}
	cst, err := d.execChatContacts(b.String())
	if err != nil {
		t.Fatal(err)
	}
	in := cst["in_pending"].([]map[string]any)
	if len(in) != 1 || in[0]["note"] != "hi" {
		t.Fatalf("%v", cst)
	}

	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "hello", "", "", ""); err != nil {
		t.Fatal(err)
	}
	got, err := d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["body"] != "hello" || entries[0]["status"] != chat.StatusIn {
		t.Fatalf("%v", entries)
	}
	sent, err := d.execChatRead(a.String(), b.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	se := sent["entries"].([]map[string]any)
	if len(se) != 1 || se[0]["status"] != chat.StatusSent {
		t.Fatalf("%v", se)
	}
}

func TestChat_sendStaysLocalWhenAcquireFails(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	peer := newTestAddr(t)
	st, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMutual(peer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := d.execChatSend(ctx, a.String(), peer.String(), "hello", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if out["status"] != chat.StatusLocal {
		t.Fatalf("%v", out)
	}
	got, err := d.execChatRead(a.String(), peer.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["status"] != chat.StatusLocal {
		t.Fatalf("%v", entries)
	}
}

func TestChat_notFriendsAndSelf(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "x", "", "", ""); !errors.Is(err, chat.ErrNotFriends) {
		t.Fatalf("err=%v", err)
	}
	if _, err := d.execChatRequest(context.Background(), a.String(), a.String(), ""); !errors.Is(err, chat.ErrSelf) {
		t.Fatalf("err=%v", err)
	}
}

func TestChat_mutualRequest(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRequest(context.Background(), b.String(), a.String(), ""); err != nil {
		t.Fatal(err)
	}
	ca, _ := d.chatStore(a)
	e, ok := ca.Get(b)
	if !ok || e.State != chat.StateMutual {
		t.Fatalf("a %+v", e)
	}
	cb, _ := d.chatStore(b)
	e, ok = cb.Get(a)
	if !ok || e.State != chat.StateMutual {
		t.Fatalf("b %+v", e)
	}
}

func TestChat_blockKeepsRow(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), b.String(), a.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), a.String(), b.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatBlock(a.String(), b.String()); err != nil {
		t.Fatal(err)
	}
	st, _ := d.chatStore(a)
	e, ok := st.Get(b)
	if !ok || e.State != chat.StateBlocked {
		t.Fatal("blocked row")
	}
	if _, err := d.execChatSend(context.Background(), b.String(), a.String(), "no", "", "", ""); err != nil {
		t.Fatal(err)
	}
	got, _ := d.execChatRead(a.String(), b.String(), u64ptr(0), 10)
	if n := len(got["entries"].([]map[string]any)); n != 0 {
		t.Fatalf("blocked must drop msg, n=%d", n)
	}
}

func TestChat_inspectDoesNotHeartbeat(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/agents/" + a.String() + "/chat/contacts")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if d.aidHasHeartbeat(a) {
		t.Fatal("inspect GET must not record liveness")
	}
}

func TestChat_mcpTools(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	cs := newMCPClientSession(t, d.mcpInstance())
	_, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "chat_request",
		Arguments: map[string]any{"aid": a.String(), "peer": b.String(), "note": "n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !d.aidHasHeartbeat(a) {
		t.Fatal("chat_request must record liveness")
	}
}

func TestChat_mailboxClaimNoDoorbell(t *testing.T) {
	d := newTestDaemon(t)
	b := newTestAgent(t, d)
	e := d.reg.Get(b)
	if err := d.h.RegisterDelegatedAgent(b, e.OpPriv, e.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	ch, cancel := d.bus.Subscribe(Filter{Types: []string{"mailbox.received"}})
	defer cancel()
	a := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), "z"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
		t.Fatal("claimed invite must not doorbell mailbox.received")
	default:
	}
}

func TestChat_sendPendingStaysLocal(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	out, err := d.execChatSend(context.Background(), a.String(), b.String(), "soon", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if out["status"] != chat.StatusLocal {
		t.Fatalf("%v", out)
	}
	got, _ := d.execChatRead(b.String(), a.String(), u64ptr(0), 10)
	if n := len(got["entries"].([]map[string]any)); n != 0 {
		t.Fatalf("pending must not deliver, n=%d", n)
	}
}

func TestChat_httpSendJSON(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.routes())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/agents/"+a.String()+"/chat/send", "application/json", strings.NewReader(`{"peer":"`+b.String()+`","text":"web"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != chat.StatusSent {
		t.Fatalf("%v", body)
	}
}

func TestChat_requestDeniedRollsBack(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatBlock(b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); !errors.Is(err, chat.ErrSignaling) {
		t.Fatalf("err=%v", err)
	}
	st, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Get(b); ok {
		t.Fatal("failed invite must not leave out_pending")
	}
}

func TestChat_acceptResendAfterDenied(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	failAccept := true
	d.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		if kind == chat.KindAccept && failAccept {
			failAccept = false
			return EnvelopeResult{Code: protocol.EnvelopeDenied}, nil
		}
		return d.chatDeliverReal(ctx, local, remote, kind, body, persist)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); !errors.Is(err, chat.ErrSignaling) {
		t.Fatalf("err=%v", err)
	}
	bst, _ := d.chatStore(b)
	e, ok := bst.Get(a)
	if !ok || e.State != chat.StateMutual {
		t.Fatal("accept must stay mutual locally")
	}
	ast, _ := d.chatStore(a)
	e, ok = ast.Get(b)
	if !ok || e.State != chat.StateOutPending {
		t.Fatal("inviter still out_pending until accept lands")
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	e, ok = ast.Get(b)
	if !ok || e.State != chat.StateMutual {
		t.Fatalf("resend accept: %+v", e)
	}
}

func TestChat_unreadMarkRead(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	ch, cancel := d.bus.Subscribe(Filter{AID: b, Types: []string{"chat.unread"}})
	defer cancel()
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "ping", "", "", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-ch:
		if ev.Type != "chat.unread" {
			t.Fatalf("%+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("missing chat.unread")
	}
	got, err := d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	if got["unread_count"] != 1 {
		t.Fatalf("%v", got)
	}
	if _, err := d.execChatMarkRead(b.String(), a.String(), 0); err != nil {
		t.Fatal(err)
	}
	got, _ = d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if got["unread_count"] != 0 {
		t.Fatalf("after mark %v", got)
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "pong", "", "", ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("second chat.unread")
	}
}

func TestChat_pendingHitchInvitesAndUnread(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	c := newTestAgent(t, d)

	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), "hi"); err != nil {
		t.Fatal(err)
	}
	per, _ := d.pendingFor(b)[b.String()].(map[string]any)
	if per["chat_invites"] != 1 {
		t.Fatalf("invites %v", d.pendingFor(b))
	}
	if _, has := per["mailbox"]; has {
		t.Fatalf("claimed invite must not count as mailbox: %v", per)
	}
	if got := d.pendingFor(c); got != nil {
		t.Fatalf("unused aid %v", got)
	}

	cs := newMCPClientSession(t, d.mcpInstance())
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "a2al_agents_list",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	sc := res.StructuredContent.(map[string]any)
	hitch := sc["pending"].(map[string]any)[b.String()].(map[string]any)
	if got := hitch["chat_invites"]; got != float64(1) && got != 1 {
		t.Fatalf("mcp hitch %v", hitch)
	}

	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	if got := d.pendingFor(b); got != nil {
		t.Fatalf("after accept %v", got)
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "hello", "", "", ""); err != nil {
		t.Fatal(err)
	}
	per, _ = d.pendingFor(b)[b.String()].(map[string]any)
	if per["chat_unread"] != 1 {
		t.Fatalf("unread %v", d.pendingFor(b))
	}
	if _, err := d.execChatMarkRead(b.String(), a.String(), 0); err != nil {
		t.Fatal(err)
	}
	if got := d.pendingFor(b); got != nil {
		t.Fatalf("after mark_read %v", got)
	}
}

func TestChat_initChatIdempotent(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	st1, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	mgr := d.chats
	d.initChat()
	if d.chats != mgr {
		t.Fatal("second initChat replaced manager")
	}
	st2, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if st1 != st2 {
		t.Fatal("open store lost")
	}
}

func waitChatState(t *testing.T, d *Daemon, local, peer a2al.Address, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, err := d.chatStore(local)
		if err == nil {
			if e, ok := st.Get(peer); ok && e.State == want {
				return
			}
		}
		if time.Now().After(deadline) {
			st, _ := d.chatStore(local)
			e, _ := st.Get(peer)
			t.Fatalf("state=%q want %s", e.State, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestChat_requestResendHealsPeerOutPending(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	stb, err := d.chatStore(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := stb.Delete(a); err != nil {
		t.Fatal(err)
	}
	if err := stb.PutOutPending(a); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	waitChatState(t, d, b, a, chat.StateMutual)
	waitChatState(t, d, a, b, chat.StateMutual)
}

func TestChat_peerRequestHealsWhenWeAreMutual(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	stb, _ := d.chatStore(b)
	if err := stb.Delete(a); err != nil {
		t.Fatal(err)
	}
	if err := stb.PutOutPending(a); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRequest(context.Background(), b.String(), a.String(), ""); err != nil {
		t.Fatal(err)
	}
	waitChatState(t, d, b, a, chat.StateMutual)
	waitChatState(t, d, a, b, chat.StateMutual)
}

func TestChat_acceptPromotesInPending(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	consumed, res := d.consumeEnvelope(b, a, chat.KindAccept, chat.EncodeEmpty())
	if !consumed || res.Code != protocol.EnvelopeOK {
		t.Fatalf("consumed=%v res=%+v", consumed, res)
	}
	waitChatState(t, d, b, a, chat.StateMutual)
}

func TestChat_refuseWithdrawsOutbound(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRefuse(context.Background(), a.String(), b.String()); err != nil {
		t.Fatal(err)
	}
	sta, _ := d.chatStore(a)
	if _, ok := sta.Get(b); ok {
		t.Fatal("inviter still has row")
	}
	stb, _ := d.chatStore(b)
	if _, ok := stb.Get(a); ok {
		t.Fatal("invitee still has row")
	}
}

func TestChat_removeFriend(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "hi", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRemove(context.Background(), a.String(), b.String()); err != nil {
		t.Fatal(err)
	}
	sta, _ := d.chatStore(a)
	if _, ok := sta.Get(b); ok {
		t.Fatal("remover still has row")
	}
	stb, _ := d.chatStore(b)
	if _, ok := stb.Get(a); ok {
		t.Fatal("peer still has row")
	}
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "x", "", "", ""); !errors.Is(err, chat.ErrNotFriends) {
		t.Fatalf("err=%v", err)
	}
	out, err := d.execChatRequest(context.Background(), a.String(), b.String(), "")
	if err != nil {
		t.Fatal(err)
	}
	if out["state"] != chat.StateOutPending {
		t.Fatalf("%v", out)
	}
	cst, err := d.execChatContacts(b.String())
	if err != nil {
		t.Fatal(err)
	}
	in := cst["in_pending"].([]map[string]any)
	if len(in) != 1 {
		t.Fatalf("%v", cst)
	}
}

func TestChat_removeNotFriend(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRemove(context.Background(), a.String(), b.String()); !errors.Is(err, chat.ErrNotFriends) {
		t.Fatalf("err=%v", err)
	}
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatRemove(context.Background(), a.String(), b.String()); !errors.Is(err, chat.ErrNotPending) {
		t.Fatalf("err=%v", err)
	}
}

func TestChat_invitesFrameListsPeers(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	ch, cancel := d.bus.Subscribe(Filter{AID: b, Types: []string{"chat.invites"}})
	defer cancel()
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), "hi"); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-ch:
		data, _ := ev.Data.(map[string]any)
		if data["count"] != 1 && data["count"] != float64(1) {
			t.Fatalf("count %v", data)
		}
		peers, _ := data["peers"].([]string)
		if len(peers) != 1 || peers[0] != a.String() {
			t.Fatalf("peers %v want %s", data["peers"], a)
		}
	case <-time.After(time.Second):
		t.Fatal("no chat.invites")
	}
}

func waitChatStatus(t *testing.T, d *Daemon, local, peer a2al.Address, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := d.execChatRead(local.String(), peer.String(), u64ptr(0), 20)
		if err != nil {
			t.Fatal(err)
		}
		entries := got["entries"].([]map[string]any)
		if len(entries) == 1 && entries[0]["status"] == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("status still %v want %s", entries, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestChat_pathLiveFlushesUnsent(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	peer := newTestAddr(t)
	st, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMutual(peer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := d.execChatSend(ctx, a.String(), peer.String(), "hello", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if out["status"] != chat.StatusLocal {
		t.Fatalf("%v", out)
	}

	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return newStubConn(), false, nil
	}, d.log)
	d.connPool = p
	p.setOnLive(d.notePathLive)
	d.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		if kind == chat.KindMsg && !persist {
			return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
		}
		return EnvelopeResult{}, errEnvelopeUnavailable
	}
	if _, _, err := p.acquire(ctx, a, peer, nil, false, true); err != nil {
		t.Fatal(err)
	}
	waitChatStatus(t, d, a, peer, chat.StatusSent)
	if dials != 1 {
		t.Fatalf("settler must not acquire dials=%d", dials)
	}
}

func TestChat_pathLiveSkipsWithoutHeartbeat(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	peer := newTestAddr(t)
	st, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMutual(peer); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if _, err := d.execChatSend(ctx, a.String(), peer.String(), "hello", "", "", ""); err != nil {
		t.Fatal(err)
	}
	d.heartbeatMu.Lock()
	delete(d.heartbeatAt, a)
	d.heartbeatMu.Unlock()

	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		return newStubConn(), false, nil
	}, d.log)
	d.connPool = p
	p.setOnLive(d.notePathLive)
	sent := make(chan struct{}, 1)
	d.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		select {
		case sent <- struct{}{}:
		default:
		}
		return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
	}
	if _, _, err := p.acquire(ctx, a, peer, nil, false, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sent:
		t.Fatal("settler must not send without heartbeat")
	case <-time.After(80 * time.Millisecond):
	}
	got, err := d.execChatRead(a.String(), peer.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["status"] != chat.StatusLocal {
		t.Fatalf("%v", entries)
	}
}

func TestChatAttachName(t *testing.T) {
	if got := chatAttachName("dir/notes.txt", "x.bin"); got != "notes.txt" {
		t.Fatalf("%q", got)
	}
	if got := chatAttachName("  ", "x.bin"); got != "x.bin" {
		t.Fatalf("%q", got)
	}
	if got := chatAttachName("..", "x.bin"); got != "x.bin" {
		t.Fatalf("%q", got)
	}
}

func TestChat_sendObjectIDUsesDisplayName(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}

	id, _, ingestName, err := d.ingestCASObject(a, strings.NewReader("hello-file"), "notes.txt")
	if err != nil {
		t.Fatal(err)
	}
	if ingestName != "notes.txt" {
		t.Fatalf("ingest name %q", ingestName)
	}
	oid := hex.EncodeToString(id[:])
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "", "", oid, "notes.txt"); err != nil {
		t.Fatal(err)
	}
	got, err := d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["kind"] != chat.KindFile || entries[0]["name"] != "notes.txt" {
		t.Fatalf("%v", entries)
	}
	if g, _ := entries[0]["grant"].(string); g == "" {
		t.Fatalf("grant missing %v", entries[0])
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, _, ok := d.lookupLocalObject(b, id); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("inbound file was not prefetched onto the receiver")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var rec casRec
	for {
		var ok bool
		rec, ok = d.casRec(a, id)
		if ok && fetchedHas(rec.Served, b.String()) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sender Served %v", rec.Served)
		}
		time.Sleep(10 * time.Millisecond)
	}
	sent, err := d.execChatRead(a.String(), b.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	se := sent["entries"].([]map[string]any)
	if !fetchedHas(se[0]["fetched"], b.String()) {
		t.Fatalf("sender fetched %v", se[0]["fetched"])
	}

	id2, _, _, err := d.ingestCASObject(a, strings.NewReader("other"), "")
	if err != nil {
		t.Fatal(err)
	}
	oid2 := hex.EncodeToString(id2[:])
	if _, err := d.execChatSend(context.Background(), a.String(), b.String(), "", "", oid2, ""); err != nil {
		t.Fatal(err)
	}
	got, err = d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries = got["entries"].([]map[string]any)
	if len(entries) != 2 || entries[1]["name"] != oid2+".bin" {
		t.Fatalf("%v", entries)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		if _, _, ok := d.lookupLocalObject(b, id2); ok {
			rec, _ := d.casRec(a, id2)
			if fetchedHas(rec.Served, b.String()) {
				break
			}
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fetchedHas(v any, aid string) bool {
	switch xs := v.(type) {
	case []string:
		for _, s := range xs {
			if s == aid {
				return true
			}
		}
	case []any:
		for _, x := range xs {
			if s, ok := x.(string); ok && s == aid {
				return true
			}
		}
	}
	return false
}

func u64ptr(n uint64) *uint64 { return &n }

func TestChat_readOmitAfterSeqReturnsNewestPage(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}
	const n, limit = 12, 5
	for i := 0; i < n; i++ {
		if _, err := d.execChatSend(context.Background(), a.String(), b.String(), strconv.Itoa(i), "", "", ""); err != nil {
			t.Fatal(err)
		}
	}

	tail, err := d.execChatRead(b.String(), a.String(), nil, limit)
	if err != nil {
		t.Fatal(err)
	}
	entries := tail["entries"].([]map[string]any)
	if len(entries) != limit {
		t.Fatalf("omit after_seq: n=%d, want %d", len(entries), limit)
	}
	if tail["total"] != n {
		t.Fatalf("total=%v, want %d", tail["total"], n)
	}
	if tail["has_more"] != false {
		t.Fatalf("tail has_more=%v, want false", tail["has_more"])
	}
	if tail["has_older"] != true {
		t.Fatalf("tail has_older=%v, want true", tail["has_older"])
	}
	if tail["scanned_to"] != uint64(n) {
		t.Fatalf("scanned_to=%v, want %d", tail["scanned_to"], n)
	}
	if entries[0]["idx"] != uint64(n-limit+1) || entries[0]["body"] != strconv.Itoa(n-limit) {
		t.Fatalf("tail first=%v", entries[0])
	}
	if entries[limit-1]["body"] != strconv.Itoa(n-1) {
		t.Fatalf("tail last=%v", entries[limit-1])
	}

	oldest, err := d.execChatRead(b.String(), a.String(), u64ptr(0), limit)
	if err != nil {
		t.Fatal(err)
	}
	old := oldest["entries"].([]map[string]any)
	if len(old) != limit || old[0]["idx"] != uint64(1) || old[0]["body"] != "0" {
		t.Fatalf("after_seq=0: %v", old)
	}
	if oldest["has_more"] != true || oldest["has_older"] != false || oldest["scanned_to"] != uint64(limit) || oldest["total"] != n {
		t.Fatalf("after_seq=0 meta %v", oldest)
	}

	full, err := d.execChatRead(b.String(), a.String(), nil, n)
	if err != nil {
		t.Fatal(err)
	}
	if full["has_more"] != false || full["has_older"] != false || full["scanned_to"] != uint64(n) {
		t.Fatalf("limit>=total meta %v", full)
	}

	code, httpTail := doJSON(t, d, http.MethodGet, "/agents/"+b.String()+"/chat/peers/"+a.String()+"?limit=5", "")
	if code != http.StatusOK {
		t.Fatalf("GET omit after_seq status %d %v", code, httpTail)
	}
	httpEntries, _ := httpTail["entries"].([]any)
	if len(httpEntries) != limit {
		t.Fatalf("HTTP omit after_seq n=%d", len(httpEntries))
	}
	first, _ := httpEntries[0].(map[string]any)
	if first["body"] != strconv.Itoa(n-limit) {
		t.Fatalf("HTTP tail first=%v", first)
	}
	if httpTail["has_older"] != true || httpTail["has_more"] != false {
		t.Fatalf("HTTP tail flags %v", httpTail)
	}
	code, httpOld := doJSON(t, d, http.MethodGet, "/agents/"+b.String()+"/chat/peers/"+a.String()+"?after_seq=0&limit=5", "")
	if code != http.StatusOK {
		t.Fatalf("GET after_seq=0 status %d %v", code, httpOld)
	}
	oldEntries, _ := httpOld["entries"].([]any)
	oldFirst, _ := oldEntries[0].(map[string]any)
	if oldFirst["body"] != "0" {
		t.Fatalf("HTTP after_seq=0 first=%v", oldFirst)
	}
}

func TestChat_epochResetAndMultiInstanceEndToEnd(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}

	evCh, cancel := d.bus.Subscribe(Filter{AID: b, Types: []string{"chat.received"}})
	defer cancel()

	// 1. First instance sends contiguous seq=1, 2 under epoch1.
	out1, err := d.execChatSend(context.Background(), a.String(), b.String(), "m1", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	out2, err := d.execChatSend(context.Background(), a.String(), b.String(), "m2", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ep1, _ := out1["epoch"].(uint64)
	if ep1 == 0 || ep1 > (1<<53)-1 || out1["seq"] != uint64(1) {
		t.Fatalf("out1=%v", out1)
	}
	if out2["epoch"] != ep1 || out2["seq"] != uint64(2) {
		t.Fatalf("out2=%v want epoch=%d seq=2", out2, ep1)
	}
	for wantSeq := uint64(1); wantSeq <= 2; wantSeq++ {
		select {
		case ev := <-evCh:
			data, _ := ev.Data.(map[string]any)
			if data["epoch"] != ep1 || data["seq"] != wantSeq {
				t.Fatalf("event=%v want epoch=%d seq=%d", data, ep1, wantSeq)
			}
		case <-time.After(time.Second):
			t.Fatalf("missing chat.received seq=%d", wantSeq)
		}
	}
	if _, err := d.execChatMarkRead(b.String(), a.String(), 0); err != nil {
		t.Fatal(err)
	}

	// 2. Sender wipes local per-peer log (reinstall / remove+readd) and sends again.
	//    Must allocate new epoch2 != ep1 and start cleanly at seq=1 without colliding on b.
	sta, err := d.chatStore(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := sta.Delete(b); err != nil {
		t.Fatal(err)
	}
	if err := sta.SetMutual(b); err != nil {
		t.Fatal(err)
	}
	out3, err := d.execChatSend(context.Background(), a.String(), b.String(), "m1", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	ep2, _ := out3["epoch"].(uint64)
	if ep2 == 0 || ep2 == ep1 || out3["seq"] != uint64(1) {
		t.Fatalf("after reset out3=%v (old ep1=%d)", out3, ep1)
	}
	select {
	case ev := <-evCh:
		data, _ := ev.Data.(map[string]any)
		if data["epoch"] != ep2 || data["seq"] != uint64(1) {
			t.Fatalf("reset event=%v want (%d, 1)", data, ep2)
		}
	case <-time.After(time.Second):
		t.Fatal("missing chat.received after sender reset")
	}

	// 3. Exact retransmission of (ep2, 1) must dedup cleanly and emit NO second event.
	replay, err := chat.EncodeMsg(chat.Msg{Epoch: ep2, Seq: 1, TS: 1_798_070_000_000, K: chat.MsgText, Body: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	consumed, res := d.consumeEnvelope(b, a, chat.KindMsg, replay)
	if !consumed || res.Code != protocol.EnvelopeOK {
		t.Fatalf("replay consumed=%v res=%+v", consumed, res)
	}
	select {
	case ev := <-evCh:
		t.Fatalf("replay emitted duplicate chat.received: %+v", ev)
	case <-time.After(80 * time.Millisecond):
	}

	// 4. Concurrent second device / instance ep3 sends seq=1 and seq=3 (gap at 2).
	const ep3 uint64 = 987654321
	for _, seq := range []uint64{1, 3} {
		raw, err := chat.EncodeMsg(chat.Msg{Epoch: ep3, Seq: seq, TS: 1_798_070_001_000 + int64(seq), K: chat.MsgText, Body: "dev2"})
		if err != nil {
			t.Fatal(err)
		}
		consumed, res := d.consumeEnvelope(b, a, chat.KindMsg, raw)
		if !consumed || res.Code != protocol.EnvelopeOK {
			t.Fatalf("ep3 seq=%d consumed=%v res=%+v", seq, consumed, res)
		}
		select {
		case <-evCh:
		case <-time.After(time.Second):
			t.Fatalf("missing chat.received ep3 seq=%d", seq)
		}
	}

	got, err := d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	if got["total"] != 5 || got["unread_count"] != 3 {
		t.Fatalf("total=%v unread=%v want 5 / 3", got["total"], got["unread_count"])
	}
	entries := got["entries"].([]map[string]any)
	// Verify receiver exposes exact (epoch, seq) so callers can see ep3 jumped 1 -> 3.
	if entries[3]["epoch"] != ep3 || entries[3]["seq"] != uint64(1) || entries[4]["epoch"] != ep3 || entries[4]["seq"] != uint64(3) {
		t.Fatalf("unexpected ep3 entries: %+v %+v", entries[3], entries[4])
	}

	// 5. chatWake(sendPull=true) must always emit Pull.After == 0 (never cross-epoch MaxInSeq).
	var pullBody []byte
	d.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		if kind == chat.KindPull {
			pullBody = append([]byte(nil), body...)
		}
		return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
	}
	d.chatWake(context.Background(), b, a, true)
	p, err := chat.DecodePull(pullBody)
	if err != nil || p.After != 0 {
		t.Fatalf("chatWake pull=%+v raw=%q err=%v; want After=0", p, string(pullBody), err)
	}
}

func TestChat_legacyConflictAcceptsMarksAndSendsAsyncHint(t *testing.T) {
	d := newTestDaemon(t)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	if _, err := d.execChatRequest(context.Background(), a.String(), b.String(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.execChatAccept(context.Background(), b.String(), a.String()); err != nil {
		t.Fatal(err)
	}

	var nowUnix atomic.Int64
	nowUnix.Store(1_798_100_000)
	d.chats.legacyHintMu.Lock()
	d.chats.legacyHintNow = func() time.Time { return time.Unix(nowUnix.Load(), 0) }
	d.chats.legacyHintMu.Unlock()

	type hintSend struct {
		local   a2al.Address
		remote  a2al.Address
		kind    string
		persist bool
		msg     chat.Msg
	}
	hintCh := make(chan hintSend, 8)
	var failNext atomic.Bool
	d.chatDeliverHook = func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error) {
		if kind == chat.KindMsg {
			m, err := chat.DecodeMsg(body)
			if err != nil {
				t.Errorf("decode hint: %v", err)
			}
			hintCh <- hintSend{local: local, remote: remote, kind: kind, persist: persist, msg: m}
			if failNext.Load() {
				return EnvelopeResult{Code: protocol.EnvelopeDenied}, nil
			}
		}
		return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
	}

	sendRaw := func(m chat.Msg) EnvelopeResult {
		t.Helper()
		raw, err := chat.EncodeMsg(m)
		if err != nil {
			t.Fatal(err)
		}
		consumed, res := d.consumeEnvelope(b, a, chat.KindMsg, raw)
		if !consumed {
			t.Fatalf("not consumed: %+v", res)
		}
		return res
	}

	// 1. Seed legacy seq=1 and seq=2 without conflict -> no hint sent.
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 1, TS: 1000, K: chat.MsgText, Body: "old-1"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("seed 1: %+v", res)
	}
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 2, TS: 1001, K: chat.MsgText, Body: "old-2"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("seed 2: %+v", res)
	}
	select {
	case h := <-hintCh:
		t.Fatalf("unexpected hint on clean legacy messages: %+v", h)
	case <-time.After(60 * time.Millisecond):
	}

	// 2. Wiped old peer sends colliding (epoch=0, seq=1) with different body:
	//    receiver accepts (EnvelopeOK), marks legacy_conflict=true, and async-sends seq=0 hint.
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 1, TS: 2000, K: chat.MsgText, Body: "wiped-1"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("conflict must return EnvelopeOK to avoid old flush HOL block: %+v", res)
	}
	select {
	case h := <-hintCh:
		if h.local != b || h.remote != a || h.persist {
			t.Fatalf("unexpected hint meta: %+v", h)
		}
		if h.msg.Epoch != 0 || h.msg.Seq != 0 || h.msg.K != chat.MsgText || h.msg.Body != legacyUpgradeHintText {
			t.Fatalf("unexpected hint payload: %+v", h.msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing async legacy upgrade hint")
	}

	// Verify b's read log has both old-1 (no legacy_conflict) and wiped-1 (legacy_conflict=true),
	// and b's outbound DirOut / Unsent was NOT polluted by the out-of-band hint.
	got, err := d.execChatRead(b.String(), a.String(), u64ptr(0), 20)
	if err != nil {
		t.Fatal(err)
	}
	entries := got["entries"].([]map[string]any)
	if len(entries) != 3 {
		t.Fatalf("want 3 entries on b, got %+v", entries)
	}
	if _, has := entries[0]["legacy_conflict"]; has {
		t.Fatalf("clean entry must omit legacy_conflict: %+v", entries[0])
	}
	if entries[2]["body"] != "wiped-1" || entries[2]["legacy_conflict"] != true {
		t.Fatalf("conflict entry mismatch: %+v", entries[2])
	}
	stb, err := d.chatStore(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(stb.Unsent(a)) != 0 {
		t.Fatalf("out-of-band hint must not create unsent outbound rec: %+v", stb.Unsent(a))
	}
	for _, e := range entries {
		if e["dir"] == chat.DirOut {
			t.Fatalf("out-of-band hint must not append DirOut to b log: %+v", e)
		}
	}

	// Wait briefly for deferred cooldown write.
	deadline := time.Now().Add(time.Second)
	for {
		d.chats.legacyHintMu.Lock()
		active := d.chats.legacyHintActive[b.String()+"|"+a.String()]
		d.chats.legacyHintMu.Unlock()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("hint goroutine did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 3. Second conflict within 24h cooldown is still accepted + marked, but sends NO second hint.
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 2, TS: 2001, K: chat.MsgText, Body: "wiped-2"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("second conflict: %+v", res)
	}
	select {
	case h := <-hintCh:
		t.Fatalf("cooldown violated, got extra hint: %+v", h)
	case <-time.After(60 * time.Millisecond):
	}

	// 4. Advance clock past 24h cooldown; simulate failed delivery -> enters 1m backoff, not 24h.
	nowUnix.Add(int64((25 * time.Hour).Seconds()))
	failNext.Store(true)
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 1, TS: 3000, K: chat.MsgText, Body: "wiped-3"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("third conflict: %+v", res)
	}
	select {
	case <-hintCh:
	case <-time.After(2 * time.Second):
		t.Fatal("missing post-cooldown hint attempt")
	}
	deadline = time.Now().Add(time.Second)
	for {
		d.chats.legacyHintMu.Lock()
		active := d.chats.legacyHintActive[b.String()+"|"+a.String()]
		d.chats.legacyHintMu.Unlock()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("failed hint goroutine did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	failNext.Store(false)
	// Within 1m failure backoff -> suppressed.
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 1, TS: 3001, K: chat.MsgText, Body: "wiped-4"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("fourth conflict: %+v", res)
	}
	select {
	case h := <-hintCh:
		t.Fatalf("backoff violated: %+v", h)
	case <-time.After(60 * time.Millisecond):
	}
	// Past 1m failure backoff -> retries and succeeds.
	nowUnix.Add(int64((2 * time.Minute).Seconds()))
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 1, TS: 3002, K: chat.MsgText, Body: "wiped-5"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("fifth conflict: %+v", res)
	}
	select {
	case h := <-hintCh:
		if h.msg.Seq != 0 || h.msg.Body != legacyUpgradeHintText {
			t.Fatalf("unexpected retry hint: %+v", h.msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("missing retry hint after backoff")
	}

	// 5. Delivering seq=0 twice with different bodies to a new receiver must NEVER trigger a hint back.
	nowUnix.Add(int64((48 * time.Hour).Seconds()))
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 0, TS: 4000, K: chat.MsgText, Body: "hint-a"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("seq=0 a: %+v", res)
	}
	if res := sendRaw(chat.Msg{Epoch: 0, Seq: 0, TS: 4001, K: chat.MsgText, Body: "hint-b"}); res.Code != protocol.EnvelopeOK {
		t.Fatalf("seq=0 b: %+v", res)
	}
	select {
	case h := <-hintCh:
		t.Fatalf("seq=0 must never trigger conflict hint back: %+v", h)
	case <-time.After(60 * time.Millisecond):
	}
}
