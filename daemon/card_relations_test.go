// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func doJSONReq(t *testing.T, url, method string, body any) (int, map[string]any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func TestCASRelations_PutDeleteCapAndPersistence(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// 512 KiB HD avatar_full: exceeds 256 KiB public cap (413) but allowed in relations (200).
	hdBytes := bytes.Repeat([]byte("H"), 512<<10)
	hdID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(hdBytes), "avatar_full.webp")
	if err != nil {
		t.Fatal(err)
	}
	hdHex := hex.EncodeToString(hdID[:])
	if code, _ := doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hdHex+"/public", http.MethodPut, nil); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("512KiB PUT /public code=%d, want 413", code)
	}
	code, res := doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hdHex+"/relations", http.MethodPut, nil)
	if code != http.StatusOK || res["relations"] != true || int(res["size"].(float64)) != len(hdBytes) {
		t.Fatalf("512KiB PUT /relations code=%d res=%v", code, res)
	}

	// Exact 2 MiB boundary succeeds and persists.
	exactBytes := bytes.Repeat([]byte("R"), casRelationsMaxBytes)
	exactID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(exactBytes), "exact2m.bin")
	if err != nil {
		t.Fatal(err)
	}
	exactHex := hex.EncodeToString(exactID[:])
	code, res = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+exactHex+"/relations", http.MethodPut, nil)
	if code != http.StatusOK || res["relations"] != true {
		t.Fatalf("2MiB PUT /relations code=%d res=%v", code, res)
	}
	idx, err := d.loadCasIndex(holder)
	if err != nil {
		t.Fatal(err)
	}
	if !idx.recs[exactHex].Relations {
		t.Fatal("relations flag was not persisted in cas-map.json")
	}

	// 2 MiB + 1 byte is rejected with 413.
	overBytes := bytes.Repeat([]byte("O"), casRelationsMaxBytes+1)
	overID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(overBytes), "over2m.bin")
	if err != nil {
		t.Fatal(err)
	}
	code, _ = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hex.EncodeToString(overID[:])+"/relations", http.MethodPut, nil)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("2MiB+1 PUT /relations code=%d, want 413", code)
	}
	if d.casObjectIsRelations(holder, overID) {
		t.Fatal("oversized object must not be marked relations")
	}

	// Mutated file -> 410; missing -> 404; DELETE -> idempotent 200.
	mutPath := filepath.Join(d.cfg.FilesRoot, "mut-rel.bin")
	if err := os.WriteFile(mutPath, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	mutID, _, _, err := d.registerLocalObject(holder, mutPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mutPath, []byte("abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hex.EncodeToString(mutID[:])+"/relations", http.MethodPut, nil); code != http.StatusGone {
		t.Fatalf("mutated PUT /relations code=%d, want 410", code)
	}
	var missing [32]byte
	missing[0] = 0x99
	if code, _ = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hex.EncodeToString(missing[:])+"/relations", http.MethodPut, nil); code != http.StatusNotFound {
		t.Fatalf("missing PUT /relations code=%d, want 404", code)
	}
	code, res = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hdHex+"/relations", http.MethodDelete, nil)
	if code != http.StatusOK || res["relations"] != false {
		t.Fatalf("DELETE /relations code=%d res=%v", code, res)
	}
	if d.casObjectIsRelations(holder, hdID) {
		t.Fatal("relations still true after DELETE")
	}
	code, res = doJSONReq(t, srv.URL+"/agents/"+holder.String()+"/cas/"+hdHex+"/relations", http.MethodDelete, nil)
	if code != http.StatusOK || res["relations"] != false {
		t.Fatalf("idempotent DELETE /relations code=%d res=%v", code, res)
	}
}

func TestCASRelations_ChatMutualAndRevocation(t *testing.T) {
	d := newTestDaemon(t)
	d.cfg.FilesRoot = t.TempDir()
	holder := newTestAgent(t, d)
	friend := newTestAgent(t, d)
	pending := newTestAgent(t, d)
	stranger := newTestAgent(t, d)

	e := d.reg.Get(holder)
	e.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultDeny}
	if err := d.reg.Put(e); err != nil {
		t.Fatal(err)
	}

	relBytes := bytes.Repeat([]byte("F"), 300<<10) // 300 KiB > 256 KiB public cap
	relID, _, _, err := d.ingestCASObject(holder, bytes.NewReader(relBytes), "avatar_full.webp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.setCASRelations(holder, relID, true); err != nil {
		t.Fatal(err)
	}
	privID, _, _, err := d.ingestCASObject(holder, bytes.NewReader([]byte("never-shared")), "priv.bin")
	if err != nil {
		t.Fatal(err)
	}

	st, err := d.chatStore(holder)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutOutPending(pending); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMutual(friend); err != nil {
		t.Fatal(err)
	}

	// Stranger & pending invite get 403; mutual friend gets 200 with exact 300 KiB.
	if ok, status, _ := casGetRoundtrip(t, d, holder, stranger, relID, ""); !ok || status != http.StatusForbidden {
		t.Fatalf("stranger relID ok=%v status=%d, want 403", ok, status)
	}
	if ok, status, _ := casGetRoundtrip(t, d, holder, pending, relID, ""); !ok || status != http.StatusForbidden {
		t.Fatalf("pending relID ok=%v status=%d, want 403", ok, status)
	}
	ok, status, body := casGetRoundtrip(t, d, holder, friend, relID, "")
	if !ok || status != http.StatusOK || len(body) != len(relBytes) {
		t.Fatalf("mutual friend relID ok=%v status=%d len=%d", ok, status, len(body))
	}

	// Unmarked private object still returns 403 even for mutual friend.
	if ok, status, _ := casGetRoundtrip(t, d, holder, friend, privID, ""); !ok || status != http.StatusForbidden {
		t.Fatalf("mutual friend unmarked privID ok=%v status=%d, want 403", ok, status)
	}

	// ACL.Deny overrides mutual relation.
	e = d.reg.Get(holder)
	e.ACL.Deny = []registry.ACLEntry{{AID: friend.String()}}
	if err := d.reg.Put(e); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := casGetRoundtrip(t, d, holder, friend, relID, ""); ok {
		t.Fatal("ACL.Deny must block even mutual friend")
	}
	e.ACL.Deny = nil
	if err := d.reg.Put(e); err != nil {
		t.Fatal(err)
	}

	// chat_remove (Delete from roster) revokes access immediately.
	if err := st.Delete(friend); err != nil {
		t.Fatal(err)
	}
	if ok, status, _ := casGetRoundtrip(t, d, holder, friend, relID, ""); !ok || status != http.StatusForbidden {
		t.Fatalf("removed friend relID ok=%v status=%d, want 403", ok, status)
	}
}

func TestGroupSharesGroup_O1ReverseIndexAndInstantRevocation(t *testing.T) {
	d := newTestDaemon(t)
	d.groups = newGroupManager(d.dataDir, d.log)
	a := newTestAgent(t, d)
	b := newTestAgent(t, d)
	c := newTestAgent(t, d)
	pending := newTestAgent(t, d)
	stranger := newTestAgent(t, d)

	gid1, _ := mustGroupTwo(t, d, a, b)
	sA1, err := d.groups.Open(a, gid1)
	if err != nil {
		t.Fatal(err)
	}
	privA := d.reg.Get(a).OpPriv

	// Propose invite (RolePending only) does NOT establish relation.
	prop, err := group.NewEntry(privA, a, sA1.Heads(), group.KindProposeInvite, group.WithBody(group.EncodeMemberBody(pending)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sA1.Append(prop, nil); err != nil {
		t.Fatal(err)
	}

	// Cold lazy-load query builds O(1) index from disk/open stores.
	if !d.groups.SharesGroup(a, b) {
		t.Fatal("expected a and b to share gid1")
	}
	if d.groups.SharesGroup(a, pending) {
		t.Fatal("RolePending must not count as shared group relation")
	}
	if d.groups.SharesGroup(a, stranger) {
		t.Fatal("stranger must not share group with a")
	}
	if d.groups.SharesGroup(a, a) {
		t.Fatal("self must return false")
	}

	// Live KindInvite updates reverse index immediately via callback.
	invC, err := group.NewEntry(privA, a, sA1.Heads(), group.KindInvite, group.WithBody(group.EncodeMemberBody(c)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sA1.Append(invC, nil); err != nil {
		t.Fatal(err)
	}
	if !d.groups.SharesGroup(a, c) {
		t.Fatal("expected live KindInvite to make SharesGroup(a, c) true")
	}

	// Live KindRevoke removes c immediately.
	revC, err := group.NewEntry(privA, a, sA1.Heads(), group.KindRevoke, group.WithBody(group.EncodeMemberBody(c)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sA1.Append(revC, nil); err != nil {
		t.Fatal(err)
	}
	if d.groups.SharesGroup(a, c) {
		t.Fatal("expected live KindRevoke to revoke SharesGroup(a, c) immediately")
	}

	// Add second shared group gid2 with b; revoking b from gid1 keeps relation via gid2,
	// then Drop(a, gid2) immediately clears relation.
	gid2, _ := mustGroupTwo(t, d, a, b)
	revB1, err := group.NewEntry(privA, a, sA1.Heads(), group.KindRevoke, group.WithBody(group.EncodeMemberBody(b)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sA1.Append(revB1, nil); err != nil {
		t.Fatal(err)
	}
	if !d.groups.SharesGroup(a, b) {
		t.Fatal("expected SharesGroup(a, b) to remain true via gid2")
	}
	if err := d.groups.Drop(a, gid2); err != nil {
		t.Fatal(err)
	}
	if d.groups.SharesGroup(a, b) {
		t.Fatal("expected Drop(a, gid2) to revoke SharesGroup(a, b) immediately")
	}

	// Fresh GroupManager reloads from disk accurately (cold restart check).
	gm2 := newGroupManager(d.dataDir, d.log)
	if gm2.SharesGroup(a, b) || gm2.SharesGroup(a, c) {
		t.Fatal("reloaded GroupManager must reflect revoked/dropped memberships")
	}
	// Create a fresh group for a new member b2 who then self-leaves; verify b2's perspective revokes immediately.
	b2 := newTestAgent(t, d)
	gid3, _ := mustGroupTwo(t, d, a, b2)
	if !gm2.SharesGroup(b2, a) {
		t.Fatal("expected b2 to share gid3 with a on reloaded GroupManager")
	}
	sB3, err := gm2.Open(b2, gid3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		gm2.mu.Lock()
		for _, st := range gm2.open {
			_ = st.Close()
		}
		gm2.mu.Unlock()
	})
	privB2 := d.reg.Get(b2).OpPriv
	leaveB2, err := group.NewEntry(privB2, b2, sB3.Heads(), group.KindRevoke, group.WithBody(group.EncodeMemberBody(b2)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sB3.Append(leaveB2, nil); err != nil {
		t.Fatal(err)
	}
	if gm2.SharesGroup(b2, a) {
		t.Fatal("expected local self-leave to revoke SharesGroup(b2, a) immediately")
	}

	// Verify that an in-flight membership callback holding a dropped store
	// (whose Members() still returns cached members after Close) must NEVER write
	// the dropped group back into relPeers.
	b3 := newTestAgent(t, d)
	gid4, _ := mustGroupTwo(t, d, a, b3)
	sA4, err := d.groups.Open(a, gid4)
	if err != nil {
		t.Fatal(err)
	}
	if !d.groups.SharesGroup(a, b3) {
		t.Fatal("expected a and b3 to share gid4 before Drop")
	}
	if err := d.groups.Drop(a, gid4); err != nil {
		t.Fatal(err)
	}
	if d.groups.SharesGroup(a, b3) {
		t.Fatal("expected Drop(a, gid4) to clear SharesGroup(a, b3)")
	}
	d.groups.refreshGroupRelations(a, gid4, sA4)
	if d.groups.SharesGroup(a, b3) {
		t.Fatal("stale callback on dropped store must not re-insert group into relPeers")
	}
}

func TestRelationCard_LocalCRUDAndDHTIsolation(t *testing.T) {
	d := newTestDaemon(t)
	aid := newTestAgent(t, d)
	srv := httptest.NewServer(d.routes())
	defer srv.Close()

	// Unset initially.
	code, res := doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodGet, nil)
	if code != http.StatusOK || res["card_hash"] != "" || int64(res["ts"].(float64)) != 0 {
		t.Fatalf("initial GET /card code=%d res=%v", code, res)
	}

	// Invalid hash rejected with 400.
	if code, _ = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodPut, map[string]string{"card_hash": "short"}); code != http.StatusBadRequest {
		t.Fatalf("invalid hash PUT /card code=%d, want 400", code)
	}

	// Valid 64-hex (uppercase normalized to lowercase) succeeds and persists.
	rawHash := strings.Repeat("AB", 32)
	wantHash := strings.ToLower(rawHash)
	code, res = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodPut, map[string]string{"card_hash": rawHash})
	if code != http.StatusOK || res["card_hash"] != wantHash || int64(res["ts"].(float64)) <= 0 {
		t.Fatalf("PUT /card code=%d res=%v", code, res)
	}
	code, res = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodGet, nil)
	if code != http.StatusOK || res["card_hash"] != wantHash {
		t.Fatalf("GET /card after PUT code=%d res=%v", code, res)
	}

	// Structural DHT isolation: relation-card.json never feeds RecType 0x02 profile payload.
	if _, hasData := buildAgentProfilePayload(d.reg.Get(aid)); hasData {
		t.Fatal("relation card pointer must never leak into RecType 0x02 AgentProfilePayload")
	}

	// Empty card_hash via PUT clears back to "".
	code, res = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodPut, map[string]string{"card_hash": ""})
	if code != http.StatusOK || res["card_hash"] != "" {
		t.Fatalf("PUT empty /card code=%d res=%v", code, res)
	}

	// Set again then DELETE clears idempotently.
	if code, _ = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodPut, map[string]string{"card_hash": wantHash}); code != http.StatusOK {
		t.Fatalf("re-PUT /card code=%d", code)
	}
	code, res = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodDelete, nil)
	if code != http.StatusOK || res["card_hash"] != "" {
		t.Fatalf("DELETE /card code=%d res=%v", code, res)
	}
	// Delete idempotency + nodeAddr card.get always denied even if in chat roster.
	code, res = doJSONReq(t, srv.URL+"/agents/"+aid.String()+"/card", http.MethodDelete, nil)
	if code != http.StatusOK || res["card_hash"] != "" {
		t.Fatalf("idempotent DELETE /card code=%d res=%v", code, res)
	}
	stNode, err := d.chatStore(d.nodeAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := stNode.SetMutual(aid); err != nil {
		t.Fatal(err)
	}
	if consumed, envRes := d.onCardGet(d.nodeAddr, aid, envelopeKindCardGet, nil); !consumed || envRes.Code != protocol.EnvelopeDenied {
		t.Fatalf("nodeAddr card.get consumed=%v code=%d, want true+EnvelopeDenied", consumed, envRes.Code)
	}
}

func TestRelationCard_EndToEndTwoDaemonsQUIC_ZeroChatPollution(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Holder daemon (personal non-public AID with ACL.Default=deny, zero 0x02 profile).
	dHolder := newTestDaemon(t)
	dHolder.cfg.FilesRoot = t.TempDir()
	dHolder.groups = newGroupManager(dHolder.dataDir, dHolder.log)
	holder := newTestAgent(t, dHolder)
	eh := dHolder.reg.Get(holder)
	eh.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultDeny}
	if err := dHolder.reg.Put(eh); err != nil {
		t.Fatal(err)
	}
	if err := dHolder.h.RegisterDelegatedAgent(holder, eh.OpPriv, eh.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			ac, err := dHolder.h.Accept(ctx)
			if err != nil {
				return
			}
			go dHolder.serveGatewayConn(ctx, ac)
		}
	}()

	// Caller daemon with 4 identities: mutual friend, group-only co-member, stranger, deniedFriend.
	dCaller := newTestDaemon(t)
	dCaller.cfg.FilesRoot = t.TempDir()
	dCaller.connPool = newModeAConnPool(func(cctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		opts := host.DialOptions{DisableRelay: noRelay}
		if user {
			return dCaller.h.ConnectUserFor(cctx, local, remote, er, opts)
		}
		return dCaller.h.ConnectFromRecordFor(cctx, local, remote, er, opts)
	}, dCaller.log)

	regCaller := func() a2al.Address {
		a := newTestAgent(t, dCaller)
		ea := dCaller.reg.Get(a)
		if err := dCaller.h.RegisterDelegatedAgent(a, ea.OpPriv, ea.DelegationCBOR); err != nil {
			t.Fatal(err)
		}
		return a
	}
	friend := regCaller()
	groupPeer := regCaller()
	stranger := regCaller()
	deniedFriend := regCaller()

	if _, err := dCaller.h.Node().PingIdentity(ctx, dHolder.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := dHolder.h.Node().PingIdentity(ctx, dCaller.h.DHTLocalAddr()); err != nil {
		t.Fatal(err)
	}
	if err := dHolder.h.PublishEndpointForAgent(ctx, holder, 1, 300); err != nil {
		t.Fatal(err)
	}

	// Set up relations on holder: friend (mutual), deniedFriend (mutual + ACL.Deny), groupPeer (group co-member only).
	stH, err := dHolder.chatStore(holder)
	if err != nil {
		t.Fatal(err)
	}
	if err := stH.SetMutual(friend); err != nil {
		t.Fatal(err)
	}
	if err := stH.SetMutual(deniedFriend); err != nil {
		t.Fatal(err)
	}
	eh = dHolder.reg.Get(holder)
	eh.ACL.Deny = []registry.ACLEntry{{AID: deniedFriend.String()}}
	if err := dHolder.reg.Put(eh); err != nil {
		t.Fatal(err)
	}
	sRoom, err := dHolder.groups.Create(holder, eh.OpPriv, "work-room")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sRoom.Close() })
	invGP, err := group.NewEntry(eh.OpPriv, holder, sRoom.Heads(), group.KindInvite, group.WithBody(group.EncodeMemberBody(groupPeer)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sRoom.Append(invGP, nil); err != nil {
		t.Fatal(err)
	}

	// Upload opaque card JSON, small avatar (8 KiB), and HD avatar_full (400 KiB); mark all 3 relations.
	avatarThumb := bytes.Repeat([]byte("T"), 8<<10)
	avatarFull := bytes.Repeat([]byte("F"), 400<<10)
	thumbID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader(avatarThumb), "thumb.webp")
	if err != nil {
		t.Fatal(err)
	}
	fullID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader(avatarFull), "full.webp")
	if err != nil {
		t.Fatal(err)
	}
	cardBody, _ := json.Marshal(map[string]any{
		"name":        "SemiPublic Alice",
		"brief":       "friends and team only",
		"avatar":      "cas:" + hex.EncodeToString(thumbID[:]),
		"avatar_full": "cas:" + hex.EncodeToString(fullID[:]),
	})
	cardID, _, _, err := dHolder.ingestCASObject(holder, bytes.NewReader(cardBody), "agent.json")
	if err != nil {
		t.Fatal(err)
	}
	cardHex := hex.EncodeToString(cardID[:])
	for _, id := range [][32]byte{cardID, thumbID, fullID} {
		if _, err := dHolder.setCASRelations(holder, id, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dHolder.setRelationCard(holder, cardHex); err != nil {
		t.Fatal(err)
	}

	srvCaller := httptest.NewServer(dCaller.routes())
	defer srvCaller.Close()

	// 1. Stranger & deniedFriend both get 403 on card query AND 403 on relations CAS.
	for _, who := range []a2al.Address{stranger, deniedFriend} {
		code, _ := doJSONReq(t, srvCaller.URL+"/agents/"+who.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
		if code != http.StatusForbidden {
			t.Fatalf("unauthorized peer %s card query code=%d, want 403", who, code)
		}
		resp, gerr := http.Get(srvCaller.URL + "/agents/" + who.String() + "/cas/" + cardHex + "?hint=" + holder.String() + "&direct_only=1")
		if gerr != nil {
			t.Fatal(gerr)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("unauthorized peer %s CAS code=%d, want 403", who, resp.StatusCode)
		}
	}

	// 2. Mutual friend queries card (~80B a2en) -> 200, then fetches card JSON, thumb, and 400KiB avatar_full!
	code, res := doJSONReq(t, srvCaller.URL+"/agents/"+friend.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
	if code != http.StatusOK || res["card_hash"] != cardHex || res["peer"] != holder.String() {
		t.Fatalf("friend card query code=%d res=%v", code, res)
	}
	resp, err := http.Get(srvCaller.URL + "/agents/" + friend.String() + "/cas/" + cardHex + "?hint=" + holder.String() + "&max_bytes=16384&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	gotCard, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotCard, cardBody) {
		t.Fatalf("friend card JSON status=%d len=%d", resp.StatusCode, len(gotCard))
	}
	// Auto-fetch guard (64 KiB) blocks 400 KiB avatar_full with 413; explicit tap (2 MiB) succeeds with 200.
	resp, err = http.Get(srvCaller.URL + "/agents/" + friend.String() + "/cas/" + hex.EncodeToString(fullID[:]) + "?hint=" + holder.String() + "&max_bytes=65536&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("friend avatar_full max_bytes=65536 status=%d, want 413", resp.StatusCode)
	}
	resp, err = http.Get(srvCaller.URL + "/agents/" + friend.String() + "/cas/" + hex.EncodeToString(fullID[:]) + "?hint=" + holder.String() + "&max_bytes=2097152&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	gotFull, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotFull, avatarFull) {
		t.Fatalf("friend avatar_full tap status=%d len=%d", resp.StatusCode, len(gotFull))
	}

	// 3. Group co-member (NON-friend!) queries card and fetches relations CAS cleanly.
	code, res = doJSONReq(t, srvCaller.URL+"/agents/"+groupPeer.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
	if code != http.StatusOK || res["card_hash"] != cardHex {
		t.Fatalf("groupPeer card query code=%d res=%v", code, res)
	}
	resp, err = http.Get(srvCaller.URL + "/agents/" + groupPeer.String() + "/cas/" + hex.EncodeToString(thumbID[:]) + "?hint=" + holder.String() + "&max_bytes=65536&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	gotThumb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotThumb, avatarThumb) {
		t.Fatalf("groupPeer thumb status=%d len=%d", resp.StatusCode, len(gotThumb))
	}

	// 4. Zero IM pollution: 0 chat messages, 0 unread, 0 pending invites.
	if stH.TotalUnread() != 0 || stH.InPendingCount() != 0 {
		t.Fatalf("card.get must not pollute chat unread/invites: unread=%d invites=%d", stH.TotalUnread(), stH.InPendingCount())
	}
	if recs, _, _ := stH.Read(friend, 0, 10); len(recs) != 0 {
		t.Fatalf("card.get must not write log.cbor: len=%d", len(recs))
	}

	// 5. Explicit clear returns empty card_hash (200) so clients clear local cache.
	if _, err := dHolder.setRelationCard(holder, ""); err != nil {
		t.Fatal(err)
	}
	code, res = doJSONReq(t, srvCaller.URL+"/agents/"+friend.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
	if code != http.StatusOK || res["card_hash"] != "" {
		t.Fatalf("cleared card query code=%d res=%v", code, res)
	}

	// 6. Revoking group membership & removing friend immediately turn queries into 403.
	revGP, err := group.NewEntry(eh.OpPriv, holder, sRoom.Heads(), group.KindRevoke, group.WithBody(group.EncodeMemberBody(groupPeer)))
	if err != nil {
		t.Fatal(err)
	}
	if err := sRoom.Append(revGP, nil); err != nil {
		t.Fatal(err)
	}
	if err := stH.Delete(friend); err != nil {
		t.Fatal(err)
	}
	for _, who := range []a2al.Address{groupPeer, friend} {
		code, _ = doJSONReq(t, srvCaller.URL+"/agents/"+who.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
		if code != http.StatusForbidden {
			t.Fatalf("post-revoke peer %s card query code=%d, want 403", who, code)
		}
	}

	// 7. direct_only=1 passes noRelay=true and maps host.ErrRelayRequired to 412 without fallback.
	var dialNoRelay atomic.Int32
	dCaller.connPool = newModeAConnPool(func(_ context.Context, _, _ a2al.Address, _ *protocol.EndpointRecord, noRelay bool, _ bool) (quic.Connection, bool, error) {
		if noRelay {
			dialNoRelay.Store(1)
			return nil, false, host.ErrRelayRequired
		}
		dialNoRelay.Store(2)
		return nil, false, errors.New("unexpected non-direct dial")
	}, dCaller.log)
	code, res = doJSONReq(t, srvCaller.URL+"/agents/"+friend.String()+"/peers/"+holder.String()+"/card?direct_only=1", http.MethodGet, nil)
	if code != http.StatusPreconditionFailed || res["error"] != "relay_required" || dialNoRelay.Load() != 1 {
		t.Fatalf("direct_only=1 relay_required code=%d res=%v dialNoRelay=%d", code, res, dialNoRelay.Load())
	}
}
