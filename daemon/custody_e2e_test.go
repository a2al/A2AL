// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func newRealQUICTestDaemon(t *testing.T) (*Daemon, context.CancelFunc) {
	t.Helper()
	d := newTestDaemon(t)
	d.connPool = newModeAConnPool(func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		opts := host.DialOptions{DisableRelay: noRelay}
		return d.h.ConnectFromRecordFor(ctx, local, remote, er, opts)
	}, d.log)
	d.connPool.setOnConnCached(func(local, remote a2al.Address, conn quic.Connection) {
		go d.serveDialerReverseConn(local, remote, conn)
	})
	d.connPool.setOnLive(d.notePathLive)

	ctx, cancel := context.WithCancel(context.Background())
	go d.gatewayAcceptLoop(ctx)
	t.Cleanup(cancel)
	return d, cancel
}

func registerDelegatedTestAgent(t *testing.T, d *Daemon) a2al.Address {
	t.Helper()
	aid := newTestAgent(t, d)
	e := d.reg.Get(aid)
	if err := d.h.RegisterDelegatedAgent(aid, e.OpPriv, e.DelegationCBOR); err != nil {
		t.Fatalf("RegisterDelegatedAgent: %v", err)
	}
	return aid
}

func publishLocalEndpointInto(t *testing.T, targetDaemon *Daemon, targetAID a2al.Address, dstDaemons ...*Daemon) {
	t.Helper()
	ep := protocol.EndpointPayload{
		Endpoints: []string{fmt.Sprintf("quic://%s", targetDaemon.h.QUICLocalAddr().String())},
		NatType:   protocol.NATFullCone,
	}
	now := time.Now()
	var (
		sr  protocol.SignedRecord
		err error
	)
	if targetAID == targetDaemon.nodeAddr {
		// Node identity signs directly via Host.PublishEndpointBuilt → read from local store.
		if err := targetDaemon.h.PublishEndpointBuilt(context.Background(), ep, uint64(now.UnixNano()), 3600); err != nil {
			t.Fatalf("PublishEndpointBuilt: %v", err)
		}
		recs := targetDaemon.h.Node().LocalStoreGet(a2al.NodeIDFromAddress(targetAID), protocol.RecTypeEndpoint)
		if len(recs) == 0 {
			t.Fatalf("node endpoint missing from local store")
		}
		sr = recs[0]
	} else {
		e := targetDaemon.reg.Get(targetAID)
		if e == nil {
			t.Fatalf("agent %s not registered", targetAID)
		}
		sr, err = protocol.SignEndpointRecordDelegated(e.OpPriv, e.DelegationCBOR, targetAID, ep, uint64(now.UnixNano()), uint64(now.Unix()), 3600)
		if err != nil {
			t.Fatalf("SignEndpointRecordDelegated: %v", err)
		}
	}
	key := a2al.NodeIDFromAddress(targetAID)
	for _, dst := range dstDaemons {
		if err := dst.h.Node().LocalStorePut(key, sr); err != nil {
			t.Fatalf("seed endpoint into dst store: %v", err)
		}
	}
}

func TestCustodyM1a_EndToEnd_SingleSidedNonOverlappingOnline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Three real QUIC daemons: always-on PC custodian, Alice (mobile), Bob (mobile without custodian).
	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)

	// Only PC's endpoint is discoverable by Alice & Bob. Alice & Bob NEVER have
	// each other's 0x01 endpoints (strict non-overlapping online windows).
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)

	// 1. PC enables custody hosting and mints a pairing voucher for Alice.
	enabled := true
	if _, err := pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable custody host: %v", err)
	}
	vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice Phone"})
	if err != nil {
		t.Fatalf("create voucher: %v", err)
	}
	voucherStr, _ := vOut["voucher"].(string)
	if voucherStr == "" {
		t.Fatal("empty voucher string")
	}

	// 2. Alice binds the voucher over REAL QUIC (a2cb) and exports her contact card URI.
	bindOut, err := aliceD.execCustodyBind(ctx, alice.String(), voucherStr)
	if err != nil {
		t.Fatalf("alice bind voucher: %v", err)
	}
	cardURI, _ := bindOut["card_uri"].(string)
	if cardURI == "" {
		t.Fatal("empty card_uri")
	}
	// Verify a2r2 0x0A CustodyStream capability was advertised by PC on Stream 0.
	if conn := aliceD.connPool.getLiveFor(alice, pc.nodeAddr, aliceD.disableRelayDefault()); conn == nil || !aliceD.h.PeerCustodyStream(conn) {
		t.Fatalf("expected live pooled conn to PC with a2r2 0x0A CustodyStream capability")
	}

	// 3. [Alice OFFLINE] Bob (zero custodians) scans Alice's card URI and sends chat_request.
	reqOut, err := bobD.execChatRequest(ctx, bob.String(), cardURI, "Hi Alice, offline invite!")
	if err != nil {
		t.Fatalf("bob chat_request via card URI: %v", err)
	}
	if reqOut["state"] != chat.StateOutPending {
		t.Fatalf("bob state = %v, want out_pending", reqOut["state"])
	}

	// 4. [Bob OFFLINE] Alice wakes up, syncs her own custodian, receives invite & Bob's opPub.
	syncA1, err := aliceD.execCustodySync(ctx, alice.String(), false)
	if err != nil {
		t.Fatalf("alice sync 1: %v", err)
	}
	if syncA1["fetched_own"].(int) < 1 {
		t.Fatalf("expected alice to fetch invite, got %+v", syncA1)
	}
	stA, _ := aliceD.chatStore(alice)
	if e, ok := stA.Get(bob); !ok || e.State != chat.StateInPending || e.Note != "Hi Alice, offline invite!" {
		t.Fatalf("alice roster unexpected after sync: ok=%v entry=%+v", ok, e)
	}

	// 5. [Bob OFFLINE] Alice accepts Bob and immediately sends a message (single-sided stage to PC!).
	accOut, err := aliceD.execChatAccept(ctx, alice.String(), bob.String())
	if err != nil {
		t.Fatalf("alice chat_accept: %v", err)
	}
	if accOut["state"] != chat.StateMutual {
		t.Fatalf("alice state=%v want mutual", accOut["state"])
	}
	sendA, err := aliceD.execChatSend(ctx, alice.String(), bob.String(), "Welcome Bob! Staged on my PC.", "", "", "")
	if err != nil {
		t.Fatalf("alice chat_send: %v", err)
	}
	if sendA["status"] != chat.StatusLocal {
		t.Fatalf("single-sided staged message must keep status=local, got %+v", sendA)
	}
	if staged, _ := sendA["staged"].(bool); !staged {
		t.Fatalf("expected staged=true on single-sided custody send, got %+v", sendA)
	}
	// chat_read also surfaces staged: true while still local.
	readA1, err := aliceD.execChatRead(alice.String(), bob.String(), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	entriesA1 := readA1["entries"].([]map[string]any)
	if len(entriesA1) != 1 || entriesA1[0]["status"] != chat.StatusLocal || entriesA1[0]["staged"] != true {
		t.Fatalf("unexpected alice chat_read before pickup: %+v", entriesA1)
	}

	// 6. [Alice OFFLINE] Bob wakes up, checks offline peer custodians → picks up accept + message!
	syncB, err := bobD.execCustodySync(ctx, bob.String(), true)
	if err != nil {
		t.Fatalf("bob sync offline peers: %v", err)
	}
	if syncB["picked_peers"].(int) < 2 {
		t.Fatalf("expected bob to pick up accept + msg from Alice's PC, got %+v", syncB)
	}
	stB, _ := bobD.chatStore(bob)
	if e, ok := stB.Get(alice); !ok || e.State != chat.StateMutual {
		t.Fatalf("bob should now be mutual with alice: ok=%v entry=%+v", ok, e)
	}
	readB, err := bobD.execChatRead(bob.String(), alice.String(), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	entriesB := readB["entries"].([]map[string]any)
	if len(entriesB) != 1 || entriesB[0]["body"] != "Welcome Bob! Staged on my PC." {
		t.Fatalf("unexpected bob chat_read: %+v", entriesB)
	}

	// 7. [Alice OFFLINE] Bob replies → drops into Alice's PC → immediately status=sent!
	sendB, err := bobD.execChatSend(ctx, bob.String(), alice.String(), "Got it! Replying offline.", "", "", "")
	if err != nil {
		t.Fatalf("bob chat_send: %v", err)
	}
	if sendB["status"] != chat.StatusSent {
		t.Fatalf("drop into peer custodian must report status=sent, got %+v", sendB)
	}

	// 8. [Bob OFFLINE] Alice wakes up → syncs own PC → receives Bob's reply, sees
	// her staged message transition from local(staged) → sent, AND receives real-time
	// chat.status SSE event on d.bus for open UI threads.
	statusCh, cancelStatus := aliceD.bus.Subscribe(Filter{AID: alice, Types: []string{"chat.status"}})
	defer cancelStatus()
	syncA2, err := aliceD.execCustodySync(ctx, alice.String(), false)
	if err != nil {
		t.Fatalf("alice sync 2: %v", err)
	}
	if syncA2["fetched_own"].(int) < 1 || syncA2["acked_staged"].(int) != 1 {
		t.Fatalf("expected fetched_own>=1 and acked_staged=1, got %+v", syncA2)
	}
	select {
	case ev := <-statusCh:
		data, _ := ev.Data.(map[string]any)
		if ev.Type != "chat.status" || data["peer"] != bob.String() || data["status"] != chat.StatusSent {
			t.Fatalf("unexpected chat.status event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected chat.status SSE event after staged message promoted to sent")
	}
	readA2, err := aliceD.execChatRead(alice.String(), bob.String(), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	entriesA2 := readA2["entries"].([]map[string]any)
	if len(entriesA2) != 2 {
		t.Fatalf("expected 2 entries on alice, got %d: %+v", len(entriesA2), entriesA2)
	}
	if entriesA2[0]["status"] != chat.StatusSent {
		t.Fatalf("expected alice's earlier staged message promoted to sent, got %+v", entriesA2[0])
	}
	if _, stillStaged := entriesA2[0]["staged"]; stillStaged {
		t.Fatalf("expected staged flag cleared after promotion to sent: %+v", entriesA2[0])
	}
	if entriesA2[1]["body"] != "Got it! Replying offline." {
		t.Fatalf("unexpected second entry on alice: %+v", entriesA2[1])
	}
}

func TestCustodyM1a_OnlineDirectSkipsCustodian(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)

	// Everyone is online and directly reachable.
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)
	publishLocalEndpointInto(t, aliceD, alice, bobD)
	publishLocalEndpointInto(t, bobD, bob, aliceD)

	enabled := true
	_, _ = pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled})
	vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	bindOut, err := aliceD.execCustodyBind(ctx, alice.String(), vOut["voucher"].(string))
	if err != nil {
		t.Fatal(err)
	}

	// Establish mutual friendship directly while online.
	if _, err := bobD.execChatRequest(ctx, bob.String(), bindOut["card_uri"].(string), "direct hi"); err != nil {
		t.Fatalf("direct chat_request: %v", err)
	}
	if _, err := aliceD.execChatAccept(ctx, alice.String(), bob.String()); err != nil {
		t.Fatalf("direct chat_accept: %v", err)
	}

	// Send while both online → must go direct via QUIC a2en, zero custody storage on PC.
	sendOut, err := bobD.execChatSend(ctx, bob.String(), alice.String(), "direct live hello", "", "", "")
	if err != nil {
		t.Fatalf("direct chat_send: %v", err)
	}
	if sendOut["status"] != chat.StatusSent {
		t.Fatalf("expected status=sent, got %+v", sendOut)
	}
	readA, err := aliceD.execChatRead(alice.String(), bob.String(), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	entries := readA["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["body"] != "direct live hello" {
		t.Fatalf("expected direct message on alice, got %+v", entries)
	}

	// Check PC stored 0 messages.
	hs, _ := pc.custodyHostStore()
	clients := hs.ListClients()
	if len(clients) != 1 || clients[0].UsedMsgs != 0 {
		t.Fatalf("expected PC custody box unused when online direct works, got %+v", clients)
	}
}

func TestCustodyM1a_HTTPInspectNoHeartbeatAndRevoke(t *testing.T) {
	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	alice := registerDelegatedTestAgent(t, aliceD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD)

	// HTTP inspect GET /agents/{aid}/custody must NOT record a heartbeat.
	srvAlice := httptest.NewServer(aliceD.routes())
	defer srvAlice.Close()
	resp, err := http.Get(srvAlice.URL + "/agents/" + alice.String() + "/custody")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /agents/{aid}/custody status=%d", resp.StatusCode)
	}
	if aliceD.aidHasHeartbeat(alice) {
		t.Fatalf("HTTP inspect GET /agents/{aid}/custody must not record heartbeat")
	}

	// Enable hosting and mint voucher via HTTP on PC (/node/custody*).
	srvPC := httptest.NewServer(pc.routes())
	defer srvPC.Close()
	reqPatch, _ := http.NewRequest(http.MethodPatch, srvPC.URL+"/node/custody", bytes.NewBufferString(`{"enabled":true}`))
	reqPatch.Header.Set("Content-Type", "application/json")
	pResp, err := http.DefaultClient.Do(reqPatch)
	if err != nil {
		t.Fatal(err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /node/custody status=%d", pResp.StatusCode)
	}

	gResp, err := http.Get(srvPC.URL + "/node/custody")
	if err != nil {
		t.Fatal(err)
	}
	_ = gResp.Body.Close()
	if gResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /node/custody status=%d", gResp.StatusCode)
	}

	vResp, err := http.Post(srvPC.URL+"/node/custody/vouchers", "application/json", bytes.NewBufferString(`{"label":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	var vBody map[string]any
	_ = json.NewDecoder(vResp.Body).Decode(&vBody)
	_ = vResp.Body.Close()
	voucher, _ := vBody["voucher"].(string)
	if voucher == "" {
		t.Fatalf("expected voucher from POST /node/custody/vouchers, got %+v", vBody)
	}

	// Bind Alice via HTTP POST /agents/{aid}/custody/bind.
	bResp, err := http.Post(srvAlice.URL+"/agents/"+alice.String()+"/custody/bind", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"voucher":%q}`, voucher)))
	if err != nil {
		t.Fatal(err)
	}
	_ = bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /agents/{aid}/custody/bind status=%d", bResp.StatusCode)
	}

	// Revoke Alice on PC via DELETE /node/custody/clients/{owner_aid} → subsequent Put rejected.
	reqRevoke, _ := http.NewRequest(http.MethodDelete, srvPC.URL+"/node/custody/clients/"+alice.String(), nil)
	reqRevoke.Header.Set("Content-Type", "application/json")
	rResp, err := http.DefaultClient.Do(reqRevoke)
	if err != nil {
		t.Fatal(err)
	}
	_ = rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /node/custody/clients/{owner_aid} status=%d", rResp.StatusCode)
	}

	// Unbind on Alice via POST /agents/{aid}/custody/unbind (no DELETE-with-body).
	uResp, err := http.Post(srvAlice.URL+"/agents/"+alice.String()+"/custody/unbind", "application/json", bytes.NewBufferString(fmt.Sprintf(`{"uri":%q}`, custody.FormatCustodianURI(pc.nodeAddr))))
	if err != nil {
		t.Fatal(err)
	}
	var uBody map[string]any
	_ = json.NewDecoder(uResp.Body).Decode(&uBody)
	_ = uResp.Body.Close()
	if uResp.StatusCode != http.StatusOK || uBody["removed"] != true {
		t.Fatalf("POST /agents/{aid}/custody/unbind status=%d body=%+v", uResp.StatusCode, uBody)
	}

	_, bobPriv, bob := genTestEd25519(t)
	alicePub, _ := aliceD.h.AgentPublicKey(alice)
	sealed, err := protocol.SealEnvelope(bobPriv, bob, nil, alice, alicePub, "chat.msg", []byte(`{"body":"x"}`), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hs, _ := pc.custodyHostStore()
	if _, _, code, _ := hs.Put(alice, bob, alice, sealed, 0, nil); code != protocol.CustodyDenied {
		t.Fatalf("expected CustodyDenied after client revoke, got %d", code)
	}
}

func TestCustodyM1a_PerAIDCustodyHostIsolationAndRepublish(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)

	custAgent := registerDelegatedTestAgent(t, pc)
	otherAgent := registerDelegatedTestAgent(t, pc)
	alice := registerDelegatedTestAgent(t, aliceD)

	// Foreign AID not owned by this daemon must be rejected.
	enabled := true
	if _, err := pc.execCustodyHostConfigFor(alice, custody.HostConfigPatch{Enabled: &enabled}); err == nil {
		t.Fatal("expected error when configuring hosting for foreign AID not owned by daemon")
	}

	// Enable Offline Post independently on delegated Agent AID (custAgent), while
	// pc.nodeAddr and otherAgent remain disabled. Even with node AutoPublish=false,
	// enabling a delegated Agent Offline Post must trigger immediate publish.
	pc.cfg.AutoPublish = false
	enablePubDone := make(chan uint64, 1)
	pc.testPublishEndpointForAgent = func(_ context.Context, aid a2al.Address, seq uint64, _ uint32) error {
		if aid == custAgent {
			select {
			case enablePubDone <- seq:
			default:
			}
		}
		return nil
	}
	pc.testRepublishAgentServices = func(context.Context, *registry.Entry) {}

	cfgOut, err := pc.execCustodyHostConfigFor(custAgent, custody.HostConfigPatch{Enabled: &enabled})
	if err != nil {
		t.Fatalf("enable hosting on delegated agent: %v", err)
	}
	wantURI := custody.FormatCustodianURI(custAgent)
	if cfgOut["host_aid"] != custAgent.String() || cfgOut["custodian_uri"] != wantURI {
		t.Fatalf("unexpected host config output: %+v", cfgOut)
	}
	select {
	case seq := <-enablePubDone:
		if seq != 1 {
			t.Fatalf("expected immediate publish seq=1 on agent custody enable, got %d", seq)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected immediate async execAgentPublish on agent custody enable even with AutoPublish=false")
	}
	// Clear heartbeat recorded by explicit execAgentPublish to simulate post-restart
	// zero-heartbeat state before verifying autopublish liveness below.
	pc.heartbeatMu.Lock()
	delete(pc.heartbeatAt, custAgent)
	pc.heartbeatMu.Unlock()

	// GET /node/custody and GET /agents/{aid}/custody/host inspect must NOT record
	// heartbeat AND must NOT create directories/files or populate agentHosts on disk.
	srvPC := httptest.NewServer(pc.routes())
	defer srvPC.Close()
	nResp, err := http.Get(srvPC.URL + "/node/custody")
	if err != nil {
		t.Fatal(err)
	}
	_ = nResp.Body.Close()
	if nResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /node/custody status=%d", nResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(pc.dataDir, "custody", "boxes")); !os.IsNotExist(err) {
		t.Fatalf("GET /node/custody must not create custody/boxes when disabled, stat err=%v", err)
	}
	hResp, err := http.Get(srvPC.URL + "/agents/" + otherAgent.String() + "/custody/host")
	if err != nil {
		t.Fatal(err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /agents/{aid}/custody/host status=%d", hResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(pc.dataDir, "custody", "hosts", hex.EncodeToString(otherAgent[:]))); !os.IsNotExist(err) {
		t.Fatalf("GET /agents/{aid}/custody/host must not create host dir when disabled, stat err=%v", err)
	}
	pc.custody.mu.Lock()
	_, inMap := pc.custody.agentHosts[otherAgent]
	pc.custody.mu.Unlock()
	if inMap {
		t.Fatal("GET /agents/{aid}/custody/host must not instantiate disabled agent in agentHosts map")
	}
	pc.heartbeatMu.Lock()
	_, otherHB := pc.heartbeatAt[otherAgent]
	pc.heartbeatMu.Unlock()
	if otherHB {
		t.Fatal("GET /agents/{aid}/custody/host must not record heartbeat")
	}

	// GET /agents reports custody_host_enabled=true ONLY on custAgent.
	list := pc.execAgentsList()
	seenCust, seenOther := false, false
	for _, item := range list {
		if item["aid"] == custAgent.String() {
			seenCust = true
			if item["custody_host_enabled"] != true {
				t.Fatalf("expected custody_host_enabled=true for custAgent, got %+v", item)
			}
		}
		if item["aid"] == otherAgent.String() {
			seenOther = true
			if _, ok := item["custody_host_enabled"]; ok {
				t.Fatalf("otherAgent should not report custody_host_enabled, got %+v", item)
			}
		}
	}
	if !seenCust || !seenOther {
		t.Fatalf("expected both agents in execAgentsList")
	}

	// Autopublish liveness: custAgent stays alive without service_tcp or heartbeat;
	// otherAgent does NOT; stale-record migration zero-sentinel still halts custAgent.
	if !pc.agentAliveForRepublish(pc.reg.Get(custAgent)) {
		t.Fatal("active agent Offline Post must remain alive for autopublish without service_tcp/heartbeat")
	}
	if pc.agentAliveForRepublish(pc.reg.Get(otherAgent)) {
		t.Fatal("unrelated agent without service_tcp/heartbeat must not be marked alive")
	}
	pc.heartbeatMu.Lock()
	pc.heartbeatAt[custAgent] = time.Time{} // stale-record migration sentinel
	pc.heartbeatMu.Unlock()
	if pc.agentAliveForRepublish(pc.reg.Get(custAgent)) {
		t.Fatal("stale-record zero sentinel must still halt autopublish on migration")
	}
	pc.heartbeatMu.Lock()
	delete(pc.heartbeatAt, custAgent)
	pc.heartbeatMu.Unlock()

	// Voucher minted by custAgent points to custAgent (not pc.nodeAddr) and is returned in status list.
	vOut, err := pc.execCustodyVoucherCreateFor(custAgent, custody.VoucherCreateReq{Label: "DelegatedBox"})
	if err != nil {
		t.Fatalf("create voucher: %v", err)
	}
	voucherStr, _ := vOut["voucher"].(string)
	vPayload, err := custody.DecodeVoucher(voucherStr)
	if err != nil || vPayload.URI != wantURI {
		t.Fatalf("voucher URI=%q err=%v, want %q", vPayload.URI, err, wantURI)
	}
	stOut, err := pc.execCustodyHostStatusFor(custAgent)
	if err != nil {
		t.Fatalf("host status: %v", err)
	}
	vList, _ := stOut["vouchers"].([]custody.VoucherRecord)
	if len(vList) != 1 || vList[0].Voucher != voucherStr {
		t.Fatalf("expected active voucher string in status list, got %+v", vList)
	}

	// Publish all 3 local identities of PC into Alice's store so Alice can dial each over real QUIC.
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD)
	publishLocalEndpointInto(t, pc, custAgent, aliceD)
	publishLocalEndpointInto(t, pc, otherAgent, aliceD)

	// Strict per-AID isolation over real QUIC:
	// pc.nodeAddr and otherAgent (both disabled) MUST deny a2cb Bind!
	bindReq := protocol.CustodyReq{
		Op:       protocol.CustodyOpBind,
		BoxOwner: alice[:],
		Auth:     &protocol.CustodyAuth{Kind: protocol.CustodyAuthVoucher, Data: []byte(vPayload.Token)},
	}
	respNode, err := aliceD.custodyRPC(ctx, alice, pc.nodeAddr, bindReq)
	if err != nil {
		t.Fatalf("custodyRPC to pc.nodeAddr: %v", err)
	}
	if respNode.Code != protocol.CustodyDenied {
		t.Fatalf("expected CustodyDenied when dialing disabled pc.nodeAddr, got code=%d", respNode.Code)
	}
	respOther, err := aliceD.custodyRPC(ctx, alice, otherAgent, bindReq)
	if err != nil {
		t.Fatalf("custodyRPC to otherAgent: %v", err)
	}
	if respOther.Code != protocol.CustodyDenied {
		t.Fatalf("expected CustodyDenied when dialing disabled otherAgent, got code=%d", respOther.Code)
	}

	// Dialing custAgent succeeds end-to-end!
	bindOut, err := aliceD.execCustodyBind(ctx, alice.String(), voucherStr)
	if err != nil {
		t.Fatalf("bind against delegated custAgent: %v", err)
	}
	card, err := custody.ParsePeerOrCard(bindOut["card_uri"].(string))
	if err != nil || len(card.Routes) != 1 || card.Routes[0].URI != wantURI {
		t.Fatalf("unexpected card routes after delegated bind: err=%v card=%+v", err, card)
	}

	// Node can ALSO independently enable its own Offline Post at the exact same time
	// without affecting custAgent's box!
	if _, err := pc.execCustodyHostConfigFor(pc.nodeAddr, custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable node host concurrently: %v", err)
	}
	nodeSt, _ := pc.execCustodyHostStatusFor(pc.nodeAddr)
	if clients, _ := nodeSt["clients"].([]custody.ClientBoxSummary); len(clients) != 0 {
		t.Fatalf("node host box must stay isolated from custAgent clients, got %d", len(clients))
	}
	agentSt, _ := pc.execCustodyHostStatusFor(custAgent)
	if clients, _ := agentSt["clients"].([]custody.ClientBoxSummary); len(clients) != 1 {
		t.Fatalf("custAgent host box should still have 1 client, got %d", len(clients))
	}
}

func TestCustodyM1a_OutOfOrderMsgBeforeAcceptNotDropped(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)

	enabled := true
	_, _ = pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled})
	vOut, err := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice"})
	if err != nil {
		t.Fatal(err)
	}
	bindOut, err := aliceD.execCustodyBind(ctx, alice.String(), vOut["voucher"].(string))
	if err != nil {
		t.Fatal(err)
	}

	// Bob imports Alice's card and puts Alice in out_pending (not mutual yet).
	if _, err := bobD.execChatRequest(ctx, bob.String(), bindOut["card_uri"].(string), "hi"); err != nil {
		t.Fatal(err)
	}

	// Deliberately stage chat.msg BEFORE chat.accept in Alice's PC box (BoxSeq=1 msg, BoxSeq=2 accept).
	bobPub, err := bobD.h.AgentPublicKey(bob)
	if err != nil {
		t.Fatal(err)
	}
	msgBody, err := chat.EncodeMsg(chat.Msg{Epoch: 7, Seq: 1, TS: time.Now().UnixMilli(), K: chat.MsgText, Body: "out-of-order hello"})
	if err != nil {
		t.Fatal(err)
	}
	sealedMsg, err := aliceD.h.SealEnvelopeFor(alice, bob, bobPub, chat.KindMsg, msgBody)
	if err != nil {
		t.Fatal(err)
	}
	sealedAcc, err := aliceD.h.SealEnvelopeFor(alice, bob, bobPub, chat.KindAccept, chat.EncodeEmpty())
	if err != nil {
		t.Fatal(err)
	}
	hs, _ := pc.custodyHostStore()
	seqMsg, _, code, _ := hs.Put(alice, alice, bob, sealedMsg, 0, nil)
	if code != protocol.CustodyOK {
		t.Fatalf("stage msg first failed: code=%d seq=%d", code, seqMsg)
	}
	seqAcc, _, code, _ := hs.Put(alice, alice, bob, sealedAcc, 0, nil)
	if code != protocol.CustodyOK || seqAcc <= seqMsg {
		t.Fatalf("stage accept second failed: code=%d seqAcc=%d seqMsg=%d", code, seqAcc, seqMsg)
	}

	// Bob syncs offline peers ONCE: seq=1 (msg) must NOT be dropped when initially denied;
	// seq=2 (accept) promotes Bob to mutual, then 1-shot retry delivers seq=1 cleanly!
	syncB, err := bobD.execCustodySync(ctx, bob.String(), true)
	if err != nil {
		t.Fatalf("bob sync: %v", err)
	}
	if syncB["picked_peers"].(int) != 2 {
		t.Fatalf("expected picked_peers=2 (accept + retried msg), got %+v", syncB)
	}
	readB, err := bobD.execChatRead(bob.String(), alice.String(), nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	entries := readB["entries"].([]map[string]any)
	if len(entries) != 1 || entries[0]["body"] != "out-of-order hello" {
		t.Fatalf("expected out-of-order message preserved and delivered, got %+v", entries)
	}
	if left, _, _, _ := hs.Fetch(alice, bob, 0, 10); len(left) != 0 {
		t.Fatalf("expected 0 items remaining for bob after clean Ack, got %d", len(left))
	}
}

func TestCustodyM1a_StrangerAsyncRoutesDeniedAndCardNoGlobalPoison(t *testing.T) {
	ctx := context.Background()
	d, _ := newRealQUICTestDaemon(t)
	agentA := registerDelegatedTestAgent(t, d)
	agentB := registerDelegatedTestAgent(t, d)

	bobPub, bobPriv, bob := genTestEd25519(t)
	fakePub, _, _ := genTestEd25519(t)
	_, _, evilPC := genTestEd25519(t)

	// 1. Non-contact stranger sending async.routes MUST be denied.
	rawRoutes := fmt.Sprintf(`{"ver":1,"route_seq":99,"routes":[{"uri":%q}]}`, custody.FormatCustodianURI(evilPC))
	_, res := d.onAsyncRoutes(agentA, bob, custody.KindAsyncRoutes, []byte(rawRoutes))
	if res.Code != protocol.EnvelopeDenied {
		t.Fatalf("expected stranger async.routes denied, got code=%d", res.Code)
	}
	csA, _ := d.custodyClientStore(agentA)
	if _, ok := csA.PeerRoutes(bob); ok {
		t.Fatalf("stranger routes must not be persisted")
	}

	// 2. Agent A imports a spoofed card URI (?ek=fakePub): MUST NOT pollute host-global
	// peerPubkeys (Agent B / SendMailbox unaffected).
	spoofCard := custody.FormatContactCard(bob, fakePub, []custody.Route{{URI: custody.FormatCustodianURI(evilPC)}})
	if _, err := d.execCustodyCardImport(agentA.String(), spoofCard); err != nil {
		t.Fatalf("import card: %v", err)
	}
	if _, poisoned := d.h.CachedPeerPubkey(bob); poisoned {
		t.Fatal("unverified card import must NEVER write into host-global peerPubkeys")
	}
	if _, err := d.resolveRecipientEncPub(ctx, agentB, bob); err == nil {
		t.Fatal("Agent B must not see Agent A's unverified card ek hint")
	}
	gotA, err := d.resolveRecipientEncPub(ctx, agentA, bob)
	if err != nil || !bytes.Equal(gotA, fakePub) {
		t.Fatalf("Agent A should fall back to its own card ek hint when no verified key exists")
	}

	// 3. Once Bob's real key is cryptographically verified (via OpenSealedEnvelopeFor),
	// resolveRecipientEncPub MUST prefer the verified key over the stale card ek hint!
	aPub, _ := d.h.AgentPublicKey(agentA)
	sealed, err := protocol.SealEnvelope(bobPriv, bob, nil, agentA, aPub, chat.KindDing, chat.EncodeEmpty(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.h.OpenSealedEnvelopeFor(agentA, sealed); err != nil {
		t.Fatalf("OpenSealedEnvelopeFor: %v", err)
	}
	gotAfterVerify, err := d.resolveRecipientEncPub(ctx, agentA, bob)
	if err != nil || !bytes.Equal(gotAfterVerify, bobPub) {
		t.Fatalf("expected verified bobPub to supersede stale card ek hint")
	}
}

func TestCustodyM1a_LivePathHealsMissedBindRoutes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pc, _ := newRealQUICTestDaemon(t)
	aliceD, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	alice := registerDelegatedTestAgent(t, aliceD)
	bob := registerDelegatedTestAgent(t, bobD)

	// Step 1: Alice & Bob are already mutual friends from an earlier session,
	// and Bob is currently offline (no live conn, no 0x01 endpoint in Alice's store).
	stA, _ := aliceD.chatStore(alice)
	stB, _ := bobD.chatStore(bob)
	if err := stA.SetMutual(bob); err != nil {
		t.Fatal(err)
	}
	if err := stB.SetMutual(alice); err != nil {
		t.Fatal(err)
	}

	// Step 2: While Bob is offline, Alice binds her PC custodian.
	// Initial async.routes broadcast cannot reach Bob.
	publishLocalEndpointInto(t, pc, pc.nodeAddr, aliceD, bobD)
	enabled := true
	_, _ = pc.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled})
	vOut, _ := pc.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice"})
	if _, err := aliceD.execCustodyBind(ctx, alice.String(), vOut["voucher"].(string)); err != nil {
		t.Fatalf("alice bind: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	csAlice, _ := aliceD.custodyClientStore(alice)
	if _, need := csAlice.NeedsRoutePush(bob); !need {
		t.Fatal("expected NeedsRoutePush(bob)=true after failed offline broadcast")
	}
	csBob, _ := bobD.custodyClientStore(bob)
	if pr, ok := csBob.PeerRoutes(alice); ok && len(pr.Routes) > 0 {
		t.Fatalf("bob should not know Alice's custodian while offline: %+v", pr)
	}

	// Step 3: Bob comes back online and Alice connects directly → settleChatUnsent
	// on notePathLive caches Bob's verified TLS pubkey and piggybacks Alice's
	// overdue async.routes over the live connection (zero extra dials).
	publishLocalEndpointInto(t, bobD, bob, aliceD)
	conn, err := aliceD.chatDial(ctx, alice, bob)
	if err != nil || conn == nil {
		t.Fatalf("direct reconnect: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pr, ok := csBob.PeerRoutes(alice)
		bobGot := ok && len(pr.Routes) == 1 && pr.Routes[0].URI == custody.FormatCustodianURI(pc.nodeAddr)
		_, okPub := aliceD.h.CachedPeerPubkey(bob)
		_, stillNeed := csAlice.NeedsRoutePush(bob)
		if bobGot && okPub && !stillNeed {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	pr, _ := csBob.PeerRoutes(alice)
	_, okPub := aliceD.h.CachedPeerPubkey(bob)
	_, stillNeed := csAlice.NeedsRoutePush(bob)
	t.Fatalf("expected live reconnect to heal missed bind routes (bob=%+v okPub=%v stillNeed=%v)", pr, okPub, stillNeed)
}

func TestCustodyM1a_SameDaemonLocalShortcut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	d, _ := newRealQUICTestDaemon(t)
	alice := registerDelegatedTestAgent(t, d)

	enabled := true
	if _, err := d.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable host: %v", err)
	}
	vOut, err := d.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "LocalPhone"})
	if err != nil {
		t.Fatalf("create voucher: %v", err)
	}
	voucher := vOut["voucher"].(string)

	bindOut, err := d.execCustodyBind(ctx, alice.String(), voucher)
	if err != nil {
		t.Fatalf("same-daemon bind failed: %v", err)
	}
	cardURI, _ := bindOut["card_uri"].(string)
	if !strings.Contains(cardURI, "via=") || !strings.Contains(cardURI, "bt=") {
		t.Fatalf("expected card_uri with via= and bt=, got %q", cardURI)
	}

	syncOut, err := d.execCustodySync(ctx, alice.String(), false)
	if err != nil {
		t.Fatalf("same-daemon sync failed: %v", err)
	}
	if ownErr, _ := syncOut["own_error"].(string); ownErr != "" {
		t.Fatalf("unexpected own_error on same-daemon sync: %s", ownErr)
	}

	uri := custody.FormatCustodianURI(d.nodeAddr)
	if _, err := d.execCustodyUnbind(ctx, alice.String(), uri); err != nil {
		t.Fatalf("same-daemon unbind failed: %v", err)
	}
	hs, _ := d.custodyHostStore()
	if clients := hs.ListClients(); len(clients) != 0 {
		t.Fatalf("expected 0 clients after same-daemon unbind, got %d", len(clients))
	}
}

func genTestEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := acrypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, aid
}
