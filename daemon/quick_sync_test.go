// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/custody"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/peerscache"
	"github.com/a2al/a2al/protocol"
)

func boolPtr(v bool) *bool { return &v }

func TestSyncOnce_LockedByRunningDaemon(t *testing.T) {
	dir := t.TempDir()
	d, err := New(Config{
		DataDir: dir,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.DisableUPnP = true
			c.AutoPublish = false
			c.SignalListenAddr = "off"
		},
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	defer func() {
		_ = d.h.Close()
		_ = d.lockFile.Close()
	}()

	start := time.Now()
	res, err := SyncOnce(context.Background(), SyncOptions{
		DataDir:       dir,
		SkipBootstrap: true,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("SyncOnce returned error instead of skipped result: %v", err)
	}
	if res.OK || res.SkippedReason != "data_dir_locked" {
		t.Fatalf("unexpected result: %+v, want OK=false SkippedReason=data_dir_locked", res)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("locked SyncOnce took %v, expected immediate exit", elapsed)
	}
}

func TestQuickSession_NoConfigWriteNoDHTPublishAndReleasesLock(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")

	qs, err := OpenQuickSession(context.Background(), QuickSessionOptions{
		DataDir:       dir,
		SkipBootstrap: true,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("OpenQuickSession: %v", err)
	}

	// config.toml must NEVER be created or mutated by QuickSession.
	if _, statErr := os.Stat(cfgPath); !os.IsNotExist(statErr) {
		t.Fatalf("QuickSession must not write config.toml, statErr=%v", statErr)
	}

	// Zero self-published DHT records.
	nid := a2al.NodeIDFromAddress(qs.NodeAddr())
	for _, rt := range []uint8{protocol.RecTypeEndpoint, protocol.RecTypeAgentProfile} {
		if recs := qs.Host().Node().LocalStoreGet(nid, rt); len(recs) != 0 {
			t.Fatalf("unexpected local DHT record type %#x published by QuickSession: %d", rt, len(recs))
		}
	}

	// Second QuickSession against same DataDir must hit ErrDataDirLocked while open.
	if _, lerr := OpenQuickSession(context.Background(), QuickSessionOptions{
		DataDir:       dir,
		SkipBootstrap: true,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	}); !errors.Is(lerr, ErrDataDirLocked) {
		t.Fatalf("concurrent OpenQuickSession err = %v, want ErrDataDirLocked", lerr)
	}

	if err := qs.Close(); err != nil {
		t.Fatalf("qs.Close: %v", err)
	}

	// After Close, lock must be released cleanly.
	qs2, err := OpenQuickSession(context.Background(), QuickSessionOptions{
		DataDir:       dir,
		SkipBootstrap: true,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("re-open QuickSession after Close: %v", err)
	}
	_ = qs2.Close()
}

func TestSyncOnce_CustodyOwnAndPeerSingleSided_NoPrefetch_AndZeroDHTPublish(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Two always-on custodians: pcOwn (Alice's own box), pcPeer (Bob's box for single-sided staging).
	pcOwn, _ := newRealQUICTestDaemon(t)
	pcPeer, _ := newRealQUICTestDaemon(t)
	bobD, _ := newRealQUICTestDaemon(t)

	// Connect pcOwn <-> pcPeer <-> bobD on DHT so pcOwn can answer Resolve for pcPeer too.
	if err := pcPeer.h.Node().BootstrapAddrs(ctx, []net.Addr{pcOwn.h.Node().LocalAddr()}); err != nil {
		t.Fatalf("pcPeer bootstrap pcOwn: %v", err)
	}
	if err := bobD.h.Node().BootstrapAddrs(ctx, []net.Addr{pcOwn.h.Node().LocalAddr()}); err != nil {
		t.Fatalf("bobD bootstrap pcOwn: %v", err)
	}
	publishLocalEndpointInto(t, pcOwn, pcOwn.nodeAddr, pcPeer, bobD)
	publishLocalEndpointInto(t, pcPeer, pcPeer.nodeAddr, pcOwn, bobD)

	enabled := true
	if _, err := pcOwn.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable pcOwn custody host: %v", err)
	}
	if _, err := pcPeer.execCustodyHostConfig(custody.HostConfigPatch{Enabled: &enabled}); err != nil {
		t.Fatalf("enable pcPeer custody host: %v", err)
	}

	// Prepare Alice's mobile DataDir with a delegated agent bound to pcOwn,
	// mutual contact with Bob, and Bob's peer custodian route pointing to pcPeer.
	aliceDir := t.TempDir()
	aliceSetup, err := New(Config{
		DataDir: aliceDir,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.DisableUPnP = true
			c.AutoPublish = false
			c.SignalListenAddr = "off"
		},
	})
	if err != nil {
		t.Fatalf("aliceSetup New: %v", err)
	}
	aliceSetup.connPool = newModeAConnPool(func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		return aliceSetup.h.ConnectFromRecordFor(ctx, local, remote, er, host.DialOptions{DisableRelay: noRelay})
	}, aliceSetup.log)
	publishLocalEndpointInto(t, pcOwn, pcOwn.nodeAddr, aliceSetup)
	publishLocalEndpointInto(t, pcPeer, pcPeer.nodeAddr, aliceSetup)

	alice := registerDelegatedTestAgent(t, aliceSetup)
	bob := registerDelegatedTestAgent(t, bobD)

	// Bind Alice -> pcOwn and Bob -> pcPeer via real QUIC vouchers.
	vAlice, err := pcOwn.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Alice"})
	if err != nil {
		t.Fatalf("voucher Alice: %v", err)
	}
	bindAlice, err := aliceSetup.execCustodyBind(ctx, alice.String(), vAlice["voucher"].(string))
	if err != nil {
		t.Fatalf("alice bind: %v", err)
	}
	vBob, err := pcPeer.execCustodyVoucherCreate(custody.VoucherCreateReq{Label: "Bob"})
	if err != nil {
		t.Fatalf("voucher Bob: %v", err)
	}
	bindBob, err := bobD.execCustodyBind(ctx, bob.String(), vBob["voucher"].(string))
	if err != nil {
		t.Fatalf("bob bind: %v", err)
	}

	// Establish mutual friendship & exchange async custodian routes offline via card URIs.
	if _, err := bobD.execChatRequest(ctx, bob.String(), bindAlice["card_uri"].(string), "hi"); err != nil {
		t.Fatalf("bob chat_request: %v", err)
	}
	if _, err := aliceSetup.execCustodySync(ctx, alice.String(), false); err != nil {
		t.Fatalf("alice initial sync: %v", err)
	}
	if _, err := aliceSetup.execChatAccept(ctx, alice.String(), bob.String()); err != nil {
		t.Fatalf("alice accept: %v", err)
	}
	// Mark Alice's roster mutual and seed Bob's PeerRoutes (pcPeer) into Alice's ClientStore,
	// and mark Bob's roster mutual so Bob can send both own-dropped and single-sided messages.
	bobReg := bobD.reg.Get(bob)
	bobPub := bobReg.OpPriv.Public().(ed25519.PublicKey)
	csAliceSetup, err := aliceSetup.custodyClientStore(alice)
	if err != nil {
		t.Fatalf("aliceSetup custodyClientStore: %v", err)
	}
	if _, err := csAliceSetup.UpsertPeerRoutes(bob, bobPub, 1, []custody.Route{
		{URI: custody.FormatCustodianURI(pcPeer.nodeAddr), Caps: custody.RouteCapEnvelope},
	}, true); err != nil {
		t.Fatalf("UpsertPeerRoutes(bob): %v", err)
	}
	_ = bindBob
	stBob, _ := bobD.chatStore(bob)
	_ = stBob.SetMutual(alice)

	// Shut down Alice's foreground daemon completely and remove config.toml to prove
	// SyncOnce never creates/writes config.toml. Seed peers.cache with pcOwn's DHT addr.
	aliceNodeAddr := aliceSetup.nodeAddr
	aliceSetup.connPool.Close()
	aliceSetup.closeCustody()
	_ = aliceSetup.h.Close()
	_ = aliceSetup.lockFile.Close()
	_ = os.Remove(filepath.Join(aliceDir, "config.toml"))

	if err := peerscache.Save(filepath.Join(aliceDir, "peers.cache"), []string{pcOwn.h.Node().LocalAddr().String()}); err != nil {
		t.Fatalf("save peers.cache: %v", err)
	}

	// While Alice is completely OFFLINE:
	// 1) Bob drops a text message into Alice's own box (pcOwn).
	if _, err := bobD.execChatSend(ctx, bob.String(), alice.String(), "hello offline text", "", "", ""); err != nil {
		t.Fatalf("bob send text: %v", err)
	}
	// 2) Bob drops a file message with CASRef into Alice's own box (pcOwn), testing
	//    InboundBlobRef persistence + ZERO background prefetchObject!
	var fakeObjID [32]byte
	fakeObjID[0] = 0x42
	fakeObjHex := hex.EncodeToString(fakeObjID[:])
	casRefBytes, _ := json.Marshal(custody.EncryptedCASRef{
		Ver:      1,
		ObjectID: fakeObjHex,
		Enc: custody.BlobEncMeta{
			Alg:       custody.BlobAlgAES256GCMChunkedV1,
			ChunkSize: custody.DefaultBlobChunkSize,
			Key:       base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			Nonce:     base64.RawURLEncoding.EncodeToString(make([]byte, 8)),
			PlainSize: 4096,
			EncSize:   4112,
		},
		Sources: []custody.BlobSource{
			{
				URI:       custody.FormatCustodianURI(pcOwn.nodeAddr),
				BoxOwner:  alice.String(),
				BlobID:    fakeObjHex,
				ReadToken: base64.RawURLEncoding.EncodeToString(make([]byte, custody.BlobReadTokenSize)),
			},
		},
	})
	filePayload, _ := chat.EncodeMsg(chat.Msg{
		Epoch:  99,
		Seq:    1,
		TS:     time.Now().UnixMilli(),
		K:      chat.MsgFile,
		Ref:    fakeObjHex,
		Name:   "report.pdf",
		Size:   4096,
		Grant:  "dummy-grant",
		CASRef: casRefBytes,
	})
	if _, err := bobD.deliverViaCustody(ctx, bob, alice, chat.KindMsg, filePayload); err != nil {
		t.Fatalf("bob drop file msg: %v", err)
	}

	// 3) Bob stages a single-sided message directly into Bob's own custodian (pcPeer)
	//    addressed to Alice (tests CheckOfflinePeers -> direct pickupFromPeerCustodian!).
	alicePub, err := bobD.resolveRecipientEncPub(ctx, bob, alice)
	if err != nil {
		t.Fatalf("resolve alice enc pub: %v", err)
	}
	stagedBody, _ := chat.EncodeMsg(chat.Msg{
		Epoch: 100,
		Seq:   1,
		TS:    time.Now().UnixMilli() + 10,
		K:     chat.MsgText,
		Body:  "single-sided staged note",
	})
	sealedStaged, err := bobD.h.SealEnvelopeFor(bob, alice, alicePub, chat.KindMsg, stagedBody)
	if err != nil {
		t.Fatalf("seal staged: %v", err)
	}
	if resp, err := bobD.putWithPowRetry(ctx, bob, pcPeer.nodeAddr, bob, alice, sealedStaged, nil); err != nil || resp.Code != protocol.CustodyOK {
		t.Fatalf("stage into pcPeer: resp=%+v err=%v", resp, err)
	}

	// Run SyncOnce with real FastBootstrap via peers.cache!
	res, err := SyncOnce(ctx, SyncOptions{
		DataDir:           aliceDir,
		AIDs:              []string{alice.String()},
		SyncCustody:       boolPtr(true),
		CheckOfflinePeers: boolPtr(true),
		SyncGroups:        boolPtr(false),
		SyncMailbox:       boolPtr(false),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("SyncOnce 1: %v", err)
	}
	if !res.OK {
		t.Fatalf("SyncOnce 1 not OK: %+v", res)
	}
	if res.DHTPeers < 1 {
		t.Fatalf("expected FastBootstrap to populate DHTPeers >= 1, got %d", res.DHTPeers)
	}
	if len(res.Agents) != 1 {
		t.Fatalf("expected 1 agent result, got %d", len(res.Agents))
	}
	ar := res.Agents[0]
	if ar.CustodyFetched < 2 {
		t.Fatalf("CustodyFetched = %d, want >= 2 (text + file, plus optional async.routes)", ar.CustodyFetched)
	}
	if ar.PeerCustodyFetched != 1 {
		t.Fatalf("PeerCustodyFetched = %d, want 1 (single-sided staged)", ar.PeerCustodyFetched)
	}
	if len(ar.Chats) != 1 || ar.Chats[0].NewCount != 3 || ar.Chats[0].UnreadCount != 3 {
		t.Fatalf("unexpected chat deltas: %+v", ar.Chats)
	}

	// Verify config.toml was NOT created.
	if _, statErr := os.Stat(filepath.Join(aliceDir, "config.toml")); !os.IsNotExist(statErr) {
		t.Fatalf("SyncOnce must not create config.toml, statErr=%v", statErr)
	}

	// Verify ZERO 0x01 endpoint records published for Alice or Alice's node on pcOwn DHT.
	for _, checkAID := range []a2al.Address{alice, aliceNodeAddr} {
		if recs := pcOwn.h.Node().LocalStoreGet(a2al.NodeIDFromAddress(checkAID), protocol.RecTypeEndpoint); len(recs) != 0 {
			t.Fatalf("SyncOnce leaked 0x01 record for %s into custodian DHT!", checkAID)
		}
	}

	// Verify InboundBlobRef persisted locally while blob was NOT prefetched into CAS.
	csAlice, err := custody.OpenClientStore(custody.DefaultClientStorePath(aliceDir, alice))
	if err != nil {
		t.Fatalf("open alice client store: %v", err)
	}
	if !csAlice.HasBlobRef(fakeObjHex) {
		t.Fatal("expected InboundBlobRef to be saved for file message during SyncOnce")
	}

	// Second SyncOnce: boxes were ACKed, so zero newly fetched items, unread remains 3.
	res2, err := SyncOnce(ctx, SyncOptions{
		DataDir:           aliceDir,
		AIDs:              []string{alice.String()},
		SyncCustody:       boolPtr(true),
		CheckOfflinePeers: boolPtr(true),
		SyncGroups:        boolPtr(false),
		SyncMailbox:       boolPtr(false),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("SyncOnce 2: %v", err)
	}
	if !res2.OK || len(res2.Agents) != 1 {
		t.Fatalf("SyncOnce 2 not OK: %+v", res2)
	}
	ar2 := res2.Agents[0]
	if ar2.CustodyFetched != 0 || ar2.PeerCustodyFetched != 0 {
		t.Fatalf("second SyncOnce expected 0 fetched after ACK, got own=%d peer=%d", ar2.CustodyFetched, ar2.PeerCustodyFetched)
	}
	if len(ar2.Chats) != 1 || ar2.Chats[0].NewCount != 0 || ar2.Chats[0].UnreadCount != 3 {
		t.Fatalf("second SyncOnce unexpected chat deltas: %+v", ar2.Chats)
	}
}

func TestSyncOnce_GroupAlignMention_AndMailboxNonConsuming(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Creator daemon also acts as DHT seed holding its own 0x01 and mailbox records.
	creatorD, _ := newRealQUICTestDaemon(t)
	creatorD.groups = newGroupManager(creatorD.dataDir, creatorD.log)
	t.Cleanup(creatorD.groups.CloseAll)
	creator := registerDelegatedTestAgent(t, creatorD)
	publishLocalEndpointInto(t, creatorD, creator, creatorD)

	// Prepare Alice's mobile DataDir with delegated agent + joined group replica.
	aliceDir := t.TempDir()
	aliceSetup, err := New(Config{
		DataDir: aliceDir,
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.DisableUPnP = true
			c.AutoPublish = false
			c.SignalListenAddr = "off"
		},
	})
	if err != nil {
		t.Fatalf("aliceSetup New: %v", err)
	}
	alice := registerDelegatedTestAgent(t, aliceSetup)
	aliceReg := aliceSetup.reg.Get(alice)
	aliceOpPub := aliceReg.OpPriv.Public()

	// Create group on creatorD, invite Alice, join locally on Alice, and append a mention entry.
	creatorReg := creatorD.reg.Get(creator)
	sCreator, err := creatorD.groups.Create(creator, creatorReg.OpPriv, "SyncOnce Room")
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	gid := sCreator.ID()
	invEntry, err := group.NewEntry(creatorReg.OpPriv, creator, sCreator.Heads(), group.KindInvite,
		group.WithBody(group.EncodeMemberBody(alice)),
	)
	if err != nil {
		t.Fatalf("invite entry: %v", err)
	}
	if err := sCreator.Append(invEntry, nil); err != nil {
		t.Fatalf("append invite: %v", err)
	}

	sAlice, err := aliceSetup.groups.Join(alice, gid, creator, "SyncOnce Room")
	if err != nil {
		t.Fatalf("alice join: %v", err)
	}
	// Seed genesis + invite into Alice's local replica so alignRound has active members.
	genEntries, _, _, err := sCreator.Read(0, 10, group.ReadFilter{})
	if err != nil {
		t.Fatalf("read creator entries: %v", err)
	}
	for _, er := range genEntries {
		if err := sAlice.Append(er.Entry, nil); err != nil {
			t.Fatalf("seed entry into alice: %v", err)
		}
	}
	if _, err := sAlice.AdvanceCursor(sAlice.MaxSeq()); err != nil {
		t.Fatalf("advance alice cursor: %v", err)
	}
	aliceSetup.groups.CloseAll()
	_ = aliceSetup.h.Close()
	_ = aliceSetup.lockFile.Close()

	// While Alice is offline, creator appends a message mentioning Alice.
	msgEntry, err := group.NewEntry(creatorReg.OpPriv, creator, sCreator.Heads(), "msg",
		group.WithBody([]byte("hey alice quick sync")),
		group.WithTo(alice),
	)
	if err != nil {
		t.Fatalf("new msg entry: %v", err)
	}
	if err := sCreator.Append(msgEntry, nil); err != nil {
		t.Fatalf("append msg: %v", err)
	}

	// Also place an encrypted DHT mailbox record addressed to Alice in creatorD's DHT store.
	mbPayload, err := protocol.EncodeMailboxPayload(creator, alice, aliceOpPub.(ed25519.PublicKey), protocol.MailboxMsgText, []byte("mailbox hello"))
	if err != nil {
		t.Fatalf("EncodeMailboxPayload: %v", err)
	}
	now := time.Now()
	mbRec, err := protocol.SignRecordDelegated(creatorReg.OpPriv, creatorReg.DelegationCBOR, creator, protocol.RecTypeMailbox, mbPayload, uint64(now.UnixNano()), uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatalf("SignRecordDelegated mailbox: %v", err)
	}
	if err := creatorD.h.PublishMailboxRecord(ctx, alice, mbRec); err != nil {
		t.Fatalf("PublishMailboxRecord: %v", err)
	}

	// Seed peers.cache with creatorD so SyncOnce runs real FastBootstrap.
	if err := peerscache.Save(filepath.Join(aliceDir, "peers.cache"), []string{creatorD.h.Node().LocalAddr().String()}); err != nil {
		t.Fatalf("save peers.cache: %v", err)
	}

	runSync := func() *SyncResult {
		res, serr := SyncOnce(ctx, SyncOptions{
			DataDir:           aliceDir,
			AIDs:              []string{alice.String()},
			SyncCustody:       boolPtr(false),
			CheckOfflinePeers: boolPtr(false),
			SyncGroups:        boolPtr(true),
			SyncMailbox:       boolPtr(true),
			MailboxTimeoutMs:  5000,
			Override: func(c *config.Config) {
				c.ListenAddr = "127.0.0.1:0"
			},
		})
		if serr != nil {
			t.Fatalf("SyncOnce: %v", serr)
		}
		return res
	}

	res1 := runSync()
	if !res1.OK || len(res1.Agents) != 1 {
		b, _ := json.Marshal(res1)
		t.Fatalf("SyncOnce 1 unexpected: %s", string(b))
	}
	ar1 := res1.Agents[0]
	if len(ar1.Groups) != 1 {
		t.Fatalf("expected 1 group delta, got %+v", ar1.Groups)
	}
	gd := ar1.Groups[0]
	if gd.NewCount != 1 || gd.UnreadCount != 1 || !gd.Mentioned || gd.LatestPreview != "hey alice quick sync" {
		t.Fatalf("unexpected group delta: %+v", gd)
	}
	if !ar1.MailboxChecked || len(ar1.MailboxItems) != 1 || ar1.MailboxItems[0].From != creator.String() {
		t.Fatalf("unexpected mailbox result: checked=%v items=%+v", ar1.MailboxChecked, ar1.MailboxItems)
	}

	// Second run: mailbox MUST remain unconsumed (consume=false).
	res2 := runSync()
	ar2 := res2.Agents[0]
	if !ar2.MailboxChecked || len(ar2.MailboxItems) != 1 || ar2.MailboxItems[0].MsgID != ar1.MailboxItems[0].MsgID {
		t.Fatalf("second SyncOnce mailbox must stay non-consuming, got %+v", ar2.MailboxItems)
	}
	if len(ar2.Groups) != 1 || ar2.Groups[0].NewCount != 0 || ar2.Groups[0].UnreadCount != 1 {
		t.Fatalf("second SyncOnce unexpected group delta: %+v", ar2.Groups)
	}
}
