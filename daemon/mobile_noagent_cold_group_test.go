// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/peerscache"
	"github.com/a2al/a2al/protocol"
)

// TestMobileNoAgent_SharedBackoff_InboundSettlePreservesNoAgent verifies Layers 1A + 1B:
//   - Two co-resident local AIDs on the same daemon share peerObs.noAgentInBackoff
//     after one hits host.ErrNoAgent (0 extra dials from the second AID, zero
//     dht.peerHealth pollution, connPool identity key untouched).
//   - Non-ErrNoAgent errors (e.g. 403/ACL) do NOT arm peerObs.noAgentInBackoff.
//   - When the mobile peer dials inbound (Mode A bidi), noteInboundPathLive settles
//     missed group entries over the live inbound stream (0 outbound dials) while
//     preserving peerObs.noAgentInBackoff after the short-lived pull disconnects.
//   - Explicit SyncGroupWith bypasses noAgentInBackoff; same 0x01 seq does not
//     clear it; strictly newer verified 0x01 seq+1 and outbound pathLive both clear it.
func TestMobileNoAgent_SharedBackoff_InboundSettlePreservesNoAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// Co-resident local AIDs (ag250 + cursor) on desktop daemon, sharing a group with mobile s22.
	ag250 := newBenchDaemonWithAgent(t, ctx)
	desktop := ag250.d
	cursorAID := newTestAgent(t, desktop)
	cursorReg := desktop.reg.Get(cursorAID)
	if err := desktop.h.RegisterDelegatedAgent(cursorAID, cursorReg.OpPriv, cursorReg.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	desktop.touchHeartbeat(cursorAID)
	cursor := benchMember{d: desktop, aid: cursorAID, priv: cursorReg.OpPriv}

	s22 := newBenchDaemonWithAgent(t, ctx)
	stranger := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{ag250, cursor, s22})

	// Establish control-plane PeerHealthGood for s22's node on desktop.
	s22NodeID := a2al.NodeIDFromAddress(s22.d.nodeAddr)
	if _, err := desktop.h.Node().PingIdentity(ctx, s22.d.h.DHTLocalAddr()); err != nil {
		t.Fatalf("PingIdentity s22: %v", err)
	}
	if st := desktop.h.Node().PeerHealthOf(s22NodeID); st != dht.PeerHealthGood {
		t.Fatalf("precondition: s22 node PeerHealth=%v, want PeerHealthGood", st)
	}

	publishDirectRecordInto(t, s22, desktop, 1)
	publishDirectRecordInto(t, stranger, desktop, 1)

	cur := time.Now()
	desktop.peerObs.nowFn = func() time.Time { return cur }

	var dials atomic.Int64
	wireDirectPool(ag250, map[a2al.Address]benchMember{}, &dials, func(remote a2al.Address) error {
		if remote == s22.aid {
			return errors.Join(errors.New("ice failed"), host.ErrNoAgent)
		}
		return errors.New("403 forbidden by peer ACL")
	})

	// 1. ag250 hits ErrNoAgent on s22 -> arms shared peerObs.noAgentInBackoff.
	if _, err := desktop.syncGroupWithOpts(ctx, gid, ag250.aid, s22.aid, groupSyncOpts{background: true, anchored: true}); err == nil {
		t.Fatal("expected ErrNoAgent dial failure from ag250")
	}
	if dials.Load() != 1 {
		t.Fatalf("dials=%d, want 1", dials.Load())
	}
	if !desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("expected peerObs.noAgentInBackoff(s22) to be active")
	}

	// 2. Co-resident local AID (cursor) MUST be skipped by shared peerObs.noAgentInBackoff (0 dials).
	if _, err := desktop.syncGroupWithOpts(ctx, gid, cursor.aid, s22.aid, groupSyncOpts{background: true, anchored: true}); !errors.Is(err, errGroupPeerInBackoff) {
		t.Fatalf("cursor sync err = %v, want errGroupPeerInBackoff", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("co-resident cursor dialed despite shared noAgent backoff: dials=%d, want 1", dials.Load())
	}
	if st := desktop.h.Node().PeerHealthOf(s22NodeID); st != dht.PeerHealthGood {
		t.Fatalf("ErrNoAgent polluted dht.peerHealth: got %v, want PeerHealthGood", st)
	}

	// 3. Non-ErrNoAgent failure (403) must NOT arm peerObs.noAgentInBackoff.
	gidStranger := seedBenchGroup(t, []benchMember{ag250, stranger})
	if _, err := desktop.syncGroupWithOpts(ctx, gidStranger, ag250.aid, stranger.aid, groupSyncOpts{background: true, anchored: true}); err == nil {
		t.Fatal("expected 403 dial failure for stranger")
	}
	if desktop.peerObs.noAgentInBackoff(stranger.aid) {
		t.Fatal("non-ErrNoAgent 403 failure must NOT set peerObs.noAgentInBackoff")
	}

	// 4. Mobile s22 wakes briefly (SyncOnce-style inbound dial to ag250):
	//    noteInboundPathLive settles missed group entries over the live inbound stream
	//    with 0 outbound dials, while preserving peerObs.noAgentInBackoff after close!
	appendBenchMsg(t, ag250, gid, "missed-while-s22-asleep")
	dialsBeforeInbound := dials.Load()
	wireDirectPool(s22, map[a2al.Address]benchMember{ag250.aid: ag250}, nil, nil)
	connIn, _, err := s22.d.connPool.acquire(ctx, s22.aid, ag250.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("s22->ag250 inbound acquire: %v", err)
	}

	sAg250, _ := desktop.groups.Open(ag250.aid, gid)
	sS22, _ := s22.d.groups.Open(s22.aid, gid)
	waitStoreEntries(t, sS22, sAg250.EntryCount())

	if dials.Load() != dialsBeforeInbound {
		t.Fatalf("desktop dialed outbound during inbound settle: %d -> %d", dialsBeforeInbound, dials.Load())
	}

	// s22 disconnects and goes back to sleep.
	_ = connIn.CloseWithError(0, "mobile sleep")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if desktop.inboundConns.getLive(ag250.aid, s22.aid) == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if desktop.inboundConns.getLive(ag250.aid, s22.aid) != nil {
		t.Fatal("inboundConns did not release closed mobile connection")
	}

	// After mobile disconnects, peerObs.noAgentInBackoff MUST remain active so neither
	// ag250 nor cursor triggers a post-SyncOnce outbound dial storm.
	if !desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("Layer 1A VIOLATION: noteInboundPathLive cleared peerObs.noAgentInBackoff")
	}
	if _, err := desktop.syncGroupWithOpts(ctx, gid, ag250.aid, s22.aid, groupSyncOpts{background: true, anchored: true}); !errors.Is(err, errGroupPeerInBackoff) {
		t.Fatalf("post-sleep ag250 background sync err = %v, want errGroupPeerInBackoff", err)
	}
	if _, err := desktop.syncGroupWithOpts(ctx, gid, cursor.aid, s22.aid, groupSyncOpts{background: true, anchored: true}); !errors.Is(err, errGroupPeerInBackoff) {
		t.Fatalf("post-sleep cursor background sync err = %v, want errGroupPeerInBackoff", err)
	}
	if dials.Load() != dialsBeforeInbound {
		t.Fatalf("post-sleep background sync emitted outbound dial: %d -> %d", dialsBeforeInbound, dials.Load())
	}

	// 5. Explicit foreground SyncGroupWith MUST bypass noAgentInBackoff immediately.
	_, _ = desktop.SyncGroupWith(ctx, gid, ag250.aid, s22.aid)
	if dials.Load() != dialsBeforeInbound+1 {
		t.Fatalf("explicit SyncGroupWith did not bypass noAgentInBackoff: dials=%d, want %d", dials.Load(), dialsBeforeInbound+1)
	}

	// 6. Observing the SAME 0x01 seq=1 does NOT clear noAgentInBackoff;
	//    observing strictly newer verified 0x01 seq=2 clears it immediately.
	desktop.observeEndpointRecord(s22.aid, 1)
	if !desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("same 0x01 seq=1 wrongly cleared noAgentInBackoff")
	}
	publishDirectRecordInto(t, s22, desktop, 2)
	if desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("strictly newer verified 0x01 seq=2 failed to clear noAgentInBackoff")
	}

	// 7. Re-arm noAgent, then verify outbound observePathLive clears it cleanly.
	desktop.peerObs.observeDialFailAt(s22.aid, host.ErrNoAgent, cur.Add(time.Second))
	if !desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("failed to re-arm noAgentInBackoff")
	}
	desktop.observePathLive(s22.aid)
	if desktop.peerObs.noAgentInBackoff(s22.aid) {
		t.Fatal("outbound observePathLive failed to clear noAgentInBackoff")
	}
}

// TestMobileNoAgent_ConcurrentLocalAIDsDoNotStackFailCount verifies the
// concurrent-wave guard and the 30s -> 60s -> 2m -> 4m -> 5m cap schedule.
func TestMobileNoAgent_ConcurrentLocalAIDsDoNotStackFailCount(t *testing.T) {
	b := newPeerObsBook()
	cur := time.Now()
	b.nowFn = func() time.Time { return cur }

	var remote a2al.Address
	remote[0] = 0xAA

	// Five co-resident local AIDs all fail with ErrNoAgent within the same 30s window.
	for i := 0; i < 5; i++ {
		if i > 0 {
			cur = cur.Add(500 * time.Millisecond)
		}
		b.observeDialFailAt(remote, errors.Join(errors.New("ice"), host.ErrNoAgent), cur)
	}
	obs, ok := b.snapshot(remote)
	if !ok || obs.noAgentFails != 1 {
		t.Fatalf("concurrent failures stacked noAgentFails=%d, want 1", obs.noAgentFails)
	}

	// Non-ErrNoAgent error must not alter noAgentFails.
	b.observeDialFailAt(remote, errors.New("403 denied"), cur)
	obs, _ = b.snapshot(remote)
	if obs.noAgentFails != 1 {
		t.Fatalf("non-ErrNoAgent error mutated noAgentFails=%d, want 1", obs.noAgentFails)
	}

	// Verify exact ramp after each window expires: 30s -> 60s -> 2m -> 4m -> 5m -> 5m.
	wantSchedule := []time.Duration{
		30 * time.Second,
		60 * time.Second,
		2 * time.Minute,
		4 * time.Minute,
		5 * time.Minute,
		5 * time.Minute,
	}
	for i, want := range wantSchedule {
		if got := b.noAgentRemaining(remote); got != want {
			t.Fatalf("step %d remaining = %v, want %v", i+1, got, want)
		}
		cur = cur.Add(want - time.Second)
		if !b.noAgentInBackoff(remote) {
			t.Fatalf("step %d exited backoff early at -1s", i+1)
		}
		cur = cur.Add(time.Second)
		if b.noAgentInBackoff(remote) {
			t.Fatalf("step %d did not exit backoff after %v", i+1, want)
		}
		if i < len(wantSchedule)-1 {
			b.observeDialFailAt(remote, host.ErrNoAgent, cur)
		}
	}
}

// TestColdGroup_DormantReplicaSkips90sBurstAndRampsTo30m verifies Topic 2:
//   - A dormant historical solo room (last entry 2h old) skips the 90s 5s rapid
//     burst right after its single initial probe and jumps directly to the 30m cap.
//   - alignRound advances st.due up to alignProbeMax (2m) instead of spinning every 5s.
//   - At +30m01s it probes again (never stops).
//   - netchange (clearBackoffs) permits 1 fresh probe; if still ErrNoEndpoint,
//     preserved noEndpointFirstAt resumes the 30m cap (no 90s rapid burst).
func TestColdGroup_DormantReplicaSkips90sBurstAndRampsTo30m(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	alice := newBenchDaemonWithAgent(t, ctx)
	bob := newBenchDaemonWithAgent(t, ctx)
	helper := newBenchDaemonWithAgent(t, ctx)

	// Seed a 2-member room whose latest entry is 2 hours old.
	now := time.Now()
	oldTS := now.Add(-2 * time.Hour).UnixMilli()
	sA, err := alice.d.groups.Create(alice.aid, alice.priv, "cold-history")
	if err != nil {
		t.Fatal(err)
	}
	gid := sA.ID()
	inv, err := group.NewEntry(alice.priv, alice.aid, sA.Heads(), group.KindInvite,
		group.WithBody(group.EncodeMemberBody(bob.aid)),
		group.WithTS(oldTS),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sA.Append(inv, nil); err != nil {
		t.Fatal(err)
	}
	oldMsg, err := group.NewEntry(alice.priv, alice.aid, sA.Heads(), "msg",
		group.WithBody([]byte("two-hours-ago")),
		group.WithTS(oldTS),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sA.Append(oldMsg, nil); err != nil {
		t.Fatal(err)
	}

	// Connect Alice to helper so real DHT FIND_VALUE packets are measurable.
	_, _ = alice.d.h.Node().PingIdentity(ctx, helper.d.h.DHTLocalAddr())

	cur := now
	alice.d.peerObs.nowFn = func() time.Time { return cur }

	// Round 1 (t=0): 1 initial probe -> ErrNoEndpoint.
	tx0 := alice.d.h.Node().DebugStatsData().TxPackets
	beforeR1 := time.Now()
	alice.d.alignRound(ctx, alice.aid, gid)
	if alice.d.h.Node().DebugStatsData().TxPackets <= tx0 {
		t.Fatal("cold room did not execute initial probe at t=0")
	}

	// st.due must advance toward alignProbeMax (2m), NOT spin every 5s.
	alice.d.alignMu.Lock()
	dueAfterR1 := alice.d.alignGroups[alignGroupKey{alice.aid, gid}].due
	alice.d.alignMu.Unlock()
	if wait := dueAfterR1.Sub(beforeR1); wait < alignProbeMax-2*time.Second {
		t.Fatalf("cold room st.due wait = %v, want ~%v (must not spin at 5s)", wait, alignProbeMax)
	}

	// At +5s, +2m, +29m59s: 0 DHT TX (90s rapid burst completely skipped!).
	for _, delta := range []time.Duration{5 * time.Second, 2*time.Minute - 5*time.Second, 27*time.Minute + 59*time.Second} {
		cur = cur.Add(delta)
		txBefore := alice.d.h.Node().DebugStatsData().TxPackets
		alice.d.alignRound(ctx, alice.aid, gid)
		if alice.d.h.Node().DebugStatsData().TxPackets != txBefore {
			t.Fatalf("cold room emitted DHT TX while inside 30m cap at elapsed=%v", cur.Sub(now))
		}
	}

	// At +30m01s: probes again (never stops).
	cur = cur.Add(2 * time.Second)
	txBefore30m := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid)
	if alice.d.h.Node().DebugStatsData().TxPackets <= txBefore30m {
		t.Fatal("cold room stopped probing after 30m cap elapsed")
	}

	// netchange (clearBackoffs): allows 1 fresh probe, and if still ErrNoEndpoint,
	// resumes 30m cold cap rather than re-entering the 90s rapid burst.
	cur = cur.Add(10 * time.Second)
	alice.d.peerObs.clearBackoffs()
	txBeforeNC := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid)
	if alice.d.h.Node().DebugStatsData().TxPackets <= txBeforeNC {
		t.Fatal("netchange clearBackoffs did not allow 1 fresh probe")
	}
	cur = cur.Add(10 * time.Second)
	txAfterNC := alice.d.h.Node().DebugStatsData().TxPackets
	alice.d.alignRound(ctx, alice.aid, gid)
	if alice.d.h.Node().DebugStatsData().TxPackets != txAfterNC {
		t.Fatal("cold room re-entered 90s rapid burst after netchange instead of resuming 30m cap")
	}
}

// TestColdGroup_ObservedSeqPlus1WakesDormantGroupDueNow verifies that observing
// a strictly newer verified 0x01 seq+1 via DHT LocalStorePut clears cold-group
// ErrNoEndpoint backoff, clears alignPeers.lastFail, and pulls st.due to <= now.
func TestColdGroup_ObservedSeqPlus1WakesDormantGroupDueNow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	alice := newBenchDaemonWithAgent(t, ctx)
	bob := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{alice, bob})

	cur := time.Now()
	alice.d.peerObs.nowFn = func() time.Time { return cur }

	// Seed ErrNoEndpoint and push st.due 2m into the future + mark alignPeers.lastFail.
	alice.d.alignRound(ctx, alice.aid, gid)
	alice.d.alignMu.Lock()
	st := alice.d.groupStateLocked(alice.aid, gid)
	st.due = time.Now().Add(2 * time.Minute)
	st.backoff = alignProbeMax
	ps := alice.d.peerStateLocked(alice.aid, bob.aid, gid)
	ps.lastFail = time.Now()
	alice.d.alignMu.Unlock()

	if !alice.d.peerObs.noEndpointInBackoffFor(bob.aid, false, 2*time.Hour) {
		t.Fatal("precondition: bob should be in cold ErrNoEndpoint backoff")
	}

	// Bob publishes verified 0x01 seq=1 into Alice's local DHT store -> triggers
	// onEndpointObserved -> observeEndpointRecord -> wakeAlignGroupsForPeer.
	publishDirectRecordInto(t, bob, alice.d, 1)

	if alice.d.peerObs.noEndpointInBackoffFor(bob.aid, false, 2*time.Hour) {
		t.Fatal("0x01 seq+1 did not clear cold ErrNoEndpoint backoff")
	}
	alice.d.alignMu.Lock()
	wokeDue := alice.d.alignGroups[alignGroupKey{alice.aid, gid}].due
	wokeBackoff := alice.d.alignGroups[alignGroupKey{alice.aid, gid}].backoff
	wokeLastFail := alice.d.alignPeers[alignPeerKey{alice.aid, bob.aid, gid}].lastFail
	alice.d.alignMu.Unlock()

	if wokeDue.After(time.Now().Add(100 * time.Millisecond)) {
		t.Fatalf("wakeAlignGroupsForPeer did not pull st.due to now: due in %v", time.Until(wokeDue))
	}
	if wokeBackoff != alignProbeStart {
		t.Fatalf("wakeAlignGroupsForPeer backoff=%v, want %v", wokeBackoff, alignProbeStart)
	}
	if !wokeLastFail.IsZero() {
		t.Fatalf("wakeAlignGroupsForPeer did not clear alignPeers.lastFail (%v)", wokeLastFail)
	}
}

// TestSyncOnce_DrainsPeerInitiatedReverseChatAndPreservesDesktopNoAgent verifies
// the Topic 1 prerequisite ("potential-energy discharge"):
//   - Desktop has a queued 1:1 chat message for mobile Alice and already holds an
//     active peerObs.noAgentInBackoff entry for Alice.
//   - Mobile Alice runs SyncOnce(SyncGroups=true), dialing Desktop over real QUIC.
//   - Desktop's noteInboundPathLive pushes the queued 1:1 chat back over the live
//     inbound stream (reverse a2en) after a brief delay.
//   - SyncOnce's drainSyncOnceReverseStreams waits for the reverse stream to finish
//     and reports the delivered 1:1 chat in SyncResult.Agents[0].Chats.
//   - After SyncOnce closes, Desktop's peerObs.noAgentInBackoff(alice) remains active.
func TestSyncOnce_DrainsPeerInitiatedReverseChatAndPreservesDesktopNoAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Desktop daemon with real QUIC + groups + heartbeat.
	desktopD, _ := newRealQUICTestDaemon(t)
	desktopD.groups = newGroupManager(desktopD.dataDir, desktopD.log)
	t.Cleanup(desktopD.groups.CloseAll)
	desktop := registerDelegatedTestAgent(t, desktopD)
	desktopD.touchHeartbeat(desktop)
	publishLocalEndpointInto(t, desktopD, desktop, desktopD)

	// Prepare mobile Alice DataDir with delegated agent + mutual chat contact + shared group.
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

	// Mutual 1:1 chat roster on both Desktop and Alice.
	stDesktop, err := desktopD.chatStore(desktop)
	if err != nil {
		t.Fatal(err)
	}
	stAliceSetup, err := aliceSetup.chatStore(alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := stDesktop.SetMutual(alice); err != nil {
		t.Fatal(err)
	}
	if err := stAliceSetup.SetMutual(desktop); err != nil {
		t.Fatal(err)
	}

	// Shared group so SyncOnce(SyncGroups=true) dials Desktop directly.
	desktopReg := desktopD.reg.Get(desktop)
	sDesk, err := desktopD.groups.Create(desktop, desktopReg.OpPriv, "Mobile SyncOnce Room")
	if err != nil {
		t.Fatal(err)
	}
	gid := sDesk.ID()
	inv, err := group.NewEntry(desktopReg.OpPriv, desktop, sDesk.Heads(), group.KindInvite,
		group.WithBody(group.EncodeMemberBody(alice)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := sDesk.Append(inv, nil); err != nil {
		t.Fatal(err)
	}
	sAlice, err := aliceSetup.groups.Join(alice, gid, desktop, "Mobile SyncOnce Room")
	if err != nil {
		t.Fatal(err)
	}
	genEntries, _, _, err := sDesk.Read(0, 10, group.ReadFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, er := range genEntries {
		if err := sAlice.Append(er.Entry, nil); err != nil {
			t.Fatal(err)
		}
	}
	aliceSetup.groups.CloseAll()
	_ = aliceSetup.h.Close()
	_ = aliceSetup.lockFile.Close()

	// Queue a 1:1 chat message on Desktop while Alice is offline.
	out, err := desktopD.execChatSend(ctx, desktop.String(), alice.String(), "queued-1to1-for-synconce", "", "", "")
	if err != nil {
		t.Fatalf("desktop execChatSend: %v", err)
	}
	if out["status"] != chat.StatusLocal || len(stDesktop.Unsent(alice)) != 1 {
		t.Fatalf("expected 1 queued local chat msg on desktop, got out=%v unsent=%d", out, len(stDesktop.Unsent(alice)))
	}

	// Pre-arm Desktop's peerObs.noAgentInBackoff(alice) as if Desktop saw ErrNoAgent.
	desktopD.peerObs.observeDialFail(alice, host.ErrNoAgent)
	if !desktopD.peerObs.noAgentInBackoff(alice) {
		t.Fatal("precondition: desktop should have active noAgent backoff for alice")
	}

	// Seed peers.cache so SyncOnce bootstraps directly against desktopD.
	if err := peerscache.Save(filepath.Join(aliceDir, "peers.cache"), []string{desktopD.h.Node().LocalAddr().String()}); err != nil {
		t.Fatalf("save peers.cache: %v", err)
	}

	res, err := SyncOnce(ctx, SyncOptions{
		DataDir:           aliceDir,
		AIDs:              []string{alice.String()},
		SyncCustody:       boolPtr(false),
		CheckOfflinePeers: boolPtr(false),
		SyncGroups:        boolPtr(true),
		SyncMailbox:       boolPtr(false),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
		},
	})
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	if !res.OK || len(res.Agents) != 1 {
		b, _ := json.Marshal(res)
		t.Fatalf("SyncOnce failed: %s", string(b))
	}
	ar := res.Agents[0]
	if len(ar.Chats) != 1 || ar.Chats[0].NewCount != 1 || ar.Chats[0].LatestPreview != "queued-1to1-for-synconce" {
		t.Fatalf("SyncOnce missed reverse-pushed 1:1 chat: got Chats=%+v", ar.Chats)
	}
	if len(stDesktop.Unsent(alice)) != 0 {
		t.Fatalf("desktop still has %d unsent chat msgs after SyncOnce drain", len(stDesktop.Unsent(alice)))
	}
	// After SyncOnce closes, Desktop's noAgent outbound backoff MUST stay intact.
	if !desktopD.peerObs.noAgentInBackoff(alice) {
		t.Fatal("SyncOnce inbound pull wrongly cleared desktop peerObs.noAgentInBackoff")
	}
}

// TestSyncOnce_DrainReverseStreams_FastPathAndBounds verifies drainSyncOnceReverseStreams:
//   - 0ms fast path when no connection was opened and no reverse stream is active.
//   - Waits while activeReverseStreams > 0 and exits after syncOnceReverseGrace quiet.
//   - Respects syncOnceReverseDrainMax hard cap even if a reverse stream stalls.
func TestSyncOnce_DrainReverseStreams_FastPathAndBounds(t *testing.T) {
	origGrace := syncOnceReverseGrace
	origMax := syncOnceReverseDrainMax
	syncOnceReverseGrace = 60 * time.Millisecond
	syncOnceReverseDrainMax = 250 * time.Millisecond
	t.Cleanup(func() {
		syncOnceReverseGrace = origGrace
		syncOnceReverseDrainMax = origMax
	})

	d := &Daemon{}

	// 1. No opened conn and no active streams -> caller skips drain (0ms).
	t0 := time.Now()
	if d.syncOpenedConn.Swap(false) || d.activeReverseStreams.Load() > 0 {
		d.drainSyncOnceReverseStreams(context.Background())
	}
	if elapsed := time.Since(t0); elapsed > 20*time.Millisecond {
		t.Fatalf("zero-conn fast path took %v, want ~0ms", elapsed)
	}

	// 2. Active reverse stream finishes at +80ms -> drain returns after grace (~140ms), before max (250ms).
	d.activeReverseStreams.Store(1)
	d.lastReverseActivity.Store(time.Now().UnixNano())
	go func() {
		time.Sleep(80 * time.Millisecond)
		d.lastReverseActivity.Store(time.Now().UnixNano())
		d.activeReverseStreams.Add(-1)
	}()
	t1 := time.Now()
	d.drainSyncOnceReverseStreams(context.Background())
	elapsed1 := time.Since(t1)
	if elapsed1 < 120*time.Millisecond || elapsed1 >= syncOnceReverseDrainMax {
		t.Fatalf("active-stream drain took %v, want in [120ms, %v)", elapsed1, syncOnceReverseDrainMax)
	}

	// 3. Stalled reverse stream -> hard-capped at syncOnceReverseDrainMax.
	d.activeReverseStreams.Store(1)
	t2 := time.Now()
	d.drainSyncOnceReverseStreams(context.Background())
	elapsed2 := time.Since(t2)
	if elapsed2 < syncOnceReverseDrainMax-10*time.Millisecond || elapsed2 > syncOnceReverseDrainMax+150*time.Millisecond {
		t.Fatalf("stalled-stream drain took %v, want ~%v", elapsed2, syncOnceReverseDrainMax)
	}
}
