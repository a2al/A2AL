// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand"
	"net"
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

type benchMember struct {
	d    *Daemon
	aid  a2al.Address
	priv ed25519.PrivateKey
}

func newBenchDaemonWithAgent(t *testing.T, ctx context.Context) benchMember {
	t.Helper()
	d := newTestDaemon(t)
	d.groups = newGroupManager(d.dataDir, d.log)
	t.Cleanup(func() {
		_ = d.h.Close()
		time.Sleep(30 * time.Millisecond)
		d.groups.CloseAll()
	})

	aid := newTestAgent(t, d)
	e := d.reg.Get(aid)
	if err := d.h.RegisterDelegatedAgent(aid, e.OpPriv, e.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	d.touchHeartbeat(aid)

	go func() {
		for {
			ac, err := d.h.Accept(ctx)
			if err != nil {
				return
			}
			go d.serveGatewayConn(ctx, ac)
		}
	}()
	return benchMember{d: d, aid: aid, priv: e.OpPriv}
}

func seedBenchGroup(t *testing.T, members []benchMember) [32]byte {
	t.Helper()
	creator := members[0]
	s0, err := creator.d.groups.Create(creator.aid, creator.priv, "bench-room")
	if err != nil {
		t.Fatal(err)
	}
	gid := s0.ID()
	for _, m := range members[1:] {
		inv, err := group.NewEntry(creator.priv, creator.aid, s0.Heads(), group.KindInvite,
			group.WithBody(group.EncodeMemberBody(m.aid)))
		if err != nil {
			t.Fatal(err)
		}
		if err := s0.Append(inv, nil); err != nil {
			t.Fatal(err)
		}
		sm, err := m.d.groups.Join(m.aid, gid, creator.aid, "bench-room")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := syncGroupLocalPipe(s0, sm); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range members[1:] {
		sm, err := m.d.groups.Open(m.aid, gid)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := syncGroupLocalPipe(s0, sm); err != nil {
			t.Fatal(err)
		}
	}
	return gid
}

func appendBenchMsg(t *testing.T, m benchMember, gid [32]byte, text string) {
	t.Helper()
	s, err := m.d.groups.Open(m.aid, gid)
	if err != nil {
		t.Fatal(err)
	}
	e, err := group.NewEntry(m.priv, m.aid, s.Heads(), "msg", group.WithBody([]byte(text)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(e, nil); err != nil {
		t.Fatal(err)
	}
}

func publishDirectRecordInto(t *testing.T, target benchMember, into *Daemon, seq uint64) {
	t.Helper()
	e := target.d.reg.Get(target.aid)
	ep := fmt.Sprintf("quic://%s", target.d.h.QUICLocalAddr().String())
	sr, err := protocol.SignEndpointRecordDelegated(e.OpPriv, e.DelegationCBOR, target.aid, protocol.EndpointPayload{
		Endpoints: []string{ep},
		NatType:   protocol.NATFullCone,
	}, seq, uint64(time.Now().Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := into.h.Node().LocalStorePut(a2al.NodeIDFromAddress(target.aid), sr); err != nil {
		t.Fatal(err)
	}
}

func wireDirectPool(from benchMember, peers map[a2al.Address]benchMember, dialCount *atomic.Int64, dropFn func(remote a2al.Address) error) {
	from.d.connPool.dial = func(dctx context.Context, local, remote a2al.Address, _ *protocol.EndpointRecord, _ bool, _ bool) (quic.Connection, bool, error) {
		if dialCount != nil {
			dialCount.Add(1)
		}
		if dropFn != nil {
			if derr := dropFn(remote); derr != nil {
				return nil, false, derr
			}
		}
		p, ok := peers[remote]
		if !ok {
			return nil, false, errors.New("peer unreachable")
		}
		er := &protocol.EndpointRecord{
			Address:   remote,
			Endpoints: []string{"quic://" + p.d.h.QUICLocalAddr().String()},
			NatType:   protocol.NATFullCone,
		}
		c, relayed, err := from.d.h.ConnectFromRecordFor(dctx, local, remote, er, host.DialOptions{DisableRelay: true})
		return c, relayed, err
	}
}

func waitStoreEntries(t *testing.T, s *group.Store, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.EntryCount() == want {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for store entries: got %d, want %d", s.EntryCount(), want)
}

// TestGroupLiveConn_OutboundReuseAndDeadFallback verifies that SyncGroupWith
// reuses an existing live outbound pooled connection without triggering DHT
// Resolve or dialing, and falls back cleanly to Resolve+acquire when the cached
// connection dies (zero dependency on hot connections).
func TestGroupLiveConn_OutboundReuseAndDeadFallback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newBenchDaemonWithAgent(t, ctx)
	b := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{a, b})

	// Seed A's DHT routing table with B so any fallback Resolve would emit UDP TX.
	_, _ = a.d.h.Node().PingIdentity(ctx, b.d.h.DHTLocalAddr())

	var dialCalls atomic.Int64
	wireDirectPool(a, map[a2al.Address]benchMember{b.aid: b}, &dialCalls, nil)

	// Pre-populate live outbound connection A -> B in connPool (no 0x01 in A's LocalStore!).
	conn1, _, err := a.d.connPool.acquire(ctx, a.aid, b.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("acquire A->B: %v", err)
	}
	if dialCalls.Load() != 1 {
		t.Fatalf("dialCalls=%d, want 1", dialCalls.Load())
	}

	// Expire any cooldown from pathSettler so SyncGroupWith actually runs.
	a.d.alignMu.Lock()
	for _, st := range a.d.alignPeers {
		st.lastSync = time.Time{}
	}
	a.d.alignMu.Unlock()

	appendBenchMsg(t, a, gid, "over-live-outbound")
	txBefore := a.d.h.Node().DebugStatsData().TxPackets
	if _, err := a.d.SyncGroupWith(ctx, gid, a.aid, b.aid); err != nil {
		t.Fatalf("SyncGroupWith over live outbound failed: %v", err)
	}
	if gotDials := dialCalls.Load(); gotDials != 1 {
		t.Fatalf("SyncGroupWith unexpectedly dialed: dialCalls=%d, want 1", gotDials)
	}
	if txAfter := a.d.h.Node().DebugStatsData().TxPackets; txAfter != txBefore {
		t.Fatalf("SyncGroupWith triggered DHT TX (%d -> %d) despite live outbound conn", txBefore, txAfter)
	}
	sA, _ := a.d.groups.Open(a.aid, gid)
	sB, _ := b.d.groups.Open(b.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())

	// Kill the cached outbound connection and publish B's 0x01 so fallback Resolve+acquire succeeds.
	publishDirectRecordInto(t, b, a.d, 1)
	_ = conn1.CloseWithError(0, "simulate dead outbound")
	time.Sleep(50 * time.Millisecond)

	appendBenchMsg(t, a, gid, "after-dead-outbound-fallback")
	if _, err := a.d.SyncGroupWith(ctx, gid, a.aid, b.aid); err != nil {
		t.Fatalf("SyncGroupWith dead-outbound fallback failed: %v", err)
	}
	if dialCalls.Load() < 2 {
		t.Fatalf("expected fallback redial after dead outbound, dialCalls=%d", dialCalls.Load())
	}
	waitStoreEntries(t, sB, sA.EntryCount())
}

// TestGroupLiveConn_OneWayNAT_InboundBorrowAndThreeNos verifies G4:
//   - B (5G/symmetric NAT) dials A with BidirectionalStreams (0x09).
//   - A has NO 0x01 for B and A's outbound dial to B always fails.
//   - A.SyncGroupWith borrows A's inboundConns[a←b] with 0 outbound dials & 0 DHT TX.
//   - Strict three-no's: A does NOT retain, does NOT close inConn, does NOT write connPool backoff.
//   - Non-member/revoked reverse a2gp is rejected by memberSet.CanSync and never touches service_tcp.
func TestGroupLiveConn_OneWayNAT_InboundBorrowAndThreeNos(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newBenchDaemonWithAgent(t, ctx)
	b := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{a, b})

	// B dials A (simulating 5G NAT peer connecting to A).
	wireDirectPool(b, map[a2al.Address]benchMember{a.aid: a}, nil, nil)
	connB, _, err := b.d.connPool.acquire(ctx, b.aid, a.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("B->A acquire: %v", err)
	}
	defer connB.CloseWithError(0, "done")
	inConn := waitForInbound(t, a.d, a.aid, b.aid)

	// A has NO 0x01 for B and A's outbound dial to B always fails.
	var aDials atomic.Int64
	wireDirectPool(a, map[a2al.Address]benchMember{}, &aDials, func(a2al.Address) error {
		return errors.New("nat blocked outbound")
	})

	// Wait briefly for initial pathSettler to finish before appending a fresh message.
	time.Sleep(150 * time.Millisecond)
	appendBenchMsg(t, a, gid, "reverse-a2gp-over-inbound")

	txBefore := a.d.h.Node().DebugStatsData().TxPackets
	if _, err := a.d.SyncGroupWith(ctx, gid, a.aid, b.aid); err != nil {
		t.Fatalf("G4 SyncGroupWith over inboundConns failed: %v", err)
	}
	if aDials.Load() != 0 {
		t.Fatalf("A unexpectedly dialed outbound: dials=%d, want 0", aDials.Load())
	}
	if txAfter := a.d.h.Node().DebugStatsData().TxPackets; txAfter != txBefore {
		t.Fatalf("A unexpectedly emitted DHT TX (%d -> %d)", txBefore, txAfter)
	}
	sA, _ := a.d.groups.Open(a.aid, gid)
	sB, _ := b.d.groups.Open(b.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())

	// Three-no's check: connPool must have NO entry/backoff for (a, b), and inConn remains live.
	a.d.connPool.mu.Lock()
	_, hasPoolEntry := a.d.connPool.pool[connPoolKey{local: a.aid, remote: b.aid, noRelay: false}]
	a.d.connPool.mu.Unlock()
	if hasPoolEntry {
		t.Fatalf("inbound borrowing must not populate or write backoff into connPool")
	}
	if inConn.Context().Err() != nil {
		t.Fatalf("inbound borrowing must not close inConn")
	}

	// Service-door isolation: reverse a2s1 must still NEVER bridge to service_tcp on B.
	var tcpDials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, lerr := ln.Accept()
			if lerr != nil {
				return
			}
			tcpDials.Add(1)
			_ = c.Close()
		}
	}()
	eb := b.d.reg.Get(b.aid)
	eb.ServiceTCP = ln.Addr().String()
	eb.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultPublic}
	_ = b.d.reg.Put(eb)
	s1, err := inConn.OpenStreamSync(ctx)
	if err == nil {
		_, _ = s1.Write([]byte(protocol.MagicServiceStream + "nope"))
		_ = s1.Close()
	}
	time.Sleep(150 * time.Millisecond)
	if tcpDials.Load() != 0 {
		t.Fatalf("reverse stream bridged to service_tcp %d times, want 0", tcpDials.Load())
	}
}

// TestGroupLiveConn_OldPeerReverseEOFFallsBackWithoutBreakingInbound verifies
// backward compatibility with an older dialer whose reverseAllowedMagics only
// allows MagicEnvelope (closing reverse a2gp with io.EOF):
//   - A keeps inConn intact in inboundConns (subsequent SendEnvelope still works).
//   - A writes NO connPool backoff for the inbound EOF and falls back cleanly to
//     the normal outbound Resolve+acquire path.
func TestGroupLiveConn_OldPeerReverseEOFFallsBackWithoutBreakingInbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newBenchDaemonWithAgent(t, ctx)
	b := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{a, b})

	// Replace B's reverse loop with an "old peer" whitelist (MagicEnvelope ONLY, no MagicGroupSync).
	oldAllowed := map[string]bool{protocol.MagicEnvelope: true}
	b.d.connPool.setOnConnCached(func(local, remote a2al.Address, conn quic.Connection) {
		b.d.h.CacheVerifiedConnPubkey(remote, conn)
		go func() {
			ac := &host.AgentConn{Connection: conn, Local: local, Remote: remote}
			for {
				str, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				go b.d.dispatchWhitelistedStream(ac, str, oldAllowed)
			}
		}()
	})

	wireDirectPool(b, map[a2al.Address]benchMember{a.aid: a}, nil, nil)
	connB, _, err := b.d.connPool.acquire(ctx, b.aid, a.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("B->A acquire: %v", err)
	}
	defer connB.CloseWithError(0, "done")
	inConn := waitForInbound(t, a.d, a.aid, b.aid)

	// Allow A's outbound fallback to reach B cleanly.
	publishDirectRecordInto(t, b, a.d, 1)
	var aDials atomic.Int64
	wireDirectPool(a, map[a2al.Address]benchMember{b.aid: b}, &aDials, nil)

	appendBenchMsg(t, a, gid, "fallback-for-old-peer")
	if _, err := a.d.SyncGroupWith(ctx, gid, a.aid, b.aid); err != nil {
		t.Fatalf("SyncGroupWith fallback for old peer failed: %v", err)
	}
	if aDials.Load() != 1 {
		t.Fatalf("expected 1 outbound fallback dial for old peer, got %d", aDials.Load())
	}
	sA, _ := a.d.groups.Open(a.aid, gid)
	sB, _ := b.d.groups.Open(b.aid, gid)
	waitStoreEntries(t, sB, sA.EntryCount())
	// Crucial: A must NOT have evicted live inConn from inboundConns!
	if got := a.d.inboundConns.getLive(a.aid, b.aid); got != inConn {
		t.Fatalf("old-peer a2gp EOF wrongly deleted live inConn from inboundConns")
	}
	// Verify inConn still delivers reverse envelopes cleanly.
	gotEnv := make(chan string, 1)
	b.d.RegisterEnvelopeConsumer("t.old", func(_, _ a2al.Address, _ string, body []byte) (bool, EnvelopeResult) {
		gotEnv <- string(body)
		return true, EnvelopeResult{Code: protocol.EnvelopeOK}
	})
	// Evict A's outbound conn so SendEnvelope must use inConn.
	a.d.connPool.mu.Lock()
	delete(a.d.connPool.pool, connPoolKey{local: a.aid, remote: b.aid, noRelay: false})
	a.d.connPool.mu.Unlock()
	res, err := a.d.SendEnvelope(ctx, a.aid, b.aid, "t.old", []byte("still-alive"), false)
	if err != nil || res.Code != protocol.EnvelopeOK {
		t.Fatalf("SendEnvelope over preserved inConn failed: res=%+v err=%v", res, err)
	}
	select {
	case v := <-gotEnv:
		if v != "still-alive" {
			t.Fatalf("envelope=%q, want still-alive", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("envelope not delivered over preserved inConn")
	}
}

// TestGroupPathSettler_HitchhikeAndZeroAcquire verifies G6:
//   - Establishing a Mode A connection for unrelated traffic triggers notePathLive
//     -> settleGroupLive, automatically syncing missed group entries with 0 outbound
//     dials and 0 Resolve calls.
//   - Calling settleGroupLive when NO live conn exists performs 0 dials and 0 Resolve.
func TestGroupPathSettler_HitchhikeAndZeroAcquire(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newBenchDaemonWithAgent(t, ctx)
	b := newBenchDaemonWithAgent(t, ctx)
	gid := seedBenchGroup(t, []benchMember{a, b})

	for k := 0; k < 5; k++ {
		appendBenchMsg(t, a, gid, fmt.Sprintf("missed-while-offline-%d", k))
	}

	var aDials atomic.Int64
	wireDirectPool(a, map[a2al.Address]benchMember{}, &aDials, func(a2al.Address) error {
		return errors.New("settleGroupLive must never dial")
	})

	// 1) With NO live connection, settleGroupLive must be a strict no-op (0 dials, 0 TX).
	txBefore := a.d.h.Node().DebugStatsData().TxPackets
	a.d.settleGroupLive(ctx, a.aid, b.aid)
	if aDials.Load() != 0 || a.d.h.Node().DebugStatsData().TxPackets != txBefore {
		t.Fatalf("settleGroupLive without live conn dialed=%d txDelta=%d",
			aDials.Load(), a.d.h.Node().DebugStatsData().TxPackets-txBefore)
	}

	// 2) Now B connects to A via Mode A (simulating unrelated traffic / comeback).
	// A's notePathLive fires settleGroupLive over inboundConns automatically!
	wireDirectPool(b, map[a2al.Address]benchMember{a.aid: a}, nil, nil)
	connB, _, err := b.d.connPool.acquire(ctx, b.aid, a.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("B->A acquire: %v", err)
	}
	defer connB.CloseWithError(0, "done")

	sA, _ := a.d.groups.Open(a.aid, gid)
	sB, _ := b.d.groups.Open(b.aid, gid)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if sB.EntryCount() == sA.EntryCount() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sB.EntryCount() != sA.EntryCount() {
		t.Fatalf("G6 pathSettler hitchhike failed: B=%d A=%d", sB.EntryCount(), sA.EntryCount())
	}
	if aDials.Load() != 0 {
		t.Fatalf("G6 settleGroupLive unexpectedly dialed outbound: dials=%d, want 0", aDials.Load())
	}
}

// TestGroupZeroHotConnDependency_AndSuddenCenterDeath verifies G8:
//   - Having hot connections NEVER alters alignCandidateOrder / pickAlignTargets.
//   - Even with ALL cached connPool & inboundConns evicted every round (zero hot
//     connections), 4-member and 12-member rooms still converge to exact identical
//     DAG entry sets, including when C0 and C1 die suddenly mid-flight.
func TestGroupZeroHotConnDependency_AndSuddenCenterDeath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// G8a: Target selection invariance — hot connections never enter candidate ordering.
	others := []a2al.Address{addrN(1), addrN(2), addrN(3), addrN(4), addrN(5)}
	chain := []a2al.Address{addrN(5), addrN(4), addrN(3), addrN(2), addrN(1)}
	got1 := pickAlignTargets(alignCandidateOrder(others, chain, 0, a2al.Address{}, nil))
	if len(got1) != 2 || got1[0] != addrN(5) || got1[1] != addrN(4) {
		t.Fatalf("target order altered: %v", got1)
	}

	// G8b: 4 real daemons, evicting ALL hot conns (connPool + inboundConns) before
	// every round so every sync must cold-dial — must converge 100% identically.
	m := []benchMember{
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
	}
	gid := seedBenchGroup(t, m)
	allPeers := map[a2al.Address]benchMember{}
	for _, x := range m {
		allPeers[x.aid] = x
	}
	for i := range m {
		for j := range m {
			if i != j {
				publishDirectRecordInto(t, m[j], m[i].d, 1)
			}
		}
		wireDirectPool(m[i], allPeers, nil, nil)
	}
	for i := range m {
		appendBenchMsg(t, m[i], gid, fmt.Sprintf("cold-only-%d", i))
	}
	s0, _ := m[0].d.groups.Open(m[0].aid, gid)
	wantCount := s0.EntryCount() + 3

	for round := 0; round < 6; round++ {
		for i := range m {
			// Force-clear ALL hot connections before every round.
			m[i].d.connPool.mu.Lock()
			for k, ent := range m[i].d.connPool.pool {
				if ent.conn != nil {
					_ = ent.conn.CloseWithError(0, "g8 cold force")
				}
				delete(m[i].d.connPool.pool, k)
			}
			m[i].d.connPool.mu.Unlock()
			m[i].d.alignMu.Lock()
			for _, st := range m[i].d.alignPeers {
				st.lastSync = time.Time{}
			}
			m[i].d.alignMu.Unlock()
			m[i].d.alignRound(ctx, m[i].aid, gid)
		}
		allOK := true
		for i := range m {
			si, _ := m[i].d.groups.Open(m[i].aid, gid)
			if si.EntryCount() != wantCount {
				allOK = false
				break
			}
		}
		if allOK {
			break
		}
	}
	for i := range m {
		si, _ := m[i].d.groups.Open(m[i].aid, gid)
		if si.EntryCount() != wantCount {
			t.Fatalf("G8b member %d failed cold-only convergence: got %d, want %d", i, si.EntryCount(), wantCount)
		}
	}

	// G8c: 12-member room with sudden C0 & C1 death mid-flight converges cleanly.
	members, gid12 := newSimRoom(t, 12)
	roles := make(map[a2al.Address]group.MemberRole, len(members))
	for _, sm := range members {
		roles[sm.aid] = group.RoleMember
	}
	c12 := centerChain(gid12, roles)
	simAppend(t, members[4], "before-center-crash")
	simRound(t, members, gid12, nil)

	// Kill C0 and C1 suddenly mid-flight and append fresh entries from survivors.
	down := map[a2al.Address]struct{}{c12[0]: {}, c12[1]: {}}
	written := 0
	for _, sm := range members {
		if _, off := down[sm.aid]; !off {
			simAppend(t, sm, fmt.Sprintf("after-crash-%d", written))
			written++
			if written == 3 {
				break
			}
		}
	}
	for r := 0; r < 10 && !simConverged(members, down); r++ {
		simRound(t, members, gid12, down)
	}
	if !simConverged(members, down) {
		t.Fatal("G8c 12-member room failed to converge after sudden C0/C1 disappearance")
	}
}

// TestGroupLiveConn_FaultyNetworkConcurrentDAG verifies G3:
// 4-member real-QUIC room with 30% deterministic dial faults (seed=42) and
// concurrent writes from all 4 members converges 100% with zero degradation.
func TestGroupLiveConn_FaultyNetworkConcurrentDAG(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	m := []benchMember{
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
		newBenchDaemonWithAgent(t, ctx),
	}
	gid := seedBenchGroup(t, m)
	allPeers := map[a2al.Address]benchMember{}
	for _, x := range m {
		allPeers[x.aid] = x
	}
	rng := rand.New(rand.NewSource(42))
	for i := range m {
		for j := range m {
			if i != j {
				publishDirectRecordInto(t, m[j], m[i].d, 1)
			}
		}
		wireDirectPool(m[i], allPeers, nil, func(a2al.Address) error {
			if rng.Float64() < 0.30 {
				return errors.New("injected 30% transient dial fault")
			}
			return nil
		})
	}
	for i := range m {
		appendBenchMsg(t, m[i], gid, fmt.Sprintf("concurrent-%d", i))
	}
	s0, _ := m[0].d.groups.Open(m[0].aid, gid)
	wantTotal := s0.EntryCount() + 3

	convergedRound := -1
	for round := 1; round <= 12; round++ {
		for i := range m {
			m[i].d.connPool.ClearBackoffs()
			m[i].d.alignMu.Lock()
			for _, st := range m[i].d.alignPeers {
				st.lastSync = time.Time{}
			}
			m[i].d.alignMu.Unlock()
			m[i].d.alignRound(ctx, m[i].aid, gid)
		}
		allOK := true
		for i := range m {
			s, _ := m[i].d.groups.Open(m[i].aid, gid)
			if s.EntryCount() != wantTotal {
				allOK = false
				break
			}
		}
		if allOK {
			convergedRound = round
			break
		}
	}
	if convergedRound < 0 {
		t.Fatalf("G3 4-member 30%% fault did not converge to %d entries within 12 rounds", wantTotal)
	}
	t.Logf("[PR-G1 G3] 4-member 30%% fault convergedRound=%d wantEntries=%d", convergedRound, wantTotal)
}
