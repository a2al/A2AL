// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

// TestCASReverse_UnpublishedDialer_PrefetchForegroundHeadAnd403 verifies end-to-end
// over a real loopback QUIC connection that when an unpublished (stealth) AID
// connects outbound to a published receiver:
//  1. background liveOnly prefetch pulls a granted file over the inbound conn with 0 DHT Resolve;
//  2. foreground ?direct_only=1 pulls a relations-scoped object (card/avatar) over the inbound conn;
//  3. verifyRemoteHolderAuth (0-byte HEAD) succeeds over the inbound conn for a sibling/shared file;
//  4. an unauthorized private object returns strict 403 (never masked as 502);
//  5. reverse MagicServiceStream (a2s1) and MagicCustody (a2cb) remain strictly blocked.
func TestCASReverse_UnpublishedDialer_PrefetchForegroundHeadAnd403(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	stealth := newBenchDaemonWithAgent(t, ctx)
	receiver := newBenchDaemonWithAgent(t, ctx)
	stealth.d.cfg.FilesRoot = t.TempDir()
	receiver.d.cfg.FilesRoot = t.TempDir()

	// Ensure receiver has ZERO outbound dial route and ZERO DHT record for stealth.
	var receiverDials atomic.Int64
	receiver.d.connPool.dial = func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		receiverDials.Add(1)
		return nil, false, errors.New("unexpected outbound dial to stealth AID")
	}

	// Wire stealth -> receiver outbound QUIC only.
	wireDirectPool(stealth, map[a2al.Address]benchMember{receiver.aid: receiver}, nil, nil)
	connS, _, err := stealth.d.connPool.acquire(ctx, stealth.aid, receiver.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("stealth->receiver acquire: %v", err)
	}
	defer connS.CloseWithError(0, "done")
	inConn := waitForInbound(t, receiver.d, receiver.aid, stealth.aid)

	// Mark mutual chat relation so relations-scoped CAS (cards/avatars) is allowed.
	stStealth, err := stealth.d.chatStore(stealth.aid)
	if err != nil {
		t.Fatal(err)
	}
	if err := stStealth.SetMutual(receiver.aid); err != nil {
		t.Fatal(err)
	}

	// 1. Granted 18 KiB chat file -> background liveOnly prefetch succeeds with 0 dials.
	grantedBytes := bytes.Repeat([]byte("stealth-chat-file-"), 1024)
	grantedID, grantedSize, _, err := stealth.d.ingestCASObject(stealth.aid, bytes.NewReader(grantedBytes), "doc.bin")
	if err != nil {
		t.Fatal(err)
	}
	stealth.d.noteObjectCabinet(stealth.aid, grantedID, cabinetChat, receiver.aid.String())
	receiver.d.rememberObjectRef(receiver.aid, grantedID, "grant-tok", stealth.aid, grantedSize)

	gotPath, gotSize, err := receiver.d.ensureObjectLocal(ctx, receiver.aid, grantedID, stealth.aid, false, true, "")
	if err != nil {
		t.Fatalf("liveOnly prefetch over inbound conn failed: %v", err)
	}
	if gotSize != grantedSize {
		t.Fatalf("prefetch size=%d want %d", gotSize, grantedSize)
	}
	raw, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(raw, grantedBytes) {
		t.Fatalf("prefetched content mismatch err=%v len=%d", err, len(raw))
	}
	if receiverDials.Load() != 0 {
		t.Fatalf("liveOnly prefetch dialed %d times, want 0", receiverDials.Load())
	}

	// 2. Co-located sibling / verifyRemoteHolderAuth (0-byte HEAD) over inbound conn.
	if err := receiver.d.verifyRemoteHolderAuth(ctx, receiver.aid, stealth.aid, grantedID, "grant-tok", casGetOpts{}); err != nil {
		t.Fatalf("verifyRemoteHolderAuth (HEAD) over inbound conn failed: %v", err)
	}
	if err := receiver.d.verifyRemoteHolderAuth(ctx, receiver.aid, stealth.aid, grantedID, "grant-tok", casGetOpts{directOnly: true}); err != nil {
		t.Fatalf("verifyRemoteHolderAuth (directOnly HEAD) over inbound conn failed: %v", err)
	}

	// 3. Relations-scoped card/avatar via foreground ?direct_only=1 HTTP GET.
	cardBytes := []byte(`{"name":"stealth-aid","avatar":"abc"}`)
	cardID, _, _, err := stealth.d.ingestCASObject(stealth.aid, bytes.NewReader(cardBytes), "agent.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stealth.d.setCASRelations(stealth.aid, cardID, true); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(receiver.d.routes())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/agents/" + receiver.aid.String() + "/cas/" + hex.EncodeToString(cardID[:]) + "?hint=" + stealth.aid.String() + "&direct_only=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, cardBytes) {
		t.Fatalf("direct_only relations card GET status=%d body=%q, want 200 %q", resp.StatusCode, body, cardBytes)
	}

	// 4. Unauthorized private object -> strict 403 Forbidden (never masked as 502).
	privBytes := []byte("top-secret-unshared-object")
	privID, _, _, err := stealth.d.ingestCASObject(stealth.aid, bytes.NewReader(privBytes), "secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	resp, err = http.Get(srv.URL + "/agents/" + receiver.aid.String() + "/cas/" + hex.EncodeToString(privID[:]) + "?hint=" + stealth.aid.String())
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized private object GET status=%d body=%q, want 403", resp.StatusCode, body)
	}
	if receiverDials.Load() != 0 {
		t.Fatalf("expected 0 outbound dials throughout stealth CAS test, got %d", receiverDials.Load())
	}

	// 5. Reverse stream isolation: MagicServiceStream (a2s1) and MagicCustody (a2cb)
	//    must remain strictly rejected by reverseAllowedMagics.
	if reverseAllowedMagics[protocol.MagicServiceStream] || reverseAllowedMagics[protocol.MagicCustody] {
		t.Fatal("reverseAllowedMagics must never include MagicServiceStream or MagicCustody")
	}
	var tcpDials atomic.Int64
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
	es := stealth.d.reg.Get(stealth.aid)
	es.ServiceTCP = ln.Addr().String()
	es.ACL = &registry.ACLPolicy{Default: registry.ACLDefaultPublic}
	_ = stealth.d.reg.Put(es)

	for _, forbiddenMagic := range []string{protocol.MagicServiceStream, protocol.MagicCustody} {
		s, serr := inConn.OpenStreamSync(ctx)
		if serr != nil {
			t.Fatalf("open stream for %s: %v", forbiddenMagic, serr)
		}
		_, _ = s.Write([]byte(forbiddenMagic + "probe"))
		_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, rerr := s.Read(buf)
		_ = s.Close()
		if n != 0 || rerr == nil {
			t.Fatalf("reverse %s was not rejected: n=%d err=%v", forbiddenMagic, n, rerr)
		}
	}
	if tcpDials.Load() != 0 {
		t.Fatalf("reverse stream reached service_tcp %d times, want 0", tcpDials.Load())
	}
}

// TestCASReverse_InboundIsRelayedFiltering verifies that inboundConns.isRelayed
// enforces identical TURN policy as connPool:
//   - liveOnly prefetch and ?direct_only=1 and disable_relay=true skip relayed inbound;
//   - explicit foreground pull when relay is allowed reuses the live relayed inbound
//     connection directly with 0 DHT Resolve / outbound dials.
func TestCASReverse_InboundIsRelayedFiltering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	stealth := newBenchDaemonWithAgent(t, ctx)
	receiver := newBenchDaemonWithAgent(t, ctx)
	stealth.d.cfg.FilesRoot = t.TempDir()
	receiver.d.cfg.FilesRoot = t.TempDir()

	var receiverDials atomic.Int64
	receiver.d.connPool.dial = func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		receiverDials.Add(1)
		return nil, false, host.ErrRelayRequired
	}

	wireDirectPool(stealth, map[a2al.Address]benchMember{receiver.aid: receiver}, nil, nil)
	connS, _, err := stealth.d.connPool.acquire(ctx, stealth.aid, receiver.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("stealth->receiver acquire: %v", err)
	}
	defer connS.CloseWithError(0, "done")
	inConn := waitForInbound(t, receiver.d, receiver.aid, stealth.aid)

	// Re-register inConn as isRelayed=true to simulate a TURN-relayed inbound path.
	receiver.d.inboundConns.put(receiver.aid, stealth.aid, inConn, true)

	stStealth, err := stealth.d.chatStore(stealth.aid)
	if err != nil {
		t.Fatal(err)
	}
	if err := stStealth.SetMutual(receiver.aid); err != nil {
		t.Fatal(err)
	}

	payload := []byte("relayed-inbound-cas-object-content")
	objID, objSize, _, err := stealth.d.ingestCASObject(stealth.aid, bytes.NewReader(payload), "relayed.bin")
	if err != nil {
		t.Fatal(err)
	}
	stealth.d.noteObjectCabinet(stealth.aid, objID, cabinetChat, receiver.aid.String())
	receiver.d.rememberObjectRef(receiver.aid, objID, "tok", stealth.aid, objSize)

	// 1. Background liveOnly prefetch skips relayed inbound and NEVER dials.
	_, _, err = receiver.d.ensureObjectLocal(ctx, receiver.aid, objID, stealth.aid, false, true, "")
	if !errors.Is(err, errCASNoLive) {
		t.Fatalf("liveOnly on relayed inbound err=%v, want errCASNoLive", err)
	}
	if receiverDials.Load() != 0 {
		t.Fatalf("liveOnly dialed %d times, want 0", receiverDials.Load())
	}

	// 2. ?direct_only=1 skips relayed inbound (hasLiveCASConn(..., true) == false).
	if receiver.d.hasLiveCASConn(receiver.aid, stealth.aid, true) {
		t.Fatal("hasLiveCASConn(directOnly=true) must be false for relayed inbound conn")
	}
	if !receiver.d.hasLiveCASConn(receiver.aid, stealth.aid, false) {
		t.Fatal("hasLiveCASConn(directOnly=false) must be true for relayed inbound conn")
	}

	// 3. When user sets disable_relay=true, foreground default skips relayed inbound.
	receiver.d.cfgMu.Lock()
	receiver.d.cfg.DisableRelay = true
	receiver.d.cfgMu.Unlock()
	if _, _, err := receiver.d.ensureObjectLocalOpts(ctx, receiver.aid, objID, stealth.aid, casGetOpts{}); err == nil {
		t.Fatal("expected foreground GET with DisableRelay=true to refuse relayed inbound conn")
	}

	// 4. When user allows relay (DisableRelay=false), foreground default reuses
	//    the live relayed inbound conn directly with 0 outbound dials.
	receiver.d.cfgMu.Lock()
	receiver.d.cfg.DisableRelay = false
	receiver.d.cfgMu.Unlock()
	gotPath, gotSize, err := receiver.d.ensureObjectLocalOpts(ctx, receiver.aid, objID, stealth.aid, casGetOpts{})
	if err != nil {
		t.Fatalf("foreground GET over relayed inbound failed: %v", err)
	}
	if gotSize != objSize {
		t.Fatalf("size=%d want %d", gotSize, objSize)
	}
	raw, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("content mismatch err=%v", err)
	}
	if receiverDials.Load() != 0 {
		t.Fatalf("reused relayed inbound conn should incur 0 outbound dials, got %d", receiverDials.Load())
	}
}

// TestCASReverse_OldDialerEOFFallsBackWithoutBreakingInbound verifies backward
// compatibility with an older dialer whose reverseAllowedMagics does not include
// MagicCAS (closing reverse a2cs with EOF):
//   - acceptor leaves live inConn intact in inboundConns (envelopes keep working);
//   - acceptor records NO connPool backoff and falls back cleanly to outbound dial.
func TestCASReverse_OldDialerEOFFallsBackWithoutBreakingInbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	receiver := newBenchDaemonWithAgent(t, ctx)
	oldDialer := newBenchDaemonWithAgent(t, ctx)
	receiver.d.cfg.FilesRoot = t.TempDir()
	oldDialer.d.cfg.FilesRoot = t.TempDir()

	// Replace oldDialer's reverse loop with a pre-a2cs whitelist (Envelope + GroupSync only).
	oldAllowed := map[string]bool{
		protocol.MagicEnvelope:  true,
		protocol.MagicGroupSync: true,
	}
	oldDialer.d.connPool.setOnConnCached(func(local, remote a2al.Address, conn quic.Connection) {
		oldDialer.d.h.CacheVerifiedConnPubkey(remote, conn)
		go func() {
			ac := &host.AgentConn{Connection: conn, Local: local, Remote: remote}
			for {
				str, err := conn.AcceptStream(conn.Context())
				if err != nil {
					return
				}
				go oldDialer.d.dispatchWhitelistedStream(ac, str, oldAllowed)
			}
		}()
	})

	wireDirectPool(oldDialer, map[a2al.Address]benchMember{receiver.aid: receiver}, nil, nil)
	connOld, _, err := oldDialer.d.connPool.acquire(ctx, oldDialer.aid, receiver.aid, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("oldDialer->receiver acquire: %v", err)
	}
	defer connOld.CloseWithError(0, "done")
	inConn := waitForInbound(t, receiver.d, receiver.aid, oldDialer.aid)

	// Allow receiver's outbound fallback to reach oldDialer cleanly.
	publishDirectRecordInto(t, oldDialer, receiver.d, 1)
	var fallbackDials atomic.Int64
	wireDirectPool(receiver, map[a2al.Address]benchMember{oldDialer.aid: oldDialer}, &fallbackDials, nil)

	stOld, err := oldDialer.d.chatStore(oldDialer.aid)
	if err != nil {
		t.Fatal(err)
	}
	if err := stOld.SetMutual(receiver.aid); err != nil {
		t.Fatal(err)
	}

	payload := []byte("fallback-for-old-dialer-without-reverse-a2cs")
	objID, objSize, _, err := oldDialer.d.ingestCASObject(oldDialer.aid, bytes.NewReader(payload), "legacy.bin")
	if err != nil {
		t.Fatal(err)
	}
	oldDialer.d.noteObjectCabinet(oldDialer.aid, objID, cabinetChat, receiver.aid.String())
	receiver.d.rememberObjectRef(receiver.aid, objID, "tok", oldDialer.aid, objSize)

	gotPath, gotSize, err := receiver.d.ensureObjectLocalOpts(ctx, receiver.aid, objID, oldDialer.aid, casGetOpts{})
	if err != nil {
		t.Fatalf("fallback pull from old dialer failed: %v", err)
	}
	if gotSize != objSize {
		t.Fatalf("size=%d want %d", gotSize, objSize)
	}
	raw, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatalf("content mismatch err=%v", err)
	}
	if fallbackDials.Load() != 1 {
		t.Fatalf("expected 1 outbound fallback dial for old dialer, got %d", fallbackDials.Load())
	}
	if got := receiver.d.inboundConns.getLive(receiver.aid, oldDialer.aid); got != inConn {
		t.Fatal("old-dialer reverse a2cs EOF wrongly deleted live inConn from inboundConns")
	}
	if receiver.d.connPool.inBackoff(receiver.aid, oldDialer.aid, false) {
		t.Fatal("old-dialer reverse a2cs EOF must not write connPool backoff")
	}
	// Verify inConn still delivers reverse envelopes cleanly after a2cs EOF.
	gotEnv := make(chan string, 1)
	oldDialer.d.RegisterEnvelopeConsumer("t.casold", func(_, _ a2al.Address, _ string, body []byte) (bool, EnvelopeResult) {
		gotEnv <- string(body)
		return true, EnvelopeResult{Code: protocol.EnvelopeOK}
	})
	res, err := receiver.d.SendEnvelope(ctx, receiver.aid, oldDialer.aid, "t.casold", []byte("still-alive"), false)
	if err != nil || res.Code != protocol.EnvelopeOK {
		t.Fatalf("reverse envelope after a2cs EOF failed: res=%+v err=%v", res, err)
	}
	select {
	case msg := <-gotEnv:
		if msg != "still-alive" {
			t.Fatalf("envelope body=%q want still-alive", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reverse envelope after a2cs EOF")
	}
}

// TestCASStream_HeaderReadTimeoutClosesStalledStream verifies that after a peer
// passes a2cs admission, stalling before sending an HTTP request header is
// bounded by casHeaderDeadline on both forward and reverse CAS streams.
func TestCASStream_HeaderReadTimeoutClosesStalledStream(t *testing.T) {
	prev := casHeaderDeadline
	casHeaderDeadline = 120 * time.Millisecond
	t.Cleanup(func() { casHeaderDeadline = prev })

	d := newTestDaemon(t)
	holder := newTestAgent(t, d)
	peer := newTestAgent(t, d)

	serverSide, clientSide := net.Pipe()
	defer clientSide.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serverSide.SetDeadline(time.Now().Add(casAdmissionDeadline))
		var magic [4]byte
		if _, err := io.ReadFull(serverSide, magic[:]); err != nil {
			return
		}
		d.handleCASStream(holder, peer, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4121}, serverSide)
		_ = serverSide.Close()
	}()

	// Write valid a2cs magic + admission payload and read back the OK admission
	// result, then stall with no HTTP header.
	if err := host.WriteCASAdmission(clientSide, "tok"); err != nil {
		t.Fatalf("WriteCASAdmission: %v", err)
	}
	allowed, reason, err := host.ReadAccessResult(clientSide)
	if err != nil || !allowed {
		t.Fatalf("ReadAccessResult: allowed=%v reason=%q err=%v", allowed, reason, err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("handleCASStream stalled indefinitely after admission with no HTTP header")
	}
}

type stubWriteStream struct {
	quic.Stream
	writes int
}

func (s *stubWriteStream) Write(p []byte) (int, error) {
	s.writes++
	return len(p), nil
}

// TestReverseTouchStream_RefreshesPoolLastUsedWithoutRetaining verifies that
// real byte writes on a reverse stream refresh the dialer's connPool lastUsed
// (throttled) without ever retaining the pool slot, while 0-byte writes do not.
func TestReverseTouchStream_RefreshesPoolLastUsedWithoutRetaining(t *testing.T) {
	p := newModeAConnPool(nil, nil)
	local := testAID(t, "c1")
	remote := testAID(t, "c2")
	conn := newStubConn()
	defer conn.cancel()

	oldUsed := time.Now().Add(-4 * time.Minute)
	key := connPoolKey{local: local, remote: remote}
	p.pool[key] = &connPoolEntry{conn: conn, lastUsed: oldUsed}

	ws := newReverseTouchStream(&stubWriteStream{}, p, conn, 20*time.Millisecond)

	// Zero-byte write must NOT refresh lastUsed.
	time.Sleep(25 * time.Millisecond)
	if _, err := ws.Write(nil); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	afterZero := p.pool[key].lastUsed
	refs := p.pool[key].refs
	p.mu.Unlock()
	if !afterZero.Equal(oldUsed) {
		t.Fatalf("0-byte write unexpectedly refreshed lastUsed: %v vs %v", afterZero, oldUsed)
	}
	if refs != 0 {
		t.Fatalf("reverseTouchStream must never retain connPool slot: refs=%d", refs)
	}

	// Real non-zero byte write past interval refreshes lastUsed and keeps refs==0.
	if _, err := ws.Write([]byte("chunk-bytes")); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	afterReal := p.pool[key].lastUsed
	refs = p.pool[key].refs
	p.mu.Unlock()
	if !afterReal.After(oldUsed) {
		t.Fatalf("non-zero write failed to refresh lastUsed: before=%v after=%v", oldUsed, afterReal)
	}
	if refs != 0 {
		t.Fatalf("reverseTouchStream must never retain connPool slot: refs=%d", refs)
	}

	// Within throttle interval, a subsequent write does not re-touch.
	p.mu.Lock()
	p.pool[key].lastUsed = oldUsed
	p.mu.Unlock()
	if _, err := ws.Write([]byte("within-interval")); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	within := p.pool[key].lastUsed
	p.mu.Unlock()
	if !within.Equal(oldUsed) {
		t.Fatal("write within throttle interval should not touchConn")
	}
}
