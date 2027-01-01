// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

func testAID(t *testing.T, hexPair string) a2al.Address {
	t.Helper()
	aid, err := a2al.ParseAddress(strings.ToLower("A0" + strings.Repeat(hexPair, 20)))
	if err != nil {
		t.Fatal(err)
	}
	return aid
}

func TestConnPool_acquireCallerCancelKeepsDial(t *testing.T) {
	fresh := newStubConn()
	dialDone := make(chan struct{})
	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		time.Sleep(300 * time.Millisecond)
		close(dialDone)
		return fresh, false, nil
	}, slog.Default())

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	local := testAID(t, "a1")
	remote := testAID(t, "a2")
	start := time.Now()
	_, _, err := p.acquire(ctx, local, remote, nil, false, true)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Fatal("caller blocked on the full dial")
	}
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("dial did not finish after the caller returned")
	}
	var conn quic.Connection
	deadline := time.Now().Add(time.Second)
	for {
		var ok bool
		conn, _, ok = p.cachedLive(connPoolKey{local: local, remote: remote})
		if ok && conn == fresh {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("finished dial must stay in the pool")
		}
		time.Sleep(10 * time.Millisecond)
	}

	got, _, err := p.acquire(context.Background(), local, remote, nil, false, true)
	if err != nil || got != fresh {
		t.Fatalf("second acquire got %v err=%v", got, err)
	}
	if dials != 1 {
		t.Fatalf("dials=%d want 1", dials)
	}
}

func TestConnPool_userSkipsBackoff(t *testing.T) {
	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return nil, false, errors.New("dial fail")
	}, slog.Default())

	ctx := context.Background()
	local := testAID(t, "ab")
	remote := testAID(t, "cd")

	if _, _, err := p.acquire(ctx, local, remote, nil, false, false); err == nil {
		t.Fatal("want auto dial error")
	}
	if dials != 1 {
		t.Fatalf("dials=%d want 1", dials)
	}

	_, _, err := p.acquire(ctx, local, remote, nil, false, false)
	if err == nil || !strings.Contains(err.Error(), "backoff") {
		t.Fatalf("want backoff, got %v", err)
	}
	if dials != 1 {
		t.Fatalf("auto must not redial in backoff, dials=%d", dials)
	}

	if _, _, err := p.acquire(ctx, local, remote, nil, false, true); err == nil {
		t.Fatal("want user dial error")
	}
	if dials != 2 {
		t.Fatalf("user must skip backoff, dials=%d", dials)
	}

	if _, _, err := p.acquire(ctx, local, remote, nil, false, true); err == nil {
		t.Fatal("want user dial error")
	}
	if dials != 3 {
		t.Fatalf("user fail must not write backoff, dials=%d", dials)
	}
}

type stubConn struct {
	ctx     context.Context
	cancel  context.CancelFunc
	openOK  bool
	openErr error
}

func newStubConn() *stubConn {
	ctx, cancel := context.WithCancel(context.Background())
	return &stubConn{ctx: ctx, cancel: cancel}
}

func (c *stubConn) AcceptStream(context.Context) (quic.Stream, error) { panic("unused") }
func (c *stubConn) AcceptUniStream(context.Context) (quic.ReceiveStream, error) {
	panic("unused")
}
func (c *stubConn) OpenStream() (quic.Stream, error) { panic("unused") }
func (c *stubConn) OpenStreamSync(context.Context) (quic.Stream, error) {
	if c.openOK {
		return nil, nil
	}
	if c.openErr != nil {
		return nil, c.openErr
	}
	panic("unused")
}
func (c *stubConn) OpenUniStream() (quic.SendStream, error) { panic("unused") }
func (c *stubConn) OpenUniStreamSync(context.Context) (quic.SendStream, error) {
	panic("unused")
}
func (c *stubConn) LocalAddr() net.Addr  { return nil }
func (c *stubConn) RemoteAddr() net.Addr { return nil }
func (c *stubConn) CloseWithError(quic.ApplicationErrorCode, string) error {
	c.cancel()
	return nil
}
func (c *stubConn) Context() context.Context { return c.ctx }
func (c *stubConn) ConnectionState() quic.ConnectionState {
	return quic.ConnectionState{}
}
func (c *stubConn) SendDatagram([]byte) error { return nil }
func (c *stubConn) ReceiveDatagram(context.Context) ([]byte, error) {
	return nil, nil
}

func TestConnPool_evictUnheld(t *testing.T) {
	p := newModeAConnPool(nil, slog.Default())
	local := testAID(t, "11")
	remote := testAID(t, "22")
	stale := newStubConn()
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	if !p.evictUnheld(stale) {
		t.Fatal("want evict")
	}
	if stale.Context().Err() == nil {
		t.Fatal("conn must close")
	}
	if _, ok := p.pool[connPoolKey{local: local, remote: remote}]; ok {
		t.Fatal("slot still present")
	}

	held := newStubConn()
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: held, refs: 1, lastUsed: time.Now()}
	if p.evictUnheld(held) {
		t.Fatal("retained conn must stay")
	}
	if held.Context().Err() != nil {
		t.Fatal("retained conn closed")
	}
}

func TestOpenPooled_redialsOnce(t *testing.T) {
	stale := newStubConn()
	fresh := newStubConn()
	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return fresh, false, nil
	}, slog.Default())
	local := testAID(t, "33")
	remote := testAID(t, "44")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	d := &Daemon{connPool: p, log: slog.Default()}
	opens := 0
	conn, _, _, err := d.openPooled(context.Background(), local, remote, nil, false, true, stale, func(_ context.Context, c quic.Connection) (quic.Stream, error) {
		opens++
		if c == stale {
			return nil, context.DeadlineExceeded
		}
		if c != fresh {
			t.Fatalf("open on unexpected conn")
		}
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if conn != fresh {
		t.Fatal("want redialled conn")
	}
	if dials != 1 || opens != 2 {
		t.Fatalf("dials=%d opens=%d", dials, opens)
	}
	if stale.Context().Err() == nil {
		t.Fatal("stale must close")
	}
}

func TestOpenPooled_dialFailIsTheError(t *testing.T) {
	stale := newStubConn()
	dialErr := errors.New("dial boom")
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		return nil, false, dialErr
	}, slog.Default())
	local := testAID(t, "55")
	remote := testAID(t, "66")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	d := &Daemon{connPool: p, log: slog.Default()}
	_, _, _, err := d.openPooled(context.Background(), local, remote, nil, false, false, stale, func(context.Context, quic.Connection) (quic.Stream, error) {
		return nil, context.DeadlineExceeded
	})
	if !errors.Is(err, dialErr) {
		t.Fatalf("want dial error, got %v", err)
	}
}

func TestOpenPooled_accessDeniedNoDial(t *testing.T) {
	stale := newStubConn()
	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return nil, false, errors.New("dial")
	}, slog.Default())
	local := testAID(t, "77")
	remote := testAID(t, "88")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	d := &Daemon{connPool: p, log: slog.Default()}
	_, _, _, err := d.openPooled(context.Background(), local, remote, nil, false, true, stale, func(context.Context, quic.Connection) (quic.Stream, error) {
		return nil, protocol.ErrAccessDenied
	})
	if !errors.Is(err, protocol.ErrAccessDenied) {
		t.Fatalf("got %v", err)
	}
	if dials != 0 {
		t.Fatalf("dials=%d", dials)
	}
	if stale.Context().Err() != nil {
		t.Fatal("must not close")
	}
}

func TestOpenPooled_callerCancelNoDial(t *testing.T) {
	stale := newStubConn()
	var dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return nil, false, errors.New("dial")
	}, slog.Default())
	local := testAID(t, "99")
	remote := testAID(t, "aa")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := &Daemon{connPool: p, log: slog.Default()}
	_, _, _, err := d.openPooled(ctx, local, remote, nil, false, true, stale, func(context.Context, quic.Connection) (quic.Stream, error) {
		return nil, context.Canceled
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if dials != 0 {
		t.Fatalf("dials=%d", dials)
	}
	if stale.Context().Err() != nil {
		t.Fatal("caller cancel must not close a live conn")
	}
}

func TestOpenPooled_repairWaitDoesNotStopDial(t *testing.T) {
	stale := newStubConn()
	fresh := newStubConn()
	dialDone := make(chan struct{})
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		time.Sleep(400 * time.Millisecond)
		close(dialDone)
		return fresh, false, nil
	}, slog.Default())
	local := testAID(t, "b1")
	remote := testAID(t, "b2")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	d := &Daemon{connPool: p, log: slog.Default()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, err := d.openPooled(ctx, local, remote, nil, false, true, stale, func(context.Context, quic.Connection) (quic.Stream, error) {
		return nil, context.DeadlineExceeded
	})
	if err == nil {
		t.Fatal("want repair wait error")
	}
	if time.Since(start) > 250*time.Millisecond {
		t.Fatal("caller blocked on the full dial")
	}
	select {
	case <-dialDone:
	case <-time.After(time.Second):
		t.Fatal("dial did not finish after the caller returned")
	}
	conn, _, ok := p.cachedLive(connPoolKey{local: local, remote: remote})
	if !ok || conn != fresh {
		t.Fatal("finished dial must stay in the pool")
	}
}

func TestOpenPooled_secondOpenDropsReplacement(t *testing.T) {
	stale := newStubConn()
	fresh := newStubConn()
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		return fresh, false, nil
	}, slog.Default())
	local := testAID(t, "c1")
	remote := testAID(t, "c2")
	p.pool[connPoolKey{local: local, remote: remote}] = &connPoolEntry{conn: stale, lastUsed: time.Now()}

	d := &Daemon{connPool: p, log: slog.Default()}
	_, _, _, err := d.openPooled(context.Background(), local, remote, nil, false, true, stale, func(context.Context, quic.Connection) (quic.Stream, error) {
		return nil, context.DeadlineExceeded
	})
	if err == nil {
		t.Fatal("want second open error")
	}
	if _, _, ok := p.cachedLive(connPoolKey{local: local, remote: remote}); ok {
		t.Fatal("replacement must be dropped")
	}
	if fresh.Context().Err() == nil {
		t.Fatal("replacement must close")
	}
}

func TestConnPool_onLiveOnCacheNotOnHit(t *testing.T) {
	fresh := newStubConn()
	var n, dials int
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return fresh, false, nil
	}, slog.Default())
	local := testAID(t, "b1")
	remote := testAID(t, "b2")
	p.setOnLive(func(l, r a2al.Address) {
		if l != local || r != remote {
			t.Errorf("onLive pair %s → %s", l, r)
		}
		n++
	})
	if _, _, err := p.acquire(context.Background(), local, remote, nil, false, true); err != nil {
		t.Fatal(err)
	}
	if n != 1 || dials != 1 {
		t.Fatalf("after insert onLive=%d dials=%d", n, dials)
	}
	if _, _, err := p.acquire(context.Background(), local, remote, nil, false, true); err != nil {
		t.Fatal(err)
	}
	if n != 1 || dials != 1 {
		t.Fatalf("cache hit must not fire onLive onLive=%d dials=%d", n, dials)
	}
	p.forget(local, remote, false)
	next := newStubConn()
	p.dial = func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		return next, false, nil
	}
	if _, _, err := p.acquire(context.Background(), local, remote, nil, false, true); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("replacement insert onLive=%d want 2", n)
	}
}

func TestConnPool_BackoffAccumulatesAcrossExpiryAndResetsOnSuccess(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var dials int
	shouldSucceed := false
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials++
		if shouldSucceed {
			return newStubConn(), false, nil
		}
		return nil, false, errors.New("dial fail")
	}, slog.Default())
	p.nowFn = func() time.Time { return now }

	local := testAID(t, "d1")
	remote := testAID(t, "d2")

	wantWindows := []time.Duration{
		15 * time.Second,
		30 * time.Second,
		60 * time.Second,
		2 * time.Minute,
		4 * time.Minute,
		5 * time.Minute,
	}
	for i, wantWin := range wantWindows {
		wantCount := i + 1
		if _, _, err := p.acquire(context.Background(), local, remote, nil, false, false); err == nil {
			t.Fatalf("attempt %d: want dial error", wantCount)
		}
		if dials != wantCount {
			t.Fatalf("attempt %d: dials=%d want %d", wantCount, dials, wantCount)
		}
		if got := p.failCountInBackoff(local, remote, false); got != wantCount {
			t.Fatalf("attempt %d: failCountInBackoff=%d want %d", wantCount, got, wantCount)
		}
		if !p.inBackoff(local, remote, false) {
			t.Fatalf("attempt %d: want inBackoff=true", wantCount)
		}
		// (local, remote, noRelay=true) must remain isolated from noRelay=false backoff.
		if p.inBackoff(local, remote, true) {
			t.Fatalf("attempt %d: noRelay=true must stay isolated from noRelay=false backoff", wantCount)
		}

		// Just before the window ends: auto acquire must be gated without dialing.
		now = now.Add(wantWin - time.Second)
		if _, _, err := p.acquire(context.Background(), local, remote, nil, false, false); err == nil || !strings.Contains(err.Error(), "backoff") {
			t.Fatalf("attempt %d before expiry: want backoff error, got %v", wantCount, err)
		}
		if dials != wantCount {
			t.Fatalf("attempt %d before expiry: auto dialed during backoff (dials=%d)", wantCount, dials)
		}

		// Exactly at window expiry: failCountInBackoff reports 0, while entry stays
		// in pool so the next failed dial escalates failCount instead of restarting at 1.
		now = now.Add(time.Second)
		if got := p.failCountInBackoff(local, remote, false); got != 0 {
			t.Fatalf("attempt %d at expiry: failCountInBackoff=%d want 0", wantCount, got)
		}
		if p.inBackoff(local, remote, false) {
			t.Fatalf("attempt %d at expiry: want inBackoff=false", wantCount)
		}
	}

	// Trigger one more auto failure so we are actively inside a 5m backoff window,
	// then verify a failed user=true dial bypasses backoff WITHOUT wiping failCount.
	if _, _, err := p.acquire(context.Background(), local, remote, nil, false, false); err == nil {
		t.Fatal("want dial error")
	}
	wantDials := len(wantWindows) + 1
	if got := p.failCountInBackoff(local, remote, false); got != wantDials {
		t.Fatalf("before user dial: failCountInBackoff=%d want %d", got, wantDials)
	}
	if _, _, err := p.acquire(context.Background(), local, remote, nil, false, true); err == nil {
		t.Fatal("want user dial error")
	}
	if got := p.failCountInBackoff(local, remote, false); got != wantDials {
		t.Fatalf("failed user dial wiped background failCount: got %d want %d", got, wantDials)
	}

	// Succeeding dial (user=true) caches live conn and clears backoff state completely.
	shouldSucceed = true
	conn, _, err := p.acquire(context.Background(), local, remote, nil, false, true)
	if err != nil || conn == nil {
		t.Fatalf("succeeding user dial failed: conn=%v err=%v", conn, err)
	}
	if p.inBackoff(local, remote, false) || p.failCountInBackoff(local, remote, false) != 0 {
		t.Fatal("succeeding dial must clear backoff")
	}
}

func TestConnPool_InFlightFailureAfterClearDoesNotWriteBackoffOrObserve(t *testing.T) {
	runCase := func(t *testing.T, name string, clearFn func(p *modeAConnPool, remote a2al.Address)) {
		t.Helper()
		dialStarted := make(chan struct{})
		releaseDial := make(chan struct{})
		var onFailCalls int

		p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
			close(dialStarted)
			<-releaseDial
			return nil, false, host.ErrNoAgent
		}, slog.Default())
		p.setOnDialFail(func(a2al.Address, error, time.Time) {
			onFailCalls++
		})

		local := testAID(t, "e1")
		remote := testAID(t, "e2")

		done := make(chan error, 1)
		go func() {
			_, _, err := p.acquire(context.Background(), local, remote, nil, false, false)
			done <- err
		}()

		<-dialStarted
		clearFn(p, remote)
		close(releaseDial)

		if err := <-done; !errors.Is(err, host.ErrNoAgent) {
			t.Fatalf("%s: want ErrNoAgent returned to caller, got %v", name, err)
		}
		if p.inBackoff(local, remote, false) {
			t.Fatalf("%s: stale in-flight dial failure must not write backoff", name)
		}
		if onFailCalls != 0 {
			t.Fatalf("%s: stale in-flight dial failure must not invoke onDialFail, got %d", name, onFailCalls)
		}
		p.mu.Lock()
		inFlightLen := len(p.inFlight)
		clearGenLen := len(p.clearGen)
		p.mu.Unlock()
		if inFlightLen != 0 || clearGenLen != 0 {
			t.Fatalf("%s: leaked tracking maps: inFlight=%d clearGen=%d", name, inFlightLen, clearGenLen)
		}

		// A fresh dial starting AFTER the clear must still write backoff and call onDialFail.
		p.dial = func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
			return nil, false, host.ErrNoAgent
		}
		if _, _, err := p.acquire(context.Background(), local, remote, nil, false, false); !errors.Is(err, host.ErrNoAgent) {
			t.Fatalf("%s: fresh dial err=%v want ErrNoAgent", name, err)
		}
		if !p.inBackoff(local, remote, false) || onFailCalls != 1 {
			t.Fatalf("%s: fresh dial must record backoff and invoke onDialFail (inBackoff=%v onFail=%d)",
				name, p.inBackoff(local, remote, false), onFailCalls)
		}
	}

	t.Run("clearBackoffFor", func(t *testing.T) {
		runCase(t, "clearBackoffFor", func(p *modeAConnPool, remote a2al.Address) {
			p.clearBackoffFor(remote)
		})
	})
	t.Run("ClearBackoffs", func(t *testing.T) {
		runCase(t, "ClearBackoffs", func(p *modeAConnPool, _ a2al.Address) {
			p.ClearBackoffs()
		})
	})
}

func TestPeerObs_LateDialFailDoesNotOverwriteFresherPathLive(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	b := newPeerObsBook()
	b.nowFn = func() time.Time { return now }
	remote := testAID(t, "f1")

	// Dial starts at t0.
	dialStartedAt := now
	// At t0+2s, an inbound/live path is observed.
	now = now.Add(2 * time.Second)
	b.observePathLive(remote)

	// At t0+5s, the dial started at t0 fails with ErrNoAgent -> must be ignored!
	now = now.Add(3 * time.Second)
	b.observeDialFailAt(remote, host.ErrNoAgent, dialStartedAt)

	if b.hasRecentAbsentSignal(remote) {
		t.Fatal("stale dial failure started before pathLive must not mark absent signal")
	}
	b.mu.Lock()
	ent := b.peers[remote]
	staleFailSet := !ent.lastDialFailAt.IsZero() || !ent.lastNoAgentAt.IsZero()
	b.mu.Unlock()
	if staleFailSet {
		t.Fatalf("stale dial failure overwrote peerObs after pathLive: %+v", ent)
	}

	// A dial started AFTER pathLive (t0+3s > t0+2s) failing at t0+6s MUST be recorded.
	freshStart := now.Add(-2 * time.Second) // t0+3s
	now = now.Add(time.Second)              // t0+6s
	b.observeDialFailAt(remote, host.ErrNoAgent, freshStart)
	if !b.hasRecentAbsentSignal(remote) {
		t.Fatal("fresh dial failure after pathLive must record ErrNoAgent")
	}
}
