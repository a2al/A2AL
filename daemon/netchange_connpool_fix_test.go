// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
	"github.com/coder/websocket"
	"github.com/quic-go/quic-go"
)

type stubTimeoutErr struct{}

func (stubTimeoutErr) Error() string   { return "i/o timeout" }
func (stubTimeoutErr) Timeout() bool   { return true }
func (stubTimeoutErr) Temporary() bool { return true }

type stubStream struct {
	mu          sync.Mutex
	deadline    time.Time
	writeErr    error
	readErr     error
	readBuf     bytes.Buffer
	written     bytes.Buffer
	closed      bool
	onReadBlock func(dl time.Time) error
}

func (s *stubStream) StreamID() quic.StreamID { return 4 }
func (s *stubStream) Read(p []byte) (int, error) {
	s.mu.Lock()
	fn := s.onReadBlock
	dl := s.deadline
	rerr := s.readErr
	s.mu.Unlock()
	if fn != nil {
		if err := fn(dl); err != nil {
			return 0, err
		}
	}
	if rerr != nil {
		return 0, rerr
	}
	return s.readBuf.Read(p)
}
func (s *stubStream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return s.written.Write(p)
}
func (s *stubStream) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return nil
}
func (s *stubStream) CancelRead(quic.StreamErrorCode)        {}
func (s *stubStream) CancelWrite(quic.StreamErrorCode)       {}
func (s *stubStream) Context() context.Context               { return context.Background() }
func (s *stubStream) SetReadDeadline(t time.Time) error      { return s.SetDeadline(t) }
func (s *stubStream) SetWriteDeadline(t time.Time) error     { return s.SetDeadline(t) }
func (s *stubStream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}

type stubStreamConn struct {
	*stubConn
	stream *stubStream
}

func newStubStreamConn(str *stubStream) *stubStreamConn {
	return &stubStreamConn{stubConn: newStubConn(), stream: str}
}

func (c *stubStreamConn) OpenStreamSync(ctx context.Context) (quic.Stream, error) {
	if c.openErr != nil {
		return nil, c.openErr
	}
	return c.stream, nil
}

func TestIsStreamDeadConnErr(t *testing.T) {
	liveConn := newStubConn()
	deadConn := newStubConn()
	deadConn.cancel()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	cases := []struct {
		name string
		ctx  context.Context
		conn quic.Connection
		err  error
		want bool
	}{
		{"nil err", context.Background(), liveConn, nil, false},
		{"dead conn ctx", canceledCtx, deadConn, errors.New("any"), true},
		{"outer ctx cancelled on live conn", canceledCtx, liveConn, stubTimeoutErr{}, false},
		{"open stream err", context.Background(), liveConn, &errOpenStream{errors.New("open")}, true},
		{"io.EOF not dead", context.Background(), liveConn, io.EOF, false},
		{"io.ErrUnexpectedEOF not dead", context.Background(), liveConn, io.ErrUnexpectedEOF, false},
		{"quic.StreamError not dead", context.Background(), liveConn, &quic.StreamError{StreamID: 4, ErrorCode: 1}, false},
		{"net timeout is dead", context.Background(), liveConn, stubTimeoutErr{}, true},
		{"deadline exceeded is dead", context.Background(), liveConn, context.DeadlineExceeded, true},
		{"quic transport error is dead", context.Background(), liveConn, &quic.TransportError{ErrorCode: quic.NoError}, true},
		{"quic application error is dead", context.Background(), liveConn, &quic.ApplicationError{ErrorCode: 1}, true},
		{"quic idle timeout is dead", context.Background(), liveConn, &quic.IdleTimeoutError{}, true},
		{"generic local error not dead", context.Background(), liveConn, errors.New("bad cbor"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isStreamDeadConnErr(tc.ctx, tc.conn, tc.err); got != tc.want {
				t.Fatalf("isStreamDeadConnErr() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSendEnvelopeOn_CapsDeadlineAndClassifiesErrors(t *testing.T) {
	t.Run("caps 25s caller deadline to envelopeRPCTimeout and marks timeout dead", func(t *testing.T) {
		str := &stubStream{readErr: stubTimeoutErr{}}
		conn := newStubStreamConn(str)
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()

		before := time.Now()
		_, connDead, err := sendEnvelopeOn(ctx, conn, "chat.msg", []byte("hi"))
		if err == nil {
			t.Fatal("expected error")
		}
		if !connDead {
			t.Fatal("expected connDead=true on stream timeout")
		}
		str.mu.Lock()
		dl := str.deadline
		str.mu.Unlock()
		if dl.IsZero() {
			t.Fatal("expected stream deadline to be set")
		}
		if dl.After(before.Add(envelopeRPCTimeout + time.Second)) {
			t.Fatalf("stream deadline %v exceeded envelopeRPCTimeout (%v)", dl.Sub(before), envelopeRPCTimeout)
		}
	})

	t.Run("EOF does not mark conn dead", func(t *testing.T) {
		str := &stubStream{readErr: io.EOF}
		conn := newStubStreamConn(str)
		_, connDead, err := sendEnvelopeOn(context.Background(), conn, "chat.msg", []byte("hi"))
		if err == nil {
			t.Fatal("expected error")
		}
		if connDead {
			t.Fatal("EOF must not mark conn dead")
		}
	})

	t.Run("StreamError does not mark conn dead", func(t *testing.T) {
		str := &stubStream{readErr: &quic.StreamError{StreamID: 4, ErrorCode: 2}}
		conn := newStubStreamConn(str)
		_, connDead, err := sendEnvelopeOn(context.Background(), conn, "chat.msg", []byte("hi"))
		if err == nil {
			t.Fatal("expected error")
		}
		if connDead {
			t.Fatal("StreamError must not mark conn dead")
		}
	})

	t.Run("caller cancel does not mark live conn dead", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		str := &stubStream{
			onReadBlock: func(time.Time) error {
				cancel()
				return stubTimeoutErr{}
			},
		}
		conn := newStubStreamConn(str)
		_, connDead, err := sendEnvelopeOn(ctx, conn, "chat.msg", []byte("hi"))
		if err == nil {
			t.Fatal("expected error")
		}
		if connDead {
			t.Fatal("caller cancel must not mark live conn dead")
		}
	})
}

func TestSendMailboxQuic_EvictsOnTimeoutNotOnEOFOrHeld(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sr, err := protocol.SignRecord(priv, aid, protocol.RecTypeMailbox, []byte("payload"), 1, uint64(time.Now().Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	msgID := sha256.Sum256(sr.Payload)
	local := testAID(t, "11")
	remote := testAID(t, "22")

	t.Run("EOF keeps pooled conn", func(t *testing.T) {
		d := &Daemon{connPool: newModeAConnPool(nil, slog.Default())}
		conn := newStubStreamConn(&stubStream{readErr: io.EOF})
		putLive(d, local, remote, conn)

		if err := d.sendMailboxQuic(context.Background(), conn, msgID, sr); err == nil {
			t.Fatal("expected error")
		}
		if d.connPool.getLive(local, remote) != conn {
			t.Fatal("EOF must not evict pooled conn")
		}
	})

	t.Run("timeout evicts unheld pooled conn", func(t *testing.T) {
		d := &Daemon{connPool: newModeAConnPool(nil, slog.Default())}
		conn := newStubStreamConn(&stubStream{readErr: stubTimeoutErr{}})
		putLive(d, local, remote, conn)

		if err := d.sendMailboxQuic(context.Background(), conn, msgID, sr); err == nil {
			t.Fatal("expected error")
		}
		if d.connPool.getLive(local, remote) != nil {
			t.Fatal("timeout must evict unheld pooled conn")
		}
	})

	t.Run("timeout preserves retained tunnel conn", func(t *testing.T) {
		d := &Daemon{connPool: newModeAConnPool(nil, slog.Default())}
		conn := newStubStreamConn(&stubStream{readErr: stubTimeoutErr{}})
		putLive(d, local, remote, conn)
		d.connPool.retain(local, remote, false)

		if err := d.sendMailboxQuic(context.Background(), conn, msgID, sr); err == nil {
			t.Fatal("expected error")
		}
		if d.connPool.getLive(local, remote) != conn {
			t.Fatal("retained tunnel conn must not be evicted")
		}
	})
}

func TestRunGroupSync_HandshakeErrorClassification(t *testing.T) {
	priv, aid := testSyncIdentity(t)
	store, err := group.Create(t.TempDir(), priv, aid, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	liveConn := newStubConn()

	t.Run("peer EOF before Have is not dead conn", func(t *testing.T) {
		str := &stubStream{readErr: io.EOF}
		_, err := runGroupSync(store, str, str)
		if err == nil {
			t.Fatal("expected error")
		}
		var hsErr *errGroupSyncHandshake
		if errors.As(err, &hsErr) {
			t.Fatalf("EOF before Have must not be wrapped as handshake dead error: %v", err)
		}
		if isStreamDeadConnErr(context.Background(), liveConn, err) {
			t.Fatal("EOF must not classify as dead conn")
		}
	})

	t.Run("timeout before Have is handshake dead conn", func(t *testing.T) {
		str := &stubStream{readErr: stubTimeoutErr{}}
		_, err := runGroupSync(store, str, str)
		if err == nil {
			t.Fatal("expected error")
		}
		var hsErr *errGroupSyncHandshake
		if !errors.As(err, &hsErr) {
			t.Fatalf("timeout before Have must be wrapped as errGroupSyncHandshake: %v", err)
		}
		if !isStreamDeadConnErr(context.Background(), liveConn, err) {
			t.Fatal("timeout before Have must classify as dead conn")
		}
	})
}

func TestConnPool_ClearBackoffsKeepsLiveConns(t *testing.T) {
	var dials atomic.Int32
	p := newModeAConnPool(func(context.Context, a2al.Address, a2al.Address, *protocol.EndpointRecord, bool, bool) (quic.Connection, bool, error) {
		dials.Add(1)
		return nil, false, errors.New("dial fail")
	}, slog.Default())

	local := testAID(t, "31")
	livePeer := testAID(t, "32")
	heldPeer := testAID(t, "33")
	backoffPeer := testAID(t, "34")

	liveConn := newStubConn()
	heldConn := newStubConn()
	p.mu.Lock()
	p.pool[connPoolKey{local: local, remote: livePeer}] = &connPoolEntry{conn: liveConn, lastUsed: time.Now()}
	p.pool[connPoolKey{local: local, remote: heldPeer}] = &connPoolEntry{conn: heldConn, refs: 1, lastUsed: time.Now()}
	p.mu.Unlock()

	// Seed a backoff record via auto dial failure.
	if _, _, err := p.acquire(context.Background(), local, backoffPeer, nil, false, false); err == nil {
		t.Fatal("expected dial failure")
	}
	if _, _, err := p.acquire(context.Background(), local, backoffPeer, nil, false, false); err == nil || !strings.Contains(err.Error(), "backoff") {
		t.Fatalf("expected backoff before ClearBackoffs, got %v", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials=%d want 1", dials.Load())
	}

	p.ClearBackoffs()

	// Both live conns must survive untouched and still open.
	if p.getLive(local, livePeer) != liveConn || liveConn.Context().Err() != nil {
		t.Fatal("live unheld conn must not be touched by ClearBackoffs")
	}
	if p.getLive(local, heldPeer) != heldConn || heldConn.Context().Err() != nil {
		t.Fatal("live held conn must not be touched by ClearBackoffs")
	}

	// Backoff peer can now dial immediately on user=false.
	if _, _, err := p.acquire(context.Background(), local, backoffPeer, nil, false, false); err == nil {
		t.Fatal("expected dial failure on retry")
	}
	if dials.Load() != 2 {
		t.Fatalf("expected immediate retry after ClearBackoffs, dials=%d want 2", dials.Load())
	}
}

func TestWakeUnsentChats_OnlyActiveMutualWithUnsent(t *testing.T) {
	d := newTestDaemon(t)
	activeAID := newTestAgent(t, d)
	inactiveAID := newTestAgent(t, d)

	mutualUnsent := testAID(t, "41")
	mutualEmpty := testAID(t, "42")
	pendingPeer := testAID(t, "43")
	inactivePeer := testAID(t, "44")

	// Mark only activeAID as having a fresh heartbeat.
	d.touchHeartbeat(activeAID)

	// Setup activeAID's chat store.
	stActive, err := d.chatStore(activeAID)
	if err != nil {
		t.Fatal(err)
	}
	if err := stActive.SetMutual(mutualUnsent); err != nil {
		t.Fatal(err)
	}
	if _, err := stActive.AppendOut(mutualUnsent, chat.Rec{Body: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := stActive.SetMutual(mutualEmpty); err != nil {
		t.Fatal(err)
	}
	if err := stActive.PutOutPending(pendingPeer); err != nil {
		t.Fatal(err)
	}
	if _, err := stActive.AppendOut(pendingPeer, chat.Rec{Body: "pending"}); err != nil {
		t.Fatal(err)
	}

	// Setup inactiveAID's chat store with an unsent message.
	stInactive, err := d.chatStore(inactiveAID)
	if err != nil {
		t.Fatal(err)
	}
	if err := stInactive.SetMutual(inactivePeer); err != nil {
		t.Fatal(err)
	}
	if _, err := stInactive.AppendOut(inactivePeer, chat.Rec{Body: "sleep"}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var delivered []string
	done := make(chan struct{}, 4)
	d.chatDeliverHook = func(_ context.Context, local, remote a2al.Address, kind string, _ []byte, _ bool) (EnvelopeResult, error) {
		mu.Lock()
		delivered = append(delivered, local.String()+"->"+remote.String()+":"+kind)
		mu.Unlock()
		done <- struct{}{}
		return EnvelopeResult{Code: protocol.EnvelopeOK}, nil
	}

	d.wakeUnsentChats()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for active mutual unsent chat wake")
	}
	// Give any spurious wakes a short window to fire.
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	want := activeAID.String() + "->" + mutualUnsent.String() + ":" + chat.KindMsg
	if len(delivered) != 1 || delivered[0] != want {
		t.Fatalf("delivered=%v, want [%s]", delivered, want)
	}
}

func TestRunHubSession_NetChangePingLiveKeepsSession(t *testing.T) {
	d := newTestDaemon(t)
	var regs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols: []string{signaling.SubprotocolICE},
		})
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			_, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if fr, err := signaling.DecodeFrame(data); err == nil && fr.T == "reg" {
				regs.Add(1)
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{signaling.SubprotocolICE},
	})
	if err != nil {
		t.Fatal(err)
	}

	notify := make(chan struct{}, 1)
	netPing := make(chan struct{}, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		d.runHubSession(ctx, conn, wsURL, newIncomingDedup(), notify, netPing)
	}()

	// Trigger network-change ping on a healthy WS: Ping succeeds, reg is sent, session stays up.
	netPing <- struct{}{}

	deadline := time.Now().Add(2 * time.Second)
	for regs.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if regs.Load() == 0 {
		t.Fatal("expected reg frame after live netchange ping")
	}
	select {
	case <-exited:
		t.Fatal("healthy session must not exit on netchange ping")
	default:
	}

	cancel()
	select {
	case <-exited:
	case <-time.After(2 * time.Second):
		t.Fatal("session did not exit on cancel")
	}
}

func TestRunHubSession_NetChangePingHalfOpenClosesFast(t *testing.T) {
	d := newTestDaemon(t)
	releaseServer := make(chan struct{})
	defer close(releaseServer)

	// Server accepts WS upgrade then never reads, simulating a half-open TCP
	// black hole that never answers WebSocket Ping frames.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols: []string{signaling.SubprotocolICE},
		})
		if err != nil {
			return
		}
		defer c.CloseNow()
		select {
		case <-r.Context().Done():
		case <-releaseServer:
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		Subprotocols: []string{signaling.SubprotocolICE},
	})
	if err != nil {
		t.Fatal(err)
	}

	notify := make(chan struct{}, 1)
	netPing := make(chan struct{}, 1)
	exited := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(exited)
		d.runHubSession(ctx, conn, wsURL, newIncomingDedup(), notify, netPing)
	}()

	netPing <- struct{}{}

	select {
	case <-exited:
		elapsed := time.Since(start)
		if elapsed > iceNetChangePingTimeout+3*time.Second {
			t.Fatalf("half-open session took %v to close, want ~%v", elapsed, iceNetChangePingTimeout)
		}
	case <-time.After(iceNetChangePingTimeout + 4*time.Second):
		t.Fatalf("half-open session did not close within %v", iceNetChangePingTimeout+4*time.Second)
	}
}

func TestRepublishRegisteredAgents_RespectsLiveness(t *testing.T) {
	d := newTestDaemon(t)
	aliveAID := newTestAgent(t, d)
	inactiveAID := newTestAgent(t, d)

	// Mark both as previously published (Seq >= 1) and register on host;
	// only aliveAID has a fresh heartbeat.
	d.regMu.Lock()
	eAlive := d.reg.Get(aliveAID)
	eAlive.Seq = 1
	_ = d.reg.Put(eAlive)
	eInactive := d.reg.Get(inactiveAID)
	eInactive.Seq = 1
	_ = d.reg.Put(eInactive)
	d.regMu.Unlock()
	if err := d.h.RegisterDelegatedAgent(aliveAID, eAlive.OpPriv, eAlive.DelegationCBOR); err != nil {
		t.Fatal(err)
	}
	if err := d.h.RegisterDelegatedAgent(inactiveAID, eInactive.OpPriv, eInactive.DelegationCBOR); err != nil {
		t.Fatal(err)
	}

	d.touchHeartbeat(aliveAID)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d.republishRegisteredAgents(ctx)

	d.regMu.RLock()
	seqAlive := d.reg.Get(aliveAID).Seq
	seqInactive := d.reg.Get(inactiveAID).Seq
	d.regMu.RUnlock()

	if seqAlive != 2 {
		t.Fatalf("alive agent seq=%d, want 2", seqAlive)
	}
	if seqInactive != 1 {
		t.Fatalf("inactive agent seq=%d, want 1", seqInactive)
	}
}
