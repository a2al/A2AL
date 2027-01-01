// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package dht

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/routing"
	"github.com/a2al/a2al/transport"
)

// countingDelayTransport wraps a transport.Transport to count outbound
// MsgFindValue packets and optionally delay or drop them for deterministic
// in-flight concurrency tests.
type countingDelayTransport struct {
	inner          transport.Transport
	findValueSends atomic.Int32
	delayNs        atomic.Int64
	dropFindValue  atomic.Bool
	onFindValue    func()
	mu             sync.Mutex
	closed         bool
}

func (c *countingDelayTransport) Send(addr net.Addr, data []byte) error {
	if dec, err := protocol.VerifyAndDecode(data); err == nil && dec.Header.MsgType == protocol.MsgFindValue {
		c.findValueSends.Add(1)
		if c.onFindValue != nil {
			c.onFindValue()
		}
		if c.dropFindValue.Load() {
			return nil
		}
		if d := time.Duration(c.delayNs.Load()); d > 0 {
			cp := append([]byte(nil), data...)
			go func() {
				time.Sleep(d)
				c.mu.Lock()
				closed := c.closed
				c.mu.Unlock()
				if !closed {
					_ = c.inner.Send(addr, cp)
				}
			}()
			return nil
		}
	}
	return c.inner.Send(addr, data)
}

func (c *countingDelayTransport) Receive() ([]byte, net.Addr, error) { return c.inner.Receive() }
func (c *countingDelayTransport) LocalAddr() net.Addr                { return c.inner.LocalAddr() }
func (c *countingDelayTransport) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.inner.Close()
}

// setupTwoNodeMemPair creates a querier node (wrapped in countingDelayTransport)
// and a live responder node connected over transport.MemNetwork, with responder
// already bound in querier's routing table.
func setupTwoNodeMemPair(t *testing.T) (querier *Node, qTr *countingDelayTransport, responder *Node, rKS *memKS) {
	t.Helper()
	netw := transport.NewMemNetwork()
	rawQ, err := netw.NewTransport("querier")
	if err != nil {
		t.Fatal(err)
	}
	qTr = &countingDelayTransport{inner: rawQ}
	rTr, err := netw.NewTransport("responder")
	if err != nil {
		t.Fatal(err)
	}
	qKS := newMemKS(t)
	rKS = newMemKS(t)

	querier, err = NewNode(Config{Transport: qTr, Keystore: qKS})
	if err != nil {
		t.Fatal(err)
	}
	responder, err = NewNode(Config{Transport: rTr, Keystore: rKS})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = querier.Close()
		_ = responder.Close()
		_ = qTr.Close()
		_ = rTr.Close()
	})

	rID := a2al.NodeIDFromAddress(rKS.addr)
	qID := a2al.NodeIDFromAddress(qKS.addr)
	querier.BindPeerAddr(rID, rTr.LocalAddr())
	responder.BindPeerAddr(qID, qTr.LocalAddr())
	now := time.Now()
	querier.table.Add(contactNI(rKS.addr), routing.EntryMeta{VerifiedAt: now}, now)
	responder.table.Add(contactNI(qKS.addr), routing.EntryMeta{VerifiedAt: now}, now)

	querier.Start()
	responder.Start()
	return querier, qTr, responder, rKS
}

// TestWaitRPCAttempt_GuardCanceledAndShortOuterDeadline verifies:
//   - explicit context.Canceled never calls InvalidateConn (even after > minWait);
//   - a short outer DeadlineExceeded (< rpcMinWaitForInvalidate) never calls InvalidateConn;
//   - a genuine timeout (>= rpcMinWaitForInvalidate) still calls InvalidateConn with connGen.
func TestWaitRPCAttempt_GuardCanceledAndShortOuterDeadline(t *testing.T) {
	origMinWait := rpcMinWaitForInvalidate
	t.Cleanup(func() { rpcMinWaitForInvalidate = origMinWait })

	mp := newPerIDMockPunch()
	n := newBlackholeTestNode(t, mp)
	n.SetLearnedPathFirst(true)

	peerID := closeHearsayID(n.nid, 0xA1)
	peerAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 101).To4(), Port: 4121}
	n.BindPeerAddr(peerID, peerAddr)

	mp.mu.Lock()
	mp.conns[peerID] = true
	mp.gens[peerID] = 7
	mp.mu.Unlock()

	// 1. Explicit context.Canceled after waiting LONGER than minWait must NOT invalidate.
	rpcMinWaitForInvalidate = 20 * time.Millisecond
	ctxCancel, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := n.findNodeForID(ctxCancel, peerID, peerAddr, n.nid)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	mp.mu.Lock()
	invAfterCancel := len(mp.invalidatedGen[peerID])
	stillAlive1 := mp.conns[peerID]
	mp.mu.Unlock()
	if invAfterCancel != 0 || !stillAlive1 {
		t.Fatalf("Canceled RPC must not call InvalidateConn: calls=%d alive=%v", invAfterCancel, stillAlive1)
	}

	// 2. Short outer DeadlineExceeded (< rpcMinWaitForInvalidate) must NOT invalidate.
	rpcMinWaitForInvalidate = 300 * time.Millisecond
	ctxShort, cancelShort := context.WithTimeout(context.Background(), 35*time.Millisecond)
	_, err = n.findNodeForID(ctxShort, peerID, peerAddr, n.nid)
	cancelShort()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	mp.mu.Lock()
	invAfterShort := len(mp.invalidatedGen[peerID])
	stillAlive2 := mp.conns[peerID]
	mp.mu.Unlock()
	if invAfterShort != 0 || !stillAlive2 {
		t.Fatalf("short outer deadline (<minWait) must not call InvalidateConn: calls=%d alive=%v", invAfterShort, stillAlive2)
	}

	// 3. Genuine timeout (>= rpcMinWaitForInvalidate) MUST invalidate with connGen=7.
	rpcMinWaitForInvalidate = 30 * time.Millisecond
	ctxReal, cancelReal := context.WithTimeout(context.Background(), 70*time.Millisecond)
	_, err = n.findNodeForID(ctxReal, peerID, peerAddr, n.nid)
	cancelReal()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	mp.mu.Lock()
	gens := append([]uint64(nil), mp.invalidatedGen[peerID]...)
	aliveAfterReal := mp.conns[peerID]
	mp.mu.Unlock()
	if len(gens) != 1 || gens[0] != 7 || aliveAfterReal {
		t.Fatalf("genuine timeout (>=minWait) must invalidate gen=7: gens=%v alive=%v", gens, aliveAfterReal)
	}
}

// TestFindRecords_SingleflightCoalescesAndPropagatesContacts verifies:
//   - concurrent FindRecords for the same (target, recType) coalesce into 1 network RPC;
//   - every waiter gets NodesContacted() populated (read-path compatibility) and a defensive copy;
//   - LocalStorePut completes before followers wake (immediate LocalStoreGet pubkey visibility);
//   - confirmed-absent concurrent lookups also coalesce and propagate NodesContacted().
func TestFindRecords_SingleflightCoalescesAndPropagatesContacts(t *testing.T) {
	querier, qTr, responder, _ := setupTwoNodeMemPair(t)
	qTr.delayNs.Store(int64(80 * time.Millisecond))

	// Publish a target 0x01 record on responder (not in querier's local store).
	targetKS := newMemKS(t)
	targetKey := a2al.NodeIDFromAddress(targetKS.addr)
	now := time.Now().Truncate(time.Second)
	rec, err := protocol.SignEndpointRecord(targetKS.priv, targetKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.9:4242"},
		NatType:   protocol.NATFullCone,
	}, 3, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := responder.LocalStorePut(targetKey, rec); err != nil {
		t.Fatal(err)
	}

	const N = 8
	var wg sync.WaitGroup
	startCh := make(chan struct{})
	results := make([][]protocol.SignedRecord, N)
	contacts := make([]int, N)
	errs := make([]error, N)
	storeVisible := make([]bool, N)

	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			q := NewQuery(querier)
			recs, err := q.FindRecords(ctx, targetKey, protocol.RecTypeEndpoint)
			results[idx] = recs
			contacts[idx] = q.NodesContacted()
			errs[idx] = err
			// Must already be persisted in local store before waiter returns.
			if got := querier.LocalStoreGet(targetKey, protocol.RecTypeEndpoint); len(got) > 0 && len(got[0].Pubkey) > 0 {
				storeVisible[idx] = true
			}
			// Mutate our returned slice to verify defensive cloning isolates waiters.
			if len(recs) > 0 {
				recs[0] = protocol.SignedRecord{}
			}
		}(i)
	}
	close(startCh)
	wg.Wait()

	if sends := qTr.findValueSends.Load(); sends != 1 {
		t.Fatalf("expected 1 coalesced FIND_VALUE send for %d concurrent hits, got %d", N, sends)
	}
	for i := 0; i < N; i++ {
		if errs[i] != nil {
			t.Fatalf("waiter %d error: %v", i, errs[i])
		}
		if len(results[i]) != 1 {
			t.Fatalf("waiter %d got %d records, want 1", i, len(results[i]))
		}
		if contacts[i] < 1 {
			t.Fatalf("waiter %d NodesContacted=%d, want >= 1", i, contacts[i])
		}
		if !storeVisible[i] {
			t.Fatalf("waiter %d did not see LocalStorePut record immediately on return", i)
		}
	}

	// Part 2: concurrent confirmed-absent lookups also coalesce and propagate NodesContacted.
	qTr.findValueSends.Store(0)
	absentKS := newMemKS(t)
	absentKey := a2al.NodeIDFromAddress(absentKS.addr)

	startCh2 := make(chan struct{})
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh2
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			q := NewQuery(querier)
			_, err := q.FindRecords(ctx, absentKey, protocol.RecTypeEndpoint)
			contacts[idx] = q.NodesContacted()
			errs[idx] = err
		}(i)
	}
	close(startCh2)
	wg.Wait()

	if sends := qTr.findValueSends.Load(); sends != 1 {
		t.Fatalf("expected 1 coalesced FIND_VALUE send for %d concurrent misses, got %d", N, sends)
	}
	for i := 0; i < N; i++ {
		if !errors.Is(errs[i], ErrNoMatchingRecords) {
			t.Fatalf("absent waiter %d err=%v, want ErrNoMatchingRecords", i, errs[i])
		}
		if contacts[i] < 1 {
			t.Fatalf("absent waiter %d NodesContacted=%d, want >= 1", i, contacts[i])
		}
	}
}

// TestFindRecords_SingleflightShortWaiterDoesNotCancelLongWaiter verifies that
// a short-deadline caller (e.g. 5s prefetch) timing out leaves the shared query
// running for a longer caller (e.g. group_sync), and the short caller's
// NodesContacted stays 0 on early exit.
func TestFindRecords_SingleflightShortWaiterDoesNotCancelLongWaiter(t *testing.T) {
	querier, qTr, responder, _ := setupTwoNodeMemPair(t)
	qTr.delayNs.Store(int64(160 * time.Millisecond))

	targetKS := newMemKS(t)
	targetKey := a2al.NodeIDFromAddress(targetKS.addr)
	now := time.Now().Truncate(time.Second)
	rec, err := protocol.SignEndpointRecord(targetKS.priv, targetKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.10:4242"},
		NatType:   protocol.NATFullCone,
	}, 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := responder.LocalStorePut(targetKey, rec); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	var shortErr, longErr error
	var shortContacts, longContacts int
	var longRecs []protocol.SignedRecord

	// Short waiter (40ms) starts and attaches first.
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer cancel()
		q := NewQuery(querier)
		_, shortErr = q.FindRecords(ctx, targetKey, protocol.RecTypeEndpoint)
		shortContacts = q.NodesContacted()
	}()

	// Long waiter (3s) joins the exact same in-flight call after 10ms.
	go func() {
		defer wg.Done()
		time.Sleep(10 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		q := NewQuery(querier)
		longRecs, longErr = q.FindRecords(ctx, targetKey, protocol.RecTypeEndpoint)
		longContacts = q.NodesContacted()
	}()

	wg.Wait()

	if !errors.Is(shortErr, context.DeadlineExceeded) {
		t.Fatalf("short waiter err=%v, want DeadlineExceeded", shortErr)
	}
	if shortContacts != 0 {
		t.Fatalf("short waiter early exit NodesContacted=%d, want 0", shortContacts)
	}
	if longErr != nil || len(longRecs) != 1 {
		t.Fatalf("long waiter failed after short waiter left: recs=%d err=%v", len(longRecs), longErr)
	}
	if longContacts < 1 {
		t.Fatalf("long waiter NodesContacted=%d, want >= 1", longContacts)
	}
	if sends := qTr.findValueSends.Load(); sends != 1 {
		t.Fatalf("expected 1 shared FIND_VALUE send, got %d", sends)
	}
}

// TestFindRecords_SingleflightLastWaiterCancelsAndCleansMap verifies that when
// the last waiter cancels early, the map entry is removed immediately under the
// same lock and the shared query is canceled so a subsequent caller starts a
// fresh query and never attaches to the canceled call.
func TestFindRecords_SingleflightLastWaiterCancelsAndCleansMap(t *testing.T) {
	querier, qTr, responder, _ := setupTwoNodeMemPair(t)
	qTr.dropFindValue.Store(true)

	targetKS := newMemKS(t)
	targetKey := a2al.NodeIDFromAddress(targetKS.addr)
	now := time.Now().Truncate(time.Second)
	rec, err := protocol.SignEndpointRecord(targetKS.priv, targetKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.11:4242"},
		NatType:   protocol.NATFullCone,
	}, 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := responder.LocalStorePut(targetKey, rec); err != nil {
		t.Fatal(err)
	}

	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	q1 := NewQuery(querier)
	_, err = q1.FindRecords(ctx1, targetKey, protocol.RecTypeEndpoint)
	cancel1()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}

	// Map entry must ALREADY be removed immediately when last waiter exited.
	querier.findInflightMu.Lock()
	remaining := len(querier.findInflight)
	querier.findInflightMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected findInflight map empty immediately after last waiter canceled, got %d", remaining)
	}

	// Re-enable responder and immediately run a fresh FindRecords: must succeed.
	qTr.dropFindValue.Store(false)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	q2 := NewQuery(querier)
	recs, err := q2.FindRecords(ctx2, targetKey, protocol.RecTypeEndpoint)
	if err != nil || len(recs) != 1 {
		t.Fatalf("fresh FindRecords after canceled call failed: recs=%d err=%v", len(recs), err)
	}
}

// TestFindRecords_ResolveNetworkAndBypassModesStayIndependent verifies that
// ResolveNetwork, wildcard recType==0, and EnableTrace() bypass singleflight.
func TestFindRecords_ResolveNetworkAndBypassModesStayIndependent(t *testing.T) {
	querier, qTr, responder, _ := setupTwoNodeMemPair(t)
	qTr.delayNs.Store(int64(180 * time.Millisecond))

	targetKS := newMemKS(t)
	targetKey := a2al.NodeIDFromAddress(targetKS.addr)
	now := time.Now().Truncate(time.Second)
	rec, err := protocol.SignEndpointRecord(targetKS.priv, targetKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.12:4242"},
		NatType:   protocol.NATFullCone,
	}, 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	if err := responder.LocalStorePut(targetKey, rec); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(3)
	// 1. Standard FindRecords enters singleflight.
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = NewQuery(querier).FindRecords(ctx, targetKey, protocol.RecTypeEndpoint)
	}()
	// 2. ResolveNetwork runs concurrently and MUST issue its own independent RPC.
	go func() {
		defer wg.Done()
		time.Sleep(15 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, _, rerr := NewQuery(querier).ResolveNetwork(ctx, targetKey); rerr != nil {
			t.Errorf("ResolveNetwork: %v", rerr)
		}
	}()
	// 3. Traced FindRecords also bypasses singleflight.
	go func() {
		defer wg.Done()
		time.Sleep(15 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		qt := NewQuery(querier)
		tr := qt.EnableTrace()
		if _, terr := qt.FindRecords(ctx, targetKey, protocol.RecTypeEndpoint); terr != nil {
			t.Errorf("traced FindRecords: %v", terr)
		}
		if tr.Attempted == 0 {
			t.Errorf("traced FindRecords should have bypassed singleflight and recorded hops")
		}
	}()
	wg.Wait()

	if sends := qTr.findValueSends.Load(); sends < 3 {
		t.Fatalf("expected >= 3 independent FIND_VALUE sends (FindRecords + ResolveNetwork + traced), got %d", sends)
	}
}

// TestRunIterQuery_EmptyTimeoutReturnsCtxErr_PreservesPartialAndFindNode verifies:
//   - empty timeout on FindRecords / ResolveNetwork / AggregateRecords returns ctx.Err();
//   - AggregateRecords with partial records before timeout returns those records with err==nil;
//   - FindNode on timeout still returns collected nodes with err==nil.
func TestRunIterQuery_EmptyTimeoutReturnsCtxErr_PreservesPartialAndFindNode(t *testing.T) {
	querier, qTr, _, _ := setupTwoNodeMemPair(t)
	qTr.dropFindValue.Store(true)

	targetKey := a2al.NodeID{0x55, 0x66}

	// 1. ResolveNetwork empty timeout -> context.DeadlineExceeded (NOT ErrNoEndpoint).
	ctx1, cancel1 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, _, err := NewQuery(querier).ResolveNetwork(ctx1, targetKey)
	cancel1()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ResolveNetwork empty timeout: got %v, want DeadlineExceeded", err)
	}

	// 2. AggregateRecords empty timeout -> context.DeadlineExceeded (NOT ErrNoMatchingRecords).
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, err = NewQuery(querier).AggregateRecords(ctx2, targetKey, protocol.RecTypeMailbox)
	cancel2()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AggregateRecords empty timeout: got %v, want DeadlineExceeded", err)
	}

	// 3. AggregateRecords with partial local-seeded record + timed-out peer -> returns partial record, err==nil!
	senderKS := newMemKS(t)
	now := time.Now().Truncate(time.Second)
	epRec, err := protocol.SignEndpointRecord(senderKS.priv, senderKS.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.15:4242"},
	}, 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	partKey := a2al.NodeIDFromAddress(senderKS.addr)
	if err := querier.LocalStorePut(partKey, epRec); err != nil {
		t.Fatal(err)
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	partial, err := NewQuery(querier).AggregateRecords(ctx3, partKey, protocol.RecTypeEndpoint)
	cancel3()
	if err != nil || len(partial) != 1 {
		t.Fatalf("AggregateRecords partial hit on timeout must preserve records: len=%d err=%v", len(partial), err)
	}

	// 4. FindNode timeout mid-query must keep returning collected nodes with err==nil.
	querierFN, qTrFN, responderFN, _ := setupTwoNodeMemPair(t)
	// Give responderFN a third contact (dead addr) so FindNode receives it from
	// responderFN, adds it to allSeen, then blocks querying it until ctx4 expires.
	ghostKS := newMemKS(t)
	ghostID := a2al.NodeIDFromAddress(ghostKS.addr)
	ghostAddr := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 200).To4(), Port: 4121}
	responderFN.BindPeerAddr(ghostID, ghostAddr)
	nowFN := time.Now()
	ghostNI := contactNI(ghostKS.addr)
	ghostNI.IP = ghostAddr.IP
	ghostNI.Port = uint16(ghostAddr.Port)
	responderFN.table.Add(ghostNI, routing.EntryMeta{VerifiedAt: nowFN}, nowFN)
	querierFN.BindPeerAddr(ghostID, ghostAddr)
	_ = qTrFN

	ctx4, cancel4 := context.WithTimeout(context.Background(), 250*time.Millisecond)
	nodes, err := NewQuery(querierFN).FindNode(ctx4, targetKey)
	cancel4()
	if err != nil || len(nodes) == 0 {
		t.Fatalf("FindNode on timeout must still return collected nodes with err==nil: len=%d err=%v", len(nodes), err)
	}
}

// TestPrefetchNATEndpoints_TwoTierBackoffAndConcurrentWaveDedup verifies:
//   - confirmed absent (ErrNoMatchingRecords && NodesContacted>0) writes 30m (cap);
//   - 0-responder silence writes Tier 2 (60s, failCount=1), NOT 30m;
//   - concurrent wave of failing prefetch calls does NOT stack failCount beyond 1;
//   - active 30m entry is NOT downgraded by a later transient failure;
//   - parent ctx cancellation writes nothing.
func TestPrefetchNATEndpoints_TwoTierBackoffAndConcurrentWaveDedup(t *testing.T) {
	querier, qTr, _, _ := setupTwoNodeMemPair(t)

	// Case A: Confirmed absent (live responder answers empty -> NodesContacted >= 1) -> 30m cap.
	absentID := randomNegTestID(t)
	absentInfo := protocol.NodeInfo{NodeID: append([]byte(nil), absentID[:]...)}
	querier.prefetchNATEndpoints(context.Background(), []protocol.NodeInfo{absentInfo})

	querier.epPrefetchNegMu.RLock()
	eAbsent, ok := querier.epPrefetchNeg[nodeIDKey(absentID)]
	querier.epPrefetchNegMu.RUnlock()
	if !ok || eAbsent.failCount != epPrefetchFailCountCap || time.Until(eAbsent.retryAt) < probeBadDelay-time.Minute {
		t.Fatalf("confirmed absent want 30m cap, got ok=%v entry=%+v", ok, eAbsent)
	}

	// Case B: 0-responder silence + 10 concurrent prefetch waves on the same target:
	// must land in Tier 2 (failCount=1, ~60s), NOT stack to cap (30m)!
	qTr.dropFindValue.Store(true)
	slowID := randomNegTestID(t)
	slowInfo := protocol.NodeInfo{NodeID: append([]byte(nil), slowID[:]...)}

	// Use a short queryPeerTimeout-bounded ctx? No: parent ctx stays alive; dropFindValue
	// makes the single peer time out at 2s (0 responders, fctx 5s still alive -> ErrNoMatchingRecords + NodesContacted==0).
	const waves = 10
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < waves; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			querier.prefetchNATEndpoints(context.Background(), []protocol.NodeInfo{slowInfo})
		}()
	}
	close(start)
	wg.Wait()

	querier.epPrefetchNegMu.RLock()
	eSlow, ok := querier.epPrefetchNeg[nodeIDKey(slowID)]
	querier.epPrefetchNegMu.RUnlock()
	if !ok {
		t.Fatal("expected Tier-2 transient backoff entry for 0-responder failure")
	}
	if eSlow.failCount != 1 {
		t.Fatalf("concurrent wave stacked failCount=%d, want 1 (~60s)", eSlow.failCount)
	}
	rem := time.Until(eSlow.retryAt)
	if rem < 45*time.Second || rem > 75*time.Second {
		t.Fatalf("Tier-2 delay=%v, want ~60s", rem)
	}

	// Case C: Parent ctx cancellation must NOT write any entry (use a fresh
	// querier whose responder is still reachable in candidate pool, dropping
	// FIND_VALUE so parent ctx expires mid-flight).
	qCancel, qTrCancel, respCancel, rKSCancel := setupTwoNodeMemPair(t)
	qTrCancel.dropFindValue.Store(true)
	// Promote responder to Good track so FindRecords launches immediately at t=0.
	qCancel.recordSuccess(a2al.NodeIDFromAddress(rKSCancel.addr), respCancel.LocalAddr(), 10*time.Millisecond)
	parentCancelID := randomNegTestID(t)
	parentCancelInfo := protocol.NodeInfo{NodeID: append([]byte(nil), parentCancelID[:]...)}
	pctx, pcancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	qCancel.prefetchNATEndpoints(pctx, []protocol.NodeInfo{parentCancelInfo})
	pcancel()

	qCancel.epPrefetchNegMu.RLock()
	_, wroteOnParentCancel := qCancel.epPrefetchNeg[nodeIDKey(parentCancelID)]
	qCancel.epPrefetchNegMu.RUnlock()
	if wroteOnParentCancel {
		t.Fatal("parent ctx cancellation must not write epPrefetchNeg")
	}

	// Case D: Active 30m confirmed-absent entry must NOT be downgraded by a
	// transient failure racing in flight, while an expired transient entry CAN
	// be upgraded by a confirmed-absent query.
	qTier, qTrTier, respTier, rKSTier := setupTwoNodeMemPair(t)
	qTier.recordSuccess(a2al.NodeIDFromAddress(rKSTier.addr), respTier.LocalAddr(), 10*time.Millisecond)
	noDownID := randomNegTestID(t)
	qTrTier.dropFindValue.Store(true)
	// Inject an active 30m confirmed-absent entry AFTER Filter 3 passes (as soon
	// as the transient prefetch dispatches FIND_VALUE) so the in-flight transient
	// failure directly hits the no-downgrade guard under epPrefetchNegMu.
	var seededOnce sync.Once
	qTrTier.onFindValue = func() {
		seededOnce.Do(func() {
			qTier.epPrefetchNegMu.Lock()
			qTier.epPrefetchNeg[nodeIDKey(noDownID)] = epPrefetchNegEntry{
				retryAt:   time.Now().Add(probeBadDelay),
				failCount: epPrefetchFailCountCap,
			}
			qTier.epPrefetchNegMu.Unlock()
		})
	}
	qTier.prefetchNATEndpoints(context.Background(), []protocol.NodeInfo{{NodeID: append([]byte(nil), noDownID[:]...)}})
	qTrTier.onFindValue = nil
	qTier.epPrefetchNegMu.RLock()
	eNoDown := qTier.epPrefetchNeg[nodeIDKey(noDownID)]
	qTier.epPrefetchNegMu.RUnlock()
	if eNoDown.failCount != epPrefetchFailCountCap || time.Until(eNoDown.retryAt) < probeBadDelay-time.Minute {
		t.Fatalf("transient failure must not downgrade active 30m confirmed-absent entry: %+v", eNoDown)
	}

	// Verify upgrading a prior transient entry when confirmed absent succeeds:
	qTierUp, _, respTierUp, rKSTierUp := setupTwoNodeMemPair(t)
	qTierUp.recordSuccess(a2al.NodeIDFromAddress(rKSTierUp.addr), respTierUp.LocalAddr(), 10*time.Millisecond)
	upgradeID := randomNegTestID(t)
	qTierUp.epPrefetchNegMu.Lock()
	qTierUp.epPrefetchNeg[nodeIDKey(upgradeID)] = epPrefetchNegEntry{
		retryAt:   time.Now().Add(-time.Second), // expired so Filter 3 lets this round run
		failCount: 1,
	}
	qTierUp.epPrefetchNegMu.Unlock()
	qTierUp.prefetchNATEndpoints(context.Background(), []protocol.NodeInfo{{NodeID: append([]byte(nil), upgradeID[:]...)}})
	qTierUp.epPrefetchNegMu.RLock()
	eUp := qTierUp.epPrefetchNeg[nodeIDKey(upgradeID)]
	qTierUp.epPrefetchNegMu.RUnlock()
	if eUp.failCount != epPrefetchFailCountCap || time.Until(eUp.retryAt) < probeBadDelay-time.Minute {
		t.Fatalf("confirmed absent must upgrade prior transient entry to 30m cap, got %+v", eUp)
	}
}

// TestOnStore_ClearsEpPrefetchNegForEndpointOnly verifies:
//   - inbound MsgStore with verified 0x01 clears epPrefetchNeg (both explicit and zero key);
//   - non-endpoint MsgStore does NOT clear epPrefetchNeg;
//   - stale / rejected MsgStore does NOT clear epPrefetchNeg.
func TestOnStore_ClearsEpPrefetchNegForEndpointOnly(t *testing.T) {
	sender, _, receiver, _ := setupTwoNodeMemPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Explicit key + verified 0x01 -> clears epPrefetchNeg.
	ks1 := newMemKS(t)
	id1 := a2al.NodeIDFromAddress(ks1.addr)
	now := time.Now().Truncate(time.Second)
	ep1, err := protocol.SignEndpointRecord(ks1.priv, ks1.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.21:4242"},
	}, 2, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	receiver.epPrefetchNegMu.Lock()
	receiver.epPrefetchNeg[nodeIDKey(id1)] = epPrefetchNegEntry{
		retryAt:   time.Now().Add(probeBadDelay),
		failCount: epPrefetchFailCountCap,
	}
	receiver.epPrefetchNegMu.Unlock()

	ok, _, _, _, err := sender.StoreAt(ctx, receiver.LocalAddr(), id1, ep1)
	if err != nil || !ok {
		t.Fatalf("StoreAt explicit key: ok=%v err=%v", ok, err)
	}
	receiver.epPrefetchNegMu.RLock()
	_, still1 := receiver.epPrefetchNeg[nodeIDKey(id1)]
	receiver.epPrefetchNegMu.RUnlock()
	if still1 {
		t.Fatal("onStore with explicit key + verified 0x01 did not clear epPrefetchNeg")
	}

	// 2. Omitted/zero key + verified 0x01 -> falls back to recordKeyForSigned and clears epPrefetchNeg.
	ks2 := newMemKS(t)
	id2 := a2al.NodeIDFromAddress(ks2.addr)
	ep2, err := protocol.SignEndpointRecord(ks2.priv, ks2.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.22:4242"},
	}, 2, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	receiver.epPrefetchNegMu.Lock()
	receiver.epPrefetchNeg[nodeIDKey(id2)] = epPrefetchNegEntry{
		retryAt:   time.Now().Add(probeBadDelay),
		failCount: epPrefetchFailCountCap,
	}
	receiver.epPrefetchNegMu.Unlock()

	ok, _, _, _, err = sender.StoreAt(ctx, receiver.LocalAddr(), a2al.NodeID{}, ep2)
	if err != nil || !ok {
		t.Fatalf("StoreAt zero key: ok=%v err=%v", ok, err)
	}
	receiver.epPrefetchNegMu.RLock()
	_, still2 := receiver.epPrefetchNeg[nodeIDKey(id2)]
	receiver.epPrefetchNegMu.RUnlock()
	if still2 {
		t.Fatal("onStore with omitted/zero key + verified 0x01 did not clear epPrefetchNeg")
	}

	// 3. Stale 0x01 (seq=1 < existing seq=2 -> ErrStaleRecord) must NOT clear a newly seeded neg entry.
	receiver.epPrefetchNegMu.Lock()
	receiver.epPrefetchNeg[nodeIDKey(id1)] = epPrefetchNegEntry{
		retryAt:   time.Now().Add(probeBadDelay),
		failCount: epPrefetchFailCountCap,
	}
	receiver.epPrefetchNegMu.Unlock()
	ep1Stale, err := protocol.SignEndpointRecord(ks1.priv, ks1.addr, protocol.EndpointPayload{
		Endpoints: []string{"quic://10.0.0.21:4242"},
	}, 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _, _ = sender.StoreAt(ctx, receiver.LocalAddr(), id1, ep1Stale)
	receiver.epPrefetchNegMu.RLock()
	_, stillStale := receiver.epPrefetchNeg[nodeIDKey(id1)]
	receiver.epPrefetchNegMu.RUnlock()
	if !stillStale {
		t.Fatal("stale 0x01 (ErrStaleRecord) must not clear epPrefetchNeg")
	}

	// 4. Non-endpoint sovereign record (0x02 profile) must NOT clear epPrefetchNeg.
	ks3 := newMemKS(t)
	id3 := a2al.NodeIDFromAddress(ks3.addr)
	profRec, err := protocol.SignRecord(ks3.priv, ks3.addr, protocol.RecTypeAgentProfile, []byte(`{"name":"test"}`), 1, uint64(now.Unix()), 3600)
	if err != nil {
		t.Fatal(err)
	}
	receiver.epPrefetchNegMu.Lock()
	receiver.epPrefetchNeg[nodeIDKey(id3)] = epPrefetchNegEntry{
		retryAt:   time.Now().Add(probeBadDelay),
		failCount: epPrefetchFailCountCap,
	}
	receiver.epPrefetchNegMu.Unlock()

	ok, _, _, _, err = sender.StoreAt(ctx, receiver.LocalAddr(), id3, profRec)
	if err != nil || !ok {
		t.Fatalf("StoreAt profile: ok=%v err=%v", ok, err)
	}
	receiver.epPrefetchNegMu.RLock()
	_, stillProf := receiver.epPrefetchNeg[nodeIDKey(id3)]
	receiver.epPrefetchNegMu.RUnlock()
	if !stillProf {
		t.Fatal("onStore with non-endpoint record must not clear epPrefetchNeg")
	}
}
