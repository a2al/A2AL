// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/natsense"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/transport"
)

func TestShouldSkipDirect(t *testing.T) {
	signal := "wss://signal.example.com"

	tests := []struct {
		name     string
		er       *protocol.EndpointRecord
		wantSkip bool
	}{
		// nil record → never skip
		{name: "nil record", er: nil, wantSkip: false},

		// No signal URL → never skip regardless of NAT type
		{name: "unknown/no-signal", er: &protocol.EndpointRecord{NatType: protocol.NATUnknown}, wantSkip: false},
		{name: "fullcone/no-signal", er: &protocol.EndpointRecord{NatType: protocol.NATFullCone}, wantSkip: false},
		{name: "restricted/no-signal", er: &protocol.EndpointRecord{NatType: protocol.NATRestricted}, wantSkip: false},
		{name: "port-restricted/no-signal", er: &protocol.EndpointRecord{NatType: protocol.NATPortRestricted}, wantSkip: false},
		{name: "symmetric/no-signal", er: &protocol.EndpointRecord{NatType: protocol.NATSymmetric}, wantSkip: false},

		// NATUnknown + signal → try direct first (we don't know NAT topology)
		{name: "unknown/signal", er: &protocol.EndpointRecord{NatType: protocol.NATUnknown, Signal: signal}, wantSkip: false},

		// NATFullCone + signal → try direct first (inbound UDP likely works)
		{name: "fullcone/signal", er: &protocol.EndpointRecord{NatType: protocol.NATFullCone, Signal: signal}, wantSkip: false},

		// NATRestricted + signal → skip direct; cold UDP blocked by NAT filter
		{name: "restricted/signal", er: &protocol.EndpointRecord{NatType: protocol.NATRestricted, Signal: signal}, wantSkip: true},

		// NATPortRestricted + signal → skip direct; port must also match
		{name: "port-restricted/signal", er: &protocol.EndpointRecord{NatType: protocol.NATPortRestricted, Signal: signal}, wantSkip: true},

		// NATSymmetric + signal → skip direct; port prediction impossible
		{name: "symmetric/signal", er: &protocol.EndpointRecord{NatType: protocol.NATSymmetric, Signal: signal}, wantSkip: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldSkipDirect(tc.er)
			if got != tc.wantSkip {
				t.Errorf("shouldSkipDirect(%+v) = %v, want %v", tc.er, got, tc.wantSkip)
			}
		})
	}
}

func mustUDPAddr(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		panic(err)
	}
	return a
}

// TestFilterDirectTargets verifies that per-candidate filtering preserves
// IPv6 GUA candidates even when the peer's v4 NAT type mandates ICE-only.
func TestFilterDirectTargets(t *testing.T) {
	signal := "wss://signal.example.com"
	v4addr := mustUDPAddr("1.2.3.4:4121")
	v6addr := mustUDPAddr("[2408:8207::1]:4121")
	both := []*net.UDPAddr{v4addr, v6addr}

	tests := []struct {
		name      string
		addrs     []*net.UDPAddr
		er        *protocol.EndpointRecord
		wantAddrs []*net.UDPAddr
	}{
		{
			name:      "nil record → all candidates pass",
			addrs:     both,
			er:        nil,
			wantAddrs: both,
		},
		{
			name:      "fullcone+signal → all candidates pass",
			addrs:     both,
			er:        &protocol.EndpointRecord{NatType: protocol.NATFullCone, Signal: signal},
			wantAddrs: both,
		},
		{
			name:  "symmetric+signal → v4 dropped, v6 kept",
			addrs: both,
			er:    &protocol.EndpointRecord{NatType: protocol.NATSymmetric, Signal: signal},
			// v6 GUA is directly reachable regardless of v4 NAT type.
			wantAddrs: []*net.UDPAddr{v6addr},
		},
		{
			name:      "restricted+signal → v4 dropped, v6 kept",
			addrs:     both,
			er:        &protocol.EndpointRecord{NatType: protocol.NATRestricted, Signal: signal},
			wantAddrs: []*net.UDPAddr{v6addr},
		},
		{
			name:  "symmetric/no-signal → all candidates kept (no ICE fallback)",
			addrs: both,
			er:    &protocol.EndpointRecord{NatType: protocol.NATSymmetric},
			// Without a signal URL there is no ICE path; we must try direct.
			wantAddrs: both,
		},
		{
			name:      "v4-only symmetric+signal → all dropped (empty result)",
			addrs:     []*net.UDPAddr{v4addr},
			er:        &protocol.EndpointRecord{NatType: protocol.NATSymmetric, Signal: signal},
			wantAddrs: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := filterDirectTargets(tc.addrs, tc.er)
			if len(got) != len(tc.wantAddrs) {
				t.Fatalf("filterDirectTargets len=%d, want %d; got %v", len(got), len(tc.wantAddrs), got)
			}
			for i, a := range got {
				if a.String() != tc.wantAddrs[i].String() {
					t.Errorf("addr[%d] = %v, want %v", i, a, tc.wantAddrs[i])
				}
			}
		})
	}
}

// TestDialTargets verifies that dialTargets filters candidates by local IP-family
// capability, while falling back to the full list when no candidate matches.
func TestDialTargets(t *testing.T) {
	v4ep := "quic://1.2.3.4:4121"
	v6ep := "quic://[2408:8207::1]:4121"
	erBoth := &protocol.EndpointRecord{Endpoints: []string{v4ep, v6ep}}
	erV4Only := &protocol.EndpointRecord{Endpoints: []string{v4ep}}
	erV6Only := &protocol.EndpointRecord{Endpoints: []string{v6ep}}

	tests := []struct {
		name    string
		hasV4   bool
		hasV6   bool
		er      *protocol.EndpointRecord
		wantLen int
		wantV4  bool // result contains v4
		wantV6  bool // result contains v6
	}{
		{
			name:    "dual-stack host → both candidates",
			hasV4:   true,
			hasV6:   true,
			er:      erBoth,
			wantLen: 2,
		},
		{
			name:    "v4-only host → only v4 candidate",
			hasV4:   true,
			hasV6:   false,
			er:      erBoth,
			wantLen: 1,
			wantV4:  true,
		},
		{
			name:    "v6-only host → only v6 candidate",
			hasV4:   false,
			hasV6:   true,
			er:      erBoth,
			wantLen: 1,
			wantV6:  true,
		},
		{
			// No candidate matches capability → fallback to full list.
			name:    "v4-only host, record has only v6 → fallback to full list",
			hasV4:   true,
			hasV6:   false,
			er:      erV6Only,
			wantLen: 1,
			wantV6:  true,
		},
		{
			name:    "v6-only host, record has only v4 → fallback to full list",
			hasV4:   false,
			hasV6:   true,
			er:      erV4Only,
			wantLen: 1,
			wantV4:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := &Host{hasV4: tc.hasV4, hasV6: tc.hasV6}
			got, err := h.dialTargets(tc.er)
			if err != nil {
				t.Fatalf("dialTargets error: %v", err)
			}
			if len(got) != tc.wantLen {
				t.Fatalf("want %d addrs, got %d: %v", tc.wantLen, len(got), got)
			}
			if tc.wantLen == 1 {
				isV6 := got[0].IP.To4() == nil
				if tc.wantV4 && isV6 {
					t.Errorf("expected v4 addr, got v6: %v", got[0])
				}
				if tc.wantV6 && !isV6 {
					t.Errorf("expected v6 addr, got v4: %v", got[0])
				}
			}
		})
	}
}

// TestFirstV4SrflxAddr verifies that firstV4SrflxAddr correctly identifies
// the first IPv4 address from a mixed v4/v6 list regardless of order.
func TestFirstV4SrflxAddr(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		want  string
	}{
		{name: "empty", addrs: nil, want: ""},
		{name: "v4 only", addrs: []string{"1.2.3.4:4121"}, want: "1.2.3.4:4121"},
		{name: "v6 only", addrs: []string{"[2408:8207::1]:4121"}, want: ""},
		{name: "v4 first", addrs: []string{"1.2.3.4:4121", "[2408:8207::1]:4121"}, want: "1.2.3.4:4121"},
		{name: "v6 first", addrs: []string{"[2408:8207::1]:4121", "1.2.3.4:4121"}, want: "1.2.3.4:4121"},
		{name: "multiple v4", addrs: []string{"1.2.3.4:4121", "5.6.7.8:4121"}, want: "1.2.3.4:4121"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := firstV4SrflxAddr(tc.addrs)
			if got != tc.want {
				t.Errorf("firstV4SrflxAddr(%v) = %q, want %q", tc.addrs, got, tc.want)
			}
		})
	}
}

// TestExpandSymmetricPunch_DualStack is a regression for P2 hazard 1:
// when the remote srflx list contains both v4 and v6 (from TrustedUDPAll),
// map iteration may put v6 first. expandSymmetricPunch must receive v4 base.
func TestExpandSymmetricPunch_DualStack(t *testing.T) {
	v4 := "1.2.3.4:4121"
	v6 := "[2408:8207::1]:4121"

	// v6 appears first (worst case map order). firstV4SrflxAddr must still find v4.
	base := firstV4SrflxAddr([]string{v6, v4})
	if base != v4 {
		t.Fatalf("expected v4 base %q, got %q", v4, base)
	}

	// expandSymmetricPunch with v4 base must produce sprayed ports.
	sprayed := expandSymmetricPunch(base, 2)
	if len(sprayed) <= 1 {
		t.Fatalf("expected spray > 1 entry, got %d: %v", len(sprayed), sprayed)
	}
	if sprayed[0] != v4 {
		t.Errorf("sprayed[0] = %q, want %q", sprayed[0], v4)
	}

	// expandSymmetricPunch with v6 primary must degrade gracefully to [v6].
	fallback := expandSymmetricPunch(v6, 2)
	if len(fallback) != 1 || fallback[0] != v6 {
		t.Errorf("v6 fallback: want [%q], got %v", v6, fallback)
	}
}

func TestRegisterPunchExpect_MultiSubscriberNoCollision(t *testing.T) {
	var h Host
	var peer a2al.Address
	peer[1] = 0x42

	ch1 := make(chan quic.Connection, 1)
	ch2 := make(chan quic.Connection, 1)
	unreg1 := h.registerPunchExpect(peer, ch1)
	unreg2 := h.registerPunchExpect(peer, ch2)

	h.punchExpectMu.Lock()
	n := len(h.punchExpect[peer])
	h.punchExpectMu.Unlock()
	if n != 2 {
		t.Fatalf("registered channels = %d, want 2", n)
	}

	unreg1()
	unreg1() // idempotent
	h.punchExpectMu.Lock()
	nAfter1 := len(h.punchExpect[peer])
	h.punchExpectMu.Unlock()
	if nAfter1 != 1 {
		t.Fatalf("after unreg1, channels = %d, want 1", nAfter1)
	}

	unreg2()
	h.punchExpectMu.Lock()
	_, exists := h.punchExpect[peer]
	h.punchExpectMu.Unlock()
	if exists {
		t.Fatal("expected map entry deleted after last unregister")
	}
}

func TestBuildPunchFireTargets_SymmetricDedupBoundedAndMappingGated(t *testing.T) {
	// 1. Symmetric ±5 keeps primary (+0) strictly first and symmetric ±5 bounds.
	got := expandSymmetricPunch("203.0.113.5:50000", 5)
	if len(got) != 11 || got[0] != "203.0.113.5:50000" || got[1] != "203.0.113.5:50001" || got[2] != "203.0.113.5:49999" {
		t.Fatalf("unexpected expandSymmetricPunch order/len: %v", got)
	}

	// 2. Stable local mapping: dual dynamic candidates [50000, 50030, 4121] + v6
	// sprays primary ±5 and secondary ±3, retains all raw candidates, and caps <= maxPunchFireTargets.
	raw := []string{"203.0.113.5:50000", "203.0.113.5:50030", "203.0.113.5:4121", "[2408:8207::1]:4121"}
	multi := buildPunchFireTargets(raw, natsense.NATSymmetric, true)
	if len(multi) > maxPunchFireTargets {
		t.Fatalf("len(multi) = %d, exceeds maxPunchFireTargets=%d", len(multi), maxPunchFireTargets)
	}
	set := make(map[string]struct{}, len(multi))
	for _, s := range multi {
		if _, dup := set[s]; dup {
			t.Fatalf("duplicate target %q in %v", s, multi)
		}
		set[s] = struct{}{}
	}
	for _, must := range raw {
		if _, ok := set[must]; !ok {
			t.Fatalf("raw candidate %q was dropped from %v", must, multi)
		}
	}
	if _, ok := set["203.0.113.5:50031"]; !ok {
		t.Fatalf("expected secondary +1 spray 203.0.113.5:50031 when allowSecondarySpray=true: %v", multi)
	}

	// 3. Unstable/multi-port local mapping (allowSecondarySpray=false): does NOT
	// spray secondary candidate (avoids self-burning 18 sequential ports), while
	// still retaining 50030 and 4121 as single-point targets.
	single := buildPunchFireTargets(raw, natsense.NATSymmetric, false)
	if len(single) != 14 { // 11 primary ±5 + 50030 + 4121 + v6
		t.Fatalf("len(single) = %d, want 14: %v", len(single), single)
	}
	for _, s := range single {
		if s == "203.0.113.5:50031" {
			t.Fatalf("unexpected secondary spray when allowSecondarySpray=false: %v", single)
		}
	}

	// 4. Overlapping dual candidates [50000, 50003, 4121] deduplicate cleanly.
	overlap := buildPunchFireTargets([]string{"203.0.113.5:50000", "203.0.113.5:50003", "203.0.113.5:4121"}, natsense.NATSymmetric, true)
	seenOverlap := make(map[string]struct{}, len(overlap))
	for _, s := range overlap {
		if _, dup := seenOverlap[s]; dup {
			t.Fatalf("duplicate in overlapping spray: %q", s)
		}
		seenOverlap[s] = struct{}{}
	}

	// 5. False-FullCone local host with multi-port evidence reports hasStableLocalPortMapping() == false.
	sense := natsense.NewSense(3)
	var r1, r2 a2al.NodeID
	r1[0], r2[0] = 1, 2
	w1, _ := protocol.FormatObservedUDP(net.ParseIP("198.51.100.2"), 40001)
	w2, _ := protocol.FormatObservedUDP(net.ParseIP("198.51.100.2"), 40009)
	sense.Record(r1, w1)
	sense.Record(r2, w2)
	sense.RecordV4ProbeResult(true)
	fakeFC := Host{sense: sense, upnpURL: "quic://198.51.100.2:4121"}
	if fakeFC.hasStableLocalPortMapping() {
		t.Fatal("hasStableLocalPortMapping = true, want false when HasMultiPortEvidence is true despite UPnP/probe")
	}
}

func TestShouldDeferICEGather_GateAndEOCRelease(t *testing.T) {
	sense := natsense.NewSense(1)
	w, _ := protocol.FormatObservedUDP(net.ParseIP("203.0.113.1"), 4121)
	var r1 a2al.NodeID
	r1[0] = 7
	sense.Record(r1, w) // HasTrustedV4() == true!

	h := Host{sense: sense, stunProber: &muxSTUNProber{}}
	// Even with HasTrustedV4() == true, shared-socket non-public non-UPnP session
	// that runs punch MUST still defer GatherCandidates (shields false-FullCone).
	if !h.shouldDeferICEGather(true) {
		t.Fatal("shouldDeferICEGather(true) = false, want true even when HasTrustedV4 is true")
	}
	if h.shouldDeferICEGather(false) {
		t.Fatal("shouldDeferICEGather(false) = true, want false when session will not punch")
	}
	h.upnpURL = "quic://203.0.113.1:4121"
	if h.shouldDeferICEGather(true) {
		t.Fatal("shouldDeferICEGather = true, want false when active UPnP exists")
	}
	h.upnpURL = ""
	sense.RecordV4BindPublic(true)
	if h.shouldDeferICEGather(true) {
		t.Fatal("shouldDeferICEGather = true, want false on public v4 bind")
	}

	// Legacy non-DCUtR peer sending "eoc" without any punch frame releases head-start immediately.
	sess := &iceSession{remoteEOC: make(chan struct{})}
	close(sess.remoteEOC)
	fired := make(chan struct{})
	t0 := time.Now()
	waitPunchHeadStart(context.Background(), sess, true, fired, false)
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Fatalf("waitPunchHeadStart took %v on non-DCUtR eoc, want immediate release", d)
	}

	// Callee-anchored: eoc without any punch frame still releases immediately.
	sessA := &iceSession{remoteEOC: make(chan struct{}), punchSeen: make(chan struct{})}
	close(sessA.remoteEOC)
	t0 = time.Now()
	waitPunchHeadStart(context.Background(), sessA, true, fired, true)
	if d := time.Since(t0); d > 50*time.Millisecond {
		t.Fatalf("anchored waitPunchHeadStart took %v on non-DCUtR eoc, want immediate release", d)
	}
}

// The callee-side 550 ms window must be counted from the first punch frame, so
// slow signaling (punch-init arriving late) cannot release deferred ICE gather
// before Round 1 can fire; fired still releases it immediately.
func TestWaitPunchHeadStart_AnchorsWindowOnFirstPunchFrame(t *testing.T) {
	sess := &iceSession{remoteEOC: make(chan struct{}), punchSeen: make(chan struct{})}
	fired := make(chan struct{})

	go func() {
		time.Sleep(700 * time.Millisecond) // later than the old fixed 550 ms
		sess.sawPunch.Store(true)
		close(sess.punchSeen)
	}()
	t0 := time.Now()
	waitPunchHeadStart(context.Background(), sess, true, fired, true)
	d := time.Since(t0)
	if d < 700*time.Millisecond+450*time.Millisecond || d > 700*time.Millisecond+800*time.Millisecond {
		t.Fatalf("released after %v, want ~700ms (punch frame) + ~550ms window", d)
	}

	// fired releases immediately even before any punch frame.
	sess2 := &iceSession{remoteEOC: make(chan struct{}), punchSeen: make(chan struct{})}
	fired2 := make(chan struct{})
	go func() { time.Sleep(50 * time.Millisecond); close(fired2) }()
	t1 := time.Now()
	waitPunchHeadStart(context.Background(), sess2, true, fired2, true)
	if d := time.Since(t1); d > 200*time.Millisecond {
		t.Fatalf("fired release took %v, want ~50ms", d)
	}

	// Caller (anchorOnPunch=false) keeps the original fixed 550 ms window.
	sess3 := &iceSession{remoteEOC: make(chan struct{}), punchSeen: make(chan struct{})}
	t2 := time.Now()
	waitPunchHeadStart(context.Background(), sess3, true, make(chan struct{}), false)
	if d := time.Since(t2); d < 450*time.Millisecond || d > 900*time.Millisecond {
		t.Fatalf("caller window = %v, want ~550ms", d)
	}
}

type memSTUNPacketConn struct {
	hits    atomic.Int32
	inCh    chan []byte
	srcAddr *net.UDPAddr
	closed  chan struct{}
}

func (c *memSTUNPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case b := <-c.inCh:
		return copy(p, b), c.srcAddr, nil
	}
}

func (c *memSTUNPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 20 && p[0] == 0x00 && p[1] == 0x01 {
		c.hits.Add(1)
		resp := make([]byte, 32)
		resp[0], resp[1] = 0x01, 0x01
		binary.BigEndian.PutUint16(resp[2:4], 12)
		binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
		copy(resp[8:20], p[8:20])
		binary.BigEndian.PutUint16(resp[20:22], 0x0020)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[25] = 0x01 // IPv4
		binary.BigEndian.PutUint16(resp[26:28], 55026^uint16(stunMagicCookie>>16))
		rawIP := binary.BigEndian.Uint32([]byte{203, 0, 113, 10}) ^ stunMagicCookie
		binary.BigEndian.PutUint32(resp[28:32], rawIP)
		if u, ok := addr.(*net.UDPAddr); ok {
			c.srcAddr = u
		}
		c.inCh <- resp
	}
	return len(p), nil
}

func (c *memSTUNPacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *memSTUNPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 4121}
}
func (c *memSTUNPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memSTUNPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memSTUNPacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestPunchLocalAddrs_PreservesExpiredRaceStartReflexAndSuppressesFreshReprobe(t *testing.T) {
	mc := &memSTUNPacketConn{
		inCh:    make(chan []byte, 4),
		srcAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 3478},
		closed:  make(chan struct{}),
	}
	mux := transport.NewUDPMux(mc)
	mux.StartReadLoop()
	defer mux.Close()

	qt := &quic.Transport{Conn: mux.QUICPacketConn()}
	defer qt.Close()

	h := Host{
		cfg:        Config{ICESTUNURLs: []string{"stun:198.51.100.1:3478"}},
		sense:      natsense.NewSense(3),
		quicTr:     qt,
		stunProber: newMuxSTUNProber(mux),
	}

	// 1. Fresh raceStartReflex (< punchReflexFreshWindow): suppresses re-probe (0 STUN hits).
	freshCtx := ctxWithRaceStartReflex(context.Background(), raceStartReflexSample{
		addr: "203.0.113.10:55000",
		at:   time.Now(),
	})
	addrs1, _, dyn1 := h.punchLocalAddrs(freshCtx)
	if got := mc.hits.Load(); got != 0 {
		t.Fatalf("fresh raceStartReflex triggered %d STUN probes, want 0", got)
	}
	if dyn1 != 55000 || len(addrs1) != 2 || addrs1[0] != "203.0.113.10:55000" || addrs1[1] != "203.0.113.10:4121" {
		t.Fatalf("unexpected fresh addrs=%v dyn=%d", addrs1, dyn1)
	}

	// 2. Expired raceStartReflex (> punchReflexFreshWindow, e.g. after 2s stagger):
	// triggers 1 single-dest STUN probe AND retains BOTH [55000 (raceStart, primary ±5), 55026 (fresh, secondary ±3), 4121]!
	expiredCtx := ctxWithRaceStartReflex(context.Background(), raceStartReflexSample{
		addr: "203.0.113.10:55000",
		at:   time.Now().Add(-2 * time.Second),
	})
	addrs2, _, dyn2 := h.punchLocalAddrs(expiredCtx)
	if got := mc.hits.Load(); got != 1 {
		t.Fatalf("expired raceStartReflex triggered %d STUN probes, want 1", got)
	}
	if dyn2 != 55000 || len(addrs2) != 3 || addrs2[0] != "203.0.113.10:55000" || addrs2[1] != "203.0.113.10:55026" || addrs2[2] != "203.0.113.10:4121" {
		t.Fatalf("expired raceStartReflex must stay at Addrs[0] ahead of fresh sample; got addrs=%v dyn=%d", addrs2, dyn2)
	}

	// 3. A concurrent background DHT punch firing / releasing GatherCandidates
	// invalidates freshness reuse even within 1.2s so a subsequent business
	// punch probes a fresh port rather than reusing a burned port.
	h.cfg.ICESTUNURLs = []string{"stun:198.51.100.1:3478", "stun:198.51.100.2:3478"}
	burnedAt := time.Now()
	time.Sleep(2 * time.Millisecond)
	h.noteLocalPortBurn()
	burnedCtx := ctxWithRaceStartReflex(context.Background(), raceStartReflexSample{
		addr: "203.0.113.10:55000",
		at:   burnedAt,
	})
	addrs3, _, dyn3 := h.punchLocalAddrs(burnedCtx)
	if got := mc.hits.Load(); got != 2 {
		t.Fatalf("burned raceStartReflex triggered %d total STUN probes, want 2", got)
	}
	if dyn3 != 55000 || len(addrs3) != 3 || addrs3[0] != "203.0.113.10:55000" || addrs3[1] != "203.0.113.10:55026" {
		t.Fatalf("unexpected addrs after port burn: %v dyn=%d", addrs3, dyn3)
	}
}

func TestPunchLocalAddrs_DualStackAndIPv6OnlyFallback(t *testing.T) {
	v6IP := net.ParseIP("2408:8409:1821:dcb8::1")
	v6Wire, err := protocol.FormatObservedUDP(v6IP, 4121)
	if err != nil {
		t.Fatal(err)
	}
	v6Addr := "[2408:8409:1821:dcb8::1]:4121"

	newSenseWithTrustedV6 := func() *natsense.Sense {
		s := natsense.NewSense(3)
		for i := byte(1); i <= 3; i++ {
			var rid a2al.NodeID
			rid[0] = i
			s.Record(rid, v6Wire)
		}
		if got := s.TrustedUDPAll(); len(got) != 1 || got[0] != v6Addr {
			t.Fatalf("setup TrustedUDPAll=%v, want [%s]", got, v6Addr)
		}
		return s
	}

	newHost := func(t *testing.T, hasV4, hasV6 bool, upnpURL string) (*Host, *memSTUNPacketConn) {
		t.Helper()
		mc := &memSTUNPacketConn{
			inCh:    make(chan []byte, 4),
			srcAddr: &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 3478},
			closed:  make(chan struct{}),
		}
		mux := transport.NewUDPMux(mc)
		mux.StartReadLoop()
		t.Cleanup(func() { _ = mux.Close() })
		qt := &quic.Transport{Conn: mux.QUICPacketConn()}
		t.Cleanup(func() { _ = qt.Close() })
		return &Host{
			cfg:        Config{ICESTUNURLs: []string{"stun:198.51.100.1:3478"}},
			sense:      newSenseWithTrustedV6(),
			quicTr:     qt,
			stunProber: newMuxSTUNProber(mux),
			hasV4:      hasV4,
			hasV6:      hasV6,
			upnpURL:    upnpURL,
		}, mc
	}

	t.Run("dual_stack_trusted_v6_still_samples_v4_reflex", func(t *testing.T) {
		h, mc := newHost(t, true, true, "")
		addrs, hasTrustedV4, dyn := h.punchLocalAddrs(context.Background())
		if got := mc.hits.Load(); got != 1 {
			t.Fatalf("dual-stack without trusted v4 triggered %d STUN probes, want 1", got)
		}
		if hasTrustedV4 {
			t.Fatal("hasTrustedV4 should remain false when only v6 has natsense consensus")
		}
		if dyn != 55026 {
			t.Fatalf("dynamicPort = %d, want 55026", dyn)
		}
		want := []string{v6Addr, "203.0.113.10:55026", "203.0.113.10:4121"}
		if len(addrs) != len(want) {
			t.Fatalf("addrs = %v, want %v", addrs, want)
		}
		for i := range want {
			if addrs[i] != want[i] {
				t.Fatalf("addrs[%d] = %q, want %q (all=%v)", i, addrs[i], want[i], addrs)
			}
		}
	})

	t.Run("ipv6_only_skips_v4_stun_fallback", func(t *testing.T) {
		h, mc := newHost(t, false, true, "")
		addrs, hasTrustedV4, dyn := h.punchLocalAddrs(context.Background())
		if got := mc.hits.Load(); got != 0 {
			t.Fatalf("IPv6-only host triggered %d v4 STUN probes, want 0", got)
		}
		if hasTrustedV4 || dyn != 0 {
			t.Fatalf("unexpected hasTrustedV4=%v dyn=%d", hasTrustedV4, dyn)
		}
		if len(addrs) != 1 || addrs[0] != v6Addr {
			t.Fatalf("addrs = %v, want [%s]", addrs, v6Addr)
		}
	})

	t.Run("upnp_v4_suppresses_v4_fallback_while_non_v4_upnp_does_not", func(t *testing.T) {
		hV4, mcV4 := newHost(t, true, true, "quic://198.51.100.7:4121")
		addrs, hasTrustedV4, dyn := hV4.punchLocalAddrs(context.Background())
		if got := mcV4.hits.Load(); got != 0 {
			t.Fatalf("v4 UPnP host triggered %d STUN probes, want 0", got)
		}
		if hasTrustedV4 || dyn != 0 {
			t.Fatalf("unexpected hasTrustedV4=%v dyn=%d", hasTrustedV4, dyn)
		}
		if len(addrs) != 2 || addrs[0] != v6Addr || addrs[1] != "198.51.100.7:4121" {
			t.Fatalf("addrs = %v, want [%s 198.51.100.7:4121]", addrs, v6Addr)
		}

		hV6UPnP, mcV6 := newHost(t, true, true, "quic://[2408:8409:1821:dcb8::2]:4121")
		addrs2, _, dyn2 := hV6UPnP.punchLocalAddrs(context.Background())
		if got := mcV6.hits.Load(); got != 1 {
			t.Fatalf("non-v4 UPnP host triggered %d STUN probes, want 1", got)
		}
		if dyn2 != 55026 || len(addrs2) != 4 || addrs2[2] != "203.0.113.10:55026" {
			t.Fatalf("unexpected non-v4 UPnP addrs=%v dyn=%d", addrs2, dyn2)
		}
	})
}

type localAddrStubConn struct {
	quic.Connection
	local net.Addr
}

func (c *localAddrStubConn) LocalAddr() net.Addr { return c.local }

func TestIsMainQUICConnAndDHTPunchPoolMainSocket(t *testing.T) {
	h := &Host{
		quicTr: &quic.Transport{Conn: &memSTUNPacketConn{}},
	}

	mainConn := &localAddrStubConn{local: &net.UDPAddr{IP: net.IPv4(192, 168, 43, 58), Port: 4121}}
	iceConn := &localAddrStubConn{local: &net.UDPAddr{IP: net.IPv4(192, 168, 43, 58), Port: 57904}}

	if !h.isMainQUICConn(mainConn) {
		t.Fatal("mainConn (port 4121 == main 4121) should be recognized as main QUIC socket")
	}
	if h.isMainQUICConn(iceConn) {
		t.Fatal("iceConn (ephemeral port 57904 != main 4121) must NOT be recognized as main QUIC socket")
	}
	if h.isMainQUICConn(nil) {
		t.Fatal("nil conn must not be recognized as main QUIC socket")
	}

	pool := newDHTpunchPool(nil)
	pool.bind(h)
	var idMain, idICE a2al.NodeID
	idMain[0] = 1
	idICE[0] = 2
	pool.pool[idMain] = &modeBConn{qc: mainConn, onMainSocket: h.isMainQUICConn(mainConn)}
	pool.pool[idICE] = &modeBConn{qc: iceConn, onMainSocket: h.isMainQUICConn(iceConn)}

	if !pool.IsMainSocketConn(idMain) {
		t.Fatal("IsMainSocketConn(idMain) = false, want true")
	}
	if pool.IsMainSocketConn(idICE) {
		t.Fatal("IsMainSocketConn(idICE) = true, want false")
	}
	if pool.IsMainSocketConn(a2al.NodeID{}) {
		t.Fatal("IsMainSocketConn(unknown) = true, want false")
	}
}

type trackingPacketConn struct {
	net.PacketConn
	writes   atomic.Int32
	closes   atomic.Int32
	closedCh chan struct{}
	once     sync.Once
}

func newTrackingPacketConn(pc net.PacketConn) *trackingPacketConn {
	return &trackingPacketConn{
		PacketConn: pc,
		closedCh:   make(chan struct{}),
	}
}

func (c *trackingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes.Add(1)
	return c.PacketConn.WriteTo(p, addr)
}

func (c *trackingPacketConn) Close() error {
	c.closes.Add(1)
	c.once.Do(func() { close(c.closedCh) })
	return c.PacketConn.Close()
}

type countingMuxPacketConn struct {
	net.PacketConn
	stunWrites    atomic.Int32
	nonStunWrites atomic.Int32
}

func (c *countingMuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 20 && p[0] == 0x00 && p[1] == 0x01 {
		c.stunWrites.Add(1)
	} else {
		c.nonStunWrites.Add(1)
	}
	return c.PacketConn.WriteTo(p, addr)
}

func newMuxHost(t *testing.T, ks *memKS, listenAddr string, disableIPv6 bool) *Host {
	t.Helper()
	h, err := New(Config{
		KeyStore: ks, ListenAddr: listenAddr, QUICListenAddr: "",
		PrivateKey: ks.priv, MinObservedPeers: 3, FallbackHost: "127.0.0.1",
		DisableIPv6: disableIPv6,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// TestConnectRace_IsolatedDirectV4_SingleSocketNoMuxLeakAndSyncClose verifies:
//  1. When shouldSamplePunchReflex() is true and connectRace has multiple v4
//     targets, it creates at most one ephemeral udp4 socket (never per-target).
//  2. Zero direct QUIC packets and zero t=0 STUN packets touch h.quicTr (mux).
//  3. On cancel/failure, Transport and PacketConn close synchronously before
//     connectRace returns (no fd/goroutine leak).
//  4. When shouldSamplePunchReflex() is false (trusted v4 / UPnP / public /
//     split-port) OR on no-signal connectHappy, no ephemeral socket is created.
func TestConnectRace_IsolatedDirectV4_SingleSocketNoMuxLeakAndSyncClose(t *testing.T) {
	ksA, ksB := newMemKS(t), newMemKS(t)
	hb := newMuxHost(t, ksB, "127.0.0.1:0", true)
	hb.cfg.ICESTUNURLs = []string{"stun:198.51.100.1:3478"}
	if !hb.shouldSamplePunchReflex() {
		t.Fatal("precondition failed: expected shouldSamplePunchReflex() == true on fresh mux host")
	}

	// Swap mux's underlying QUIC packet conn with a counting wrapper so we can
	// prove zero direct QUIC and zero t=0 STUN packets touch the main socket.
	rawMuxPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawMuxPC.Close()
	cntMuxPC := &countingMuxPacketConn{PacketConn: rawMuxPC}
	cntMux := transport.NewUDPMux(cntMuxPC)
	cntMux.StartReadLoop()
	oldTr := hb.quicTr
	swapTr := &quic.Transport{Conn: cntMux.QUICPacketConn()}
	hb.quicTr = swapTr
	hb.stunProber = newMuxSTUNProber(cntMux)
	defer func() {
		// Close mux BEFORE Transport.Close so muxQUICConn.ReadFrom unblocks
		// (see doc-local/ICE与QUIC关闭原则.md).
		_ = cntMux.Close()
		_ = swapTr.Close()
		hb.quicTr = oldTr
	}()

	var (
		createdMu sync.Mutex
		created   []*trackingPacketConn
	)
	hb.ephemeralV4Listen = func() (net.PacketConn, error) {
		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		tc := newTrackingPacketConn(pc)
		createdMu.Lock()
		created = append(created, tc)
		createdMu.Unlock()
		return tc, nil
	}

	// Two silent local UDP listeners (never answer QUIC) as direct targets.
	sink1, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink1.Close()
	sink2, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()

	cert, err := hb.defaultAgentCert()
	if err != nil {
		t.Fatal(err)
	}
	targets := []*net.UDPAddr{sink1.LocalAddr().(*net.UDPAddr), sink2.LocalAddr().(*net.UDPAddr)}
	er := &protocol.EndpointRecord{
		Endpoints: []string{"quic://" + targets[0].String(), "quic://" + targets[1].String()},
		Signal:    "wss://127.0.0.1:1/unused",
	}

	// 1. Race canceled after both staggered v4 targets start (400ms > 250ms stagger, < 2s ICE stagger).
	ctx1, cancel1 := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel1()
	_, _, err = hb.connectRace(ctx1, cert, hb.Address(), ksA.addr, targets, er, false, "")
	if err == nil {
		t.Fatal("expected error when dialing silent sinks")
	}
	createdMu.Lock()
	n1 := len(created)
	var firstTC *trackingPacketConn
	if n1 > 0 {
		firstTC = created[0]
	}
	createdMu.Unlock()
	if n1 != 1 {
		t.Fatalf("ephemeralV4Listen calls = %d, want 1 (shared across 2 v4 targets)", n1)
	}
	if firstTC.writes.Load() == 0 {
		t.Fatal("expected direct QUIC Initial packets on ephemeral socket, got 0 writes")
	}
	if got := cntMuxPC.nonStunWrites.Load(); got != 0 {
		t.Fatalf("main mux socket sent %d non-STUN packets during isolated connectRace, want 0", got)
	}
	if got := cntMuxPC.stunWrites.Load(); got != 0 {
		t.Fatalf("main mux socket sent %d t=0 STUN packets during isolated connectRace, want 0", got)
	}
	if got := firstTC.closes.Load(); got != 1 {
		t.Fatalf("ephemeral socket close count = %d immediately after connectRace return, want 1 (synchronous close)", got)
	}

	// 2. No-signal connectHappy must stay on h.quicTr and NOT allocate an ephemeral socket.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	_, _ = hb.connectHappy(ctx2, cert, ksA.addr, targets[:1], DefaultConnectStagger)
	createdMu.Lock()
	n2 := len(created)
	createdMu.Unlock()
	if n2 != 1 {
		t.Fatalf("connectHappy allocated ephemeral socket: total calls = %d, want 1", n2)
	}
	if cntMuxPC.nonStunWrites.Load() == 0 {
		t.Fatal("expected no-signal connectHappy to send on main mux socket")
	}

	// 3. When shouldSamplePunchReflex() is false (e.g. UPnP active), connectRace
	// must NOT allocate an ephemeral socket.
	hb.upnpURL = "quic://203.0.113.5:4121"
	if hb.shouldSamplePunchReflex() {
		t.Fatal("expected shouldSamplePunchReflex() == false with UPnP")
	}
	ctx3, cancel3 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel3()
	_, _, _ = hb.connectRace(ctx3, cert, hb.Address(), ksA.addr, targets[:1], er, false, "")
	createdMu.Lock()
	n3 := len(created)
	createdMu.Unlock()
	if n3 != 1 {
		t.Fatalf("UPnP host allocated ephemeral socket in connectRace: total calls = %d, want 1", n3)
	}
}

// TestConnectRace_IsolatedDirectV4_WinLifecycleAndNoNatsensePollution verifies
// end-to-end direct QUIC win on the isolated ephemeral socket:
//  1. Connection completes rapidly and carries application stream traffic.
//  2. isMainQUICConn(winner) is false (Step 1B excludes it from main natsense).
//  3. Ephemeral PacketConn stays open while winner is active and closes
//     automatically when winner is closed.
func TestConnectRace_IsolatedDirectV4_WinLifecycleAndNoNatsensePollution(t *testing.T) {
	ksA, ksB := newMemKS(t), newMemKS(t)
	ha := newHost(t, ksA)
	hb := newMuxHost(t, ksB, "127.0.0.1:0", true)
	hb.hasV4 = true
	if !hb.shouldSamplePunchReflex() {
		t.Fatal("precondition failed: expected shouldSamplePunchReflex() == true")
	}

	var (
		mu      sync.Mutex
		created []*trackingPacketConn
	)
	hb.ephemeralV4Listen = func() (net.PacketConn, error) {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		tc := newTrackingPacketConn(pc)
		mu.Lock()
		created = append(created, tc)
		mu.Unlock()
		return tc, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	type acceptRes struct {
		ac  *AgentConn
		err error
	}
	aCh := make(chan acceptRes, 1)
	go func() {
		ac, err := acceptAndResolve(ctx, ha)
		aCh <- acceptRes{ac, err}
	}()

	er := &protocol.EndpointRecord{
		Endpoints: []string{"quic://" + ha.QUICLocalAddr().String()},
		NatType:   protocol.NATFullCone,
		Signal:    "wss://127.0.0.1:1/unused",
	}
	t0 := time.Now()
	conn, relayed, err := hb.ConnectFromRecord(ctx, ha.Address(), er)
	if err != nil {
		t.Fatalf("ConnectFromRecord: %v", err)
	}
	if relayed {
		t.Fatal("expected direct QUIC win, got relayed=true")
	}
	if elapsed := time.Since(t0); elapsed >= DefaultICEStagger {
		t.Fatalf("direct QUIC took %v, expected < %v", elapsed, DefaultICEStagger)
	}

	mu.Lock()
	if len(created) != 1 {
		mu.Unlock()
		t.Fatalf("ephemeralV4Listen calls = %d, want 1", len(created))
	}
	tc := created[0]
	mu.Unlock()

	if hb.isMainQUICConn(conn) {
		t.Fatalf("isMainQUICConn(winner) = true (local=%v main=%v), want false so 1B excludes it from natsense",
			conn.LocalAddr(), hb.QUICLocalAddr())
	}
	if tc.closes.Load() != 0 {
		t.Fatal("ephemeral socket closed prematurely while winning conn is still active")
	}

	// Verify application stream works across the ephemeral socket.
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	if _, err := str.Write([]byte("hello-ephemeral")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = str.Close()

	ar := <-aCh
	if ar.err != nil {
		t.Fatalf("callee Accept: %v", ar.err)
	}
	defer ar.ac.CloseWithError(0, "test done")
	srvStr, err := ar.ac.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("callee AcceptStream: %v", err)
	}
	got, err := io.ReadAll(srvStr)
	if err != nil {
		t.Fatalf("callee ReadAll: %v", err)
	}
	if string(got) != "hello-ephemeral" {
		t.Fatalf("callee got %q, want %q", string(got), "hello-ephemeral")
	}

	// Closing the winning connection must trigger automatic Transport + PacketConn teardown.
	_ = conn.CloseWithError(0, "done")
	select {
	case <-tc.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("ephemeral PacketConn was not closed after winning connection closed")
	}
}

// TestConnectRace_IsolatedDirectV4_DualStackV6WinsClosesV4Sync verifies that
// when a dual-stack connectRace has [v6, v4] and IPv6 wins on h.quicTr, the
// unused ephemeral v4 socket is closed synchronously before connectRace returns.
func TestConnectRace_IsolatedDirectV4_DualStackV6WinsClosesV4Sync(t *testing.T) {
	probeV6, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = probeV6.Close()

	ksA, ksB := newMemKS(t), newMemKS(t)
	ha, err := New(Config{
		KeyStore: ksA, ListenAddr: "[::1]:0", QUICListenAddr: "[::1]:0",
		PrivateKey: ksA.priv, MinObservedPeers: 1, FallbackHost: "::1",
	})
	if err != nil {
		t.Skipf("cannot bind dual/v6 callee host: %v", err)
	}
	t.Cleanup(func() { ha.Close() })

	hb := newMuxHost(t, ksB, "[::]:0", false)
	hb.hasV4 = true
	hb.hasV6 = true
	if !hb.shouldSamplePunchReflex() {
		t.Fatal("precondition failed: expected shouldSamplePunchReflex() == true")
	}

	var (
		mu      sync.Mutex
		created []*trackingPacketConn
	)
	hb.ephemeralV4Listen = func() (net.PacketConn, error) {
		pc, lerr := net.ListenPacket("udp4", "127.0.0.1:0")
		if lerr != nil {
			return nil, lerr
		}
		tc := newTrackingPacketConn(pc)
		mu.Lock()
		created = append(created, tc)
		mu.Unlock()
		return tc, nil
	}

	sinkV4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sinkV4.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() {
		ac, aerr := acceptAndResolve(ctx, ha)
		if aerr == nil && ac != nil {
			defer ac.CloseWithError(0, "done")
			<-ctx.Done()
		}
	}()

	er := &protocol.EndpointRecord{
		Endpoints: []string{
			fmt.Sprintf("quic://%s", ha.QUICLocalAddr().String()),
			fmt.Sprintf("quic://%s", sinkV4.LocalAddr().String()),
		},
		NatType: protocol.NATFullCone,
		Signal:  "wss://127.0.0.1:1/unused",
	}
	conn, relayed, err := hb.ConnectFromRecord(ctx, ha.Address(), er)
	if err != nil {
		t.Fatalf("ConnectFromRecord dual-stack: %v", err)
	}
	defer conn.CloseWithError(0, "done")
	if relayed {
		t.Fatal("expected direct v6 win, got relayed=true")
	}
	if !hb.isMainQUICConn(conn) {
		t.Fatalf("expected IPv6 win on main h.quicTr, got local=%v main=%v", conn.LocalAddr(), hb.QUICLocalAddr())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(created) != 1 {
		t.Fatalf("ephemeralV4Listen calls = %d, want 1", len(created))
	}
	if created[0].closes.Load() != 1 {
		t.Fatalf("unused ephemeral v4 socket close count = %d after v6 win, want 1 (synchronous close)", created[0].closes.Load())
	}
}
