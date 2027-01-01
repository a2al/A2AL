// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ice "github.com/pion/ice/v3"
	"github.com/pion/logging"
	"github.com/pion/transport/v3/vnet"
	"github.com/pion/turn/v3"
	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/identity"
	"github.com/a2al/a2al/internal/nodeks"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
)

// doubleSymNATLab builds a hermetic in-memory double-Symmetric NAT network using
// pion/transport/v3/vnet with a real RFC 5766/8656 pion/turn/v3 server on the
// public WAN router. Direct UDP between Caller and Callee is physically blocked
// by RFC 4787 EndpointDependent mapping + AddressAndPortDependent filtering.
type doubleSymNATLab struct {
	wan       *vnet.Router
	turnSrv   *turn.Server
	turnAddr  string // "198.51.100.1:3478"
	callerNet *vnet.Net
	calleeNet *vnet.Net

	allocCalls   atomic.Int64
	lastAuthUser atomic.Value // string
	authDelay    atomic.Int64 // nanoseconds
	sharedSecret string
	staticUser   string
	staticPass   string
	realm        string
}

func newDoubleSymNATLab(t *testing.T) *doubleSymNATLab {
	t.Helper()
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelError

	wan, err := vnet.NewRouter(&vnet.RouterConfig{
		CIDR:          "198.51.100.0/24",
		LoggerFactory: lf,
	})
	if err != nil {
		t.Fatalf("vnet wan router: %v", err)
	}

	turnNet, err := vnet.NewNet(&vnet.NetConfig{StaticIPs: []string{"198.51.100.1"}})
	if err != nil {
		t.Fatalf("vnet turnNet: %v", err)
	}
	if err := wan.AddNet(turnNet); err != nil {
		t.Fatalf("wan.AddNet(turnNet): %v", err)
	}

	addSymNATPeer := func(wanIP, lanCIDR string) *vnet.Net {
		r, err := vnet.NewRouter(&vnet.RouterConfig{
			CIDR:     lanCIDR,
			StaticIP: wanIP,
			NATType: &vnet.NATType{
				MappingBehavior:   vnet.EndpointAddrPortDependent,
				FilteringBehavior: vnet.EndpointAddrPortDependent,
			},
			LoggerFactory: lf,
		})
		if err != nil {
			t.Fatalf("vnet symNAT router %s: %v", wanIP, err)
		}
		if err := wan.AddRouter(r); err != nil {
			t.Fatalf("wan.AddRouter %s: %v", wanIP, err)
		}
		n, err := vnet.NewNet(&vnet.NetConfig{})
		if err != nil {
			t.Fatalf("vnet peer net %s: %v", wanIP, err)
		}
		if err := r.AddNet(n); err != nil {
			t.Fatalf("r.AddNet %s: %v", wanIP, err)
		}
		return n
	}

	callerNet := addSymNATPeer("198.51.100.10", "10.1.0.0/24")
	calleeNet := addSymNATPeer("198.51.100.20", "10.2.0.0/24")

	if err := wan.Start(); err != nil {
		t.Fatalf("wan.Start: %v", err)
	}

	lab := &doubleSymNATLab{
		wan:          wan,
		turnAddr:     "198.51.100.1:3478",
		callerNet:    callerNet,
		calleeNet:    calleeNet,
		sharedSecret: "a2al-e2e-hmac-secret",
		staticUser:   "e2e-user",
		staticPass:   "e2e-pass",
		realm:        "a2al.test",
	}

	udpListener, err := turnNet.ListenPacket("udp4", lab.turnAddr)
	if err != nil {
		_ = wan.Stop()
		t.Fatalf("turnNet.ListenPacket: %v", err)
	}

	hmacAuth := turn.LongTermTURNRESTAuthHandler(lab.sharedSecret, lf.NewLogger("turn"))
	staticKey := turn.GenerateAuthKey(lab.staticUser, lab.realm, lab.staticPass)

	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:         lab.realm,
		LoggerFactory: lf,
		AuthHandler: func(username, realm string, srcAddr net.Addr) ([]byte, bool) {
			if d := time.Duration(lab.authDelay.Swap(0)); d > 0 {
				time.Sleep(d)
			}
			lab.allocCalls.Add(1)
			lab.lastAuthUser.Store(username)
			if username == lab.staticUser && realm == lab.realm {
				return staticKey, true
			}
			return hmacAuth(username, realm, srcAddr)
		},
		PacketConnConfigs: []turn.PacketConnConfig{
			{
				PacketConn: udpListener,
				RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
					RelayAddress: net.ParseIP("198.51.100.1"),
					Address:      "198.51.100.1",
					Net:          turnNet,
				},
			},
		},
	})
	if err != nil {
		_ = udpListener.Close()
		_ = wan.Stop()
		t.Fatalf("turn.NewServer: %v", err)
	}
	lab.turnSrv = srv

	t.Cleanup(func() {
		_ = srv.Close()
		_ = wan.Stop()
	})
	return lab
}

func (l *doubleSymNATLab) stunURI() string {
	return "stun:" + l.turnAddr
}

func (l *doubleSymNATLab) turnURI() string {
	return "turn:" + l.turnAddr + "?transport=udp"
}

func (l *doubleSymNATLab) newHost(t *testing.T, vnetPeer *vnet.Net, turnServers []TURNServer, inbound InboundRelayMode) *Host {
	t.Helper()
	dir := t.TempDir()
	ks, err := nodeks.LoadOrGenerate(filepath.Join(dir, "node.key"))
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Config{
		KeyStore:         ks,
		ListenAddr:       "127.0.0.1:0",
		QUICListenAddr:   "127.0.0.1:0",
		MinObservedPeers: 1,
		DisableUPnP:      true,
		DisableIPv6:      true,
		ICENetworkTypes:  []ice.NetworkType{ice.NetworkTypeUDP4},
		ICESTUNURLs:      []string{l.stunURI()},
		TURNServers:      turnServers,
		InboundRelay:     inbound,
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	h.iceNetFactory = func() (*candidateNet, error) {
		return newCandidateNetWith(vnetPeer), nil
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// runBusinessEchoPair runs Caller ConnectFromRecordFor against Callee AcceptICEViaSignal
// and proves end-to-end QUIC TLS 1.3 mTLS + a2r2 agent-route + bidirectional application echo.
func runBusinessEchoPair(t *testing.T, ctx context.Context, caller, callee *Host, signalURLs []string, opts DialOptions, msg string) (callerRelayed, calleeRelayed bool, callerConn quic.Connection, calleeConn *AgentConn, err error) {
	t.Helper()
	er := &protocol.EndpointRecord{
		Address: callee.Address(),
		Signal:  signalURLs[0],
		Signals: signalURLs,
	}

	type acceptRes struct {
		ac  *AgentConn
		err error
	}
	accCh := make(chan acceptRes, 1)
	go func() {
		// Callee accepts on the live signal hub (last hub if multi-hub test puts dead hub first).
		ac, aerr := callee.AcceptICEViaSignal(ctx, callee.Address(), caller.Address(), signalURLs[len(signalURLs)-1])
		accCh <- acceptRes{ac, aerr}
	}()

	qc, relayed, derr := caller.ConnectFromRecordFor(ctx, caller.Address(), callee.Address(), er, opts)
	if derr != nil {
		return false, false, nil, nil, derr
	}

	var ar acceptRes
	select {
	case ar = <-accCh:
	case <-ctx.Done():
		_ = qc.CloseWithError(0, "test timeout")
		return false, false, nil, nil, ctx.Err()
	}
	if ar.err != nil {
		_ = qc.CloseWithError(0, "accept failed")
		return false, false, nil, nil, fmt.Errorf("callee accept: %w", ar.err)
	}
	if ar.ac.Remote != caller.Address() || ar.ac.Local != callee.Address() {
		_ = qc.CloseWithError(0, "addr mismatch")
		_ = ar.ac.CloseWithError(0, "addr mismatch")
		return false, false, nil, nil, fmt.Errorf("identity mismatch: local=%s remote=%s", ar.ac.Local, ar.ac.Remote)
	}

	// Bidirectional business payload exchange over a fresh QUIC stream.
	srvErrCh := make(chan error, 1)
	go func() {
		st, serr := ar.ac.AcceptStream(ctx)
		if serr != nil {
			srvErrCh <- serr
			return
		}
		defer st.Close()
		reqBytes, rerr := io.ReadAll(st)
		if rerr != nil {
			srvErrCh <- rerr
			return
		}
		_, werr := st.Write([]byte("BIZ-ACK:" + string(reqBytes)))
		srvErrCh <- werr
	}()

	st, serr := qc.OpenStreamSync(ctx)
	if serr != nil {
		_ = qc.CloseWithError(0, "open stream")
		_ = ar.ac.CloseWithError(0, "open stream")
		return false, false, nil, nil, serr
	}
	if _, werr := st.Write([]byte(msg)); werr != nil {
		return false, false, nil, nil, werr
	}
	if cerr := st.Close(); cerr != nil {
		return false, false, nil, nil, cerr
	}
	reply, rerr := io.ReadAll(st)
	if rerr != nil {
		return false, false, nil, nil, rerr
	}
	if sErr := <-srvErrCh; sErr != nil {
		return false, false, nil, nil, sErr
	}
	want := "BIZ-ACK:" + msg
	if string(reply) != want {
		return false, false, nil, nil, fmt.Errorf("echo mismatch: got %q, want %q", reply, want)
	}

	return relayed, ar.ac.IsRelayed, qc, ar.ac, nil
}

func TestTURNE2E_DoubleSymmetricNAT_CallerPays_StaticHMACAndSignedHTTP(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	// 1. Baseline (0%): Neither side has TURN -> double-Symmetric NAT blocks direct ICE 100%.
	t.Run("baseline_no_turn_fails", func(t *testing.T) {
		caller := lab.newHost(t, lab.callerNet, nil, "")
		callee := lab.newHost(t, lab.calleeNet, nil, "")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		_, _, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "should-fail")
		if err == nil {
			_ = qc.CloseWithError(0, "")
			_ = ac.CloseWithError(0, "")
			t.Fatal("expected direct connection to fail under double-Symmetric NAT without TURN")
		}
		if errors.Is(err, ErrRelayRequired) || errors.Is(err, ErrRelayQuotaExceeded) {
			t.Fatalf("expected plain failure when no TURN configured, got %v", err)
		}
	})

	// 2. Static TURN Caller-Pays (100%): Callee has NO TURN (default accept).
	t.Run("static_caller_pays_succeeds", func(t *testing.T) {
		lab.allocCalls.Store(0)
		caller := lab.newHost(t, lab.callerNet, []TURNServer{{
			URL:            lab.turnURI(),
			CredentialType: TURNCredentialStatic,
			Username:       lab.staticUser,
			Credential:     lab.staticPass,
		}}, "")
		callee := lab.newHost(t, lab.calleeNet, nil, "")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cRelayed, sRelayed, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "ORDER-STATIC-1")
		if err != nil {
			t.Fatalf("static caller-pays failed: %v", err)
		}
		defer qc.CloseWithError(0, "done")
		defer ac.CloseWithError(0, "done")

		if !cRelayed || !sRelayed {
			t.Fatalf("expected both sides IsRelayed=true, got caller=%v callee=%v", cRelayed, sRelayed)
		}
		if lab.allocCalls.Load() == 0 {
			t.Fatal("expected TURN Allocate calls > 0")
		}
	})

	// 3. HMAC TURN with default node_aid username (100%).
	t.Run("hmac_default_node_aid_succeeds", func(t *testing.T) {
		lab.allocCalls.Store(0)
		caller := lab.newHost(t, lab.callerNet, []TURNServer{{
			URL:            lab.turnURI(),
			CredentialType: TURNCredentialHMAC,
			Credential:     lab.sharedSecret,
			TTLSeconds:     600,
		}}, "")
		callee := lab.newHost(t, lab.calleeNet, nil, "")

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cRelayed, sRelayed, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "ORDER-HMAC-2")
		if err != nil {
			t.Fatalf("hmac caller-pays failed: %v", err)
		}
		defer qc.CloseWithError(0, "done")
		defer ac.CloseWithError(0, "done")

		if !cRelayed || !sRelayed {
			t.Fatalf("expected both sides IsRelayed=true, got caller=%v callee=%v", cRelayed, sRelayed)
		}
		gotUser, _ := lab.lastAuthUser.Load().(string)
		if !containsSuffix(gotUser, ":"+caller.Address().String()) {
			t.Fatalf("TURN auth username %q did not use caller node_aid %s", gotUser, caller.Address())
		}
	})

	// 4. HTTP TURN with a2al-http-v1 sign_aid + offline verification + DisableRelay=true check.
	t.Run("http_sign_aid_and_disable_relay", func(t *testing.T) {
		var credHits atomic.Int32
		var expectedAID a2al.Address
		credSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			credHits.Add(1)
			body, _ := io.ReadAll(r.Body)
			aid, verr := identity.VerifyHTTPRequest(r, body, "http", r.Host, time.Now(), identity.DefaultHTTPAuthMaxSkew)
			if verr != nil {
				http.Error(w, "sig invalid: "+verr.Error(), http.StatusUnauthorized)
				return
			}
			if aid != expectedAID {
				http.Error(w, "aid mismatch", http.StatusForbidden)
				return
			}
			// Mint real coturn-compatible HMAC credentials for our pion/turn/v3 server.
			exp := time.Now().Add(5 * time.Minute).Unix()
			user := strconv.FormatInt(exp, 10) + ":" + aid.String()
			mac := hmac.New(sha1.New, []byte(lab.sharedSecret))
			mac.Write([]byte(user))
			pass := base64.StdEncoding.EncodeToString(mac.Sum(nil))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ttl": 300,
				"iceServers": []map[string]any{{
					"urls":       []string{lab.turnURI()},
					"username":   user,
					"credential": pass,
				}},
			})
		}))
		defer credSrv.Close()

		caller := lab.newHost(t, lab.callerNet, []TURNServer{{
			CredentialType: TURNCredentialHTTP,
			CredentialURL:  credSrv.URL + "/v1/turn/credentials",
			Method:         "POST",
			Body:           `{"ttl":300}`,
			SignAID:        true,
		}}, "")
		expectedAID = caller.Address()
		callee := lab.newHost(t, lab.calleeNet, nil, "")

		// 4a. DisableRelay=true must make 0 HTTP calls, 0 TURN allocates, and return ErrRelayRequired.
		lab.allocCalls.Store(0)
		ctxNoRelay, cancelNoRelay := context.WithTimeout(context.Background(), 10*time.Second)
		_, _, qc0, ac0, err := runBusinessEchoPair(t, ctxNoRelay, caller, callee, []string{relay.BaseURL()}, DialOptions{DisableRelay: true}, "blocked")
		cancelNoRelay()
		if err == nil {
			_ = qc0.CloseWithError(0, "")
			_ = ac0.CloseWithError(0, "")
			t.Fatal("DisableRelay=true unexpectedly succeeded under double-Symmetric NAT")
		}
		if !errors.Is(err, ErrRelayRequired) {
			t.Fatalf("DisableRelay=true error = %v, want ErrRelayRequired", err)
		}
		if credHits.Load() != 0 || lab.allocCalls.Load() != 0 {
			t.Fatalf("DisableRelay=true leaked credHits=%d allocCalls=%d, want 0/0", credHits.Load(), lab.allocCalls.Load())
		}

		// 4b. DisableRelay=false succeeds via signed HTTP credential server + real TURN.
		ctxOK, cancelOK := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelOK()
		cRelayed, sRelayed, qc, ac, err := runBusinessEchoPair(t, ctxOK, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "ORDER-HTTP-SIGNED-3")
		if err != nil {
			t.Fatalf("http sign_aid caller-pays failed: %v", err)
		}
		defer qc.CloseWithError(0, "done")
		defer ac.CloseWithError(0, "done")

		if !cRelayed || !sRelayed {
			t.Fatalf("expected IsRelayed=true on both sides, got caller=%v callee=%v", cRelayed, sRelayed)
		}
		if credHits.Load() != 1 {
			t.Fatalf("expected 1 signed HTTP cred request, got %d", credHits.Load())
		}
	})
}

func TestTURNE2E_InboundRelayThreeStates(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	staticTURN := []TURNServer{{
		URL:            lab.turnURI(),
		CredentialType: TURNCredentialStatic,
		Username:       lab.staticUser,
		Credential:     lab.staticPass,
	}}

	// State 1: accept (default) — Callee HAS TURN, Caller has NO TURN -> fails with 0 Callee allocations!
	t.Run("accept_default_does_not_allocate_for_caller", func(t *testing.T) {
		lab.allocCalls.Store(0)
		caller := lab.newHost(t, lab.callerNet, nil, "")
		callee := lab.newHost(t, lab.calleeNet, staticTURN, InboundRelayAccept)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "no-free-ride")
		if err == nil {
			_ = qc.CloseWithError(0, "")
			_ = ac.CloseWithError(0, "")
			t.Fatal("expected failure when only callee has TURN under inbound_relay=accept")
		}
		if lab.allocCalls.Load() != 0 {
			t.Fatalf("inbound_relay=accept unexpectedly performed %d TURN allocations", lab.allocCalls.Load())
		}
	})

	// State 2: provide (Callee-Pays) — Callee allocates TURN for TURN-less Caller;
	// Caller DisableRelay=true still filters Callee's remote relay and returns ErrRelayRequired!
	t.Run("provide_callee_pays_and_caller_disable_relay_filters_remote", func(t *testing.T) {
		lab.allocCalls.Store(0)
		caller := lab.newHost(t, lab.callerNet, nil, "")
		callee := lab.newHost(t, lab.calleeNet, staticTURN, InboundRelayProvide)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cRelayed, sRelayed, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "CALLEE-PAYS-OK")
		cancel()
		if err != nil {
			t.Fatalf("inbound_relay=provide failed: %v", err)
		}
		_ = qc.CloseWithError(0, "done")
		_ = ac.CloseWithError(0, "done")
		if !cRelayed || !sRelayed {
			t.Fatalf("expected IsRelayed=true on both sides, got caller=%v callee=%v", cRelayed, sRelayed)
		}

		// Now Caller explicitly sets DisableRelay=true against same Callee(provide):
		// Caller must filter Callee's remote relay candidate AND return ErrRelayRequired (via sawRemoteRelay).
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel2()
		_, _, qc2, ac2, err := runBusinessEchoPair(t, ctx2, caller, callee, []string{relay.BaseURL()}, DialOptions{DisableRelay: true}, "blocked-remote-relay")
		if err == nil {
			_ = qc2.CloseWithError(0, "")
			_ = ac2.CloseWithError(0, "")
			t.Fatal("DisableRelay=true unexpectedly accepted callee's remote relay candidate")
		}
		if !errors.Is(err, ErrRelayRequired) {
			t.Fatalf("DisableRelay=true vs callee(provide) err = %v, want ErrRelayRequired", err)
		}
	})

	// State 3: reject — Callee rejects Caller's remote relay candidate.
	t.Run("reject_blocks_caller_relay", func(t *testing.T) {
		caller := lab.newHost(t, lab.callerNet, staticTURN, "")
		callee := lab.newHost(t, lab.calleeNet, nil, InboundRelayReject)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "rejected")
		if err == nil {
			_ = qc.CloseWithError(0, "")
			_ = ac.CloseWithError(0, "")
			t.Fatal("expected inbound_relay=reject to refuse caller's TURN relay")
		}
	})
}

func TestTURNE2E_ModeB_NeverUsesRelay(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	var httpHits atomic.Int32
	credSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"iceServers":[{"urls":[%q],"username":%q,"credential":%q}]}`, lab.turnURI(), lab.staticUser, lab.staticPass))
	}))
	defer credSrv.Close()

	turnCfg := []TURNServer{{
		CredentialType: TURNCredentialHTTP,
		CredentialURL:  credSrv.URL + "/cred",
	}}
	lab.allocCalls.Store(0)
	hostA := lab.newHost(t, lab.callerNet, turnCfg, InboundRelayProvide)
	hostB := lab.newHost(t, lab.calleeNet, turnCfg, InboundRelayProvide)

	room := signaling.RoomID(hostA.Address().String(), hostB.Address().String())
	wsURL, err := signaling.AppendRoomToICEURL(relay.BaseURL(), room)
	if err != nil {
		t.Fatal(err)
	}
	certB, err := hostB.defaultAgentCert()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		qc, _, _, _, td, aerr := hostB.acceptICEToQUIC(ctx, wsURL, certB, modeBQUICConfig(), hostA.Address(), nil, iceRelayPolicy{})
		if aerr == nil && qc != nil {
			_ = qc.CloseWithError(0, "")
			if td != nil {
				td()
			}
		}
	}()

	erB := &protocol.EndpointRecord{Address: hostB.Address(), Signal: relay.BaseURL(), Signals: []string{relay.BaseURL()}}
	qc, _, _, derr := hostA.connectViaICEForDHT(ctx, erB)
	cancel()
	wg.Wait()

	if derr == nil {
		_ = qc.CloseWithError(0, "")
		t.Fatal("Mode B unexpectedly succeeded through TURN under double-Symmetric NAT")
	}
	if httpHits.Load() != 0 {
		t.Fatalf("Mode B triggered %d TURN HTTP credential calls, want 0", httpHits.Load())
	}
	if lab.allocCalls.Load() != 0 {
		t.Fatalf("Mode B triggered %d TURN allocations, want 0", lab.allocCalls.Load())
	}
}

func TestTURNE2E_SlowTURNAllocateNotKilledByFastFail(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	// Delay the first TURN Allocate auth by 2.5s (> 1.5s checklist poll, > 1.4s direct pair fail, < 8s localGatherCap).
	// Callee has no TURN so it sends "eoc" immediately; without localEOC, Caller would prematurely fast-fail at 1.5s.
	lab.authDelay.Store(int64(2500 * time.Millisecond))

	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	caller := lab.newHost(t, lab.callerNet, []TURNServer{{
		URL:            lab.turnURI(),
		CredentialType: TURNCredentialStatic,
		Username:       lab.staticUser,
		Credential:     lab.staticPass,
	}}, "")
	callee := lab.newHost(t, lab.calleeNet, nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	start := time.Now()
	cRelayed, sRelayed, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "SLOW-TURN-ALIVE")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("slow TURN (>2s) was killed or failed after %v: %v", elapsed, err)
	}
	defer qc.CloseWithError(0, "done")
	defer ac.CloseWithError(0, "done")

	if elapsed < 2*time.Second {
		t.Fatalf("expected slow TURN to take >=2s, got %v", elapsed)
	}

	if !cRelayed || !sRelayed {
		t.Fatalf("expected IsRelayed=true on both sides, got caller=%v callee=%v", cRelayed, sRelayed)
	}
}

func TestTURNE2E_PruneDoesNotKillRelayedSession(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	room := signaling.RoomID("aidaaaaaaaaaaaaaaaaaaaa", "aidbbbbbbbbbbbbbbbbbbbb")
	wsURL, err := signaling.AppendRoomToICEURL(relay.BaseURL(), room)
	if err != nil {
		t.Fatal(err)
	}

	caller := lab.newHost(t, lab.callerNet, []TURNServer{{
		URL:            lab.turnURI(),
		CredentialType: TURNCredentialStatic,
		Username:       lab.staticUser,
		Credential:     lab.staticPass,
	}}, "")
	callee := lab.newHost(t, lab.calleeNet, nil, "")

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	callerURLs, _, _ := caller.mergeICEURLs(ctx, true)
	calleeURLs, _, _ := callee.mergeICEURLs(ctx, false)

	type sres struct {
		s *iceSession
		e error
	}
	aCh, bCh := make(chan sres, 1), make(chan sres, 1)
	go func() {
		sess, cred, e := startICESessionOpts(ctx, wsURL, callerURLs, true, false, iceRelayPolicy{UseLocalTURN: true, AcceptRemoteRelay: true}, []ice.NetworkType{ice.NetworkTypeUDP4}, nil, false, caller.iceNetFactory)
		if e == nil {
			e = completeICESession(ctx, sess, true, cred)
		}
		aCh <- sres{sess, e}
	}()
	go func() {
		sess, cred, e := startICESessionOpts(ctx, wsURL, calleeURLs, false, false, iceRelayPolicy{UseLocalTURN: false, AcceptRemoteRelay: true}, []ice.NetworkType{ice.NetworkTypeUDP4}, nil, false, callee.iceNetFactory)
		if e == nil {
			e = completeICESession(ctx, sess, false, cred)
		}
		bCh <- sres{sess, e}
	}()

	a, b := <-aCh, <-bCh
	if a.e != nil || b.e != nil {
		t.Fatalf("relayed ICE failed: caller=%v callee=%v", a.e, b.e)
	}
	defer a.s.Close()
	defer b.s.Close()

	if !a.s.isRelayedCandidate() || !b.s.isRelayedCandidate() {
		t.Fatalf("expected relayed candidate pair, got caller=%v callee=%v", a.s.isRelayedCandidate(), b.s.isRelayedCandidate())
	}

	// Trigger pruneUnselected on BOTH sides (Caller has local=relay, Callee has local=host/srflx).
	for _, s := range []*iceSession{a.s, b.s} {
		deadline := time.Now().Add(3 * time.Second)
		for !s.iceConnected.Load() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		s.pruneUnselected()
	}

	// Verify bidirectional traffic still flows after pruneUnselected!
	for _, tc := range []struct {
		from, to *iceSession
		msg      string
	}{
		{a.s, b.s, "relay-ping-a-to-b"},
		{b.s, a.s, "relay-ping-b-to-a"},
	} {
		if _, err := tc.from.iceConn.Write([]byte(tc.msg)); err != nil {
			t.Fatalf("write after prune (%s): %v", tc.msg, err)
		}
		buf := make([]byte, 128)
		_ = tc.to.iceConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := tc.to.iceConn.Read(buf)
		if err != nil || string(buf[:n]) != tc.msg {
			t.Fatalf("read after prune (%s): got %q err=%v", tc.msg, buf[:n], err)
		}
	}
}

func TestTURNE2E_HTTP402QuotaErrorAndMultiHubErrorsJoin(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	quotaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "15")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = io.WriteString(w, `{"error":"relay_quota_exceeded","message":"monthly cap hit","topup_url":"https://pay.a2al.test/topup","pay":["lightning:lnbc1quota"]}`)
	}))
	defer quotaSrv.Close()

	err503Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer err503Srv.Close()

	// 1. All configured TURN failed with 402 + multi-hub (dead hub + live hub) -> errors.Join preserves ErrRelayQuotaExceeded!
	t.Run("all_turn_402_preserves_quota_error_across_multi_hub", func(t *testing.T) {
		caller := lab.newHost(t, lab.callerNet, []TURNServer{{
			CredentialType: TURNCredentialHTTP,
			CredentialURL:  quotaSrv.URL + "/v1/cred",
			SignAID:        true,
		}}, "")
		callee := lab.newHost(t, lab.calleeNet, nil, "")

		// Hub 0 is closed/unreachable; Hub 1 is the live relay where direct fails under double-Symmetric NAT.
		deadRelay, _ := signaling.StartRelay("127.0.0.1:0")
		deadURL := deadRelay.BaseURL()
		_ = deadRelay.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_, _, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{deadURL, relay.BaseURL()}, DialOptions{}, "quota-hit")
		if err == nil {
			_ = qc.CloseWithError(0, "")
			_ = ac.CloseWithError(0, "")
			t.Fatal("expected failure when TURN returned 402 under double-Symmetric NAT")
		}
		if !errors.Is(err, ErrRelayQuotaExceeded) {
			t.Fatalf("expected ErrRelayQuotaExceeded across multi-hub errors.Join, got %v", err)
		}
		var qErr *RelayQuotaError
		if !errors.As(err, &qErr) || qErr.TopupURL != "https://pay.a2al.test/topup" {
			t.Fatalf("expected *RelayQuotaError with TopupURL, got %+v (%v)", qErr, err)
		}
	})

	// 2. Mixed 402 + 503 -> MUST NOT misreport ErrRelayQuotaExceeded!
	t.Run("mixed_402_and_503_does_not_report_quota_error", func(t *testing.T) {
		caller := lab.newHost(t, lab.callerNet, []TURNServer{
			{CredentialType: TURNCredentialHTTP, CredentialURL: quotaSrv.URL + "/v1/cred"},
			{CredentialType: TURNCredentialHTTP, CredentialURL: err503Srv.URL + "/v1/cred"},
		}, "")
		callee := lab.newHost(t, lab.calleeNet, nil, "")

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		_, _, qc, ac, err := runBusinessEchoPair(t, ctx, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "mixed-err")
		if err == nil {
			_ = qc.CloseWithError(0, "")
			_ = ac.CloseWithError(0, "")
			t.Fatal("expected failure")
		}
		if errors.Is(err, ErrRelayQuotaExceeded) {
			t.Fatalf("must not return ErrRelayQuotaExceeded when another TURN failed with 503, got %v", err)
		}
	})
}

func TestTURN_E2E_HotReload_DoubleSymNAT(t *testing.T) {
	lab := newDoubleSymNATLab(t)
	relay, err := signaling.StartRelay("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()

	// Start with NO TURN configured on either side.
	caller := lab.newHost(t, lab.callerNet, nil, InboundRelayAccept)
	callee := lab.newHost(t, lab.calleeNet, nil, InboundRelayAccept)

	// 1. Without TURN, double-Symmetric NAT direct dial fails.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel1()
	_, _, qc1, ac1, err := runBusinessEchoPair(t, ctx1, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "before-hotreload")
	if err == nil {
		_ = qc1.CloseWithError(0, "")
		_ = ac1.CloseWithError(0, "")
		t.Fatal("expected failure before hot-reload without TURN")
	}

	// 2. Hot-reload TURN onto caller WITHOUT restarting host -> immediate relayed QUIC echo succeeds!
	caller.UpdateTURNConfig([]TURNServer{{
		URL:            lab.turnURI(),
		CredentialType: TURNCredentialHMAC,
		Credential:     lab.sharedSecret,
		TTLSeconds:     600,
	}}, InboundRelayAccept)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel2()
	cRelayed, sRelayed, qc2, ac2, err := runBusinessEchoPair(t, ctx2, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "after-hotreload")
	if err != nil {
		t.Fatalf("expected relayed connect after hot-reload, got %v", err)
	}
	_ = qc2.CloseWithError(0, "")
	_ = ac2.CloseWithError(0, "")
	if !cRelayed || !sRelayed {
		t.Fatalf("expected both sides IsRelayed=true after hot-reload, got caller=%v callee=%v", cRelayed, sRelayed)
	}

	// 3. Hot-reload callee to InboundRelayReject -> next relayed dial is rejected!
	callee.UpdateTURNConfig(nil, InboundRelayReject)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel3()
	_, _, qc3, ac3, err := runBusinessEchoPair(t, ctx3, caller, callee, []string{relay.BaseURL()}, DialOptions{}, "after-reject")
	if err == nil {
		_ = qc3.CloseWithError(0, "")
		_ = ac3.CloseWithError(0, "")
		t.Fatal("expected failure after hot-reloading callee to inbound_relay=reject")
	}
}

func containsSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}
