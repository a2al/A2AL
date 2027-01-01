// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/protocol"
)

func makeNodeAddrStream0Cert(t *testing.T, priv ed25519.PrivateKey) tls.Certificate {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	sn, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{Organization: []string{"a2al"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

type nodeAddrStream0KS struct {
	priv ed25519.PrivateKey
	addr a2al.Address
}

func (k *nodeAddrStream0KS) Generate(crypto.KeyType) (crypto.PrivateKey, error) { return nil, nil }
func (k *nodeAddrStream0KS) Sign(_ a2al.Address, data []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, data), nil
}
func (k *nodeAddrStream0KS) PublicKey(_ a2al.Address) ([]byte, error) {
	return k.priv.Public().(ed25519.PublicKey), nil
}
func (k *nodeAddrStream0KS) List() ([]a2al.Address, error) { return []a2al.Address{k.addr}, nil }

// TestGateway_NodeAddrStream0_CryptographicDHTAdoptionAndGuards verifies:
//   - C5: Misrouted Mode B signed DHT PING on Stream 0 to nodeAddr is verified
//     (VerifyAndDecode + SenderAddr == ac.Remote), adopted into DHTpunchPool,
//     replied to with PONG over the exact same QUIC conn, and releases its
//     gatewayConns slot cleanly without closing the adopted conn.
//   - C-R3a: remote-admin (a2s1) on nodeAddr continues to work with zero interference.
//   - C-R3b: Mode A a2r2 envelope to nodeAddr continues to work with zero interference.
//   - C-R3c: Forged SenderAddr / non-DHT garbage on Stream 0 is rejected cleanly
//     with gatewayConns returning to 0.
func TestGateway_NodeAddrStream0_CryptographicDHTAdoptionAndGuards(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	a := newTestDaemon(t)
	b := newTestDaemon(t)

	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("admin-ok"))
	}))
	defer adminSrv.Close()
	b.cfgMu.Lock()
	b.cfg.APIAddr = adminSrv.Listener.Addr().String()
	b.cfgMu.Unlock()
	if err := b.ra.setEnabled(true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ra.addEntry("allow", aclEntryReq{AID: a.nodeAddr.String()}); err != nil {
		t.Fatal(err)
	}

	go b.gatewayAcceptLoop(ctx)
	time.Sleep(50 * time.Millisecond)

	// C-R3b: Normal Mode A a2r2 envelope to b.nodeAddr.
	a.connPool.dial = func(dctx context.Context, _ a2al.Address, remote a2al.Address, _ *protocol.EndpointRecord, _ bool, _ bool) (quic.Connection, bool, error) {
		c, err := a.h.Connect(dctx, remote, b.h.QUICLocalAddr())
		return c, false, err
	}
	gotEnv := make(chan string, 1)
	b.RegisterEnvelopeConsumer("t.node", func(local, remote a2al.Address, kind string, body []byte) (bool, EnvelopeResult) {
		gotEnv <- string(body)
		return true, EnvelopeResult{Code: protocol.EnvelopeOK}
	})
	connModeA, _, err := a.connPool.acquire(ctx, a.nodeAddr, b.nodeAddr, &protocol.EndpointRecord{}, false, true)
	if err != nil {
		t.Fatalf("acquire Mode A to nodeAddr: %v", err)
	}
	res, err := a.SendEnvelope(ctx, a.nodeAddr, b.nodeAddr, "t.node", []byte("hi-node"), false)
	if err != nil || res.Code != protocol.EnvelopeOK {
		t.Fatalf("SendEnvelope to nodeAddr failed: res=%+v err=%v", res, err)
	}
	select {
	case v := <-gotEnv:
		if v != "hi-node" {
			t.Fatalf("envelope payload = %q, want hi-node", v)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("envelope not delivered on nodeAddr")
	}

	// C-R3a: remote-admin service stream (a2s1) to b.nodeAddr.
	strAdmin, err := host.AdmitServiceStream(ctx, connModeA, "")
	if err != nil {
		t.Fatalf("AdmitServiceStream to remote-admin failed: %v", err)
	}
	_, _ = strAdmin.Write([]byte("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"))
	_ = strAdmin.Close()
	adminResp, _ := io.ReadAll(io.LimitReader(strAdmin, 4096))
	if !strings.Contains(string(adminResp), "admin-ok") {
		t.Fatalf("remote-admin response missing admin-ok: %q", string(adminResp))
	}
	_ = connModeA.CloseWithError(0, "done")

	// C5: Raw QUIC Mode B connection sending signed DHT PING on Stream 0 to b.nodeAddr.
	pubPeer, privPeer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerAddr, err := crypto.AddressFromPublicKey(pubPeer)
	if err != nil {
		t.Fatal(err)
	}
	peerKS := &nodeAddrStream0KS{priv: privPeer, addr: peerAddr}
	peerCert := makeNodeAddrStream0Cert(t, privPeer)
	cliTLS := &tls.Config{
		Certificates:       []tls.Certificate{peerCert},
		NextProtos:         []string{host.ALPNQuic},
		ServerName:         b.nodeAddr.String(),
		InsecureSkipVerify: true,
	}
	rawQC, err := quic.DialAddr(ctx, b.h.QUICLocalAddr().String(), cliTLS, &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		MaxIncomingStreams:   100,
	})
	if err != nil {
		t.Fatalf("raw QUIC dial to b.nodeAddr: %v", err)
	}
	defer rawQC.CloseWithError(0, "done")

	txID := make([]byte, 20)
	_, _ = rand.Read(txID)
	pingRaw, err := protocol.MarshalSignedMessageKeyStore(
		protocol.Header{Version: protocol.ProtocolVersion, MsgType: protocol.MsgPing, TxID: txID},
		&protocol.BodyPing{Address: peerAddr[:]},
		peerKS,
		peerAddr,
	)
	if err != nil {
		t.Fatalf("MarshalSignedMessageKeyStore: %v", err)
	}
	s0, err := rawQC.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("OpenStreamSync: %v", err)
	}
	_, _ = s0.Write(pingRaw)
	_ = s0.Close()

	// B must adopt rawQC into DHTpunchPool and reply PONG on a reverse stream.
	// Note: OnPunchComplete may also proactively send a reverse FIND_NODE/PING
	// on the adopted connection, so accept streams until our matching PONG arrives.
	acceptCtx, acceptCancel := context.WithTimeout(ctx, 3*time.Second)
	gotPong := false
	for !gotPong {
		rstr, rerr := rawQC.AcceptStream(acceptCtx)
		if rerr != nil {
			acceptCancel()
			t.Fatalf("expected PONG over adopted Mode B QUIC conn, AcceptStream err=%v", rerr)
		}
		data, derr := io.ReadAll(io.LimitReader(rstr, 64<<10))
		_ = rstr.Close()
		if derr != nil || len(data) == 0 {
			continue
		}
		dec, verr := protocol.VerifyAndDecode(data)
		if verr != nil {
			acceptCancel()
			t.Fatalf("invalid DHT message on reverse stream: err=%v", verr)
		}
		if dec.Header.MsgType == protocol.MsgPong && string(dec.Header.TxID) == string(txID) {
			gotPong = true
		}
	}
	acceptCancel()
	peerNID := a2al.NodeIDFromAddress(peerAddr)
	if !b.h.DHTpunchPool().HasConn(peerNID) {
		t.Fatalf("expected peer to be adopted into B's DHTpunchPool")
	}

	// Verify adopted conn stays alive for subsequent Stream 1 DHT traffic AND
	// gatewayConns was released back to 0 when serveGatewayConn handed off ownership.
	time.Sleep(100 * time.Millisecond)
	if gc := b.gatewayConns.Load(); gc != 0 {
		t.Fatalf("gatewayConns = %d while Mode B conn is adopted, want 0", gc)
	}

	// C-R3c: Forged SenderAddr (signed by another key!) and garbage Stream 0 must be rejected.
	pubOther, privOther, _ := ed25519.GenerateKey(rand.Reader)
	otherAddr, _ := crypto.AddressFromPublicKey(pubOther)
	otherKS := &nodeAddrStream0KS{priv: privOther, addr: otherAddr}
	forgedPing, _ := protocol.MarshalSignedMessageKeyStore(
		protocol.Header{Version: protocol.ProtocolVersion, MsgType: protocol.MsgPing, TxID: txID},
		&protocol.BodyPing{Address: otherAddr[:]},
		otherKS,
		otherAddr,
	)

	for _, payload := range [][]byte{[]byte("NOT_A_VALID_DHT_OR_A2R_FRAME_PAYLOAD_1234567890"), forgedPing} {
		badQC, derr := quic.DialAddr(ctx, b.h.QUICLocalAddr().String(), cliTLS, &quic.Config{
			HandshakeIdleTimeout: 5 * time.Second,
			MaxIdleTimeout:       10 * time.Second,
		})
		if derr == nil {
			if bs, serr := badQC.OpenStreamSync(ctx); serr == nil {
				_, _ = bs.Write(payload)
				_ = bs.Close()
			}
			// Wait briefly for server to reject and close badQC.
			select {
			case <-badQC.Context().Done():
			case <-time.After(2 * time.Second):
				t.Fatalf("expected server to close invalid Stream 0 conn promptly")
			}
			_ = badQC.CloseWithError(0, "bad done")
		}
	}
	if b.h.DHTpunchPool().HasConn(a2al.NodeIDFromAddress(otherAddr)) {
		t.Fatalf("forged SenderAddr was wrongly adopted into DHTpunchPool")
	}
	_ = rawQC.CloseWithError(0, "done")
	time.Sleep(200 * time.Millisecond)
	if gc := b.gatewayConns.Load(); gc != 0 {
		t.Fatalf("gatewayConns leaked after invalid Stream 0 rejections: got %d, want 0", gc)
	}
}
