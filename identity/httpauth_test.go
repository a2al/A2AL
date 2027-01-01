// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
)

func genTestEd25519Identity(t *testing.T) (a2al.Address, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return aid, pub, priv
}

func TestHTTPAuth_DirectEd25519_RoundTripAndTamperDetection(t *testing.T) {
	aid, _, priv := genTestEd25519Identity(t)
	now := time.Unix(1798280000, 0).UTC()
	body := []byte(`{"ttl":300}`)

	// Default port 443 + mixed-case host + query preservation + reverse-proxy TLS termination.
	req, err := http.NewRequest(http.MethodPost, "https://TURN.Example.COM:443/v1/cred?b=2&a=1", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer keep-existing")

	if err := SignHTTPRequest(req, body, HTTPSigner{AID: aid, Priv: priv}, now, "n-123"); err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}
	if req.Header.Get("Authorization") != "Bearer keep-existing" {
		t.Fatalf("Authorization header was clobbered: %q", req.Header.Get("Authorization"))
	}

	// Simulate reverse proxy terminating TLS and forwarding to internal http://127.0.0.1:8080.
	serverReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/v1/cred?b=2&a=1", bytes.NewReader(body))
	serverReq.Header = req.Header.Clone()

	gotAID, err := VerifyHTTPRequest(serverReq, body, "https", "turn.example.com", now.Add(30*time.Second), DefaultHTTPAuthMaxSkew)
	if err != nil {
		t.Fatalf("VerifyHTTPRequest: %v", err)
	}
	if gotAID != aid {
		t.Fatalf("got AID %s, want %s", gotAID, aid)
	}

	// Cross-site replay (different host) must fail.
	if _, err := VerifyHTTPRequest(serverReq, body, "https", "other.example.com", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for wrong authority, got %v", err)
	}
	// Wrong scheme must fail.
	if _, err := VerifyHTTPRequest(serverReq, body, "http", "turn.example.com", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for wrong scheme, got %v", err)
	}
	// Mutated body must fail.
	if _, err := VerifyHTTPRequest(serverReq, []byte(`{"ttl":999}`), "https", "turn.example.com", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for mutated body, got %v", err)
	}
	// Expired timestamp must fail.
	if _, err := VerifyHTTPRequest(serverReq, body, "https", "turn.example.com", now.Add(61*time.Second), DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for expired timestamp, got %v", err)
	}
	// Reordered query must fail (raw query is signed verbatim).
	qReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/v1/cred?a=1&b=2", bytes.NewReader(body))
	qReq.Header = req.Header.Clone()
	if _, err := VerifyHTTPRequest(qReq, body, "https", "turn.example.com", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for reordered query, got %v", err)
	}
}

func TestHTTPAuth_IPv6AuthorityAndEmptyQueryDistinction(t *testing.T) {
	aid, _, priv := genTestEd25519Identity(t)
	now := time.Unix(1798280000, 0).UTC()

	reqWithEmptyQ, err := http.NewRequest(http.MethodGet, "http://[2001:db8::1]:80/cred?", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignHTTPRequest(reqWithEmptyQ, nil, HTTPSigner{AID: aid, Priv: priv}, now, ""); err != nil {
		t.Fatalf("SignHTTPRequest: %v", err)
	}
	if reqWithEmptyQ.Header.Get(HeaderHTTPNonce) != "" {
		t.Fatalf("expected empty nonce header omitted")
	}

	got, err := VerifyHTTPRequest(reqWithEmptyQ, nil, "http", "[2001:db8::1]", now, DefaultHTTPAuthMaxSkew)
	if err != nil || got != aid {
		t.Fatalf("VerifyHTTPRequest ipv6 empty query: got (%s, %v)", got, err)
	}

	// Dropping the trailing "?" changes request-target and must fail verification.
	reqNoQ, _ := http.NewRequest(http.MethodGet, "http://[2001:db8::1]/cred", nil)
	reqNoQ.Header = reqWithEmptyQ.Header.Clone()
	if _, err := VerifyHTTPRequest(reqNoQ, nil, "http", "[2001:db8::1]", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth when trailing ? removed, got %v", err)
	}
}

func TestHTTPAuth_DelegatedAID(t *testing.T) {
	masterAID, _, masterPriv := genTestEd25519Identity(t)
	_, opPub, opPriv := genTestEd25519Identity(t)
	now := time.Unix(1798280000, 0).UTC()

	proof, err := SignDelegation(masterPriv, opPub, masterAID, uint64(now.Unix()-60), uint64(now.Unix()+3600), ScopeNetworkOps)
	if err != nil {
		t.Fatal(err)
	}
	delCBOR, err := EncodeDelegationProof(proof)
	if err != nil {
		t.Fatal(err)
	}

	req, err := http.NewRequest(http.MethodPost, "https://turn.example.com:8443/v1/cred", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignHTTPRequest(req, nil, HTTPSigner{AID: masterAID, Priv: opPriv, DelegationCBOR: delCBOR}, now, ""); err != nil {
		t.Fatalf("SignHTTPRequest delegated: %v", err)
	}
	got, err := VerifyHTTPRequest(req, nil, "https", "turn.example.com:8443", now, DefaultHTTPAuthMaxSkew)
	if err != nil || got != masterAID {
		t.Fatalf("VerifyHTTPRequest delegated: got (%s, %v)", got, err)
	}

	// Oversized delegation header must be rejected.
	bigReq := req.Clone(req.Context())
	bigReq.Header.Set(HeaderHTTPDelegation, base64.RawURLEncoding.EncodeToString(make([]byte, MaxHTTPDelegationBytes+1)))
	if _, err := VerifyHTTPRequest(bigReq, nil, "https", "turn.example.com:8443", now, DefaultHTTPAuthMaxSkew); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for oversized delegation, got %v", err)
	}
}

func TestHTTPAuth_RejectsUserinfoAndCRLF(t *testing.T) {
	aid, _, priv := genTestEd25519Identity(t)
	now := time.Unix(1798280000, 0).UTC()

	reqUser, _ := http.NewRequest(http.MethodGet, "https://user:pass@turn.example.com/cred", nil)
	if err := SignHTTPRequest(reqUser, nil, HTTPSigner{AID: aid, Priv: priv}, now, ""); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for URL userinfo, got %v", err)
	}

	reqOK, _ := http.NewRequest(http.MethodGet, "https://turn.example.com/cred", nil)
	if err := SignHTTPRequest(reqOK, nil, HTTPSigner{AID: aid, Priv: priv}, now, "bad\nnonce"); !errors.Is(err, ErrInvalidHTTPAuth) {
		t.Fatalf("expected ErrInvalidHTTPAuth for CRLF nonce, got %v", err)
	}
}
