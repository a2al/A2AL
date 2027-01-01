// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package protocol

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/a2al/a2al"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/identity"
	"github.com/fxamacker/cbor/v2"
)

func genTestEd25519Identity(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := acrypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, addr
}

func TestSealedEnvelope_DirectRoundTripAndTamperRejection(t *testing.T) {
	sPub, sPriv, sAddr := genTestEd25519Identity(t)
	rPub, rPriv, rAddr := genTestEd25519Identity(t)
	now := time.Unix(1770000000, 0)

	body := []byte(`{"epoch":42,"seq":1,"k":"t","body":"hello offline"}`)
	raw, err := SealEnvelope(sPriv, sAddr, nil, rAddr, rPub, "chat.msg", body, now)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}

	hdr, err := PeekSealedHeader(raw)
	if err != nil {
		t.Fatalf("PeekSealedHeader: %v", err)
	}
	if hdr.Ver != SealedEnvelopeVersion || hdr.Suite != SealedSuiteX25519AES256GCM || hdr.From != sAddr || hdr.To != rAddr {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	if !bytes.Equal(hdr.KeyID, SealedKeyID(rPub)) {
		t.Fatalf("key_id mismatch")
	}

	opened, err := OpenSealedEnvelope(rPriv, rAddr, raw, now)
	if err != nil {
		t.Fatalf("OpenSealedEnvelope: %v", err)
	}
	if opened.From != sAddr || opened.To != rAddr || opened.Kind != "chat.msg" || !bytes.Equal(opened.Body, body) {
		t.Fatalf("unexpected opened envelope: %+v", opened)
	}
	if !bytes.Equal(opened.SenderPub, sPub) {
		t.Fatalf("sender pub mismatch")
	}

	// Wrong recipient key triggers ErrSealedKeyMismatch (key rotation diagnostic).
	_, wrongPriv, _ := genTestEd25519Identity(t)
	if _, err := OpenSealedEnvelope(wrongPriv, rAddr, raw, now); !errors.Is(err, ErrSealedKeyMismatch) {
		t.Fatalf("expected ErrSealedKeyMismatch, got %v", err)
	}

	// Tampering with ciphertext fails decryption.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := OpenSealedEnvelope(rPriv, rAddr, tampered, now); !errors.Is(err, ErrSealedDecrypt) {
		t.Fatalf("expected ErrSealedDecrypt on tampered ciphertext, got %v", err)
	}

	// Tampering with outer From breaks AAD binding.
	var env SealedEnvelope
	if err := cbor.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	_, _, otherAddr := genTestEd25519Identity(t)
	env.From = otherAddr[:]
	reEncoded, err := cbor.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSealedEnvelope(rPriv, rAddr, reEncoded, now); !errors.Is(err, ErrSealedDecrypt) {
		t.Fatalf("expected ErrSealedDecrypt on outer From tamper, got %v", err)
	}
}

func TestSealedEnvelope_DelegatedEd25519AndEthereumSenders(t *testing.T) {
	rPub, rPriv, rAddr := genTestEd25519Identity(t)
	now := time.Unix(1770000000, 0)

	// 1. Delegated Ed25519 AID.
	_, mPriv, mAddr := genTestEd25519Identity(t)
	oPub, oPriv, _ := genTestEd25519Identity(t)
	proof, err := identity.SignDelegation(mPriv, oPub, mAddr, uint64(now.Unix()-60), 0, identity.ScopeNetworkOps)
	if err != nil {
		t.Fatal(err)
	}
	proofRaw, err := identity.EncodeDelegationProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := SealEnvelope(oPriv, mAddr, proofRaw, rAddr, rPub, "chat.invite", []byte(`{"note":"hi"}`), now)
	if err != nil {
		t.Fatalf("SealEnvelope delegated ed25519: %v", err)
	}
	opened, err := OpenSealedEnvelope(rPriv, rAddr, raw, now)
	if err != nil {
		t.Fatalf("OpenSealedEnvelope delegated ed25519: %v", err)
	}
	if opened.From != mAddr || !bytes.Equal(opened.SenderPub, oPub) {
		t.Fatalf("unexpected delegated opened: %+v", opened)
	}

	// 2. Delegated Ethereum AID (non-Ed25519 master key!).
	_, ethOpPriv, ethProof, err := identity.GenerateEthereumIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ethAID, err := ethProof.AgentAID()
	if err != nil {
		t.Fatal(err)
	}
	ethProofRaw, err := identity.EncodeDelegationProof(ethProof)
	if err != nil {
		t.Fatal(err)
	}
	rawEth, err := SealEnvelope(ethOpPriv, ethAID, ethProofRaw, rAddr, rPub, "chat.msg", []byte(`{"body":"from eth"}`), time.Now())
	if err != nil {
		t.Fatalf("SealEnvelope delegated eth: %v", err)
	}
	openedEth, err := OpenSealedEnvelope(rPriv, rAddr, rawEth, time.Now())
	if err != nil {
		t.Fatalf("OpenSealedEnvelope delegated eth: %v", err)
	}
	if openedEth.From != ethAID {
		t.Fatalf("expected From=%s, got %s", ethAID, openedEth.From)
	}
}

func TestSealedEnvelope_ForwardCompatUnknownOuterFields(t *testing.T) {
	_, sPriv, sAddr := genTestEd25519Identity(t)
	rPub, rPriv, rAddr := genTestEd25519Identity(t)
	now := time.Unix(1770000000, 0)

	raw, err := SealEnvelope(sPriv, sAddr, nil, rAddr, rPub, "chat.msg", []byte(`{"ok":true}`), now)
	if err != nil {
		t.Fatal(err)
	}
	// Inject an unknown future CBOR map key (99) into outer map; recipient must ignore cleanly.
	var m map[uint64]any
	if err := cbor.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m[99] = "future-extension"
	extended, err := cbor.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenSealedEnvelope(rPriv, rAddr, extended, now)
	if err != nil {
		t.Fatalf("OpenSealedEnvelope with unknown outer field failed: %v", err)
	}
	if opened.Kind != "chat.msg" {
		t.Fatalf("unexpected kind %q", opened.Kind)
	}
}
