// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"crypto/ed25519"
	"crypto/x509"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/identity"
	"github.com/fxamacker/cbor/v2"
)

func genEd25519AID(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, aid
}

func parseLeafCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerifyPeerEd25519_DelegationSecurity(t *testing.T) {
	now := uint64(time.Now().Unix())
	_, masterPriv, masterAID := genEd25519AID(t)
	opPub, opPriv, _ := genEd25519AID(t)
	_, _, victimAID := genEd25519AID(t)
	_, attackerPriv, _ := genEd25519AID(t)

	validProof, err := identity.SignDelegation(masterPriv, opPub, masterAID, now-60, now+3600, identity.ScopeNetworkOps)
	if err != nil {
		t.Fatal(err)
	}
	validProofCBOR, err := cbor.Marshal(validProof)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("valid delegated cert passes server and client verification", func(t *testing.T) {
		cert, err := selfSignedEd25519CertDelegated(opPriv, masterAID, validProofCBOR)
		if err != nil {
			t.Fatal(err)
		}
		got, err := verifyPeerEd25519(cert.Certificate, a2al.Address{})
		if err != nil || got != masterAID {
			t.Fatalf("server verify: got=(%s, %v), want (%s, nil)", got, err, masterAID)
		}
		got, err = verifyPeerEd25519(cert.Certificate, masterAID)
		if err != nil || got != masterAID {
			t.Fatalf("client verify: got=(%s, %v), want (%s, nil)", got, err, masterAID)
		}
		got, err = PeerAddressFromConn([]*x509.Certificate{parseLeafCert(t, cert.Certificate[0])})
		if err != nil || got != masterAID {
			t.Fatalf("PeerAddressFromConn: got=(%s, %v), want (%s, nil)", got, err, masterAID)
		}
	})

	t.Run("spoofed delegation with garbage proof rejected on server side", func(t *testing.T) {
		cert, err := selfSignedEd25519CertDelegated(attackerPriv, victimAID, []byte("not-a-valid-proof"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyPeerEd25519(cert.Certificate, a2al.Address{}); err == nil {
			t.Fatal("server verify must reject spoofed delegation extension")
		}
		if _, err := PeerAddressFromConn([]*x509.Certificate{parseLeafCert(t, cert.Certificate[0])}); err == nil {
			t.Fatal("PeerAddressFromConn must reject spoofed delegation extension")
		}
	})

	t.Run("swapped AgentAddr with another AID valid proof rejected", func(t *testing.T) {
		// Attacker embeds a valid proof for masterAID/opPub, but claims victimAID in de.AgentAddr.
		cert, err := selfSignedEd25519CertDelegated(opPriv, victimAID, validProofCBOR)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyPeerEd25519(cert.Certificate, a2al.Address{}); err == nil {
			t.Fatal("server verify must reject mismatched de.AgentAddr vs proof.AgentAddr")
		}
		if _, err := verifyPeerEd25519(cert.Certificate, victimAID); err == nil {
			t.Fatal("client verify must reject mismatched de.AgentAddr vs proof.AgentAddr")
		}
		if _, err := PeerAddressFromConn([]*x509.Certificate{parseLeafCert(t, cert.Certificate[0])}); err == nil {
			t.Fatal("PeerAddressFromConn must reject mismatched de.AgentAddr vs proof.AgentAddr")
		}
	})

	t.Run("valid proof bound to wrong op key rejected", func(t *testing.T) {
		cert, err := selfSignedEd25519CertDelegated(attackerPriv, masterAID, validProofCBOR)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyPeerEd25519(cert.Certificate, a2al.Address{}); err == nil {
			t.Fatal("server verify must reject delegation proof with wrong OpPub")
		}
	})

	t.Run("expired delegation rejected on server side", func(t *testing.T) {
		expiredProof, err := identity.SignDelegation(masterPriv, opPub, masterAID, now-7200, now-3600, identity.ScopeNetworkOps)
		if err != nil {
			t.Fatal(err)
		}
		expiredCBOR, err := cbor.Marshal(expiredProof)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := selfSignedEd25519CertDelegated(opPriv, masterAID, expiredCBOR)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyPeerEd25519(cert.Certificate, a2al.Address{}); err == nil {
			t.Fatal("server verify must reject expired delegation")
		}
	})
}
