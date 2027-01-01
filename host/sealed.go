// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
	"github.com/quic-go/quic-go"
)

// AgentPublicKey returns a copy of the operational Ed25519 public key for a
// registered local agent (or the node's own identity).
func (h *Host) AgentPublicKey(agentAddr a2al.Address) (ed25519.PublicKey, error) {
	if h == nil {
		return nil, errors.New("a2al/host: nil host")
	}
	h.agentsMu.RLock()
	ag, ok := h.agents[agentAddr]
	h.agentsMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("a2al/host: unknown agent %s", agentAddr)
	}
	pub := ag.priv.Public().(ed25519.PublicKey)
	return append(ed25519.PublicKey(nil), pub...), nil
}

// SealEnvelopeFor signs and encrypts (kind, body) from localAgent to recipient
// using recipientPub. Keeps operational private keys encapsulated inside Host.
func (h *Host) SealEnvelopeFor(
	localAgent, recipient a2al.Address,
	recipientPub ed25519.PublicKey,
	kind string,
	body []byte,
) ([]byte, error) {
	if h == nil {
		return nil, errors.New("a2al/host: nil host")
	}
	h.agentsMu.RLock()
	ag, ok := h.agents[localAgent]
	h.agentsMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("a2al/host: unknown agent %s", localAgent)
	}
	return protocol.SealEnvelope(ag.priv, localAgent, ag.delegationCBOR, recipient, recipientPub, kind, body, time.Now())
}

// OpenSealedEnvelopeFor decrypts and verifies a SealedEnvelope addressed to
// localAgent. On success, it caches the verified sender's public key in
// h.peerPubkeys so subsequent offline replies can encrypt without a DHT lookup.
func (h *Host) OpenSealedEnvelopeFor(localAgent a2al.Address, raw []byte) (protocol.OpenedSealedEnvelope, error) {
	var zero protocol.OpenedSealedEnvelope
	if h == nil {
		return zero, errors.New("a2al/host: nil host")
	}
	h.agentsMu.RLock()
	ag, ok := h.agents[localAgent]
	h.agentsMu.RUnlock()
	if !ok {
		return zero, fmt.Errorf("a2al/host: unknown agent %s", localAgent)
	}
	opened, err := protocol.OpenSealedEnvelope(ag.priv, localAgent, raw, time.Now())
	if err != nil {
		return zero, err
	}
	if len(opened.SenderPub) == ed25519.PublicKeySize {
		h.storeVerifiedPeerPubkey(opened.From, opened.SenderPub)
	}
	return opened, nil
}

// CachedPeerPubkey returns a verified Ed25519 public key for peer
// if cached on this Host (live-verified or loaded from verified persistence).
// Never populated from unverified hints.
func (h *Host) CachedPeerPubkey(peer a2al.Address) (ed25519.PublicKey, bool) {
	return h.cachedPeerPubkey(peer, false)
}

// CacheVerifiedConnPubkey extracts and cryptographically verifies the peer's
// Ed25519 leaf certificate public key from an established mTLS QUIC connection
// and stores it in the verified peer pubkey cache. Unverified certs are ignored.
func (h *Host) CacheVerifiedConnPubkey(peer a2al.Address, conn quic.Connection) {
	if h == nil || conn == nil || peer == (a2al.Address{}) {
		return
	}
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) == 0 || certs[0] == nil {
		return
	}
	if _, err := verifyPeerEd25519([][]byte{certs[0].Raw}, peer); err != nil {
		return
	}
	pub, ok := certs[0].PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return
	}
	h.storeVerifiedPeerPubkey(peer, pub)
}

// ResolveVerifiedPeerPubkey returns peer's live-verified Ed25519 public key if
// observed in this session; otherwise queries DHT 0x01 and verifies via
// VerifySignedRecord (updating the cache on delegated opPub rotation), falling
// back to a persisted verified key when DHT 0x01 is unavailable.
func (h *Host) ResolveVerifiedPeerPubkey(ctx context.Context, peer a2al.Address) (ed25519.PublicKey, bool) {
	if h == nil {
		return nil, false
	}
	if pub, ok := h.cachedPeerPubkey(peer, true); ok {
		return pub, true
	}
	if h.Node() != nil {
		if recs, err := h.FindRecords(ctx, peer, protocol.RecTypeEndpoint); err == nil {
			now := time.Now()
			for _, r := range recs {
				if r.RecType == protocol.RecTypeEndpoint &&
					bytes.Equal(r.Address, peer[:]) &&
					protocol.VerifySignedRecord(r, now) == nil &&
					len(r.Pubkey) == ed25519.PublicKeySize {
					h.storeVerifiedPeerPubkey(peer, r.Pubkey)
					return append(ed25519.PublicKey(nil), r.Pubkey...), true
				}
			}
		}
	}
	return h.cachedPeerPubkey(peer, false)
}
