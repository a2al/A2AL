// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

// Package custody implements blind custody box storage, voucher/card
// encoding, and per-AID async route state. It has no network dependencies.
package custody

import (
	"encoding/base64"
	"strings"

	"github.com/a2al/a2al"
)

// Route capability bitmask.
const (
	RouteCapEnvelope uint32 = 1 << 0 // sealed envelope Put/Fetch/Ack
	RouteCapBlob     uint32 = 1 << 1 // encrypted resumable blob storage
)

// Box inbound admission policies.
const (
	PolicyBearerOrPow = "bearer_or_pow"
	PolicyBearerOnly  = "bearer_only"
	PolicyOwnerOnly   = "owner_only"
)

// KindAsyncRoutes is the a2en / SealedEnvelope kind used for private friend route sync.
const KindAsyncRoutes = "async.routes"

// Default box quotas and anti-spam bounds.
const (
	DefaultMaxMsgs                 = 500
	DefaultMaxBytes         int64  = 64 << 20      // 64 MiB
	DefaultMaxTTLSec        uint32 = 7 * 24 * 3600 // 7 days
	DefaultMaxPerSenderMsgs        = 100
	DefaultPowBits                 = 12
	DefaultUnauthMaxPayload        = 4 << 10 // 4 KiB cap for unauthenticated PoW drops
	DefaultUnauthPerSender         = 4       // per-sender cap for unauthenticated PoW drops

	MaxAckedOutboxTombstones = 500
	AckedOutboxTTLSec        = 7 * 24 * 3600
	DefaultVoucherTTLSec     = 5 * 60 // 5 minutes; auto-revoked upon expiry

	// Encrypted ephemeral blob seeding defaults (0 disables the corresponding tier).
	DefaultMaxBlobBytes             int64  = 512 << 20     // 512 MiB owner pool
	DefaultMaxBlobSize              int64  = 100 << 20     // 100 MiB owner single file
	DefaultBlobTTLSec               uint32 = 7 * 24 * 3600 // 7 days hard TTL
	DefaultMaxInboundBlobBytes      int64  = 128 << 20     // 128 MiB bearer friend inbound pool
	DefaultMaxInboundBlobSize       int64  = 32 << 20      // 32 MiB bearer friend single file
	DefaultMaxInboundPerSenderBytes int64  = 64 << 20      // 64 MiB per friend sender cap
	BlobStalePartTTLSec                    = 24 * 3600     // 24h stale uncommitted .part GC
	OwnerMaxPendingBlobParts               = 8             // max concurrent uncommitted owner .parts
	InboundMaxPendingBlobParts             = 2             // max concurrent uncommitted .parts per friend sender
)

// RouteAuth carries an optional carrier-level admission credential (such as a
// bearer token or stateless drop_ticket). Data is base64url-encoded without padding.
type RouteAuth struct {
	Kind string `json:"kind" cbor:"1,keyasint"`
	Data string `json:"data,omitempty" cbor:"2,keyasint,omitempty"`
}

// DecodeData decodes base64url Data into raw bytes.
func (a *RouteAuth) DecodeData() ([]byte, error) {
	if a == nil || a.Data == "" {
		return nil, nil
	}
	return base64.RawURLEncoding.DecodeString(a.Data)
}

// Route is one URI-addressed async carrier entry. Unknown URI schemes are
// preserved and gracefully skipped by older clients.
type Route struct {
	URI      string     `json:"uri" cbor:"1,keyasint"`
	Caps     uint32     `json:"caps" cbor:"2,keyasint"`
	Priority uint16     `json:"priority" cbor:"3,keyasint"`
	Auth     *RouteAuth `json:"auth,omitempty" cbor:"4,keyasint,omitempty"`
}

// AsyncRoutesPayload is the JSON body of an "async.routes" envelope exchanged
// privately between contacts.
type AsyncRoutesPayload struct {
	Ver      uint8   `json:"ver"`
	EncPub   string  `json:"ek"`
	RouteSeq uint64  `json:"route_seq"`
	Routes   []Route `json:"routes"`
}

// BlobEncMeta describes deterministic chunked AEAD encryption parameters for an
// encrypted CAS blob. Key is never shared with any custodian or storage host.
type BlobEncMeta struct {
	Alg       string `json:"alg"`        // "aes256gcm-chunked-v1"
	ChunkSize uint32 `json:"chunk_size"` // 65536 (valid range 16KiB..1MiB)
	Key       string `json:"key"`        // base64url(32B fileKey)
	Nonce     string `json:"nonce"`      // base64url(8B base_nonce)
	PlainSize int64  `json:"plain_size"` // exact plaintext size (pre-check max_bytes -> 413)
	EncSize   int64  `json:"enc_size"`   // exact ciphertext size
}

// BlobSource identifies one blind ciphertext replica for an EncryptedCASRef.
// URI is carrier-agnostic (e.g. "a2al://<custodian-aid>" or "https://...").
type BlobSource struct {
	URI       string `json:"uri"`
	BoxOwner  string `json:"box_owner,omitempty"`
	BlobID    string `json:"blob_id"`
	ReadToken string `json:"read_token,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

// EncryptedCASRef is the self-describing encrypted locator for a CAS object.
// Shared across 1v1 chat attachments, group file entries, and standalone sharing.
type EncryptedCASRef struct {
	Ver      uint8        `json:"ver"`
	ObjectID string       `json:"object_id,omitempty"`
	Enc      BlobEncMeta  `json:"enc"`
	Sources  []BlobSource `json:"sources"`
}

// FormatCustodianURI builds the canonical "a2al://<AID>" route URI.
func FormatCustodianURI(aid a2al.Address) string {
	return "a2al://" + aid.String()
}

// ParseCustodianAID extracts the AID from an "a2al://<AID>" URI.
// Non-a2al schemes return (zero, false) so callers can skip unrecognized schemes.
func ParseCustodianAID(uri string) (a2al.Address, bool) {
	s := strings.TrimSpace(uri)
	if !strings.HasPrefix(s, "a2al://") {
		return a2al.Address{}, false
	}
	rest := strings.TrimPrefix(s, "a2al://")
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		rest = rest[:idx]
	}
	aid, err := a2al.ParseAddress(strings.TrimSpace(rest))
	if err != nil {
		return a2al.Address{}, false
	}
	return aid, true
}

// NormalizePolicy validates policy or returns PolicyBearerOrPow when empty.
func NormalizePolicy(p string) (string, bool) {
	switch strings.TrimSpace(p) {
	case "", PolicyBearerOrPow:
		return PolicyBearerOrPow, true
	case PolicyBearerOnly:
		return PolicyBearerOnly, true
	case PolicyOwnerOnly:
		return PolicyOwnerOnly, true
	default:
		return "", false
	}
}
