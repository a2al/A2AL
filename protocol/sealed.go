// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package protocol

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/a2al/a2al"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/identity"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/hkdf"
)

const (
	// SealedEnvelopeVersion is the current SealedEnvelope wire version.
	SealedEnvelopeVersion uint8 = 1
	// SealedSuiteX25519AES256GCM identifies X25519 Ephemeral ECDH + HKDF-SHA256 + AES-256-GCM.
	SealedSuiteX25519AES256GCM uint8 = 1

	// MaxSealedEnvelopeBytes caps a serialized SealedEnvelope CBOR blob (24 KiB).
	// Leaves generous room above MaxEnvelopeInner (16 KiB) for delegation proofs
	// and cryptographic headers while keeping custody envelopes bounded.
	MaxSealedEnvelopeBytes = 24 << 10

	// SealedKeyIDLen is the length in bytes of the recipient public-key fingerprint.
	SealedKeyIDLen = 4

	sealedSalt       = "a2al-seal-v1\x00"
	sealedSignPrefix = "a2al-seal-sig-v1\x00"
)

var (
	// ErrInvalidSealedEnvelope indicates malformed structure, bad version/suite, or size violation.
	ErrInvalidSealedEnvelope = errors.New("a2al/protocol: invalid sealed envelope")
	// ErrSealedKeyMismatch indicates the envelope's key_id does not match the recipient's current key
	// (e.g. after operational key rotation), distinct from ciphertext corruption.
	ErrSealedKeyMismatch = errors.New("a2al/protocol: sealed envelope key mismatch")
	// ErrSealedDecrypt indicates AEAD authentication or key derivation failed.
	ErrSealedDecrypt = errors.New("a2al/protocol: sealed envelope decrypt failed")
	// ErrSealedAuth indicates inner sender signature or delegation proof verification failed.
	ErrSealedAuth = errors.New("a2al/protocol: sealed envelope sender auth failed")
)

// SealedEnvelope is the end-to-end encrypted, self-describing envelope carried by
// untrusted async custodians and third-party carriers. Unknown CBOR map keys are
// preserved verbatim by custodians and ignored by older recipients.
type SealedEnvelope struct {
	Ver         uint8  `cbor:"1,keyasint"`
	Suite       uint8  `cbor:"2,keyasint"`
	To          []byte `cbor:"3,keyasint"`
	From        []byte `cbor:"4,keyasint"`
	KeyID       []byte `cbor:"5,keyasint"`
	EphemeralPK []byte `cbor:"6,keyasint"`
	Nonce       []byte `cbor:"7,keyasint"`
	Ciphertext  []byte `cbor:"8,keyasint"`
}

// SealedHeader is the unencrypted outer routing view extracted by PeekSealedHeader.
type SealedHeader struct {
	Ver   uint8
	Suite uint8
	To    a2al.Address
	From  a2al.Address
	KeyID []byte
}

// OpenedSealedEnvelope is the decrypted and sender-authenticated result of OpenSealedEnvelope.
type OpenedSealedEnvelope struct {
	From      a2al.Address
	To        a2al.Address
	Kind      string
	Body      []byte
	CreatedAt int64
	SenderPub ed25519.PublicKey
	KeyID     []byte
}

type sealedAAD struct {
	Ver         uint8  `cbor:"1,keyasint"`
	Suite       uint8  `cbor:"2,keyasint"`
	To          []byte `cbor:"3,keyasint"`
	From        []byte `cbor:"4,keyasint"`
	KeyID       []byte `cbor:"5,keyasint"`
	EphemeralPK []byte `cbor:"6,keyasint"`
}

type sealedSignFields struct {
	Ver       uint8  `cbor:"1,keyasint"`
	To        []byte `cbor:"2,keyasint"`
	From      []byte `cbor:"3,keyasint"`
	Kind      string `cbor:"4,keyasint"`
	Body      []byte `cbor:"5,keyasint"`
	CreatedAt int64  `cbor:"6,keyasint"`
}

type sealedInner struct {
	Kind       string `cbor:"1,keyasint"`
	Body       []byte `cbor:"2,keyasint"`
	CreatedAt  int64  `cbor:"3,keyasint"`
	SenderPub  []byte `cbor:"4,keyasint"`
	Delegation []byte `cbor:"5,keyasint,omitempty"`
	Signature  []byte `cbor:"6,keyasint"`
}

// SealedKeyID returns the 4-byte fingerprint of an Ed25519 encryption/operational public key.
func SealedKeyID(pub ed25519.PublicKey) []byte {
	sum := sha256.Sum256(pub)
	out := make([]byte, SealedKeyIDLen)
	copy(out, sum[:SealedKeyIDLen])
	return out
}

// SealedMsgID returns the deterministic 32-byte message ID for raw SealedEnvelope bytes.
func SealedMsgID(raw []byte) [32]byte {
	return sha256.Sum256(raw)
}

func deriveSealedKey(shared, fromAddr, toAddr []byte) ([]byte, error) {
	info := make([]byte, 0, len(fromAddr)+len(toAddr))
	info = append(info, fromAddr...)
	info = append(info, toAddr...)
	r := hkdf.New(sha256.New, shared, []byte(sealedSalt), info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

func marshalSealedSignInput(ver uint8, toAddr, fromAddr []byte, kind string, body []byte, createdAt int64) ([]byte, error) {
	sf := sealedSignFields{
		Ver:       ver,
		To:        toAddr,
		From:      fromAddr,
		Kind:      kind,
		Body:      body,
		CreatedAt: createdAt,
	}
	b, err := recordCanonical.Marshal(sf)
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{[]byte(sealedSignPrefix), b}, nil), nil
}

func marshalSealedAAD(ver, suite uint8, toAddr, fromAddr, keyID, ephemPK []byte) ([]byte, error) {
	return recordCanonical.Marshal(sealedAAD{
		Ver:         ver,
		Suite:       suite,
		To:          toAddr,
		From:        fromAddr,
		KeyID:       keyID,
		EphemeralPK: ephemPK,
	})
}

// SealEnvelope signs (kind, body) with senderPriv and encrypts it to recipientPub
// as a canonical CBOR SealedEnvelope.
func SealEnvelope(
	senderPriv ed25519.PrivateKey,
	senderAddr a2al.Address,
	delegationCBOR []byte,
	recipientAddr a2al.Address,
	recipientPub ed25519.PublicKey,
	kind string,
	body []byte,
	now time.Time,
) ([]byte, error) {
	if len(senderPriv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: bad sender private key", ErrInvalidSealedEnvelope)
	}
	if len(recipientPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: bad recipient public key", ErrInvalidSealedEnvelope)
	}
	if kind == "" || len(kind) > MaxEnvelopeKind {
		return nil, fmt.Errorf("%w: bad kind length %d", ErrInvalidSealedEnvelope, len(kind))
	}
	if len(body) > MaxEnvelopeInner {
		return nil, fmt.Errorf("%w: body too large (%d bytes)", ErrInvalidSealedEnvelope, len(body))
	}
	senderPub := senderPriv.Public().(ed25519.PublicKey)
	if len(delegationCBOR) == 0 {
		want, err := acrypto.AddressFromPublicKey(senderPub)
		if err != nil || want != senderAddr {
			return nil, fmt.Errorf("%w: sender address/key mismatch", ErrInvalidSealedEnvelope)
		}
	} else {
		proof, err := identity.ParseDelegationProof(delegationCBOR)
		if err != nil || !bytes.Equal(proof.OpPub, senderPub) || !bytes.Equal(proof.AgentAddr, senderAddr[:]) {
			return nil, fmt.Errorf("%w: sender delegation mismatch", ErrInvalidSealedEnvelope)
		}
	}

	createdAt := now.Unix()
	signMsg, err := marshalSealedSignInput(SealedEnvelopeVersion, recipientAddr[:], senderAddr[:], kind, body, createdAt)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(senderPriv, signMsg)

	inner := sealedInner{
		Kind:       kind,
		Body:       body,
		CreatedAt:  createdAt,
		SenderPub:  senderPub,
		Delegation: delegationCBOR,
		Signature:  sig,
	}
	plain, err := recordCanonical.Marshal(inner)
	if err != nil {
		return nil, err
	}

	mont, err := ed25519PublicToX25519(recipientPub)
	if err != nil {
		return nil, fmt.Errorf("%w: recipient x25519: %v", ErrInvalidSealedEnvelope, err)
	}
	curve := ecdh.X25519()
	peerPub, err := curve.NewPublicKey(mont)
	if err != nil {
		return nil, err
	}
	ephemPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephemPriv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}
	defer acrypto.Wipe(shared)

	symKey, err := deriveSealedKey(shared, senderAddr[:], recipientAddr[:])
	if err != nil {
		return nil, err
	}
	defer acrypto.Wipe(symKey)

	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	keyID := SealedKeyID(recipientPub)
	ephemPK := ephemPriv.PublicKey().Bytes()
	aad, err := marshalSealedAAD(SealedEnvelopeVersion, SealedSuiteX25519AES256GCM, recipientAddr[:], senderAddr[:], keyID, ephemPK)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plain, aad)

	env := SealedEnvelope{
		Ver:         SealedEnvelopeVersion,
		Suite:       SealedSuiteX25519AES256GCM,
		To:          recipientAddr[:],
		From:        senderAddr[:],
		KeyID:       keyID,
		EphemeralPK: ephemPK,
		Nonce:       nonce,
		Ciphertext:  ct,
	}
	raw, err := recordCanonical.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxSealedEnvelopeBytes {
		return nil, fmt.Errorf("%w: sealed envelope exceeds %d bytes (%d)", ErrInvalidSealedEnvelope, MaxSealedEnvelopeBytes, len(raw))
	}
	return raw, nil
}

// PeekSealedHeader decodes and structurally validates the unencrypted outer fields
// of a raw SealedEnvelope without decrypting it.
func PeekSealedHeader(raw []byte) (SealedHeader, error) {
	if len(raw) == 0 || len(raw) > MaxSealedEnvelopeBytes {
		return SealedHeader{}, fmt.Errorf("%w: size %d", ErrInvalidSealedEnvelope, len(raw))
	}
	var env SealedEnvelope
	if err := cbor.Unmarshal(raw, &env); err != nil {
		return SealedHeader{}, fmt.Errorf("%w: %v", ErrInvalidSealedEnvelope, err)
	}
	if env.Ver != SealedEnvelopeVersion || env.Suite != SealedSuiteX25519AES256GCM {
		return SealedHeader{}, fmt.Errorf("%w: unsupported ver=%d suite=%d", ErrInvalidSealedEnvelope, env.Ver, env.Suite)
	}
	if len(env.To) != len(a2al.Address{}) || len(env.From) != len(a2al.Address{}) {
		return SealedHeader{}, fmt.Errorf("%w: bad address length", ErrInvalidSealedEnvelope)
	}
	if len(env.KeyID) != SealedKeyIDLen || len(env.EphemeralPK) != 32 || len(env.Nonce) != 12 || len(env.Ciphertext) == 0 {
		return SealedHeader{}, fmt.Errorf("%w: bad crypto field lengths", ErrInvalidSealedEnvelope)
	}
	var h SealedHeader
	h.Ver = env.Ver
	h.Suite = env.Suite
	copy(h.To[:], env.To)
	copy(h.From[:], env.From)
	h.KeyID = append([]byte(nil), env.KeyID...)
	return h, nil
}

// OpenSealedEnvelope decrypts raw for recipientAddr using recipientPriv and
// verifies the inner sender signature and delegation authority against env.From.
func OpenSealedEnvelope(recipientPriv ed25519.PrivateKey, recipientAddr a2al.Address, raw []byte, now time.Time) (OpenedSealedEnvelope, error) {
	var empty OpenedSealedEnvelope
	if len(recipientPriv) != ed25519.PrivateKeySize {
		return empty, fmt.Errorf("%w: bad recipient private key", ErrInvalidSealedEnvelope)
	}
	if len(raw) == 0 || len(raw) > MaxSealedEnvelopeBytes {
		return empty, fmt.Errorf("%w: size %d", ErrInvalidSealedEnvelope, len(raw))
	}
	var env SealedEnvelope
	if err := cbor.Unmarshal(raw, &env); err != nil {
		return empty, fmt.Errorf("%w: %v", ErrInvalidSealedEnvelope, err)
	}
	if env.Ver != SealedEnvelopeVersion || env.Suite != SealedSuiteX25519AES256GCM {
		return empty, fmt.Errorf("%w: unsupported ver=%d suite=%d", ErrInvalidSealedEnvelope, env.Ver, env.Suite)
	}
	if len(env.To) != len(recipientAddr) || !bytes.Equal(env.To, recipientAddr[:]) {
		return empty, fmt.Errorf("%w: recipient mismatch", ErrInvalidSealedEnvelope)
	}
	if len(env.From) != len(a2al.Address{}) {
		return empty, fmt.Errorf("%w: bad sender length", ErrInvalidSealedEnvelope)
	}
	if len(env.KeyID) != SealedKeyIDLen || len(env.EphemeralPK) != 32 || len(env.Nonce) != 12 || len(env.Ciphertext) == 0 {
		return empty, fmt.Errorf("%w: bad crypto field lengths", ErrInvalidSealedEnvelope)
	}

	myPub := recipientPriv.Public().(ed25519.PublicKey)
	wantKeyID := SealedKeyID(myPub)
	if !bytes.Equal(env.KeyID, wantKeyID) {
		return empty, ErrSealedKeyMismatch
	}

	curve := ecdh.X25519()
	peerPub, err := curve.NewPublicKey(env.EphemeralPK)
	if err != nil {
		return empty, fmt.Errorf("%w: ephemeral key: %v", ErrSealedDecrypt, err)
	}
	xPriv, err := ed25519PrivateToX25519(recipientPriv)
	if err != nil {
		return empty, fmt.Errorf("%w: recipient x25519: %v", ErrSealedDecrypt, err)
	}
	shared, err := xPriv.ECDH(peerPub)
	if err != nil {
		return empty, fmt.Errorf("%w: ecdh: %v", ErrSealedDecrypt, err)
	}
	defer acrypto.Wipe(shared)

	symKey, err := deriveSealedKey(shared, env.From, env.To)
	if err != nil {
		return empty, fmt.Errorf("%w: kdf: %v", ErrSealedDecrypt, err)
	}
	defer acrypto.Wipe(symKey)

	aad, err := marshalSealedAAD(env.Ver, env.Suite, env.To, env.From, env.KeyID, env.EphemeralPK)
	if err != nil {
		return empty, err
	}
	block, err := aes.NewCipher(symKey)
	if err != nil {
		return empty, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return empty, err
	}
	plain, err := gcm.Open(nil, env.Nonce, env.Ciphertext, aad)
	if err != nil {
		return empty, fmt.Errorf("%w: %v", ErrSealedDecrypt, err)
	}

	var inner sealedInner
	if err := cbor.Unmarshal(plain, &inner); err != nil {
		return empty, fmt.Errorf("%w: inner cbor: %v", ErrInvalidSealedEnvelope, err)
	}
	if inner.Kind == "" || len(inner.Kind) > MaxEnvelopeKind || len(inner.Body) > MaxEnvelopeInner {
		return empty, fmt.Errorf("%w: inner kind/body bounds", ErrInvalidSealedEnvelope)
	}
	if len(inner.SenderPub) != ed25519.PublicKeySize || len(inner.Signature) != ed25519.SignatureSize {
		return empty, fmt.Errorf("%w: inner key/sig length", ErrSealedAuth)
	}

	signMsg, err := marshalSealedSignInput(env.Ver, env.To, env.From, inner.Kind, inner.Body, inner.CreatedAt)
	if err != nil {
		return empty, err
	}
	if !ed25519.Verify(inner.SenderPub, signMsg, inner.Signature) {
		return empty, fmt.Errorf("%w: bad inner signature", ErrSealedAuth)
	}

	var fromAddr a2al.Address
	copy(fromAddr[:], env.From)
	if err := verifySealedSenderAuthority(fromAddr, inner.SenderPub, inner.Delegation, now); err != nil {
		return empty, err
	}

	return OpenedSealedEnvelope{
		From:      fromAddr,
		To:        recipientAddr,
		Kind:      inner.Kind,
		Body:      inner.Body,
		CreatedAt: inner.CreatedAt,
		SenderPub: append(ed25519.PublicKey(nil), inner.SenderPub...),
		KeyID:     append([]byte(nil), env.KeyID...),
	}, nil
}

func verifySealedSenderAuthority(fromAddr a2al.Address, senderPub ed25519.PublicKey, delegation []byte, now time.Time) error {
	derived, err := acrypto.AddressFromPublicKey(senderPub)
	if err != nil {
		return fmt.Errorf("%w: sender pubkey: %v", ErrSealedAuth, err)
	}
	if derived == fromAddr {
		return nil
	}
	if len(delegation) == 0 {
		return fmt.Errorf("%w: sender address mismatch without delegation", ErrSealedAuth)
	}
	proof, err := identity.ParseDelegationProof(delegation)
	if err != nil {
		return fmt.Errorf("%w: delegation parse: %v", ErrSealedAuth, err)
	}
	if !bytes.Equal(proof.OpPub, senderPub) {
		return fmt.Errorf("%w: delegation op key mismatch", ErrSealedAuth)
	}
	if !bytes.Equal(proof.AgentAddr, fromAddr[:]) {
		return fmt.Errorf("%w: delegation agent mismatch", ErrSealedAuth)
	}
	if err := identity.VerifyDelegation(proof, uint64(now.Unix()), nil); err != nil {
		return fmt.Errorf("%w: delegation verify: %v", ErrSealedAuth, err)
	}
	return nil
}
