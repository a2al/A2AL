// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/crypto"
)

const (
	// HTTPAuthVersion is the protocol identifier for a2al-http-v1 request signing.
	HTTPAuthVersion = "v1"

	httpAuthDomain = "a2al-http-v1"

	// Dedicated X-A2AL-* headers avoid colliding with Authorization (e.g. Bearer/Basic).
	HeaderHTTPAuth       = "X-A2AL-Auth"
	HeaderHTTPAid        = "X-A2AL-AID"
	HeaderHTTPTimestamp  = "X-A2AL-Timestamp"
	HeaderHTTPNonce      = "X-A2AL-Nonce"
	HeaderHTTPPubKey     = "X-A2AL-PubKey"
	HeaderHTTPSignature  = "X-A2AL-Signature"
	HeaderHTTPDelegation = "X-A2AL-Delegation"

	// DefaultHTTPAuthMaxSkew is the default timestamp tolerance for stateless verification.
	DefaultHTTPAuthMaxSkew = 60 * time.Second

	// MaxHTTPDelegationBytes bounds decoded DelegationProof CBOR bytes accepted from headers.
	MaxHTTPDelegationBytes = 4096
)

var (
	// ErrInvalidHTTPAuth is returned when a2al-http-v1 headers are missing, malformed,
	// expired, or fail cryptographic verification.
	ErrInvalidHTTPAuth = errors.New("a2al/identity: invalid http auth")
)

// HTTPSigner identifies an A2AL identity able to sign outbound HTTP requests.
// For direct Ed25519 AIDs, DelegationCBOR is nil and AID must match Priv's public key.
// For delegated AIDs (Ed25519, Ethereum 0x, Paralism a0), Priv is the operational key
// and DelegationCBOR holds the signed DelegationProof CBOR bytes.
type HTTPSigner struct {
	AID            a2al.Address
	Priv           ed25519.PrivateKey
	DelegationCBOR []byte
}

// SignHTTPRequest attaches a2al-http-v1 headers to req using signer, signing the exact
// request method, scheme, normalized authority, wire request-target, timestamp, optional
// nonce, SHA-256 of exact body bytes, and canonical AID.
//
// body must be the exact raw bytes sent on the wire (nil/empty hashes as empty bytes).
// Callers must not mutate req.Method, req.URL, or body after signing.
func SignHTTPRequest(req *http.Request, body []byte, signer HTTPSigner, now time.Time, nonce string) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("%w: nil request or URL", ErrInvalidHTTPAuth)
	}
	if len(signer.Priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: invalid ed25519 private key", ErrInvalidHTTPAuth)
	}
	if signer.AID == (a2al.Address{}) {
		return fmt.Errorf("%w: empty AID", ErrInvalidHTTPAuth)
	}
	if len(signer.DelegationCBOR) > MaxHTTPDelegationBytes {
		return fmt.Errorf("%w: delegation proof exceeds %d bytes", ErrInvalidHTTPAuth, MaxHTTPDelegationBytes)
	}
	if req.URL.User != nil {
		return fmt.Errorf("%w: URL userinfo forbidden", ErrInvalidHTTPAuth)
	}

	rawAuth := req.Host
	if rawAuth == "" {
		rawAuth = req.URL.Host
	}
	scheme, authority, err := normalizeHTTPAuthority(req.URL.Scheme, rawAuth)
	if err != nil {
		return err
	}
	target := canonicalRequestTarget(req.URL)
	ts := now.UTC().Unix()
	if ts <= 0 {
		return fmt.Errorf("%w: invalid signing timestamp", ErrInvalidHTTPAuth)
	}
	aidStr := signer.AID.String()

	pub := signer.Priv.Public().(ed25519.PublicKey)
	if len(signer.DelegationCBOR) == 0 {
		derived, err := crypto.AddressFromPublicKey(pub)
		if err != nil || derived != signer.AID {
			return fmt.Errorf("%w: signer AID does not match private key", ErrInvalidHTTPAuth)
		}
	}

	canonical, err := buildHTTPCanonical(req.Method, scheme, authority, target, ts, nonce, body, aidStr)
	if err != nil {
		return err
	}

	sig := ed25519.Sign(signer.Priv, canonical)

	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(HeaderHTTPAuth, HTTPAuthVersion)
	req.Header.Set(HeaderHTTPAid, aidStr)
	req.Header.Set(HeaderHTTPTimestamp, strconv.FormatInt(ts, 10))
	if nonce != "" {
		req.Header.Set(HeaderHTTPNonce, nonce)
	} else {
		req.Header.Del(HeaderHTTPNonce)
	}
	req.Header.Set(HeaderHTTPPubKey, base64.RawURLEncoding.EncodeToString(pub))
	req.Header.Set(HeaderHTTPSignature, base64.RawURLEncoding.EncodeToString(sig))
	if len(signer.DelegationCBOR) > 0 {
		req.Header.Set(HeaderHTTPDelegation, base64.RawURLEncoding.EncodeToString(signer.DelegationCBOR))
	} else {
		req.Header.Del(HeaderHTTPDelegation)
	}
	return nil
}

// VerifyHTTPRequest performs stateless offline verification of a2al-http-v1 headers on req
// and returns the verified caller AID.
//
// expectedScheme and expectedAuthority must be the public scheme ("http"/"https") and
// host[:port] that clients signed against (explicitly passed so TLS-terminating reverse
// proxies such as Nginx or Cloudflare do not break verification).
//
// Note: VerifyHTTPRequest does NOT maintain a replay cache. Services issuing stateful or
// quota-limited resources (such as TURN credentials) should deduplicate (aid, timestamp, nonce)
// within maxSkew on their own.
func VerifyHTTPRequest(req *http.Request, body []byte, expectedScheme, expectedAuthority string, now time.Time, maxSkew time.Duration) (a2al.Address, error) {
	if req == nil || req.URL == nil {
		return a2al.Address{}, fmt.Errorf("%w: nil request", ErrInvalidHTTPAuth)
	}
	if req.Header.Get(HeaderHTTPAuth) != HTTPAuthVersion {
		return a2al.Address{}, fmt.Errorf("%w: unsupported auth version %q", ErrInvalidHTTPAuth, req.Header.Get(HeaderHTTPAuth))
	}

	rawAID := req.Header.Get(HeaderHTTPAid)
	aid, err := a2al.ParseAddress(rawAID)
	if err != nil || rawAID != aid.String() {
		return a2al.Address{}, fmt.Errorf("%w: invalid AID header", ErrInvalidHTTPAuth)
	}

	rawTS := req.Header.Get(HeaderHTTPTimestamp)
	ts, err := strconv.ParseInt(rawTS, 10, 64)
	if err != nil || ts <= 0 {
		return a2al.Address{}, fmt.Errorf("%w: invalid timestamp", ErrInvalidHTTPAuth)
	}
	nowUnix := now.UTC().Unix()
	if nowUnix <= 0 {
		return a2al.Address{}, fmt.Errorf("%w: invalid verifier timestamp", ErrInvalidHTTPAuth)
	}
	if maxSkew <= 0 {
		maxSkew = DefaultHTTPAuthMaxSkew
	}
	skewSec := int64(maxSkew / time.Second)
	diff := nowUnix - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > skewSec {
		return a2al.Address{}, fmt.Errorf("%w: timestamp skew %ds exceeds %ds", ErrInvalidHTTPAuth, diff, skewSec)
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(req.Header.Get(HeaderHTTPPubKey))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return a2al.Address{}, fmt.Errorf("%w: invalid public key", ErrInvalidHTTPAuth)
	}
	pub := ed25519.PublicKey(pubBytes)

	sigBytes, err := base64.RawURLEncoding.DecodeString(req.Header.Get(HeaderHTTPSignature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return a2al.Address{}, fmt.Errorf("%w: invalid signature encoding", ErrInvalidHTTPAuth)
	}

	if rawDel := req.Header.Get(HeaderHTTPDelegation); rawDel != "" {
		if len(rawDel) > base64.RawURLEncoding.EncodedLen(MaxHTTPDelegationBytes) {
			return a2al.Address{}, fmt.Errorf("%w: delegation header too large", ErrInvalidHTTPAuth)
		}
		delBytes, err := base64.RawURLEncoding.DecodeString(rawDel)
		if err != nil || len(delBytes) > MaxHTTPDelegationBytes {
			return a2al.Address{}, fmt.Errorf("%w: invalid delegation encoding", ErrInvalidHTTPAuth)
		}
		proof, err := ParseDelegationProof(delBytes)
		if err != nil {
			return a2al.Address{}, fmt.Errorf("%w: delegation parse: %v", ErrInvalidHTTPAuth, err)
		}
		if !bytes.Equal(proof.OpPub, pub) {
			return a2al.Address{}, fmt.Errorf("%w: delegation op key mismatch", ErrInvalidHTTPAuth)
		}
		if len(proof.AgentAddr) != len(aid) || !bytes.Equal(proof.AgentAddr, aid[:]) {
			return a2al.Address{}, fmt.Errorf("%w: delegation AID mismatch", ErrInvalidHTTPAuth)
		}
		if proof.Scope != ScopeNetworkOps {
			return a2al.Address{}, fmt.Errorf("%w: unsupported delegation scope %d", ErrInvalidHTTPAuth, proof.Scope)
		}
		if err := VerifyDelegation(proof, uint64(nowUnix), nil); err != nil {
			return a2al.Address{}, fmt.Errorf("%w: delegation verify: %v", ErrInvalidHTTPAuth, err)
		}
	} else {
		derived, err := crypto.AddressFromPublicKey(pub)
		if err != nil || derived != aid {
			return a2al.Address{}, fmt.Errorf("%w: pubkey does not match AID", ErrInvalidHTTPAuth)
		}
	}

	scheme, authority, err := normalizeHTTPAuthority(expectedScheme, expectedAuthority)
	if err != nil {
		return a2al.Address{}, err
	}
	target := canonicalRequestTarget(req.URL)
	nonce := req.Header.Get(HeaderHTTPNonce)

	canonical, err := buildHTTPCanonical(req.Method, scheme, authority, target, ts, nonce, body, rawAID)
	if err != nil {
		return a2al.Address{}, err
	}
	if !ed25519.Verify(pub, canonical, sigBytes) {
		return a2al.Address{}, fmt.Errorf("%w: signature verification failed", ErrInvalidHTTPAuth)
	}
	return aid, nil
}

func normalizeHTTPAuthority(rawScheme, rawAuthority string) (string, string, error) {
	scheme := strings.ToLower(strings.TrimSpace(rawScheme))
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("%w: scheme must be http or https, got %q", ErrInvalidHTTPAuth, rawScheme)
	}
	if rawAuthority == "" || strings.ContainsAny(rawAuthority, " \t@/?#\r\n") {
		return "", "", fmt.Errorf("%w: invalid authority %q", ErrInvalidHTTPAuth, rawAuthority)
	}
	u, err := url.Parse(scheme + "://" + rawAuthority)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return "", "", fmt.Errorf("%w: invalid authority %q", ErrInvalidHTTPAuth, rawAuthority)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" {
		p, perr := strconv.Atoi(port)
		if perr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("%w: invalid port in authority %q", ErrInvalidHTTPAuth, rawAuthority)
		}
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return scheme, host + ":" + port, nil
	}
	return scheme, host, nil
}

func canonicalRequestTarget(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.ForceQuery || u.RawQuery != "" {
		return path + "?" + u.RawQuery
	}
	return path
}

func buildHTTPCanonical(method, scheme, authority, target string, ts int64, nonce string, body []byte, aidStr string) ([]byte, error) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	if upperMethod == "" {
		return nil, fmt.Errorf("%w: empty method", ErrInvalidHTTPAuth)
	}
	for _, field := range []string{upperMethod, scheme, authority, target, nonce, aidStr} {
		if strings.ContainsAny(field, "\r\n") {
			return nil, fmt.Errorf("%w: CR/LF forbidden in signed field", ErrInvalidHTTPAuth)
		}
	}
	sum := sha256.Sum256(body)
	var buf bytes.Buffer
	buf.WriteString(httpAuthDomain)
	buf.WriteByte('\n')
	buf.WriteString(upperMethod)
	buf.WriteByte('\n')
	buf.WriteString(scheme)
	buf.WriteByte('\n')
	buf.WriteString(authority)
	buf.WriteByte('\n')
	buf.WriteString(target)
	buf.WriteByte('\n')
	buf.WriteString(strconv.FormatInt(ts, 10))
	buf.WriteByte('\n')
	buf.WriteString(nonce)
	buf.WriteByte('\n')
	buf.WriteString(hex.EncodeToString(sum[:]))
	buf.WriteByte('\n')
	buf.WriteString(aidStr)
	return buf.Bytes(), nil
}
