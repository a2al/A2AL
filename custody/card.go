// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package custody

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/protocol"
)

const voucherPrefix = "a2al-voucher1:"

var (
	ErrBadVoucher = errors.New("custody: invalid voucher")
	ErrBadCard    = errors.New("custody: invalid contact card or AID")
)

// VoucherPayload is the portable pairing voucher issued by a Custodian host
// (rendered as QR or copy-pasteable string for zero-friction binding).
type VoucherPayload struct {
	Ver       uint8  `json:"v"`
	URI       string `json:"uri"`
	Token     string `json:"token"`
	Label     string `json:"label,omitempty"`
	MaxMsgs   int    `json:"max_msgs,omitempty"`
	MaxBytes  int64  `json:"max_bytes,omitempty"`
	MaxTTLSec uint32 `json:"max_ttl,omitempty"`
	Policy    string `json:"policy,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
}

// EncodeVoucher serializes v into a compact "a2al-voucher1:<base64url>" string.
func EncodeVoucher(v VoucherPayload) (string, error) {
	if v.Ver == 0 {
		v.Ver = 1
	}
	if strings.TrimSpace(v.URI) == "" || strings.TrimSpace(v.Token) == "" {
		return "", fmt.Errorf("%w: uri and token required", ErrBadVoucher)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return voucherPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeVoucher parses an "a2al-voucher1:..." string.
func DecodeVoucher(raw string) (VoucherPayload, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, voucherPrefix) {
		return VoucherPayload{}, fmt.Errorf("%w: missing %s prefix", ErrBadVoucher, voucherPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, voucherPrefix))
	if err != nil {
		return VoucherPayload{}, fmt.Errorf("%w: base64: %v", ErrBadVoucher, err)
	}
	var v VoucherPayload
	if err := json.Unmarshal(b, &v); err != nil {
		return VoucherPayload{}, fmt.Errorf("%w: json: %v", ErrBadVoucher, err)
	}
	if v.Ver != 1 || strings.TrimSpace(v.URI) == "" || strings.TrimSpace(v.Token) == "" {
		return VoucherPayload{}, fmt.Errorf("%w: unsupported version or missing fields", ErrBadVoucher)
	}
	return v, nil
}

// ContactCard is the decoded representation of a bare AID or "a2al://<AID>?ek=...&via=..." card URI.
type ContactCard struct {
	AID    a2al.Address
	EncPub ed25519.PublicKey
	Routes []Route
}

// FormatContactCard produces an out-of-band shareable contact string.
// When no async routes are bound, it returns the bare AID string so callers
// stay 100% compatible with bare-AID flows without extra query parameters.
// Once one or more routes are bound, it returns "a2al://<AID>?ek=...&via=...".
func FormatContactCard(aid a2al.Address, encPub ed25519.PublicKey, routes []Route) string {
	if len(routes) == 0 {
		return aid.String()
	}
	q := url.Values{}
	if len(encPub) == ed25519.PublicKeySize {
		q.Set("ek", base64.RawURLEncoding.EncodeToString(encPub))
	}
	if len(routes) == 1 {
		r := routes[0]
		if r.URI != "" {
			q.Set("via", r.URI)
			if r.Auth != nil && r.Auth.Kind == protocol.CustodyAuthBearer && r.Auth.Data != "" {
				q.Set("bt", r.Auth.Data)
			}
		}
	} else if len(routes) > 1 {
		// Compact JSON list preserves full multi-route priorities and auth metadata.
		if b, err := json.Marshal(routes); err == nil {
			q.Set("r", base64.RawURLEncoding.EncodeToString(b))
		}
		// Also include primary via for simple single-via parsers.
		if routes[0].URI != "" {
			q.Set("via", routes[0].URI)
			if routes[0].Auth != nil && routes[0].Auth.Kind == protocol.CustodyAuthBearer && routes[0].Auth.Data != "" {
				q.Set("bt", routes[0].Auth.Data)
			}
		}
	}
	if len(q) == 0 {
		return aid.String()
	}
	return "a2al://" + aid.String() + "?" + q.Encode()
}

// ParsePeerOrCard parses either a bare AID string or an "a2al://<AID>?..." contact card URI.
// Unknown query parameters are ignored for forward compatibility.
func ParsePeerOrCard(raw string) (ContactCard, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ContactCard{}, ErrBadCard
	}
	if !strings.HasPrefix(s, "a2al://") {
		aid, err := a2al.ParseAddress(s)
		if err != nil {
			return ContactCard{}, fmt.Errorf("%w: %v", ErrBadCard, err)
		}
		return ContactCard{AID: aid}, nil
	}
	rest := strings.TrimPrefix(s, "a2al://")
	hostPart := rest
	queryPart := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		hostPart = rest[:idx]
		queryPart = rest[idx+1:]
	}
	hostPart = strings.TrimSuffix(hostPart, "/")
	aid, err := a2al.ParseAddress(strings.TrimSpace(hostPart))
	if err != nil {
		return ContactCard{}, fmt.Errorf("%w: bad aid: %v", ErrBadCard, err)
	}
	card := ContactCard{AID: aid}
	if queryPart == "" {
		return card, nil
	}
	q, err := url.ParseQuery(queryPart)
	if err != nil {
		return ContactCard{}, fmt.Errorf("%w: bad query: %v", ErrBadCard, err)
	}
	if ek := strings.TrimSpace(q.Get("ek")); ek != "" {
		b, err := base64.RawURLEncoding.DecodeString(ek)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return ContactCard{}, fmt.Errorf("%w: bad ek", ErrBadCard)
		}
		card.EncPub = ed25519.PublicKey(b)
	}
	if rEnc := strings.TrimSpace(q.Get("r")); rEnc != "" {
		b, err := base64.RawURLEncoding.DecodeString(rEnc)
		if err != nil {
			return ContactCard{}, fmt.Errorf("%w: bad routes", ErrBadCard)
		}
		var routes []Route
		if err := json.Unmarshal(b, &routes); err != nil {
			return ContactCard{}, fmt.Errorf("%w: routes json: %v", ErrBadCard, err)
		}
		for _, r := range routes {
			if strings.TrimSpace(r.URI) == "" {
				continue
			}
			if r.Caps == 0 {
				r.Caps = RouteCapEnvelope
			}
			card.Routes = append(card.Routes, r)
		}
		return card, nil
	}
	vias := q["via"]
	bts := q["bt"]
	for i, v := range vias {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		route := Route{
			URI:      v,
			Caps:     RouteCapEnvelope,
			Priority: uint16(i + 1),
		}
		if i < len(bts) && strings.TrimSpace(bts[i]) != "" {
			route.Auth = &RouteAuth{
				Kind: protocol.CustodyAuthBearer,
				Data: strings.TrimSpace(bts[i]),
			}
		}
		card.Routes = append(card.Routes, route)
	}
	return card, nil
}
