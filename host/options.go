// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"errors"
	"time"
)

// DialOptions carries per-call dialing preferences for outbound connections.
// The zero value represents the default behaviour (relay allowed).
type DialOptions struct {
	// DisableRelay prevents relay (TURN) candidates from being used for this
	// connection attempt. When true and direct connectivity fails,
	// ErrRelayRequired is returned so the caller can decide whether to retry
	// with relay enabled.
	DisableRelay bool

	// SkipNoAgentRetry disables in-place retries when a signaling hub replies
	// ErrNoAgent (callee not currently registered). Background auto-sync paths
	// set this true because they already maintain an outer backoff cadence,
	// whereas interactive user-initiated dials keep the default retries to ride
	// through brief 2–5 s hub reconnect gaps. Multi-hub parallel racing is
	// unaffected.
	SkipNoAgentRetry bool
}

// ErrRelayRequired is returned when a direct connection could not be
// established and relay was either explicitly disabled (DisableRelay=true) or
// not available (no TURN servers configured). The application layer may use
// this to prompt the user or retry with relay enabled.
var ErrRelayRequired = errors.New("a2al/host: relay required but not available")

// ErrRelayQuotaExceeded is returned when direct connectivity fails, relay is
// enabled, and no usable TURN candidate could be obtained solely because every
// configured TURN credential endpoint rejected the request with HTTP 402.
var ErrRelayQuotaExceeded = errors.New("a2al/host: relay quota exceeded")

// RelayQuotaError wraps ErrRelayQuotaExceeded with optional provider metadata
// parsed from an HTTP 402 response body.
type RelayQuotaError struct {
	Message    string
	TopupURL   string
	Pay        []string
	RetryAfter time.Duration
}

// Error implements error.
func (e *RelayQuotaError) Error() string {
	if e != nil && e.Message != "" {
		return ErrRelayQuotaExceeded.Error() + ": " + e.Message
	}
	return ErrRelayQuotaExceeded.Error()
}

// Unwrap allows errors.Is(err, ErrRelayQuotaExceeded).
func (e *RelayQuotaError) Unwrap() error { return ErrRelayQuotaExceeded }

// InboundRelayMode controls TURN relay behaviour on incoming data-plane ICE connections.
type InboundRelayMode string

const (
	// InboundRelayAccept (default) does not allocate local TURN for incoming
	// callers, but accepts remote relay candidates sent by callers (Caller-Pays).
	InboundRelayAccept InboundRelayMode = "accept"
	// InboundRelayProvide allocates local TURN for incoming callers in addition
	// to accepting remote relay candidates (Callee-Pays).
	InboundRelayProvide InboundRelayMode = "provide"
	// InboundRelayReject neither allocates local TURN nor accepts remote relay
	// candidates on incoming sessions (direct-only inbound).
	InboundRelayReject InboundRelayMode = "reject"
)

// iceRelayPolicy is the single source of truth for TURN relay participation
// inside an ICE session.
type iceRelayPolicy struct {
	UseLocalTURN      bool
	AcceptRemoteRelay bool
}
