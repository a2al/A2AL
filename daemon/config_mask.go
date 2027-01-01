// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/pion/stun/v2"

	"github.com/a2al/a2al/config"
)

const configSecretMask = "***"

var errMaskedTURNUnmatched = errors.New("masked TURN secret placeholder cannot be matched to an existing server")

// disableRelayDefault returns the node-level default DisableRelay setting safely.
func (d *Daemon) disableRelayDefault() bool {
	if d == nil {
		return false
	}
	d.cfgMu.RLock()
	defer d.cfgMu.RUnlock()
	if d.cfg == nil {
		return false
	}
	return d.cfg.DisableRelay
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneTURNServerConfig(ts config.TURNServerConfig) config.TURNServerConfig {
	cp := ts
	cp.URLs = cloneStringSlice(ts.URLs)
	if ts.Headers != nil {
		cp.Headers = make(map[string]string, len(ts.Headers))
		for k, v := range ts.Headers {
			cp.Headers[k] = v
		}
	}
	return cp
}

func cloneTURNServerConfigs(in []config.TURNServerConfig) []config.TURNServerConfig {
	if in == nil {
		return nil
	}
	out := make([]config.TURNServerConfig, len(in))
	for i, ts := range in {
		out[i] = cloneTURNServerConfig(ts)
	}
	return out
}

// cloneConfig performs a deep copy of Config so callers can safely mask or
// edit slice/map fields without mutating the live daemon config.
func cloneConfig(in config.Config) config.Config {
	c := in
	c.Bootstrap = cloneStringSlice(in.Bootstrap)
	c.LogDebugComponents = cloneStringSlice(in.LogDebugComponents)
	c.ICESignalURLs = cloneStringSlice(in.ICESignalURLs)
	c.ICESTUNURLs = cloneStringSlice(in.ICESTUNURLs)
	c.ICETURNURLs = cloneStringSlice(in.ICETURNURLs)
	c.TURNServers = cloneTURNServerConfigs(in.TURNServers)
	c.ICEPublishTurns = cloneStringSlice(in.ICEPublishTurns)
	c.BootstrapNodeIDs = cloneStringSlice(in.BootstrapNodeIDs)
	c.Wake.AllowedCmds = cloneStringSlice(in.Wake.AllowedCmds)
	return c
}

// maskConfigForRead returns a deep-copied Config with secret fields redacted
// to "***" for GET /config responses.
func maskConfigForRead(in config.Config) config.Config {
	c := cloneConfig(in)
	if c.APIToken != "" {
		c.APIToken = configSecretMask
	}
	for i, raw := range c.ICETURNURLs {
		c.ICETURNURLs[i] = maskLegacyTURNURL(raw)
	}
	for i := range c.TURNServers {
		ts := &c.TURNServers[i]
		if ts.Credential != "" {
			ts.Credential = configSecretMask
		}
		if ts.Body != "" {
			ts.Body = configSecretMask
		}
		for k, v := range ts.Headers {
			if v != "" {
				ts.Headers[k] = configSecretMask
			}
		}
		if ts.CredentialURL != "" {
			ts.CredentialURL = maskCredentialURL(ts.CredentialURL)
		}
	}
	return c
}

// maskLegacyTURNURL redacts embedded user:pass@ credentials in legacy ice_turn_urls
// entries (e.g. "turn:u:p@turn.example.com:3478?transport=udp" -> "turn:***@turn.example.com:3478?transport=udp").
func maskLegacyTURNURL(raw string) string {
	at := strings.IndexByte(raw, '@')
	if at < 0 {
		return raw
	}
	// Do not touch '@' that only appears in a query string.
	if q := strings.IndexByte(raw, '?'); q >= 0 && at > q {
		return raw
	}
	lower := strings.ToLower(raw)
	prefixEnd := -1
	switch {
	case strings.HasPrefix(lower, "turns://"):
		prefixEnd = len("turns://")
	case strings.HasPrefix(lower, "turn://"):
		prefixEnd = len("turn://")
	case strings.HasPrefix(lower, "turns:"):
		prefixEnd = len("turns:")
	case strings.HasPrefix(lower, "turn:"):
		prefixEnd = len("turn:")
	default:
		if idx := strings.Index(raw, "://"); idx >= 0 && idx+3 <= at {
			prefixEnd = idx + 3
		} else if idx := strings.IndexByte(raw, ':'); idx >= 0 && idx+1 <= at {
			prefixEnd = idx + 1
		}
	}
	if prefixEnd < 0 || prefixEnd > at {
		return configSecretMask
	}
	return raw[:prefixEnd] + configSecretMask + raw[at:]
}

// maskCredentialURL redacts query parameters (such as ?apiKey=...) and any
// userinfo in an HTTP credential_url while keeping scheme, host, and path intact
// so PATCH /config can still identify the server.
func maskCredentialURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.User == nil && u.RawQuery == "" {
		return raw
	}
	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteString("://")
	}
	if u.User != nil {
		b.WriteString(configSecretMask)
		b.WriteByte('@')
	}
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(configSecretMask)
	}
	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(u.Fragment)
	}
	return b.String()
}

func isMaskedCredentialURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.RawQuery == configSecretMask {
		return true
	}
	if u.User != nil && u.User.Username() == configSecretMask {
		return true
	}
	return false
}

func normalizedTURNConfigType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "", "static":
		return "static"
	case "hmac":
		return "hmac"
	case "http", "rest_api":
		return "http"
	default:
		return strings.ToLower(strings.TrimSpace(t))
	}
}

func sortedConfigTURNURLs(ts config.TURNServerConfig) []string {
	seen := make(map[string]struct{}, 1+len(ts.URLs))
	var out []string
	add := func(s string) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(ts.URL)
	for _, s := range ts.URLs {
		add(s)
	}
	sort.Strings(out)
	return out
}

func sortedConfigTURNHosts(ts config.TURNServerConfig) []string {
	seen := make(map[string]struct{}, 1+len(ts.URLs))
	var out []string
	for _, raw := range sortedConfigTURNURLs(ts) {
		host := strings.ToLower(raw)
		if u, err := stun.ParseURI(raw); err == nil && u.Host != "" {
			host = strings.ToLower(u.Host)
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

func turnExactIdentityKey(ts config.TURNServerConfig) string {
	return normalizedTURNConfigType(ts.CredentialType) + "|" +
		strings.Join(sortedConfigTURNURLs(ts), ",") + "|" +
		maskCredentialURL(ts.CredentialURL)
}

func turnEndpointIdentityKey(ts config.TURNServerConfig) string {
	return normalizedTURNConfigType(ts.CredentialType) + "|" +
		strings.Join(sortedConfigTURNHosts(ts), ",") + "|" +
		maskCredentialURL(ts.CredentialURL)
}

func hasMaskedTURNField(ts config.TURNServerConfig) bool {
	if ts.Credential == configSecretMask || ts.Body == configSecretMask {
		return true
	}
	if ts.CredentialURL != "" && isMaskedCredentialURL(ts.CredentialURL) {
		return true
	}
	for _, v := range ts.Headers {
		if v == configSecretMask {
			return true
		}
	}
	return false
}

// restoreTURNServerSecrets replaces "***" placeholders in incoming turn_servers
// from prev while strictly preventing cross-server secret transplantation:
//  1. Exact identity key (type + sorted URLs + masked credential_url) must
//     uniquely match one entry in prev.
//  2. Only if exact match misses AND len(incoming) == len(prev), fallback to
//     prev[i] when endpoint key (type + sorted hosts + masked credential_url)
//     matches AND is unique in prev (covers udp<->tcp or ttl_seconds edits).
//  3. Any unmatched or ambiguous "***" placeholder returns an error (HTTP 400).
//  4. Empty strings explicitly clear secrets (never restored).
func restoreTURNServerSecrets(incoming, prev []config.TURNServerConfig) ([]config.TURNServerConfig, error) {
	out := cloneTURNServerConfigs(incoming)

	exactIdx := make(map[string]int, len(prev))
	endpointCount := make(map[string]int, len(prev))
	for i, p := range prev {
		ek := turnExactIdentityKey(p)
		if _, exists := exactIdx[ek]; exists {
			exactIdx[ek] = -2 // ambiguous
		} else {
			exactIdx[ek] = i
		}
		endpointCount[turnEndpointIdentityKey(p)]++
	}

	for i := range out {
		item := &out[i]
		if !hasMaskedTURNField(*item) {
			continue
		}
		var matched *config.TURNServerConfig
		ek := turnExactIdentityKey(*item)
		if idx, ok := exactIdx[ek]; ok {
			if idx < 0 {
				return nil, fmt.Errorf("%w: turn_servers[%d] ambiguous match", errMaskedTURNUnmatched, i)
			}
			matched = &prev[idx]
		} else if len(out) == len(prev) {
			epKey := turnEndpointIdentityKey(*item)
			if epKey == turnEndpointIdentityKey(prev[i]) && endpointCount[epKey] == 1 {
				matched = &prev[i]
			}
		}
		if matched == nil {
			return nil, fmt.Errorf("%w: turn_servers[%d]", errMaskedTURNUnmatched, i)
		}

		if item.Credential == configSecretMask {
			if matched.Credential == "" {
				return nil, fmt.Errorf("%w: turn_servers[%d].credential", errMaskedTURNUnmatched, i)
			}
			item.Credential = matched.Credential
		}
		if item.Body == configSecretMask {
			if matched.Body == "" {
				return nil, fmt.Errorf("%w: turn_servers[%d].body", errMaskedTURNUnmatched, i)
			}
			item.Body = matched.Body
		}
		if item.CredentialURL != "" && isMaskedCredentialURL(item.CredentialURL) {
			if matched.CredentialURL == "" || maskCredentialURL(matched.CredentialURL) != item.CredentialURL {
				return nil, fmt.Errorf("%w: turn_servers[%d].credential_url", errMaskedTURNUnmatched, i)
			}
			item.CredentialURL = matched.CredentialURL
		}
		if len(item.Headers) > 0 {
			prevCanon := make(map[string]string, len(matched.Headers))
			for pk, pv := range matched.Headers {
				prevCanon[http.CanonicalHeaderKey(pk)] = pv
			}
			for hk, hv := range item.Headers {
				if hv != configSecretMask {
					continue
				}
				origVal := matched.Headers[hk]
				if origVal == "" {
					origVal = prevCanon[http.CanonicalHeaderKey(hk)]
				}
				if origVal == "" {
					return nil, fmt.Errorf("%w: turn_servers[%d].headers[%q]", errMaskedTURNUnmatched, i, hk)
				}
				item.Headers[hk] = origVal
			}
		}
	}
	return out, nil
}
