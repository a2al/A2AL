// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

// Package config defines daemon TOML configuration settings and validation.
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/pion/stun/v2"
)

// TURNServerConfig is the TOML/JSON-serializable form of a TURN relay server.
// CredentialType selects the credential method: "static" (default), "hmac", or "rest_api".
type TURNServerConfig struct {
	URL            string   `toml:"url,omitempty" json:"url,omitempty"`
	URLs           []string `toml:"urls,omitempty" json:"urls,omitempty"`
	CredentialType string   `toml:"credential_type,omitempty" json:"credential_type,omitempty"`
	Username       string   `toml:"username,omitempty" json:"username,omitempty"`
	// Credential is the static password (static), HMAC shared secret (hmac),
	// or Authorization header value for the REST API call (rest_api).
	Credential    string            `toml:"credential,omitempty" json:"credential,omitempty"`
	CredentialURL string            `toml:"credential_url,omitempty" json:"credential_url,omitempty"`
	Method        string            `toml:"method,omitempty" json:"method,omitempty"`
	Headers       map[string]string `toml:"headers,omitempty" json:"headers,omitempty"`
	Body          string            `toml:"body,omitempty" json:"body,omitempty"`
	TTLSeconds    int               `toml:"ttl_seconds,omitempty" json:"ttl_seconds,omitempty"`
	SignAID       bool              `toml:"sign_aid,omitempty" json:"sign_aid,omitempty"`
}

// Config holds the configuration settings for a2ald.
type Config struct {
	ListenAddr       string   `toml:"listen_addr" json:"listen_addr"`
	QUICListenAddr   string   `toml:"quic_listen_addr" json:"quic_listen_addr"`
	Bootstrap        []string `toml:"bootstrap" json:"bootstrap"`
	DisableUPnP      bool     `toml:"disable_upnp" json:"disable_upnp"`
	FallbackHost     string   `toml:"fallback_host" json:"fallback_host"`
	MinObservedPeers int      `toml:"min_observed_peers" json:"min_observed_peers"`
	APIAddr          string   `toml:"api_addr" json:"api_addr"`
	APIToken         string   `toml:"api_token" json:"api_token"`
	// RequireLocalToken forces token authentication even for loopback requests.
	// Default false: loopback callers (CLI, local agents, browser on 127.0.0.1) bypass
	// token auth, since OS-level user isolation already protects the API. Set true on
	// shared/multi-user hosts where the daemon should refuse anonymous local access.
	RequireLocalToken bool   `toml:"require_local_token" json:"require_local_token,omitempty"`
	KeyDir            string `toml:"key_dir" json:"key_dir"`
	LogFormat         string `toml:"log_format" json:"log_format"`
	LogLevel          string `toml:"log_level" json:"log_level"`
	// LogDebugComponents lists subsystem names whose DEBUG-level logs are emitted
	// regardless of log_level. Useful for targeted diagnostics without enabling
	// all DEBUG output. Recognized names: "ice", "punch", "natsense".
	// Has no effect when log_level is already "debug".
	LogDebugComponents []string `toml:"log_debug_components" json:"log_debug_components,omitempty"`

	ICESignalURL  string   `toml:"ice_signal_url" json:"ice_signal_url"`
	ICESignalURLs []string `toml:"ice_signal_urls" json:"ice_signal_urls"`
	ICESTUNURLs   []string `toml:"ice_stun_urls" json:"ice_stun_urls"`
	// ICETURNURLs is the legacy TURN URL list with embedded credentials (user:pass@host).
	// Use TURNServers for new deployments.
	ICETURNURLs []string `toml:"ice_turn_urls" json:"ice_turn_urls"`
	// TURNServers lists TURN relay servers with structured credential configuration.
	TURNServers []TURNServerConfig `toml:"turn_servers" json:"turn_servers"`
	// ICEPublishTurns is deprecated; new nodes do not publish turns[] to the DHT.
	ICEPublishTurns []string `toml:"ice_publish_turns" json:"ice_publish_turns"`
	// SignalListenAddr is the TCP listen address for the embedded ICE signaling hub.
	// Empty string (default) uses the same port as listen_addr; "off" explicitly disables.
	// E.g. ":4121" or "0.0.0.0:4121" for explicit override.
	SignalListenAddr string `toml:"signal_listen_addr" json:"signal_listen_addr"`
	// AutoPublish controls whether the daemon publishes the node identity to the DHT
	// on startup and on a schedule (default true). When false, the node stays off the DHT
	// as a discoverable endpoint while still participating in routing.
	AutoPublish bool `toml:"auto_publish" json:"auto_publish"`
	// OpenBrowser controls whether a2ald opens the Web UI in the default browser on startup.
	// Default true; set false for headless servers or when running as a system service.
	OpenBrowser bool `toml:"open_browser" json:"open_browser"`
	// BootstrapAssistMode enables passive routing and supplemental store writes for network resilience.
	// Not included in user-facing documentation.
	BeaconMode bool `toml:"beacon_mode" json:"beacon_mode,omitempty"`
	// BootstrapNodeIDs lists NodeID hex strings that bootstrap peers must match.
	// When non-empty, any bootstrap peer whose NodeID is not in this list is rejected.
	// Applies to config-supplied and DNS-discovered bootstrap addresses.
	BootstrapNodeIDs []string `toml:"bootstrap_node_ids" json:"bootstrap_node_ids,omitempty"`

	// LearnedPathFirst enables learned-path outbound selection in the DHT layer
	// (lastInbound, skipCold DeferICE). Default true; set false to fall back to
	// legacy direct-UDP for emergency rollback.
	LearnedPathFirst bool `toml:"learned_path_first" json:"learned_path_first"`

	// FilesRoot, if set, sandboxes object-path registration: mapped files
	// must sit under this directory. Empty means no extra path constraint.
	FilesRoot string `toml:"files_root" json:"files_root,omitempty"`

	// DisableRelay is the node-level default for relay usage on outbound connections.
	// When true, relay (TURN) candidates are excluded unless the per-call API field
	// override enables it. Default false (relay allowed).
	DisableRelay bool `toml:"disable_relay" json:"disable_relay,omitempty"`

	// InboundRelay controls TURN relay behaviour on incoming data-plane ICE connections:
	//   "" or "accept" (default): Caller-Pays — do not allocate local TURN for
	//     incoming callers, but accept remote relay candidates sent by callers.
	//   "provide": Callee-Pays — also allocate local TURN for incoming callers.
	//   "reject": Direct-only inbound — neither allocate local TURN nor accept
	//     remote relay candidates from callers.
	InboundRelay string `toml:"inbound_relay,omitempty" json:"inbound_relay,omitempty"`

	// Update controls the auto-update behaviour.
	Update UpdateConfig `toml:"update" json:"update,omitempty"`

	// Wake holds optional agent-wake settings. Empty AllowedCmds means no
	// extra restriction (default). Not exposed on PATCH /config.
	Wake WakeConfig `toml:"wake,omitempty" json:"wake,omitempty"`
}

// WakeACPCapDefault is the default per-turn token cap for via=acp when the
// binding does not set cap. Zero in both places refuses ACP.
const WakeACPCapDefault int64 = 50000

// WakeConfig is the optional local policy for the agent-wake bridge.
type WakeConfig struct {
	// AllowedCmds, when non-empty, is the executable whitelist. Bind and
	// spawn both check it. Empty / omitted = unrestricted.
	AllowedCmds []string `toml:"allowed_cmds,omitempty" json:"allowed_cmds,omitempty"`
	// AcpCap is the default ACP per-turn token cap when the binding omits cap.
	// Zero means no default; via=acp then requires a positive bind cap.
	AcpCap int64 `toml:"acp_cap,omitempty" json:"acp_cap,omitempty"`
}

// UpdateConfig holds auto-update settings. Only Auto is user-facing;
// all timing constants live in the updater package.
type UpdateConfig struct {
	// Auto enables background version checks and automatic binary replacement.
	// Default true. Set false to disable automatic updates entirely; the
	// "a2ald update" CLI command still works regardless of this setting.
	Auto bool `toml:"auto" json:"auto"`
}

// Default returns a Config initialized with default values.
// Update.Auto is true by default.
func Default() Config {
	return Config{
		ListenAddr:       ":4121",
		QUICListenAddr:   "",
		Bootstrap:        nil,
		DisableUPnP:      false,
		FallbackHost:     "",
		MinObservedPeers: 3,
		APIAddr:          "127.0.0.1:2121",
		APIToken:         "",
		KeyDir:           "",
		Update:           UpdateConfig{Auto: true},
		LogFormat:        "text",
		LogLevel:         "info",
		AutoPublish:      true,
		OpenBrowser:      true,
		SignalListenAddr: "",
		LearnedPathFirst: true,
		Wake:             WakeConfig{AcpCap: WakeACPCapDefault},
	}
}

// Validate returns an error if fields are invalid.
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("config: listen_addr required")
	}
	if c.APIAddr == "" {
		return fmt.Errorf("config: api_addr required")
	}
	if c.LogFormat != "" && c.LogFormat != "text" && c.LogFormat != "json" {
		return fmt.Errorf("config: log_format must be text or json")
	}
	if c.ICESignalURL != "" {
		u, err := url.Parse(c.ICESignalURL)
		if err != nil {
			return fmt.Errorf("config: invalid ice_signal_url: %v", err)
		}
		if u.Scheme != "ws" && u.Scheme != "wss" {
			return fmt.Errorf("config: ice_signal_url must use ws:// or wss:// scheme")
		}
	}
	for i, su := range c.ICESignalURLs {
		u, err := url.Parse(su)
		if err != nil {
			return fmt.Errorf("config: invalid ice_signal_urls[%d]: %v", i, err)
		}
		if u.Scheme != "ws" && u.Scheme != "wss" {
			return fmt.Errorf("config: ice_signal_urls[%d] must use ws:// or wss:// scheme", i)
		}
	}
	switch c.InboundRelay {
	case "", "accept", "provide", "reject":
	default:
		return fmt.Errorf("config: inbound_relay must be accept, provide, or reject (got %q)", c.InboundRelay)
	}
	for i, ts := range c.TURNServers {
		if err := validateTURNServerConfig(i, ts); err != nil {
			return err
		}
	}
	if s := strings.TrimSpace(c.SignalListenAddr); s != "" && !strings.EqualFold(s, "off") {
		addr := s
		if strings.HasPrefix(addr, ":") {
			addr = "0.0.0.0" + addr
		}
		if _, err := net.ResolveTCPAddr("tcp", addr); err != nil {
			return fmt.Errorf("config: signal_listen_addr: %w", err)
		}
	}
	for _, t := range c.ICEPublishTurns {
		if strings.Contains(t, "@") {
			return fmt.Errorf("config: ice_publish_turns must not contain credentials (found '@' in %q)", t)
		}
	}
	return nil
}

func validateTURNServerConfig(idx int, ts TURNServerConfig) error {
	var allURLs []string
	if ts.URL != "" {
		allURLs = append(allURLs, ts.URL)
	}
	for j, raw := range ts.URLs {
		if raw == "" {
			return fmt.Errorf("config: turn_servers[%d].urls[%d]: empty url", idx, j)
		}
		allURLs = append(allURLs, raw)
	}
	for _, raw := range allURLs {
		if err := validateTURNURI(idx, raw); err != nil {
			return err
		}
	}
	if ts.TTLSeconds < 0 {
		return fmt.Errorf("config: turn_servers[%d]: ttl_seconds must be >= 0", idx)
	}
	for k, v := range ts.Headers {
		if strings.TrimSpace(k) == "" || strings.ContainsAny(k+v, "\r\n") {
			return fmt.Errorf("config: turn_servers[%d]: invalid header %q", idx, k)
		}
	}
	switch ts.CredentialType {
	case "", "static":
		if len(allURLs) == 0 {
			return fmt.Errorf("config: turn_servers[%d]: url or urls required", idx)
		}
		if ts.Username == "" || ts.Credential == "" {
			return fmt.Errorf("config: turn_servers[%d]: username and credential required for static", idx)
		}
	case "hmac":
		if len(allURLs) == 0 {
			return fmt.Errorf("config: turn_servers[%d]: url or urls required for hmac", idx)
		}
		if ts.Credential == "" {
			return fmt.Errorf("config: turn_servers[%d]: credential (shared secret) required for hmac", idx)
		}
	case "http", "rest_api":
		if ts.CredentialURL == "" {
			return fmt.Errorf("config: turn_servers[%d]: credential_url required for %s", idx, ts.CredentialType)
		}
		u, err := url.Parse(ts.CredentialURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("config: turn_servers[%d]: credential_url must be a valid http:// or https:// URL", idx)
		}
		if ts.SignAID && u.User != nil {
			return fmt.Errorf("config: turn_servers[%d]: credential_url must not contain userinfo when sign_aid is enabled", idx)
		}
		switch strings.ToUpper(strings.TrimSpace(ts.Method)) {
		case "", "GET", "POST":
		default:
			return fmt.Errorf("config: turn_servers[%d]: method must be GET or POST (got %q)", idx, ts.Method)
		}
	default:
		return fmt.Errorf("config: turn_servers[%d]: credential_type must be static, hmac, http, or rest_api", idx)
	}
	return nil
}

func validateTURNURI(idx int, raw string) error {
	if strings.Contains(raw, "@") {
		return fmt.Errorf("config: turn_servers[%d]: url must not contain credentials (use username/credential fields)", idx)
	}
	u, err := stun.ParseURI(raw)
	if err != nil {
		return fmt.Errorf("config: turn_servers[%d]: invalid TURN URL %q: %v", idx, raw, err)
	}
	if u.Scheme != stun.SchemeTypeTURN && u.Scheme != stun.SchemeTypeTURNS {
		return fmt.Errorf("config: turn_servers[%d]: url %q must use turn: or turns: scheme", idx, raw)
	}
	if u.Host == "" || u.Port <= 0 || u.Port > 65535 {
		return fmt.Errorf("config: turn_servers[%d]: invalid TURN host or port in %q", idx, raw)
	}
	return nil
}

// KeyDirOrDefault returns the directory for node.key; empty KeyDir means <dataDir>/keys.
func (c *Config) KeyDirOrDefault(dataDir string) string {
	if c.KeyDir != "" {
		return c.KeyDir
	}
	return filepath.Join(dataDir, "keys")
}

// LoadFile reads TOML from path into a new Config merged over Default().
func LoadFile(path string) (Config, error) {
	base := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	if err := toml.Unmarshal(b, &base); err != nil {
		return Config{}, err
	}
	return base, nil
}

// Save writes c to path as TOML (0600) via a temp-file rename for atomicity.
// Before overwriting, the existing file is copied to path+".bak" so the user
// can restore manually if the new config causes a startup failure.
func Save(path string, c Config) error {
	b, err := toml.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// Back up current file (best-effort; ignore errors).
	if prev, rerr := os.ReadFile(path); rerr == nil {
		_ = os.WriteFile(path+".bak", prev, 0o600)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ApplyEnv overlays known A2AL_* variables (subset).
func ApplyEnv(c *Config) {
	if v := os.Getenv("A2AL_DATA_DIR"); v != "" {
		// Interpreted by daemon main for paths only; not stored in this struct.
		_ = v
	}
	if v := os.Getenv("A2AL_LISTEN_ADDR"); v != "" {
		c.ListenAddr = v
	}
	if v := os.Getenv("A2AL_API_ADDR"); v != "" {
		c.APIAddr = v
	}
	if v := os.Getenv("A2AL_API_TOKEN"); v != "" {
		c.APIToken = v
	}
	if v := os.Getenv("A2AL_FALLBACK_HOST"); v != "" {
		c.FallbackHost = v
	}
	if v := os.Getenv("A2AL_DISABLE_UPNP"); v != "" {
		c.DisableUPnP = strings.EqualFold(v, "1") || strings.EqualFold(v, "true")
	}
	if v := os.Getenv("A2AL_ICE_SIGNAL_URL"); v != "" {
		c.ICESignalURL = v
	}
	if v := os.Getenv("A2AL_SIGNAL_LISTEN_ADDR"); v != "" {
		c.SignalListenAddr = v
	}
	if v := os.Getenv("A2AL_AUTO_PUBLISH"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "0", "false", "no", "off":
			c.AutoPublish = false
		case "1", "true", "yes", "on":
			c.AutoPublish = true
		}
	}
	if v := os.Getenv("A2AL_BEACON_MODE"); v != "" {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "0", "false", "no", "off":
			c.BeaconMode = false
		case "1", "true", "yes", "on":
			c.BeaconMode = true
		}
	}
}

// RestartRequiredKeys lists config keys that need daemon restart after change.
var RestartRequiredKeys = []string{
	"listen_addr", "quic_listen_addr", "bootstrap", "api_addr", "key_dir",
	"disable_upnp", "fallback_host", "min_observed_peers",
	"ice_signal_url", "ice_signal_urls", "ice_stun_urls", "ice_turn_urls",
	"ice_publish_turns", "signal_listen_addr",
}
