// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

// Package daemon implements the a2ald runtime: DHT/QUIC host, REST API, TCP
// gateway, and MCP server. It is shared by the CLI binary (cmd/a2ald) and the
// mobile binding (mobile/).
package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/logedge"
	"github.com/a2al/a2al/internal/nodeks"
	"github.com/a2al/a2al/internal/peerscache"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/internal/updater"
	"github.com/a2al/a2al/protocol"
	"github.com/a2al/a2al/signaling"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config is the startup configuration for New.
type Config struct {
	// DataDir is the directory for keys, agents.json, peers.cache, and
	// config.toml. Required.
	DataDir string
	// CfgPath overrides the default config file path (DataDir/config.toml).
	CfgPath string
	// Override is called after the config is loaded, allowing the caller to
	// apply additional overrides (e.g., CLI flags).
	Override func(*config.Config)
	// Log is the structured logger to use. Defaults to text output on Stdout.
	Log *slog.Logger
	// MCPStdio runs the MCP server on stdin/stdout instead of HTTP.
	MCPStdio bool
}

// ErrDataDirLocked is returned when another a2ald process or QuickSession
// already holds the exclusive lock on the target data directory.
var ErrDataDirLocked = errors.New("daemon: data directory is locked")

// Daemon is the a2ald runtime.
type Daemon struct {
	dataDir     string
	cfgPath     string
	cfgMu       sync.RWMutex
	turnApplyMu sync.Mutex // serializes host.UpdateTURNConfig without nesting cfgMu & host.turnCfgMu
	cfg         *config.Config
	log         *slog.Logger
	h           *host.Host
	reg         *registry.Registry
	nodeAddr    a2al.Address
	regMu       sync.RWMutex
	startedAt   time.Time
	lockFile    *os.File // held for process lifetime; released on Close/exit
	syncOnly    bool     // internal: true only for short-lived SyncOnce orchestration (suppresses async background side-effects)

	mcpOnce sync.Once
	mcpSrv  *mcp.Server

	// mcpLocal is a persistent in-process ClientSession used by POST /mcp/call.
	mcpLocalOnce sync.Once
	mcpLocalSess *mcp.ClientSession

	// casMapMu serializes load-modify-save of per-AID cas-map.json.
	casMapMu sync.Mutex
	// cardMu serializes load-modify-save of per-AID relation-card.json.
	cardMu sync.Mutex

	// casFlightMu guards casFlights (per-object-ID single-writer pull coordination).
	casFlightMu  sync.Mutex
	casFlights   map[[32]byte]*casFlight
	casFetchHook func(ctx context.Context, local, remote a2al.Address, id [32]byte, dest, token string, liveOnly bool) error

	// mboxStore is the persistent mailbox store (cross-restart dedup, TTL cleanup).
	mboxStore *mailboxStore
	// mboxStoreStop signals the background flush/cleanup goroutine to stop.
	mboxStoreStop chan struct{}

	// bus is the daemon-internal event bus (mailbox.received, etc.).
	bus *EventBus

	// evtLog is the per-AID persistent (in-memory ring) event log.
	// All EventBus events are mirrored here with a monotonic seq so
	// consumers can catch up after disconnect without missing events.
	evtLog *EventLog

	// subMgr manages per-AID backoff poll timers for SSE subscribers.
	subMgr *subscriptionManager

	// nodePublishRunMu serializes node endpoint publish transactions (build
	// latest payload → mint monotonic seq → DHT publish → update nodePublishSeq
	// → persist node_publish.json). Never acquired by read paths like /status.
	// Lock order: forcePublishMu → nodePublishRunMu → nodePublishMu (ns only).
	nodePublishRunMu sync.Mutex
	nodePublishMu    sync.Mutex
	nodePublishSeq   uint64 // last successfully published DHT seq for node identity

	publishMetaMu    sync.Mutex
	nodeLastPublish  time.Time
	lastEndpointsFP  string // for detecting IP / endpoint list changes
	agentLastPublish map[a2al.Address]time.Time

	heartbeatMu sync.Mutex
	heartbeatAt map[a2al.Address]time.Time

	// hitchMu guards the debounce state for hitchhiked mailbox refreshes.
	hitchMu       sync.Mutex
	hitchLast     map[a2al.Address]time.Time
	hitchInFlight map[a2al.Address]struct{}

	streamOnce    sync.Once
	streamByMagic map[string]inboundMagicHandler

	envConsumers   hookTable[EnvelopeConsumer]
	pendingSources hookTable[func(a2al.Address) int]

	// alignMu guards alignGroups and alignPeers.
	alignMu     sync.Mutex
	alignGroups map[alignGroupKey]*alignGroupState
	alignPeers  map[alignPeerKey]*alignPeerState
	// peerObs holds thin passive per-AID reachability facts (no state machine).
	peerObs *peerObsBook
	// logEdge gates repetitive group-align/center fail logs (internal/logedge).
	logEdge *logedge.Gate
	// centerBuckets rate-limits center-initiated pushes per local AID,
	// across every room that AID is a center of.
	centerBuckets map[a2al.Address]*tokenBucket

	iceRegNotify     chan struct{} // ICE /signal registration refresh (buffered)
	iceNetChangePing chan struct{} // ICE /signal liveness ping on network change (buffered)

	// signalReady receives a token whenever ≥1 Signal hub transitions from
	// disconnected to connected. Used by forcePublishNodeOnce to gate the
	// publish until live Signal URLs are available. Capacity 1; non-blocking.
	signalReady chan struct{}
	// pendingSignalRepublish is set when a publish completed without any live
	// Signal URLs (gate timed out). flush() clears it and triggers a republish
	// as soon as a hub connects.
	pendingSignalRepublish atomic.Bool

	demo                 *demoManager // built-in demo capability server (per-agent)
	gatewayConns         atomic.Int64 // active gateway QUIC conns (direct + ICE)
	activeReverseStreams atomic.Int64 // in-flight reverse protocol streams on outbound pooled conns
	lastReverseActivity  atomic.Int64 // UnixNano of last reverse stream open/completion
	syncOpenedConn       atomic.Bool  // true when a SyncOnce run opened >=1 outbound pooled conn
	sessions             sync.Map     // int (daemon-side TCP source port) → *sessionInfo

	// connPool caches outbound Mode A data-plane QUIC connections for execFetch
	// and execConnect / execTunnelOpen. Connections are established on demand
	// and evicted passively (no keepalive).
	connPool *modeAConnPool

	// inboundConns indexes live accepted Mode A connections whose dialer
	// advertised a2r2 BidirectionalStreams (0x09) for reverse protocol-stream
	// borrowing (read-only; lifecycle remains owned by the dialer).
	inboundConns *inboundConnRegistry

	// tunnels tracks all open multiplexed tunnels (POST /tunnel/{aid}).
	tunnels *tunnelRegistry

	// tunnelTLS is the persistent self-signed TLS config for tunnel listeners.
	// Loaded once at startup; nil if cert generation fails (tunnel falls back to HTTP).
	tunnelTLS *tls.Config

	netMu                   sync.Mutex
	netStableFP             string
	netPendingFP            string
	netPendingAt            time.Time
	netChangeTimes          []time.Time
	nodePublishQuietTill    time.Time
	deferredEndpointEval    bool
	netChangeNotify         chan struct{} // confirmed network-change events (buffered)
	netExternalTrigger      chan struct{} // host-OS network-change callback signal (buffered)
	netExternalCoalesce     time.Duration // override for tests; 0 uses default netExternalCoalesce
	netCascadeRunning       bool
	netFingerprintFn        func() string
	netOutboundIPFn         func() (net.IP, net.IP)
	testSetOfflineSuspectFn func(bool)
	testNowFn               func() time.Time
	testGuardRepublishFn    func(context.Context)
	testGuardCascadeFn      func(context.Context)

	// forcePublishMu prevents concurrent forcePublishNodeOnce calls from
	// racing on nodePublishSeq. Callers TryLock and skip if already running.
	forcePublishMu sync.Mutex

	rebootstrapMu          sync.Mutex
	lastRebootstrapAt      time.Time
	testMaybeRebootstrapFn func(context.Context) // if set, maybeRebootstrap calls this instead

	// Endpoint publish/resolve overrides for tests (execAgentPublish stale-seq recovery
	// and node/agent publish serialization tests).
	testBuildEndpointPayload    func(ctx context.Context) (protocol.EndpointPayload, error)
	testPublishEndpointBuilt    func(ctx context.Context, ep protocol.EndpointPayload, seq uint64, ttl uint32) error
	testPublishEndpointForAgent func(ctx context.Context, agentAddr a2al.Address, seq uint64, ttl uint32) error
	testResolveEndpoint         func(ctx context.Context, target a2al.Address) (*protocol.EndpointRecord, error)
	testRepublishAgentServices  func(ctx context.Context, e *registry.Entry)
	testAgentStartupDelay       time.Duration // if > 0, overrides initialAutoPublish 60s+jitter agent delay in tests

	beacon *beaconManager

	// agentPubLocks provides a per-AID mutex so concurrent calls to
	// tryRepublishAgent for the same agent skip rather than race.
	// Value type: *sync.Mutex.
	agentPubLocks sync.Map

	// persistentService is true when a2ald is managed by a service manager
	// (systemd, SCM, launchd) that provides automatic restart on failure.
	persistentService bool

	// upd handles periodic version checks, binary replacement, and rollback watchdog.
	upd *updater.Updater

	// ra is node-identity remote admin (Web UI over service_tcp). Nil-safe.
	ra *remoteAdminRuntime

	// aclIP rate-limits ordinary agent ACL failures by source IP (S3).
	// Process-local; nil-safe. Node remote admin does not use this.
	aclIP *aclIPGate

	book *addressBookRuntime

	// groups manages local Group (Comm) replicas.
	groups *GroupManager

	chats   *chatManager
	custody *custodyManager

	// chatDeliverHook, if set, replaces chatDeliver (tests).
	chatDeliverHook func(ctx context.Context, local, remote a2al.Address, kind string, body []byte, persist bool) (EnvelopeResult, error)

	// apiListenHook, if set, replaces net.Listen for the REST API server (tests).
	apiListenHook func(network, address string) (net.Listener, error)

	// boundAPIAddr records the resolved TCP listener address when the configured
	// APIAddr uses ephemeral port :0. Protected by cfgMu so declared d.cfg.APIAddr
	// is never mutated or persisted with runtime observations.
	boundAPIAddr string

	pathSettlersMu sync.Mutex
	pathSettlers   []pathSettler

	joinProbeMu sync.Mutex
	joinProbes  map[alignGroupKey]*joinProbe

	// wake is the local agent-wake bridge. Nil-safe: unset means no binds.
	wake *wakeScheduler
}

// APIAddr returns the REST API / Web UI listen address from the loaded config.
func (d *Daemon) APIAddr() string { return d.effectiveAPIAddr() }

func (d *Daemon) effectiveAPIAddr() string {
	if d == nil {
		return ""
	}
	d.cfgMu.RLock()
	defer d.cfgMu.RUnlock()
	if d.boundAPIAddr != "" {
		return d.boundAPIAddr
	}
	if d.cfg != nil {
		return strings.TrimSpace(d.cfg.APIAddr)
	}
	return ""
}

// allAgentKeys returns DHT keys for the node identity and all registered agents.
func (d *Daemon) allAgentKeys() []a2al.NodeID {
	keys := []a2al.NodeID{a2al.NodeIDFromAddress(d.nodeAddr)}
	d.regMu.RLock()
	for _, e := range d.reg.List() {
		keys = append(keys, a2al.NodeIDFromAddress(e.AID))
	}
	d.regMu.RUnlock()
	return keys
}

// New loads config, generates or loads the node key, and initialises the host.
// Call Run to start serving.
func New(cfg Config) (*Daemon, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("daemon: DataDir is required")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	lockFile, err := acquireDataDirLock(cfg.DataDir)
	if err != nil {
		return nil, err
	}

	cfgPath := cfg.CfgPath
	if cfgPath == "" {
		cfgPath = filepath.Join(cfg.DataDir, "config.toml")
	}
	nodeCfg, err := loadConfig(cfgPath, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if cfg.Override != nil {
		cfg.Override(&nodeCfg)
	}
	if err := nodeCfg.Validate(); err != nil {
		return nil, err
	}

	// Write default config if not already present.
	if _, statErr := os.Stat(cfgPath); os.IsNotExist(statErr) {
		if saveErr := config.Save(cfgPath, nodeCfg); saveErr != nil {
			return nil, fmt.Errorf("daemon: save config: %w", saveErr)
		}
	}

	log := cfg.Log
	if log == nil {
		level := slog.LevelInfo
		switch strings.ToLower(strings.TrimSpace(nodeCfg.LogLevel)) {
		case "debug":
			level = slog.LevelDebug
		case "warn", "warning":
			level = slog.LevelWarn
		case "error":
			level = slog.LevelError
		}
		opts := &slog.HandlerOptions{Level: level}
		var h slog.Handler
		if strings.ToLower(strings.TrimSpace(nodeCfg.LogFormat)) == "json" {
			h = slog.NewJSONHandler(os.Stdout, opts)
		} else {
			h = slog.NewTextHandler(os.Stdout, opts)
		}
		h = newComponentFilterHandler(h, nodeCfg.LogDebugComponents)
		log = slog.New(h)
		slog.SetDefault(log)
	}

	keyPath := filepath.Join(nodeCfg.KeyDirOrDefault(cfg.DataDir), "node.key")
	ks, err := nodeks.LoadOrGenerate(keyPath)
	if err != nil {
		return nil, err
	}

	reg, err := registry.Load(filepath.Join(cfg.DataDir, "agents.json"))
	if err != nil {
		return nil, err
	}

	h, err := host.New(host.Config{
		KeyStore:         ks,
		ListenAddr:       nodeCfg.ListenAddr,
		QUICListenAddr:   nodeCfg.QUICListenAddr,
		MinObservedPeers: nodeCfg.MinObservedPeers,
		FallbackHost:     nodeCfg.FallbackHost,
		DisableUPnP:      nodeCfg.DisableUPnP,
		ICESignalURL:     nodeCfg.ICESignalURL,
		ICESignalURLs:    nodeCfg.ICESignalURLs,
		ICESTUNURLs:      nodeCfg.ICESTUNURLs,
		ICETURNURLs:      nodeCfg.ICETURNURLs,
		TURNServers:      toHostTURNServers(nodeCfg.TURNServers),
		InboundRelay:     host.InboundRelayMode(nodeCfg.InboundRelay),
		ICEPublishTurns:  nodeCfg.ICEPublishTurns,
		Logger:           log,
		SeenPeersPath:    filepath.Join(cfg.DataDir, "seen_peers.dat"),
		LearnedPathFirst: nodeCfg.LearnedPathFirst,
	})
	if err != nil {
		return nil, err
	}

	nodeAddr := ks.Address()
	d := &Daemon{
		dataDir:          cfg.DataDir,
		cfgPath:          cfgPath,
		cfg:              &nodeCfg,
		log:              log,
		h:                h,
		reg:              reg,
		nodeAddr:         nodeAddr,
		startedAt:        time.Now(),
		lockFile:         lockFile,
		agentLastPublish: make(map[a2al.Address]time.Time),
		heartbeatAt:      make(map[a2al.Address]time.Time),
		hitchLast:        make(map[a2al.Address]time.Time),
		hitchInFlight:    make(map[a2al.Address]struct{}),
		alignGroups:      make(map[alignGroupKey]*alignGroupState),
		alignPeers:       make(map[alignPeerKey]*alignPeerState),
		peerObs:          newPeerObsBook(),
		logEdge:          &logedge.Gate{Repeat: alignFailLogRepeat},
		mboxStoreStop:    make(chan struct{}),
		bus:              NewEventBus(log),
		evtLog:           NewEventLog(),
		// subMgr is initialised in Run() after mboxStore is ready.
		iceRegNotify:       make(chan struct{}, 1),
		iceNetChangePing:   make(chan struct{}, 1),
		netChangeNotify:    make(chan struct{}, 1),
		netExternalTrigger: make(chan struct{}, 1),
		signalReady:        make(chan struct{}, 1),
		beacon:             newBeaconManager(h.Node(), &nodeCfg, log),
		demo:               newDemoManager(),
	}
	d.wake = newWakeScheduler(d)
	d.initRemoteAdmin()
	d.initAddressBook()
	d.groups = newGroupManager(cfg.DataDir, log)
	d.initChat()
	d.registerPathSettler(d.settleGroupLive)
	d.initCard()
	if cfg.DataDir != "" {
		if err := h.EnablePeerPubkeyPersistence(filepath.Join(cfg.DataDir, "peer_pubkeys.json")); err != nil {
			log.Warn("peer_pubkeys: load failed", "err", err)
		}
	}
	d.initCustody()
	d.aclIP = newACLIPGate()
	h.SetDecideAccess(func(local, remote a2al.Address, secret string, src net.Addr) bool {
		return d.decideAccess(local, remote, secret, src, accessService)
	})
	// connPool dial: user paths race impression∥network via ConnectUserFor;
	// auto paths keep ConnectFromRecordFor. nodeAddr is a registered agent.
	d.connPool = newModeAConnPool(func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		opts := host.DialOptions{DisableRelay: noRelay, SkipNoAgentRetry: !user}
		if user {
			return h.ConnectUserFor(ctx, local, remote, er, opts)
		}
		return h.ConnectFromRecordFor(ctx, local, remote, er, opts)
	}, log)
	d.inboundConns = newInboundConnRegistry()
	d.connPool.setOnConnCached(func(local, remote a2al.Address, conn quic.Connection) {
		h.CacheVerifiedConnPubkey(remote, conn)
		go d.serveDialerReverseConn(local, remote, conn)
	})
	d.connPool.setOnLive(d.notePathLive)
	d.connPool.nowFn = func() time.Time {
		if d.peerObs != nil {
			return d.peerObs.now()
		}
		return time.Now()
	}
	d.connPool.setOnDialFail(d.observeDialFail)
	if h.Node() != nil {
		h.Node().SetOnEndpointObserved(d.observeEndpointRecord)
	}
	h.SetBidirectionalStreams(true)
	d.tunnels = newTunnelRegistry()
	if tlsCfg, err := loadOrCreateTunnelTLS(cfg.DataDir); err != nil {
		log.Warn("tunnel tls: cert init failed, tunnel will use plain HTTP", "err", err)
	} else {
		d.tunnelTLS = tlsCfg
	}

	d.persistentService = updater.IsPersistentService()

	// Initialise the updater with the node address string as the stable per-node ID.
	d.upd = updater.New(
		cfg.DataDir,
		nodeAddr.String(),
		nodeCfg.Update.Auto,
		d.persistentService,
		d.networkHealthy,
		log,
	)

	return d, nil
}

// networkHealthy returns true when DHT connectivity has been established for
// at least 10 minutes — used by the update watchdog to confirm the new binary
// is functional before marking the update as successful.
func (d *Daemon) networkHealthy() bool {
	if time.Since(d.startedAt) < 8*time.Minute {
		return false
	}
	return d.h.Node().DebugStatsData().TotalPeers >= 3
}

// toHostTURNServers converts config.TURNServerConfig slice to host.TURNServer slice,
// mapping the string credential_type field to the typed host constant.
func toHostTURNServers(cfgs []config.TURNServerConfig) []host.TURNServer {
	out := make([]host.TURNServer, 0, len(cfgs))
	for _, c := range cfgs {
		var urlsCopy []string
		if len(c.URLs) > 0 {
			urlsCopy = append([]string(nil), c.URLs...)
		}
		var headersCopy map[string]string
		if len(c.Headers) > 0 {
			headersCopy = make(map[string]string, len(c.Headers))
			for k, v := range c.Headers {
				headersCopy[k] = v
			}
		}
		ts := host.TURNServer{
			URL:           c.URL,
			URLs:          urlsCopy,
			Username:      c.Username,
			Credential:    c.Credential,
			CredentialURL: c.CredentialURL,
			Method:        c.Method,
			Headers:       headersCopy,
			Body:          c.Body,
			TTLSeconds:    c.TTLSeconds,
			SignAID:       c.SignAID,
		}
		switch c.CredentialType {
		case "hmac":
			ts.CredentialType = host.TURNCredentialHMAC
		case "http", "rest_api":
			ts.CredentialType = host.TURNCredentialHTTP
		default: // "static" or empty
			ts.CredentialType = host.TURNCredentialStatic
		}
		out = append(out, ts)
	}
	return out
}

// Run starts the daemon and blocks until ctx is cancelled. It saves the peers
// cache and config on return.
func (d *Daemon) Run(ctx context.Context, mcpStdio bool) error {
	var closeSignalHub func()
	defer func() {
		if closeSignalHub != nil {
			closeSignalHub()
		}
		d.closeCustody()
		d.tunnels.closeAll()
		d.connPool.Close()
		savePeersCache(filepath.Join(d.dataDir, "peers.cache"), d.h, d.log)
		_ = d.h.Close()
		if d.groups != nil {
			d.groups.CloseAll()
		}
		if d.chats != nil {
			d.chats.closeAll()
		}
		_ = d.lockFile.Close() // release data-dir exclusive lock
	}()

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	// Bind the HTTP API listener before starting DHT/ICE/NAT or demo servers so
	// port conflicts (EADDRINUSE) fail fast without half-starting the network or
	// wiping peers.cache.
	var apiLn net.Listener
	if !mcpStdio {
		listen := net.Listen
		if d.apiListenHook != nil {
			listen = d.apiListenHook
		}
		d.cfgMu.RLock()
		cfgAPIAddr := strings.TrimSpace(d.cfg.APIAddr)
		d.cfgMu.RUnlock()
		ln, err := listen("tcp", cfgAPIAddr)
		if err != nil {
			return fmt.Errorf("daemon: listen api %s: %w", cfgAPIAddr, err)
		}
		apiLn = ln
		defer func() { _ = apiLn.Close() }()
		if _, port, perr := net.SplitHostPort(cfgAPIAddr); perr == nil && port == "0" {
			d.cfgMu.Lock()
			d.boundAPIAddr = apiLn.Addr().String()
			d.cfgMu.Unlock()
		}
	}

	if addr := resolveSignalListenAddr(d.cfg); addr != "" {
		hub, err := signaling.ListenHub(addr)
		if err != nil {
			d.log.Warn("signal hub listen", "addr", addr, "err", err)
		} else {
			hub.OnDHTRequest = d.h.Node().HandleReadRequest
			d.h.SetSignalStatsProvider(hub.StatsMap)
			closeSignalHub = func() { _ = hub.Close() }
			d.log.Info("signal hub listening", "addr", hub.Addr().String())
		}
	}

	// Initialise persistent mailbox store.
	storePath := filepath.Join(d.dataDir, "mailbox_store.cbor")
	d.mboxStore = newMailboxStore(storePath, d.log)
	if err := d.mboxStore.Load(); err != nil {
		d.log.Warn("mailbox store: load failed, starting fresh", "err", err)
	}
	go d.mboxStore.runBackground(d.mboxStoreStop)
	defer func() {
		close(d.mboxStoreStop)
		if err := d.mboxStore.Flush(); err != nil {
			d.log.Warn("mailbox store: final flush error", "err", err)
		}
	}()

	// Register DHT_PUSH handler: incoming MsgDHTPush (0x0B) messages from DHT
	// nodes are dispatched by the DHT node's recvLoop to the push handler.
	d.registerDHTPushHandler()

	// Initialise the subscription manager. Its timer only refreshes the local
	// store from the DHT; it must never consume, or the agent's own poll would
	// come back empty for messages the daemon already read and threw away.
	d.subMgr = newSubscriptionManager(func(aid a2al.Address) {
		pctx, cancel := context.WithTimeout(runCtx, 30*time.Second)
		defer cancel()
		if _, err := d.refreshMailbox(pctx, aid); err != nil {
			d.log.Debug("subMgr refresh", "aid", aid.String(), "err", err)
		}
	})
	defer d.subMgr.Close()

	// Mirror all EventBus events into the per-AID ring log.
	// The ring log survives transient SSE disconnects and is the source
	// of truth for a2al_events_poll and SSE ?last_event_id= replay.
	{
		ch, cancel := d.bus.Subscribe(Filter{})
		go func() {
			defer cancel()
			for {
				select {
				case <-runCtx.Done():
					return
				case evt, ok := <-ch:
					if !ok {
						return
					}
					if evt.AID == (a2al.Address{}) {
						continue // global / non-AID events not logged per-AID
					}
					d.evtLog.Append(evt.AID, LoggedEvent{
						Type: evt.Type,
						Data: evt.Data,
						Ts:   evt.At.UnixMilli(),
					})
				}
			}
		}()
	}
	d.startWakeBridge(runCtx)

	apiDisplay := d.effectiveAPIAddr()
	d.log.Info("a2ald starting",
		"node_aid", d.nodeAddr.String(),
		"dht", d.cfg.ListenAddr,
		"api", apiDisplay,
	)

	// Re-register persisted agents (fast, local).
	for _, e := range d.reg.List() {
		if err := d.h.RegisterDelegatedAgent(e.AID, e.OpPriv, e.DelegationCBOR); err != nil {
			d.log.Warn("re-register agent", "aid", e.AID.String(), "err", err)
		}
	}

	// Recover demo servers for agents that were in demo mode when the daemon last
	// stopped. DemoActive=true means the user intended the agent to be in demo mode;
	// honouring that intent after restart provides a consistent experience.
	for _, e := range d.reg.List() {
		if !e.DemoActive {
			continue
		}
		port, err := d.demo.startForAgent(e.AID.String(), d.sessionLookup)
		if err != nil {
			d.log.Warn("demo recovery: failed to restart", "aid", e.AID.String(), "err", err)
			e.DemoActive = false
			_ = d.reg.Put(e)
			continue
		}
		e.ServiceTCP = fmt.Sprintf("127.0.0.1:%d", port)
		if err := d.reg.Put(e); err != nil {
			d.log.Warn("demo recovery: persist failed", "aid", e.AID.String(), "err", err)
		} else {
			d.log.Debug("demo recovered", "aid", e.AID.String(), "port", port)
		}
	}

	netCtx, netCancel := context.WithCancel(runCtx)
	defer netCancel()

	// Network init runs fully in the background: bootstrap → initial publish →
	// republish loop. HTTP / MCP server is available immediately; DHT operations
	// (resolve, discover, publish) will return errors or empty results until
	// bootstrap completes, which is correct behaviour.
	go func() {
		// Signal pool starts immediately: runSignalSlot polls effectiveICESignalURLs()
		// every 5 s when no URLs are available yet, so starting early is safe.
		// If config already has ice_signal_urls, hubs connect before bootstrap finishes.
		// For the dynamic case, hub URLs are set by runBootstrapChain below and the
		// slots pick them up on the next poll cycle (≤5 s).
		go d.runICEListener(netCtx)

		joined := runBootstrapChain(netCtx, d.h, d.cfg, d.dataDir, d.log, d.beacon)
		// Retry trusted seeds in the background regardless of the initial result.
		go d.startColdStartRetry(netCtx, joined)
		// NAT probe classifies the node's connectivity and populates routing-table
		// hub candidates. It runs in the background so initialAutoPublish can start
		// immediately; the republish loop will re-publish with updated NAT info once
		// the probe completes (typically within a few seconds).
		go func() {
			d.h.RunNATProbe(netCtx)
			d.h.SetRoutingHubCandidates(d.h.DeriveRoutingHubURLs(maxSignalCandidates))
		}()
		d.initialAutoPublish(netCtx)
		d.beacon.start(netCtx, func() []a2al.NodeID { return d.allAgentKeys() })
		d.h.SetBeaconStatsProvider(d.beacon.Stats)
		d.autoPublishMainLoop(netCtx)
	}()
	go d.runNetworkMonitor(netCtx)
	go d.runGroupAlignSweep(netCtx)

	go d.gatewayAcceptLoop(netCtx)
	go d.connPool.startIdleEvictor(netCtx)
	go d.upd.Run(netCtx)

	if mcpStdio {
		d.log.Info("a2ald ready",
			"dht", d.cfg.ListenAddr,
			"node_aid", d.nodeAddr.String(),
		)
		if err := d.mcpInstance().Run(runCtx, mcp.NewStdioTransport()); mcpRunErr(err) {
			return err
		}
		return nil
	}

	mux := d.routes()
	srv := &http.Server{
		Addr:              apiDisplay,
		Handler:           mux,
		BaseContext:       func(net.Listener) context.Context { return runCtx },
		ReadHeaderTimeout: 10 * time.Second,
		// ReadTimeout/WriteTimeout would also bound SSE and object ingest.
		// Idle keep-alive is IdleTimeout; header slowloris is ReadHeaderTimeout.
		IdleTimeout: 120 * time.Second,
	}
	srvErr := make(chan error, 1)
	go func() {
		if err := srv.Serve(apiLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
	}()

	d.log.Info("a2ald ready",
		"api", apiDisplay,
		"browser", "http://"+apiDisplay,
		"dht", d.cfg.ListenAddr,
		"node_aid", d.nodeAddr.String(),
	)

	var runErr error
	select {
	case <-ctx.Done():
		d.log.Info("shutting down")
	case err := <-srvErr:
		d.log.Error("http server exited unexpectedly; stopping daemon", "err", err)
		runErr = fmt.Errorf("daemon: http server: %w", err)
	}
	runCancel()
	netCancel()
	shctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	_ = srv.Shutdown(shctx)
	return runErr
}

func loadConfig(cfgPath, dataDir string) (config.Config, error) {
	cfg := config.Default()
	config.ApplyEnv(&cfg)
	if _, err := os.Stat(cfgPath); err == nil {
		loaded, err := config.LoadFile(cfgPath)
		if err != nil {
			return config.Config{}, err
		}
		cfg = loaded
		config.ApplyEnv(&cfg)
	}
	return cfg, nil
}

// savePeersCache persists known DHT peer addresses for the next cold start.
func savePeersCache(path string, h *host.Host, log *slog.Logger) {
	addrs := h.Node().BootstrapCandidateAddrs(64)
	strs := make([]string, 0, len(addrs))
	seen := make(map[string]struct{})
	for _, a := range addrs {
		s := addrToHostPort(a)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		strs = append(strs, s)
	}
	if len(strs) == 0 {
		return
	}
	if err := peerscache.Save(path, strs); err != nil {
		log.Warn("peers.cache save", "err", err)
	}
}

func mcpRunErr(err error) bool {
	if err == nil {
		return false
	}
	// stdio transport returns io.EOF on clean close.
	if errors.Is(err, context.Canceled) {
		return false
	}
	return true
}

// sessionLookup returns the sessionInfo for an active gateway TCP bridge keyed
// by the daemon-side TCP source port, or nil if no active session exists.
func (d *Daemon) sessionLookup(port int) *sessionInfo {
	v, ok := d.sessions.Load(port)
	if !ok {
		return nil
	}
	si, _ := v.(*sessionInfo)
	return si
}
