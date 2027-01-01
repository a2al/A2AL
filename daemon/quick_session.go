// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/nodeks"
	"github.com/a2al/a2al/internal/peerscache"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
)

const defaultQuickBootstrapTimeout = 15 * time.Second

// QuickSessionOptions configures a short-lived, outbound-only QuickSession.
// QuickSession resolves and dials targets without writing config.toml,
// publishing DHT records, or starting daemon background servers and loops.
// A minimal h.Accept drain serves DCUtR hole punching and closes unsolicited
// inbound connections.
type QuickSessionOptions struct {
	// DataDir is the node data directory (keys, agents.json, peers.cache,
	// peer_pubkeys.json, config.toml). Required.
	DataDir string
	// CfgPath overrides the default config file path (DataDir/config.toml).
	CfgPath string
	// Override, if set, mutates the in-memory config copy before starting Host.
	// Never persisted to config.toml.
	Override func(*config.Config)
	// Log is the structured logger to use. Defaults to a discard logger when nil.
	Log *slog.Logger
	// SkipLock omits acquiring DataDir/daemon.lock. Leave false whenever sharing
	// a DataDir with a persistent a2ald daemon.
	SkipLock bool
	// SkipBootstrap skips DHT bootstrap on OpenQuickSession (useful for tests or
	// direct-impression callers that manage bootstrap explicitly).
	SkipBootstrap bool
	// BootstrapTimeout bounds FastBootstrap. Defaults to 15 s when <= 0.
	BootstrapTimeout time.Duration
}

// QuickSession is a lightweight, outbound-only A2AL session built directly on host.Host.
type QuickSession struct {
	dataDir string
	cfg     config.Config
	log     *slog.Logger
	h       *host.Host
	reg     *registry.Registry
	node    a2al.Address

	lockFile *os.File

	acceptCancel context.CancelFunc
	acceptDone   chan struct{}

	bootstrapElapsed time.Duration
	bootstrapOK      bool

	closeOnce sync.Once
	closeErr  error
}

// OpenQuickSession acquires the DataDir lock (unless SkipLock), loads local
// identities read-only, starts a minimal Host with UPnP disabled and a
// punch-only Accept drain loop, and runs FastBootstrap unless SkipBootstrap.
func OpenQuickSession(ctx context.Context, opts QuickSessionOptions) (*QuickSession, error) {
	if opts.DataDir == "" {
		return nil, errors.New("quick session: DataDir is required")
	}
	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, err
	}

	var lockFile *os.File
	if !opts.SkipLock {
		lf, err := acquireDataDirLock(opts.DataDir)
		if err != nil {
			return nil, err
		}
		lockFile = lf
	}
	releaseLockOnErr := func() {
		if lockFile != nil {
			_ = lockFile.Close()
		}
	}

	cfgPath := opts.CfgPath
	if cfgPath == "" {
		cfgPath = filepath.Join(opts.DataDir, "config.toml")
	}
	nodeCfg, err := loadConfig(cfgPath, opts.DataDir)
	if err != nil {
		releaseLockOnErr()
		return nil, err
	}
	if opts.Override != nil {
		opts.Override(&nodeCfg)
	}
	if err := nodeCfg.Validate(); err != nil {
		releaseLockOnErr()
		return nil, err
	}

	log := opts.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	keyPath := filepath.Join(nodeCfg.KeyDirOrDefault(opts.DataDir), "node.key")
	ks, err := nodeks.LoadOrGenerate(keyPath)
	if err != nil {
		releaseLockOnErr()
		return nil, err
	}

	reg, err := registry.Load(filepath.Join(opts.DataDir, "agents.json"))
	if err != nil {
		releaseLockOnErr()
		return nil, err
	}

	// Reuse nodeCfg.ListenAddr with UPnP disabled and SeenPeersPath empty.
	h, err := host.New(host.Config{
		KeyStore:         ks,
		ListenAddr:       nodeCfg.ListenAddr,
		QUICListenAddr:   nodeCfg.QUICListenAddr,
		MinObservedPeers: nodeCfg.MinObservedPeers,
		FallbackHost:     nodeCfg.FallbackHost,
		DisableUPnP:      true,
		ICESignalURL:     nodeCfg.ICESignalURL,
		ICESignalURLs:    nodeCfg.ICESignalURLs,
		ICESTUNURLs:      nodeCfg.ICESTUNURLs,
		ICETURNURLs:      nodeCfg.ICETURNURLs,
		TURNServers:      toHostTURNServers(nodeCfg.TURNServers),
		InboundRelay:     host.InboundRelayMode(nodeCfg.InboundRelay),
		ICEPublishTurns:  nodeCfg.ICEPublishTurns,
		Logger:           log,
		SeenPeersPath:    "",
		LearnedPathFirst: nodeCfg.LearnedPathFirst,
	})
	if err != nil {
		releaseLockOnErr()
		return nil, err
	}

	if err := h.EnablePeerPubkeyPersistence(filepath.Join(opts.DataDir, "peer_pubkeys.json")); err != nil {
		log.Warn("quick session: peer_pubkeys load failed", "err", err)
	}
	h.SetBidirectionalStreams(true)

	// Re-register persisted delegated agents so outbound mTLS and sealed
	// envelope decryption work for every local AID.
	for _, e := range reg.List() {
		if e == nil {
			continue
		}
		if err := h.RegisterDelegatedAgent(e.AID, e.OpPriv, e.DelegationCBOR); err != nil {
			log.Warn("quick session: re-register agent", "aid", e.AID.String(), "err", err)
		}
	}

	acceptCtx, acceptCancel := context.WithCancel(context.Background())
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		// Drain h.Accept for DCUtR hole punching and close unsolicited inbound connections.
		for {
			ac, aerr := h.Accept(acceptCtx)
			if aerr != nil {
				return
			}
			_ = ac.CloseWithError(0, "quick-session")
		}
	}()

	qs := &QuickSession{
		dataDir:      opts.DataDir,
		cfg:          nodeCfg,
		log:          log,
		h:            h,
		reg:          reg,
		node:         ks.Address(),
		lockFile:     lockFile,
		acceptCancel: acceptCancel,
		acceptDone:   acceptDone,
	}

	if !opts.SkipBootstrap {
		bTimeout := opts.BootstrapTimeout
		if bTimeout <= 0 {
			bTimeout = defaultQuickBootstrapTimeout
		}
		bStart := time.Now()
		qs.bootstrapOK = qs.FastBootstrap(ctx, bTimeout)
		qs.bootstrapElapsed = time.Since(bStart)
		if ctx.Err() != nil {
			_ = qs.Close()
			return nil, ctx.Err()
		}
	}

	return qs, nil
}

// FastBootstrap joins the DHT, returning as soon as FindNode(self) completes:
//  1. peers.cache via concurrent UDP pings;
//  2. cfg.Bootstrap or DNS TXT seeds via BootstrapAddrsFast;
//  3. Signal hub proxy fallback via bootstrapViaSignal.
func (qs *QuickSession) FastBootstrap(ctx context.Context, timeout time.Duration) bool {
	if qs == nil || qs.h == nil {
		return false
	}
	if timeout <= 0 {
		timeout = defaultQuickBootstrapTimeout
	}
	bctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Step 1: Try warm peers.cache immediately without waiting for DNS TXT.
	cachePath := filepath.Join(qs.dataDir, "peers.cache")
	if lines, err := peerscache.Load(cachePath); err == nil && len(lines) > 0 {
		if addrs := resolveBootstrapAddrs(lines, qs.log); len(addrs) > 0 {
			if qs.tryFastBootstrapAddrs(bctx, addrs, "peers.cache") {
				return true
			}
		}
	}

	if bctx.Err() != nil {
		return false
	}

	// Step 2: Cache missed or empty — fall back to configured seeds or DNS TXT.
	var seedAddrs []net.Addr
	var src string
	if len(qs.cfg.Bootstrap) > 0 {
		src = "config"
		seedAddrs = filterByNodeID(bctx, qs.h, resolveBootstrapAddrs(qs.cfg.Bootstrap, qs.log), qs.cfg.BootstrapNodeIDs, qs.log)
	} else {
		src = "dns"
		if txt := lookupBootstrapTXT(dnsBootstrapName); len(txt) > 0 {
			storeDNSTXTResult(txt)
			seedAddrs = filterByNodeID(bctx, qs.h, resolveBootstrapAddrs(txt, qs.log), qs.cfg.BootstrapNodeIDs, qs.log)
		}
	}
	if len(seedAddrs) > 0 && qs.tryFastBootstrapAddrs(bctx, seedAddrs, src) {
		return true
	}

	if bctx.Err() != nil {
		return false
	}

	// Step 3: UDP completely unreachable — seed routing table via Signal hub proxy.
	hubURLs := deriveSignalURLs(&qs.cfg, qs.log)
	if len(hubURLs) > 0 {
		qs.h.SetBootstrapHubURLs(hubURLs)
		if bootstrapViaSignal(bctx, qs.h, hubURLs, qs.log) {
			return true
		}
	}
	return false
}

func (qs *QuickSession) tryFastBootstrapAddrs(ctx context.Context, addrs []net.Addr, src string) bool {
	if len(addrs) == 0 {
		return false
	}
	if err := qs.h.Node().BootstrapAddrsFast(ctx, addrs); err != nil {
		qs.log.Debug("quick session: fast bootstrap failed", "source", src, "err", err)
		return false
	}
	peers := len(qs.h.Node().BootstrapCandidateAddrs(10))
	minAgree := qs.h.Sense().MinAgreeing()
	if peers > 0 && peers < minAgree {
		qs.h.Sense().SetMinAgreeing(peers)
	}
	qs.log.Debug("quick session: fast bootstrap ok", "source", src, "peers", peers)
	return true
}

// Host returns the underlying host.Host for protocol callers.
func (qs *QuickSession) Host() *host.Host { return qs.h }

// NodeAddr returns the local node AID.
func (qs *QuickSession) NodeAddr() a2al.Address { return qs.node }

// Config returns a copy of the loaded in-memory config.
func (qs *QuickSession) Config() config.Config { return qs.cfg }

// DHTPeers returns the current number of peers in the local DHT routing table.
func (qs *QuickSession) DHTPeers() int {
	if qs == nil || qs.h == nil || qs.h.Node() == nil {
		return 0
	}
	return qs.h.Node().DebugStatsData().TotalPeers
}

// BootstrapElapsed returns the duration spent in FastBootstrap during Open.
func (qs *QuickSession) BootstrapElapsed() time.Duration {
	if qs == nil {
		return 0
	}
	return qs.bootstrapElapsed
}

// BootstrapOK reports whether FastBootstrap succeeded during OpenQuickSession.
func (qs *QuickSession) BootstrapOK() bool {
	if qs == nil {
		return false
	}
	return qs.bootstrapOK
}

// Resolve looks up the target AID's EndpointRecord on the DHT.
func (qs *QuickSession) Resolve(ctx context.Context, target a2al.Address) (*protocol.EndpointRecord, error) {
	if qs == nil || qs.h == nil {
		return nil, errors.New("quick session: closed")
	}
	return qs.h.Resolve(ctx, target)
}

// Dial resolves target on the DHT and establishes an outbound QUIC connection
// as localAgent (using direct / DCUtR punch / ICE / TURN racing).
func (qs *QuickSession) Dial(ctx context.Context, localAgent, target a2al.Address, opts host.DialOptions) (quic.Connection, bool, error) {
	if qs == nil || qs.h == nil {
		return nil, false, errors.New("quick session: closed")
	}
	if localAgent == (a2al.Address{}) {
		localAgent = qs.node
	}
	er, err := qs.h.Resolve(ctx, target)
	if err != nil {
		return nil, false, err
	}
	return qs.h.ConnectFromRecordFor(ctx, localAgent, target, er, opts)
}

// DialWithImpression races a caller-supplied EndpointRecord impression against
// a fresh DHT Resolve via Host.ConnectUserFor.
func (qs *QuickSession) DialWithImpression(ctx context.Context, localAgent, target a2al.Address, impression *protocol.EndpointRecord, opts host.DialOptions) (quic.Connection, bool, error) {
	if qs == nil || qs.h == nil {
		return nil, false, errors.New("quick session: closed")
	}
	if localAgent == (a2al.Address{}) {
		localAgent = qs.node
	}
	return qs.h.ConnectUserFor(ctx, localAgent, target, impression, opts)
}

// Close stops the accept loop, merges newly contacted peers into peers.cache,
// closes host.Host, and releases the DataDir lock last.
func (qs *QuickSession) Close() error {
	if qs == nil {
		return nil
	}
	qs.closeOnce.Do(func() {
		if qs.acceptCancel != nil {
			qs.acceptCancel()
		}
		if qs.h != nil && qs.h.Node() != nil {
			mergePeersCache(filepath.Join(qs.dataDir, "peers.cache"), qs.h, qs.log)
		}
		if qs.h != nil {
			qs.closeErr = qs.h.Close()
		}
		if qs.acceptDone != nil {
			<-qs.acceptDone
		}
		if qs.lockFile != nil {
			_ = qs.lockFile.Close()
			qs.lockFile = nil
		}
	})
	return qs.closeErr
}

// mergePeersCache prepends freshly contacted DHT peers ahead of existing
// peers.cache entries (deduped, capped at 64).
func mergePeersCache(path string, h *host.Host, log *slog.Logger) {
	addrs := h.Node().BootstrapCandidateAddrs(64)
	if len(addrs) == 0 {
		return
	}
	seen := make(map[string]struct{}, 64)
	merged := make([]string, 0, 64)
	add := func(s string) {
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		merged = append(merged, s)
	}
	for _, a := range addrs {
		add(addrToHostPort(a))
	}
	if len(merged) == 0 {
		return
	}
	if existing, err := peerscache.Load(path); err == nil {
		for _, s := range existing {
			add(s)
		}
	}
	if err := peerscache.Save(path, merged); err != nil && log != nil {
		log.Warn("quick session: peers.cache save", "err", err)
	}
}
