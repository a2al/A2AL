// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/internal/peerscache"
)

func quietTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestDaemonRun_PortConflictFailsFastAndReleasesLockAndPreservesPeersCache(t *testing.T) {
	dataDir := t.TempDir()

	// Seed a healthy peers.cache; an early EADDRINUSE exit must not wipe it.
	cachePath := filepath.Join(dataDir, "peers.cache")
	seedPeers := []string{"127.0.0.1:4121", "10.0.0.2:4121"}
	if err := peerscache.Save(cachePath, seedPeers); err != nil {
		t.Fatalf("seed peers.cache: %v", err)
	}

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	defer blocker.Close()

	d, err := New(Config{
		DataDir: dataDir,
		Log:     quietTestLogger(),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = blocker.Addr().String()
			c.AutoPublish = false
			c.DisableUPnP = true
			c.Bootstrap = nil
			c.Update.Auto = false
		},
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- d.Run(ctx, false)
	}()

	select {
	case runErr := <-done:
		if runErr == nil {
			t.Fatalf("expected error on occupied API port %s, got nil", blocker.Addr())
		}
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("Daemon.Run hung on occupied API port instead of failing fast")
	}

	// Exclusive data-dir lock must be released on failure.
	lf, err := acquireDataDirLock(dataDir)
	if err != nil {
		t.Fatalf("expected data-dir lock released after listen failure, got: %v", err)
	}
	_ = lf.Close()

	// Existing healthy peers.cache must not be overwritten with an empty list.
	gotPeers, err := peerscache.Load(cachePath)
	if err != nil {
		t.Fatalf("load peers.cache: %v", err)
	}
	if len(gotPeers) != len(seedPeers) {
		t.Fatalf("peers.cache wiped on early listen failure: got %v, want %v", gotPeers, seedPeers)
	}
}

func TestDaemonRun_ListenerClosedMidRunExitsCleanlyAndCancelsSSE(t *testing.T) {
	dataDir := t.TempDir()
	d, err := New(Config{
		DataDir: dataDir,
		Log:     quietTestLogger(),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.AutoPublish = false
			c.DisableUPnP = true
			c.Bootstrap = nil
			c.Update.Auto = false
		},
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}

	var (
		lnMu       sync.Mutex
		capturedLn net.Listener
	)
	d.apiListenHook = func(network, address string) (net.Listener, error) {
		ln, lerr := net.Listen(network, address)
		if lerr == nil {
			lnMu.Lock()
			capturedLn = ln
			lnMu.Unlock()
		}
		return ln, lerr
	}

	// Parent ctx stays alive to simulate mobile.Start where caller has not cancelled.
	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	runDone := make(chan error, 1)
	go func() {
		runDone <- d.Run(parentCtx, false)
	}()

	// Wait until listener is bound and /health responds 200.
	var boundAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		addr := d.APIAddr()
		if addr != "" && !strings.HasSuffix(addr, ":0") {
			resp, gerr := http.Get("http://" + addr + "/health")
			if gerr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					boundAddr = addr
					break
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if boundAddr == "" {
		parentCancel()
		t.Fatalf("daemon HTTP server did not become healthy in time (APIAddr=%q)", d.APIAddr())
	}

	// Runtime APIAddr() must reflect the bound port while GET /config preserves
	// the declared "127.0.0.1:0" without leaking runtime observations into config.
	cfgResp, err := http.Get("http://" + boundAddr + "/config")
	if err != nil {
		t.Fatalf("GET /config: %v", err)
	}
	var cfgPayload struct {
		APIAddr string `json:"api_addr"`
		KeyDir  string `json:"key_dir"`
	}
	if err := json.NewDecoder(cfgResp.Body).Decode(&cfgPayload); err != nil {
		_ = cfgResp.Body.Close()
		t.Fatalf("decode /config: %v", err)
	}
	_ = cfgResp.Body.Close()
	if cfgPayload.APIAddr != "127.0.0.1:0" {
		t.Fatalf("declared api_addr mutated by runtime bind: got %q, want %q", cfgPayload.APIAddr, "127.0.0.1:0")
	}
	if cfgPayload.KeyDir != "" {
		t.Fatalf("default key_dir unexpectedly populated in /config: got %q, want empty", cfgPayload.KeyDir)
	}

	// Open an active SSE stream so subMgr has an active subscription and http.Server
	// has a long-lived request; BaseContext(runCtx) must unblock Shutdown promptly.
	sseResp, err := http.Get("http://" + boundAddr + "/agents/" + d.nodeAddr.String() + "/events")
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	sseClosed := make(chan struct{})
	go func() {
		defer close(sseClosed)
		_, _ = io.Copy(io.Discard, sseResp.Body)
		_ = sseResp.Body.Close()
	}()

	// Simulate OS/iOS reclaiming the listening socket mid-run.
	lnMu.Lock()
	ln := capturedLn
	lnMu.Unlock()
	if ln == nil {
		t.Fatalf("apiListenHook did not capture listener")
	}
	_ = ln.Close()

	select {
	case runErr := <-runDone:
		if runErr == nil {
			t.Fatalf("expected non-nil error when HTTP listener died mid-run, got nil")
		}
	case <-time.After(4 * time.Second):
		parentCancel()
		t.Fatalf("Daemon.Run remained zombie-alive after HTTP listener died")
	}

	if parentCtx.Err() != nil {
		t.Fatalf("Daemon.Run must not cancel caller parentCtx, got %v", parentCtx.Err())
	}

	select {
	case <-sseClosed:
	case <-time.After(2 * time.Second):
		t.Fatalf("SSE handler did not exit promptly after HTTP listener death")
	}

	// Exclusive data-dir lock must be released so caller can restart cleanly.
	lf, err := acquireDataDirLock(dataDir)
	if err != nil {
		t.Fatalf("expected data-dir lock released after listener death, got: %v", err)
	}
	_ = lf.Close()
}

func TestDaemonNew_DefaultKeyDirSavedEmptyAndPortableAcrossDataDirMove(t *testing.T) {
	dir1 := t.TempDir()
	d1, err := New(Config{
		DataDir: dir1,
		Log:     quietTestLogger(),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.AutoPublish = false
			c.DisableUPnP = true
			c.Bootstrap = nil
			c.Update.Auto = false
		},
	})
	if err != nil {
		t.Fatalf("daemon.New(dir1): %v", err)
	}
	aid1 := d1.nodeAddr
	// Close daemon 1 cleanly via short Run+cancel so lock/host are released.
	ctx1, cancel1 := context.WithCancel(context.Background())
	cancel1()
	_ = d1.Run(ctx1, true)

	// Persisted config.toml must keep key_dir empty rather than hardcoding dir1/keys.
	cfgPath1 := filepath.Join(dir1, "config.toml")
	loaded, err := config.LoadFile(cfgPath1)
	if err != nil {
		t.Fatalf("LoadFile(dir1/config.toml): %v", err)
	}
	if loaded.KeyDir != "" {
		t.Fatalf("default config.toml hardcoded key_dir=%q; want empty for portable DataDir", loaded.KeyDir)
	}
	if _, err := os.Stat(filepath.Join(dir1, "keys", "node.key")); err != nil {
		t.Fatalf("expected node.key under <dir1>/keys: %v", err)
	}

	// Simulate iOS container UUID rotation or desktop data-dir migration: move
	// config.toml and keys/ into a brand-new dir2 and remove dir1.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "keys"), 0o700); err != nil {
		t.Fatalf("mkdir dir2/keys: %v", err)
	}
	for _, rel := range []string{"config.toml", filepath.Join("keys", "node.key")} {
		b, rerr := os.ReadFile(filepath.Join(dir1, rel))
		if rerr != nil {
			t.Fatalf("read %s: %v", rel, rerr)
		}
		if werr := os.WriteFile(filepath.Join(dir2, rel), b, 0o600); werr != nil {
			t.Fatalf("write %s: %v", rel, werr)
		}
	}
	if err := os.RemoveAll(dir1); err != nil {
		t.Fatalf("remove dir1: %v", err)
	}

	d2, err := New(Config{
		DataDir: dir2,
		Log:     quietTestLogger(),
		Override: func(c *config.Config) {
			c.ListenAddr = "127.0.0.1:0"
			c.APIAddr = "127.0.0.1:0"
			c.AutoPublish = false
			c.DisableUPnP = true
			c.Bootstrap = nil
			c.Update.Auto = false
		},
	})
	if err != nil {
		t.Fatalf("daemon.New(dir2 after move): %v", err)
	}
	defer func() {
		ctx2, cancel2 := context.WithCancel(context.Background())
		cancel2()
		_ = d2.Run(ctx2, true)
	}()
	if d2.nodeAddr != aid1 {
		t.Fatalf("migrated daemon loaded different node AID: got %s, want %s", d2.nodeAddr, aid1)
	}
}

func TestDaemonNew_ExplicitCustomKeyDirPreserved(t *testing.T) {
	dataDir := t.TempDir()
	customKeys := filepath.Join(t.TempDir(), "custom-keys")

	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.APIAddr = "127.0.0.1:0"
	cfg.KeyDir = customKeys
	cfg.AutoPublish = false
	cfg.DisableUPnP = true
	cfg.Update.Auto = false
	cfgPath := filepath.Join(dataDir, "config.toml")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("save custom config: %v", err)
	}

	d, err := New(Config{
		DataDir: dataDir,
		Log:     quietTestLogger(),
	})
	if err != nil {
		t.Fatalf("daemon.New(custom key_dir): %v", err)
	}
	defer func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = d.Run(ctx, true)
	}()

	if _, err := os.Stat(filepath.Join(customKeys, "node.key")); err != nil {
		t.Fatalf("expected node.key in explicit custom key_dir %s: %v", customKeys, err)
	}
	reloaded, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("reload config.toml: %v", err)
	}
	if reloaded.KeyDir != customKeys {
		t.Fatalf("explicit key_dir was modified: got %q, want %q", reloaded.KeyDir, customKeys)
	}
}

func TestSubscriptionManager_CloseStopsTimersAndPreventsRearm(t *testing.T) {
	var polls atomic.Int32
	mgr := newSubscriptionManager(func(a2al.Address) {
		polls.Add(1)
	})
	aid := a2al.Address{1, 2, 3}
	mgr.Acquire(aid)

	// Wait briefly for initial immediate poll goroutine.
	deadline := time.Now().Add(time.Second)
	for polls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	mgr.Close()
	before := polls.Load()

	// Post-Close calls must be no-ops and never re-arm timers or fire pollFn.
	mgr.Acquire(aid)
	mgr.NotifyActivity(aid)
	mgr.scheduleNext(aid)
	time.Sleep(30 * time.Millisecond)

	mgr.mu.Lock()
	remaining := len(mgr.byAID)
	mgr.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 subscriptions after Close, got %d", remaining)
	}
	if polls.Load() != before {
		t.Fatalf("expected no polls after Close: before=%d after=%d", before, polls.Load())
	}
}
