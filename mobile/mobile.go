// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

// Package mobile exposes the a2ald daemon to Android and iOS via gomobile bind.
//
// Usage from a native shell App:
//
//	err := mobile.Start(dataDir)   // call once on app launch
//	url := mobile.WebUIAddr()      // load in WKWebView / WebView
//	mobile.Stop()                  // call on app terminate
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al/daemon"
)

const (
	stopWaitTimeout       = 5 * time.Second
	cancelSyncWaitTimeout = 5 * time.Second
)

var (
	mu         sync.Mutex
	active     *daemon.Daemon
	cancelFn   context.CancelFunc
	runDone    chan struct{}
	apiAddr    string
	syncCancel context.CancelFunc
	syncDone   chan struct{}
)

// Start launches the a2ald daemon in the background.
// dataDir is the app-specific writable directory (e.g. from Context.getFilesDir() on Android,
// or NSDocumentDirectory on iOS).
// Returns an error if already running or if initialisation fails.
func Start(dataDir string) error {
	mu.Lock()
	defer mu.Unlock()
	if cancelFn != nil {
		return errors.New("a2al: daemon already running; call Stop first")
	}
	d, err := daemon.New(daemon.Config{DataDir: dataDir})
	if err != nil {
		return err
	}
	active = d
	apiAddr = d.APIAddr()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	cancelFn = cancel
	runDone = done
	go func() {
		defer close(done)
		_ = d.Run(ctx, false)
		mu.Lock()
		if active == d {
			active = nil
			cancelFn = nil
			runDone = nil
			apiAddr = ""
		}
		mu.Unlock()
	}()
	return nil
}

// Stop shuts down the daemon gracefully.
// It is safe to call Stop even if the daemon is not running.
func Stop() {
	mu.Lock()
	cancel := cancelFn
	done := runDone
	cancelFn = nil
	runDone = nil
	active = nil
	apiAddr = ""
	mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(stopWaitTimeout):
		}
	}
}

// NotifyNetworkChanged notifies the running daemon that the mobile OS reported
// a network change (e.g. Android ConnectivityManager.NetworkCallback or iOS
// NWPathMonitor). Safe to call before Start or after Stop (no-op).
func NotifyNetworkChanged() {
	mu.Lock()
	d := active
	mu.Unlock()
	if d != nil {
		d.TriggerNetworkChange()
	}
}

// WebUIAddr returns the full URL of the REST API / Web UI
// (e.g. "http://127.0.0.1:2121"). Load this in a WebView after Start returns.
func WebUIAddr() string {
	mu.Lock()
	defer mu.Unlock()
	if apiAddr == "" {
		return ""
	}
	return "http://" + apiAddr
}

// IsRunning reports whether the daemon is currently active.
func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return cancelFn != nil
}

// SyncOnce runs a short-lived, outbound-only synchronization pass against
// dataDir without starting the persistent daemon, HTTP server, or any DHT
// endpoint publishing. optsJSON is an optional JSON object matching
// daemon.SyncOptions; empty string uses defaults.
//
// Returns a JSON-encoded daemon.SyncResult. When the foreground daemon is
// already running in this process or holds the DataDir lock, SyncOnce returns
// quickly with {"ok":false,"skipped_reason":"data_dir_locked"} and a nil error.
func SyncOnce(dataDir, optsJSON string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("a2al: dataDir is required")
	}

	var opts daemon.SyncOptions
	if trimmed := strings.TrimSpace(optsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &opts); err != nil {
			return "", err
		}
	}
	opts.DataDir = dataDir

	mu.Lock()
	if cancelFn != nil {
		mu.Unlock()
		b, _ := json.Marshal(daemon.SyncResult{OK: false, SkippedReason: "data_dir_locked"})
		return string(b), nil
	}
	if syncCancel != nil {
		mu.Unlock()
		b, _ := json.Marshal(daemon.SyncResult{OK: false, SkippedReason: "sync_in_progress"})
		return string(b), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	syncCancel = cancel
	syncDone = done
	mu.Unlock()

	defer func() {
		cancel()
		mu.Lock()
		if syncDone == done {
			syncCancel = nil
			syncDone = nil
		}
		mu.Unlock()
		close(done)
	}()

	res, err := daemon.SyncOnce(ctx, opts)
	if err != nil {
		return "", err
	}
	b, merr := json.Marshal(res)
	if merr != nil {
		return "", merr
	}
	return string(b), nil
}

// CancelSync cancels an in-flight SyncOnce pass and waits briefly (up to 5 s)
// for it to flush stores and release the DataDir lock so a subsequent Start
// does not race on daemon.lock. Safe to call when no sync is running (no-op).
func CancelSync() {
	mu.Lock()
	cancel := syncCancel
	done := syncDone
	mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(cancelSyncWaitTimeout):
		}
	}
}
