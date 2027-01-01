// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package mobile

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/daemon"
)

func writeIsolatedMobileConfig(t *testing.T, dir string) {
	t.Helper()
	cfg := config.Default()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.APIAddr = "127.0.0.1:0"
	cfg.SignalListenAddr = "off"
	cfg.DisableUPnP = true
	cfg.AutoPublish = false
	cfg.OpenBrowser = false
	cfg.Bootstrap = []string{"127.0.0.1:1"}
	cfg.Update.Auto = false
	if err := config.Save(filepath.Join(dir, "config.toml"), cfg); err != nil {
		t.Fatalf("config.Save: %v", err)
	}
}

func TestNotifyNetworkChanged_NoOpWhenStopped(t *testing.T) {
	// Must be safe before Start and after Stop.
	NotifyNetworkChanged()
	Stop()
	NotifyNetworkChanged()
}

func TestCancelSync_NoOpWhenIdle(t *testing.T) {
	CancelSync()
}

func TestSyncOnce_ReturnsLockedWhenForegroundRunning(t *testing.T) {
	dir := t.TempDir()
	writeIsolatedMobileConfig(t, dir)
	Stop()
	defer Stop()

	if err := Start(dir); err != nil {
		t.Fatalf("Start: %v", err)
	}
	raw, err := SyncOnce(dir, `{"timeout_ms":3000}`)
	if err != nil {
		t.Fatalf("SyncOnce: %v", err)
	}
	var res daemon.SyncResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal result: %v (raw=%s)", err, raw)
	}
	if res.OK || res.SkippedReason != "data_dir_locked" {
		t.Fatalf("unexpected result when foreground running: %+v", res)
	}
}

func TestSyncOnce_CancelSyncReleasesLockForStart(t *testing.T) {
	dir := t.TempDir()
	writeIsolatedMobileConfig(t, dir)
	Stop()
	defer Stop()

	resCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		raw, err := SyncOnce(dir, `{"timeout_ms":15000,"sync_custody":false,"check_offline_peers":false,"sync_groups":false,"sync_mailbox":false}`)
		resCh <- raw
		errCh <- err
	}()

	time.Sleep(150 * time.Millisecond)
	CancelSync()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("SyncOnce err: %v", err)
		}
		raw := <-resCh
		var res daemon.SyncResult
		if err := json.Unmarshal([]byte(raw), &res); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("SyncOnce did not exit promptly after CancelSync")
	}

	if err := Start(dir); err != nil {
		t.Fatalf("Start immediately after CancelSync failed (lock race?): %v", err)
	}
	Stop()

	// Stop() must also wait for lockFile release so an immediate SyncOnce
	// (e.g. WorkManager stopping a frozen foreground daemon) never hits data_dir_locked.
	raw, err := SyncOnce(dir, `{"timeout_ms":3000,"sync_custody":false,"check_offline_peers":false,"sync_groups":false,"sync_mailbox":false}`)
	if err != nil {
		t.Fatalf("SyncOnce immediately after Stop: %v", err)
	}
	var res daemon.SyncResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		t.Fatalf("unmarshal post-Stop result: %v", err)
	}
	if res.SkippedReason == "data_dir_locked" {
		t.Fatalf("SyncOnce immediately after Stop hit data_dir_locked: %+v", res)
	}
}
