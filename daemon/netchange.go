// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al/internal/netif"
)

const (
	// netWatchPeriod is the passive polling interval for local network fingerprint.
	netWatchPeriod = 10 * time.Second

	// netDebounceBase is the normal confirmation delay before accepting a detected change.
	netDebounceBase = 5 * time.Second
	// netDebounceFlapping is the longer confirmation delay while in flap mode.
	netDebounceFlapping = 45 * time.Second
	// netFlapWindow/netFlapThreshold define the flap detector:
	// >= threshold confirmed changes within window => flap mode.
	netFlapWindow    = 120 * time.Second
	netFlapThreshold = 3

	// nodePublishMinGap prevents overly frequent publish attempts.
	nodePublishMinGap = 30 * time.Second
	// nodePostPublishQuiet suppresses immediate re-triggers right after a publish.
	nodePostPublishQuiet = 30 * time.Second

	// netSleepWakeThreshold: if a netWatchPeriod tick arrives more than this
	// late, the process was likely suspended (sleep/hibernate).  We treat it
	// as an unconditional network-change event so endpoint records and health
	// throttles are refreshed immediately on wake.
	// 3× netWatchPeriod gives a comfortable margin over normal scheduler jitter.
	netSleepWakeThreshold = 30 * time.Second

	// netExternalCoalesce is the trailing-edge coalescing window for host-OS
	// network callbacks (e.g. Android ConnectivityManager.NetworkCallback firing
	// onLost → onAvailable → onLinkPropertiesChanged within ~1 s). Authoritative
	// OS events bypass the 10 s poll + 5 s debounce path while waiting briefly
	// for routes to settle before launching a single cascade.
	netExternalCoalesce = 1500 * time.Millisecond
)

// TriggerNetworkChange signals the daemon that the host OS reported a network
// topology change (e.g. Android ConnectivityManager.NetworkCallback or iOS
// NWPathMonitor). Multiple rapid callbacks within netExternalCoalesce are
// coalesced into one cascade inside runNetworkMonitor.
//
// OfflineSuspect semantics: unlike sleep/wake, a live hot-switch MUST NOT
// unconditionally set SetOfflineSuspect(true), because the first Observe PONG
// inside handleNetworkChangeCascade would immediately fire recoveryNotify and
// race forcePublishNodeOnce with an incomplete NATUnknown record. Mirroring
// pollNetworkFingerprint, OfflineSuspect is only set when no outbound IP route
// exists — and ONLY after netExternalCoalesce expires in runNetworkMonitor so
// transient sub-second interface handovers (e.g. 62ms wlan0 -> || -> ccmni0)
// are absorbed by the trailing-edge debounce window.
func (d *Daemon) TriggerNetworkChange() {
	if d == nil || d.netExternalTrigger == nil {
		return
	}
	select {
	case d.netExternalTrigger <- struct{}{}:
	default:
	}
}

func (d *Daemon) runNetworkMonitor(ctx context.Context) {
	t := time.NewTicker(netWatchPeriod)
	defer t.Stop()
	lastTick := time.Now()

	// Independent trailing-edge coalesce timer for TriggerNetworkChange.
	// Kept strictly separate from pollNetworkFingerprint's debounce state so
	// both trigger paths remain independently debuggable.
	var extTimer *time.Timer
	var extC <-chan time.Time
	stopExtTimer := func() {
		if extTimer == nil {
			return
		}
		if !extTimer.Stop() {
			select {
			case <-extTimer.C:
			default:
			}
		}
		extC = nil
	}
	defer stopExtTimer()

	coalesce := d.netExternalCoalesce
	if coalesce <= 0 {
		coalesce = netExternalCoalesce
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-d.netExternalTrigger:
			if extTimer == nil {
				extTimer = time.NewTimer(coalesce)
			} else {
				if !extTimer.Stop() {
					select {
					case <-extTimer.C:
					default:
					}
				}
				extTimer.Reset(coalesce)
			}
			extC = extTimer.C
		case <-extC:
			extC = nil
			v4, v6 := d.outboundIP()
			if v4 == nil && v6 == nil {
				d.markOfflineSuspect()
			}
			if d.log != nil {
				d.log.Info("external network change detected, triggering cascade")
			}
			d.resetFingerprintAndCascade(ctx)
		case now := <-t.C:
			if now.Sub(lastTick) > netSleepWakeThreshold {
				if d.log != nil {
					d.log.Info("sleep/wake detected, triggering cascade",
						"gap", now.Sub(lastTick).Truncate(time.Second))
				}
				d.onSleepWakeDetected(ctx)
			}
			lastTick = now
			d.pollNetworkFingerprint()
		}
	}
}

// onSleepWakeDetected handles a sleep/wake event inferred from a large clock
// gap between ticker ticks. It marks connectivity suspect, resets the
// fingerprint baseline, and immediately triggers a cascade.
func (d *Daemon) onSleepWakeDetected(ctx context.Context) {
	// Mark connectivity suspect immediately: QUIC connections are frozen
	// during sleep and peer health must not accumulate penalties before
	// the first successful RPC confirms the network is back.
	if d.h != nil && d.h.Node() != nil {
		d.h.Node().SetOfflineSuspect(true)
	}
	d.resetFingerprintAndCascade(ctx)
}

// resetFingerprintAndCascade clears the fingerprint baseline so the next poll
// re-evaluates the topology from scratch, then starts a cascade asynchronously.
// Shared by sleep/wake and authoritative host-OS network callbacks (neither
// counts toward poll-based flap detection).
func (d *Daemon) resetFingerprintAndCascade(ctx context.Context) {
	d.netMu.Lock()
	d.netStableFP = "" // force re-baseline on next pollNetworkFingerprint
	d.netPendingFP = ""
	d.netPendingAt = time.Time{}
	d.netMu.Unlock()
	d.startCascadeAsync(ctx)
}

func (d *Daemon) pollNetworkFingerprint() {
	now := d.now()
	fp := d.fingerprint()
	if fp == "" {
		return
	}

	// When no outbound IP route exists, peer failures are due to a local
	// outage, not remote issues. Mark suspect immediately so recordFailure
	// suppresses health penalties before the 45 s timer fires.
	// Guarded: d.h is nil in unit tests that exercise only debounce logic.
	if d.h != nil {
		v4, v6 := daemonOutboundIP()
		if v4 == nil && v6 == nil {
			d.h.Node().SetOfflineSuspect(true)
		}
	}

	d.netMu.Lock()
	d.pruneFlapTimesLocked(now)
	if d.netStableFP == "" {
		d.netStableFP = fp
		d.netPendingFP = ""
		d.netPendingAt = time.Time{}
		d.netMu.Unlock()
		return
	}
	if fp == d.netStableFP {
		d.netPendingFP = ""
		d.netPendingAt = time.Time{}
		d.netMu.Unlock()
		return
	}
	if fp != d.netPendingFP {
		d.netPendingFP = fp
		d.netPendingAt = now
		d.netMu.Unlock()
		return
	}
	debounce := netDebounceBase
	if d.inFlapModeLocked(now) {
		debounce = netDebounceFlapping
	}
	if now.Sub(d.netPendingAt) < debounce {
		d.netMu.Unlock()
		return
	}
	d.netMu.Unlock()

	// Re-sample at debounce expiry to avoid false positives on short reconnects.
	fresh := d.fingerprint()
	if fresh == "" {
		return
	}

	d.netMu.Lock()
	if fresh == d.netStableFP {
		d.netPendingFP = ""
		d.netPendingAt = time.Time{}
		d.netMu.Unlock()
		return
	}
	if fresh != d.netPendingFP {
		d.netPendingFP = fresh
		d.netPendingAt = now
		d.netMu.Unlock()
		return
	}
	d.netStableFP = fresh
	d.netPendingFP = ""
	d.netPendingAt = time.Time{}
	d.netChangeTimes = append(d.netChangeTimes, now)
	d.pruneFlapTimesLocked(now)
	d.netMu.Unlock()
	select {
	case d.netChangeNotify <- struct{}{}:
	default:
	}
}

func (d *Daemon) pruneFlapTimesLocked(now time.Time) {
	if len(d.netChangeTimes) == 0 {
		return
	}
	cutoff := now.Add(-netFlapWindow)
	i := 0
	for ; i < len(d.netChangeTimes); i++ {
		if d.netChangeTimes[i].After(cutoff) {
			break
		}
	}
	if i > 0 {
		copy(d.netChangeTimes, d.netChangeTimes[i:])
		d.netChangeTimes = d.netChangeTimes[:len(d.netChangeTimes)-i]
	}
}

func (d *Daemon) currentNetworkFingerprint() string {
	return computeNetworkFingerprint(netif.Interfaces, netif.InterfaceAddrs, daemonOutboundIP)
}

func computeNetworkFingerprint(
	listIfaces func() ([]net.Interface, error),
	listAddrs func(*net.Interface) ([]net.Addr, error),
	outboundFn func() (net.IP, net.IP),
) string {
	ifaces, ifaceErr := listIfaces()

	var b strings.Builder
	if ifaceErr == nil {
		sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
		for _, itf := range ifaces {
			// Track active non-loopback interfaces only.
			if itf.Flags&net.FlagLoopback != 0 {
				continue
			}
			if itf.Flags&net.FlagUp == 0 {
				continue
			}
			b.WriteString(itf.Name)
			b.WriteByte('|')
			b.WriteString(itf.HardwareAddr.String())
			b.WriteByte('|')
			addrs, err := listAddrs(&itf)
			if err == nil {
				ss := make([]string, 0, len(addrs))
				for _, a := range addrs {
					ss = append(ss, a.String())
				}
				sort.Strings(ss)
				for _, s := range ss {
					b.WriteString(s)
					b.WriteByte(',')
				}
			}
			b.WriteByte(';')
		}
	}
	// Include both outbound IPs in fingerprint so v6 topology changes are detected.
	// v4 key kept as "out=" for backward compatibility; v6 appended as "out6=".
	// Even when interface enumeration fails (e.g. restricted sandbox), continue
	// hashing outbound IPs instead of returning "" so passive change detection
	// still functions; only return "" when neither source produced anything.
	v4out, v6out := outboundFn()
	if ifaceErr != nil && v4out == nil && v6out == nil {
		return ""
	}
	if v4out != nil {
		b.WriteString("out=")
		b.WriteString(v4out.String())
	}
	if v6out != nil {
		b.WriteString("out6=")
		b.WriteString(v6out.String())
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// daemonOutboundIP returns the preferred IPv4 and IPv6 outbound addresses.
// Neither probe sends actual packets; we connect a UDP socket to a public
// address and read the local address the OS selected.
// Returns nil fields when the respective address family is unavailable.
func daemonOutboundIP() (v4, v6 net.IP) {
	if conn, err := net.Dial("udp4", "8.8.8.8:80"); err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			v4 = ua.IP
		}
	}
	if conn, err := net.Dial("udp6", "[2001:4860:4860::8888]:80"); err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			ip := ua.IP
			// Discard link-local and loopback; only GUA/ULA signals topology.
			if !ip.IsLinkLocalUnicast() && !ip.IsLoopback() {
				v6 = ip
			}
		}
	}
	return
}

func (d *Daemon) inFlapModeLocked(now time.Time) bool {
	d.pruneFlapTimesLocked(now)
	return len(d.netChangeTimes) >= netFlapThreshold
}

func (d *Daemon) shouldDeferNodePublishLocked(now time.Time) (bool, string) {
	if d.inFlapModeLocked(now) {
		d.deferredEndpointEval = true
		return true, "flapping"
	}
	if now.Before(d.nodePublishQuietTill) {
		d.deferredEndpointEval = true
		return true, "post_publish_quiet"
	}
	if !d.nodeLastPublish.IsZero() && now.Sub(d.nodeLastPublish) < nodePublishMinGap {
		d.deferredEndpointEval = true
		return true, "min_publish_gap"
	}
	return false, ""
}

func (d *Daemon) now() time.Time {
	if d.testNowFn != nil {
		return d.testNowFn()
	}
	return time.Now()
}

func (d *Daemon) fingerprint() string {
	if d.netFingerprintFn != nil {
		return d.netFingerprintFn()
	}
	return d.currentNetworkFingerprint()
}

func (d *Daemon) outboundIP() (net.IP, net.IP) {
	if d.netOutboundIPFn != nil {
		return d.netOutboundIPFn()
	}
	return daemonOutboundIP()
}

func (d *Daemon) markOfflineSuspect() {
	if d.testSetOfflineSuspectFn != nil {
		d.testSetOfflineSuspectFn(true)
		return
	}
	if d.h != nil && d.h.Node() != nil {
		d.h.Node().SetOfflineSuspect(true)
	}
}

func (d *Daemon) tryConsumeNetChangeEvent() bool {
	select {
	case <-d.netChangeNotify:
		return true
	default:
		return false
	}
}

func (d *Daemon) handleNetworkChangeCascade(ctx context.Context) {
	start := d.now()

	// ① Network topology changed: all ICE-negotiated Mode B QUIC paths are
	//   bound to the old interface/NAT mapping and must be treated as invalid.
	//   EvictAll makes HasConn=false immediately so subsequent RPCs fall back
	//   to UDP or trigger re-punch without waiting for a timeout to expose it.
	//   Also clear failure-backoff records in the Mode A connPool (without
	//   touching any cached connections) so unreachable peers can be
	//   retried immediately on the new network.
	d.h.DHTpunchPool().EvictAll()
	d.connPool.ClearBackoffs()
	if d.peerObs != nil {
		d.peerObs.clearBackoffs()
	}

	// ② Bootstrap recovery in background — must not consume the cascade budget.
	go func() {
		rbCtx, rbCancel := context.WithTimeout(ctx, 90*time.Second)
		defer rbCancel()
		d.maybeRebootstrap(rbCtx)
	}()

	// ③ Invalidate stale ext-IP and reach-hint caches, and probe live /signal
	//   WebSocket sessions in parallel with Observe/NATProbe so half-open TCP
	//   sockets reconnect before forcePublishNodeOnce runs.
	d.h.InvalidateNetworkCaches()
	d.triggerICESignalPing()

	// ④ Observe and NAT probe concurrently — no dependency between them.
	var observed int
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		obsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		observed = d.h.ObserveFromRouting(obsCtx, 8)
	}()
	go func() {
		defer wg.Done()
		probeCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		d.h.RunNATProbe(probeCtx)
	}()
	wg.Wait()

	// ⑤ Force-publish unconditionally: the cached endpoint fingerprint may be
	//   stale after a network change, and Signal hubs need time to reconnect.
	//   forcePublishNodeOnce relaxes peer health throttles and gates on Signal
	//   readiness so the published record includes live hub URLs. When it
	//   succeeds — or when node auto_publish is disabled (matching recoveryNotify) —
	//   also push fresh records for active delegated agents, wake queued 1:1
	//   chat deliveries, and pull from bound Offline Post custodians.
	if d.forcePublishNodeOnce(ctx) || !d.cfg.AutoPublish {
		d.republishRegisteredAgents(ctx)
		d.wakeUnsentChats()
		d.syncAllActiveCustodians()
	}

	// ⑥ Our endpoints moved, so pushes aimed at us during the outage went
	//   nowhere. Re-align every live AID's groups rather than waiting for the
	//   15-minute sweep.
	d.alignAliveAIDs(ctx)

	d.log.Info("network change handled",
		"observed_peers", observed,
		"elapsed", d.now().Sub(start).Truncate(time.Millisecond),
	)
}

func (d *Daemon) handleGuardTick(ctx context.Context) {
	now := d.now()
	d.netMu.Lock()
	// Suppress deferred republish while flapping or inside the quiet window:
	// flap mode means another cascade is likely incoming; quiet window means
	// a publish just completed.  Also skip if we are about to start a cascade
	// (the cascade itself calls maybeRepublishNodeOnEndpointChange, so a
	// concurrent direct republish here would race on nodePublishSeq).
	hasEvent := len(d.netChangeNotify) > 0
	needEval := d.deferredEndpointEval &&
		!d.inFlapModeLocked(now) &&
		now.After(d.nodePublishQuietTill) &&
		!hasEvent &&
		!d.netCascadeRunning
	d.netMu.Unlock()
	if needEval {
		if d.testGuardRepublishFn != nil {
			d.testGuardRepublishFn(ctx)
		} else {
			go func() {
				wctx, cancel := context.WithTimeout(ctx, 100*time.Second)
				d.maybeRepublishNodeOnEndpointChange(wctx)
				cancel()
			}()
		}
	}
	if d.tryConsumeNetChangeEvent() {
		d.startCascadeAsync(ctx)
	}
}

func (d *Daemon) startCascadeAsync(ctx context.Context) {
	d.netMu.Lock()
	if d.netCascadeRunning {
		d.netMu.Unlock()
		return
	}
	d.netCascadeRunning = true
	d.netMu.Unlock()
	go func() {
		defer func() {
			d.netMu.Lock()
			d.netCascadeRunning = false
			d.netMu.Unlock()
		}()
		if d.testGuardCascadeFn != nil {
			d.testGuardCascadeFn(ctx)
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 120*time.Second)
		d.handleNetworkChangeCascade(cctx)
		cancel()
	}()
}
