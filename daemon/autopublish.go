// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	mrand "math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/dht"
	"github.com/a2al/a2al/internal/registry"
	"github.com/a2al/a2al/protocol"
)

const (
	endpointRecordTTL     = uint32(3600)
	republishPeriod       = time.Duration(endpointRecordTTL/2) * time.Second // 30m
	endpointWatchPeriod   = 60 * time.Second
	heartbeatTTL          = time.Duration(endpointRecordTTL) * time.Second
	guardTickPeriod       = 5 * time.Second
	anchorKeepalivePeriod = 20 * time.Second // keep NAT bindings alive; feeds observed-addr back to natsense

	// signalReadyTimeout is how long forcePublishNodeOnce waits for at least
	// one Signal hub to connect before publishing without Signal URLs.
	// Normal hub registration completes well within this window; the timeout
	// is a safety valve for slow or unreachable hubs.
	signalReadyTimeout = 15 * time.Second

	// healthRelaxCap is the maximum remaining backoff applied to all peers
	// during RelaxHealthThrottle. Peers with longer pending backoffs are
	// brought forward to now+cap so probes resume quickly after recovery.
	// 30 s matches two probe-tick intervals (2×15 s), giving the replication
	// loop a short but fair retry window without flooding the network.
	healthRelaxCap = 30 * time.Second
)

type nodePublishDisk struct {
	Seq uint64 `json:"seq"`
}

func (d *Daemon) nodePublishPath() string {
	return filepath.Join(d.dataDir, "node_publish.json")
}

func (d *Daemon) loadNodePublishState() (uint64, error) {
	b, err := os.ReadFile(d.nodePublishPath())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var st nodePublishDisk
	if err := json.Unmarshal(b, &st); err != nil {
		return 0, err
	}
	return st.Seq, nil
}

// saveNodePublishState persists seq atomically to node_publish.json.
// Callers must hold d.nodePublishRunMu so concurrent publishes cannot
// overwrite the file with a smaller seq out of order.
func (d *Daemon) saveNodePublishState(seq uint64) error {
	if d.dataDir == "" {
		return nil
	}
	b, err := json.MarshalIndent(nodePublishDisk{Seq: seq}, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.nodePublishPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.nodePublishPath())
}

func (d *Daemon) agentPubLock(aid a2al.Address) *sync.Mutex {
	actual, _ := d.agentPubLocks.LoadOrStore(aid, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

func (d *Daemon) buildEndpointPayload(ctx context.Context) (protocol.EndpointPayload, error) {
	if d.testBuildEndpointPayload != nil {
		return d.testBuildEndpointPayload(ctx)
	}
	return d.h.BuildEndpointPayload(ctx)
}

func (d *Daemon) publishEndpointBuilt(ctx context.Context, ep protocol.EndpointPayload, seq uint64, ttl uint32) error {
	if d.testPublishEndpointBuilt != nil {
		return d.testPublishEndpointBuilt(ctx, ep, seq, ttl)
	}
	return d.h.PublishEndpointBuilt(ctx, ep, seq, ttl)
}

func endpointPayloadFingerprint(ep protocol.EndpointPayload) string {
	var b strings.Builder
	endpoints := slices.Sorted(slices.Values(ep.Endpoints))
	for _, x := range endpoints {
		b.WriteString(x)
		b.WriteByte('|')
	}
	b.WriteString(ep.Signal)
	b.WriteByte('|')
	signals := slices.Sorted(slices.Values(ep.Signals))
	for _, u := range signals {
		b.WriteString(u)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	for _, t := range ep.Turns {
		b.WriteString(t)
		b.WriteByte(',')
	}
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(int(ep.NatType)))
	return b.String()
}

func (d *Daemon) agentAliveForRepublish(e *registry.Entry) bool {
	d.heartbeatMu.Lock()
	t, hbOK := d.heartbeatAt[e.AID]
	d.heartbeatMu.Unlock()
	if hbOK {
		if t.IsZero() {
			// Zero sentinel: forcibly marked inactive (e.g. stale record detected).
			return false
		}
		if time.Since(t) < heartbeatTTL {
			return true
		}
	}
	// A registered agent pinned as this daemon's active custody host_aid is
	// served directly by a2ald and needs no service_tcp or external heartbeat
	// to stay published (stale-record zero sentinel above still halts it on migration).
	if d.isActiveCustodyHostAID(e.AID) {
		return true
	}
	// No service_tcp means the agent manages its own public reachability (e.g. public URL).
	// In that case heartbeat is the only liveness signal — TCP probe is not applicable.
	if e.ServiceTCP == "" {
		return false
	}
	return probeTCP(e.ServiceTCP, 2*time.Second)
}

func (d *Daemon) recordAgentPublishTime(aid a2al.Address) {
	d.publishMetaMu.Lock()
	if d.agentLastPublish == nil {
		d.agentLastPublish = make(map[a2al.Address]time.Time)
	}
	d.agentLastPublish[aid] = time.Now()
	d.publishMetaMu.Unlock()
}

func (d *Daemon) recordNodePublishTime() {
	now := d.now()
	d.publishMetaMu.Lock()
	d.nodeLastPublish = now
	d.publishMetaMu.Unlock()
	d.netMu.Lock()
	d.nodePublishQuietTill = now.Add(nodePostPublishQuiet)
	d.netMu.Unlock()
}

// publishNodeOnceWithFloor serializes node endpoint publishing behind
// d.nodePublishRunMu so concurrent callers never mint the same seq or write
// node_publish.json out of order. Payloads are built inside the critical
// section so every published record reflects the latest local network state.
//
// When minFloor > 0 (network seq recovery), nextSeq = max(nodePublishSeq, minFloor) + 1.
// When skipIfUnchanged is true (periodic/guard endpoint-change watch), if a
// preceding publish already pushed an identical fingerprint, the redundant
// publish is skipped and (0, nil) is returned.
func (d *Daemon) publishNodeOnceWithFloor(ctx context.Context, minFloor uint64, skipIfUnchanged bool) (uint64, error) {
	d.nodePublishRunMu.Lock()
	defer d.nodePublishRunMu.Unlock()

	if err := ctx.Err(); err != nil {
		return 0, err
	}

	// Build payload inside the critical section so we always publish the latest
	// network state and never replay a stale pre-lock snapshot.
	ep, err := d.buildEndpointPayload(ctx)
	if err != nil {
		return 0, err
	}
	fp := endpointPayloadFingerprint(ep)
	if skipIfUnchanged {
		d.publishMetaMu.Lock()
		prev := d.lastEndpointsFP
		d.publishMetaMu.Unlock()
		if prev != "" && fp == prev {
			return 0, nil
		}
	}

	d.nodePublishMu.Lock()
	base := d.nodePublishSeq
	if minFloor > base {
		base = minFloor
	}
	nextSeq := base + 1
	d.nodePublishMu.Unlock()

	if err := d.publishEndpointBuilt(ctx, ep, nextSeq, endpointRecordTTL); err != nil {
		return 0, err
	}

	d.publishMetaMu.Lock()
	d.lastEndpointsFP = fp
	d.publishMetaMu.Unlock()

	d.nodePublishMu.Lock()
	d.nodePublishSeq = nextSeq
	d.nodePublishMu.Unlock()

	if err := d.saveNodePublishState(nextSeq); err != nil && d.log != nil {
		d.log.Warn("node publish state save", "err", err)
	}

	d.recordNodePublishTime()
	if d.log != nil {
		d.log.Info("node endpoint published to DHT", "seq", nextSeq)
	}
	return nextSeq, nil
}

func (d *Daemon) publishNodeOnce(ctx context.Context) error {
	_, err := d.publishNodeOnceWithFloor(ctx, 0, false)
	return err
}

func (d *Daemon) maybeRepublishNodeOnEndpointChange(ctx context.Context) {
	if !d.cfg.AutoPublish {
		d.netMu.Lock()
		d.deferredEndpointEval = false
		d.netMu.Unlock()
		return
	}
	// While a network-change cascade is running, it owns endpoint refresh and
	// forcePublishNodeOnce; skip redundant 45 s probing and direct publishing.
	d.netMu.Lock()
	cascadeRunning := d.netCascadeRunning
	d.netMu.Unlock()
	if cascadeRunning {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	ep, err := d.buildEndpointPayload(pctx)
	cancel()
	if err != nil {
		d.netMu.Lock()
		d.deferredEndpointEval = false
		d.netMu.Unlock()
		return
	}
	fp := endpointPayloadFingerprint(ep)

	d.publishMetaMu.Lock()
	prev := d.lastEndpointsFP
	d.publishMetaMu.Unlock()

	if prev == "" || fp == prev {
		d.netMu.Lock()
		d.deferredEndpointEval = false
		d.netMu.Unlock()
		return
	}

	d.netMu.Lock()
	if deferNow, reason := d.shouldDeferNodePublishLocked(d.now()); deferNow {
		d.netMu.Unlock()
		if d.log != nil {
			d.log.Debug("node republish deferred", "reason", reason)
		}
		return
	}
	d.netMu.Unlock()

	// Endpoint (IP/port) changed: republish node record. Re-checks fingerprint
	// under nodePublishRunMu (skipIfUnchanged=true) so if a concurrent publish
	// already pushed the latest state, we skip without redundant DHT traffic.
	pubCtx, pubCancel := context.WithTimeout(ctx, 90*time.Second)
	seq, err := d.publishNodeOnceWithFloor(pubCtx, 0, true)
	pubCancel()
	if err != nil {
		if d.log != nil {
			d.log.Debug("node republish on endpoint change", "err", err)
		}
		d.netMu.Lock()
		d.deferredEndpointEval = true
		d.netMu.Unlock()
		return
	}
	d.netMu.Lock()
	d.deferredEndpointEval = false
	d.netMu.Unlock()
	if seq == 0 {
		// Another publish already pushed this exact latest state.
		return
	}

	// Also push updated endpoint to all registered agents so their records
	// reflect the new address without waiting for the next periodic tick.
	d.republishRegisteredAgents(ctx)
}

// republishRegisteredAgents pushes fresh endpoint records for all registered
// agents that are still alive (fresh heartbeat or reachable service_tcp).
func (d *Daemon) republishRegisteredAgents(ctx context.Context) {
	if d.reg == nil {
		return
	}
	d.regMu.RLock()
	agents := d.reg.List()
	d.regMu.RUnlock()
	for _, e := range agents {
		d.tryRepublishAgent(ctx, e.AID)
		d.tryInitialPublishCustodyHost(ctx, e.AID)
	}
}

// forcePublishNodeOnce publishes the node identity unconditionally, bypassing
// the endpoint-fingerprint gate used by maybeRepublishNodeOnEndpointChange.
// Used after confirmed network changes where the published record must be
// refreshed regardless of whether the local endpoint appears to have changed.
//
// Before publishing it relaxes per-peer health throttles so recovery probes
// can reach throttled peers within healthRelaxCap.  For NAT nodes
// it also waits up to signalReadyTimeout for a Signal hub to connect, so the
// published record includes live Signal URLs.  If no hub connects in time the
// publish proceeds and pendingSignalRepublish is set; flush() will republish
// once a hub comes online.
func (d *Daemon) forcePublishNodeOnce(ctx context.Context) bool {
	if !d.cfg.AutoPublish {
		d.netMu.Lock()
		d.deferredEndpointEval = false
		d.netMu.Unlock()
		return false
	}

	// Prevent concurrent force-publish calls from racing on nodePublishSeq.
	// If a force publish is already in flight, the record will be fresh by the
	// time it finishes; no need for a second one to immediately follow.
	if !d.forcePublishMu.TryLock() {
		return false
	}
	defer d.forcePublishMu.Unlock()

	// During rapid network flapping, suppress the publish: a cascade will
	// fire once the topology stabilises, at which point we publish with the
	// correct stable address.
	d.netMu.Lock()
	if d.inFlapModeLocked(d.now()) {
		d.deferredEndpointEval = true
		d.netMu.Unlock()
		d.log.Debug("force node publish suppressed: flapping")
		return false
	}
	d.netMu.Unlock()

	// Relax peer backoffs so probe and replication loops reach throttled peers
	// quickly rather than waiting out long per-peer exponential-backoff windows.
	d.h.Node().RelaxHealthThrottle(healthRelaxCap)

	// Signal-ready gate: if ICE is configured but no hub is connected yet,
	// wait briefly so the published record includes live Signal URLs.
	if len(d.h.EffectiveICESignalURLs()) > 0 && len(d.h.ActiveSignalURLs()) == 0 {
		t := time.NewTimer(signalReadyTimeout)
		defer t.Stop()
		select {
		case <-d.signalReady:
			// Hub connected; proceed with fresh Signal URLs.
		case <-t.C:
			// No hub within timeout; publish now and let flush() republish later.
			d.pendingSignalRepublish.Store(true)
		case <-ctx.Done():
			return false
		}
	}

	pubCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := d.publishNodeOnce(pubCtx); err != nil {
		d.log.Debug("force node republish", "err", err)
		d.netMu.Lock()
		d.deferredEndpointEval = true
		d.netMu.Unlock()
		return false
	}
	d.netMu.Lock()
	d.deferredEndpointEval = false
	d.netMu.Unlock()
	return true
}

func (d *Daemon) tryRepublishAgent(ctx context.Context, aid a2al.Address) {
	// Per-AID try-lock: if a publish (auto or manual execAgentPublish) is
	// already in flight for this agent, skip rather than race (concurrent
	// callers would compute the same nextSeq and one would receive
	// ErrStaleRecord, incorrectly marking the agent as migrated).
	//
	// Scope: the lock covers ONLY the monotonic e.Seq endpoint publish +
	// registry persistence and is released immediately before
	// republishAgentServices (profile/topic use UnixNano and may take up to
	// 120 s) so manual POST /publish is never blocked by service fan-out.
	mu := d.agentPubLock(aid)
	if !mu.TryLock() {
		return
	}
	locked := true
	unlock := func() {
		if locked {
			locked = false
			mu.Unlock()
		}
	}
	defer unlock()

	// Re-read the entry so we always use the latest persisted seq, even when
	// the caller passed a value-copy snapshot (e.g. service.go snap := *e).
	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil || e.Seq == 0 {
		return
	}
	if !d.agentAliveForRepublish(e) {
		return
	}
	d.publishAgentSeqAndServices(ctx, aid, e.Seq+1, unlock)
}

// tryInitialPublishCustodyHost performs a fail-closed background 0→1 endpoint
// publish strictly for a registered Agent AID whose Offline Post hosting is
// enabled (host.json enabled=true) yet still at e.Seq==0 (e.g. the one-shot
// async execAgentPublish at enable time failed during bootstrap or outage).
//
// Invariants (by design):
//   - tryRepublishAgent keeps its strict e.Seq==0 -> return contract so
//     touchHeartbeat and ordinary unpublished Agents can never leak to DHT.
//   - Unlike execAgentPublish, this background path never calls touchHeartbeat
//     (no fake liveness, no accidental group align) and never steals
//     networkSeq+1 on ErrStaleRecord (sets the migration zero sentinel instead).
func (d *Daemon) tryInitialPublishCustodyHost(ctx context.Context, aid a2al.Address) {
	if aid == (a2al.Address{}) || aid == d.nodeAddr || !d.isActiveCustodyHostAID(aid) {
		return
	}
	mu := d.agentPubLock(aid)
	if !mu.TryLock() {
		return
	}
	locked := true
	unlock := func() {
		if locked {
			locked = false
			mu.Unlock()
		}
	}
	defer unlock()

	d.regMu.RLock()
	e := d.reg.Get(aid)
	d.regMu.RUnlock()
	if e == nil || e.Seq != 0 {
		return
	}
	if d.aidMigratedSentinel(aid) || !d.isActiveCustodyHostAID(aid) {
		return
	}
	d.publishAgentSeqAndServices(ctx, aid, e.Seq+1, unlock)
}

func (d *Daemon) publishAgentSeqAndServices(ctx context.Context, aid a2al.Address, nextSeq uint64, unlock func()) {
	publishEP := d.testPublishEndpointForAgent
	if publishEP == nil {
		publishEP = d.h.PublishEndpointForAgent
	}
	if err := publishEP(ctx, aid, nextSeq, endpointRecordTTL); err != nil {
		if errors.Is(err, dht.ErrStaleRecord) {
			// Network has a higher seq: another node has taken over publishing for this agent.
			// Set zero sentinel to suppress both heartbeat and TCP-probe paths until the
			// agent re-contacts this node (touchHeartbeat will restore a real timestamp).
			d.heartbeatMu.Lock()
			if d.heartbeatAt == nil {
				d.heartbeatAt = make(map[a2al.Address]time.Time)
			}
			d.heartbeatAt[aid] = time.Time{}
			d.heartbeatMu.Unlock()
			if d.h != nil && d.h.Node() != nil {
				d.h.Node().RemoveRepSetsForPublisher(a2al.NodeIDFromAddress(aid))
			}
			if d.log != nil {
				d.log.Info("agent auto-republish stopped: stale record, agent may have migrated", "aid", aid.String())
			}
		} else {
			if d.log != nil {
				d.log.Debug("agent auto-republish", "aid", aid.String(), "err", err)
			}
		}
		return
	}

	d.regMu.Lock()
	e2 := d.reg.Get(aid)
	if e2 == nil {
		d.regMu.Unlock()
		return
	}
	e2.Seq = nextSeq
	if err := d.reg.Put(e2); err != nil {
		d.regMu.Unlock()
		if d.log != nil {
			d.log.Warn("agent republish persist", "err", err)
		}
		return
	}
	d.recordAgentPublishTime(aid)
	if d.log != nil {
		d.log.Debug("agent endpoint republished", "aid", aid.String(), "seq", nextSeq)
	}
	snap := *e2
	d.regMu.Unlock()

	// Release per-AID endpoint seq lock BEFORE slow profile/topic fan-out.
	unlock()

	// DHT IO must not hold regMu or agentPubLocks — same split as execAgentPublish.
	d.republishAgentServices(ctx, &snap)
}

func (d *Daemon) republishAgentServices(ctx context.Context, e *registry.Entry) {
	if d.testRepublishAgentServices != nil {
		d.testRepublishAgentServices(ctx, e)
		return
	}
	// Re-publish RecType 0x02 sovereign profile alongside topic records.
	if pubErr := d.publishAgentProfile(ctx, e); pubErr != nil {
		d.log.Debug("agent profile republish", "aid", e.AID.String(), "err", pubErr)
	}
	if len(e.Services) == 0 {
		return
	}
	for _, svc := range e.Services {
		ttl := svc.TTL
		if ttl == 0 {
			ttl = 3600
		}
		base := protocol.TopicPayload{
			Name:      svc.Name,
			Protocols: svc.Protocols,
			Tags:      svc.Tags,
			Brief:     svc.Brief,
			Meta:      svc.Meta,
		}
		if err := d.h.RegisterTopicsForAgent(ctx, e.AID, []string{svc.Topic}, base, ttl); err != nil {
			d.log.Debug("agent service republish", "aid", e.AID.String(), "topic", svc.Topic, "err", err)
		} else {
			d.log.Debug("agent service republished", "aid", e.AID.String(), "topic", svc.Topic)
		}
	}
}

func (d *Daemon) runPeriodicRepublish(ctx context.Context) {
	if d.cfg.AutoPublish {
		d.netMu.Lock()
		if deferNow, reason := d.shouldDeferNodePublishLocked(d.now()); deferNow {
			d.netMu.Unlock()
			d.log.Debug("periodic node publish deferred", "reason", reason)
		} else {
			d.netMu.Unlock()
			pubCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
			if err := d.publishNodeOnce(pubCtx); err != nil {
				d.log.Debug("periodic node publish", "err", err)
			}
			cancel()
		}
	}

	d.regMu.RLock()
	agents := d.reg.List()
	d.regMu.RUnlock()

	agCtx, agCancel := context.WithTimeout(ctx, 120*time.Second)
	defer agCancel()
	for _, e := range agents {
		d.tryRepublishAgent(agCtx, e.AID)
		d.tryInitialPublishCustodyHost(agCtx, e.AID)
	}

	// Refresh supplemental bootstrap addresses and push locally-published records.
	if d.beacon != nil {
		d.beacon.RefreshAndStore(ctx, d.allAgentKeys())
	}
}

func (d *Daemon) initialAutoPublish(ctx context.Context) {
	seq, err := d.loadNodePublishState()
	if err != nil {
		d.log.Debug("node publish state load", "err", err)
	}
	d.nodePublishMu.Lock()
	d.nodePublishSeq = seq
	d.nodePublishMu.Unlock()

	if d.cfg.AutoPublish {
		pubCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		if err := d.publishNodeOnce(pubCtx); err != nil {
			d.log.Warn("initial node publish", "err", err)
		}
		cancel()

		// Recover from lost persistence: resolve own record from the DHT.
		// If the network already has a higher seq (e.g. from a previous run
		// whose state file was lost), republish at networkSeq+1 immediately so
		// our record is accepted without waiting for the old TTL to expire.
		go d.recoverSeqFromNetwork(ctx)
	} else {
		// Still capture fingerprint so endpoint-change detection works after user enables auto_publish.
		pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		ep, err := d.buildEndpointPayload(pctx)
		cancel()
		if err == nil {
			d.publishMetaMu.Lock()
			d.lastEndpointsFP = endpointPayloadFingerprint(ep)
			d.publishMetaMu.Unlock()
		}
	}

	// Republish agent services ~60 s after startup so gateway agents
	// (service_tcp reachable) and active Offline Post agents recover without
	// waiting for the first periodic tick (30 min), regardless of whether the
	// node AID itself has auto_publish enabled. Self-service agents still
	// require a fresh heartbeat before republish — no change in that behaviour.
	// Each agent gets a random cold-start jitter (0–30 s) to spread
	// publish traffic and avoid simultaneous bursts on restart.
	if d.reg != nil {
		// Record the causal gate AFTER runBootstrapChain and initial node
		// publish/probe have completed. Pre-bootstrap cold-start heartbeats
		// have agentLastPublish <= startupGate and still get a warm-DHT
		// republish here; post-bootstrap publishes (e.g. endpointWatch firing
		// republishRegisteredAgents at t+60s) have agentLastPublish > startupGate
		// and are not redundantly republished seconds later.
		startupGate := time.Now()
		go func() {
			delay := 60 * time.Second
			jitterMax := 30 * time.Second
			if d.testAgentStartupDelay > 0 {
				delay = d.testAgentStartupDelay
				jitterMax = 0
			}
			t := time.NewTimer(delay)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			d.regMu.RLock()
			agents := d.reg.List()
			d.regMu.RUnlock()
			for _, e := range agents {
				e := e
				go func() {
					if jitterMax > 0 {
						jitter := time.Duration(mrand.Int63n(int64(jitterMax)))
						jt := time.NewTimer(jitter)
						defer jt.Stop()
						select {
						case <-ctx.Done():
							return
						case <-jt.C:
						}
					}
					d.publishMetaMu.Lock()
					lastPub := d.agentLastPublish[e.AID]
					d.publishMetaMu.Unlock()
					if lastPub.IsZero() || !lastPub.After(startupGate) {
						d.tryRepublishAgent(ctx, e.AID)
					}
					d.tryInitialPublishCustodyHost(ctx, e.AID)
				}()
			}
		}()
	}

	// Cold-start custody catch-up: once local bootstrap settles, pull any
	// pending sealed envelopes from own bound custodians (no-op when none bound).
	go func() {
		t := time.NewTimer(5 * time.Second)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		d.syncAllActiveCustodians()
	}()
}

// recoverSeqFromNetwork resolves the node's own AID from the DHT and, if the
// network holds a higher seq than our current local value (e.g. after losing
// the persistence file), immediately republishes at max(local, networkSeq)+1
// inside the single publishNodeOnceWithFloor critical section so in-flight
// publishes cannot race or regress memory/disk seq.
func (d *Daemon) recoverSeqFromNetwork(ctx context.Context) {
	resolveEP := d.h.Resolve
	if d.testResolveEndpoint != nil {
		resolveEP = d.testResolveEndpoint
	} else {
		// FindRecords checks the local store before querying the network, so without
		// real DHT peers the resolved record is our own just-written local entry —
		// not a true "network" value. Bail out early to avoid a spurious republish.
		if len(d.h.Node().BootstrapCandidateAddrs(1)) == 0 {
			return
		}
	}

	rctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	er, err := resolveEP(rctx, d.nodeAddr)
	if err != nil || er == nil {
		// DHT lookup failed (e.g. no peers yet); nothing to recover.
		return
	}

	d.nodePublishMu.Lock()
	local := d.nodePublishSeq
	d.nodePublishMu.Unlock()

	if er.Seq <= local {
		// Network seq is not ahead; our initial publish already succeeded.
		return
	}

	// Pass er.Seq as minFloor into publishNodeOnceWithFloor rather than mutating
	// nodePublishSeq outside nodePublishRunMu (prevents deadlock and ensures
	// monotonic in-memory + disk seq even if another publish is in flight).
	if d.log != nil {
		d.log.Info("seq recovery: network ahead, republishing", "network_seq", er.Seq, "local_seq", local)
	}
	pubCtx, pubCancel := context.WithTimeout(ctx, 90*time.Second)
	defer pubCancel()
	if _, err := d.publishNodeOnceWithFloor(pubCtx, er.Seq, false); err != nil && d.log != nil {
		d.log.Warn("seq recovery republish", "err", err)
	}
}

// publishNodeNowAsync publishes the node identity after enabling auto_publish (non-blocking).
func (d *Daemon) publishNodeNowAsync() {
	go func() {
		if !d.cfg.AutoPublish {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		if err := d.publishNodeOnce(ctx); err != nil {
			d.log.Debug("async node publish", "err", err)
		}
	}()
}

// natProbePeriod is how often RunNATProbe is re-run in the main loop.
// Kept below probeResultTTL (30 min) so the classification never goes stale.
const natProbePeriod = 20 * time.Minute

func (d *Daemon) autoPublishMainLoop(ctx context.Context) {
	repub := time.NewTicker(republishPeriod)
	defer repub.Stop()
	watch := time.NewTicker(endpointWatchPeriod)
	defer watch.Stop()
	probe := time.NewTicker(natProbePeriod)
	defer probe.Stop()
	guard := time.NewTicker(guardTickPeriod)
	defer guard.Stop()
	anchor := time.NewTicker(anchorKeepalivePeriod)
	defer anchor.Stop()

	recoveryNotify := d.h.Node().RecoveryNotify()

	for {
		select {
		case <-ctx.Done():
			return
		case <-guard.C:
			d.handleGuardTick(ctx)
		case <-anchor.C:
			go d.runAnchorKeepalive(ctx)
		case <-repub.C:
			runCtx, cancel := context.WithTimeout(ctx, 150*time.Second)
			d.runPeriodicRepublish(runCtx)
			cancel()
		case <-watch.C:
			wctx, cancel := context.WithTimeout(ctx, 100*time.Second)
			d.maybeRepublishNodeOnEndpointChange(wctx)
			cancel()
		case <-probe.C:
			go func() {
				rbCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
				d.maybeRebootstrap(rbCtx)
				cancel()
				pCtx, cancel2 := context.WithTimeout(ctx, 20*time.Second)
				d.h.RunNATProbe(pCtx)
				cancel2()
				// Refresh routing hub candidates after NAT probe; cheap in-memory
				// scan. Only overwrites if no explicit config is set.
				d.h.SetRoutingHubCandidates(d.h.DeriveRoutingHubURLs(maxSignalCandidates))
			}()
		case <-recoveryNotify:
			// First successful RPC after a long outage: force-publish so
			// peers get a fresh record with current endpoint / Signal URLs,
			// then push updated records for all registered agents and wake
			// any queued 1:1 chat deliveries.
			go func() {
				rCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
				defer cancel()
				if d.forcePublishNodeOnce(rCtx) || !d.cfg.AutoPublish {
					d.republishRegisteredAgents(rCtx)
					d.wakeUnsentChats()
					d.syncAllActiveCustodians()
				}
			}()
		}
	}
}

// runAnchorKeepalive pings up to 2 healthy routing-table peers.
//
// Purpose (dual):
//  1. Keep the local UDP NAT binding active by sending periodic outbound packets.
//  2. Collect observed_addr from PONG responses; natsense aggregates these and
//     the endpointWatchPeriod ticker triggers maybeRepublishNodeOnEndpointChange
//     if our external address has genuinely changed.
//
// Skipped when the local node has a direct public WAN binding: NAT mappings do
// not apply and observed_addr changes are handled by netchange.go instead.
// Errors are ignored; this is best-effort keep-alive.
func (d *Daemon) runAnchorKeepalive(ctx context.Context) {
	if d.h.Sense().IsBindPublic() {
		return
	}
	addrs := d.h.Node().BootstrapCandidateAddrs(4)
	sent := 0
	for _, addr := range addrs {
		if sent >= 2 {
			break
		}
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, _ = d.h.Node().PingIdentity(pctx, addr)
		cancel()
		sent++
	}
}
