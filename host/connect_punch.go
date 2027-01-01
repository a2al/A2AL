// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

// DCUtR-style synchronized hole punching.
//
// Protocol (over the existing ICE signaling WebSocket):
//
//	Caller  ──punch-init{addrs,ts}──►  Callee   (srflx exchange + RTT seed)
//	Caller  ◄─punch-ack{addrs,ts}──    Callee   (ts echoed for RTT)
//
//	Per round (up to punchMaxRounds):
//	  Caller  ──punch-go──────────────►  Callee
//	  Caller waits RTT/2 then fires;     Callee fires immediately on receipt.
//
// No absolute clock synchronization is required. The one-way delay estimate
// (RTT/2) aligns both sides to ±RTT/2, which is acceptable for CGNAT.
//
// Single-socket design: both the outgoing QUIC dials and the incoming
// accept use the host's main quicTr/qListen (port 4121). This ensures a
// stable NAT mapping – the same mapping the peer already knows from the
// DHT endpoint record. Incoming punch connections are routed via the
// punchExpect sync.Map populated in host.go Accept().

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/natsense"
	"github.com/a2al/a2al/signaling"
)

const (
	// punchHandshakeTimeout caps the punch-init → punch-ack exchange.
	punchHandshakeTimeout = 8 * time.Second

	// punchFireTimeout is the per-round window for QUIC dial/accept, sized so
	// two rounds fit within the ICE timeout.
	punchFireTimeout = 2500 * time.Millisecond

	// punchRetryDelay is the pause between rounds. Brief enough that the CGNAT
	// mapping from round 1 is still alive when round 2 fires.
	punchRetryDelay = 1500 * time.Millisecond

	// punchMaxRounds is the number of fire attempts per punchDial call.
	punchMaxRounds = 2

	// punchGoWaitTimeout is the per-round callee timeout for receiving punch-go.
	// Must cover: caller's retry delay + caller's fire timeout + margin.
	punchGoWaitTimeout = punchRetryDelay + punchFireTimeout + 2*time.Second

	// punchSymmetricSpread is the ±port range sprayed around the primary IPv4
	// candidate when the remote is detected as a Symmetric NAT.
	punchSymmetricSpread = 5

	// punchSecondarySymmetricSpread is the ±port range sprayed around a distinct
	// second dynamic IPv4 candidate (dual-epoch sample) when the local host's own
	// port mapping is stable (endpoint-independent).
	punchSecondarySymmetricSpread = 3

	// maxPunchFireTargets caps the total deduplicated targets dialled per fire
	// round so multi-candidate spraying remains bounded and never creates a storm.
	maxPunchFireTargets = 18

	// punchReflexFreshWindow suppresses a redundant single-dest STUN probe when a
	// same-socket reflex observation is already younger than this window. Older
	// raceStartReflex samples are NEVER discarded from Addrs when a fresh sample
	// is taken; both allocator epochs remain in Addrs.
	punchReflexFreshWindow = 1200 * time.Millisecond

	// punchSingleSTUNAttemptTimeout bounds one single-destination UDPv4 STUN
	// probe attempt so cross-border/mobile RTTs (~20–280 ms) succeed on the
	// first destination (+1 port) without false-timeout port burn.
	punchSingleSTUNAttemptTimeout = 300 * time.Millisecond

	// punchSameSocketSTUNTimeout bounds total pre-handshake auxiliary STUN
	// probing (at most 2 serial single-destination attempts).
	punchSameSocketSTUNTimeout = 600 * time.Millisecond

	// punchTupleCooldown exceeds the standard 180 s NAT UDP assured-stream
	// timeout so consecutive punch probes pick an idle "ip:port" destination.
	punchTupleCooldown = 185 * time.Second

	// punchSTUNDNSCacheTTL caches resolved IPv4 A records for auxiliary STUN hosts.
	punchSTUNDNSCacheTTL = 10 * time.Minute
)

// punchAuxiliarySTUNServers provides multi-A-record global and Mainland China
// RFC 5389 STUN domains (~30 distinct IPv4 destinations so startup Mode B DHT
// punches do not starve Mode A user punches within the 185 s cooldown window).
// External STUN remains strictly auxiliary: when unreachable or in private
// deployments, sampling returns zero-error and degrades to passive natsense.
var punchAuxiliarySTUNServers = []string{
	"stun.chat.bilibili.com:3478",
	"global.stun.twilio.com:3478",
	"stun.hitv.com:3478",
	"stun.douyucdn.cn:18000",
	"stun.cloudflare.com:3478",
	"stun.miwifi.com:3478",
	"stun.freeswitch.org:3478",
}

func (h *Host) hasActiveUPnP() bool {
	h.upnpMu.Lock()
	ok := h.upnpURL != ""
	h.upnpMu.Unlock()
	return ok
}

// hasStableLocalPortMapping reports whether this host's QUIC socket has
// confirmed endpoint-independent / fixed external port mapping (so firing
// multiple spray packets toward a peer will not advance a local sequential NAT
// port counter). Evaluated from local mapping facts rather than self-reported
// NAT type so a false-FullCone host with multi-port evidence does not double-spray.
func (h *Host) hasStableLocalPortMapping() bool {
	if h.sense != nil && h.sense.HasMultiPortEvidence() {
		return false
	}
	if h.stunProber == nil {
		return true
	}
	if h.hasActiveUPnP() {
		return true
	}
	return h.sense != nil && (h.sense.IsV4BindPublic() || h.sense.HasTrustedV4())
}

// shouldSamplePunchReflex reports whether this host lacks a confirmed fixed
// external v4 port on its shared socket and therefore benefits from fresh
// allocator-epoch reflex sampling before punching.
func (h *Host) shouldSamplePunchReflex() bool {
	return h.stunProber != nil && !h.hasStableLocalPortMapping()
}

func (h *Host) resolveSTUNHostV4(ctx context.Context, host string) []net.IP {
	if ip := net.ParseIP(host); ip != nil {
		v4 := ip.To4()
		if v4 == nil || v4.IsUnspecified() || v4.IsMulticast() {
			return nil
		}
		cp := make(net.IP, net.IPv4len)
		copy(cp, v4)
		return []net.IP{cp}
	}

	now := time.Now()
	h.extipMu.Lock()
	if entry, ok := h.stunDNSCache[host]; ok && now.Before(entry.exp) && len(entry.ips) > 0 {
		out := make([]net.IP, len(entry.ips))
		copy(out, entry.ips)
		h.extipMu.Unlock()
		return out
	}
	h.extipMu.Unlock()

	dctx, dcancel := context.WithTimeout(ctx, 200*time.Millisecond)
	addrs, err := net.DefaultResolver.LookupIPAddr(dctx, host)
	dcancel()
	if err != nil || len(addrs) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(addrs))
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		v4 := a.IP.To4()
		if v4 == nil || !isPlausibleWANIP(v4) {
			continue
		}
		k := v4.String()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		cp := make(net.IP, net.IPv4len)
		copy(cp, v4)
		ips = append(ips, cp)
	}
	if len(ips) == 0 {
		return nil
	}

	h.extipMu.Lock()
	if h.stunDNSCache == nil {
		h.stunDNSCache = make(map[string]stunDNSEntry)
	}
	h.stunDNSCache[host] = stunDNSEntry{
		ips: ips,
		exp: time.Now().Add(punchSTUNDNSCacheTTL),
	}
	h.extipMu.Unlock()
	return ips
}

// probeSameSocketV4 queries at most 2 unused "ip:port" STUN destinations
// SERIALLY (1 destination at a time, punchSingleSTUNAttemptTimeout per try) on
// the shared QUIC/DHT socket so a successful probe consumes only +1 sequential
// NAT port. Used destinations are tracked locally in h.punchUsedTargets without
// coupling to publish-time probeSTUNViaMux.
func (h *Host) probeSameSocketV4(ctx context.Context, timeout time.Duration) (net.IP, uint16, time.Time) {
	if h.stunProber == nil {
		return nil, 0, time.Time{}
	}

	candidates := make([]string, 0, len(h.cfg.ICESTUNURLs)+len(punchAuxiliarySTUNServers)+len(stunServers)+2)
	for _, raw := range h.cfg.ICESTUNURLs {
		if s := strings.TrimPrefix(strings.TrimSpace(raw), "stun:"); s != "" {
			candidates = append(candidates, s)
		}
	}
	candidates = append(candidates, punchAuxiliarySTUNServers...)
	for _, sig := range h.effectiveICESignalURLs() {
		if u, err := url.Parse(sig); err == nil && u.Hostname() != "" {
			candidates = append(candidates, net.JoinHostPort(u.Hostname(), "3478"))
		}
	}
	candidates = append(candidates, stunServers...)

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	pickNextUnused := func() string {
		for _, srv := range candidates {
			if pctx.Err() != nil {
				return ""
			}
			host, portStr, err := net.SplitHostPort(srv)
			if err != nil {
				continue
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				continue
			}
			ips := h.resolveSTUNHostV4(pctx, host)
			if len(ips) == 0 {
				continue
			}
			now := time.Now()
			h.extipMu.Lock()
			if h.punchUsedTargets == nil {
				h.punchUsedTargets = make(map[string]time.Time)
			}
			for k, ts := range h.punchUsedTargets {
				if now.Sub(ts) >= punchTupleCooldown {
					delete(h.punchUsedTargets, k)
				}
			}
			for _, ip := range ips {
				key := net.JoinHostPort(ip.String(), portStr)
				if ts, used := h.punchUsedTargets[key]; used && now.Sub(ts) < punchTupleCooldown {
					continue
				}
				h.punchUsedTargets[key] = now
				h.extipMu.Unlock()
				return key
			}
			h.extipMu.Unlock()
		}
		return ""
	}

	const maxAttempts = 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if pctx.Err() != nil {
			break
		}
		target := pickNextUnused()
		if target == "" {
			break
		}
		actx, acancel := context.WithTimeout(pctx, punchSingleSTUNAttemptTimeout)
		ip, port, err := h.stunProber.Probe(actx, "udp4", target)
		acancel()
		if err == nil && ip != nil && ip.To4() != nil && isPlausibleWANIP(ip) && port != 0 {
			v4 := ip.To4()
			at := time.Now()
			snap := net.JoinHostPort(v4.String(), strconv.Itoa(int(port)))
			h.extipMu.Lock()
			h.extipSnap = snap
			h.extipAt = at
			h.extipExp = at.Add(extipCacheTTL)
			h.extipMu.Unlock()
			return v4, port, at
		}
	}
	return nil, 0, time.Time{}
}

func (h *Host) noteLocalPortBurn() {
	h.extipMu.Lock()
	h.lastPortBurnAt = time.Now()
	h.extipMu.Unlock()
}

func (h *Host) isUnburnedFreshReflex(at time.Time) bool {
	if at.IsZero() {
		return false
	}
	now := time.Now()
	if now.Sub(at) > punchReflexFreshWindow {
		return false
	}
	h.extipMu.Lock()
	burned := !h.lastPortBurnAt.IsZero() && !at.After(h.lastPortBurnAt)
	h.extipMu.Unlock()
	return !burned
}

func (h *Host) parseExtIPSnap() (snap string, snapIP net.IP, snapPort int, snapAt time.Time) {
	h.extipMu.Lock()
	snap = h.extipSnap
	snapAt = h.extipAt
	h.extipMu.Unlock()
	if snap == "" {
		return "", nil, 0, time.Time{}
	}
	ipStr := snap
	if ipHost, portStr, err := net.SplitHostPort(snap); err == nil {
		ipStr = ipHost
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 {
			snapPort = p
		}
	}
	if parsed := net.ParseIP(ipStr); parsed != nil {
		snapIP = parsed.To4()
	}
	return snap, snapIP, snapPort, snapAt
}

// sampleSameSocketReflexV4 reuses a fresh (< punchReflexFreshWindow) passive
// natsense or same-socket observation with zero UDP packets when available,
// otherwise performs a single-destination auxiliary STUN probe. Returns zero
// values without error when external STUN is unreachable.
func (h *Host) sampleSameSocketReflexV4(ctx context.Context) (net.IP, int, time.Time) {
	if h.stunProber == nil {
		return nil, 0, time.Time{}
	}
	_, snapIP, snapPort, snapAt := h.parseExtIPSnap()
	if snapIP != nil {
		bestPort := 0
		var bestAt time.Time
		if snapPort > 0 && h.isUnburnedFreshReflex(snapAt) {
			bestPort = snapPort
			bestAt = snapAt
		}
		if h.sense != nil {
			if p, fAt, ok := h.sense.FirstSeenV4PortForIP(snapIP); ok && p > 0 && h.isUnburnedFreshReflex(fAt) {
				if bestPort == 0 || fAt.After(bestAt) || (fAt.Sub(bestAt) > -500*time.Millisecond && int(p) > bestPort) {
					bestPort = int(p)
					bestAt = fAt
				}
			}
		}
		if bestPort > 0 {
			return snapIP, bestPort, bestAt
		}
	}
	ip, port, at := h.probeSameSocketV4(ctx, punchSameSocketSTUNTimeout)
	if ip != nil && port > 0 {
		return ip, int(port), at
	}
	return nil, 0, time.Time{}
}

// punchLocalAddrs returns the external address(es) of the host's QUIC socket
// (port 4121) for use in the punch-init/ack handshake, along with whether any
// v4 port holds natsense consensus and the primary dynamic reflex port observed.
//
// Sources (all that apply are returned, deduplicated):
//  1. natsense TrustedUDPAll consensus (v4 + v6).
//  2. UPnP-mapped address.
//  3. IPv4 reflex fallback when neither consensus nor UPnP provided an IPv4
//     candidate (and the host is not confirmed IPv6-only):
//     - Shared socket (h.stunProber != nil): retains any raceStartReflex sample
//     from connectRace (never dropping it when older than punchReflexFreshWindow),
//     suppresses redundant re-probing when the latest sample is still within
//     punchReflexFreshWindow, otherwise samples a fresh punchStartReflex via
//     single-dest auxiliary STUN (degrading cleanly to passive natsense/extipSnap
//     when external STUN is unreachable), and additively appends ip:localPort.
//     - Split-port (h.stunProber == nil): keeps ip:localPort unchanged.
func (h *Host) punchLocalAddrs(ctx context.Context) (out []string, hasTrustedV4 bool, dynamicPort int) {
	localPort := h.QUICLocalAddr().Port
	seen := make(map[string]struct{})
	out = make([]string, 0, 4)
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

	hasV4 := false

	// ① natsense observed external addresses (v4 + v6) for the QUIC socket.
	if h.sense != nil {
		for _, addrStr := range h.sense.TrustedUDPAll() {
			host, portStr, err := net.SplitHostPort(addrStr)
			if err != nil {
				continue
			}
			ip := net.ParseIP(host)
			if ip == nil {
				continue
			}
			if ip.To4() != nil {
				hasTrustedV4 = true
				hasV4 = true
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port == 0 {
				port = localPort
			}
			add(net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}

	// ② UPnP-mapped address (any peer can reach via static port-forward).
	h.upnpMu.Lock()
	upnpURL := h.upnpURL
	h.upnpMu.Unlock()
	if upnpURL != "" {
		if u, err := url.Parse(upnpURL); err == nil && u.Host != "" {
			add(u.Host)
			if ip := net.ParseIP(u.Hostname()); ip != nil && ip.To4() != nil {
				hasV4 = true
			}
		}
	}

	// ③ IPv4 reflex fallback when neither natsense consensus nor UPnP provided
	// an IPv4 candidate. Gated per-family (!hasV4) rather than len(out)==0 so
	// IPv6 GUA consensus on a dual-stack Symmetric-NAT host (e.g. 5G CGNAT)
	// never suppresses IPv4 reflex sampling for IPv4-only peers. Skipped only
	// when the host is confirmed IPv6-only (!h.hasV4 && h.hasV6).
	if !hasV4 && (h.hasV4 || !h.hasV6) {
		snap, snapIP, snapPort, snapAt := h.parseExtIPSnap()

		priorPortsForIP := func(ip net.IP) (primary, secondary int, primaryAt time.Time) {
			if ip == nil {
				return 0, 0, time.Time{}
			}
			var sPort int
			var sAt time.Time
			if snapIP != nil && snapIP.Equal(ip) && snapPort > 0 {
				sPort = snapPort
				sAt = snapAt
			}
			var fPort int
			var fAt time.Time
			if h.sense != nil {
				if p, at, ok := h.sense.FirstSeenV4PortForIP(ip); ok && p > 0 {
					fPort = int(p)
					fAt = at
				}
			}
			switch {
			case sPort == 0:
				return fPort, 0, fAt
			case fPort == 0 || fPort == sPort:
				return sPort, 0, sAt
			default:
				diff := fAt.Sub(sAt)
				if diff > -5*time.Second && diff < 5*time.Second {
					if fPort > sPort {
						return fPort, sPort, fAt
					}
					return sPort, fPort, sAt
				}
				if fAt.After(sAt) {
					return fPort, sPort, fAt
				}
				return sPort, fPort, sAt
			}
		}

		if h.stunProber != nil {
			var raceIP net.IP
			var racePort int
			var raceAt time.Time
			if rs, ok := raceStartReflexFromCtx(ctx); ok {
				if rh, rp, rErr := net.SplitHostPort(rs.addr); rErr == nil {
					if rip := net.ParseIP(rh); rip != nil && rip.To4() != nil {
						if pNum, nErr := strconv.Atoi(rp); nErr == nil && pNum > 0 {
							raceIP = rip.To4()
							racePort = pNum
							raceAt = rs.at
						}
					}
				}
			}

			if raceIP != nil && racePort > 0 {
				// Always place raceStartReflex at Addrs[0] (even when older than
				// punchReflexFreshWindow). Direct QUIC at t=0 already pinned the
				// Symmetric NAT 5-tuple to this allocator epoch, so putting it
				// first gives both upgraded and legacy peers full ±5 spray around
				// the pinned epoch. When expired or burned, append a fresh
				// punchStartReflex at Addrs[1] so upgraded stable-port peers also
				// cover the punch-start epoch via secondary spray (e.g. non-4121
				// or short-timeout NATs), followed by static localPort at Addrs[2].
				ipStr := raceIP.String()
				dynamicPort = racePort
				add(net.JoinHostPort(ipStr, strconv.Itoa(racePort)))
				if !h.isUnburnedFreshReflex(raceAt) {
					if liveIP, livePort, _ := h.probeSameSocketV4(ctx, punchSameSocketSTUNTimeout); liveIP != nil && livePort > 0 && int(livePort) != racePort && int(livePort) != localPort {
						add(net.JoinHostPort(liveIP.String(), strconv.Itoa(int(livePort))))
					}
				}
				add(net.JoinHostPort(ipStr, strconv.Itoa(localPort)))
			} else if liveIP, livePort, _ := h.sampleSameSocketReflexV4(ctx); liveIP != nil && livePort > 0 {
				prev1, _, prevAt := priorPortsForIP(liveIP)
				dynamicPort = livePort
				if prev1 > dynamicPort && prev1-dynamicPort <= 2048 && !prevAt.IsZero() && time.Since(prevAt) < punchTupleCooldown {
					dynamicPort, prev1 = prev1, dynamicPort
				}
				ipStr := liveIP.String()
				add(net.JoinHostPort(ipStr, strconv.Itoa(dynamicPort)))
				if prev1 > 0 && prev1 != dynamicPort && prev1 != localPort {
					add(net.JoinHostPort(ipStr, strconv.Itoa(prev1)))
				}
				add(net.JoinHostPort(ipStr, strconv.Itoa(localPort)))
			} else if snapIP != nil {
				prev1, prev2, _ := priorPortsForIP(snapIP)
				ipStr := snapIP.String()
				if prev1 > 0 {
					dynamicPort = prev1
					add(net.JoinHostPort(ipStr, strconv.Itoa(dynamicPort)))
				}
				if prev2 > 0 && prev2 != dynamicPort && prev2 != localPort {
					add(net.JoinHostPort(ipStr, strconv.Itoa(prev2)))
				}
				add(net.JoinHostPort(ipStr, strconv.Itoa(localPort)))
			}
		} else if snap != "" {
			ipStr := snap
			if ipHost, _, err := net.SplitHostPort(snap); err == nil {
				ipStr = ipHost
			}
			add(net.JoinHostPort(ipStr, strconv.Itoa(localPort)))
		}
	}
	return out, hasTrustedV4, dynamicPort
}

// firstV4SrflxAddr returns the first IPv4 address string from addrs, or "",
// locating the v4 spray base when the remote's srflx list contains both v4 and
// v6 entries.
func firstV4SrflxAddr(addrs []string) string {
	for _, s := range addrs {
		h, _, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
			return s
		}
	}
	return ""
}

// expandSymmetricPunch returns the primary srflx address plus its ±spread port
// neighbours on the same IPv4 address. The primary (+0) address is strictly
// first, followed by alternating +d / -d offsets.
//
// This deliberately uses "udp4": port-spray is only meaningful against v4
// Symmetric NAT, which remaps outbound ports. IPv6 GUA addresses have stable
// ports and never need port prediction.
func expandSymmetricPunch(primary string, spread int) []string {
	base, err := net.ResolveUDPAddr("udp4", primary)
	if err != nil || base == nil || spread <= 0 {
		return []string{primary}
	}
	out := make([]string, 0, 1+2*spread)
	out = append(out, primary)
	ipStr := base.IP.String()
	for d := 1; d <= spread; d++ {
		if p := base.Port + d; p <= 65535 {
			out = append(out, fmt.Sprintf("%s:%d", ipStr, p))
		}
		if p := base.Port - d; p > 0 {
			out = append(out, fmt.Sprintf("%s:%d", ipStr, p))
		}
	}
	return out
}

// buildPunchFireTargets expands remoteSrflxes into a deduplicated, bounded
// target list (<= maxPunchFireTargets). Explicit raw remoteSrflxes entries
// (secondary reflex sample, UPnP, static localPort fallback, IPv6 GUA) are
// always retained; secondary ±punchSecondarySymmetricSpread spraying runs only
// when remote advertised two dynamic IPv4 candidates ahead of its static
// fallback (len(v4Addrs) >= 3) and allowSecondarySpray is true (local mapping
// is endpoint-independent so extra targets do not self-burn local ports).
func buildPunchFireTargets(remoteSrflxes []string, remoteNat uint8, allowSecondarySpray bool) []string {
	if remoteNat != natsense.NATSymmetric || len(remoteSrflxes) == 0 {
		return remoteSrflxes
	}
	var v4Addrs []string
	for _, s := range remoteSrflxes {
		host, _, err := net.SplitHostPort(s)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			v4Addrs = append(v4Addrs, s)
		}
	}
	if len(v4Addrs) == 0 {
		return remoteSrflxes
	}

	rawSet := make(map[string]struct{}, len(remoteSrflxes))
	rawUnique := make([]string, 0, len(remoteSrflxes))
	for _, s := range remoteSrflxes {
		if s == "" {
			continue
		}
		if _, dup := rawSet[s]; !dup {
			rawSet[s] = struct{}{}
			rawUnique = append(rawUnique, s)
		}
	}

	seen := make(map[string]struct{}, maxPunchFireTargets)
	out := make([]string, 0, maxPunchFireTargets)
	rawIncluded := 0
	tryAdd := func(cand string) {
		if cand == "" {
			return
		}
		if _, dup := seen[cand]; dup {
			return
		}
		_, isRaw := rawSet[cand]
		remRaw := len(rawUnique) - rawIncluded
		if !isRaw && len(out)+remRaw >= maxPunchFireTargets {
			return
		}
		if isRaw && len(out) >= maxPunchFireTargets {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
		if isRaw {
			rawIncluded++
		}
	}

	for _, s := range expandSymmetricPunch(v4Addrs[0], punchSymmetricSpread) {
		tryAdd(s)
	}
	if allowSecondarySpray && len(v4Addrs) >= 3 {
		tryAdd(v4Addrs[1])
		for _, s := range expandSymmetricPunch(v4Addrs[1], punchSecondarySymmetricSpread) {
			tryAdd(s)
		}
	}
	for _, s := range rawUnique {
		tryAdd(s)
	}
	return out
}

// punchWin is an established QUIC connection produced by a punch fire round.
// teardown must be called exactly once when the connection is no longer needed.
type punchWin struct {
	qc       quic.Connection
	peer     *net.UDPAddr
	teardown func()
}

// punchDialOptions customises stray-connection handling for Mode B callers.
// Mode A passes nil so orphaned punch connections continue to be closed cleanly.
type punchDialOptions struct {
	// onStray receives any established punchWin that could not be forwarded to
	// outCh (e.g. phase2Ctx cancelled after first win, or buffered in winCh /
	// punchCh when punchDial exits).
	onStray func(punchWin)
}

// punchDial runs the DCUtR hole-punch protocol over sess's signaling WebSocket.
//
// Step 1 – address exchange (punch-init/ack): establishes the remote's punch
// srflx list and measures RTT between the two sides.
//
// Step 2 – fire rounds (up to punchMaxRounds): each round the caller sends
// punch-go and waits RTT/2; the callee fires immediately on receipt. Both sides
// simultaneously listen for incoming QUIC (via h.qListen / punchExpect) and
// dial to the peer's punch srflx using the host's main quicTr. The stable
// NAT mapping of port 4121 is reused across rounds.
//
// All established QUIC connections are delivered to outCh as they arrive.
// outCh is closed when no more connections are expected (all rounds finished or
// ctx cancelled). The caller must drain outCh fully; each received punchWin's
// teardown must be called when the connection is no longer needed.
// punchDial returns a non-nil error only if setup (address / handshake) fails.
func (h *Host) punchDial(
	ctx context.Context,
	sess *iceSession,
	controlling bool,
	localCert tls.Certificate,
	expectRemote a2al.Address,
	qcfg *quic.Config,
	outCh chan<- punchWin,
	onRound1Fired func(),
) error {
	return h.punchDialWithOptions(ctx, sess, controlling, localCert, expectRemote, qcfg, outCh, onRound1Fired, nil)
}

func (h *Host) punchDialWithOptions(
	ctx context.Context,
	sess *iceSession,
	controlling bool,
	localCert tls.Certificate,
	expectRemote a2al.Address,
	qcfg *quic.Config,
	outCh chan<- punchWin,
	onRound1Fired func(),
	opts *punchDialOptions,
) error {
	var firedOnce sync.Once
	notifyRound1Fired := func() {
		firedOnce.Do(func() {
			h.noteLocalPortBurn()
			if onRound1Fired != nil {
				onRound1Fired()
			}
		})
	}
	if expectRemote == (a2al.Address{}) {
		notifyRound1Fired()
		return fmt.Errorf("punch: expectRemote not set")
	}

	localPort := h.QUICLocalAddr().Port
	buildLocalPunchOffer := func(pctx context.Context) ([]string, uint8, error) {
		localAddrs, hasTrustedV4, dynamicPort := h.punchLocalAddrs(pctx)
		if len(localAddrs) == 0 {
			return nil, 0, fmt.Errorf("punch: cannot determine external QUIC address (natsense not ready)")
		}
		localNat := h.sense.InferNATType()
		// Handshake-only hint (never mutates PublishNatType / EndpointRecord):
		// when the host lacks a stable external port mapping and either has live
		// multi-port evidence or a remapped dynamic same-socket port, advertise
		// NATSymmetric in punch-init/ack so the peer sprays around our reflex port.
		if (localNat == natsense.NATFullCone && h.sense.HasMultiPortEvidence()) ||
			(!hasTrustedV4 && !h.hasStableLocalPortMapping() && (h.sense.HasMultiPortEvidence() || (h.stunProber != nil && dynamicPort > 0 && dynamicPort != localPort))) {
			localNat = natsense.NATSymmetric
		}
		h.log.Debug("punch: local addrs", "component", "punch",
			"controlling", controlling, "addrs", localAddrs, "nat", localNat,
			"trusted_v4", hasTrustedV4, "dyn_port", dynamicPort)
		return localAddrs, localNat, nil
	}

	// --- Address exchange ---
	// Caller builds its offer right before sending punch-init; Callee waits for
	// punch-init first and builds its offer right before replying punch-ack so
	// Callee's sampled address does not age during Caller's punch-init transit.
	hsCtx, hsCancel := context.WithTimeout(ctx, punchHandshakeTimeout)
	defer hsCancel()

	var remoteSrflxes []string
	var remoteNat uint8
	var rttMs int64
	var hsErr error

	if controlling {
		localAddrs, localNat, lErr := buildLocalPunchOffer(hsCtx)
		if lErr != nil {
			notifyRound1Fired()
			return lErr
		}
		remoteSrflxes, remoteNat, rttMs, hsErr = punchCallerHandshake(hsCtx, sess, localAddrs, localNat)
	} else {
		remoteSrflxes, remoteNat, hsErr = punchCalleeHandshake(hsCtx, sess, buildLocalPunchOffer)
	}
	if hsErr != nil {
		notifyRound1Fired()
		h.log.Debug("punch: handshake failed", "component", "punch",
			"controlling", controlling, "err", hsErr)
		return fmt.Errorf("punch handshake: %w", hsErr)
	}
	if controlling {
		h.log.Debug("punch: handshake ok", "component", "punch",
			"remote_srflx", remoteSrflxes, "remote_nat", remoteNat, "rtt_ms", rttMs)
	} else {
		h.log.Debug("punch: handshake ok", "component", "punch",
			"remote_srflx", remoteSrflxes, "remote_nat", remoteNat)
	}

	// --- Fire rounds (async) ---
	clientTLS, tlsErr := quicClientTLSWithCert(localCert, expectRemote)
	if tlsErr != nil {
		notifyRound1Fired()
		return fmt.Errorf("punch: client tls: %w", tlsErr)
	}

	allowSecondarySpray := h.hasStableLocalPortMapping()
	fireTargets := buildPunchFireTargets(remoteSrflxes, remoteNat, allowSecondarySpray)
	if remoteNat == natsense.NATSymmetric && len(fireTargets) > len(remoteSrflxes) {
		h.log.Debug("punch: remote symmetric NAT, spraying ports",
			"component", "punch", "controlling", controlling,
			"base", firstV4SrflxAddr(remoteSrflxes), "spread", punchSymmetricSpread,
			"secondary_spray", allowSecondarySpray && len(remoteSrflxes) >= 3,
			"n_targets", len(fireTargets))
	}

	// Register for incoming connections from expectRemote via h.qListen.
	// Accept() routes matching connections here; unregister runs in the driver
	// goroutine so the subscription stays valid for the full fire-round lifetime
	// without colliding with concurrent local sessions to the same peer.
	punchCh := make(chan quic.Connection, 4)
	unregisterPunch := h.registerPunchExpect(expectRemote, punchCh)

	// Total budget for the fire stage caps both rounds plus the inter-round gap.
	phase2Budget := punchRetryDelay + time.Duration(punchMaxRounds)*punchFireTimeout + time.Second
	phase2Ctx, phase2Cancel := context.WithTimeout(ctx, phase2Budget)

	// winCh buffers connections from the concurrent accept and dial goroutines.
	// Capacity: len(fireTargets) dial wins + cap(punchCh) incoming wins (4) + 1 spare.
	winCh := make(chan punchWin, 1+len(fireTargets)+4)

	// sendersWG tracks every goroutine that may write to winCh.
	// The driver uses it to know when winCh is permanently idle so it can
	// drain and close any connections that arrived after the driver stopped
	// reading (e.g. a dial that completed just after the 100 ms drain window).
	var sendersWG sync.WaitGroup

	// Accept goroutine: continuously routes all incoming punch connections from
	// punchCh (fed by host.Accept) into winCh for the full fire-round lifetime.
	// A loop is used so that connections from both directions (callee's fire and
	// caller's fire) are all forwarded; the driver decides which ones to send to
	// outCh. Exits when phase2Ctx is cancelled at end of driver goroutine.
	sendersWG.Add(1)
	go func() {
		defer sendersWG.Done()
		for {
			select {
			case qc := <-punchCh:
				ra, _ := qc.RemoteAddr().(*net.UDPAddr)
				winCh <- punchWin{qc: qc, peer: ra, teardown: func() {}}
			case <-phase2Ctx.Done():
				return
			}
		}
	}()

	handleStray := func(stray punchWin) {
		if opts != nil && opts.onStray != nil {
			opts.onStray(stray)
			return
		}
		if stray.qc != nil {
			_ = stray.qc.CloseWithError(0, "punch: orphaned connection cleanup")
		}
		if stray.teardown != nil {
			stray.teardown()
		}
	}

	// Fire-round driver goroutine: runs fire rounds and forwards wins to outCh.
	// Defer execution order (LIFO):
	//  1. phase2Cancel()    — stop accept goroutine and cancel in-flight dials
	//  2. unregisterPunch() — immediately stop capturing new inbound conns for
	//                         this remote (no linger window that could hijack
	//                         Mode A on nodeAddr; late reverse Mode B conns
	//                         route via Host.Accept -> Stream 0 verification)
	//  3. close(outCh)      — unblock caller immediately after first win
	//  4. sendersWG.Wait() + drain winCh & punchCh into handleStray
	//  5. notifyRound1Fired()
	go func() {
		defer notifyRound1Fired()
		defer func() {
			// Runs AFTER phase2Cancel, unregisterPunch, and close(outCh) (LIFO).
			// Wait for the accept goroutine and all dial goroutines to exit, then
			// synchronously drain winCh and any connection buffered in punchCh
			// before unregisterPunch ran so nothing leaks or gets dropped.
			sendersWG.Wait()
			for {
				select {
				case stray := <-winCh:
					handleStray(stray)
				default:
					goto drainPunchCh
				}
			}
		drainPunchCh:
			for {
				select {
				case qc := <-punchCh:
					ra, _ := qc.RemoteAddr().(*net.UDPAddr)
					handleStray(punchWin{qc: qc, peer: ra, teardown: func() {}})
				default:
					return
				}
			}
		}()
		defer close(outCh)
		defer unregisterPunch()
		defer phase2Cancel()

		for round := 0; round < punchMaxRounds; round++ {
			if round > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(punchRetryDelay):
				}
			}

			h.log.Debug("punch: fire round", "component", "punch",
				"controlling", controlling, "round", round+1, "targets", remoteSrflxes)

			// Sync: caller sends punch-go and waits RTT/2; callee fires on receipt.
			if controlling {
				if wErr := sess.writeFrame(ctx, signaling.Frame{T: "punch-go"}); wErr != nil {
					h.log.Debug("punch: send punch-go failed", "component", "punch", "round", round+1, "err", wErr)
					return
				}
				if half := time.Duration(rttMs/2) * time.Millisecond; half > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(half):
					}
				}
			} else {
				waitCtx, waitCancel := context.WithTimeout(ctx, punchGoWaitTimeout)
				_, waitErr := punchRecvFrame(waitCtx, sess.punchCh, "punch-go")
				waitCancel()
				if waitErr != nil {
					h.log.Debug("punch: wait punch-go failed", "component", "punch", "round", round+1, "err", waitErr)
					return
				}
			}

			// Fire: dial all targets in parallel via the host's main quicTr;
			// race against the incoming accept from punchCh / punchExpect.
			h.noteLocalPortBurn()
			fireCtx, fireCancel := context.WithTimeout(phase2Ctx, punchFireTimeout)
			for _, srflxStr := range fireTargets {
				srflxStr := srflxStr
				sendersWG.Add(1)
				go func() {
					defer sendersWG.Done()
					// Use "udp" (not "udp4") so that v6 srflx targets from
					// dual-stack peers can also be resolved and dialled.
					addr, rErr := net.ResolveUDPAddr("udp", srflxStr)
					if rErr != nil {
						return
					}
					dialedQC, dErr := h.quicTr.Dial(fireCtx, addr, clientTLS, qcfg)
					if dErr != nil {
						return
					}
					ra, _ := dialedQC.RemoteAddr().(*net.UDPAddr)
					winCh <- punchWin{qc: dialedQC, peer: ra, teardown: func() {}}
				}()
			}
			if round == 0 && onRound1Fired != nil {
				go func() {
					t := time.NewTimer(20 * time.Millisecond)
					defer t.Stop()
					select {
					case <-fireCtx.Done():
					case <-t.C:
					}
					notifyRound1Fired()
				}()
			}

			select {
			case w := <-winCh:
				fireCancel()
				h.log.Debug("punch: connection established", "component", "punch",
					"controlling", controlling, "round", round+1, "peer", w.peer)
				select {
				case outCh <- w:
				case <-phase2Ctx.Done():
					handleStray(w)
					return
				}

				// Forward every subsequent win until the fire-round budget expires.
				// Both directions fire simultaneously; additional connections may
				// arrive from sprayed ports or the reverse-direction dial. Keeping
				// all of them gives the upper layer (onConn) maximum fallback candidates
				// in case the first connection's data-channel handshake fails.
				// Unfowarded wins are not closed here: the QUIC transport holds them
				// and they idle out naturally (per the "don't discard live connections" principle).
				for {
					select {
					case w2 := <-winCh:
						h.log.Debug("punch: additional connection established", "component", "punch",
							"controlling", controlling, "peer", w2.peer)
						select {
						case outCh <- w2:
						case <-phase2Ctx.Done():
							handleStray(w2)
							return
						}
					case <-phase2Ctx.Done():
						return
					}
				}

			case <-fireCtx.Done():
				fireCancel()
				h.log.Debug("punch: fire timeout", "component", "punch",
					"controlling", controlling, "round", round+1)
			}
		}
		// All rounds exhausted without any connection.
	}()

	return nil
}

// punchCallerHandshake sends punch-init (with localNat) and waits for punch-ack.
// Returns the remote's srflx addresses, remote's self-reported NAT type, and RTT in ms.
func punchCallerHandshake(ctx context.Context, sess *iceSession, localAddrs []string, localNat uint8) (remoteSrflxes []string, remoteNat uint8, rttMs int64, err error) {
	initTs := time.Now().UnixMilli()
	if err = sess.writeFrame(ctx, signaling.Frame{
		T:     "punch-init",
		Addrs: localAddrs,
		Ts:    initTs,
		Nat:   localNat,
	}); err != nil {
		return nil, 0, 0, fmt.Errorf("send punch-init: %w", err)
	}

	ack, err := punchRecvFrame(ctx, sess.punchCh, "punch-ack")
	if err != nil {
		return nil, 0, 0, fmt.Errorf("recv punch-ack: %w", err)
	}

	rtt := time.Now().UnixMilli() - ack.Ts // ack echoes our initTs verbatim
	if ack.AckDelay > 0 {
		rtt -= ack.AckDelay
	}
	if rtt < 0 {
		rtt = 0
	}
	return ack.Addrs, ack.Nat, rtt, nil
}

// punchCalleeHandshake waits for punch-init, builds localAddrs/localNat right
// before replying punch-ack, echoes initFr.Ts verbatim, and reports local
// offer-build latency via AckDelay so updated callers measure pure wire RTT.
func punchCalleeHandshake(ctx context.Context, sess *iceSession, buildOffer func(context.Context) ([]string, uint8, error)) (remoteSrflxes []string, remoteNat uint8, err error) {
	initFr, err := punchRecvFrame(ctx, sess.punchCh, "punch-init")
	if err != nil {
		return nil, 0, fmt.Errorf("recv punch-init: %w", err)
	}
	recvAt := time.Now()

	localAddrs, localNat, err := buildOffer(ctx)
	if err != nil {
		return nil, 0, err
	}
	ackDelayMs := max(int64(0), time.Since(recvAt).Milliseconds())

	if err = sess.writeFrame(ctx, signaling.Frame{
		T:        "punch-ack",
		Addrs:    localAddrs,
		Ts:       initFr.Ts, // echo caller timestamp verbatim
		AckDelay: ackDelayMs,
		Nat:      localNat,
	}); err != nil {
		return nil, 0, fmt.Errorf("send punch-ack: %w", err)
	}

	return initFr.Addrs, initFr.Nat, nil
}

// punchRecvFrame reads from ch until a frame of wantType arrives or ctx is done.
// Frames of unexpected types are silently dropped.
func punchRecvFrame(ctx context.Context, ch <-chan signaling.Frame, wantType string) (signaling.Frame, error) {
	for {
		select {
		case <-ctx.Done():
			return signaling.Frame{}, fmt.Errorf("waiting for %s: %w", wantType, ctx.Err())
		case fr := <-ch:
			if fr.T == wantType {
				return fr, nil
			}
		}
	}
}
