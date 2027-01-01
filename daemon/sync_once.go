// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
	"github.com/a2al/a2al/config"
	"github.com/a2al/a2al/group"
	"github.com/a2al/a2al/host"
	"github.com/a2al/a2al/internal/logedge"
	"github.com/a2al/a2al/protocol"
)

const (
	defaultSyncOnceTimeout = 45 * time.Second
	defaultMailboxTimeout  = 10 * time.Second
	syncPeerCustodyConc    = 3
	syncPeerCustodyTimeout = 10 * time.Second
	syncGroupConc          = 3
	syncGroupTimeout       = 15 * time.Second
	syncPreviewMaxRunes    = 120
)

// SyncOptions configures a single synchronous background pull built on top of
// QuickSession. JSON tags match the mobile.SyncOnce optsJSON contract.
type SyncOptions struct {
	DataDir          string               `json:"data_dir,omitempty"`
	CfgPath          string               `json:"-"`
	Override         func(*config.Config) `json:"-"`
	Log              *slog.Logger         `json:"-"`
	SkipBootstrap    bool                 `json:"-"`
	BootstrapTimeout time.Duration        `json:"-"`

	// TimeoutMs caps the total SyncOnce execution time in milliseconds.
	// When <= 0 and ctx has no deadline, defaults to 45 s.
	TimeoutMs int `json:"timeout_ms,omitempty"`
	// AIDs restricts sync to the listed local AIDs. Empty syncs the node AID
	// and every registered agent in agents.json.
	AIDs []string `json:"aids,omitempty"`
	// SyncCustody pulls inbound envelopes from bound own custodians. Default true.
	SyncCustody *bool `json:"sync_custody,omitempty"`
	// CheckOfflinePeers checks mutual contacts' declared custodians for
	// single-sided staged envelopes via bounded direct pickup. Default true.
	CheckOfflinePeers *bool `json:"check_offline_peers,omitempty"`
	// SyncGroups runs one bounded align round per local group replica. Default true.
	SyncGroups *bool `json:"sync_groups,omitempty"`
	// SyncMailbox refreshes DHT mailbox records non-destructively (consume=false).
	// Default false (opt-in low-frequency check).
	SyncMailbox *bool `json:"sync_mailbox,omitempty"`
	// MailboxTimeoutMs bounds the optional DHT mailbox refresh. Default 10000 ms.
	MailboxTimeoutMs int `json:"mailbox_timeout_ms,omitempty"`
}

// SyncResult is the factual summary returned by SyncOnce.
// No UI formatting, notification dedup watermarks, or address-book aliases are
// embedded here; callers read DataDir/address_book.json directly if needed.
type SyncResult struct {
	OK            bool              `json:"ok"`
	SkippedReason string            `json:"skipped_reason,omitempty"`
	DurationMs    int64             `json:"duration_ms"`
	BootstrapMs   int64             `json:"bootstrap_ms"`
	DHTPeers      int               `json:"dht_peers"`
	Errors        []string          `json:"errors,omitempty"`
	Agents        []SyncAgentResult `json:"agents,omitempty"`
}

// SyncAgentResult holds factual sync deltas for one local AID.
type SyncAgentResult struct {
	AID                string            `json:"aid"`
	CustodyFetched     int               `json:"custody_fetched"`
	CustodyAckedStaged int               `json:"custody_acked_staged"`
	PeerCustodyFetched int               `json:"peer_custody_fetched"`
	InvitesCount       int               `json:"invites_count"`
	NewInvites         int               `json:"new_invites"`
	Chats              []SyncChatDelta   `json:"chats,omitempty"`
	Groups             []SyncGroupDelta  `json:"groups,omitempty"`
	MailboxChecked     bool              `json:"mailbox_checked"`
	MailboxItems       []SyncMailboxItem `json:"mailbox_items,omitempty"`
}

// SyncChatDelta reports one peer conversation with unread or newly arrived messages.
type SyncChatDelta struct {
	Peer           string `json:"peer"`
	NewCount       int    `json:"new_count"`
	UnreadCount    int    `json:"unread_count"`
	LatestInSeq    uint64 `json:"latest_in_seq,omitempty"`
	LatestKind     string `json:"latest_kind,omitempty"`
	LatestPreview  string `json:"latest_preview,omitempty"`
	LatestFileName string `json:"latest_file_name,omitempty"`
	LatestTs       int64  `json:"latest_ts,omitempty"`
}

// SyncGroupDelta reports one local group replica with unread or newly arrived entries.
type SyncGroupDelta struct {
	GroupID       string `json:"group_id"`
	Title         string `json:"title,omitempty"`
	NewCount      int    `json:"new_count"`
	UnreadCount   uint64 `json:"unread_count"`
	MaxSeq        uint64 `json:"max_seq"`
	Mentioned     bool   `json:"mentioned"`
	LatestAuthor  string `json:"latest_author,omitempty"`
	LatestPreview string `json:"latest_preview,omitempty"`
}

// SyncMailboxItem is one unconsumed, decryptable DHT mailbox note (consume=false).
type SyncMailboxItem struct {
	MsgID string `json:"msg_id"`
	From  string `json:"from"`
	Ts    int64  `json:"ts"`
}

func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// SyncOnce opens a short-lived QuickSession, pulls custody envelopes,
// peer custodian drops, group replicas, and optional DHT mailbox notes into
// local stores, closes in strict order, and returns a factual SyncResult.
// It does not start Daemon.Run, background loops, config writes, or DHT publishing.
func SyncOnce(ctx context.Context, opts SyncOptions) (*SyncResult, error) {
	started := time.Now()
	if opts.DataDir == "" {
		return nil, errors.New("sync once: DataDir is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var runCancel context.CancelFunc
	if opts.TimeoutMs > 0 {
		ctx, runCancel = context.WithTimeout(ctx, time.Duration(opts.TimeoutMs)*time.Millisecond)
	} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		ctx, runCancel = context.WithTimeout(ctx, defaultSyncOnceTimeout)
	}
	if runCancel != nil {
		defer runCancel()
	}

	qs, err := OpenQuickSession(ctx, QuickSessionOptions{
		DataDir:          opts.DataDir,
		CfgPath:          opts.CfgPath,
		Override:         opts.Override,
		Log:              opts.Log,
		SkipLock:         false,
		SkipBootstrap:    opts.SkipBootstrap,
		BootstrapTimeout: opts.BootstrapTimeout,
	})
	if err != nil {
		elapsed := time.Since(started).Milliseconds()
		if errors.Is(err, ErrDataDirLocked) {
			return &SyncResult{
				OK:            false,
				SkippedReason: "data_dir_locked",
				DurationMs:    elapsed,
			}, nil
		}
		if errors.Is(err, context.Canceled) {
			return &SyncResult{
				OK:            false,
				SkippedReason: "canceled",
				DurationMs:    elapsed,
			}, nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return &SyncResult{
				OK:            false,
				SkippedReason: "timeout",
				DurationMs:    elapsed,
				Errors:        []string{err.Error()},
			}, nil
		}
		return nil, err
	}

	syncCustody := boolOrDefault(opts.SyncCustody, true)
	checkOfflinePeers := boolOrDefault(opts.CheckOfflinePeers, true)
	syncGroups := boolOrDefault(opts.SyncGroups, true)
	syncMailbox := boolOrDefault(opts.SyncMailbox, false)
	mailboxTimeout := defaultMailboxTimeout
	if opts.MailboxTimeoutMs > 0 {
		mailboxTimeout = time.Duration(opts.MailboxTimeoutMs) * time.Millisecond
	}

	d := newSyncOnlyDaemon(qs, syncMailbox)
	defer func() {
		// Tear down in strict order before releasing the DataDir lock:
		// connPool, mailbox flush, group stores, custody manager, then QuickSession.
		if d.connPool != nil {
			d.connPool.Close()
		}
		if d.mboxStore != nil {
			if ferr := d.mboxStore.Flush(); ferr != nil && d.log != nil {
				d.log.Warn("sync once: mailbox flush error", "err", ferr)
			}
		}
		if d.groups != nil {
			d.groups.CloseAll()
		}
		d.closeCustody()
		_ = qs.Close()
	}()

	res := &SyncResult{
		OK:          true,
		BootstrapMs: qs.BootstrapElapsed().Milliseconds(),
		DHTPeers:    qs.DHTPeers(),
	}
	if !opts.SkipBootstrap && !qs.BootstrapOK() && res.DHTPeers == 0 {
		res.OK = false
		res.SkippedReason = "bootstrap_failed"
		res.Errors = append(res.Errors, "fast bootstrap reached 0 peers")
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}

	var errMu sync.Mutex
	addErr := func(msg string) {
		errMu.Lock()
		res.Errors = append(res.Errors, msg)
		errMu.Unlock()
	}

	targets := selectSyncTargetAIDs(qs, opts.AIDs, addErr)
	res.Agents = make([]SyncAgentResult, 0, len(targets))

	for _, aid := range targets {
		if ctx.Err() != nil {
			break
		}
		ar := d.syncOneAgent(ctx, aid, syncCustody, checkOfflinePeers, syncGroups, syncMailbox, mailboxTimeout, addErr)
		res.Agents = append(res.Agents, ar)
	}

	res.DHTPeers = qs.DHTPeers()
	res.DurationMs = time.Since(started).Milliseconds()
	if errors.Is(ctx.Err(), context.Canceled) {
		res.OK = false
		res.SkippedReason = "canceled"
	}
	return res, nil
}

// newSyncOnlyDaemon wraps a QuickSession with minimal local stores and
// consumers for SyncOnce without starting Daemon.Run or background loops.
func newSyncOnlyDaemon(qs *QuickSession, openMailbox bool) *Daemon {
	cfgCopy := qs.Config()
	d := &Daemon{
		dataDir:       qs.dataDir,
		cfg:           &cfgCopy,
		log:           qs.log,
		h:             qs.h,
		reg:           qs.reg,
		nodeAddr:      qs.node,
		startedAt:     time.Now(),
		syncOnly:      true,
		bus:           NewEventBus(qs.log),
		heartbeatAt:   make(map[a2al.Address]time.Time),
		alignGroups:   make(map[alignGroupKey]*alignGroupState),
		alignPeers:    make(map[alignPeerKey]*alignPeerState),
		centerBuckets: make(map[a2al.Address]*tokenBucket),
		logEdge:       &logedge.Gate{Repeat: alignFailLogRepeat},
	}

	d.groups = newGroupManager(qs.dataDir, qs.log)
	d.initChat()
	d.initCard()
	d.initCustody()

	if openMailbox {
		storePath := filepath.Join(qs.dataDir, "mailbox_store.cbor")
		d.mboxStore = newMailboxStore(storePath, qs.log)
		if err := d.mboxStore.Load(); err != nil {
			qs.log.Warn("sync once: mailbox store load failed", "err", err)
		}
	}

	h := qs.h
	d.connPool = newModeAConnPool(func(ctx context.Context, local, remote a2al.Address, er *protocol.EndpointRecord, noRelay bool, user bool) (quic.Connection, bool, error) {
		opts := host.DialOptions{DisableRelay: noRelay, SkipNoAgentRetry: !user}
		if user {
			return h.ConnectUserFor(ctx, local, remote, er, opts)
		}
		return h.ConnectFromRecordFor(ctx, local, remote, er, opts)
	}, qs.log)
	// Cache verified pubkeys and serve reverse streams on outbound connections
	// without registering path-live flush hooks.
	d.connPool.setOnConnCached(func(local, remote a2al.Address, conn quic.Connection) {
		d.syncOpenedConn.Store(true)
		h.CacheVerifiedConnPubkey(remote, conn)
		go d.serveDialerReverseConn(local, remote, conn)
	})

	return d
}

func selectSyncTargetAIDs(qs *QuickSession, filter []string, addErr func(string)) []a2al.Address {
	allowed := make(map[a2al.Address]struct{})
	order := make([]a2al.Address, 0, 4)
	addLocal := func(a a2al.Address) {
		if a == (a2al.Address{}) {
			return
		}
		if _, ok := allowed[a]; ok {
			return
		}
		allowed[a] = struct{}{}
		order = append(order, a)
	}
	addLocal(qs.node)
	if qs.reg != nil {
		for _, e := range qs.reg.List() {
			if e != nil {
				addLocal(e.AID)
			}
		}
	}

	if len(filter) == 0 {
		return order
	}
	out := make([]a2al.Address, 0, len(filter))
	seen := make(map[a2al.Address]struct{}, len(filter))
	for _, raw := range filter {
		a, err := a2al.ParseAddress(strings.TrimSpace(raw))
		if err != nil {
			addErr(fmt.Sprintf("invalid aid %q: %v", raw, err))
			continue
		}
		if _, ok := allowed[a]; !ok {
			addErr(fmt.Sprintf("aid %s is not registered locally", a.String()))
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	return out
}

type chatBaseline struct {
	invitesBefore int
	lastInIdx     map[a2al.Address]uint64
}

func snapshotChatBaseline(st *chat.Store) chatBaseline {
	b := chatBaseline{
		lastInIdx: make(map[a2al.Address]uint64),
	}
	if st == nil {
		return b
	}
	b.invitesBefore = st.InPendingCount()
	for _, c := range st.Contacts() {
		if c.State == chat.StateBlocked {
			continue
		}
		b.lastInIdx[c.Peer] = scanLastInIdx(st, c.Peer, c.ReadIdx)
	}
	return b
}

func scanLastInIdx(st *chat.Store, peer a2al.Address, startAfter uint64) uint64 {
	var maxIdx uint64
	cursor := startAfter
	for {
		recs, scannedTo, more := st.Read(peer, cursor, 200)
		for _, r := range recs {
			if r.Dir == chat.DirIn && r.Idx > maxIdx {
				maxIdx = r.Idx
			}
		}
		if !more || scannedTo <= cursor {
			break
		}
		cursor = scannedTo
	}
	return maxIdx
}

func (d *Daemon) syncOneAgent(
	ctx context.Context,
	aid a2al.Address,
	syncCustody, checkOfflinePeers, syncGroups, syncMailbox bool,
	mailboxTimeout time.Duration,
	addErr func(string),
) SyncAgentResult {
	ar := SyncAgentResult{AID: aid.String()}

	// 1. Snapshot baselines before network sync.
	chatBase := snapshotChatBaseline(d.chats.peek(aid))

	var groupMetas []group.Meta
	groupBeforeSeq := make(map[[32]byte]uint64)
	if syncGroups && d.groups != nil {
		if metas, err := d.groups.List(aid); err == nil {
			groupMetas = metas
			for _, m := range metas {
				if s, oerr := d.groups.Open(aid, m.GroupID); oerr == nil {
					groupBeforeSeq[m.GroupID] = s.MaxSeq()
				}
			}
		} else {
			addErr(fmt.Sprintf("%s groups list: %v", aid.String(), err))
		}
	}

	// 2. Run requested outbound pulls concurrently, bounded by ctx.
	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		ownFetched  int
		ownAcked    int
		peerFetched int
		mboxChecked bool
		mboxItems   []SyncMailboxItem
	)

	if syncCustody {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fetched, acked, err := d.syncOwnCustodians(ctx, aid)
			mu.Lock()
			ownFetched = fetched
			ownAcked = acked
			mu.Unlock()
			if err != nil && !errors.Is(err, context.Canceled) {
				addErr(fmt.Sprintf("%s custody sync: %v", aid.String(), err))
			}
		}()
	}

	if checkOfflinePeers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := d.syncPeerCustodiansDirect(ctx, aid, addErr)
			mu.Lock()
			peerFetched = n
			mu.Unlock()
		}()
	}

	if syncGroups && len(groupMetas) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d.syncGroupsOnce(ctx, aid, groupMetas)
		}()
	}

	if syncMailbox && d.mboxStore != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mctx, mcancel := context.WithTimeout(ctx, mailboxTimeout)
			defer mcancel()
			_, err := d.refreshMailbox(mctx, aid)
			if err != nil && !errors.Is(err, context.Canceled) {
				addErr(fmt.Sprintf("%s mailbox refresh: %v", aid.String(), err))
			}
			items := d.listMailboxItemsNonConsuming(aid)
			mu.Lock()
			mboxChecked = true
			mboxItems = items
			mu.Unlock()
		}()
	}

	wg.Wait()

	// Drain peer-initiated reverse streams before collecting deltas and closing the pool.
	if d.syncOpenedConn.Swap(false) || d.activeReverseStreams.Load() > 0 {
		d.drainSyncOnceReverseStreams(ctx)
	}

	ar.CustodyFetched = ownFetched
	ar.CustodyAckedStaged = ownAcked
	ar.PeerCustodyFetched = peerFetched
	ar.MailboxChecked = mboxChecked
	ar.MailboxItems = mboxItems

	// 3. Collect factual chat deltas from local chat.Store.
	if st := d.chats.peek(aid); st != nil {
		ar.InvitesCount = st.InPendingCount()
		if diff := ar.InvitesCount - chatBase.invitesBefore; diff > 0 {
			ar.NewInvites = diff
		}
		ar.Chats = collectChatDeltas(st, chatBase)
	}

	// 4. Collect factual group deltas from local group.Store.
	if len(groupMetas) > 0 && d.groups != nil {
		ar.Groups = d.collectGroupDeltas(aid, groupMetas, groupBeforeSeq)
	}

	return ar
}

// Bounds for draining peer-initiated reverse streams after outbound pulls finish.
var (
	syncOnceReverseGrace    = 250 * time.Millisecond
	syncOnceReverseDrainMax = 3 * time.Second
)

func (d *Daemon) drainSyncOnceReverseStreams(ctx context.Context) {
	if d == nil || syncOnceReverseDrainMax <= 0 {
		return
	}
	start := time.Now()
	deadline := start.Add(syncOnceReverseDrainMax)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	for {
		now := time.Now()
		if now.After(deadline) || ctx.Err() != nil {
			return
		}
		if d.activeReverseStreams.Load() == 0 {
			last := start
			if ns := d.lastReverseActivity.Load(); ns > 0 {
				if t := time.Unix(0, ns); t.After(last) {
					last = t
				}
			}
			if now.Sub(last) >= syncOnceReverseGrace {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// syncPeerCustodiansDirect queries mutual contacts' declared custodians for
// single-sided staged envelopes without direct chat.pull dials.
func (d *Daemon) syncPeerCustodiansDirect(ctx context.Context, local a2al.Address, addErr func(string)) int {
	if d.custody == nil || d.h == nil {
		return 0
	}
	cs := d.custody.peekClientStore(local)
	if cs == nil {
		return 0
	}
	peers := cs.AllPeersWithRoutes()
	if len(peers) == 0 {
		return 0
	}
	st := d.chats.peek(local)

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		total int
		sem   = make(chan struct{}, syncPeerCustodyConc)
	)
loop:
	for _, pr := range peers {
		if ctx.Err() != nil {
			break
		}
		peer, err := a2al.ParseAddress(pr.Peer)
		if err != nil || peer == local || d.isLocalAID(peer) {
			continue
		}
		if st != nil {
			e, ok := st.Get(peer)
			if !ok || e.State != chat.StateMutual {
				continue
			}
		}
		if conn, _ := d.liveChatConn(local, peer); conn != nil {
			continue
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(p a2al.Address) {
			defer wg.Done()
			defer func() { <-sem }()
			pctx, pcancel := context.WithTimeout(ctx, syncPeerCustodyTimeout)
			defer pcancel()
			n, perr := d.pickupFromPeerCustodian(pctx, local, p)
			if perr != nil && !errors.Is(perr, context.Canceled) {
				addErr(fmt.Sprintf("%s peer custody %s: %v", local.String(), p.String(), perr))
				return
			}
			if n > 0 {
				mu.Lock()
				total += n
				mu.Unlock()
			}
		}(peer)
	}
	wg.Wait()
	return total
}

func (d *Daemon) syncGroupsOnce(ctx context.Context, aid a2al.Address, metas []group.Meta) {
	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, syncGroupConc)
	)
loop:
	for _, m := range metas {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break loop
		}
		wg.Add(1)
		go func(gid [32]byte) {
			defer wg.Done()
			defer func() { <-sem }()
			gctx, gcancel := context.WithTimeout(ctx, syncGroupTimeout)
			defer gcancel()
			d.alignRound(gctx, aid, gid)
		}(m.GroupID)
	}
	wg.Wait()
}

func (d *Daemon) listMailboxItemsNonConsuming(aid a2al.Address) []SyncMailboxItem {
	if d.mboxStore == nil || d.h == nil {
		return nil
	}
	unconsumed, err := d.mboxStore.GetUnconsumed(aid)
	if err != nil || len(unconsumed) == 0 {
		return nil
	}
	items := make([]SyncMailboxItem, 0, len(unconsumed))
	for _, entry := range unconsumed {
		msgID := MsgIDFromRecord(entry.Record)
		msg, decErr := d.h.DecryptMailboxRecordFor(aid, entry.Record)
		if decErr != nil {
			continue // consume=false: leave undecryptable records intact
		}
		tsMs := int64(entry.Record.Timestamp) * 1000
		if tsMs == 0 && entry.ReceivedAt > 0 {
			tsMs = entry.ReceivedAt * 1000
		}
		items = append(items, SyncMailboxItem{
			MsgID: hex.EncodeToString(msgID[:]),
			From:  msg.Sender.String(),
			Ts:    tsMs,
		})
	}
	return items
}

func collectChatDeltas(st *chat.Store, base chatBaseline) []SyncChatDelta {
	contacts := st.Contacts()
	deltas := make([]SyncChatDelta, 0)
	for _, c := range contacts {
		if c.State == chat.StateBlocked {
			continue
		}
		prevIdx := base.lastInIdx[c.Peer]
		unread := st.UnreadCount(c.Peer)

		// Scan from min(ReadIdx, prevIdx) so we capture both newly arrived
		// incoming entries and the latest unread incoming message.
		startAfter := c.ReadIdx
		if prevIdx > 0 && prevIdx < startAfter {
			startAfter = prevIdx
		}
		newCount := 0
		var latest chat.Rec
		hasLatest := false
		cursor := startAfter
		for {
			recs, scannedTo, more := st.Read(c.Peer, cursor, 200)
			for _, r := range recs {
				if r.Dir != chat.DirIn {
					continue
				}
				if r.Idx > prevIdx {
					newCount++
				}
				latest = r
				hasLatest = true
			}
			if !more || scannedTo <= cursor {
				break
			}
			cursor = scannedTo
		}

		if newCount == 0 && unread == 0 {
			continue
		}
		delta := SyncChatDelta{
			Peer:        c.Peer.String(),
			NewCount:    newCount,
			UnreadCount: unread,
		}
		if hasLatest {
			delta.LatestInSeq = latest.Seq
			delta.LatestKind = latest.Kind
			delta.LatestTs = latest.TS
			if latest.Kind == chat.KindFile {
				delta.LatestFileName = latest.Name
			} else {
				delta.LatestPreview = truncateRunes(latest.Body, syncPreviewMaxRunes)
			}
		}
		deltas = append(deltas, delta)
	}
	slices.SortFunc(deltas, func(a, b SyncChatDelta) int {
		if a.LatestTs != b.LatestTs {
			if a.LatestTs > b.LatestTs {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Peer, b.Peer)
	})
	return deltas
}

func (d *Daemon) collectGroupDeltas(aid a2al.Address, metas []group.Meta, beforeSeq map[[32]byte]uint64) []SyncGroupDelta {
	deltas := make([]SyncGroupDelta, 0)
	for _, m := range metas {
		s, err := d.groups.Open(aid, m.GroupID)
		if err != nil {
			continue
		}
		maxSeq := s.MaxSeq()
		prevSeq := beforeSeq[m.GroupID]
		unread := s.UnreadCount(aid)

		newCount := 0
		mentioned := false
		var latest group.EntryRead
		hasLatest := false

		// Scan newly arrived entries for newCount, mentioned, and latest entry.
		if maxSeq > prevSeq {
			cursor := prevSeq
			for {
				batch, scannedTo, more, rerr := s.Read(cursor, 200, group.ReadFilter{})
				if rerr != nil {
					break
				}
				for _, er := range batch {
					if er.Author == aid {
						continue
					}
					newCount++
					if slices.Contains(er.To, aid) {
						mentioned = true
					}
					latest = er
					hasLatest = true
				}
				if !more || scannedTo <= cursor {
					break
				}
				cursor = scannedTo
			}
		}

		if newCount == 0 && unread == 0 {
			continue
		}

		// If nothing new arrived during this run but unread entries already exist,
		// inspect unread tail to populate latest_author / latest_preview / mentioned.
		if !hasLatest && unread > 0 {
			cursor := s.ReadCursor()
			for {
				batch, scannedTo, more, rerr := s.Read(cursor, 200, group.ReadFilter{})
				if rerr != nil {
					break
				}
				for _, er := range batch {
					if er.Author == aid {
						continue
					}
					if slices.Contains(er.To, aid) {
						mentioned = true
					}
					latest = er
					hasLatest = true
				}
				if !more || scannedTo <= cursor {
					break
				}
				cursor = scannedTo
			}
		}

		delta := SyncGroupDelta{
			GroupID:     hex.EncodeToString(m.GroupID[:]),
			Title:       s.Meta().Title,
			NewCount:    newCount,
			UnreadCount: unread,
			MaxSeq:      maxSeq,
			Mentioned:   mentioned,
		}
		if hasLatest {
			delta.LatestAuthor = latest.Author.String()
			if latest.Kind == "msg" && len(latest.Body) > 0 {
				delta.LatestPreview = truncateRunes(string(latest.Body), syncPreviewMaxRunes)
			}
		}
		deltas = append(deltas, delta)
	}
	return deltas
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}
