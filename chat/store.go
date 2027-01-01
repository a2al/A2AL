// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

// Package chat is the local roster and per-peer linear log for AID-to-AID
// messaging. It has no network of its own.
package chat

import (
	"bytes"
	crand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/a2al/a2al"
	"github.com/fxamacker/cbor/v2"
)

const (
	StateOutPending = "out_pending"
	StateInPending  = "in_pending"
	StateMutual     = "mutual"
	StateBlocked    = "blocked"

	DirOut = "out"
	DirIn  = "in"

	StatusLocal = "local"
	StatusSent  = "sent"
	StatusIn    = "in"

	KindText = "text"
	KindFile = "file"

	PendingCap           = 32
	IgnoreTTL            = 72 * time.Hour
	DingMerge            = time.Hour
	NoteMaxRunes         = 80
	DefaultLimit         = 50
	DefaultMaxLoadedLogs = 64
	PurposeInvite        = "chat.invite"
	PowMaxAge            = 24 * time.Hour
)

var (
	ErrSelf        = errors.New("chat: cannot message the same identity as both aid and peer")
	ErrNotFriends  = errors.New("not_friends: the peer is not on this identity's chat list — call chat_request first")
	ErrAlready     = errors.New("chat: already requested or friends — check chat_contacts")
	ErrBlocked     = errors.New("chat: this peer is blocked — remove the block before messaging or requesting")
	ErrNotPending  = errors.New("chat: no pending invite for this peer — check chat_contacts (use chat_remove or chat_block if already friends)")
	ErrPendingFull = errors.New("chat: pending invite list is full — accept or refuse pending invites from chat_contacts first")
	ErrHasInbound  = errors.New("chat: inbound invite already pending — call chat_accept or chat_refuse")
	ErrBadState    = errors.New("chat: invalid roster state — check chat_contacts")
	ErrSignaling   = errors.New("chat: signaling not delivered — check peer reachability and retry")
)

type RosterEntry struct {
	Peer    a2al.Address
	State   string
	Since   int64
	Note    string
	DingAt  int64
	ReadIdx uint64 // exclusive local log index already marked read
}

type Rec struct {
	// Epoch identifies one outbound per-peer log instance (random non-zero 53-bit ID).
	// Seq is strictly contiguous 1, 2, 3... within Epoch so receivers can detect gaps
	// while wipe/reinstall/re-add/multi-device instances never collide.
	Epoch          uint64
	Seq            uint64
	Dir            string
	TS             int64
	Kind           string
	Body           string
	Ref            [32]byte
	Name           string
	Size           int64
	Status         string
	Author         a2al.Address
	Grant          string
	LegacyConflict bool
	Idx            uint64 // 1-based local log index; set on Read, not stored
}

type Store struct {
	dir string
	mu  sync.Mutex
	now func() time.Time

	roster        map[a2al.Address]RosterEntry
	logs          map[a2al.Address]*peerLog
	maxLoadedLogs int
	accessSeq     uint64
}

type peerLog struct {
	metas        []recMeta
	inDedup      map[inDedupKey][]int // (author, epoch, seq) -> indices in metas
	outIndex     map[outKey]int       // (epoch, seq) -> index in metas
	prunedMaxSeq map[prunedKey]uint64 // highest pruned inbound Seq per (author, epoch)
	unsent       []int                // indices of DirOut && StatusLocal entries in metas order
	maxInSeq     uint64               // cached max inbound Seq across all epochs
	baseIdx      uint64               // number of pruned leading entries (0 when unpruned)
	logEnd       int64                // byte offset for next append in messages.log
	lastAccess   uint64               // monotonic LRU access counter
	epoch        uint64
	next         uint64
	legacyEpoch  bool // in-memory derived state; true for upgraded legacy logs until peer sends Epoch != 0
}

type rosterFile struct {
	Entries []rosterWire `cbor:"1,keyasint"`
}

type rosterWire struct {
	Peer    []byte `cbor:"1,keyasint"`
	State   string `cbor:"2,keyasint"`
	Since   int64  `cbor:"3,keyasint"`
	Note    string `cbor:"4,keyasint,omitempty"`
	DingAt  int64  `cbor:"5,keyasint,omitempty"`
	ReadIdx uint64 `cbor:"6,keyasint,omitempty"`
}

type logFile struct {
	Recs  []recWire `cbor:"1,keyasint"`
	Next  uint64    `cbor:"2,keyasint"`
	Epoch uint64    `cbor:"3,keyasint,omitempty"`
}

type recWire struct {
	Seq            uint64 `cbor:"1,keyasint"`
	Dir            string `cbor:"2,keyasint"`
	TS             int64  `cbor:"3,keyasint"`
	Kind           string `cbor:"4,keyasint"`
	Body           string `cbor:"5,keyasint,omitempty"`
	Ref            []byte `cbor:"6,keyasint,omitempty"`
	Name           string `cbor:"7,keyasint,omitempty"`
	Size           int64  `cbor:"8,keyasint,omitempty"`
	Status         string `cbor:"9,keyasint"`
	Author         []byte `cbor:"10,keyasint,omitempty"`
	Grant          string `cbor:"11,keyasint,omitempty"`
	Epoch          uint64 `cbor:"12,keyasint,omitempty"`
	LegacyConflict bool   `cbor:"13,keyasint,omitempty"`
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{
		dir:           dir,
		now:           time.Now,
		roster:        make(map[a2al.Address]RosterEntry),
		logs:          make(map[a2al.Address]*peerLog),
		maxLoadedLogs: DefaultMaxLoadedLogs,
	}
	if err := s.loadRoster(); err != nil {
		return nil, err
	}
	s.sweepLocked()
	return s, nil
}

func (s *Store) SetNow(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

// Close releases cached in-memory peer log indexes. The Store remains safe to
// discard after Close.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.logs)
	return nil
}

// SetMaxLoadedLogs configures the LRU bound on simultaneously cached per-peer
// in-memory log indexes. Values <= 0 disable eviction.
func (s *Store) SetMaxLoadedLogs(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxLoadedLogs = n
	s.evictExcessLogsLocked(a2al.Address{}, false)
}

// LoadedLogCount returns the number of peer log indexes currently cached in RAM.
func (s *Store) LoadedLogCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.logs)
}

// BaseIdx returns the number of pruned leading log entries for peer (0 when
// unpruned). The oldest remaining record has Idx = BaseIdx + 1.
func (s *Store) BaseIdx(peer a2al.Address) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return 0
	}
	return pl.baseIdx
}

// PruneBefore explicitly prunes local chat history for peer strictly before
// beforeIdx (1-based local Idx), compacting messages.log atomically.
//
// Invariants preserved unconditionally:
//   - Never deletes any DirOut record still in StatusLocal (Unsent); if an
//     unsent record lies before beforeIdx, pruning stops immediately before it
//     and sets KeptUnsent=true so Idx remains contiguous.
//   - Preserves outbound (Epoch, Next), legacyEpoch state, and monotonic Idx /
//     ReadIdx / after_seq cursors (via BaseIdx).
//   - Records highest pruned inbound Seq per (Author, Epoch) in prunedMaxSeq so
//     re-delivered old messages still deduplicate instead of resurrecting.
func (s *Store) PruneBefore(peer a2al.Address, beforeIdx uint64) (PruneResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return PruneResult{}, err
	}
	total := pl.totalLen()
	if beforeIdx <= pl.baseIdx+1 || len(pl.metas) == 0 {
		return PruneResult{
			BaseIdx:   pl.baseIdx,
			Total:     total,
			Remaining: len(pl.metas),
		}, nil
	}

	targetIdx := beforeIdx
	if targetIdx > total+1 {
		targetIdx = total + 1
	}
	dropCount := int(targetIdx - 1 - pl.baseIdx)
	if dropCount > len(pl.metas) {
		dropCount = len(pl.metas)
	}

	keptUnsent := false
	if len(pl.unsent) > 0 && pl.unsent[0] < dropCount {
		dropCount = pl.unsent[0]
		keptUnsent = true
	}
	if dropCount <= 0 {
		return PruneResult{
			BaseIdx:    pl.baseIdx,
			Total:      total,
			Remaining:  len(pl.metas),
			KeptUnsent: keptUnsent,
		}, nil
	}

	// Copy existing watermarks and fold dropped inbound records into them.
	newWatermarks := make(map[prunedKey]uint64, len(pl.prunedMaxSeq)+4)
	for k, v := range pl.prunedMaxSeq {
		newWatermarks[k] = v
	}
	for i := 0; i < dropCount; i++ {
		m := pl.metas[i]
		if !m.isIn || m.Seq == 0 {
			continue
		}
		author := m.Author
		if author == (a2al.Address{}) {
			author = peer
		}
		pk := prunedKey{author: author, epoch: m.Epoch}
		if m.Seq > newWatermarks[pk] {
			newWatermarks[pk] = m.Seq
		}
	}

	reloaded, err := s.rewritePrunedLogLocked(peer, pl, dropCount, newWatermarks)
	if err != nil {
		return PruneResult{}, err
	}
	s.accessSeq++
	reloaded.lastAccess = s.accessSeq
	s.logs[peer] = reloaded
	return PruneResult{
		Pruned:     dropCount,
		BaseIdx:    reloaded.baseIdx,
		Total:      reloaded.totalLen(),
		Remaining:  len(reloaded.metas),
		KeptUnsent: keptUnsent,
	}, nil
}

func (s *Store) Get(peer a2al.Address) (RosterEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	e, ok := s.roster[peer]
	return e, ok
}

func (s *Store) Contacts() []RosterEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	out := make([]RosterEntry, 0, len(s.roster))
	for _, e := range s.roster {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b RosterEntry) int {
		if a.Since != b.Since {
			if a.Since > b.Since {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.Peer[:], b.Peer[:])
	})
	return out
}

func (s *Store) InPendingCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	n := 0
	for _, e := range s.roster {
		if e.State == StateInPending {
			n++
		}
	}
	return n
}

func (s *Store) UnreadCount(peer a2al.Address) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unreadLocked(peer)
}

func (s *Store) TotalUnread() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for peer := range s.roster {
		n += s.unreadLocked(peer)
	}
	return n
}

func (s *Store) ReadCursor(peer a2al.Address) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.roster[peer]
	if !ok {
		return 0
	}
	return e.ReadIdx
}

func (s *Store) MarkRead(peer a2al.Address, scannedTo uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.roster[peer]
	if !ok {
		return nil
	}
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return err
	}
	n := pl.totalLen()
	if scannedTo == 0 || scannedTo > n {
		scannedTo = n
	}
	if scannedTo < e.ReadIdx {
		return nil
	}
	e.ReadIdx = scannedTo
	s.roster[peer] = e
	return s.saveRosterLocked()
}

func (s *Store) unreadLocked(peer a2al.Address) int {
	e, ok := s.roster[peer]
	if !ok || e.State == StateBlocked {
		return 0
	}
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return 0
	}
	var start int
	if e.ReadIdx > pl.baseIdx {
		rel := e.ReadIdx - pl.baseIdx
		if rel >= uint64(len(pl.metas)) {
			return 0
		}
		start = int(rel)
	}
	n := 0
	for i := start; i < len(pl.metas); i++ {
		if pl.metas[i].isIn {
			n++
		}
	}
	return n
}

func (s *Store) PutOutPending(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if e, ok := s.roster[peer]; ok {
		switch e.State {
		case StateOutPending:
			return nil
		case StateMutual:
			return ErrAlready
		case StateBlocked:
			return ErrBlocked
		case StateInPending:
			return ErrHasInbound
		default:
			return ErrBadState
		}
	}
	s.roster[peer] = RosterEntry{Peer: peer, State: StateOutPending, Since: s.now().Unix()}
	return s.saveRosterLocked()
}

func (s *Store) PutInPending(peer a2al.Address, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	if e, ok := s.roster[peer]; ok {
		switch e.State {
		case StateBlocked:
			return ErrBlocked
		case StateMutual, StateOutPending, StateInPending:
			return ErrAlready
		}
	}
	n := 0
	for _, e := range s.roster {
		if e.State == StateInPending {
			n++
		}
	}
	if n >= PendingCap {
		return ErrPendingFull
	}
	s.roster[peer] = RosterEntry{Peer: peer, State: StateInPending, Since: s.now().Unix(), Note: TruncateRunes(note, NoteMaxRunes)}
	return s.saveRosterLocked()
}

func (s *Store) SetMutual(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	e, ok := s.roster[peer]
	if !ok {
		s.roster[peer] = RosterEntry{Peer: peer, State: StateMutual, Since: s.now().Unix()}
		return s.saveRosterLocked()
	}
	if e.State == StateBlocked {
		return ErrBlocked
	}
	e.State = StateMutual
	e.Note = ""
	s.roster[peer] = e
	return s.saveRosterLocked()
}

func (s *Store) Delete(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.roster, peer)
	delete(s.logs, peer)
	_ = os.RemoveAll(s.peerDir(peer))
	return s.saveRosterLocked()
}

func (s *Store) Block(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.roster[peer] = RosterEntry{Peer: peer, State: StateBlocked, Since: s.now().Unix()}
	delete(s.logs, peer)
	_ = os.RemoveAll(s.peerDir(peer))
	return s.saveRosterLocked()
}

func (s *Store) TouchDing(peer a2al.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.roster[peer]
	if !ok {
		return nil
	}
	e.DingAt = s.now().Unix()
	s.roster[peer] = e
	return s.saveRosterLocked()
}

func (s *Store) DingFresh(peer a2al.Address) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.roster[peer]
	if !ok || e.DingAt == 0 {
		return false
	}
	return s.now().Unix()-e.DingAt < int64(DingMerge/time.Second)
}

func (s *Store) CanSend(peer a2al.Address) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	e, ok := s.roster[peer]
	return ok && (e.State == StateOutPending || e.State == StateMutual)
}

func newLogEpoch() (uint64, error) {
	const maxSafe53 uint64 = (1 << 53) - 1
	var b [8]byte
	for {
		if _, err := crand.Read(b[:]); err != nil {
			return 0, err
		}
		if v := binary.BigEndian.Uint64(b[:]) & maxSafe53; v != 0 {
			return v, nil
		}
	}
}

func (s *Store) AppendOut(peer a2al.Address, rec Rec) (Rec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
	e, ok := s.roster[peer]
	if !ok || (e.State != StateOutPending && e.State != StateMutual) {
		return Rec{}, ErrNotFriends
	}
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return Rec{}, err
	}
	ep := pl.epoch
	nextSeq := pl.next
	if ep == 0 && !pl.legacyEpoch {
		var err error
		ep, err = newLogEpoch()
		if err != nil {
			return Rec{}, err
		}
		nextSeq = 1
	}
	if nextSeq == 0 {
		nextSeq = 1
	}
	rec.Epoch = ep
	rec.Seq = nextSeq
	rec.Dir = DirOut
	if rec.TS == 0 {
		rec.TS = s.now().UnixMilli()
	}
	rec.Status = StatusLocal

	w := recToWire(rec)
	off, sz, err := s.appendFrameLocked(peer, pl, chatLogFrame{
		Type: chatFrameRec,
		Rec:  &w,
	})
	if err != nil {
		return Rec{}, err
	}
	pl.epoch = ep
	pl.next = nextSeq + 1
	pl.indexRecordLocked(peer, recMeta{
		Epoch:  rec.Epoch,
		Seq:    rec.Seq,
		Author: rec.Author,
		offset: off,
		size:   sz,
		isIn:   false,
		sent:   false,
	})
	return rec, nil
}

func recSamePayload(a, b Rec) bool {
	if a.Kind != b.Kind || a.Body != b.Body || a.Ref != b.Ref || a.Name != b.Name || a.Size != b.Size || a.Grant != b.Grant {
		return false
	}
	if a.TS != 0 && b.TS != 0 && a.TS != b.TS {
		return false
	}
	return true
}

func (s *Store) AppendIn(peer a2al.Address, rec Rec) (dup bool, unreadEdge bool, conflict bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.unreadLocked(peer)
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return false, false, false, err
	}
	author := rec.Author
	if author == (a2al.Address{}) {
		author = peer
	}
	if rec.Seq > 0 {
		if wm := pl.prunedMaxSeq[prunedKey{author: author, epoch: rec.Epoch}]; wm > 0 && rec.Seq <= wm {
			return true, false, false, nil
		}
	}
	var legacySeqHit bool
	key := inDedupKey{author: author, epoch: rec.Epoch, seq: rec.Seq}
	if idxs := pl.inDedup[key]; len(idxs) > 0 {
		if rec.Epoch != 0 || rec.Seq == 0 {
			return true, false, false, nil
		}
		// Legacy epoch=0, seq!=0 collision: read only the matching candidate
		// records from disk to distinguish exact retry from post-wipe conflict.
		f, ferr := os.Open(s.messagesLogPath(peer))
		if ferr != nil {
			return false, false, false, ferr
		}
		for _, idx := range idxs {
			existing, rerr := readRecAt(f, pl.metas[idx])
			if rerr != nil {
				continue
			}
			if recSamePayload(existing, rec) {
				_ = f.Close()
				return true, false, false, nil
			}
		}
		_ = f.Close()
		legacySeqHit = true
	}
	rec.LegacyConflict = legacySeqHit
	conflict = legacySeqHit
	rec.Dir = DirIn
	rec.Status = StatusIn
	if rec.TS == 0 {
		rec.TS = s.now().UnixMilli()
	}
	w := recToWire(rec)
	off, sz, err := s.appendFrameLocked(peer, pl, chatLogFrame{
		Type: chatFrameRec,
		Rec:  &w,
	})
	if err != nil {
		return false, false, false, err
	}
	pl.indexRecordLocked(peer, recMeta{
		Epoch:  rec.Epoch,
		Seq:    rec.Seq,
		Author: rec.Author,
		offset: off,
		size:   sz,
		isIn:   true,
	})
	if rec.Epoch != 0 {
		pl.legacyEpoch = false
	}
	after := s.unreadLocked(peer)
	return false, before == 0 && after > 0, conflict, nil
}

func (s *Store) MarkSent(peer a2al.Address, epoch, seq uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return err
	}
	idx, ok := pl.outIndex[outKey{epoch: epoch, seq: seq}]
	if !ok || pl.metas[idx].sent {
		return nil
	}
	if _, _, err := s.appendFrameLocked(peer, pl, chatLogFrame{
		Type:  chatFrameSent,
		Epoch: epoch,
		Seq:   seq,
	}); err != nil {
		return err
	}
	pl.applySentLocked(epoch, seq)
	return nil
}

func (s *Store) Unsent(peer a2al.Address) []Rec {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil || len(pl.unsent) == 0 {
		return nil
	}
	f, err := os.Open(s.messagesLogPath(peer))
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	out := make([]Rec, 0, len(pl.unsent))
	for _, idx := range pl.unsent {
		r, err := readRecAt(f, pl.metas[idx])
		if err != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Store) Len(peer a2al.Address) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return 0
	}
	return int(pl.totalLen())
}

func (s *Store) Read(peer a2al.Address, after uint64, limit int) (out []Rec, scannedTo uint64, hasMore bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return nil, after, false
	}
	total := pl.totalLen()
	if after >= total {
		return nil, total, false
	}
	var start int
	if after > pl.baseIdx {
		start = int(after - pl.baseIdx)
	}
	if limit <= 0 {
		limit = DefaultLimit
	}
	n := len(pl.metas)
	end := start + limit
	if end > n {
		end = n
	}
	if start >= end {
		return nil, pl.baseIdx + uint64(end), end < n
	}
	f, err := os.Open(s.messagesLogPath(peer))
	if err != nil {
		return nil, after, false
	}
	defer func() { _ = f.Close() }()

	out = make([]Rec, 0, end-start)
	for i := start; i < end; i++ {
		r, err := readRecAt(f, pl.metas[i])
		if err != nil {
			continue
		}
		r.Idx = pl.baseIdx + uint64(i+1)
		out = append(out, r)
	}
	return out, pl.baseIdx + uint64(end), end < n
}

// MaxInSeq is a legacy diagnostic helper returning the largest inbound Seq
// across all epochs. Do not use it as a sync/pull high-water cursor because
// Seq is scoped per Epoch.
func (s *Store) MaxInSeq(peer a2al.Address) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	pl, err := s.loadLogLocked(peer)
	if err != nil {
		return 0
	}
	return pl.maxInSeq
}

func (s *Store) sweepLocked() {
	now := s.now().Unix()
	cut := now - int64(IgnoreTTL/time.Second)
	changed := false
	for peer, e := range s.roster {
		if e.State == StateInPending && e.Since > 0 && e.Since < cut {
			delete(s.roster, peer)
			changed = true
		}
	}
	if changed {
		_ = s.saveRosterLocked()
	}
}

func (s *Store) rosterPath() string {
	return filepath.Join(s.dir, "roster.cbor")
}

func (s *Store) peerDir(peer a2al.Address) string {
	return filepath.Join(s.dir, "peers", hex.EncodeToString(peer[:]))
}

func (s *Store) loadRoster() error {
	b, err := os.ReadFile(s.rosterPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f rosterFile
	if err := cbor.Unmarshal(b, &f); err != nil {
		return err
	}
	for _, w := range f.Entries {
		if len(w.Peer) != len(a2al.Address{}) {
			continue
		}
		var peer a2al.Address
		copy(peer[:], w.Peer)
		s.roster[peer] = RosterEntry{Peer: peer, State: w.State, Since: w.Since, Note: w.Note, DingAt: w.DingAt, ReadIdx: w.ReadIdx}
	}
	return nil
}

func (s *Store) saveRosterLocked() error {
	f := rosterFile{Entries: make([]rosterWire, 0, len(s.roster))}
	for _, e := range s.roster {
		f.Entries = append(f.Entries, rosterWire{
			Peer:    e.Peer[:],
			State:   e.State,
			Since:   e.Since,
			Note:    e.Note,
			DingAt:  e.DingAt,
			ReadIdx: e.ReadIdx,
		})
	}
	return writeCBOR(s.rosterPath(), f)
}

func (s *Store) evictExcessLogsLocked(keep a2al.Address, hasKeep bool) {
	if s.maxLoadedLogs <= 0 {
		return
	}
	for len(s.logs) > s.maxLoadedLogs {
		// Prefer evicting peers with no pending unsent messages; fall back to
		// pure LRU across all cached peers if every cached peer has unsent work.
		var victim a2al.Address
		var victimSeq uint64
		found := false
		for pass := 0; pass < 2 && !found; pass++ {
			for p, pl := range s.logs {
				if hasKeep && p == keep {
					continue
				}
				if pass == 0 && len(pl.unsent) > 0 {
					continue
				}
				if !found || pl.lastAccess < victimSeq {
					victim = p
					victimSeq = pl.lastAccess
					found = true
				}
			}
		}
		if !found {
			break
		}
		delete(s.logs, victim)
	}
}

func (s *Store) cacheLogLocked(peer a2al.Address, pl *peerLog) *peerLog {
	s.accessSeq++
	pl.lastAccess = s.accessSeq
	s.logs[peer] = pl
	s.evictExcessLogsLocked(peer, true)
	return pl
}

func (s *Store) loadLogLocked(peer a2al.Address) (*peerLog, error) {
	if pl, ok := s.logs[peer]; ok {
		s.accessSeq++
		pl.lastAccess = s.accessSeq
		return pl, nil
	}
	msgPath := s.messagesLogPath(peer)
	legacyPath := s.legacyLogPath(peer)

	if _, err := os.Stat(msgPath); err == nil {
		pl, err := s.loadMessagesLogLocked(peer, msgPath)
		if err != nil {
			return nil, err
		}
		// Clean up any leftover legacy file from an interrupted post-rename removal.
		_ = os.Remove(legacyPath)
		return s.cacheLogLocked(peer, pl), nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	if _, err := os.Stat(legacyPath); err == nil {
		if err := s.migrateLegacyLogLocked(peer, legacyPath, msgPath); err != nil {
			return nil, err
		}
		pl, err := s.loadMessagesLogLocked(peer, msgPath)
		if err != nil {
			return nil, err
		}
		return s.cacheLogLocked(peer, pl), nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	return s.cacheLogLocked(peer, newPeerLog()), nil
}

func writeCBOR(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := cbor.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func TruncateRunes(s string, n int) string {
	if n <= 0 || s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
