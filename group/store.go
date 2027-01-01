// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package group

import (
	"container/heap"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/a2al/a2al"
)

// logFileName is the append-only log file that stores all entries sequentially.
const logFileName = "entries.log"

// logHeaderSize is the byte length of each record's header: 4B length + 4B CRC32.
const logHeaderSize = 8

// ErrClosed is returned when a Store method is called after Close().
var ErrClosed = errors.New("group: store is closed")

// entryMeta is the in-memory index record for a single locally-stored entry.
// All fields needed for filtering, membership replay, and pagination are kept
// here; the full CBOR bytes (including body) live only on disk.
type entryMeta struct {
	ID      [32]byte
	TS      int64
	Author  a2al.Address
	Kind    string
	ReplyTo [32]byte
	To      []a2al.Address
	Parents [][32]byte
	// Topological generation: 0 if no local parents, else 1 + max(local parent gen).
	// Maintains gen[child] > gen[parent] for all local edges when Store.genValid is true.
	gen uint32
	// Location of the CBOR payload in entries.log.
	offset int64 // byte offset of the CBOR data (immediately after the 8-byte header)
	size   int32 // byte length of the CBOR data
}

// ReadFilter provides optional filtering criteria for Read.
// Zero value means "no constraint on this field".
type ReadFilter struct {
	Kind    string       // match exact kind string
	Author  a2al.Address // match exact author AID (zero = any)
	SinceTS int64        // TS >= SinceTS (0 = no lower bound)
	UntilTS int64        // TS <= UntilTS (0 = no upper bound)
	To      a2al.Address // entry must mention this AID in its To list (zero = any)
	ReplyTo [32]byte     // match exact ReplyTo entry ID (zero = any)
}

// matchesMeta returns true when all non-zero filter fields match em.
func (f ReadFilter) matchesMeta(em entryMeta) bool {
	if f.Kind != "" && em.Kind != f.Kind {
		return false
	}
	if f.Author != (a2al.Address{}) && em.Author != f.Author {
		return false
	}
	if f.SinceTS != 0 && em.TS < f.SinceTS {
		return false
	}
	if f.UntilTS != 0 && em.TS > f.UntilTS {
		return false
	}
	if f.To != (a2al.Address{}) {
		found := false
		for _, t := range em.To {
			if t == f.To {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.ReplyTo != ([32]byte{}) && em.ReplyTo != f.ReplyTo {
		return false
	}
	return true
}

// Store manages the local replica of a single Group.
//
// Storage layout (under dir):
//
//	meta.cbor      – Group identity and creation parameters (written once)
//	entries.log    – Append-only entry log; each record is [4B len][4B CRC32][CBOR]
//
// Objects are not stored here; a2ald maps hash→path in cas-map.json.
//
// In-memory state is rebuilt from entries.log on Open. Crash safety is achieved
// by a length-prefix + CRC32 per record: incomplete tail records are detected
// and truncated on next Open.
//
// All exported methods are safe for concurrent use.
type Store struct {
	mu      sync.RWMutex
	ioMu    sync.RWMutex // protects lock-free ReadAt against concurrent Hibernate/Close; always acquired after mu
	dir     string
	meta    Meta
	logPath string
	logFile *os.File // opened O_RDWR|O_CREATE; WriteAt is used for appending; nil when hibernated/closed
	loaded  bool
	closed  bool

	// Append position — updated under mu (write lock) after every Append.
	logEnd       int64
	idxDirty     int  // entries appended since last entries.idx flush
	sidecarFresh bool // true when entries.idx matches current entries.log exactly

	// In-memory index: entries[i] has local seq = i+1 (1-based).
	// The slice is only ever appended to; existing elements are immutable.
	entries  []entryMeta
	byID     map[[32]byte]int      // entry ID → index in entries
	heads    map[[32]byte]struct{} // DAG leaf IDs (not yet referenced as parent)
	wanted   map[[32]byte]struct{} // parent IDs referenced but not yet stored locally
	genValid bool                  // true when every local edge (child→parent) satisfies gen[child] > gen[parent]

	// Cached membership state; invalidated only when a membership-affecting entry
	// is appended. memberIdxs indexes only those entries so replayMembersFromLog
	// is O(membership changes) instead of scanning the entire log.
	memberIdxs         []int
	membersOK          bool
	membersVal         MemberSet
	onMembershipChange func()

	// readCursor is the local-seq high-water mark indicating how far the owning
	// AID has read. Unread count = MaxSeq() - readCursor. This drives the
	// edge-triggered group.unread event (0→>0 transition only). Persisted to
	// "cursor" in the store directory; zero means "nothing read yet".
	readCursor uint64
}

func isMembershipKind(kind string) bool {
	switch kind {
	case KindMeta, KindInvite, KindProposeInvite, KindRevoke, KindGrantAdmin, KindRevokeAdmin:
		return true
	default:
		return false
	}
}

// SetOnMembershipChange registers an optional callback invoked after Append or
// RebuildDerived updates membership-affecting state. The callback runs after
// releasing the store lock so callers may safely call Members().
func (s *Store) SetOnMembershipChange(fn func()) {
	s.mu.Lock()
	s.onMembershipChange = fn
	s.mu.Unlock()
}

const cursorFileName = "cursor"

// ReadCursor returns the current read-cursor value (0 = nothing read).
func (s *Store) ReadCursor() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readCursor
}

// AdvanceCursor sets the read cursor to seq if seq > current cursor.
// It is a no-op when seq ≤ current cursor. Persists immediately.
// Returns true when the cursor actually advanced.
func (s *Store) AdvanceCursor(seq uint64) (advanced bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if seq <= s.readCursor {
		return false, nil
	}
	if err := s.writeCursorLocked(seq); err != nil {
		return false, err
	}
	s.readCursor = seq
	return true, nil
}

// UnreadCount returns how many entries past the read cursor were written by
// someone other than self.
//
// An AID's own entries are never unread to itself. Counting them would force
// the cursor to be advanced on every self-write just to keep the count honest,
// and that advance would silently swallow entries other members wrote in the
// meantime — the author would stop being notified about everyone else.
func (s *Store) UnreadCount(self a2al.Address) uint64 {
	if err := s.rlockLoaded(); err != nil {
		return 0
	}
	defer s.mu.RUnlock()
	return s.unreadCountLocked(self, s.MaxSeqLocked())
}

// UnreadCountUpTo is UnreadCount restricted to entries with seq ≤ upToSeq.
// Callers use it to reconstruct the unread count as of an earlier moment,
// which is what makes the group.unread edge (0 → >0) computable.
func (s *Store) UnreadCountUpTo(self a2al.Address, upToSeq uint64) uint64 {
	if err := s.rlockLoaded(); err != nil {
		return 0
	}
	defer s.mu.RUnlock()
	return s.unreadCountLocked(self, upToSeq)
}

// unreadCountLocked counts non-self entries in (readCursor, upToSeq].
// entries[i] has seq i+1, so the scan starts at index readCursor.
func (s *Store) unreadCountLocked(self a2al.Address, upToSeq uint64) uint64 {
	if upToSeq > s.MaxSeqLocked() {
		upToSeq = s.MaxSeqLocked()
	}
	if upToSeq <= s.readCursor {
		return 0
	}
	var n uint64
	for i := int(s.readCursor); i < int(upToSeq); i++ {
		if s.entries[i].Author != self {
			n++
		}
	}
	return n
}

// MaxSeqLocked returns MaxSeq without acquiring the read lock.
// Must be called while already holding s.mu (read or write).
func (s *Store) MaxSeqLocked() uint64 {
	return uint64(len(s.entries))
}

func (s *Store) writeCursorLocked(seq uint64) error {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], seq)
	return os.WriteFile(filepath.Join(s.dir, cursorFileName), buf[:], 0o600)
}

func (s *Store) loadCursor() {
	b, err := os.ReadFile(filepath.Join(s.dir, cursorFileName))
	if err != nil || len(b) < 8 {
		s.readCursor = 0
		return
	}
	s.readCursor = binary.LittleEndian.Uint64(b)
}

// Create initialises a new Group store in dir and returns the opened Store.
func Create(dir string, priv ed25519.PrivateKey, creator a2al.Address, title string) (*Store, error) {
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	if isGroupDir(dir) {
		return nil, errors.New("group: directory already contains a group store")
	}

	id, err := newGroupID(creator)
	if err != nil {
		return nil, err
	}
	m := Meta{
		SchemaVersion: schemaVersion,
		GroupID:       id,
		CreatorAID:    creator,
		Title:         title,
		CreatedAt:     nowUnix(),
	}
	if err := writeMeta(dir, m); err != nil {
		return nil, err
	}

	s, err := openStore(dir, m)
	if err != nil {
		return nil, err
	}

	// Genesis entry: meta entry carrying the group title.
	genesis, err := NewEntry(priv, creator, nil, KindMeta, WithBody([]byte(title)))
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	if err := s.appendEntry(genesis); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// Open loads an existing Group store from dir.
func Open(dir string) (*Store, error) {
	if !isGroupDir(dir) {
		return nil, ErrNoStore
	}
	m, err := readMeta(dir)
	if err != nil {
		return nil, err
	}
	return openStore(dir, m)
}

// openStore opens (or creates) entries.log and builds the in-memory index.
func openStore(dir string, m Meta) (*Store, error) {
	s := &Store{
		dir:     dir,
		meta:    m,
		logPath: filepath.Join(dir, logFileName),
	}
	if err := s.openAndLoadLocked(true); err != nil {
		return nil, err
	}
	s.loadCursor()
	return s, nil
}

// openAndLoadLocked opens entries.log and loads the in-memory index (using the
// optional entries.idx sidecar when allowSidecar is true).
// Caller must hold s.mu (write lock) or be inside openStore before publication.
func (s *Store) openAndLoadLocked(allowSidecar bool) error {
	f, err := os.OpenFile(s.logPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("group: open log: %w", err)
	}
	s.logFile = f
	s.entries = nil
	s.memberIdxs = nil
	s.byID = make(map[[32]byte]int)
	s.heads = make(map[[32]byte]struct{})
	s.wanted = make(map[[32]byte]struct{})
	s.genValid = true
	s.membersOK = false
	s.membersVal = MemberSet{}
	s.logEnd = 0
	s.idxDirty = 0
	s.sidecarFresh = false

	if err := s.loadLog(allowSidecar); err != nil {
		_ = f.Close()
		s.logFile = nil
		return err
	}
	s.loaded = true
	return nil
}

// rlockLoaded acquires s.mu.RLock() with the store guaranteed loaded,
// transparently waking a hibernated store if needed.
func (s *Store) rlockLoaded() error {
	for {
		s.mu.RLock()
		if s.loaded {
			return nil
		}
		closed := s.closed
		s.mu.RUnlock()
		if closed {
			return ErrClosed
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		if !s.loaded {
			if err := s.openAndLoadLocked(true); err != nil {
				s.mu.Unlock()
				return err
			}
		}
		s.mu.Unlock()
	}
}

// lockLoaded acquires s.mu.Lock() with the store guaranteed loaded,
// transparently waking a hibernated store if needed.
func (s *Store) lockLoaded() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	if !s.loaded {
		if err := s.openAndLoadLocked(true); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	return nil
}

// IsLoaded reports whether the store currently holds its in-memory index and
// open entries.log handle (false after Hibernate or Close).
func (s *Store) IsLoaded() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loaded
}

// Hibernate flushes the derived sidecar index if needed, releases the in-memory
// index and closes entries.log while keeping the Store shell valid. Subsequent
// operations transparently reload from entries.idx / entries.log.
// Safe to call concurrently with active readers/writers.
func (s *Store) Hibernate() error {
	s.mu.Lock()
	if !s.loaded || s.closed {
		s.mu.Unlock()
		return nil
	}
	if len(s.entries) > 0 && (s.idxDirty > 0 || !s.sidecarFresh) {
		_ = s.writeSidecarLocked()
	}
	f := s.logFile
	s.entries = nil
	s.byID = nil
	s.heads = nil
	s.wanted = nil
	s.memberIdxs = nil
	s.membersOK = false
	s.membersVal = MemberSet{}
	s.logFile = nil
	s.logEnd = 0
	s.idxDirty = 0
	s.sidecarFresh = false
	s.loaded = false

	// Wait for any lock-free ReadAt calls that snapshotted f before closing it.
	s.ioMu.Lock()
	var err error
	if f != nil {
		err = f.Close()
	}
	s.ioMu.Unlock()
	s.mu.Unlock()
	return err
}

// Close releases the log file handle. The Store must not be used after Close.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.loaded && len(s.entries) > 0 && (s.idxDirty > 0 || !s.sidecarFresh) {
		_ = s.writeSidecarLocked()
	}
	f := s.logFile
	s.entries = nil
	s.byID = nil
	s.heads = nil
	s.wanted = nil
	s.memberIdxs = nil
	s.membersOK = false
	s.membersVal = MemberSet{}
	s.logFile = nil
	s.logEnd = 0
	s.idxDirty = 0
	s.sidecarFresh = false
	s.loaded = false

	s.ioMu.Lock()
	var err error
	if f != nil {
		err = f.Close()
	}
	s.ioMu.Unlock()
	s.mu.Unlock()
	return err
}

// loadLog builds the in-memory index from entries.idx (when valid) plus any
// incremental tail in entries.log, or scans entries.log from offset 0 on
// missing/corrupt/stale sidecar. Incomplete tail records (from a crash
// mid-write) are detected via CRC and truncated so the store is always in a
// consistent state after Open.
func (s *Store) loadLog(allowSidecar bool) error {
	info, err := s.logFile.Stat()
	if err != nil {
		return err
	}
	fileSize := info.Size()
	if fileSize == 0 {
		s.logEnd = 0
		return nil
	}

	var startPos int64
	if allowSidecar {
		if prefix, ok := s.tryLoadSidecarLocked(fileSize); ok {
			startPos = prefix
			if startPos == fileSize {
				return nil
			}
		} else {
			// Reset any partial state before full scan from 0.
			s.entries = nil
			s.memberIdxs = nil
			s.byID = make(map[[32]byte]int)
			s.heads = make(map[[32]byte]struct{})
			s.wanted = make(map[[32]byte]struct{})
			s.genValid = true
			s.logEnd = 0
		}
	}

	pos := startPos
	lastGoodPos := startPos
	var hdr [logHeaderSize]byte
	scannedCount := 0

	for pos < fileSize {
		if _, err := s.logFile.ReadAt(hdr[:], pos); err != nil {
			break // short read at end → truncate to lastGoodPos
		}
		payloadLen := int(binary.BigEndian.Uint32(hdr[:4]))
		expectedCRC := binary.BigEndian.Uint32(hdr[4:8])

		// Sanity-check header values before allocating.
		if payloadLen <= 0 || payloadLen > 8*1024*1024 {
			break // corrupt header
		}
		end := pos + logHeaderSize + int64(payloadLen)
		if end > fileSize {
			break // payload extends beyond EOF → incomplete write
		}

		payload := make([]byte, payloadLen)
		if _, err := s.logFile.ReadAt(payload, pos+logHeaderSize); err != nil {
			break // short read
		}
		if crc32.ChecksumIEEE(payload) != expectedCRC {
			break // corrupt payload
		}

		e, err := Unmarshal(payload)
		if err != nil {
			break // invalid CBOR
		}

		// Record is valid: add to index.
		em := entryMeta{
			ID:      e.ID,
			TS:      e.TS,
			Author:  e.Author,
			Kind:    e.Kind,
			ReplyTo: e.ReplyTo,
			To:      e.To,
			Parents: e.Parents,
			offset:  pos + logHeaderSize,
			size:    int32(payloadLen),
		}
		s.indexEntryLocked(em)
		scannedCount++

		lastGoodPos = end
		pos = end
	}

	// Truncate file to remove any incomplete tail record.
	if lastGoodPos < fileSize {
		if err := s.logFile.Truncate(lastGoodPos); err != nil {
			return fmt.Errorf("group: truncate corrupt log tail: %w", err)
		}
	}
	s.logEnd = lastGoodPos
	if !s.genValid {
		s.recomputeGenLocked()
	}
	if scannedCount > 0 {
		s.idxDirty += scannedCount
		s.sidecarFresh = false
		if s.idxDirty >= sidecarFlushInterval {
			_ = s.writeSidecarLocked()
		}
	}
	return nil
}

// indexEntryLocked appends em to the in-memory index and updates byID, heads,
// wanted, memberIdxs, and topological generation state.
// Caller must hold s.mu (write lock) or be inside openStore before publication.
func (s *Store) indexEntryLocked(em entryMeta) {
	var maxParentGen uint32
	hasLocalParent := false
	for _, p := range em.Parents {
		if pidx, ok := s.byID[p]; ok {
			if !hasLocalParent || s.entries[pidx].gen > maxParentGen {
				maxParentGen = s.entries[pidx].gen
				hasLocalParent = true
			}
		}
	}
	if hasLocalParent {
		em.gen = maxParentGen + 1
	}

	idx := len(s.entries)
	s.entries = append(s.entries, em)
	s.byID[em.ID] = idx
	if isMembershipKind(em.Kind) {
		s.memberIdxs = append(s.memberIdxs, idx)
	}
	s.heads[em.ID] = struct{}{}
	for _, p := range em.Parents {
		delete(s.heads, p)
		if _, ok := s.byID[p]; !ok {
			s.wanted[p] = struct{}{}
		}
	}
	if _, wasWanted := s.wanted[em.ID]; wasWanted {
		// An already-stored child referenced em.ID before it arrived, so that
		// child's gen may now be <= em.gen. Mark dirty for lazy recomputation.
		delete(s.wanted, em.ID)
		s.genValid = false
	}
}

// recomputeGenLocked recomputes topological generation numbers for all locally
// stored entries via iterative post-order DFS so gen[child] > gen[parent] holds
// for every local edge regardless of arrival order or DAG depth.
// Caller must hold s.mu (write lock) or be inside openStore before publication.
func (s *Store) recomputeGenLocked() {
	n := len(s.entries)
	if n == 0 {
		s.genValid = true
		return
	}
	color := make([]uint8, n) // 0=unvisited, 1=visiting, 2=done
	type frame struct {
		idx      int
		expanded bool
	}
	stack := make([]frame, 0, 64)
	for start := 0; start < n; start++ {
		if color[start] == 2 {
			continue
		}
		stack = append(stack, frame{idx: start})
		for len(stack) > 0 {
			last := len(stack) - 1
			u := stack[last].idx
			if !stack[last].expanded {
				if color[u] == 2 {
					stack = stack[:last]
					continue
				}
				color[u] = 1
				stack[last].expanded = true
				for _, pid := range s.entries[u].Parents {
					pidx, ok := s.byID[pid]
					if !ok || pidx == u || color[pidx] != 0 {
						continue
					}
					stack = append(stack, frame{idx: pidx})
				}
			} else {
				var maxP uint32
				hasLocal := false
				for _, pid := range s.entries[u].Parents {
					pidx, ok := s.byID[pid]
					if !ok || pidx == u || color[pidx] != 2 {
						continue
					}
					if !hasLocal || s.entries[pidx].gen > maxP {
						maxP = s.entries[pidx].gen
						hasLocal = true
					}
				}
				if hasLocal {
					s.entries[u].gen = maxP + 1
				} else {
					s.entries[u].gen = 0
				}
				color[u] = 2
				stack = stack[:last]
			}
		}
	}
	s.genValid = true
}

// --- write path ---

// appendLogRecord writes [4B len][4B CRC32][payload] to the log using WriteAt,
// which is positioned and does not require the file seek position to be at the end.
// Returns the byte offset of the payload (immediately after the 8-byte header).
// Caller must hold s.mu (write lock).
func (s *Store) appendLogRecord(payload []byte) (int64, error) {
	var hdr [logHeaderSize]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(hdr[4:8], crc32.ChecksumIEEE(payload))

	// Write header + payload as a single buffer to minimise partial-write risk.
	buf := make([]byte, logHeaderSize+len(payload))
	copy(buf[:logHeaderSize], hdr[:])
	copy(buf[logHeaderSize:], payload)

	dataOffset := s.logEnd + logHeaderSize
	if _, err := s.logFile.WriteAt(buf, s.logEnd); err != nil {
		return 0, err
	}
	s.logEnd += int64(len(buf))
	return dataOffset, nil
}

// appendEntry marshals e, writes it to the log, and updates the in-memory index.
// Caller must hold s.mu (write lock).
func (s *Store) appendEntry(e Entry) error {
	payload, err := e.Marshal()
	if err != nil {
		return err
	}
	offset, err := s.appendLogRecord(payload)
	if err != nil {
		return err
	}

	em := entryMeta{
		ID:      e.ID,
		TS:      e.TS,
		Author:  e.Author,
		Kind:    e.Kind,
		ReplyTo: e.ReplyTo,
		To:      e.To,
		Parents: e.Parents,
		offset:  offset,
		size:    int32(len(payload)),
	}
	s.indexEntryLocked(em)
	if isMembershipKind(e.Kind) {
		s.membersOK = false // invalidate members cache only on membership changes
	}
	s.idxDirty++
	s.sidecarFresh = false
	if s.idxDirty >= sidecarFlushInterval {
		_ = s.writeSidecarLocked()
	}
	return nil
}

// --- public API ---

// ID returns the group's persistent identifier.
func (s *Store) ID() [32]byte { return s.meta.GroupID }

// Meta returns a copy of the group's metadata.
func (s *Store) Meta() Meta { return s.meta }

// Append validates and persists a signed entry.
//
// If pub is non-nil, the entry's signature and ID are verified against it.
// Pass nil only for entries created locally (already verified by the caller).
//
// If the entry ID is already known, Append is idempotent (returns nil).
// Parents do not need to be locally present; out-of-order sync is supported.
func (s *Store) Append(e Entry, pub ed25519.PublicKey) error {
	if len(e.Body) > MaxEntryBodySize {
		return fmt.Errorf("group: entry body %d bytes exceeds protocol limit of %d bytes; use Ref + object instead",
			len(e.Body), MaxEntryBodySize)
	}

	if err := s.lockLoaded(); err != nil {
		return err
	}
	if _, exists := s.byID[e.ID]; exists {
		s.mu.Unlock()
		return nil // idempotent
	}
	if pub != nil {
		if err := e.Verify(pub); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	err := s.appendEntry(e)
	var cb func()
	if err == nil && isMembershipKind(e.Kind) {
		cb = s.onMembershipChange
	}
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}

// MaxEntryBodySize mirrors protocol.MaxEntryBodySize and is the maximum allowed
// byte length of an inline entry body.  Defined here to avoid importing the
// protocol package from the core group library.  The value MUST match
// protocol.MaxEntryBodySize; a test in group_sync enforces this.
const MaxEntryBodySize = 2048

// Heads returns the current DAG leaf entry IDs.
func (s *Store) Heads() [][32]byte {
	if err := s.rlockLoaded(); err != nil {
		return nil
	}
	defer s.mu.RUnlock()
	out := make([][32]byte, 0, len(s.heads))
	for id := range s.heads {
		out = append(out, id)
	}
	return out
}

// EntryCount returns the total number of locally-stored entries.
func (s *Store) EntryCount() int {
	if err := s.rlockLoaded(); err != nil {
		return 0
	}
	defer s.mu.RUnlock()
	return len(s.entries)
}

// MaxSeq returns the local arrival sequence number of the most recently stored
// entry. Seq is 1-based; 0 means the store is empty.
// Used by the unread-count calculation: unread = MaxSeq − readCursor.
func (s *Store) MaxSeq() uint64 {
	if err := s.rlockLoaded(); err != nil {
		return 0
	}
	defer s.mu.RUnlock()
	return uint64(len(s.entries))
}

// LastEntryTS returns the TS of the most recently stored entry, or 0 if empty.
func (s *Store) LastEntryTS() int64 {
	if err := s.rlockLoaded(); err != nil {
		return 0
	}
	defer s.mu.RUnlock()
	if len(s.entries) == 0 {
		return 0
	}
	return s.entries[len(s.entries)-1].TS
}

// Get retrieves an entry by ID. Returns (Entry{}, false) if not locally present.
func (s *Store) Get(id [32]byte) (Entry, bool) {
	if err := s.rlockLoaded(); err != nil {
		return Entry{}, false
	}
	idx, ok := s.byID[id]
	if !ok {
		s.mu.RUnlock()
		return Entry{}, false
	}
	em := s.entries[idx]
	s.ioMu.RLock()
	f := s.logFile
	s.mu.RUnlock()
	defer s.ioMu.RUnlock()

	e, err := readEntryAtFile(f, em.offset, em.size)
	if err != nil {
		return Entry{}, false
	}
	return e, true
}

// Missing returns the IDs from peerHeads that are not locally known.
func (s *Store) Missing(peerHeads [][32]byte) [][32]byte {
	if err := s.rlockLoaded(); err != nil {
		return nil
	}
	defer s.mu.RUnlock()
	var out [][32]byte
	for _, id := range peerHeads {
		if _, ok := s.byID[id]; !ok {
			out = append(out, id)
		}
	}
	return out
}

// WantedParents returns parent IDs referenced by local entries but not yet
// stored locally. These should be included in the next Want request.
func (s *Store) WantedParents() [][32]byte {
	if err := s.rlockLoaded(); err != nil {
		return nil
	}
	defer s.mu.RUnlock()
	if len(s.wanted) == 0 {
		return nil
	}
	out := make([][32]byte, 0, len(s.wanted))
	for id := range s.wanted {
		out = append(out, id)
	}
	return out
}

type closureSpan struct {
	offset int64
	size   int32
}

// closureMaxHeap orders local entry indices by descending topological generation
// so every descendant is popped strictly before any of its ancestors.
type closureMaxHeap struct {
	entries []entryMeta
	idxs    []int
}

func (h closureMaxHeap) Len() int { return len(h.idxs) }
func (h closureMaxHeap) Less(i, j int) bool {
	gi, gj := h.entries[h.idxs[i]].gen, h.entries[h.idxs[j]].gen
	if gi != gj {
		return gi > gj
	}
	return h.idxs[i] > h.idxs[j]
}
func (h closureMaxHeap) Swap(i, j int) { h.idxs[i], h.idxs[j] = h.idxs[j], h.idxs[i] }
func (h *closureMaxHeap) Push(x any)   { h.idxs = append(h.idxs, x.(int)) }
func (h *closureMaxHeap) Pop() any {
	n := len(h.idxs)
	v := h.idxs[n-1]
	h.idxs = h.idxs[:n-1]
	return v
}

// Closure computes the Give payload for a sync session.
//
// Returns all locally-stored entries reachable from fromIDs but not from
// peerKnownHeads, capped at 200 entries per call.
func (s *Store) Closure(fromIDs, peerKnownHeads [][32]byte) ([]Entry, error) {
	const maxEntries = 200

	if err := s.rlockLoaded(); err != nil {
		return nil, err
	}
	hasLocalFrom := false
	for _, id := range fromIDs {
		if _, ok := s.byID[id]; ok {
			hasLocalFrom = true
			break
		}
	}
	if !hasLocalFrom {
		s.mu.RUnlock()
		return nil, nil
	}

	hasLocalKnown := false
	for _, id := range peerKnownHeads {
		if _, ok := s.byID[id]; ok {
			hasLocalKnown = true
			break
		}
	}

	var spans []closureSpan
	var f *os.File
	if !hasLocalKnown {
		spans = s.closureDirectBFSLocked(fromIDs, maxEntries)
		if len(spans) > 0 {
			s.ioMu.RLock()
			f = s.logFile
		}
		s.mu.RUnlock()
	} else if s.genValid {
		spans = s.closureDualFrontierLocked(fromIDs, peerKnownHeads, maxEntries)
		if len(spans) > 0 {
			s.ioMu.RLock()
			f = s.logFile
		}
		s.mu.RUnlock()
	} else {
		// Rare out-of-order fill invalidated gen: repair once under write lock
		// and execute the dual-frontier traversal atomically under the same lock.
		s.mu.RUnlock()
		if err := s.lockLoaded(); err != nil {
			return nil, err
		}
		if !s.genValid {
			s.recomputeGenLocked()
		}
		spans = s.closureDualFrontierLocked(fromIDs, peerKnownHeads, maxEntries)
		if len(spans) > 0 {
			s.ioMu.RLock()
			f = s.logFile
		}
		s.mu.Unlock()
	}

	if len(spans) == 0 {
		return nil, nil
	}
	defer s.ioMu.RUnlock()

	out := make([]Entry, 0, len(spans))
	for _, sp := range spans {
		e, err := readEntryAtFile(f, sp.offset, sp.size)
		if err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

// closureDirectBFSLocked handles the empty / all-unknown peerKnownHeads case in
// O(maxEntries) by walking directly from fromIDs. Caller holds s.mu (read or write).
func (s *Store) closureDirectBFSLocked(fromIDs [][32]byte, maxEntries int) []closureSpan {
	seen := make(map[int]struct{}, maxEntries)
	queue := make([]int, 0, len(fromIDs))
	for _, id := range fromIDs {
		if idx, ok := s.byID[id]; ok {
			if _, dup := seen[idx]; !dup {
				seen[idx] = struct{}{}
				queue = append(queue, idx)
			}
		}
	}
	spans := make([]closureSpan, 0, min(len(queue), maxEntries))
	for head := 0; head < len(queue) && len(spans) < maxEntries; head++ {
		idx := queue[head]
		em := s.entries[idx]
		spans = append(spans, closureSpan{offset: em.offset, size: em.size})
		if len(spans) >= maxEntries {
			break
		}
		for _, pid := range em.Parents {
			pidx, ok := s.byID[pid]
			if !ok {
				continue
			}
			if _, dup := seen[pidx]; !dup {
				seen[pidx] = struct{}{}
				queue = append(queue, pidx)
			}
		}
	}
	return spans
}

// closureDualFrontierLocked computes ancestors(fromIDs) \ ancestors(peerKnownHeads)
// capped at maxEntries using a generation max-heap. Requires s.genValid == true so
// every descendant in peerKnownHeads is popped (and marks its ancestors known)
// strictly before any ancestor can be popped as wanted.
// Caller holds s.mu (read or write).
func (s *Store) closureDualFrontierLocked(fromIDs, peerKnownHeads [][32]byte, maxEntries int) []closureSpan {
	const (
		stateNone    uint8 = 0
		stateWant    uint8 = 1
		stateKnown   uint8 = 2
		stateEmitted uint8 = 3
	)

	state := make(map[int]uint8, len(fromIDs)+len(peerKnownHeads)+16)
	h := closureMaxHeap{
		entries: s.entries,
		idxs:    make([]int, 0, len(fromIDs)+len(peerKnownHeads)+16),
	}

	for _, id := range peerKnownHeads {
		idx, ok := s.byID[id]
		if !ok || state[idx] == stateKnown {
			continue
		}
		state[idx] = stateKnown
		heap.Push(&h, idx)
	}

	wantInHeap := 0
	for _, id := range fromIDs {
		idx, ok := s.byID[id]
		if !ok || state[idx] != stateNone {
			continue
		}
		state[idx] = stateWant
		wantInHeap++
		heap.Push(&h, idx)
	}

	var spans []closureSpan
	for h.Len() > 0 && wantInHeap > 0 && len(spans) < maxEntries {
		idx := heap.Pop(&h).(int)
		st := state[idx]
		if st == stateKnown {
			for _, pid := range s.entries[idx].Parents {
				pidx, ok := s.byID[pid]
				if !ok {
					continue
				}
				pst := state[pidx]
				if pst == stateKnown {
					continue
				}
				if pst == stateWant {
					// pidx is strictly lower generation, so it is guaranteed still
					// queued in h. Upgrading its state cancels its want and lets
					// that queued entry propagate stateKnown when popped.
					wantInHeap--
					state[pidx] = stateKnown
				} else {
					state[pidx] = stateKnown
					heap.Push(&h, pidx)
				}
			}
			continue
		}
		if st == stateWant {
			wantInHeap--
			state[idx] = stateEmitted
			em := s.entries[idx]
			spans = append(spans, closureSpan{offset: em.offset, size: em.size})
			if len(spans) >= maxEntries {
				break
			}
			for _, pid := range em.Parents {
				pidx, ok := s.byID[pid]
				if !ok {
					continue
				}
				if state[pidx] == stateNone {
					state[pidx] = stateWant
					wantInHeap++
					heap.Push(&h, pidx)
				}
			}
		}
	}
	return spans
}

// Entries retrieves multiple entries by ID. IDs not locally known are skipped.
func (s *Store) Entries(ids [][32]byte) ([]Entry, error) {
	var out []Entry
	for _, id := range ids {
		if e, ok := s.Get(id); ok {
			out = append(out, e)
		}
	}
	return out, nil
}

// EntryRead pairs an Entry with its local arrival sequence number.
//
// Seq is 1-based, monotonically increasing, and stable: it reflects the order
// entries were stored locally and never changes once assigned, even when
// late-arriving entries are inserted before earlier ones in causal order.
// Clients use Seq as a stable row identifier and as a start point to read
// from; to page forward they use the scannedTo returned by Read, which also
// accounts for entries the filter skipped. This mirrors the Kafka "offset"
// convention for append-only logs.
type EntryRead struct {
	Entry
	Seq uint64
}

// Read returns entries in causal display order, starting after afterSeq.
//
//   - afterSeq=0 means "from the beginning".
//   - Only entries satisfying filter are returned (all fields zero = no filter).
//   - At most limit entries are returned (default 50 if limit ≤ 0).
//   - scannedTo is how far this call examined: the seq of the last returned
//     entry when the page hit the limit, otherwise the end of the log (the scan
//     proved nothing further matches). Callers page forward by passing it as
//     afterSeq. It is deliberately not derivable from the returned entries — a
//     filtered read examines far past its last match, and a caller that instead
//     resumes from that match re-walks the unmatched tail on every call.
//   - hasMore is true only when the page was truncated by limit. A filtered read
//     that scanned to the end reports false even if later entries exist, because
//     none of them match.
//
// Each returned EntryRead carries its Seq so callers can correlate display
// rows with positions without counting. Within each page entries are sorted
// in causal (topological) order; Seq values reflect arrival order and may
// therefore not be monotone within the page when concurrent writes occur.
func (s *Store) Read(afterSeq uint64, limit int, filter ReadFilter) ([]EntryRead, uint64, bool, error) {
	if limit <= 0 {
		limit = 50
	}

	if err := s.rlockLoaded(); err != nil {
		return nil, afterSeq, false, err
	}
	startIdx := int(afterSeq) // seq is 1-based, so afterSeq=N means start at index N
	total := len(s.entries)
	if startIdx >= total {
		s.mu.RUnlock()
		return nil, afterSeq, false, nil
	}

	// Collect matching index entries up to limit.
	var matchIdxs []int
	for i := startIdx; i < total; i++ {
		if filter.matchesMeta(s.entries[i]) {
			matchIdxs = append(matchIdxs, i)
			if len(matchIdxs) == limit {
				break
			}
		}
	}

	// hasMore means "the page was cut short", i.e. the scan stopped on the limit
	// rather than running off the end. Deriving it from the last match instead
	// would report more pages whenever a filter's last hit is not the newest
	// entry in the log — true for almost every filtered read, and the reason two
	// replicas holding identical data disagreed on it.
	hasMore := len(matchIdxs) == limit
	scannedTo := afterSeq
	if len(matchIdxs) > 0 {
		scannedTo = uint64(matchIdxs[len(matchIdxs)-1] + 1) // seq is 1-based
	}
	if !hasMore {
		// Scan reached the end: report that, so the next call does not re-walk
		// entries already known not to match.
		scannedTo = uint64(total)
	}

	if len(matchIdxs) == 0 {
		s.mu.RUnlock()
		return nil, scannedTo, hasMore, nil
	}

	// Copy metadata for disk reads, preserving seq per index (avoid holding mu during I/O).
	type seqMeta struct {
		em  entryMeta
		seq uint64 // arrival seq = index + 1
	}
	pairs := make([]seqMeta, len(matchIdxs))
	for i, idx := range matchIdxs {
		pairs[i] = seqMeta{em: s.entries[idx], seq: uint64(idx + 1)}
	}
	s.ioMu.RLock()
	f := s.logFile
	s.mu.RUnlock()
	defer s.ioMu.RUnlock()

	// Read full entries from disk, building an id→seq map for recovery after sort.
	seqByID := make(map[[32]byte]uint64, len(pairs))
	raw := make([]Entry, 0, len(pairs))
	for _, p := range pairs {
		e, err := readEntryAtFile(f, p.em.offset, p.em.size)
		if err != nil {
			continue
		}
		seqByID[e.ID] = p.seq
		raw = append(raw, e)
	}

	// Sort within the page by causal order for display, then re-attach seqs.
	sorted := TopoSort(raw)
	out := make([]EntryRead, len(sorted))
	for i, e := range sorted {
		out[i] = EntryRead{Entry: e, Seq: seqByID[e.ID]}
	}
	return out, scannedTo, hasMore, nil
}

// Members returns the current membership state by replaying the entry log.
// The result is cached and invalidated whenever Append writes a new entry.
func (s *Store) Members() (MemberSet, error) {
	if err := s.lockLoaded(); err != nil {
		return MemberSet{}, err
	}
	defer s.mu.Unlock()
	if s.membersOK {
		return s.membersVal, nil
	}
	ms, err := s.replayMembersFromLog()
	if err != nil {
		return MemberSet{}, err
	}
	s.membersVal = ms
	s.membersOK = true
	return ms, nil
}

// replayMembersFromLog reads membership-relevant entries from disk in seq order
// and replays them into a fresh MemberSet.
// Caller must hold s.mu (write lock is required to update the cache; this helper
// only reads disk and does not modify shared state).
func (s *Store) replayMembersFromLog() (MemberSet, error) {
	ms := MemberSet{members: make(map[a2al.Address]MemberRole)}
	ms.members[s.meta.CreatorAID] = RoleCreator

	for _, idx := range s.memberIdxs {
		em := s.entries[idx]
		e := Entry{
			ID:      em.ID,
			Author:  em.Author,
			Kind:    em.Kind,
			TS:      em.TS,
			Parents: em.Parents,
			ReplyTo: em.ReplyTo,
			To:      em.To,
		}
		if full, err := s.readEntryAt(em.offset, em.size); err == nil {
			e.Body = full.Body
			e.Ref = full.Ref
		}
		ms.Apply(e, s.meta.CreatorAID)
	}
	return ms, nil
}

// Balance returns the cost balance (total budgeted minus total spent) for aid.
func (s *Store) Balance(aid a2al.Address) (int64, error) {
	if err := s.rlockLoaded(); err != nil {
		return 0, err
	}
	var spans []closureSpan
	for _, em := range s.entries {
		if em.Kind == KindBudget || em.Kind == KindSpend {
			spans = append(spans, closureSpan{offset: em.offset, size: em.size})
		}
	}
	if len(spans) == 0 {
		s.mu.RUnlock()
		return 0, nil
	}
	s.ioMu.RLock()
	f := s.logFile
	s.mu.RUnlock()
	defer s.ioMu.RUnlock()

	var relevant []Entry
	for _, sp := range spans {
		e, err := readEntryAtFile(f, sp.offset, sp.size)
		if err != nil {
			continue
		}
		relevant = append(relevant, e)
	}
	return computeBalance(relevant, aid), nil
}

// RebuildDerived re-scans entries.log and rebuilds the in-memory index.
// Use after manual file manipulation or to recover from an inconsistency.
func (s *Store) RebuildDerived() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	oldFile := s.logFile
	s.logFile = nil
	s.loaded = false
	s.ioMu.Lock()
	if oldFile != nil {
		_ = oldFile.Close()
	}
	s.ioMu.Unlock()

	_ = os.Remove(s.sidecarPath())
	err := s.openAndLoadLocked(false)
	if err == nil && len(s.entries) > 0 {
		_ = s.writeSidecarLocked()
	}
	var cb func()
	if err == nil {
		cb = s.onMembershipChange
	}
	s.mu.Unlock()
	if cb != nil {
		cb()
	}
	return err
}

// --- internal helpers ---

// readEntryAt reads the CBOR payload at the given log position and unmarshals it.
// This uses ReadAt and does not affect the write position or require the lock.
func (s *Store) readEntryAt(offset int64, size int32) (Entry, error) {
	return readEntryAtFile(s.logFile, offset, size)
}

func readEntryAtFile(f *os.File, offset int64, size int32) (Entry, error) {
	if f == nil {
		return Entry{}, ErrClosed
	}
	buf := make([]byte, size)
	if _, err := f.ReadAt(buf, offset); err != nil {
		return Entry{}, fmt.Errorf("group: read entry at %d: %w", offset, err)
	}
	return Unmarshal(buf)
}

// --- legacy format helpers (used only during migration) ---

// legacyListEntryIDs scans the old entries/{ab}/{62hex} directory layout and
// returns all entry IDs found. Used by GroupManager.MigrateFromLegacy.
func legacyListEntryIDs(dir string) ([][32]byte, error) {
	entriesDir := filepath.Join(dir, "entries")
	subdirs, err := os.ReadDir(entriesDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var ids [][32]byte
	for _, sub := range subdirs {
		if !sub.IsDir() || len(sub.Name()) != 2 {
			continue
		}
		files, _ := os.ReadDir(filepath.Join(entriesDir, sub.Name()))
		for _, f := range files {
			h := sub.Name() + f.Name()
			if len(h) != 64 {
				continue
			}
			b, err := hex.DecodeString(h)
			if err != nil || len(b) != 32 {
				continue
			}
			var id [32]byte
			copy(id[:], b)
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// legacyReadEntry reads a single entry file from the old per-file format.
func legacyReadEntry(dir string, id [32]byte) (Entry, error) {
	h := hex.EncodeToString(id[:])
	path := filepath.Join(dir, "entries", h[:2], h[2:])
	data, err := os.ReadFile(path)
	if err != nil {
		return Entry{}, err
	}
	return Unmarshal(data)
}

// MigrateFromLegacy reads all entries from the old per-file format in dir and
// appends them (in causal order) to dst. dst must be a freshly created Store.
// Returns the number of entries migrated.
func MigrateFromLegacy(dst *Store, srcDir string) (int, error) {
	ids, err := legacyListEntryIDs(srcDir)
	if err != nil {
		return 0, err
	}

	entries := make([]Entry, 0, len(ids))
	for _, id := range ids {
		e, err := legacyReadEntry(srcDir, id)
		if err != nil {
			continue // best-effort
		}
		entries = append(entries, e)
	}

	// Sort entries causally before inserting.
	sorted := TopoSort(entries)
	n := 0
	for _, e := range sorted {
		if err := dst.Append(e, nil); err == nil {
			n++
		}
	}
	return n, nil
}

// --- sorting helpers (kept here; also used by group_sync.go) ---

// TopoSort returns entries sorted in causal (topological) order: every entry
// appears after all its locally-known parents. Concurrent entries (no causal
// relationship) are ordered by (TS asc, ID lex asc) as a deterministic tiebreaker.
//
// Parents absent from the input slice are treated as already satisfied.
func TopoSort(entries []Entry) []Entry {
	if len(entries) == 0 {
		return entries
	}
	byID := make(map[[32]byte]Entry, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}

	inDeg := make(map[[32]byte]int, len(byID))
	children := make(map[[32]byte][][32]byte, len(byID))
	for id, e := range byID {
		if _, ok := inDeg[id]; !ok {
			inDeg[id] = 0
		}
		for _, p := range e.Parents {
			if _, local := byID[p]; local {
				inDeg[id]++
				children[p] = append(children[p], id)
			}
		}
	}

	ready := make([]Entry, 0, len(byID))
	for id, deg := range inDeg {
		if deg == 0 {
			ready = append(ready, byID[id])
		}
	}
	sortByTSAndID(ready)

	out := make([]Entry, 0, len(byID))
	for len(ready) > 0 {
		e := ready[0]
		ready = ready[1:]
		out = append(out, e)

		var newReady []Entry
		for _, cid := range children[e.ID] {
			inDeg[cid]--
			if inDeg[cid] == 0 {
				newReady = append(newReady, byID[cid])
			}
		}
		if len(newReady) > 0 {
			ready = append(ready, newReady...)
			sortByTSAndID(ready)
		}
	}
	return out
}

// sortByTSAndID sorts entries by (TS asc, ID lex asc).
func sortByTSAndID(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].TS != entries[j].TS {
			return entries[i].TS < entries[j].TS
		}
		return string(entries[i].ID[:]) < string(entries[j].ID[:])
	})
}
