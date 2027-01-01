// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/group"
)

// storeKey identifies a single (AID, Group) replica.
type storeKey struct {
	AID     a2al.Address
	GroupID [32]byte
}

// DefaultMaxLoadedGroups bounds how many Group replicas keep their in-memory
// index and entries.log handle resident simultaneously. Cold stores hibernate
// cleanly via Store.Hibernate() and reload transparently from entries.idx on
// next access without breaking callers holding *group.Store pointers.
const DefaultMaxLoadedGroups = 64

type loadedGroupEntry struct {
	store *group.Store
	seq   uint64
}

// GroupManager manages the lifecycle of per-AID local Group replicas.
//
// Storage layout: {baseDir}/{aid_hex}/groups/{group_id_hex}/
// where baseDir = dataDir/agents.
//
// Each local AID maintains its own replica; deleting an AID's directory
// automatically removes all its group stores without affecting other members.
//
// All methods are safe for concurrent use.
type GroupManager struct {
	baseDir string // = dataDir/agents
	mu      sync.RWMutex
	open    map[storeKey]*group.Store
	log     *slog.Logger

	// LRU tracker for currently loaded (non-hibernated) group stores.
	// Lock discipline: never hold lruMu while calling Store.Hibernate(), and
	// never nest lruMu with relMu or Store.mu.
	lruMu     sync.Mutex
	maxLoaded int
	accessSeq uint64
	loaded    map[storeKey]loadedGroupEntry

	// O(1) reverse co-membership index for SharesGroup(local, remote).
	// Lock discipline: never hold group.Store.mu and relMu simultaneously.
	// Store callbacks read Members() outside relMu, then overwrite the whole
	// group snapshot under relMu.
	relInitMu  sync.Mutex
	relMu      sync.RWMutex
	relLoaded  map[a2al.Address]bool
	relLoading map[a2al.Address]bool
	relDirty   map[storeKey]*group.Store
	relDropGen map[storeKey]uint64
	relPeers   map[a2al.Address]map[a2al.Address]map[[32]byte]struct{}
	relMembers map[storeKey]map[a2al.Address]struct{}
}

func newGroupManager(dataDir string, log *slog.Logger) *GroupManager {
	gm := &GroupManager{
		baseDir:    filepath.Join(dataDir, "agents"),
		open:       make(map[storeKey]*group.Store),
		log:        log,
		maxLoaded:  DefaultMaxLoadedGroups,
		loaded:     make(map[storeKey]loadedGroupEntry),
		relLoaded:  make(map[a2al.Address]bool),
		relLoading: make(map[a2al.Address]bool),
		relDirty:   make(map[storeKey]*group.Store),
		relDropGen: make(map[storeKey]uint64),
		relPeers:   make(map[a2al.Address]map[a2al.Address]map[[32]byte]struct{}),
		relMembers: make(map[storeKey]map[a2al.Address]struct{}),
	}
	// Best-effort migration of legacy shared stores.
	if err := gm.migrateLegacy(dataDir); err != nil {
		log.Warn("group manager: legacy migration failed (old data inaccessible)", "err", err)
	}
	return gm
}

// SetMaxLoadedGroups configures the LRU cap on simultaneously loaded (open FD
// + resident index) Group stores. Values <= 0 disable LRU hibernation.
func (gm *GroupManager) SetMaxLoadedGroups(n int) {
	if gm == nil {
		return
	}
	gm.lruMu.Lock()
	gm.maxLoaded = n
	victims := gm.evictExcessLocked(storeKey{}, false)
	gm.lruMu.Unlock()
	for _, v := range victims {
		_ = v.Hibernate()
	}
}

// LoadedStoreCount returns how many cached Group stores currently have resident
// indexes and open log handles (non-hibernated).
func (gm *GroupManager) LoadedStoreCount() int {
	if gm == nil {
		return 0
	}
	gm.mu.RLock()
	stores := make([]*group.Store, 0, len(gm.open))
	for _, s := range gm.open {
		if s != nil {
			stores = append(stores, s)
		}
	}
	gm.mu.RUnlock()
	n := 0
	for _, s := range stores {
		if s.IsLoaded() {
			n++
		}
	}
	return n
}

func (gm *GroupManager) touchLoaded(key storeKey, s *group.Store) {
	if gm == nil || s == nil {
		return
	}
	gm.lruMu.Lock()
	gm.accessSeq++
	gm.loaded[key] = loadedGroupEntry{store: s, seq: gm.accessSeq}
	victims := gm.evictExcessLocked(key, true)
	gm.lruMu.Unlock()
	for _, v := range victims {
		_ = v.Hibernate()
	}
}

func (gm *GroupManager) evictExcessLocked(keep storeKey, hasKeep bool) []*group.Store {
	if gm.maxLoaded <= 0 {
		return nil
	}
	var victims []*group.Store
	for len(gm.loaded) > gm.maxLoaded {
		var victimKey storeKey
		var victim loadedGroupEntry
		first := true
		for k, e := range gm.loaded {
			if hasKeep && k == keep {
				continue
			}
			if first || e.seq < victim.seq {
				victimKey = k
				victim = e
				first = false
			}
		}
		if first {
			break
		}
		delete(gm.loaded, victimKey)
		if victim.store != nil {
			victims = append(victims, victim.store)
		}
	}
	return victims
}

func (gm *GroupManager) forgetLoaded(key storeKey) {
	if gm == nil {
		return
	}
	gm.lruMu.Lock()
	delete(gm.loaded, key)
	gm.lruMu.Unlock()
}

func (gm *GroupManager) attachMembershipHook(aid a2al.Address, gid [32]byte, s *group.Store) {
	if s == nil {
		return
	}
	s.SetOnMembershipChange(func() {
		gm.refreshGroupRelations(aid, gid, s)
	})
}

func activeGroupPeers(local a2al.Address, ms group.MemberSet) map[a2al.Address]struct{} {
	if ms.Role(local) < group.RoleMember {
		return nil
	}
	var out map[a2al.Address]struct{}
	for mem, role := range ms.All() {
		if mem == local || role < group.RoleMember {
			continue
		}
		if out == nil {
			out = make(map[a2al.Address]struct{})
		}
		out[mem] = struct{}{}
	}
	return out
}

// replaceGroupSnapshotLocked overwrites the indexed active peer set for
// (local, gid). Caller must hold gm.relMu.Lock().
func (gm *GroupManager) replaceGroupSnapshotLocked(local a2al.Address, gid [32]byte, next map[a2al.Address]struct{}) {
	key := storeKey{AID: local, GroupID: gid}
	if old := gm.relMembers[key]; len(old) > 0 {
		if peers := gm.relPeers[local]; peers != nil {
			for p := range old {
				if gset := peers[p]; gset != nil {
					delete(gset, gid)
					if len(gset) == 0 {
						delete(peers, p)
					}
				}
			}
			if len(peers) == 0 {
				delete(gm.relPeers, local)
			}
		}
	}
	if len(next) == 0 {
		delete(gm.relMembers, key)
		return
	}
	gm.relMembers[key] = next
	peers := gm.relPeers[local]
	if peers == nil {
		peers = make(map[a2al.Address]map[[32]byte]struct{})
		gm.relPeers[local] = peers
	}
	for p := range next {
		gset := peers[p]
		if gset == nil {
			gset = make(map[[32]byte]struct{})
			peers[p] = gset
		}
		gset[gid] = struct{}{}
	}
}

func (gm *GroupManager) isCurrentOpen(key storeKey, s *group.Store) bool {
	gm.mu.RLock()
	cur := gm.open[key]
	gm.mu.RUnlock()
	return cur == s && s != nil
}

func (gm *GroupManager) refreshGroupRelations(aid a2al.Address, gid [32]byte, s *group.Store) {
	if gm == nil || s == nil {
		return
	}
	key := storeKey{AID: aid, GroupID: gid}
	if !gm.isCurrentOpen(key, s) {
		return
	}
	gm.relMu.RLock()
	active := gm.relLoaded[aid] || gm.relLoading[aid]
	gen := gm.relDropGen[key]
	gm.relMu.RUnlock()
	if !active {
		return
	}
	// Read Members() outside relMu/mu to guarantee zero lock nesting.
	ms, err := s.Members()
	// Re-check store liveness after reading Members(): if Drop closed and
	// removed this store while the callback was in flight, never write back
	// stale cached members.
	if !gm.isCurrentOpen(key, s) {
		return
	}
	var next map[a2al.Address]struct{}
	if err == nil {
		next = activeGroupPeers(aid, ms)
	}
	gm.relMu.Lock()
	if gm.relDropGen[key] != gen {
		gm.relMu.Unlock()
		return
	}
	if gm.relLoading[aid] {
		gm.relDirty[key] = s
	}
	if gm.relLoaded[aid] {
		gm.replaceGroupSnapshotLocked(aid, gid, next)
	}
	gm.relMu.Unlock()
}

func (gm *GroupManager) dropGroupRelations(aid a2al.Address, gid [32]byte) {
	if gm == nil {
		return
	}
	gm.relMu.Lock()
	key := storeKey{AID: aid, GroupID: gid}
	gm.relDropGen[key]++
	if gm.relLoading[aid] {
		// Record a nil tombstone so an in-progress cold load cannot re-insert
		// a group that was dropped concurrently.
		gm.relDirty[key] = nil
	} else {
		delete(gm.relDirty, key)
	}
	if gm.relLoaded[aid] || gm.relLoading[aid] {
		gm.replaceGroupSnapshotLocked(aid, gid, nil)
	}
	gm.relMu.Unlock()
}

func (gm *GroupManager) ensureRelationsLoaded(local a2al.Address) {
	gm.relInitMu.Lock()
	defer gm.relInitMu.Unlock()

	gm.relMu.RLock()
	loaded := gm.relLoaded[local]
	gm.relMu.RUnlock()
	if loaded {
		return
	}

	gm.relMu.Lock()
	gm.relLoading[local] = true
	gm.relMu.Unlock()

	metas, err := gm.List(local)
	snapshots := make(map[[32]byte]map[a2al.Address]struct{}, len(metas))
	if err == nil {
		for _, m := range metas {
			s, oerr := gm.Open(local, m.GroupID)
			if oerr != nil {
				continue
			}
			ms, merr := s.Members()
			if merr != nil {
				continue
			}
			if peers := activeGroupPeers(local, ms); len(peers) > 0 {
				snapshots[m.GroupID] = peers
			}
		}
	}

	gm.relMu.Lock()
	for gid, peers := range snapshots {
		gm.replaceGroupSnapshotLocked(local, gid, peers)
	}
	for {
		var dirty []struct {
			key storeKey
			s   *group.Store
		}
		for k, s := range gm.relDirty {
			if k.AID == local {
				dirty = append(dirty, struct {
					key storeKey
					s   *group.Store
				}{k, s})
				delete(gm.relDirty, k)
			}
		}
		if len(dirty) == 0 {
			gm.relLoading[local] = false
			gm.relLoaded[local] = true
			gm.relMu.Unlock()
			return
		}
		gm.relMu.Unlock()
		updates := make(map[[32]byte]map[a2al.Address]struct{}, len(dirty))
		for _, item := range dirty {
			if item.s == nil || !gm.isCurrentOpen(item.key, item.s) {
				updates[item.key.GroupID] = nil
				continue
			}
			ms, merr := item.s.Members()
			if merr == nil && gm.isCurrentOpen(item.key, item.s) {
				updates[item.key.GroupID] = activeGroupPeers(local, ms)
			} else {
				updates[item.key.GroupID] = nil
			}
		}
		gm.relMu.Lock()
		for gid, peers := range updates {
			gm.replaceGroupSnapshotLocked(local, gid, peers)
		}
	}
}

// SharesGroup reports in O(1) (after lazy per-AID load) whether local and
// remote currently both hold Role >= RoleMember in at least one local group
// replica of local.
func (gm *GroupManager) SharesGroup(local, remote a2al.Address) bool {
	if gm == nil || local == remote || local == (a2al.Address{}) || remote == (a2al.Address{}) {
		return false
	}
	gm.relMu.RLock()
	if gm.relLoaded[local] {
		ok := len(gm.relPeers[local][remote]) > 0
		gm.relMu.RUnlock()
		return ok
	}
	gm.relMu.RUnlock()

	gm.ensureRelationsLoaded(local)
	gm.relMu.RLock()
	ok := len(gm.relPeers[local][remote]) > 0
	gm.relMu.RUnlock()
	return ok
}

// SharedGroupIDs returns a snapshot of all group IDs where both local and
// remote currently hold Role >= RoleMember in local's replicas. Uses the O(1)
// in-memory relation index after lazy per-AID load.
func (gm *GroupManager) SharedGroupIDs(local, remote a2al.Address) [][32]byte {
	if gm == nil || local == remote || local == (a2al.Address{}) || remote == (a2al.Address{}) {
		return nil
	}
	gm.relMu.RLock()
	loaded := gm.relLoaded[local]
	if loaded {
		gmap := gm.relPeers[local][remote]
		if len(gmap) == 0 {
			gm.relMu.RUnlock()
			return nil
		}
		out := make([][32]byte, 0, len(gmap))
		for gid := range gmap {
			out = append(out, gid)
		}
		gm.relMu.RUnlock()
		return out
	}
	gm.relMu.RUnlock()

	gm.ensureRelationsLoaded(local)
	gm.relMu.RLock()
	gmap := gm.relPeers[local][remote]
	var out [][32]byte
	if len(gmap) > 0 {
		out = make([][32]byte, 0, len(gmap))
		for gid := range gmap {
			out = append(out, gid)
		}
	}
	gm.relMu.RUnlock()
	return out
}

// LoadedSharedGroupsForPeer returns all (localAID, groupID) pairs currently
// indexed in memory where remote holds Role >= RoleMember. Strictly read-only
// and never performs disk I/O, making it safe to invoke from passive DHT
// observation callbacks (observeEndpointRecord).
func (gm *GroupManager) LoadedSharedGroupsForPeer(remote a2al.Address) []alignGroupKey {
	if gm == nil || remote == (a2al.Address{}) {
		return nil
	}
	gm.relMu.RLock()
	var out []alignGroupKey
	for local, peers := range gm.relPeers {
		if gmap := peers[remote]; len(gmap) > 0 {
			for gid := range gmap {
				out = append(out, alignGroupKey{aid: local, gid: gid})
			}
		}
	}
	gm.relMu.RUnlock()
	return out
}

// storeDir returns the canonical filesystem directory for a (AID, Group) replica.
func (gm *GroupManager) storeDir(aid a2al.Address, groupID [32]byte) string {
	return filepath.Join(gm.baseDir, hex.EncodeToString(aid[:]), "groups", hex.EncodeToString(groupID[:]))
}

// Create creates a new Group for aid and returns the opened Store.
func (gm *GroupManager) Create(aid a2al.Address, priv []byte, title string) (*group.Store, error) {
	dir, err := gm.prepareNewGroupDir(aid)
	if err != nil {
		return nil, err
	}

	s, err := group.Create(dir, priv, aid, title)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}

	id := s.ID()
	finalDir := gm.storeDir(aid, id)
	if err := os.MkdirAll(filepath.Dir(finalDir), 0o700); err != nil {
		_ = s.Close()
		os.RemoveAll(dir)
		return nil, err
	}

	// Close BEFORE renaming: on Windows, os.Rename fails with "Access is denied"
	// if entries.log inside the source directory is still held open.
	_ = s.Close()
	if err := os.Rename(dir, finalDir); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("group manager: rename to final dir: %w", err)
	}

	// Reopen from the canonical path so the Store's internal paths are correct.
	s2, err := group.Open(finalDir)
	if err != nil {
		return nil, err
	}
	gm.attachMembershipHook(aid, id, s2)
	key := storeKey{AID: aid, GroupID: id}
	gm.mu.Lock()
	gm.open[key] = s2
	gm.mu.Unlock()
	gm.touchLoaded(key, s2)
	gm.refreshGroupRelations(aid, id, s2)
	return s2, nil
}

// prepareNewGroupDir creates a temporary directory under the AID's groups dir.
func (gm *GroupManager) prepareNewGroupDir(aid a2al.Address) (string, error) {
	aidGroupsDir := filepath.Join(gm.baseDir, hex.EncodeToString(aid[:]), "groups")
	if err := os.MkdirAll(aidGroupsDir, 0o700); err != nil {
		return "", fmt.Errorf("group manager: mkdir: %w", err)
	}
	tmp, err := os.MkdirTemp(aidGroupsDir, ".new-")
	if err != nil {
		return "", fmt.Errorf("group manager: mkdirtemp: %w", err)
	}
	return tmp, nil
}

// Open returns the Store for (aid, groupID), opening from disk if not cached.
func (gm *GroupManager) Open(aid a2al.Address, groupID [32]byte) (*group.Store, error) {
	key := storeKey{AID: aid, GroupID: groupID}

	gm.mu.RLock()
	if s, ok := gm.open[key]; ok {
		gm.mu.RUnlock()
		gm.touchLoaded(key, s)
		return s, nil
	}
	gm.mu.RUnlock()

	gm.mu.Lock()
	if s, ok := gm.open[key]; ok {
		gm.mu.Unlock()
		gm.touchLoaded(key, s)
		return s, nil
	}
	s, err := group.Open(gm.storeDir(aid, groupID))
	if err != nil {
		gm.mu.Unlock()
		if errors.Is(err, group.ErrNoStore) {
			return nil, fmt.Errorf("aid %s has no local replica of group %x: call group_join with the invite link (or with group_id plus creator_aid) before reading or appending; group_list shows which groups this aid has joined",
				aid, groupID[:8])
		}
		return nil, fmt.Errorf("group manager: open %x (aid %x): %w", groupID[:4], aid[:4], err)
	}
	gm.attachMembershipHook(aid, groupID, s)
	gm.open[key] = s
	gm.mu.Unlock()
	gm.touchLoaded(key, s)
	return s, nil
}

// Join initialises or opens the local Group store for a joining member.
func (gm *GroupManager) Join(aid a2al.Address, groupID [32]byte, creatorAID a2al.Address, title string) (*group.Store, error) {
	key := storeKey{AID: aid, GroupID: groupID}

	// Fast path: already cached.
	gm.mu.RLock()
	if s, ok := gm.open[key]; ok {
		gm.mu.RUnlock()
		gm.touchLoaded(key, s)
		return s, nil
	}
	gm.mu.RUnlock()

	finalDir := gm.storeDir(aid, groupID)
	if _, err := os.Stat(finalDir); err == nil {
		// Directory already exists from a prior join; just open it.
		return gm.Open(aid, groupID)
	}

	if err := os.MkdirAll(filepath.Dir(finalDir), 0o700); err != nil {
		return nil, fmt.Errorf("group manager: mkdir: %w", err)
	}

	s, err := group.Join(finalDir, groupID, creatorAID, title)
	if err != nil {
		return nil, err
	}
	gm.attachMembershipHook(aid, groupID, s)
	gm.mu.Lock()
	gm.open[key] = s
	gm.mu.Unlock()
	gm.touchLoaded(key, s)
	gm.refreshGroupRelations(aid, groupID, s)
	return s, nil
}

// List returns the metadata of all locally stored Groups for aid.
func (gm *GroupManager) List(aid a2al.Address) ([]group.Meta, error) {
	gm.mu.RLock()
	defer gm.mu.RUnlock()
	aidGroupsDir := filepath.Join(gm.baseDir, hex.EncodeToString(aid[:]), "groups")
	dirs, err := os.ReadDir(aidGroupsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var metas []group.Meta
	for _, d := range dirs {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		dir := filepath.Join(aidGroupsDir, d.Name())
		m, err := group.ReadMeta(dir)
		if err != nil {
			gm.log.Debug("group manager: skip dir (no valid meta)", "dir", d.Name(), "err", err)
			continue
		}
		metas = append(metas, m)
	}
	return metas, nil
}

// Drop closes the local replica and deletes it from disk.
func (gm *GroupManager) Drop(aid a2al.Address, groupID [32]byte) error {
	key := storeKey{AID: aid, GroupID: groupID}
	gm.forgetLoaded(key)
	gm.mu.Lock()
	if s := gm.open[key]; s != nil {
		delete(gm.open, key)
		s.SetOnMembershipChange(nil)
		_ = s.Close()
	}
	err := os.RemoveAll(gm.storeDir(aid, groupID))
	gm.mu.Unlock()
	gm.dropGroupRelations(aid, groupID)
	return err
}

// CloseAll closes every open Group store handle managed by gm.
func (gm *GroupManager) CloseAll() {
	if gm == nil {
		return
	}
	gm.lruMu.Lock()
	clear(gm.loaded)
	gm.lruMu.Unlock()
	gm.mu.Lock()
	stores := make([]*group.Store, 0, len(gm.open))
	for k, s := range gm.open {
		if s != nil {
			s.SetOnMembershipChange(nil)
			stores = append(stores, s)
		}
		delete(gm.open, k)
	}
	gm.mu.Unlock()
	for _, s := range stores {
		_ = s.Close()
	}
}

// --- legacy migration ---

// migrateLegacy detects the old shared-store layout (dataDir/groups/{group_id}/)
// and converts each store to per-AID replicas for every member AID that is
// registered as a local agent on this daemon.
//
// Migration is best-effort: any individual group that fails to migrate is
// skipped with a warning; the daemon continues to start normally. After a
// successful migration of all groups, the old directory is renamed to
// dataDir/groups.migrated so it is not re-processed on subsequent starts.
func (gm *GroupManager) migrateLegacy(dataDir string) error {
	oldBase := filepath.Join(dataDir, "groups")
	if _, err := os.Stat(oldBase); os.IsNotExist(err) {
		return nil // no legacy data
	}

	// Read local AID directories from dataDir/agents/ to know which AIDs to check.
	aidDirs, err := os.ReadDir(gm.baseDir)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var localAIDs []a2al.Address
	for _, d := range aidDirs {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		b, err := hex.DecodeString(d.Name())
		if err != nil || len(b) != 21 {
			continue
		}
		var aid a2al.Address
		copy(aid[:], b)
		localAIDs = append(localAIDs, aid)
	}

	gm.log.Info("group manager: migrating legacy shared stores", "old_dir", oldBase, "local_aids", len(localAIDs))

	groupDirs, err := os.ReadDir(oldBase)
	if err != nil {
		return err
	}

	for _, gd := range groupDirs {
		if !gd.IsDir() || strings.HasPrefix(gd.Name(), ".") {
			continue
		}
		srcDir := filepath.Join(oldBase, gd.Name())
		if err := gm.migrateOneGroup(srcDir, localAIDs); err != nil {
			gm.log.Warn("group manager: migration skipped for group", "dir", gd.Name(), "err", err)
		}
	}

	// Rename old directory so we don't repeat migration on next start.
	migratedName := oldBase + ".migrated"
	if err := os.Rename(oldBase, migratedName); err != nil {
		gm.log.Warn("group manager: could not rename old groups dir", "err", err)
	} else {
		gm.log.Info("group manager: legacy migration complete", "renamed_to", migratedName)
	}
	return nil
}

// migrateOneGroup reads a single old shared group store and creates per-AID
// copies for every local AID that is a member of that group.
func (gm *GroupManager) migrateOneGroup(srcDir string, localAIDs []a2al.Address) error {
	// Read metadata first (fast, no entry scan needed).
	meta, err := group.ReadMeta(srcDir)
	if err != nil {
		return fmt.Errorf("read meta: %w", err)
	}

	// Determine which local AIDs are members by migrating to a temp store and
	// replaying the membership log.  We create the temp store in memory by
	// doing a full read of legacy entries to get the member set.
	//
	// To avoid duplicating the migration logic across AIDs we create one
	// representative store, replay members, then hard-link or copy to each
	// member AID's directory.
	//
	// For simplicity in this migration path, we create ONE copy first (for the
	// creator AID if local, otherwise for the first matching member), replay
	// members, then copy the entries.log to each additional member.

	// Create a temporary migration store for member detection.
	tmpDir, err := os.MkdirTemp("", "a2al-migrate-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	// Write meta so group.Join works.
	tmpStore, err := group.Join(tmpDir, meta.GroupID, meta.CreatorAID, meta.Title)
	if err != nil {
		return fmt.Errorf("create temp store: %w", err)
	}
	n, err := group.MigrateFromLegacy(tmpStore, srcDir)
	if err != nil {
		_ = tmpStore.Close()
		return fmt.Errorf("migrate entries: %w", err)
	}
	ms, err := tmpStore.Members()
	_ = tmpStore.Close()
	if err != nil {
		return fmt.Errorf("replay members: %w", err)
	}

	gm.log.Debug("group manager: migrating group",
		"group", hex.EncodeToString(meta.GroupID[:4]),
		"entries", n,
	)

	// Copy to each matching local AID.
	for _, aid := range localAIDs {
		if ms.Role(aid) < group.RolePending {
			continue // this AID was not a member
		}
		dstDir := gm.storeDir(aid, meta.GroupID)
		if _, err := os.Stat(dstDir); err == nil {
			continue // already exists; skip
		}
		if err := os.MkdirAll(filepath.Dir(dstDir), 0o700); err != nil {
			gm.log.Warn("group manager: mkdir for migrated store", "aid", hex.EncodeToString(aid[:4]), "err", err)
			continue
		}
		// Copy tmpDir → dstDir.
		if err := copyDir(tmpDir, dstDir); err != nil {
			gm.log.Warn("group manager: copy migrated store", "aid", hex.EncodeToString(aid[:4]), "err", err)
			os.RemoveAll(dstDir)
		} else {
			gm.log.Info("group manager: migrated group for AID",
				"aid", hex.EncodeToString(aid[:4]),
				"group", hex.EncodeToString(meta.GroupID[:4]),
			)
		}
	}
	return nil
}

// copyDir recursively copies src to dst (dst must not exist).
func copyDir(src, dst string) error {
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		srcPath := filepath.Join(src, e.Name())
		dstPath := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyDir(srcPath, dstPath); err != nil {
				return err
			}
		} else {
			data, err := os.ReadFile(srcPath)
			if err != nil {
				return err
			}
			if err := os.WriteFile(dstPath, data, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}
