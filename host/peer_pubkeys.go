// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/a2al/a2al"
)

const maxPersistedPeerPubkeys = 1024

type peerPubkeyEntry struct {
	Pub       ed25519.PublicKey
	UpdatedAt int64
	Live      bool // true when cryptographically verified in this process session
}

type peerPubkeysDisk struct {
	Ver     uint8                      `json:"ver"`
	Entries map[string]peerPubkeyDiskV `json:"entries,omitempty"`
}

type peerPubkeyDiskV struct {
	Pub       string `json:"pub"`
	UpdatedAt int64  `json:"updated_at"`
}

// EnablePeerPubkeyPersistence loads persisted cryptographically verified
// Ed25519 peer public keys from path (marked Live=false) and enables
// atomic persistence on newly observed or rotated verified keys.
//
// Missing path is not an error and creates no file until a verified key is
// stored. Never populated from unverified TOFU hints.
func (h *Host) EnablePeerPubkeyPersistence(path string) error {
	if h == nil || strings.TrimSpace(path) == "" {
		return nil
	}
	h.peerPubMu.Lock()
	defer h.peerPubMu.Unlock()
	if h.peerPubs == nil {
		h.peerPubs = make(map[a2al.Address]peerPubkeyEntry)
	}
	h.peerPubPath = path

	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var disk peerPubkeysDisk
	if err := json.Unmarshal(b, &disk); err != nil {
		// Corrupted cache is non-fatal; start fresh without failing startup.
		return nil
	}
	for aidStr, v := range disk.Entries {
		aid, err := a2al.ParseAddress(strings.TrimSpace(aidStr))
		if err != nil || aid == (a2al.Address{}) {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(v.Pub))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		// Never overwrite a key already live-verified in this session.
		if cur, exists := h.peerPubs[aid]; exists && cur.Live {
			continue
		}
		h.peerPubs[aid] = peerPubkeyEntry{
			Pub:       ed25519.PublicKey(raw),
			UpdatedAt: v.UpdatedAt,
			Live:      false,
		}
	}
	h.prunePeerPubkeysLocked()
	return nil
}

// storeVerifiedPeerPubkey records a cryptographically verified Ed25519 public
// key for peer (from mTLS, DHT VerifySignedRecord, mailbox, or SealedEnvelope).
// Writes atomically to disk ONLY when the entry is newly inserted or rotated
// so repeated traffic to known peers causes zero disk churn.
func (h *Host) storeVerifiedPeerPubkey(peer a2al.Address, pub ed25519.PublicKey) {
	if h == nil || peer == (a2al.Address{}) || len(pub) != ed25519.PublicKeySize {
		return
	}
	cp := append(ed25519.PublicKey(nil), pub...)
	now := time.Now().Unix()

	h.peerPubMu.Lock()
	if h.peerPubs == nil {
		h.peerPubs = make(map[a2al.Address]peerPubkeyEntry)
	}
	prev, existed := h.peerPubs[peer]
	keyChanged := !existed || !bytes.Equal(prev.Pub, cp)
	h.peerPubs[peer] = peerPubkeyEntry{
		Pub:       cp,
		UpdatedAt: now,
		Live:      true,
	}
	if keyChanged {
		h.prunePeerPubkeysLocked()
	}
	path := h.peerPubPath
	var snap []byte
	if keyChanged && path != "" {
		snap = h.marshalPeerPubkeysLocked()
	}
	h.peerPubMu.Unlock()

	if len(snap) > 0 && path != "" {
		_ = writePeerPubkeysAtomic(path, snap)
	}
}

func (h *Host) cachedPeerPubkey(peer a2al.Address, liveOnly bool) (ed25519.PublicKey, bool) {
	if h == nil || peer == (a2al.Address{}) {
		return nil, false
	}
	h.peerPubMu.Lock()
	ent, ok := h.peerPubs[peer]
	h.peerPubMu.Unlock()
	if !ok || len(ent.Pub) != ed25519.PublicKeySize {
		return nil, false
	}
	if liveOnly && !ent.Live {
		return nil, false
	}
	return append(ed25519.PublicKey(nil), ent.Pub...), true
}

func (h *Host) prunePeerPubkeysLocked() {
	if len(h.peerPubs) <= maxPersistedPeerPubkeys {
		return
	}
	type item struct {
		aid a2al.Address
		ts  int64
	}
	list := make([]item, 0, len(h.peerPubs))
	for aid, ent := range h.peerPubs {
		list = append(list, item{aid: aid, ts: ent.UpdatedAt})
	}
	slices.SortFunc(list, func(a, b item) int {
		if a.ts != b.ts {
			if a.ts < b.ts {
				return -1
			}
			return 1
		}
		return bytes.Compare(a.aid[:], b.aid[:])
	})
	drop := len(list) - maxPersistedPeerPubkeys
	for i := 0; i < drop; i++ {
		delete(h.peerPubs, list[i].aid)
	}
}

func (h *Host) marshalPeerPubkeysLocked() []byte {
	disk := peerPubkeysDisk{
		Ver:     1,
		Entries: make(map[string]peerPubkeyDiskV, len(h.peerPubs)),
	}
	for aid, ent := range h.peerPubs {
		if len(ent.Pub) != ed25519.PublicKeySize {
			continue
		}
		disk.Entries[aid.String()] = peerPubkeyDiskV{
			Pub:       base64.RawURLEncoding.EncodeToString(ent.Pub),
			UpdatedAt: ent.UpdatedAt,
		}
	}
	b, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return nil
	}
	return b
}

func writePeerPubkeysAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
