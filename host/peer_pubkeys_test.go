// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package host

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/a2al/a2al"
	acrypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/protocol"
)

func genHostTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := acrypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, aid
}

func TestHostPeerPubkeyPersistence_Reload_ZeroChurn_Rotation_AndLRU(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "peer_pubkeys.json")

	h1 := &Host{}
	if err := h1.EnablePeerPubkeyPersistence(cachePath); err != nil {
		t.Fatal(err)
	}
	// Missing file creates zero file until a verified pubkey is stored.
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("peer_pubkeys.json must not exist before first verified key")
	}

	pubA, _, aidA := genHostTestKey(t)
	h1.storeVerifiedPeerPubkey(aidA, pubA)

	st1, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("peer_pubkeys.json not created: %v", err)
	}

	// Storing the identical key again must NOT rewrite disk (zero churn).
	time.Sleep(15 * time.Millisecond)
	h1.storeVerifiedPeerPubkey(aidA, pubA)
	st2, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.ModTime().Equal(st1.ModTime()) {
		t.Fatalf("storing identical pubkey should not rewrite peer_pubkeys.json")
	}

	// Restart into fresh Host h2: loads verified key from disk as non-live fallback.
	h2 := &Host{}
	if err := h2.EnablePeerPubkeyPersistence(cachePath); err != nil {
		t.Fatal(err)
	}
	gotA, ok := h2.CachedPeerPubkey(aidA)
	if !ok || !bytes.Equal(gotA, pubA) {
		t.Fatalf("h2.CachedPeerPubkey(aidA) = (%v, %v), want (%x, true)", ok, gotA, pubA)
	}
	if _, isLive := h2.cachedPeerPubkey(aidA, true); isLive {
		t.Fatalf("disk-loaded pubkey must have Live=false until verified in this session")
	}
	// ResolveVerifiedPeerPubkey without DHT node falls back to persisted verified key.
	gotRes, ok := h2.ResolveVerifiedPeerPubkey(context.Background(), aidA)
	if !ok || !bytes.Equal(gotRes, pubA) {
		t.Fatalf("ResolveVerifiedPeerPubkey fallback failed: ok=%v", ok)
	}

	// Delegated opPub rotation: storing a new pubkey for aidA overwrites and persists immediately.
	pubA2, _, _ := genHostTestKey(t)
	h2.storeVerifiedPeerPubkey(aidA, pubA2)
	h3 := &Host{}
	if err := h3.EnablePeerPubkeyPersistence(cachePath); err != nil {
		t.Fatal(err)
	}
	gotA2, ok := h3.CachedPeerPubkey(aidA)
	if !ok || !bytes.Equal(gotA2, pubA2) {
		t.Fatalf("rotated pubkey did not persist across restart")
	}

	// Bounded LRU cap (1024): inserting > maxPersistedPeerPubkeys trims oldest entries.
	h4 := &Host{peerPubs: make(map[a2al.Address]peerPubkeyEntry)}
	for i := 0; i < maxPersistedPeerPubkeys+20; i++ {
		var a a2al.Address
		a[0] = 0xa0
		a[18] = byte(i >> 8)
		a[19] = byte(i)
		h4.peerPubs[a] = peerPubkeyEntry{
			Pub:       append(ed25519.PublicKey(nil), pubA...),
			UpdatedAt: int64(1000 + i),
		}
	}
	h4.prunePeerPubkeysLocked()
	if len(h4.peerPubs) != maxPersistedPeerPubkeys {
		t.Fatalf("pruned size = %d, want %d", len(h4.peerPubs), maxPersistedPeerPubkeys)
	}
	// Oldest entry (i=0) evicted; newest entry (i=max+19) retained.
	var oldest, newest a2al.Address
	oldest[0] = 0xa0
	newest[0] = 0xa0
	lastIdx := maxPersistedPeerPubkeys + 19
	newest[18] = byte(lastIdx >> 8)
	newest[19] = byte(lastIdx)
	if _, hasOld := h4.peerPubs[oldest]; hasOld {
		t.Fatalf("oldest entry should have been pruned")
	}
	if _, hasNew := h4.peerPubs[newest]; !hasNew {
		t.Fatalf("newest entry should have been retained")
	}
	_ = protocol.RecTypeEndpoint
}
