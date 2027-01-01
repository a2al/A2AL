// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/a2al/a2al"
	a2crypto "github.com/a2al/a2al/crypto"
	"github.com/a2al/a2al/group"
)

func testLRUIdentity(t *testing.T) (ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := a2crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, aid
}

func TestGroupManager_LRUHibernationAndRelationsPreserved(t *testing.T) {
	gm := newGroupManager(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(gm.CloseAll)
	gm.SetMaxLoadedGroups(2)

	privA, aidA := testLRUIdentity(t)
	_, aidB := testLRUIdentity(t)

	stores := make([]*group.Store, 0, 5)
	gids := make([][32]byte, 0, 5)
	for i := 0; i < 5; i++ {
		s, err := gm.Create(aidA, privA, fmt.Sprintf("lru-room-%d", i))
		if err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
		if i == 0 {
			// Invite aidB to room 0 before it gets hibernated by later rooms.
			inv, err := group.NewEntry(privA, aidA, s.Heads(), group.KindInvite, group.WithBody(group.EncodeMemberBody(aidB)))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Append(inv, nil); err != nil {
				t.Fatal(err)
			}
		}
		stores = append(stores, s)
		gids = append(gids, s.ID())
		if got := gm.LoadedStoreCount(); got > 2 {
			t.Fatalf("after room %d: LoadedStoreCount=%d, want <= 2", i, got)
		}
	}

	// Room 0 should be hibernated now, while SharesGroup O(1) index still knows aidB.
	if stores[0].IsLoaded() {
		t.Fatalf("expected oldest room 0 to be hibernated")
	}
	if !gm.SharesGroup(aidA, aidB) {
		t.Fatalf("expected SharesGroup(aidA, aidB) == true across hibernation")
	}

	// Existing caller holding the *group.Store pointer wakes room 0 transparently!
	e, err := group.NewEntry(privA, aidA, stores[0].Heads(), "msg", group.WithBody([]byte("after-hibernate")))
	if err != nil {
		t.Fatal(err)
	}
	if err := stores[0].Append(e, nil); err != nil {
		t.Fatalf("Append on hibernated store pointer failed: %v", err)
	}
	if stores[0].EntryCount() != 3 {
		t.Fatalf("room 0 EntryCount=%d, want 3", stores[0].EntryCount())
	}

	// Re-opening room 0 through gm.Open returns the exact same pointer and keeps LRU bound <= 2.
	s0Again, err := gm.Open(aidA, gids[0])
	if err != nil {
		t.Fatal(err)
	}
	if s0Again != stores[0] {
		t.Fatalf("Open must preserve single *group.Store identity across hibernation")
	}
	// Re-opening remaining rooms keeps loaded count bounded at 2.
	for i := 1; i < 5; i++ {
		s, err := gm.Open(aidA, gids[i])
		if err != nil {
			t.Fatal(err)
		}
		if s.EntryCount() != 1 {
			t.Fatalf("room %d EntryCount=%d, want 1", i, s.EntryCount())
		}
	}
	if got := gm.LoadedStoreCount(); got > 2 {
		t.Fatalf("final LoadedStoreCount=%d, want <= 2", got)
	}

	// Dropping hibernated room 0 works cleanly on Windows and clears SharesGroup.
	if err := gm.Drop(aidA, gids[0]); err != nil {
		t.Fatalf("Drop hibernated room 0: %v", err)
	}
	if gm.SharesGroup(aidA, aidB) {
		t.Fatalf("expected SharesGroup(aidA, aidB) == false after Drop")
	}
}
