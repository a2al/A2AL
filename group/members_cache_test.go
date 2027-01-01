// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package group

import (
	"crypto/ed25519"
	"fmt"
	"testing"

	"github.com/a2al/a2al"
	a2crypto "github.com/a2al/a2al/crypto"
)

func testMemberIdentity(t *testing.T) (ed25519.PrivateKey, a2al.Address) {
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

// TestMembersCacheSurvivesNonMembershipAppendsAndReplaysOnlyMembershipKinds
// verifies that:
//   - Normal non-membership entries (msg, retract, budget, spend) do NOT
//     invalidate membersOK, avoiding O(N) membership replay on every message.
//   - Membership entries (invite, propose_invite, grant_admin, revoke_admin,
//     revoke) invalidate membersOK immediately and replay via memberIdxs only.
//   - Re-opening from disk and RebuildDerived preserve exact MemberSet state.
func TestMembersCacheSurvivesNonMembershipAppendsAndReplaysOnlyMembershipKinds(t *testing.T) {
	dir := t.TempDir()
	privCreator, creator := testMemberIdentity(t)
	privBob, bob := testMemberIdentity(t)
	_, carol := testMemberIdentity(t)

	s, err := Create(dir, privCreator, creator, "p0-members-cache")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	// Seed cache.
	ms, err := s.Members()
	if err != nil || ms.Role(creator) != RoleCreator {
		t.Fatalf("initial Members: ms=%v err=%v", ms, err)
	}
	if !s.membersOK {
		t.Fatal("expected membersOK=true after Members()")
	}

	// Invite Bob -> membership kind MUST invalidate membersOK.
	inv, err := NewEntry(privCreator, creator, s.Heads(), KindInvite, WithBody(EncodeMemberBody(bob)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(inv, nil); err != nil {
		t.Fatal(err)
	}
	if s.membersOK {
		t.Fatal("KindInvite must invalidate membersOK")
	}
	ms, err = s.Members()
	if err != nil || ms.Role(bob) != RoleMember {
		t.Fatalf("after invite: bob role=%v err=%v", ms.Role(bob), err)
	}

	// Append 500 non-membership entries: membersOK MUST stay true throughout!
	for i := 0; i < 500; i++ {
		e, err := NewEntry(privBob, bob, s.Heads(), "msg", WithBody([]byte(fmt.Sprintf("m-%d", i))))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
		if !s.membersOK {
			t.Fatalf("non-membership msg %d wrongly invalidated membersOK", i)
		}
	}
	if len(s.memberIdxs) != 2 { // genesis meta + invite bob
		t.Fatalf("memberIdxs len=%d, want 2 (only membership-kind entries)", len(s.memberIdxs))
	}

	// GrantAdmin Bob -> invalidates; then Bob proposes Carol -> invalidates;
	// RevokeAdmin Bob -> invalidates; Creator revokes Bob -> invalidates.
	for _, tc := range []struct {
		name     string
		priv     ed25519.PrivateKey
		author   a2al.Address
		kind     string
		target   a2al.Address
		checkAID a2al.Address
		wantRole MemberRole
	}{
		{"grant_admin", privCreator, creator, KindGrantAdmin, bob, bob, RoleAdmin},
		{"propose_invite", privBob, bob, KindProposeInvite, carol, carol, RolePending},
		{"revoke_admin", privCreator, creator, KindRevokeAdmin, bob, bob, RoleMember},
		{"revoke", privCreator, creator, KindRevoke, bob, bob, RoleRevoked},
	} {
		e, err := NewEntry(tc.priv, tc.author, s.Heads(), tc.kind, WithBody(EncodeMemberBody(tc.target)))
		if err != nil {
			t.Fatalf("%s NewEntry: %v", tc.name, err)
		}
		if err := s.Append(e, nil); err != nil {
			t.Fatalf("%s Append: %v", tc.name, err)
		}
		if s.membersOK {
			t.Fatalf("%s must invalidate membersOK", tc.name)
		}
		ms, err = s.Members()
		if err != nil || ms.Role(tc.checkAID) != tc.wantRole {
			t.Fatalf("%s: got role=%v want=%v err=%v", tc.name, ms.Role(tc.checkAID), tc.wantRole, err)
		}
	}

	// Verify RebuildDerived and fresh Open from disk produce identical MemberSet.
	if err := s.RebuildDerived(); err != nil {
		t.Fatalf("RebuildDerived: %v", err)
	}
	msRebuilt, err := s.Members()
	if err != nil || msRebuilt.Role(bob) != RoleRevoked || msRebuilt.Role(carol) != RolePending {
		t.Fatalf("after RebuildDerived: bob=%v carol=%v err=%v", msRebuilt.Role(bob), msRebuilt.Role(carol), err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer func() { _ = s2.Close() }()
	msDisk, err := s2.Members()
	if err != nil || msDisk.Role(creator) != RoleCreator || msDisk.Role(bob) != RoleRevoked || msDisk.Role(carol) != RolePending {
		t.Fatalf("after re-Open: creator=%v bob=%v carol=%v err=%v",
			msDisk.Role(creator), msDisk.Role(bob), msDisk.Role(carol), err)
	}
}
