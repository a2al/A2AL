// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/a2al/a2al/group"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// group_read's after_seq and the replica's read_cursor are two different things,
// and this pins the boundary between them because it is the one most easily
// eroded: after_seq is an exclusive seq bound supplied per call and never
// remembered, while read_cursor is a persisted bookmark that only the caller
// advances.
//
// Reading must not advance the bookmark: the advance rate controls how often
// a consumer is notified, and an auditor reading the full log depends on
// reading being free of side effects.
func TestGroupReadDoesNotMoveReadCursor(t *testing.T) {
	d := newTestDaemon(t)
	d.groups = newGroupManager(d.dataDir, d.log)

	priv, aid := testSyncIdentity(t)
	s, err := d.groups.Create(aid, priv, "cursor")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	gid := s.ID()

	for _, body := range []string{"one", "two", "three"} {
		e, err := group.NewEntry(priv, aid, s.Heads(), "msg", group.WithBody([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
	}

	read := func(t *testing.T, args mcpGroupReadArgs) map[string]any {
		t.Helper()
		args.GroupID = hex.EncodeToString(gid[:])
		args.AID = aid.String()
		res, err := d.mcpGroupRead(context.Background(), nil,
			&mcp.CallToolParamsFor[mcpGroupReadArgs]{Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res.StructuredContent
	}
	entryCount := func(m map[string]any) int {
		return len(m["entries"].([]map[string]any))
	}

	total := s.MaxSeq()

	// Omitted after_seq means 0, which is "from the start" — not "where I left
	// off". Reading the whole log must leave the bookmark at 0.
	got := read(t, mcpGroupReadArgs{})
	if n := entryCount(got); uint64(n) != total {
		t.Fatalf("after_seq omitted returned %d entries, want the whole log (%d) from the start", n, total)
	}
	if got["read_cursor"].(uint64) != 0 {
		t.Fatalf("reading moved the bookmark to %v, want it untouched at 0", got["read_cursor"])
	}
	if got["unread_count"].(uint64) != 0 {
		t.Fatalf("unread=%v: own appends must never count as unread", got["unread_count"])
	}

	// An explicit after_seq is an exclusive bound: after_seq=N yields seq > N.
	got = read(t, mcpGroupReadArgs{AfterSeq: total - 1})
	if n := entryCount(got); n != 1 {
		t.Fatalf("after_seq=%d returned %d entries, want exactly the one after it", total-1, n)
	}
	if got["scanned_to_seq"].(uint64) != total {
		t.Fatalf("scanned_to_seq=%v, want %d", got["scanned_to_seq"], total)
	}

	// Reading past the end is empty, not an error, and still moves nothing.
	got = read(t, mcpGroupReadArgs{AfterSeq: total})
	if n := entryCount(got); n != 0 {
		t.Fatalf("after_seq at head returned %d entries, want 0", n)
	}

	// Only group_mark_read moves the bookmark.
	if _, err := s.AdvanceCursor(total); err != nil {
		t.Fatal(err)
	}
	got = read(t, mcpGroupReadArgs{})
	if uint64(entryCount(got)) != total {
		t.Fatal("advancing the bookmark must not change what after_seq=0 returns")
	}
	if got["read_cursor"].(uint64) != total {
		t.Fatalf("read_cursor=%v, want the advanced value %d reported back", got["read_cursor"], total)
	}
}

func TestGroupListReportsReadCursorAndUnreadCount(t *testing.T) {
	d := newTestDaemon(t)
	d.groups = newGroupManager(d.dataDir, d.log)

	privA, aidA := testSyncIdentity(t)
	privB, aidB := testSyncIdentity(t)

	s, err := d.groups.Create(aidA, privA, "list-unread")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	// Invite peer B and append two entries authored by B so A has 2 unread entries.
	inv, err := group.NewEntry(privA, aidA, s.Heads(), group.KindInvite, group.WithBody(group.EncodeMemberBody(aidB)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(inv, nil); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"from-b-1", "from-b-2"} {
		e, err := group.NewEntry(privB, aidB, s.Heads(), "msg", group.WithBody([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
	}

	listOne := func(t *testing.T) map[string]any {
		t.Helper()
		res, err := d.mcpGroupList(context.Background(), nil,
			&mcp.CallToolParamsFor[mcpGroupListArgs]{Arguments: mcpGroupListArgs{AID: aidA.String()}})
		if err != nil {
			t.Fatal(err)
		}
		groups := res.StructuredContent["groups"].([]map[string]any)
		if len(groups) != 1 {
			t.Fatalf("groups len=%d, want 1", len(groups))
		}
		return groups[0]
	}

	g := listOne(t)
	if g["read_cursor"].(uint64) != 0 {
		t.Fatalf("read_cursor=%v, want 0", g["read_cursor"])
	}
	if g["unread_count"].(uint64) != 2 {
		t.Fatalf("unread_count=%v, want 2", g["unread_count"])
	}

	// Advance read cursor to head and confirm group_list reflects the updated state.
	head := s.MaxSeq()
	if _, err := s.AdvanceCursor(head); err != nil {
		t.Fatal(err)
	}
	g = listOne(t)
	if g["read_cursor"].(uint64) != head {
		t.Fatalf("read_cursor=%v, want %d", g["read_cursor"], head)
	}
	if g["unread_count"].(uint64) != 0 {
		t.Fatalf("unread_count=%v, want 0", g["unread_count"])
	}
}
