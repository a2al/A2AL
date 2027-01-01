// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package chat

import (
	"testing"
	"time"

	"github.com/a2al/a2al"
)

func addr(n byte) a2al.Address {
	var a a2al.Address
	a[0] = 0xA0
	a[1] = n
	return a
}

func writeLegacyLogForTest(s *Store, peer a2al.Address, epoch, next uint64, recs []Rec) error {
	f := logFile{Epoch: epoch, Next: next, Recs: make([]recWire, 0, len(recs))}
	for _, r := range recs {
		f.Recs = append(f.Recs, recToWire(r))
	}
	return writeCBOR(s.legacyLogPath(peer), f)
}

func TestStore_requestAcceptRefuseBlock(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, b := addr(1), addr(2)
	if err := s.PutOutPending(b); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOutPending(b); err != nil {
		t.Fatal("retry out_pending must be ok")
	}
	if err := s.SetMutual(b); err != nil {
		t.Fatal(err)
	}
	e, ok := s.Get(b)
	if !ok || e.State != StateMutual {
		t.Fatalf("%+v", e)
	}
	if _, err := s.AppendOut(b, Rec{Kind: KindText, Body: "hi"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(b); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get(b); ok {
		t.Fatal("refuse must drop roster")
	}

	if err := s.PutInPending(a, "hello"); err != nil {
		t.Fatal(err)
	}
	if err := s.Block(a); err != nil {
		t.Fatal(err)
	}
	e, ok = s.Get(a)
	if !ok || e.State != StateBlocked {
		t.Fatal("block must keep row")
	}
	got, _, _ := s.Read(a, 0, 50)
	if len(got) != 0 {
		t.Fatal("block must drop log")
	}
}

func TestStore_pendingExpiry(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Unix(1_700_000_000, 0)
	s.SetNow(func() time.Time { return start })
	p := addr(3)
	if err := s.PutInPending(p, "x"); err != nil {
		t.Fatal(err)
	}
	s.SetNow(func() time.Time { return start.Add(IgnoreTTL + time.Second) })
	if _, ok := s.Get(p); ok {
		t.Fatal("expired in_pending must vanish")
	}
}

func TestStore_seqDedupAndUnsent(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := addr(4)
	if err := s.PutOutPending(p); err != nil {
		t.Fatal(err)
	}
	out, err := s.AppendOut(p, Rec{Kind: KindText, Body: "a"})
	if err != nil || out.Epoch == 0 || out.Seq != 1 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	dup, edge, conflict, err := s.AppendIn(p, Rec{Epoch: 42, Seq: 7, Kind: KindText, Body: "in"})
	if err != nil || dup || conflict {
		t.Fatalf("dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	if !edge || s.UnreadCount(p) != 1 {
		t.Fatalf("unread edge=%v n=%d", edge, s.UnreadCount(p))
	}
	dup, edge, conflict, err = s.AppendIn(p, Rec{Epoch: 42, Seq: 7, Kind: KindText, Body: "in"})
	if err != nil || !dup || conflict {
		t.Fatalf("dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	if n := len(s.Unsent(p)); n != 1 {
		t.Fatalf("unsent %d", n)
	}
	if err := s.MarkSent(p, out.Epoch, out.Seq); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Unsent(p)); n != 0 {
		t.Fatalf("unsent after mark %d", n)
	}
	if err := s.MarkRead(p, 0); err != nil {
		t.Fatal(err)
	}
	if n := s.UnreadCount(p); n != 0 {
		t.Fatalf("unread after mark %d", n)
	}
	entries, scanned, more := s.Read(p, 0, 10)
	if more || scanned != 2 || len(entries) != 2 || entries[0].Idx != 1 {
		t.Fatalf("read %+v scanned=%d more=%v", entries, scanned, more)
	}
}

func TestStore_notFriends(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendOut(addr(9), Rec{Kind: KindText, Body: "x"}); err != ErrNotFriends {
		t.Fatalf("err=%v", err)
	}
}

func TestStore_pendingCap(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < PendingCap; i++ {
		if err := s.PutInPending(addr(byte(i+1)), ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutInPending(addr(0xFE), ""); err != ErrPendingFull {
		t.Fatalf("err=%v", err)
	}
}

func TestStore_contactsStableOrder(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetNow(func() time.Time { return time.Unix(100, 0) })
	if err := s.SetMutual(addr(3)); err != nil {
		t.Fatal(err)
	}
	s.SetNow(func() time.Time { return time.Unix(200, 0) })
	if err := s.SetMutual(addr(1)); err != nil {
		t.Fatal(err)
	}
	s.SetNow(func() time.Time { return time.Unix(150, 0) })
	if err := s.SetMutual(addr(2)); err != nil {
		t.Fatal(err)
	}
	got := s.Contacts()
	if len(got) != 3 || got[0].Peer != addr(1) || got[1].Peer != addr(2) || got[2].Peer != addr(3) {
		t.Fatalf("%+v", got)
	}
	again := s.Contacts()
	for i := range got {
		if got[i].Peer != again[i].Peer {
			t.Fatalf("unstable %v vs %v", got, again)
		}
	}
}

func TestStore_epochPerPeerAndContiguousSeq(t *testing.T) {
	const maxSafe53 uint64 = (1 << 53) - 1
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p1, p2 := addr(10), addr(11)
	if err := s.SetMutual(p1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMutual(p2); err != nil {
		t.Fatal(err)
	}

	r1, err := s.AppendOut(p1, Rec{Kind: KindText, Body: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.AppendOut(p1, Rec{Kind: KindText, Body: "m2"})
	if err != nil {
		t.Fatal(err)
	}
	if r1.Epoch == 0 || r1.Epoch > maxSafe53 || r2.Epoch != r1.Epoch {
		t.Fatalf("bad epoch r1=%+v r2=%+v", r1, r2)
	}
	if r1.Seq != 1 || r2.Seq != 2 {
		t.Fatalf("want contiguous seq 1,2 got %d,%d", r1.Seq, r2.Seq)
	}

	// Reopen preserves epoch and continues strictly at seq=3.
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r3, err := reopened.AppendOut(p1, Rec{Kind: KindText, Body: "m3"})
	if err != nil {
		t.Fatal(err)
	}
	if r3.Epoch != r1.Epoch || r3.Seq != 3 {
		t.Fatalf("after reopen want (%d, 3) got (%d, %d)", r1.Epoch, r3.Epoch, r3.Seq)
	}

	// Independent peer gets its own epoch starting at seq=1.
	q1, err := reopened.AppendOut(p2, Rec{Kind: KindText, Body: "p2-m1"})
	if err != nil {
		t.Fatal(err)
	}
	if q1.Epoch == 0 || q1.Epoch == r1.Epoch || q1.Seq != 1 {
		t.Fatalf("peer2 epoch/seq invalid: q1=%+v r1.Epoch=%d", q1, r1.Epoch)
	}

	// Remove friend + re-add recreates per-peer log with a fresh epoch at seq=1.
	if err := reopened.Delete(p1); err != nil {
		t.Fatal(err)
	}
	if err := reopened.SetMutual(p1); err != nil {
		t.Fatal(err)
	}
	afterReadd, err := reopened.AppendOut(p1, Rec{Kind: KindText, Body: "readd"})
	if err != nil {
		t.Fatal(err)
	}
	if afterReadd.Epoch == 0 || afterReadd.Epoch == r1.Epoch || afterReadd.Seq != 1 {
		t.Fatalf("after delete/readd want new epoch & seq=1, got %+v (old epoch %d)", afterReadd, r1.Epoch)
	}
}

func TestStore_appendInEpochSeqDedupAndUpgradeMarkSent(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(12)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	// Exact (author, epoch, seq) dedups; new epoch with seq=1 (even identical body/TS) is accepted.
	dup, edge, conflict, err := s.AppendIn(p, Rec{Epoch: 1001, Seq: 1, TS: 5000, Kind: KindText, Body: "hi"})
	if err != nil || dup || !edge || conflict {
		t.Fatalf("first dup=%v edge=%v conflict=%v err=%v", dup, edge, conflict, err)
	}
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 1001, Seq: 1, TS: 5000, Kind: KindText, Body: "hi"})
	if err != nil || !dup || conflict {
		t.Fatalf("replay same epoch/seq must dup: dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	// Non-zero epoch MUST strictly dedup by (author, epoch, seq) without content guessing.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 1001, Seq: 1, TS: 9999, Kind: KindText, Body: "different-body"})
	if err != nil || !dup || conflict {
		t.Fatalf("non-zero epoch different body must still dup without conflict: dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 2002, Seq: 1, TS: 5000, Kind: KindText, Body: "hi"})
	if err != nil || dup || conflict {
		t.Fatalf("new epoch seq=1 must be accepted: dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	// Gap inside same epoch (seq=3 after seq=1) is preserved verbatim for caller inspection.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 1001, Seq: 3, TS: 6000, Kind: KindText, Body: "after-gap"})
	if err != nil || dup || conflict {
		t.Fatalf("gap seq=3 dup=%v conflict=%v err=%v", dup, conflict, err)
	}

	// Simulate in-place upgrade of legacy logFile (Epoch=0, Next=5, existing DirOut (0,1)).
	// Before peer proves epoch support, outbound continues epoch=0 from Next=5 so an un-upgraded
	// receiver does not silently drop seq 1..4.
	legacyDir := t.TempDir()
	ls, err := Open(legacyDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := ls.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	if err := writeLegacyLogForTest(ls, p, 0, 5, []Rec{
		{Epoch: 0, Seq: 1, Dir: DirOut, TS: 100, Kind: KindText, Body: "legacy-unsent", Status: StatusLocal},
		{Epoch: 0, Seq: 4, Dir: DirOut, TS: 200, Kind: KindText, Body: "legacy-sent", Status: StatusSent},
	}); err != nil {
		t.Fatal(err)
	}

	upgraded, err := Open(legacyDir)
	if err != nil {
		t.Fatal(err)
	}
	cont1, err := upgraded.AppendOut(p, Rec{Kind: KindText, Body: "cont-5"})
	if err != nil {
		t.Fatal(err)
	}
	if cont1.Epoch != 0 || cont1.Seq != 5 {
		t.Fatalf("in-place upgrade must continue legacy (0,5), got %+v", cont1)
	}
	// Reopen still continues legacy (0,6).
	upgraded2, err := Open(legacyDir)
	if err != nil {
		t.Fatal(err)
	}
	cont2, err := upgraded2.AppendOut(p, Rec{Kind: KindText, Body: "cont-6"})
	if err != nil {
		t.Fatal(err)
	}
	if cont2.Epoch != 0 || cont2.Seq != 6 {
		t.Fatalf("after reopen must continue legacy (0,6), got %+v", cont2)
	}
	// Inbound seq=0 hint must NOT count as epoch capability declaration.
	if dup, _, conflict, err := upgraded2.AppendIn(p, Rec{Epoch: 0, Seq: 0, TS: 300, Kind: KindText, Body: "hint"}); err != nil || dup || conflict {
		t.Fatalf("seq=0 hint dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	cont3, err := upgraded2.AppendOut(p, Rec{Kind: KindText, Body: "cont-7"})
	if err != nil {
		t.Fatal(err)
	}
	if cont3.Epoch != 0 || cont3.Seq != 7 {
		t.Fatalf("seq=0 must not graduate legacyEpoch, got %+v", cont3)
	}

	// Once peer sends an inbound message with Epoch != 0, graduate to a fresh random epoch at seq=1.
	if dup, _, conflict, err := upgraded2.AppendIn(p, Rec{Epoch: 777, Seq: 1, TS: 400, Kind: KindText, Body: "peer-upgraded"}); err != nil || dup || conflict {
		t.Fatalf("peer epoch!=0 dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	newOut, err := upgraded2.AppendOut(p, Rec{Kind: KindText, Body: "post-graduation"})
	if err != nil {
		t.Fatal(err)
	}
	if newOut.Epoch == 0 || newOut.Seq != 1 {
		t.Fatalf("after peer Epoch!=0 graduation want non-zero epoch & seq=1, got %+v", newOut)
	}
	// Marking new (newOut.Epoch, 1) sent must NOT accidentally mark legacy (0, 1) sent.
	if err := upgraded2.MarkSent(p, newOut.Epoch, newOut.Seq); err != nil {
		t.Fatal(err)
	}
	if err := upgraded2.MarkSent(p, 0, 5); err != nil {
		t.Fatal(err)
	}
	if err := upgraded2.MarkSent(p, 0, 6); err != nil {
		t.Fatal(err)
	}
	if err := upgraded2.MarkSent(p, 0, 7); err != nil {
		t.Fatal(err)
	}
	unsent := upgraded2.Unsent(p)
	if len(unsent) != 1 || unsent[0].Epoch != 0 || unsent[0].Seq != 1 {
		t.Fatalf("legacy unsent must remain local: %+v", unsent)
	}
	if err := upgraded2.MarkSent(p, 0, 1); err != nil {
		t.Fatal(err)
	}
	if len(upgraded2.Unsent(p)) != 0 {
		t.Fatalf("expected 0 unsent after marking legacy (0,1)")
	}
	// Reopen after graduation preserves the minted epoch and continues at seq=2.
	upgraded3, err := Open(legacyDir)
	if err != nil {
		t.Fatal(err)
	}
	grad2, err := upgraded3.AppendOut(p, Rec{Kind: KindText, Body: "grad-2"})
	if err != nil {
		t.Fatal(err)
	}
	if grad2.Epoch != newOut.Epoch || grad2.Seq != 2 {
		t.Fatalf("after reopen want (%d, 2) got %+v", newOut.Epoch, grad2)
	}
}

func TestStore_legacyGraduationEdgeCases(t *testing.T) {
	p := addr(13)

	// 1. Legacy log with ONLY DirIn records (never sent outbound) immediately mints random epoch.
	inOnlyDir := t.TempDir()
	s1, err := Open(inOnlyDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	if err := writeLegacyLogForTest(s1, p, 0, 1, []Rec{
		{Epoch: 0, Seq: 1, Dir: DirIn, TS: 100, Kind: KindText, Body: "from-old", Status: StatusIn},
	}); err != nil {
		t.Fatal(err)
	}
	re1, err := Open(inOnlyDir)
	if err != nil {
		t.Fatal(err)
	}
	out1, err := re1.AppendOut(p, Rec{Kind: KindText, Body: "first-out"})
	if err != nil || out1.Epoch == 0 || out1.Seq != 1 {
		t.Fatalf("inbound-only legacy log must mint random epoch, got %+v err=%v", out1, err)
	}

	// 2. Legacy log persisted with an inbound Epoch != 0 graduates immediately on loadLogLocked.
	gradDir := t.TempDir()
	s2, err := Open(gradDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	if err := writeLegacyLogForTest(s2, p, 0, 10, []Rec{
		{Epoch: 0, Seq: 9, Dir: DirOut, TS: 100, Kind: KindText, Body: "old-out", Status: StatusSent},
		{Epoch: 555, Seq: 1, Dir: DirIn, TS: 200, Kind: KindText, Body: "peer-new", Status: StatusIn},
	}); err != nil {
		t.Fatal(err)
	}
	re2, err := Open(gradDir)
	if err != nil {
		t.Fatal(err)
	}
	out2, err := re2.AppendOut(p, Rec{Kind: KindText, Body: "graduated-on-load"})
	if err != nil || out2.Epoch == 0 || out2.Seq != 1 {
		t.Fatalf("legacy log with persisted inbound Epoch!=0 must graduate on load, got %+v err=%v", out2, err)
	}
}

func TestStore_legacyEpochZeroConflictHandling(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(14)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	// Initial legacy epoch=0 message.
	dup, edge, conflict, err := s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 1000, Kind: KindText, Body: "old-1"})
	if err != nil || dup || !edge || conflict {
		t.Fatalf("initial dup=%v edge=%v conflict=%v err=%v", dup, edge, conflict, err)
	}
	// Exact retry dedups cleanly without conflict.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 1000, Kind: KindText, Body: "old-1"})
	if err != nil || !dup || conflict {
		t.Fatalf("exact retry dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	// Retry with TS=0 and matching fields also dedups without conflict.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 0, Kind: KindText, Body: "old-1"})
	if err != nil || !dup || conflict {
		t.Fatalf("zero-TS retry dup=%v conflict=%v err=%v", dup, conflict, err)
	}

	// Wiped old peer sends different body at (epoch=0, seq=1): append with LegacyConflict=true, preserve old idx=1.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 2000, Kind: KindText, Body: "after-wipe"})
	if err != nil || dup || !conflict {
		t.Fatalf("conflict body dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	// Same body with different non-zero TS at (epoch=0, seq=1) is also a conflict.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 3000, Kind: KindText, Body: "old-1"})
	if err != nil || dup || !conflict {
		t.Fatalf("conflict TS dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	// Retrying the conflicted message dedups cleanly without appending a duplicate or re-firing conflict.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 1, TS: 2000, Kind: KindText, Body: "after-wipe"})
	if err != nil || !dup || conflict {
		t.Fatalf("retry conflicted msg dup=%v conflict=%v err=%v", dup, conflict, err)
	}

	// Seq=0 repeated with different payload must NEVER trigger conflict.
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 0, TS: 4000, Kind: KindText, Body: "hint-1"})
	if err != nil || dup || conflict {
		t.Fatalf("seq=0 first dup=%v conflict=%v err=%v", dup, conflict, err)
	}
	dup, _, conflict, err = s.AppendIn(p, Rec{Epoch: 0, Seq: 0, TS: 5000, Kind: KindText, Body: "hint-2"})
	if err != nil || !dup || conflict {
		t.Fatalf("seq=0 second must strictly dup without conflict: dup=%v conflict=%v err=%v", dup, conflict, err)
	}

	// Reopen verifies LegacyConflict persists across CBOR reload and old idx=1 is intact.
	re, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	recs, scanned, more := re.Read(p, 0, 20)
	if more || scanned != 4 || len(recs) != 4 {
		t.Fatalf("recs=%+v scanned=%d more=%v", recs, scanned, more)
	}
	if recs[0].Body != "old-1" || recs[0].LegacyConflict {
		t.Fatalf("idx=1 corrupted: %+v", recs[0])
	}
	if recs[1].Body != "after-wipe" || !recs[1].LegacyConflict {
		t.Fatalf("idx=2 missing legacy conflict flag: %+v", recs[1])
	}
	if recs[2].Body != "old-1" || recs[2].TS != 3000 || !recs[2].LegacyConflict {
		t.Fatalf("idx=3 missing legacy conflict flag: %+v", recs[2])
	}
	if recs[3].Seq != 0 || recs[3].LegacyConflict {
		t.Fatalf("idx=4 seq=0 corrupted: %+v", recs[3])
	}
}
