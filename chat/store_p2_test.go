// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package chat

import (
	"fmt"
	"testing"
)

func TestStore_LRUEvictionAndUnsentPreference(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.SetMaxLoadedLogs(2)

	peers := []byte{31, 32, 33, 34, 35}
	for _, b := range peers {
		p := addr(b)
		if err := s.SetMutual(p); err != nil {
			t.Fatal(err)
		}
		r, err := s.AppendOut(p, Rec{Kind: KindText, Body: fmt.Sprintf("hi-%d", b)})
		if err != nil {
			t.Fatal(err)
		}
		// Keep peer 31 with an unsent message; mark all others sent.
		if b != 31 {
			if err := s.MarkSent(p, r.Epoch, r.Seq); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, _, err := s.AppendIn(p, Rec{Epoch: uint64(100 + b), Seq: 1, Kind: KindText, Body: fmt.Sprintf("in-%d", b)}); err != nil {
			t.Fatal(err)
		}
		if got := s.LoadedLogCount(); got > 2 {
			t.Fatalf("after peer %d: LoadedLogCount=%d, want <= 2", b, got)
		}
	}

	// Peer 31 has unsent work and should have been spared over cold sent-only peers.
	s.mu.Lock()
	_, p31Cached := s.logs[addr(31)]
	s.mu.Unlock()
	if !p31Cached {
		t.Fatalf("expected peer 31 with pending unsent work to stay cached over idle peers")
	}

	// Evicted cold peers reload transparently with full accuracy.
	for _, b := range peers {
		p := addr(b)
		if s.Len(p) != 2 || s.UnreadCount(p) != 1 {
			t.Fatalf("peer %d reload mismatch: len=%d unread=%d", b, s.Len(p), s.UnreadCount(p))
		}
		recs, scanned, more := s.Read(p, 0, 10)
		if more || scanned != 2 || len(recs) != 2 || recs[0].Body != fmt.Sprintf("hi-%d", b) || recs[1].Body != fmt.Sprintf("in-%d", b) {
			t.Fatalf("peer %d Read mismatch: %+v", b, recs)
		}
		if s.LoadedLogCount() > 2 {
			t.Fatalf("LoadedLogCount=%d exceeded cap 2", s.LoadedLogCount())
		}
	}
}

func TestStore_PruneBeforeInvariantsAndDedupWatermark(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(41)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	var outEpoch uint64
	for i := 1; i <= 5; i++ {
		r, err := s.AppendOut(p, Rec{Kind: KindText, Body: fmt.Sprintf("out-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		outEpoch = r.Epoch
		if err := s.MarkSent(p, r.Epoch, r.Seq); err != nil {
			t.Fatal(err)
		}
		dup, _, _, err := s.AppendIn(p, Rec{Epoch: 700, Seq: uint64(i), Kind: KindText, Body: fmt.Sprintf("in-%d", i)})
		if err != nil || dup {
			t.Fatalf("AppendIn %d: dup=%v err=%v", i, dup, err)
		}
	}
	// Total 10 entries: Idx 1=out-1, 2=in-1, 3=out-2, 4=in-2, 5=out-3, 6=in-3, 7=out-4, 8=in-4, 9=out-5, 10=in-5.
	if err := s.MarkRead(p, 4); err != nil {
		t.Fatal(err)
	}

	res, err := s.PruneBefore(p, 6)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pruned != 5 || res.BaseIdx != 5 || res.Total != 10 || res.Remaining != 5 || res.KeptUnsent {
		t.Fatalf("unexpected PruneResult: %+v", res)
	}
	if s.BaseIdx(p) != 5 || s.Len(p) != 10 {
		t.Fatalf("BaseIdx=%d Len=%d", s.BaseIdx(p), s.Len(p))
	}
	// UnreadCount only counts remaining inbound entries (Idx 6, 8, 10).
	if got := s.UnreadCount(p); got != 3 {
		t.Fatalf("UnreadCount=%d, want 3", got)
	}

	// Remaining records keep exact monotonic Idx 6..10 and projected StatusSent.
	recs, scanned, more := s.Read(p, 0, 20)
	if more || scanned != 10 || len(recs) != 5 {
		t.Fatalf("Read len=%d scanned=%d more=%v", len(recs), scanned, more)
	}
	if recs[0].Idx != 6 || recs[0].Body != "in-3" || recs[1].Idx != 7 || recs[1].Status != StatusSent || recs[4].Idx != 10 {
		t.Fatalf("remaining records mismatch: %+v", recs)
	}

	// Re-delivered pruned inbound (epoch=700, seq=1..2) MUST dedup, while seq=6 is accepted.
	for _, oldSeq := range []uint64{1, 2} {
		dup, _, _, err := s.AppendIn(p, Rec{Epoch: 700, Seq: oldSeq, Kind: KindText, Body: "resurrect"})
		if err != nil || !dup {
			t.Fatalf("pruned seq=%d must dedup: dup=%v err=%v", oldSeq, dup, err)
		}
	}
	// New epoch seq=1 must be accepted cleanly.
	dup, _, _, err := s.AppendIn(p, Rec{Epoch: 701, Seq: 1, Kind: KindText, Body: "new-epoch"})
	if err != nil || dup {
		t.Fatalf("new epoch seq=1 must be accepted: dup=%v err=%v", dup, err)
	}
	// Outbound continues (outEpoch, seq=6) at monotonic Idx=12.
	r6, err := s.AppendOut(p, Rec{Kind: KindText, Body: "out-6"})
	if err != nil || r6.Epoch != outEpoch || r6.Seq != 6 {
		t.Fatalf("post-prune AppendOut want (%d, 6) got %+v err=%v", outEpoch, r6, err)
	}

	// Reopen verifies prunedMaxSeq, BaseIdx, Epoch, Next all persisted cleanly.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.BaseIdx(p) != 5 || s2.Len(p) != 12 {
		t.Fatalf("reopen BaseIdx=%d Len=%d", s2.BaseIdx(p), s2.Len(p))
	}
	dup, _, _, err = s2.AppendIn(p, Rec{Epoch: 700, Seq: 2, Kind: KindText, Body: "resurrect-reopen"})
	if err != nil || !dup {
		t.Fatalf("after reopen pruned seq=2 must still dedup: dup=%v err=%v", dup, err)
	}
	r7, err := s2.AppendOut(p, Rec{Kind: KindText, Body: "out-7"})
	if err != nil || r7.Epoch != outEpoch || r7.Seq != 7 {
		t.Fatalf("after reopen AppendOut want (%d, 7) got %+v err=%v", outEpoch, r7, err)
	}
}

func TestStore_PruneBeforePreservesUnsent(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(42)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	// Idx 1..3 sent, Idx 4 unsent (StatusLocal), Idx 5..6 sent.
	var unsentRec Rec
	for i := 1; i <= 6; i++ {
		r, err := s.AppendOut(p, Rec{Kind: KindText, Body: fmt.Sprintf("m-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		if i == 4 {
			unsentRec = r
		} else {
			if err := s.MarkSent(p, r.Epoch, r.Seq); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Asking to prune before Idx 6 must stop right before unsent Idx 4.
	res, err := s.PruneBefore(p, 6)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pruned != 3 || res.BaseIdx != 3 || res.Remaining != 3 || !res.KeptUnsent {
		t.Fatalf("unexpected PruneResult: %+v", res)
	}
	unsent := s.Unsent(p)
	if len(unsent) != 1 || unsent[0].Seq != unsentRec.Seq || unsent[0].Body != "m-4" {
		t.Fatalf("unsent record damaged by prune: %+v", unsent)
	}

	// Once Idx 4 is marked sent, pruning before Idx 6 completes cleanly.
	if err := s.MarkSent(p, unsentRec.Epoch, unsentRec.Seq); err != nil {
		t.Fatal(err)
	}
	res2, err := s.PruneBefore(p, 6)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Pruned != 2 || res2.BaseIdx != 5 || res2.Remaining != 1 || res2.KeptUnsent {
		t.Fatalf("unexpected second PruneResult: %+v", res2)
	}
}

func TestStore_PruneBeforeAllAndLegacyGraduation(t *testing.T) {
	// 1. Full prune to 0 remaining entries preserves (Epoch, Next, BaseIdx, Dedup).
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(43)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	r1, err := s.AppendOut(p, Rec{Kind: KindText, Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSent(p, r1.Epoch, r1.Seq); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.AppendIn(p, Rec{Epoch: 999, Seq: 4, Kind: KindText, Body: "in-4"}); err != nil {
		t.Fatal(err)
	}

	res, err := s.PruneBefore(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	if res.Pruned != 2 || res.BaseIdx != 2 || res.Total != 2 || res.Remaining != 0 {
		t.Fatalf("full prune mismatch: %+v", res)
	}

	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	recs, scanned, more := s2.Read(p, 0, 50)
	if more || scanned != 2 || len(recs) != 0 {
		t.Fatalf("empty post-prune Read: len=%d scanned=%d more=%v", len(recs), scanned, more)
	}
	dup, _, _, err := s2.AppendIn(p, Rec{Epoch: 999, Seq: 4, Kind: KindText, Body: "dup"})
	if err != nil || !dup {
		t.Fatalf("pruned in-4 must still dedup after full prune + reopen: dup=%v err=%v", dup, err)
	}
	r2, err := s2.AppendOut(p, Rec{Kind: KindText, Body: "two"})
	if err != nil || r2.Epoch != r1.Epoch || r2.Seq != 2 {
		t.Fatalf("post-full-prune AppendOut want (%d, 2) got %+v err=%v", r1.Epoch, r2, err)
	}
	recs2, scanned2, _ := s2.Read(p, 0, 50)
	if scanned2 != 3 || len(recs2) != 1 || recs2[0].Idx != 3 {
		t.Fatalf("expected Idx=3 after full prune, got %+v scanned=%d", recs2, scanned2)
	}

	// 2. Legacy log that saw peer Epoch!=0 and pruned it before sending still graduates on reopen.
	legDir := t.TempDir()
	ls, err := Open(legDir)
	if err != nil {
		t.Fatal(err)
	}
	pLeg := addr(44)
	if err := ls.SetMutual(pLeg); err != nil {
		t.Fatal(err)
	}
	if err := writeLegacyLogForTest(ls, pLeg, 0, 10, []Rec{
		{Epoch: 0, Seq: 9, Dir: DirOut, TS: 100, Kind: KindText, Body: "old", Status: StatusSent},
		{Epoch: 555, Seq: 1, Dir: DirIn, TS: 200, Kind: KindText, Body: "new-peer", Status: StatusIn},
	}); err != nil {
		t.Fatal(err)
	}
	ls2, err := Open(legDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ls2.PruneBefore(pLeg, 100); err != nil {
		t.Fatal(err)
	}
	ls3, err := Open(legDir)
	if err != nil {
		t.Fatal(err)
	}
	grad, err := ls3.AppendOut(pLeg, Rec{Kind: KindText, Body: "graduated"})
	if err != nil || grad.Epoch == 0 || grad.Seq != 1 {
		t.Fatalf("expected legacy graduation after pruning peer epoch!=0 msg, got %+v err=%v", grad, err)
	}
}
