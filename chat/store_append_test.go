// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package chat

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestStore_AppendOnlyMarkSentFrameAndIdempotency(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(21)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	// Write a large body so any accidental full-log rewrite is unmistakable.
	bigBody := strings.Repeat("x", 4096)
	r1, err := s.AppendOut(p, Rec{Kind: KindText, Body: bigBody})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := s.AppendOut(p, Rec{Kind: KindText, Body: bigBody})
	if err != nil {
		t.Fatal(err)
	}

	msgPath := s.messagesLogPath(p)
	infoBefore, err := os.Stat(msgPath)
	if err != nil {
		t.Fatalf("stat messages.log: %v", err)
	}
	if infoBefore.Size() < 8000 {
		t.Fatalf("unexpectedly small log before MarkSent: %d", infoBefore.Size())
	}

	// MarkSent must append only a compact status frame (~20-35 bytes), not rewrite the log.
	if err := s.MarkSent(p, r1.Epoch, r1.Seq); err != nil {
		t.Fatal(err)
	}
	infoAfter1, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	delta1 := infoAfter1.Size() - infoBefore.Size()
	if delta1 <= 0 || delta1 > 48 {
		t.Fatalf("MarkSent appended %d bytes, expected compact frame (1..48 bytes)", delta1)
	}

	// Idempotent second MarkSent must append 0 bytes.
	if err := s.MarkSent(p, r1.Epoch, r1.Seq); err != nil {
		t.Fatal(err)
	}
	infoAfter2, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if infoAfter2.Size() != infoAfter1.Size() {
		t.Fatalf("duplicate MarkSent grew log from %d to %d", infoAfter1.Size(), infoAfter2.Size())
	}

	// Status frame must be invisible to Len / Read / Idx, while projecting StatusSent.
	if got := s.Len(p); got != 2 {
		t.Fatalf("Len=%d, want 2", got)
	}
	recs, scanned, more := s.Read(p, 0, 10)
	if more || scanned != 2 || len(recs) != 2 {
		t.Fatalf("Read len=%d scanned=%d more=%v", len(recs), scanned, more)
	}
	if recs[0].Status != StatusSent || recs[0].Idx != 1 {
		t.Fatalf("rec[0]=%+v, want StatusSent idx=1", recs[0])
	}
	if recs[1].Status != StatusLocal || recs[1].Idx != 2 {
		t.Fatalf("rec[1]=%+v, want StatusLocal idx=2", recs[1])
	}
	unsent := s.Unsent(p)
	if len(unsent) != 1 || unsent[0].Seq != r2.Seq || unsent[0].Body != bigBody {
		t.Fatalf("Unsent mismatch: len=%d", len(unsent))
	}

	// Reopen must replay status frame identically.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	recs2, scanned2, more2 := s2.Read(p, 0, 10)
	if more2 || scanned2 != 2 || len(recs2) != 2 {
		t.Fatalf("after reopen Read len=%d scanned=%d more=%v", len(recs2), scanned2, more2)
	}
	if recs2[0].Status != StatusSent || recs2[1].Status != StatusLocal {
		t.Fatalf("after reopen statuses=(%s, %s), want (sent, local)", recs2[0].Status, recs2[1].Status)
	}
	if unsent2 := s2.Unsent(p); len(unsent2) != 1 || unsent2[0].Seq != r2.Seq {
		t.Fatalf("after reopen Unsent=%+v", unsent2)
	}
}

func TestStore_LegacyCBORMigrationPreservesAllFields(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(22)
	otherAuthor := addr(23)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	var ref [32]byte
	ref[0] = 0xAB
	ref[31] = 0xCD

	orig := []Rec{
		{Epoch: 9001, Seq: 1, Dir: DirOut, TS: 1001, Kind: KindText, Body: "hello", Status: StatusSent},
		{Epoch: 9001, Seq: 2, Dir: DirOut, TS: 1002, Kind: KindFile, Ref: ref, Name: "doc.pdf", Size: 12345, Grant: "g-token", Status: StatusLocal},
		{Epoch: 8008, Seq: 3, Dir: DirIn, TS: 1003, Kind: KindText, Body: "reply", Author: otherAuthor, Status: StatusIn, LegacyConflict: true},
	}
	if err := writeLegacyLogForTest(s, p, 9001, 5, orig); err != nil {
		t.Fatal(err)
	}

	// Reopen triggers automatic migration from log.cbor to messages.log.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Len(p); got != 3 {
		t.Fatalf("Len=%d, want 3", got)
	}
	if _, err := os.Stat(s2.messagesLogPath(p)); err != nil {
		t.Fatalf("expected messages.log after migration: %v", err)
	}
	if _, err := os.Stat(s2.legacyLogPath(p)); !os.IsNotExist(err) {
		t.Fatalf("expected legacy log.cbor removed after migration, err=%v", err)
	}

	recs, scanned, more := s2.Read(p, 0, 10)
	if more || scanned != 3 || len(recs) != 3 {
		t.Fatalf("Read len=%d scanned=%d more=%v", len(recs), scanned, more)
	}
	for i, w := range orig {
		g := recs[i]
		if g.Epoch != w.Epoch || g.Seq != w.Seq || g.Dir != w.Dir || g.TS != w.TS ||
			g.Kind != w.Kind || g.Body != w.Body || g.Ref != w.Ref || g.Name != w.Name ||
			g.Size != w.Size || g.Grant != w.Grant || g.Status != w.Status ||
			g.Author != w.Author || g.LegacyConflict != w.LegacyConflict || g.Idx != uint64(i+1) {
			t.Fatalf("rec[%d] mismatch:\n got=%+v\nwant=%+v", i, g, w)
		}
	}
	if s2.UnreadCount(p) != 1 || s2.MaxInSeq(p) != 3 {
		t.Fatalf("unread=%d maxInSeq=%d", s2.UnreadCount(p), s2.MaxInSeq(p))
	}
	// Preserved Next=5 from legacy logFile.
	rNext, err := s2.AppendOut(p, Rec{Kind: KindText, Body: "next"})
	if err != nil || rNext.Epoch != 9001 || rNext.Seq != 5 {
		t.Fatalf("expected (9001, 5), got %+v err=%v", rNext, err)
	}
	// Dedup against migrated inbound record works immediately.
	dup, _, _, err := s2.AppendIn(p, Rec{Epoch: 8008, Seq: 3, Author: otherAuthor, Kind: KindText, Body: "dup"})
	if err != nil || !dup {
		t.Fatalf("expected dup on migrated inbound record: dup=%v err=%v", dup, err)
	}
	// MarkSent works on migrated StatusLocal record.
	if err := s2.MarkSent(p, 9001, 2); err != nil {
		t.Fatal(err)
	}
	unsent := s2.Unsent(p)
	if len(unsent) != 1 || unsent[0].Seq != 5 {
		t.Fatalf("expected only seq=5 unsent, got %+v", unsent)
	}
}

func TestStore_TruncatesCorruptTailOnOpen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(24)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	for i := 1; i <= 5; i++ {
		r, err := s.AppendOut(p, Rec{Kind: KindText, Body: fmt.Sprintf("msg-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.MarkSent(p, r.Epoch, r.Seq); err != nil {
			t.Fatal(err)
		}
	}

	msgPath := s.messagesLogPath(p)
	goodInfo, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a crash mid-write by appending garbage bytes to messages.log.
	f, err := os.OpenFile(msgPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02}); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	// Reopen must recover all 5 valid records and truncate the corrupt tail.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Len(p); got != 5 {
		t.Fatalf("Len=%d, want 5", got)
	}
	afterTrunc, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if afterTrunc.Size() != goodInfo.Size() {
		t.Fatalf("tail not truncated: size=%d want=%d", afterTrunc.Size(), goodInfo.Size())
	}

	// Subsequent append after recovery works cleanly and continues seq=6.
	r6, err := s2.AppendOut(p, Rec{Kind: KindText, Body: "msg-6"})
	if err != nil || r6.Seq != 6 {
		t.Fatalf("post-recovery append got %+v err=%v", r6, err)
	}
	recs, scanned, more := s2.Read(p, 4, 10)
	if more || scanned != 6 || len(recs) != 2 || recs[0].Body != "msg-5" || recs[1].Body != "msg-6" {
		t.Fatalf("post-recovery read=%+v scanned=%d more=%v", recs, scanned, more)
	}
}

func TestStore_Scale2kAppendReadAndZeroEmptyFileCreation(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	emptyPeer := addr(25)
	if err := s.SetMutual(emptyPeer); err != nil {
		t.Fatal(err)
	}
	// Read-only queries on an empty peer must NOT create messages.log.
	_ = s.UnreadCount(emptyPeer)
	_ = s.Len(emptyPeer)
	_ = s.Unsent(emptyPeer)
	_, _, _ = s.Read(emptyPeer, 0, 50)
	if _, err := os.Stat(s.messagesLogPath(emptyPeer)); !os.IsNotExist(err) {
		t.Fatalf("read-only queries must not create messages.log, err=%v", err)
	}

	p := addr(26)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}
	const total = 1000
	for i := 1; i <= total/2; i++ {
		r, err := s.AppendOut(p, Rec{Kind: KindText, Body: fmt.Sprintf("out-%04d", i)})
		if err != nil {
			t.Fatalf("AppendOut %d: %v", i, err)
		}
		if err := s.MarkSent(p, r.Epoch, r.Seq); err != nil {
			t.Fatalf("MarkSent %d: %v", i, err)
		}
		dup, _, _, err := s.AppendIn(p, Rec{Epoch: 500, Seq: uint64(i), Kind: KindText, Body: fmt.Sprintf("in-%04d", i)})
		if err != nil || dup {
			t.Fatalf("AppendIn %d: dup=%v err=%v", i, dup, err)
		}
	}

	if got := s.Len(p); got != total {
		t.Fatalf("Len=%d want %d", got, total)
	}
	if got := s.UnreadCount(p); got != total/2 {
		t.Fatalf("UnreadCount=%d want %d", got, total/2)
	}
	if got := len(s.Unsent(p)); got != 0 {
		t.Fatalf("Unsent=%d want 0", got)
	}

	// Tail page read returns only the newest 50 records with exact Idx & Status.
	tail, scanned, more := s.Read(p, total-50, 50)
	if more || scanned != total || len(tail) != 50 {
		t.Fatalf("tail len=%d scanned=%d more=%v", len(tail), scanned, more)
	}
	if tail[0].Idx != total-49 || tail[49].Idx != total || tail[49].Body != fmt.Sprintf("in-%04d", total/2) {
		t.Fatalf("tail boundaries mismatch: first=%+v last=%+v", tail[0], tail[49])
	}

	// Reopen verifies full index rebuild matches exactly.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Len(p) != total || s2.UnreadCount(p) != total/2 || len(s2.Unsent(p)) != 0 || s2.MaxInSeq(p) != total/2 {
		t.Fatalf("reopen mismatch: len=%d unread=%d unsent=%d maxIn=%d",
			s2.Len(p), s2.UnreadCount(p), len(s2.Unsent(p)), s2.MaxInSeq(p))
	}
}

func TestStore_UnknownFrameTypeSkippedWithoutTruncation(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := addr(27)
	if err := s.SetMutual(p); err != nil {
		t.Fatal(err)
	}

	r1, err := s.AppendOut(p, Rec{Kind: KindText, Body: "before-unknown"})
	if err != nil {
		t.Fatal(err)
	}

	// Inject a CRC-valid future frame (Type=99) directly into messages.log,
	// then append another valid message record after it.
	msgPath := s.messagesLogPath(p)
	futureBuf, _, err := encodeLogFrame(chatLogFrame{Type: 99, Seq: 12345})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(msgPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(futureBuf); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	w2 := recToWire(Rec{
		Epoch:  r1.Epoch,
		Seq:    r1.Seq + 1,
		Dir:    DirOut,
		TS:     r1.TS + 1,
		Kind:   KindText,
		Body:   "after-unknown",
		Status: StatusLocal,
	})
	afterBuf, _, err := encodeLogFrame(chatLogFrame{Type: chatFrameRec, Rec: &w2})
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if _, err := f.Write(afterBuf); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	infoBefore, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}

	// Reopen must skip the unknown frame without truncating subsequent records.
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := s2.Len(p); got != 2 {
		t.Fatalf("Len=%d, want 2 (unknown frame must not truncate tail)", got)
	}
	infoAfter, err := os.Stat(msgPath)
	if err != nil {
		t.Fatal(err)
	}
	if infoAfter.Size() != infoBefore.Size() {
		t.Fatalf("file size changed on unknown frame: before=%d after=%d", infoBefore.Size(), infoAfter.Size())
	}
	recs, scanned, more := s2.Read(p, 0, 10)
	if more || scanned != 2 || len(recs) != 2 || recs[0].Body != "before-unknown" || recs[1].Body != "after-unknown" {
		t.Fatalf("Read mismatch: %+v scanned=%d more=%v", recs, scanned, more)
	}
	// Appending after reopen continues cleanly at seq=3 without overwriting the file.
	r3, err := s2.AppendOut(p, Rec{Kind: KindText, Body: "third"})
	if err != nil || r3.Epoch != r1.Epoch || r3.Seq != 3 {
		t.Fatalf("post-unknown append got %+v err=%v", r3, err)
	}
}
