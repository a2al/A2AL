// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package group

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestSidecarIndex_FastOpenIncrementalCatchupAndCorruptionFallback(t *testing.T) {
	dir := t.TempDir()
	priv, creator := newTestIdentity(t)
	_, bob := newTestIdentity(t)

	s, err := Create(dir, priv, creator, "sidecar-room")
	if err != nil {
		t.Fatal(err)
	}

	prev := s.Heads()[0]
	inv, err := NewEntry(priv, creator, [][32]byte{prev}, KindInvite, WithBody(EncodeMemberBody(bob)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Append(inv, nil); err != nil {
		t.Fatal(err)
	}
	prev = inv.ID

	// Exceed sidecarFlushInterval (256) so periodic flush happens mid-stream,
	// plus 15 extra entries flushed on Close.
	var midID [32]byte
	for i := 1; i <= 275; i++ {
		e := makeSignedEntry(t, priv, creator, [][32]byte{prev}, fmt.Sprintf("m-%d", i))
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e.ID
		if i == 270 {
			midID = e.ID
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	idxPath := s.sidecarPath()
	if _, err := os.Stat(idxPath); err != nil {
		t.Fatalf("expected entries.idx on Close: %v", err)
	}

	// 1. Clean Open uses entries.idx directly (sidecarFresh == true, exact state).
	s2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	s2.mu.RLock()
	fresh := s2.sidecarFresh
	validGen := s2.genValid
	s2.mu.RUnlock()
	if !fresh || !validGen {
		t.Fatalf("expected sidecarFresh=true genValid=true on clean Open, got fresh=%v gen=%v", fresh, validGen)
	}
	if s2.EntryCount() != 277 {
		t.Fatalf("EntryCount=%d, want 277", s2.EntryCount())
	}
	ms, err := s2.Members()
	if err != nil || ms.Role(bob) != RoleMember {
		t.Fatalf("Members after sidecar Open: role=%v err=%v", ms.Role(bob), err)
	}
	gotClosure, err := s2.Closure([][32]byte{prev}, [][32]byte{midID})
	if err != nil || len(gotClosure) != 5 {
		t.Fatalf("Closure after sidecar Open: len=%d err=%v", len(gotClosure), err)
	}

	// 2. Snapshot current entries.idx, append 5 more entries without updating that snapshot,
	//    restore the older entries.idx, and verify incremental tail catch-up works!
	oldSidecar, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 276; i <= 280; i++ {
		e := makeSignedEntry(t, priv, creator, [][32]byte{prev}, fmt.Sprintf("tail-%d", i))
		if err := s2.Append(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e.ID
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	// Restore slightly older sidecar (simulating crash after 5 tail appends before flush).
	if err := os.WriteFile(idxPath, oldSidecar, 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s3.EntryCount() != 282 {
		t.Fatalf("incremental catch-up EntryCount=%d, want 282", s3.EntryCount())
	}
	if e, ok := s3.Get(prev); !ok || string(e.Body) != "tail-280" {
		t.Fatalf("incremental tail entry missing: ok=%v body=%q", ok, string(e.Body))
	}
	if err := s3.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. Corrupt entries.idx (bad CRC, truncated, wrong magic): Open must silently fall back to entries.log.
	for name, badBytes := range map[string][]byte{
		"garbage":   []byte("not a valid sidecar index"),
		"truncated": oldSidecar[:len(oldSidecar)/2],
		"bitflip": func() []byte {
			cp := append([]byte(nil), oldSidecar...)
			cp[len(cp)-1] ^= 0xFF
			return cp
		}(),
	} {
		if err := os.WriteFile(idxPath, badBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		sr, err := Open(dir)
		if err != nil {
			t.Fatalf("Open failed on corrupt sidecar (%s): %v", name, err)
		}
		if sr.EntryCount() != 282 {
			_ = sr.Close()
			t.Fatalf("fallback (%s) EntryCount=%d, want 282", name, sr.EntryCount())
		}
		if err := sr.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// 4. RebuildDerived removes & rewrites entries.idx cleanly.
	s4, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s4.Close() })
	if err := s4.RebuildDerived(); err != nil {
		t.Fatal(err)
	}
	if s4.EntryCount() != 282 {
		t.Fatalf("RebuildDerived EntryCount=%d, want 282", s4.EntryCount())
	}
}

func TestStore_HibernateTransparentWakeAndConcurrentSafety(t *testing.T) {
	dir := t.TempDir()
	priv, creator := newTestIdentity(t)

	s, err := Create(dir, priv, creator, "hibernate-room")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	prev := s.Heads()[0]
	var ids [][32]byte
	for i := 1; i <= 100; i++ {
		e := makeSignedEntry(t, priv, creator, [][32]byte{prev}, fmt.Sprintf("h-%d", i))
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e.ID
		ids = append(ids, prev)
	}

	if !s.IsLoaded() {
		t.Fatalf("expected IsLoaded=true before Hibernate")
	}
	if err := s.Hibernate(); err != nil {
		t.Fatalf("Hibernate: %v", err)
	}
	if s.IsLoaded() {
		t.Fatalf("expected IsLoaded=false after Hibernate")
	}

	// Transparently wakes on Read, Get, Closure, Members, Append.
	page, scanned, more, err := s.Read(90, 20, ReadFilter{})
	if err != nil || more || scanned != 101 || len(page) != 11 {
		t.Fatalf("Read after Hibernate: len=%d scanned=%d more=%v err=%v", len(page), scanned, more, err)
	}
	if !s.IsLoaded() {
		t.Fatalf("expected IsLoaded=true after Read wake-up")
	}

	// Concurrent stress: readers + Closure + Append + repeated Hibernate must NEVER fail with ErrClosed.
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for r := 0; r < 3; r++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				if _, _, _, err := s.Read(0, 20, ReadFilter{}); err != nil {
					errCh <- fmt.Errorf("reader %d Read: %w", worker, err)
					return
				}
				if _, ok := s.Get(ids[i%len(ids)]); !ok {
					errCh <- fmt.Errorf("reader %d Get missing", worker)
					return
				}
				if _, err := s.Closure([][32]byte{ids[len(ids)-1]}, [][32]byte{ids[len(ids)-6]}); err != nil {
					errCh <- fmt.Errorf("reader %d Closure: %w", worker, err)
					return
				}
			}
		}(r)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 25; i++ {
			if err := s.Hibernate(); err != nil {
				errCh <- fmt.Errorf("Hibernate: %w", err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		cur := prev
		for i := 0; i < 20; i++ {
			e := makeSignedEntry(t, priv, creator, [][32]byte{cur}, fmt.Sprintf("conc-%d", i))
			if err := s.Append(e, nil); err != nil {
				errCh <- fmt.Errorf("Append: %w", err)
				return
			}
			cur = e.ID
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if s.EntryCount() != 121 {
		t.Fatalf("EntryCount after concurrent hibernate=%d, want 121", s.EntryCount())
	}
}

func TestSidecarIndex_ColdOpenTiming5k(t *testing.T) {
	dir := t.TempDir()
	priv, creator := newTestIdentity(t)
	s, err := Create(dir, priv, creator, "perf-5k")
	if err != nil {
		t.Fatal(err)
	}
	prev := s.Heads()[0]
	for i := 1; i <= 5000; i++ {
		e := makeSignedEntry(t, priv, creator, [][32]byte{prev}, fmt.Sprintf("p-%d", i))
		if err := s.Append(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e.ID
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Sidecar-assisted Open
	tSidecar := time.Now()
	sIdx, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	durSidecar := time.Since(tSidecar)
	if sIdx.EntryCount() != 5001 {
		_ = sIdx.Close()
		t.Fatalf("EntryCount=%d, want 5001", sIdx.EntryCount())
	}
	_ = sIdx.Close()

	// Full log scan Open (remove sidecar)
	_ = os.Remove(sIdx.sidecarPath())
	tFull := time.Now()
	sFull, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	durFull := time.Since(tFull)
	if sFull.EntryCount() != 5001 {
		_ = sFull.Close()
		t.Fatalf("full EntryCount=%d, want 5001", sFull.EntryCount())
	}
	_ = sFull.Close()
	t.Logf("5k-entry Open: sidecar=%v vs full-log-scan=%v", durSidecar, durFull)
}
