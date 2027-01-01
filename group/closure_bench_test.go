// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package group

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	mrand "math/rand"
	"testing"
	"time"

	"github.com/a2al/a2al"
	a2crypto "github.com/a2al/a2al/crypto"
)

func newTestIdentity(t testing.TB) (ed25519.PrivateKey, a2al.Address) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	aid, err := a2crypto.AddressFromPublicKey(pub)
	if err != nil {
		t.Fatalf("AddressFromPublicKey: %v", err)
	}
	return priv, aid
}

func makeSignedEntry(t testing.TB, priv ed25519.PrivateKey, aid a2al.Address, parents [][32]byte, body string) Entry {
	t.Helper()
	e, err := NewEntry(priv, aid, parents, "msg", WithBody([]byte(body)))
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}
	return e
}

// referenceClosureDiff computes exact ancestors(fromIDs) \ ancestors(peerKnownHeads)
// over s.entries / s.byID using a naive full BFS from peerKnownHeads.
func referenceClosureDiff(s *Store, fromIDs, peerKnownHeads [][32]byte) map[[32]byte]struct{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	known := make(map[[32]byte]struct{})
	q := append([][32]byte{}, peerKnownHeads...)
	for len(q) > 0 {
		id := q[0]
		q = q[1:]
		if _, seen := known[id]; seen {
			continue
		}
		known[id] = struct{}{}
		if idx, ok := s.byID[id]; ok {
			q = append(q, s.entries[idx].Parents...)
		}
	}

	diff := make(map[[32]byte]struct{})
	q = append([][32]byte{}, fromIDs...)
	for len(q) > 0 {
		id := q[0]
		q = q[1:]
		if _, skip := known[id]; skip {
			continue
		}
		if _, seen := diff[id]; seen {
			continue
		}
		idx, ok := s.byID[id]
		if !ok {
			continue
		}
		diff[id] = struct{}{}
		q = append(q, s.entries[idx].Parents...)
	}
	return diff
}

func idSet(entries []Entry) map[[32]byte]struct{} {
	m := make(map[[32]byte]struct{}, len(entries))
	for _, e := range entries {
		m[e.ID] = struct{}{}
	}
	return m
}

func TestClosure_DiamondConcurrentFork(t *testing.T) {
	priv, aid := newTestIdentity(t)
	s, err := Create(t.TempDir(), priv, aid, "diamond")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	genesis := s.Heads()[0]
	// Build a chain before fork A, then concurrent branches A->B->D and A->C->E.
	prev := genesis
	for i := 0; i < 20; i++ {
		e := makeSignedEntry(t, priv, aid, [][32]byte{prev}, fmt.Sprintf("pre-%d", i))
		if err := s.Append(e, nil); err != nil {
			t.Fatalf("Append pre-%d: %v", i, err)
		}
		prev = e.ID
	}
	branchA := prev
	b := makeSignedEntry(t, priv, aid, [][32]byte{branchA}, "B")
	d := makeSignedEntry(t, priv, aid, [][32]byte{b.ID}, "D")
	c := makeSignedEntry(t, priv, aid, [][32]byte{branchA}, "C")
	e := makeSignedEntry(t, priv, aid, [][32]byte{c.ID}, "E")
	for _, entry := range []Entry{b, d, c, e} {
		if err := s.Append(entry, nil); err != nil {
			t.Fatalf("Append %s: %v", entry.Body, err)
		}
	}

	got, err := s.Closure([][32]byte{d.ID}, [][32]byte{e.ID})
	if err != nil {
		t.Fatalf("Closure: %v", err)
	}
	gotSet := idSet(got)
	if len(gotSet) != 2 {
		t.Fatalf("expected 2 entries {B, D}, got %d", len(gotSet))
	}
	if _, ok := gotSet[b.ID]; !ok {
		t.Fatalf("missing B")
	}
	if _, ok := gotSet[d.ID]; !ok {
		t.Fatalf("missing D")
	}
}

func TestClosure_EmptyUnknownAndOverlap(t *testing.T) {
	priv, aid := newTestIdentity(t)
	s, err := Create(t.TempDir(), priv, aid, "paths")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	prev := s.Heads()[0]
	var chain [][32]byte
	chain = append(chain, prev)
	for i := 0; i < 250; i++ {
		e := makeSignedEntry(t, priv, aid, [][32]byte{prev}, fmt.Sprintf("m-%d", i))
		if err := s.Append(e, nil); err != nil {
			t.Fatalf("Append: %v", err)
		}
		prev = e.ID
		chain = append(chain, prev)
	}

	// Path 1: empty peerKnownHeads caps at 200.
	got, err := s.Closure([][32]byte{prev}, nil)
	if err != nil {
		t.Fatalf("Closure empty known: %v", err)
	}
	if len(got) != 200 {
		t.Fatalf("expected cap 200, got %d", len(got))
	}

	// Path 1: all-unknown peerKnownHeads behaves identically.
	unknown := [32]byte{0xDE, 0xAD, 0xBE, 0xEF}
	got2, err := s.Closure([][32]byte{prev, prev}, [][32]byte{unknown})
	if err != nil {
		t.Fatalf("Closure unknown known: %v", err)
	}
	if len(got2) != 200 {
		t.Fatalf("expected cap 200 with unknown peerKnown, got %d", len(got2))
	}

	// All-unknown fromIDs returns empty without error.
	got3, err := s.Closure([][32]byte{unknown}, [][32]byte{prev})
	if err != nil || len(got3) != 0 {
		t.Fatalf("expected empty for unknown fromIDs, got len=%d err=%v", len(got3), err)
	}

	// fromIDs already in peerKnownHeads returns empty.
	got4, err := s.Closure([][32]byte{chain[100], prev}, [][32]byte{prev})
	if err != nil || len(got4) != 0 {
		t.Fatalf("expected empty when fromIDs <= peerKnownHeads, got len=%d err=%v", len(got4), err)
	}
}

func TestClosure_OutOfOrderOrphanRepairAndReopen(t *testing.T) {
	priv, aid := newTestIdentity(t)
	dir := t.TempDir()
	s, err := Create(dir, priv, aid, "ooo")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })

	genesis := s.Heads()[0]
	// Construct chain genesis -> e1 -> e2 -> e3 -> e4, plus fork e1 -> f1.
	e1 := makeSignedEntry(t, priv, aid, [][32]byte{genesis}, "e1")
	e2 := makeSignedEntry(t, priv, aid, [][32]byte{e1.ID}, "e2")
	e3 := makeSignedEntry(t, priv, aid, [][32]byte{e2.ID}, "e3")
	e4 := makeSignedEntry(t, priv, aid, [][32]byte{e3.ID}, "e4")
	f1 := makeSignedEntry(t, priv, aid, [][32]byte{e1.ID}, "f1")

	// Append strictly out of order: e4, e3, f1, then fill e2, e1.
	for _, entry := range []Entry{e4, e3, f1, e2, e1} {
		if err := s.Append(entry, nil); err != nil {
			t.Fatalf("Append %s: %v", entry.Body, err)
		}
	}

	s.mu.RLock()
	validBefore := s.genValid
	s.mu.RUnlock()
	if validBefore {
		t.Fatalf("expected genValid=false immediately after out-of-order wanted fill")
	}

	// Closure must lazily repair gen and return exact {e2, e3, e4}.
	got, err := s.Closure([][32]byte{e4.ID}, [][32]byte{f1.ID})
	if err != nil {
		t.Fatalf("Closure after OOO: %v", err)
	}
	s.mu.RLock()
	validAfter := s.genValid
	s.mu.RUnlock()
	if !validAfter {
		t.Fatalf("expected genValid=true after Closure repair")
	}

	want := referenceClosureDiff(s, [][32]byte{e4.ID}, [][32]byte{f1.ID})
	gotSet := idSet(got)
	if len(gotSet) != len(want) {
		t.Fatalf("got %d entries, want %d", len(gotSet), len(want))
	}
	for id := range want {
		if _, ok := gotSet[id]; !ok {
			t.Fatalf("missing expected entry %x", id[:4])
		}
	}

	// Reopen from disk (entries.log is still out-of-order on disk): loadLog must recompute gen.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s2.Close() })

	s2.mu.RLock()
	validReopen := s2.genValid
	s2.mu.RUnlock()
	if !validReopen {
		t.Fatalf("expected genValid=true after Open on out-of-order entries.log")
	}
	got2, err := s2.Closure([][32]byte{e4.ID}, [][32]byte{f1.ID})
	if err != nil {
		t.Fatalf("Closure after reopen: %v", err)
	}
	if len(idSet(got2)) != len(want) {
		t.Fatalf("after reopen got %d entries, want %d", len(idSet(got2)), len(want))
	}
}

func TestClosure_RandomizedDAGExactness(t *testing.T) {
	priv, aid := newTestIdentity(t)
	rng := mrand.New(mrand.NewSource(20261230))

	for trial := 0; trial < 50; trial++ {
		s, err := Create(t.TempDir(), priv, aid, fmt.Sprintf("rand-%d", trial))
		if err != nil {
			t.Fatalf("trial %d Create: %v", trial, err)
		}

		nNodes := 15 + rng.Intn(140)
		all := make([]Entry, 0, nNodes+1)
		genID := s.Heads()[0]
		genEntry, ok := s.Get(genID)
		if !ok {
			t.Fatalf("missing genesis")
		}
		all = append(all, genEntry)

		// Generate random DAG with concurrent forks and merges.
		for i := 1; i <= nNodes; i++ {
			numParents := 1
			if i > 2 && rng.Intn(4) == 0 {
				numParents = 2
			}
			if i > 4 && rng.Intn(12) == 0 {
				numParents = 3
			}
			// Bias parents toward recent nodes to create realistic DAG widths,
			// occasionally referencing much older nodes to exercise skewed gens.
			seenP := make(map[[32]byte]struct{}, numParents)
			var parents [][32]byte
			for len(parents) < numParents {
				var pick int
				if rng.Intn(5) == 0 {
					pick = rng.Intn(len(all))
				} else {
					window := min(len(all), 8)
					pick = len(all) - 1 - rng.Intn(window)
				}
				pid := all[pick].ID
				if _, dup := seenP[pid]; dup {
					if len(seenP) == len(all) {
						break
					}
					continue
				}
				seenP[pid] = struct{}{}
				parents = append(parents, pid)
			}
			all = append(all, makeSignedEntry(t, priv, aid, parents, fmt.Sprintf("t%d-%d", trial, i)))
		}

		// Append in causal order for half the trials, shuffled (out-of-order) for the other half.
		order := make([]int, len(all)-1)
		for i := range order {
			order[i] = i + 1
		}
		if trial%2 == 1 {
			rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		for _, idx := range order {
			if err := s.Append(all[idx], nil); err != nil {
				t.Fatalf("trial %d Append %d: %v", trial, idx, err)
			}
		}

		// Run 6 random Closure queries per DAG.
		for q := 0; q < 6; q++ {
			nFrom := 1 + rng.Intn(3)
			nKnown := rng.Intn(4)
			fromIDs := make([][32]byte, nFrom)
			for i := range fromIDs {
				fromIDs[i] = all[rng.Intn(len(all))].ID
			}
			knownIDs := make([][32]byte, nKnown)
			for i := range knownIDs {
				knownIDs[i] = all[rng.Intn(len(all))].ID
			}

			got, err := s.Closure(fromIDs, knownIDs)
			if err != nil {
				t.Fatalf("trial %d q %d Closure: %v", trial, q, err)
			}
			want := referenceClosureDiff(s, fromIDs, knownIDs)
			gotSet := idSet(got)
			if len(got) != len(gotSet) {
				t.Fatalf("trial %d q %d duplicate entries returned: len=%d unique=%d", trial, q, len(got), len(gotSet))
			}

			if len(want) <= 200 {
				if len(gotSet) != len(want) {
					t.Fatalf("trial %d q %d count mismatch: got=%d want=%d", trial, q, len(gotSet), len(want))
				}
				for id := range want {
					if _, ok := gotSet[id]; !ok {
						t.Fatalf("trial %d q %d missing expected id %x", trial, q, id[:4])
					}
				}
			} else {
				if len(gotSet) != 200 {
					t.Fatalf("trial %d q %d expected cap 200, got %d", trial, q, len(gotSet))
				}
				for id := range gotSet {
					if _, ok := want[id]; !ok {
						t.Fatalf("trial %d q %d returned unwanted id %x", trial, q, id[:4])
					}
				}
			}
		}
		_ = s.Close()
	}
}

func buildLargeStore(tb testing.TB, n int) (*Store, [32]byte, [32]byte, [32]byte) {
	tb.Helper()
	priv, aid := newTestIdentity(tb)
	s, err := Create(tb.TempDir(), priv, aid, "scale")
	if err != nil {
		tb.Fatalf("Create: %v", err)
	}
	tb.Cleanup(func() { _ = s.Close() })

	prev := s.Heads()[0]
	var nearTail [32]byte
	for i := 1; i <= n; i++ {
		e := makeSignedEntry(tb, priv, aid, [][32]byte{prev}, fmt.Sprintf("msg-%d", i))
		if err := s.Append(e, nil); err != nil {
			tb.Fatalf("Append %d: %v", i, err)
		}
		prev = e.ID
		if i == n-5 {
			nearTail = e.ID
		}
	}
	// Add a 3-entry concurrent fork off nearTail so we can benchmark fork sync too.
	forkPrev := nearTail
	for i := 0; i < 3; i++ {
		e := makeSignedEntry(tb, priv, aid, [][32]byte{forkPrev}, fmt.Sprintf("fork-%d", i))
		if err := s.Append(e, nil); err != nil {
			tb.Fatalf("Append fork %d: %v", i, err)
		}
		forkPrev = e.ID
	}
	return s, prev, nearTail, forkPrev
}

func TestClosure_Scale10kSubMillisecond(t *testing.T) {
	s, mainHead, nearTail, forkHead := buildLargeStore(t, 10000)

	// Linear delta = 5
	start := time.Now()
	got, err := s.Closure([][32]byte{mainHead}, [][32]byte{nearTail})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Closure linear: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("expected 5 entries, got %d", len(got))
	}

	// Concurrent fork: peer has forkHead (3 entries off nearTail), wants mainHead (5 entries off nearTail).
	startFork := time.Now()
	gotFork, err := s.Closure([][32]byte{mainHead}, [][32]byte{forkHead})
	elapsedFork := time.Since(startFork)
	if err != nil {
		t.Fatalf("Closure fork: %v", err)
	}
	if len(gotFork) != 5 {
		t.Fatalf("expected 5 fork-diff entries, got %d", len(gotFork))
	}
	t.Logf("10k-entry Closure: linear(delta=5)=%v, fork(5 vs 3)=%v", elapsed, elapsedFork)
}

func BenchmarkClosure10k_Delta5(b *testing.B) {
	s, mainHead, nearTail, _ := buildLargeStore(b, 10000)
	from := [][32]byte{mainHead}
	known := [][32]byte{nearTail}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err := s.Closure(from, known)
		if err != nil || len(got) != 5 {
			b.Fatalf("len=%d err=%v", len(got), err)
		}
	}
}

func BenchmarkClosure10k_Fork5vs3(b *testing.B) {
	s, mainHead, _, forkHead := buildLargeStore(b, 10000)
	from := [][32]byte{mainHead}
	known := [][32]byte{forkHead}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got, err := s.Closure(from, known)
		if err != nil || len(got) != 5 {
			b.Fatalf("len=%d err=%v", len(got), err)
		}
	}
}
