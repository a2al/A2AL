// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/a2al/a2al"
	"github.com/a2al/a2al/chat"
)

func TestHTTP_ChatPruneAndReadPagination(t *testing.T) {
	d := newTestDaemon(t)
	local := d.nodeAddr
	var peer a2al.Address
	peer[0] = 0xA0
	peer[19] = 0x77

	st, err := d.chatStore(local)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetMutual(peer); err != nil {
		t.Fatal(err)
	}

	// Seed 80 messages (40 sent out + 40 in).
	for i := 1; i <= 40; i++ {
		r, err := st.AppendOut(peer, chat.Rec{Kind: chat.KindText, Body: fmt.Sprintf("out-%d", i)})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.MarkSent(peer, r.Epoch, r.Seq); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := st.AppendIn(peer, chat.Rec{Epoch: 42, Seq: uint64(i), Kind: chat.KindText, Body: fmt.Sprintf("in-%d", i)}); err != nil {
			t.Fatal(err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /agents/{aid}/chat/peers/{peer}", d.handleChatInspectLog)
	mux.HandleFunc("POST /agents/{aid}/chat/prune", d.handleChatPrune)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. Prune strictly before Idx=51 (drops 1..50, keeps 51..80).
	pruneBody, _ := json.Marshal(map[string]any{
		"peer":       peer.String(),
		"before_idx": 51,
	})
	resp, err := http.Post(fmt.Sprintf("%s/agents/%s/chat/prune", srv.URL, local.String()), "application/json", bytes.NewReader(pruneBody))
	if err != nil {
		t.Fatal(err)
	}
	var pruneOut struct {
		Pruned     int    `json:"pruned"`
		BaseIdx    uint64 `json:"base_idx"`
		Total      uint64 `json:"total"`
		Remaining  int    `json:"remaining"`
		KeptUnsent bool   `json:"kept_unsent"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&pruneOut); err != nil {
		_ = resp.Body.Close()
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("prune HTTP %d", resp.StatusCode)
	}
	if pruneOut.Pruned != 50 || pruneOut.BaseIdx != 50 || pruneOut.Total != 80 || pruneOut.Remaining != 30 || pruneOut.KeptUnsent {
		t.Fatalf("unexpected prune response: %+v", pruneOut)
	}

	type readResp struct {
		Entries   []map[string]any `json:"entries"`
		ScannedTo uint64           `json:"scanned_to"`
		HasMore   bool             `json:"has_more"`
		HasOlder  bool             `json:"has_older"`
		Total     int              `json:"total"`
		BaseIdx   uint64           `json:"base_idx"`
	}
	fetchRead := func(query string) readResp {
		t.Helper()
		url := fmt.Sprintf("%s/agents/%s/chat/peers/%s%s", srv.URL, local.String(), peer.String(), query)
		r, err := http.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("read %s HTTP %d", query, r.StatusCode)
		}
		var out readResp
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 2. Default newest-50 read returns all 30 remaining entries with has_older=false!
	rDefault := fetchRead("")
	if len(rDefault.Entries) != 30 || rDefault.BaseIdx != 50 || rDefault.Total != 80 || rDefault.ScannedTo != 80 || rDefault.HasOlder || rDefault.HasMore {
		t.Fatalf("default read after prune mismatch: len=%d base=%d total=%d scanned=%d older=%v more=%v",
			len(rDefault.Entries), rDefault.BaseIdx, rDefault.Total, rDefault.ScannedTo, rDefault.HasOlder, rDefault.HasMore)
	}
	if idx0 := uint64(rDefault.Entries[0]["idx"].(float64)); idx0 != 51 {
		t.Fatalf("oldest remaining idx=%d, want 51", idx0)
	}

	// 3. Newest-10 read reports has_older=true, then scroll-up from base_idx=50 reports has_older=false.
	rTail10 := fetchRead("?limit=10")
	if len(rTail10.Entries) != 10 || !rTail10.HasOlder || rTail10.HasMore || rTail10.ScannedTo != 80 {
		t.Fatalf("tail-10 mismatch: len=%d older=%v more=%v scanned=%d", len(rTail10.Entries), rTail10.HasOlder, rTail10.HasMore, rTail10.ScannedTo)
	}
	rOlder := fetchRead("?after_seq=50&limit=20")
	if len(rOlder.Entries) != 20 || rOlder.HasOlder || !rOlder.HasMore || rOlder.ScannedTo != 70 {
		t.Fatalf("scroll-up mismatch: len=%d older=%v more=%v scanned=%d", len(rOlder.Entries), rOlder.HasOlder, rOlder.HasMore, rOlder.ScannedTo)
	}

	// 4. Add an unsent message (Idx=81) and try pruning before 82: keeps Idx=81 and reports kept_unsent=true!
	if _, err := st.AppendOut(peer, chat.Rec{Kind: chat.KindText, Body: "pending-unsent"}); err != nil {
		t.Fatal(err)
	}
	pruneBody2, _ := json.Marshal(map[string]any{
		"peer":       peer.String(),
		"before_idx": 82,
	})
	resp2, err := http.Post(fmt.Sprintf("%s/agents/%s/chat/prune", srv.URL, local.String()), "application/json", bytes.NewReader(pruneBody2))
	if err != nil {
		t.Fatal(err)
	}
	var pruneOut2 struct {
		Pruned     int    `json:"pruned"`
		BaseIdx    uint64 `json:"base_idx"`
		Remaining  int    `json:"remaining"`
		KeptUnsent bool   `json:"kept_unsent"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&pruneOut2)
	_ = resp2.Body.Close()
	if pruneOut2.Pruned != 30 || pruneOut2.BaseIdx != 80 || pruneOut2.Remaining != 1 || !pruneOut2.KeptUnsent {
		t.Fatalf("unsent-guard prune mismatch: %+v", pruneOut2)
	}
}
