// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFormatChatSendSummaryDecimalSeq(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`{"epoch":1234567890123,"seq":1,"status":"sent"}`, "seq: 1  status: sent"},
		{`{"epoch":1234567890123,"seq":1798070000123456,"status":"sent"}`, "seq: 1798070000123456  status: sent"},
	} {
		var res map[string]any
		if err := json.Unmarshal([]byte(tc.raw), &res); err != nil {
			t.Fatal(err)
		}
		got := formatChatSendSummary(res)
		if got != tc.want {
			t.Fatalf("got %q want %q", got, tc.want)
		}
		if strings.Contains(got, "e+") || strings.Contains(got, "E+") {
			t.Fatalf("must not use scientific notation: %q", got)
		}
	}
}
