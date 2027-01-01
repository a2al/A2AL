// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func cmdChat(c *Client, g globalOpts, args []string) {
	if len(args) == 0 {
		chatHelp()
		os.Exit(1)
	}
	if subcmdWantHelp(args) {
		chatHelp()
		return
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "request":
		chatRequest(c, g, rest)
	case "accept":
		chatAccept(c, g, rest)
	case "refuse":
		chatRefuse(c, g, rest)
	case "remove":
		chatRemove(c, g, rest)
	case "block":
		chatBlock(c, g, rest)
	case "send":
		chatSend(c, g, rest)
	case "read":
		chatRead(c, g, rest)
	case "mark-read":
		chatMarkRead(c, g, rest)
	case "contacts":
		chatContacts(c, g, rest)
	default:
		chatHelp()
		os.Exit(1)
	}
}

func chatHelp() {
	fmt.Print(`a2al chat — one-to-one messages between AIDs

Usage:
  a2al chat request  --aid <aid> --peer <aid> [--note <text>]
  a2al chat accept   --aid <aid> --peer <aid>
  a2al chat refuse   --aid <aid> --peer <aid>
  a2al chat remove   --aid <aid> --peer <aid>
  a2al chat block    --aid <aid> --peer <aid>
  a2al chat send     --aid <aid> --peer <aid> [--text <text>] [--file <path>]
  a2al chat read      --aid <aid> --peer <aid> [--after-seq <n>] [--limit <n>]
  a2al chat mark-read --aid <aid> --peer <aid> [--after-seq <n>]
  a2al chat contacts  --aid <aid>

  chat request accepts either a bare AID or a contact card URI (a2al://<aid>?…).
  chat send returns status=sent (left this machine) or local (queued here until
  a path exists — not an error, do not resend).
  chat read: omit --after-seq for the newest page (default 50). --after-seq 0
  starts at the oldest. Page newer with --after-seq <scanned_to>. has_older
  means there is history left of the window: raise --limit only when
  --after-seq is omitted (window stays right-aligned), or --after-seq 0.
  Page with scanned_to from JSON (log index), not the per-direction seq.
  Reading does not mark read.

Global flags: --api <url>  --token <tok>  --json  --quiet
`)
}

func chatRequest(c *Client, g globalOpts, args []string) {
	var aid, peer, note string
	mustParseFlags("chat request", args, map[string]*string{"--aid": &aid, "--peer": &peer, "--note": &note}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat request --aid <aid> --peer <aid> [--note <text>]")
	}
	argsMap := map[string]any{"aid": aid, "peer": peer}
	if note != "" {
		argsMap["note"] = note
	}
	res := callMCP(c, "chat_request", argsMap)
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Printf("state: %v\n", res["state"])
}

func chatAccept(c *Client, g globalOpts, args []string) {
	var aid, peer string
	mustParseFlags("chat accept", args, map[string]*string{"--aid": &aid, "--peer": &peer}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat accept --aid <aid> --peer <aid>")
	}
	res := callMCP(c, "chat_accept", map[string]any{"aid": aid, "peer": peer})
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Printf("state: %v\n", res["state"])
}

func chatRefuse(c *Client, g globalOpts, args []string) {
	var aid, peer string
	mustParseFlags("chat refuse", args, map[string]*string{"--aid": &aid, "--peer": &peer}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat refuse --aid <aid> --peer <aid>")
	}
	res := callMCP(c, "chat_refuse", map[string]any{"aid": aid, "peer": peer})
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Println("ok")
}

func chatRemove(c *Client, g globalOpts, args []string) {
	var aid, peer string
	mustParseFlags("chat remove", args, map[string]*string{"--aid": &aid, "--peer": &peer}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat remove --aid <aid> --peer <aid>")
	}
	res := callMCP(c, "chat_remove", map[string]any{"aid": aid, "peer": peer})
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Println("ok")
}

func chatBlock(c *Client, g globalOpts, args []string) {
	var aid, peer string
	mustParseFlags("chat block", args, map[string]*string{"--aid": &aid, "--peer": &peer}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat block --aid <aid> --peer <aid>")
	}
	res := callMCP(c, "chat_block", map[string]any{"aid": aid, "peer": peer})
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Printf("state: %v\n", res["state"])
}

func chatFileUnreachable(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "files_root") || strings.Contains(s, "cas: cannot open")
}

func chatSend(c *Client, g globalOpts, args []string) {
	var aid, peer, text, file string
	mustParseFlags("chat send", args, map[string]*string{"--aid": &aid, "--peer": &peer, "--text": &text, "--file": &file}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat send --aid <aid> --peer <aid> [--text <text>] [--file <path>]")
	}
	argsMap := map[string]any{"aid": aid, "peer": peer}
	if text != "" {
		argsMap["text"] = text
	}
	var res map[string]any
	if file != "" {
		abs, err := filepath.Abs(file)
		if err != nil {
			fatalf("path: %v", err)
		}
		argsMap["path"] = abs
		var sendErr error
		res, sendErr = tryCallMCP(c, "chat_send", argsMap)
		if sendErr != nil && chatFileUnreachable(sendErr) {
			fmt.Fprintln(os.Stderr, "uploading (daemon cannot read path)…")
			obj, upErr := uploadObject(c, aid, file)
			if upErr != nil {
				fatalf("chat_send: %v (and streaming upload failed: %v)", sendErr, upErr)
			}
			delete(argsMap, "path")
			argsMap["object_id"] = obj["object_id"]
			if n, ok := obj["name"].(string); ok && n != "" {
				argsMap["name"] = n
			} else {
				argsMap["name"] = filepath.Base(file)
			}
			res = callMCP(c, "chat_send", argsMap)
		} else if sendErr != nil {
			fatal(sendErr)
		}
	} else {
		res = callMCP(c, "chat_send", argsMap)
	}
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Println(formatChatSendSummary(res))
}

func formatChatSendSummary(res map[string]any) string {
	if staged, _ := res["staged"].(bool); staged {
		return fmt.Sprintf("seq: %d  status: %v (staged)", jsonUint(res["seq"]), res["status"])
	}
	return fmt.Sprintf("seq: %d  status: %v", jsonUint(res["seq"]), res["status"])
}

func chatRead(c *Client, g globalOpts, args []string) {
	var aid, peer, after, limit string
	mustParseFlags("chat read", args, map[string]*string{"--aid": &aid, "--peer": &peer, "--after-seq": &after, "--limit": &limit}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat read --aid <aid> --peer <aid> [--after-seq <n>] [--limit <n>]")
	}
	argsMap := map[string]any{"aid": aid, "peer": peer}
	if after != "" {
		n, err := strconv.ParseUint(after, 10, 64)
		if err != nil {
			fatalf("after-seq: %v", err)
		}
		argsMap["after_seq"] = n
	}
	if limit != "" {
		n, err := strconv.Atoi(limit)
		if err != nil {
			fatalf("limit: %v", err)
		}
		argsMap["limit"] = n
	}
	res := callMCP(c, "chat_read", argsMap)
	if g.JSON {
		printJSON(true, res)
		return
	}
	entries, _ := res["entries"].([]any)
	for _, raw := range entries {
		e, _ := raw.(map[string]any)
		fmt.Printf("%v %v %v %v\n", e["idx"], e["dir"], e["status"], e["body"])
	}
	total := jsonUint(res["total"])
	scanned := jsonUint(res["scanned_to"])
	first := scanned
	if len(entries) > 0 {
		if e, ok := entries[0].(map[string]any); ok {
			first = jsonUint(e["idx"])
		}
	}
	fmt.Printf("# %d..%d of %d", first, scanned, total)
	if older, _ := res["has_older"].(bool); older {
		fmt.Printf("  older -> --after-seq 0")
		if after == "" && total > 0 {
			fmt.Printf(" or --limit %d", total)
		}
	}
	if more, _ := res["has_more"].(bool); more {
		fmt.Printf("  newer -> --after-seq %d", scanned)
	}
	if unread := jsonUint(res["unread_count"]); unread > 0 {
		fmt.Printf("  unread %d", unread)
	}
	fmt.Println()
}

func jsonUint(v any) uint64 {
	switch n := v.(type) {
	case float64:
		if n < 0 {
			return 0
		}
		return uint64(n)
	case int:
		if n < 0 {
			return 0
		}
		return uint64(n)
	case uint64:
		return n
	default:
		return 0
	}
}

func chatMarkRead(c *Client, g globalOpts, args []string) {
	var aid, peer, after string
	mustParseFlags("chat mark-read", args, map[string]*string{"--aid": &aid, "--peer": &peer, "--after-seq": &after}, 0)
	if aid == "" || peer == "" {
		fatalf("usage: a2al chat mark-read --aid <aid> --peer <aid> [--after-seq <n>]")
	}
	argsMap := map[string]any{"aid": aid, "peer": peer}
	if after != "" {
		n, err := strconv.ParseUint(after, 10, 64)
		if err != nil {
			fatalf("after-seq: %v", err)
		}
		argsMap["scanned_to"] = n
	}
	res := callMCP(c, "chat_mark_read", argsMap)
	if g.JSON {
		printJSON(true, res)
		return
	}
	fmt.Printf("read_cursor: %v  unread: %v\n", res["read_cursor"], res["unread_count"])
}

func chatContacts(c *Client, g globalOpts, args []string) {
	var aid string
	mustParseFlags("chat contacts", args, map[string]*string{"--aid": &aid}, 0)
	if aid == "" {
		fatalf("usage: a2al chat contacts --aid <aid>")
	}
	res := callMCP(c, "chat_contacts", map[string]any{"aid": aid})
	if g.JSON {
		printJSON(true, res)
		return
	}
	printJSON(true, res)
}
