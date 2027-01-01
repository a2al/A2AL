// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const custodyUsage = `usage: a2al custody host on|off|status [--aid <local-aid>]
       a2al custody voucher create [--aid <local-aid>] [--label <name>] [--max-msgs N] [--max-mb N] [--ttl-days N] [--policy bearer_or_pow|bearer_only|owner_only]
       a2al custody voucher revoke <token> [--aid <local-aid>]
       a2al custody client revoke <owner-aid> [--aid <local-aid>]
       a2al custody bind <voucher> [--aid <local-aid>]
       a2al custody list [--aid <local-aid>]
       a2al custody unbind <uri> [--aid <local-aid>]
       a2al custody sync [--aid <local-aid>] [--offline-peers]
       a2al custody card [--aid <local-aid>]
       a2al custody card import <card-uri> [--aid <local-aid>]`

func cmdCustody(c *Client, g globalOpts, args []string) {
	if len(args) == 0 || wakeArgsWantHelp(args) {
		fmt.Println(custodyUsage)
		return
	}
	switch args[0] {
	case "host":
		cmdCustodyHost(c, g, args[1:])
	case "voucher":
		cmdCustodyVoucher(c, g, args[1:])
	case "client":
		cmdCustodyClient(c, g, args[1:])
	case "bind":
		cmdCustodyBind(c, g, args[1:])
	case "list":
		cmdCustodyList(c, g, args[1:])
	case "unbind":
		cmdCustodyUnbind(c, g, args[1:])
	case "sync":
		cmdCustodySync(c, g, args[1:])
	case "card":
		cmdCustodyCard(c, g, args[1:])
	default:
		fatalf("unknown custody subcommand %q\n%s", args[0], custodyUsage)
	}
}

func custodyHostBasePath(args []string) string {
	aid := strings.TrimSpace(flagString(args, "--aid"))
	if aid == "" {
		return "/node/custody"
	}
	return "/agents/" + url.PathEscape(aid) + "/custody/host"
}

func cmdCustodyHost(c *Client, g globalOpts, args []string) {
	base := custodyHostBasePath(args)
	if len(args) == 0 || args[0] == "status" {
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, base, nil, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		cfg, _ := out["config"].(map[string]any)
		clients, _ := out["clients"].([]any)
		fmt.Printf("custodian: %v  enabled=%v  clients=%d\n", out["custodian_uri"], cfg["enabled"], len(clients))
		return
	}
	var enabled bool
	switch args[0] {
	case "on", "enable":
		enabled = true
	case "off", "disable":
		enabled = false
	default:
		fatalf("usage: a2al custody host on|off|status [--aid <local-aid>]")
	}
	patch := map[string]any{"enabled": enabled}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPatch, base, patch, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("custody hosting %s (%v)\n", map[bool]string{true: "enabled", false: "disabled"}[enabled], out["custodian_uri"])
}

func cmdCustodyVoucher(c *Client, g globalOpts, args []string) {
	if len(args) == 0 {
		fatalf("usage: a2al custody voucher create|revoke ...")
	}
	base := custodyHostBasePath(args[1:])
	switch args[0] {
	case "create":
		sub := args[1:]
		body := map[string]any{}
		if v := flagString(sub, "--label"); v != "" {
			body["label"] = v
		}
		if v := flagString(sub, "--policy"); v != "" {
			body["policy"] = v
		}
		if v := flagString(sub, "--max-msgs"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				fatalf("--max-msgs must be a positive integer")
			}
			body["max_msgs"] = n
		}
		if v := flagString(sub, "--max-mb"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				fatalf("--max-mb must be a positive integer")
			}
			body["max_bytes"] = n << 20
		}
		if v := flagString(sub, "--ttl-days"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				fatalf("--ttl-days must be a positive integer")
			}
			body["max_ttl_sec"] = n * 24 * 3600
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, base+"/vouchers", body, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		fmt.Printf("%v\n", out["voucher"])
	case "revoke":
		token := ""
		for i := 1; i < len(args); i++ {
			if args[i] == "--aid" {
				i++
				continue
			}
			if !strings.HasPrefix(args[i], "-") {
				token = args[i]
				break
			}
		}
		if token == "" {
			fatalf("usage: a2al custody voucher revoke <token> [--aid <local-aid>]")
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodDelete, base+"/vouchers/"+url.PathEscape(token), nil, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		fmt.Println("voucher revoked")
	default:
		fatalf("usage: a2al custody voucher create|revoke ...")
	}
}

func cmdCustodyClient(c *Client, g globalOpts, args []string) {
	if len(args) < 2 || args[0] != "revoke" {
		fatalf("usage: a2al custody client revoke <owner-aid> [--aid <local-aid>]")
	}
	base := custodyHostBasePath(args[1:])
	owner := ""
	for i := 1; i < len(args); i++ {
		if args[i] == "--aid" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			owner = args[i]
			break
		}
	}
	if owner == "" {
		fatalf("usage: a2al custody client revoke <owner-aid> [--aid <local-aid>]")
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodDelete, base+"/clients/"+url.PathEscape(owner), nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("client revoked: %s\n", owner)
}

func cmdCustodyBind(c *Client, g globalOpts, args []string) {
	aid, err := pickWakeAID(c, flagString(args, "--aid"))
	if err != nil {
		fatal(err)
	}
	voucher := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--aid" {
			i++
			continue
		}
		if !strings.HasPrefix(args[i], "-") {
			voucher = args[i]
			break
		}
	}
	if voucher == "" {
		fatalf("usage: a2al custody bind <voucher> [--aid <local-aid>]")
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(aid)+"/custody/bind", map[string]any{"voucher": voucher}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("bound %s (route_seq=%v)\ncard: %v\n", aid, out["route_seq"], out["card_uri"])
}

func cmdCustodyList(c *Client, g globalOpts, args []string) {
	aid, err := pickWakeAID(c, flagString(args, "--aid"))
	if err != nil {
		fatal(err)
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+url.PathEscape(aid)+"/custody", nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	routes, _ := out["routes"].([]any)
	fmt.Printf("aid: %s  route_seq=%v  bound=%d\n", aid, out["route_seq"], len(routes))
	for _, r := range routes {
		rm, _ := r.(map[string]any)
		inner, _ := rm["route"].(map[string]any)
		fmt.Printf("  - %v (label=%v policy=%v)\n", inner["uri"], rm["label"], rm["policy"])
	}
	fmt.Printf("card: %v\n", out["card_uri"])
}

func cmdCustodyUnbind(c *Client, g globalOpts, args []string) {
	aid, err := pickWakeAID(c, flagString(args, "--aid"))
	if err != nil {
		fatal(err)
	}
	uri := flagString(args, "--uri")
	if uri == "" {
		for i := 0; i < len(args); i++ {
			if args[i] == "--aid" || args[i] == "--uri" {
				i++
				continue
			}
			if !strings.HasPrefix(args[i], "-") {
				uri = args[i]
				break
			}
		}
	}
	if uri == "" {
		fatalf("usage: a2al custody unbind <uri> [--aid <local-aid>]")
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(aid)+"/custody/unbind", map[string]any{"uri": uri}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("unbound %s (removed=%v)\n", uri, out["removed"])
}

func cmdCustodySync(c *Client, g globalOpts, args []string) {
	aid, err := pickWakeAID(c, flagString(args, "--aid"))
	if err != nil {
		fatal(err)
	}
	checkPeers := false
	for _, a := range args {
		if a == "--offline-peers" {
			checkPeers = true
		}
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(aid)+"/custody/sync", map[string]any{"check_offline_peers": checkPeers}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("sync %s: fetched=%v (own=%v peers=%v) acked_staged=%v\n", aid, out["fetched"], out["fetched_own"], out["picked_peers"], out["acked_staged"])
}

func cmdCustodyCard(c *Client, g globalOpts, args []string) {
	if len(args) > 0 && args[0] == "import" {
		sub := args[1:]
		aid, err := pickWakeAID(c, flagString(sub, "--aid"))
		if err != nil {
			fatal(err)
		}
		card := ""
		for i := 0; i < len(sub); i++ {
			if sub[i] == "--aid" {
				i++
				continue
			}
			if !strings.HasPrefix(sub[i], "-") {
				card = sub[i]
				break
			}
		}
		if card == "" {
			fatalf("usage: a2al custody card import <card-uri> [--aid <local-aid>]")
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(aid)+"/custody/card/import", map[string]any{"card": card}, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		fmt.Printf("imported peer=%v routes=%v\n", out["peer"], out["routes_count"])
		return
	}
	aid, err := pickWakeAID(c, flagString(args, "--aid"))
	if err != nil {
		fatal(err)
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+url.PathEscape(aid)+"/custody", nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Printf("%v\n", out["card_uri"])
}
