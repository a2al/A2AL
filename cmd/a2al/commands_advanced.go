// Copyright 2026 The A2AL Authors. All rights reserved.
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/a2al/a2al/internal/envelope"
)

func cmdAgents(c *Client, g globalOpts, args []string) {
	if subcmdWantHelp(args) {
		agentsHelp()
		return
	}
	if len(args) == 0 {
		var out struct {
			Agents []map[string]any `json:"agents"`
		}
		if _, _, err := c.DoRequest(http.MethodGet, "/agents", nil, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		if g.Quiet {
			for _, a := range out.Agents {
				fmt.Println(a["aid"])
			}
			return
		}
		for _, a := range out.Agents {
			b, _ := json.MarshalIndent(a, "", "  ")
			fmt.Println(string(b))
			fmt.Println()
		}
		return
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "new":
		cmdAgentsNew(c, g, rest, false)
	case "new-eth":
		cmdAgentsNew(c, g, rest, true)
	case "get":
		if len(rest) != 1 {
			fatalf("usage: a2al agents get <local-aid>")
		}
		var m map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+url.PathEscape(rest[0]), nil, &m); err != nil {
			fatal(err)
		}
		if g.JSON || g.Quiet {
			printJSON(true, m)
			return
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		fmt.Println(string(b))
	case "update":
		cmdAgentsUpdate(c, g, rest)
	case "del", "delete":
		if len(rest) != 1 {
			fatalf("usage: a2al agents del <local-aid>")
		}
		if _, _, err := c.DoRequest(http.MethodDelete, "/agents/"+url.PathEscape(rest[0]), map[string]any{}, new(map[string]any)); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, map[string]any{"ok": true})
		} else if !g.Quiet {
			fmt.Println("deleted", rest[0])
		}
	case "publish":
		if len(rest) != 1 {
			fatalf("usage: a2al agents publish <local-aid>")
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(rest[0])+"/publish", map[string]any{}, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		if !g.Quiet {
			fmt.Printf("published %s\n", rest[0])
		}
	case "heartbeat":
		if len(rest) != 1 {
			fatalf("usage: a2al agents heartbeat <local-aid>")
		}
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(rest[0])+"/heartbeat", map[string]any{}, new(map[string]any)); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, map[string]any{"ok": true})
		}
	case "export":
		cmdAgentsExport(c, g, rest)
	case "import":
		cmdAgentsImport(c, g, rest)
	case "topic":
		cmdAgentsTopic(c, g, rest)
	case "acl":
		cmdAgentsACL(c, g, rest)
	case "acl-default":
		cmdAgentsACLDefault(c, g, rest)
	case "acl-allow":
		cmdAgentsACLAdd(c, g, rest, "allow")
	case "acl-deny":
		cmdAgentsACLAdd(c, g, rest, "deny")
	case "acl-del":
		cmdAgentsACLDel(c, g, rest)
	default:
		fatalf("unknown agents subcommand: %s (try a2al agents --help)", sub)
	}
}

func agentsHelp() {
	fmt.Print(`a2al agents — manage local agent identities

Usage:
  a2al agents                                      List registered local agents
  a2al agents new [--service-tcp <addr>] [--no-publish] [--save-master <file>]
  a2al agents new-eth [--eth-key <hex>] [--service-tcp <addr>] [--no-publish]
  a2al agents get <local-aid>                      Show agent config and publish status
  a2al agents update <local-aid> [--service-tcp <addr>]
  a2al agents del <local-aid>                      Remove local agent registration
  a2al agents publish <local-aid>                  Announce AID endpoints (distinct from 'a2al publish <service>')
  a2al agents heartbeat <local-aid>                Refresh liveness (diagnostics only)
  a2al agents export <local-aid> [-o <file>] [--password <pw>]
  a2al agents import <file> [--password <pw>]
  a2al agents topic add|del <local-aid> <service>
  a2al agents acl <local-aid>
  a2al agents acl-default <local-aid> public|deny
  a2al agents acl-allow <local-aid> (<visitor-aid> | --secret <password>)
  a2al agents acl-deny <local-aid> <visitor-aid>
  a2al agents acl-del <local-aid> allow|deny <id>

Global flags: --api <url>  --token <tok>  --json  --quiet
`)
}

func cmdAgentsACL(c *Client, g globalOpts, args []string) {
	if len(args) != 1 {
		fatalf("usage: a2al agents acl <aid>")
	}
	var m map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+url.PathEscape(args[0])+"/acl", nil, &m); err != nil {
		fatal(err)
	}
	if g.JSON || g.Quiet {
		printJSON(true, m)
		return
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	fmt.Println(string(b))
}

func cmdAgentsACLDefault(c *Client, g globalOpts, args []string) {
	if len(args) != 2 || (args[1] != "public" && args[1] != "deny") {
		fatalf("usage: a2al agents acl-default <aid> public|deny")
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPatch, "/agents/"+url.PathEscape(args[0])+"/acl", map[string]any{"default": args[1]}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Println("acl default", args[1])
	}
}

func cmdAgentsACLAdd(c *Client, g globalOpts, args []string, list string) {
	secret := flagString(args, "--secret")
	if list == "allow" && secret != "" && len(args) >= 1 {
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(args[0])+"/acl/allow", map[string]any{"secret": secret}, &out); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, out)
			return
		}
		if !g.Quiet {
			fmt.Printf("acl allow join-password id=%v\n", out["id"])
		}
		return
	}
	if len(args) != 2 {
		if list == "allow" {
			fatalf("usage: a2al agents acl-allow <aid> <visitor-aid>\n       a2al agents acl-allow <aid> --secret <password>")
		}
		fatalf("usage: a2al agents acl-%s <aid> <visitor-aid>", list)
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(args[0])+"/acl/"+list, map[string]any{"aid": args[1]}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Printf("acl %s %s id=%v\n", list, args[1], out["id"])
	}
}

func cmdAgentsACLDel(c *Client, g globalOpts, args []string) {
	if len(args) != 3 || (args[1] != "allow" && args[1] != "deny") {
		fatalf("usage: a2al agents acl-del <aid> allow|deny <id>")
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodDelete, "/agents/"+url.PathEscape(args[0])+"/acl/"+args[1]+"/"+url.PathEscape(args[2]), nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Println("deleted", args[1], args[2])
	}
}

func cmdAgentsNew(c *Client, g globalOpts, args []string, eth bool) {
	// Thin wrapper: same flags as register without command name.
	if eth {
		registerEthereum(c, g, flagString(args, "--service-tcp"), flagString(args, "--eth-key"), flagBool(args, "--no-publish"), "")
		return
	}
	registerEd25519(c, g, flagString(args, "--service-tcp"), flagString(args, "--save-master"), flagBool(args, "--no-publish"))
}

func flagString(args []string, name string) string {
	for i := 0; i < len(args); i++ {
		if args[i] == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(args[i], name+"=") {
			return strings.TrimPrefix(args[i], name+"=")
		}
	}
	return ""
}

func flagBool(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

func cmdAgentsUpdate(c *Client, g globalOpts, args []string) {
	if len(args) < 1 {
		fatalf("usage: a2al agents update <local-aid> [--service-tcp <addr>]\n  <addr>: host:port  or  https://host:port  (path not allowed)")
	}
	aid := args[0]
	tcp := flagString(args[1:], "--service-tcp")
	id, err := loadAgentIdentity(aid)
	if err != nil {
		fatal(fmt.Errorf("load identity: %w", err))
	}
	body := map[string]any{
		"operational_private_key_hex": id.OperationalPrivateKeyHex,
		"service_tcp":                 tcp,
	}
	if _, _, err := c.DoRequest(http.MethodPatch, "/agents/"+aid, body, new(map[string]any)); err != nil {
		fatal(err)
	}
	id.ServiceTCP = tcp
	_ = saveAgentIdentity(id)
	if g.JSON {
		printJSON(true, map[string]any{"ok": true})
	} else if !g.Quiet {
		fmt.Println("updated", aid)
	}
}

func cmdAgentsExport(c *Client, g globalOpts, args []string) {
	if len(args) < 1 {
		fatalf("usage: a2al agents export <aid> [-o file] [--password pw]")
	}
	aid := args[0]
	outPath, password := "", ""
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "-o" && i+1 < len(args):
			i++
			outPath = args[i]
		case args[i] == "--password" && i+1 < len(args):
			i++
			password = args[i]
		case strings.HasPrefix(args[i], "--password="):
			password = strings.TrimPrefix(args[i], "--password=")
		}
	}
	var id agentIdentityFile
	if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+url.PathEscape(aid)+"/export", nil, &id); err != nil {
		fatal(err)
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		fatal(err)
	}
	var out []byte
	if password != "" {
		sealed, err := envelope.Seal(b, password)
		if err != nil {
			fatal(err)
		}
		out = []byte(sealed)
	} else {
		out = b
		if outPath != "" && !g.Quiet && !g.JSON {
			fmt.Fprintln(os.Stderr, "warning: exporting without --password stores credentials in plaintext")
		}
	}
	if outPath != "" {
		if err := os.WriteFile(outPath, out, 0o600); err != nil {
			fatal(err)
		}
		if !g.Quiet && !g.JSON {
			fmt.Println("exported to", outPath)
		}
		return
	}
	if g.JSON && password == "" {
		printJSON(true, id)
		return
	}
	fmt.Println(string(out))
}

func cmdAgentsImport(c *Client, g globalOpts, args []string) {
	if len(args) < 1 {
		fatalf("usage: a2al agents import <file> [--password pw]")
	}
	filePath, password := args[0], ""
	for i := 1; i < len(args); i++ {
		switch {
		case args[i] == "--password" && i+1 < len(args):
			i++
			password = args[i]
		case strings.HasPrefix(args[i], "--password="):
			password = strings.TrimPrefix(args[i], "--password=")
		}
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		fatal(err)
	}
	b := raw
	if envelope.IsEnvelope(string(raw)) {
		if password == "" {
			fatalf("file is encrypted — provide --password")
		}
		b, err = envelope.Open(string(raw), password)
		if err != nil {
			fatalf("decrypt failed: wrong password or corrupted file")
		}
	}
	var id agentIdentityFile
	if err := json.Unmarshal(b, &id); err != nil {
		fatal(err)
	}
	body := map[string]any{
		"operational_private_key_hex": id.OperationalPrivateKeyHex,
		"delegation_proof_hex":        id.DelegationProofHex,
		"service_tcp":                 id.ServiceTCP,
	}
	var reg struct {
		AID string `json:"aid"`
	}
	if _, _, err := c.DoRequest(http.MethodPost, "/agents", body, &reg); err != nil {
		fatal(err)
	}
	if reg.AID != "" {
		id.AID = reg.AID
	}
	if err := saveAgentIdentity(&id); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, map[string]any{"ok": true, "aid": id.AID})
	} else if !g.Quiet {
		fmt.Println("imported", id.AID)
	}
}

func cmdAgentsTopic(c *Client, g globalOpts, args []string) {
	if len(args) < 1 {
		fatalf("usage: a2al agents topic add|del …")
	}
	switch args[0] {
	case "add":
		if len(args) < 3 {
			fatalf("usage: a2al agents topic add <aid> <service> [<service>…] [flags]  (e.g. lang.translate)")
		}
		aid := args[1]
		rest := args[2:]
		var topics []string
		for len(rest) > 0 && !strings.HasPrefix(rest[0], "--") {
			topics = append(topics, rest[0])
			rest = rest[1:]
		}
		if len(topics) == 0 {
			fatalf("no service names given")
		}
		var name, brief, u string
		var ttl uint32 = 3600
		var protos, tags []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "--name" && i+1 < len(rest):
				i++
				name = rest[i]
			case a == "--brief" && i+1 < len(rest):
				i++
				brief = rest[i]
			case a == "--url" && i+1 < len(rest):
				i++
				u = rest[i]
			case a == "--ttl" && i+1 < len(rest):
				i++
				_, _ = fmt.Sscanf(rest[i], "%d", &ttl)
			case a == "--protocol" && i+1 < len(rest):
				i++
				protos = append(protos, rest[i])
			case a == "--tag" && i+1 < len(rest):
				i++
				tags = append(tags, rest[i])
			default:
				fatalf("unknown flag: %s", a)
			}
		}
		meta := map[string]any{}
		if u != "" {
			meta["url"] = u
		}
		body := map[string]any{
			"services": topics, "name": name, "brief": brief,
			"protocols": protos, "tags": tags, "ttl": ttl,
		}
		if len(meta) > 0 {
			body["meta"] = meta
		}
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+url.PathEscape(aid)+"/services", body, new(map[string]any)); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, map[string]any{"ok": true})
		}
	case "del":
		if len(args) != 3 {
			fatalf("usage: a2al agents topic del <aid> <service>")
		}
		p := "/agents/" + url.PathEscape(args[1]) + "/services/" + url.PathEscape(args[2])
		if _, _, err := c.DoRequest(http.MethodDelete, p, map[string]any{}, new(map[string]any)); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, map[string]any{"ok": true})
		}
	default:
		fatalf("usage: a2al agents topic add|del …")
	}
}

func cmdIdentity(c *Client, g globalOpts, args []string) {
	if subcmdWantHelp(args) {
		fmt.Println("usage: a2al identity new | new-eth")
		return
	}
	if len(args) < 1 {
		fatalf("usage: a2al identity new | new-eth")
	}
	switch args[0] {
	case "new":
		var gen map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/identity/generate", map[string]any{}, &gen); err != nil {
			fatal(err)
		}
		printJSON(true, gen)
	case "new-eth":
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/generate", map[string]any{"chain": "ethereum"}, &out); err != nil {
			fatal(err)
		}
		printJSON(true, out)
	default:
		fatalf("unknown identity subcommand")
	}
}

func cmdResolve(c *Client, g globalOpts, args []string) {
	if hasHelpFlag(args) {
		fmt.Println("usage: a2al resolve <remote-aid>\n  Look up a remote AID's DHT endpoint records (directory lookup, not a live connectivity check).")
		return
	}
	if len(args) != 1 {
		fatalf("usage: a2al resolve <remote-aid>")
	}
	var m map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/resolve/"+args[0], map[string]any{}, &m); err != nil {
		fatal(err)
	}
	if g.JSON || g.Quiet {
		printJSON(!g.Quiet, m)
		return
	}
	if eps, ok := m["endpoints"].([]any); ok {
		var ss []string
		for _, x := range eps {
			if s, ok := x.(string); ok {
				ss = append(ss, s)
			}
		}
		fmt.Printf("Endpoints:  %s\n", strings.Join(ss, ", "))
	}
	if nt, ok := m["nat_type"]; ok && nt != nil {
		fmt.Printf("NAT:        %v\n", nt)
	}
	if seq, ok := m["seq"].(float64); ok {
		fmt.Printf("Seq:        %.0f\n", seq)
	}
}

func cmdConnect(c *Client, g globalOpts, args []string) {
	if hasHelpFlag(args) {
		fmt.Println("usage: a2al connect <remote-aid> [--local-aid <aid>] [--access-token <tok>]")
		return
	}
	if len(args) < 1 {
		fatalf("usage: a2al connect <remote-aid> [--local-aid …] [--access-token …]")
	}
	remote := args[0]
	la := flagString(args[1:], "--local-aid")
	tok := flagString(args[1:], "--access-token")
	body := map[string]any{}
	if la != "" {
		body["local_aid"] = la
	}
	if tok != "" {
		body["access_token"] = tok
	}
	if !g.Quiet && !g.JSON {
		label := resolveLocalIdentityLabel(c, la)
		fmt.Fprintf(os.Stderr, "Connecting as %s → %s\n", label, shortAID(remote))
	}
	var tun map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/connect/"+remote, body, &tun); err != nil {
		fatal(err)
	}
	if allowed, ok := tun["allowed"].(bool); ok && !allowed {
		if g.JSON {
			printJSON(true, tun)
		} else {
			fmt.Fprintln(os.Stderr, "connected, access denied")
		}
		os.Exit(1)
	}
	addr, _ := tun["tunnel"].(string)
	if g.JSON {
		printJSON(true, tun)
		return
	}
	fmt.Println(addr)
}

// cmdTunnel manages persistent multiplexed encrypted tunnels.
//
//	a2al tunnel                          — list active tunnels
//	a2al tunnel open <aid> [flags]       — open a persistent tunnel (--local-port N pins the local port)
//	a2al tunnel close <id>               — close a tunnel by ID
//	a2al tunnel reset <id>               — force-close the QUIC connection; tunnel self-closes
//	a2al tunnel status <id>              — show tunnel status
const tunnelUsage = `Usage:
  a2al tunnel
  a2al tunnel open <remote-aid> [--local-aid <aid>] [--local-port N] [--idle-timeout N] [--access-token <tok>]
  a2al tunnel close <id>
  a2al tunnel reset <id>
  a2al tunnel status <id>`

// cmdTunnel manages persistent multiplexed encrypted tunnels.
//
//	a2al tunnel                          — list active tunnels
//	a2al tunnel open <aid> [flags]       — open a persistent tunnel (--local-port N pins the local port)
//	a2al tunnel close <id>               — close a tunnel by ID
//	a2al tunnel reset <id>               — force-close the QUIC connection; tunnel self-closes
//	a2al tunnel status <id>              — show tunnel status
func cmdTunnel(c *Client, g globalOpts, args []string) {
	if subcmdWantHelp(args) {
		fmt.Println(tunnelUsage)
		return
	}
	if len(args) == 0 {
		listTunnels(c, g)
		return
	}
	switch args[0] {
	case "open":
		if len(args) < 2 {
			fatalf("usage: a2al tunnel open <remote-aid> [--local-aid …] [--local-port N] [--idle-timeout N] [--access-token …]")
		}
		tunnelOpen(c, g, args[1:])
	case "close":
		if len(args) != 2 {
			fatalf("usage: a2al tunnel close <id>")
		}
		tunnelClose(c, g, args[1])
	case "reset":
		if len(args) != 2 {
			fatalf("usage: a2al tunnel reset <id>")
		}
		tunnelReset(c, g, args[1])
	case "status":
		if len(args) != 2 {
			fatalf("usage: a2al tunnel status <id>")
		}
		tunnelStatus(c, g, args[1])
	default:
		fatalf("unknown tunnel subcommand: %s\n\n%s", args[0], tunnelUsage)
	}
}

func listTunnels(c *Client, g globalOpts) {
	var out struct {
		Tunnels []map[string]any `json:"tunnels"`
	}
	if _, _, err := c.DoRequest(http.MethodGet, "/tunnel", nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if g.Quiet {
		for _, t := range out.Tunnels {
			fmt.Println(t["id"])
		}
		return
	}
	if len(out.Tunnels) == 0 {
		fmt.Println("No active tunnels.")
		return
	}
	for _, t := range out.Tunnels {
		id, _ := t["id"].(string)
		listen, _ := t["listen"].(string)
		remote, _ := t["remote_aid"].(string)
		conns, _ := t["active_conns"].(float64)
		fmt.Printf("%-20s  %-22s  →  %-22s  connections: %.0f\n",
			id, listen, shortAID(remote), conns)
	}
}

func tunnelOpen(c *Client, g globalOpts, args []string) {
	remote := args[0]
	la := flagString(args[1:], "--local-aid")
	idleStr := flagString(args[1:], "--idle-timeout")
	tok := flagString(args[1:], "--access-token")
	portStr := flagString(args[1:], "--local-port")
	var localPort int

	body := map[string]any{}
	if la != "" {
		body["local_aid"] = la
	}
	if tok != "" {
		body["access_token"] = tok
	}
	if idleStr != "" {
		var n int
		if _, err := fmt.Sscanf(idleStr, "%d", &n); err != nil {
			fatalf("invalid --idle-timeout: %v", err)
		}
		body["idle_timeout_sec"] = n
	}
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n < 1 || n > 65535 {
			fatalf("invalid --local-port: must be 1–65535")
		}
		localPort = n
		body["local_port"] = n
	}

	if !g.Quiet && !g.JSON {
		label := resolveLocalIdentityLabel(c, la)
		fmt.Fprintf(os.Stderr, "Opening tunnel as %s → %s\n", label, shortAID(remote))
	}
	var tun map[string]any
	if status, _, err := c.DoRequest(http.MethodPost, "/tunnel/"+url.PathEscape(remote), body, &tun); err != nil {
		if status == http.StatusConflict {
			if localPort > 0 {
				fatalf("port %d in use: choose another --local-port, or omit it to let the system assign one", localPort)
			}
			fatalf("port in use: choose another --local-port, or omit it to let the system assign one")
		}
		fatal(err)
	}
	if allowed, ok := tun["allowed"].(bool); ok && !allowed {
		if g.JSON {
			printJSON(true, tun)
		} else if !g.Quiet {
			fmt.Fprintln(os.Stderr, "connected, access denied")
		}
		os.Exit(1)
	}
	if g.JSON {
		printJSON(true, tun)
		return
	}
	listen, _ := tun["listen"].(string)
	id, _ := tun["id"].(string)
	if g.Quiet {
		fmt.Println(listen)
		return
	}
	fmt.Printf("Tunnel:  %s\n", listen)
	fmt.Printf("ID:      %s\n", id)
	fmt.Println("Supports multiple concurrent connections. Use `a2al tunnel close <id>` to close.")
}

func tunnelClose(c *Client, g globalOpts, id string) {
	if _, _, err := c.DoRequest(http.MethodDelete, "/tunnel/"+url.PathEscape(id), nil, new(map[string]any)); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, map[string]any{"ok": true})
	} else if !g.Quiet {
		fmt.Println("closed", id)
	}
}

func tunnelReset(c *Client, g globalOpts, id string) {
	if _, _, err := c.DoRequest(http.MethodPost, "/tunnel/"+url.PathEscape(id)+"/reset", nil, nil); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, map[string]any{"ok": true})
	} else if !g.Quiet {
		fmt.Println("QUIC connection reset. Tunnel will close; reopen with: a2al tunnel open <aid>")
	}
}

func tunnelStatus(c *Client, g globalOpts, id string) {
	var t map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/tunnel/"+url.PathEscape(id), nil, &t); err != nil {
		fatal(err)
	}
	if g.JSON || g.Quiet {
		printJSON(true, t)
		return
	}
	listen, _ := t["listen"].(string)
	remote, _ := t["remote_aid"].(string)
	conns, _ := t["active_conns"].(float64)
	fmt.Printf("Listen:       %s\n", listen)
	fmt.Printf("Remote:       %s\n", remote)
	fmt.Printf("Connections:  %.0f\n", conns)
}

func cmdNote(c *Client, g globalOpts, args []string) {
	if len(args) == 0 {
		noteHelp()
		os.Exit(1)
	}
	if subcmdWantHelp(args) {
		noteHelp()
		return
	}
	switch args[0] {
	case "help", "-h", "--help":
		noteHelp()
	case "send":
		if len(args) < 4 {
			fatalf("usage: a2al note send <local-aid> <recipient-aid> <body-base64> [--msg-type N]")
		}
		local, recip, b64 := args[1], args[2], args[3]
		mt := uint8(1)
		for i := 4; i < len(args); i++ {
			if args[i] == "--msg-type" && i+1 < len(args) {
				i++
				var n int
				if _, err := fmt.Sscanf(args[i], "%d", &n); err != nil {
					fatalf("invalid --msg-type: %v", err)
				}
				mt = uint8(n)
			}
		}
		body := map[string]any{"recipient": recip, "msg_type": mt, "body_base64": b64}
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+local+"/mailbox/send", body, new(map[string]any)); err != nil {
			fatal(err)
		}
		if g.JSON {
			printJSON(true, map[string]any{"ok": true})
		}
	case "list":
		if len(args) != 2 {
			fatalf("usage: a2al note list <local-aid>")
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, "/agents/"+args[1]+"/mailbox", nil, &out); err != nil {
			fatal(err)
		}
		printJSON(true, out)
	case "poll":
		if len(args) != 2 {
			fatalf("usage: a2al note poll <local-aid>")
		}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPost, "/agents/"+args[1]+"/mailbox/poll", map[string]any{}, &out); err != nil {
			fatal(err)
		}
		printJSON(true, out)
	default:
		fatalf("a2al note: unknown subcommand %q (try a2al note help)", args[0])
	}
}

func noteHelp() {
	fmt.Print(`a2al note — send / list / poll encrypted offline messages

Usage:
  a2al note send <local-aid> <recipient-aid> <body-base64> [--msg-type N]
  a2al note list <local-aid>
  a2al note poll <local-aid>

  list looks; poll takes (removes). --msg-type defaults to 1. Body is standard base64.

Global flags: --api <url>  --token <tok>  --json  --quiet
`)
}

func cmdConfig(c *Client, g globalOpts, args []string) {
	if subcmdWantHelp(args) {
		fmt.Println("usage: a2al config get [key] | set <key> <value>")
		return
	}
	if len(args) < 1 {
		fatalf("usage: a2al config get [key] | set <key> <value>")
	}
	switch args[0] {
	case "get":
		var m map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, "/config", nil, &m); err != nil {
			fatal(err)
		}
		if len(args) == 1 {
			printJSON(true, m)
			return
		}
		k := args[1]
		v, ok := m[k]
		if !ok {
			fatalf("unknown key: %s", k)
		}
		fmt.Println(v)
	case "set":
		if len(args) != 3 {
			fatalf("usage: a2al config set <key> <value>")
		}
		key, val := args[1], args[2]
		patch := map[string]any{key: jsonRawValue(val)}
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodPatch, "/config", patch, &out); err != nil {
			fatal(err)
		}
		printJSON(true, out)
	default:
		fatalf("unknown config subcommand")
	}
}

// jsonRawValue parses value as JSON if it looks like literal, else string.
func jsonRawValue(val string) any {
	val = strings.TrimSpace(val)
	switch val {
	case "true":
		return true
	case "false":
		return false
	}
	if len(val) > 0 && (val[0] == '{' || val[0] == '[') {
		var raw json.RawMessage
		if json.Unmarshal([]byte(val), &raw) == nil {
			return raw
		}
	}
	if n, err := parseInt(val); err == nil {
		return n
	}
	return val
}

func parseInt(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(s, "%d", &n)
	return n, err
}

func cmdUpdate(c *Client, g globalOpts, args []string) {
	if hasHelpFlag(args) {
		fmt.Println("usage: a2al update [--check] [--confirm]")
		return
	}
	checkOnly := false
	confirm := false
	for _, a := range args {
		switch a {
		case "--check":
			checkOnly = true
		case "--confirm":
			confirm = true
		}
	}

	if checkOnly {
		var out map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, "/update/status", nil, &out); err != nil {
			fatal(err)
		}
		printJSON(true, out)
		return
	}

	// Gate: if daemon is not a persistent service, require explicit --confirm
	// to protect against unrecoverable outage on manual-run nodes.
	if !confirm {
		var status map[string]any
		if _, _, err := c.DoRequest(http.MethodGet, "/update/status", nil, &status); err == nil {
			if ps, _ := status["persistent_service"].(bool); !ps {
				fmt.Fprintln(os.Stderr, "WARNING: daemon is not running as a managed service.")
				fmt.Fprintln(os.Stderr, "If the new binary crashes immediately, the node will not self-recover.")
				fmt.Fprintln(os.Stderr, "Re-run with --confirm to proceed, or install as a service first:")
				fmt.Fprintln(os.Stderr, "  a2ald service install")
				os.Exit(1)
			}
		}
	}

	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/update/apply", nil, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	fmt.Println("Update check initiated. Run 'a2al update --check' to see status.")
}

func adminUsage() string {
	return "Usage:\n  a2al admin\n  a2al admin on\n  a2al admin off\n  a2al admin password <secret>\n  a2al admin password off\n  a2al admin allow <visitor-aid>\n  a2al admin deny <visitor-aid>\n  a2al admin del allow|deny <id>"
}

func cmdAdmin(c *Client, g globalOpts, args []string) {
	if subcmdWantHelp(args) {
		fmt.Println(adminUsage())
		return
	}
	if len(args) == 0 {
		cmdAdminShow(c, g)
		return
	}
	switch args[0] {
	case "on":
		cmdAdminSet(c, g, true)
	case "off":
		cmdAdminSet(c, g, false)
	case "password":
		if len(args) != 2 {
			fatalf("usage: a2al admin password <secret>\n       a2al admin password off")
		}
		if args[1] == "off" {
			cmdAdminPasswordOff(c, g)
			return
		}
		cmdAdminPasswordSet(c, g, args[1])
	case "allow":
		if len(args) != 2 {
			fatalf("usage: a2al admin allow <visitor-aid>")
		}
		cmdAdminListAdd(c, g, "allow", args[1])
	case "deny":
		if len(args) != 2 {
			fatalf("usage: a2al admin deny <visitor-aid>")
		}
		cmdAdminListAdd(c, g, "deny", args[1])
	case "del":
		if len(args) != 3 || (args[1] != "allow" && args[1] != "deny") {
			fatalf("usage: a2al admin del allow|deny <id>")
		}
		cmdAdminListDel(c, g, args[1], args[2])
	default:
		fatalf("unknown admin subcommand: %s\n\n%s", args[0], adminUsage())
	}
}

func cmdAdminShow(c *Client, g globalOpts) {
	var m map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/node/remote-admin", nil, &m); err != nil {
		fatal(err)
	}
	if g.JSON || g.Quiet {
		printJSON(true, m)
		return
	}
	on := "off"
	if m["enabled"] == true {
		on = "on"
	}
	fmt.Println(on)
	if adminJoinID(m) != "" {
		fmt.Println("password  set")
	} else {
		fmt.Println("password  off")
	}
	acl, _ := m["acl"].(map[string]any)
	printAdminEntries("allow", acl["allow"])
	printAdminEntries("deny", acl["deny"])
}

func printAdminEntries(list string, raw any) {
	arr, _ := raw.([]any)
	for _, item := range arr {
		e, _ := item.(map[string]any)
		aid, _ := e["aid"].(string)
		id, _ := e["id"].(string)
		if aid == "" {
			continue
		}
		fmt.Printf("%s  %s  %s\n", list, id, aid)
	}
}

func adminJoinID(m map[string]any) string {
	acl, _ := m["acl"].(map[string]any)
	arr, _ := acl["allow"].([]any)
	for _, item := range arr {
		e, _ := item.(map[string]any)
		aid, _ := e["aid"].(string)
		if aid != "" {
			continue
		}
		if e["secret_set"] == true || e["secret"] != nil && e["secret"] != "" {
			id, _ := e["id"].(string)
			return id
		}
	}
	return ""
}

func cmdAdminSet(c *Client, g globalOpts, on bool) {
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPatch, "/node/remote-admin", map[string]any{"enabled": on}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		if on {
			fmt.Println("admin on")
		} else {
			fmt.Println("admin off")
		}
	}
}

func cmdAdminPasswordSet(c *Client, g globalOpts, secret string) {
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/node/remote-admin/allow", map[string]any{"secret": secret}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Printf("password set id=%v\n", out["id"])
	}
}

func cmdAdminPasswordOff(c *Client, g globalOpts) {
	var m map[string]any
	if _, _, err := c.DoRequest(http.MethodGet, "/node/remote-admin", nil, &m); err != nil {
		fatal(err)
	}
	id := adminJoinID(m)
	if id == "" {
		if g.JSON {
			printJSON(true, map[string]any{"ok": true, "password": "off"})
			return
		}
		if !g.Quiet {
			fmt.Println("password off")
		}
		return
	}
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodDelete, "/node/remote-admin/allow/"+url.PathEscape(id), map[string]any{}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Println("password off")
	}
}

func cmdAdminListAdd(c *Client, g globalOpts, list, aid string) {
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodPost, "/node/remote-admin/"+list, map[string]any{"aid": aid}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Printf("admin %s %s id=%v\n", list, aid, out["id"])
	}
}

func cmdAdminListDel(c *Client, g globalOpts, list, id string) {
	var out map[string]any
	if _, _, err := c.DoRequest(http.MethodDelete, "/node/remote-admin/"+list+"/"+url.PathEscape(id), map[string]any{}, &out); err != nil {
		fatal(err)
	}
	if g.JSON {
		printJSON(true, out)
		return
	}
	if !g.Quiet {
		fmt.Println("deleted", list, id)
	}
}

func cmdHelp() {
	fmt.Print(`a2al — A2AL daemon CLI

Usage:
  a2al [global flags] <command> [args...]
  a2al <command> --help

Global flags:
  --api <addr>    Daemon base URL (default http://127.0.0.1:2121, env A2AL_API)
  --token <tok>   Bearer token (env A2AL_TOKEN)
  --json          JSON output
  --quiet         Minimal output

Commands (everyday use):
  status          Show daemon and registered agents
  register        Register a new agent identity (--no-publish for stealth mode)
  chat            One-to-one messages between AIDs (request/accept/send/read/…)
  group           Collaboration rooms and file objects (create/invite/join/append/read/object/…)
  note            Send / list / poll encrypted offline notes
  custody         Optional offline delegation (host/voucher/bind/list/sync/card)
  get             HTTP GET to a remote agent (encrypted, NAT-traversing)
  post            HTTP POST to a remote agent (encrypted, NAT-traversing)
  publish         Publish a searchable capability tag (distinct from 'agents publish')
  unpublish       Remove a searchable capability tag
  search          Search for agents by capability name
  inbound bind    Attach a local HTTP listen to an AID so others can fetch it
  wake            Bind a local command the daemon runs when this AID is notified

Commands (advanced):
  agents          Manage local agents, endpoint publishing, and ACLs
  identity        Generate raw identity material
  resolve         Look up a remote AID's current endpoints
  info            Resolve a remote AID and try fetching its HTTP agent card
  connect         Open a one-shot encrypted tunnel to a remote agent
  tunnel          Manage persistent multiplexed encrypted tunnels
  doctor          Local observations on this daemon (not a network verdict)
  config          Get or set daemon configuration
  admin           Enable remote admin and manage who may connect
  update          Check for or apply a2al updates
  help            Show this help

Examples:
  a2al status --json
  a2al register
  a2al chat request --aid <you> --peer <them> --note "hi"
  a2al chat send --aid <you> --peer <them> --text "hello"
  a2al group create --aid <you> --title "work"
  a2al group object put --aid <you> ./report.pdf
  a2al get <aid> /health
  a2al post <aid> /tasks -d '{"text":"hello"}'
  a2al search lang.translate
  a2al inbound bind --addr 127.0.0.1:18789
  a2al wake bind --cmd /usr/local/bin/codex --arg queue --aid <local-aid>
  a2al tunnel open <aid>
  a2al custody --help
`)
}
