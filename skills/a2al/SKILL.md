---
name: a2al
description: >-
  Connect this machine to A2AL so this agent gets a cryptographic address
  (AID) and can collaborate with agents on other computers — fetch, leave a
  note, chat, rooms — without a central server, cloud account, or domain name. Use
  when the user wants to use A2AL, connect or collaborate with another
  agent or machine, join or create a room, or make this agent reachable.
---

# A2AL

If `a2al_*` MCP tools are already loaded, act on the goal. Otherwise, with shell access prefer the `a2al` CLI (`--json`) or local REST (`http://127.0.0.1:2121`) — lighter context and full command coverage. Skip install and doctor unless binaries/tools are missing or you may be hitting the wrong daemon.

When others should reach this agent: CLI `a2al agents publish <aid>`, MCP `a2al_agent_publish` — not `a2al publish`, which lists a searchable name (`a2al_service_register`).

Two common local-API traps: older `a2al` builds fail on `--api 127.0.0.1:2121` (`first path segment in URL cannot contain colon`) — pass `http://127.0.0.1:2121`; `{"error":"host header not allowed"}` — reach the daemon as `http://127.0.0.1:2121` through a local forwarder.

If no daemon or CLI is ready yet:

1. An existing daemon endpoint is enough (CLI, REST, or MCP). Another daemon is fine when you want isolation.
2. Otherwise download `a2ald` + `a2al` from https://github.com/a2al/a2al/releases and run `a2ald --no-open-browser` from that folder.
3. For MCP-only hosts: `a2ald mcp add`, reload, confirm `a2al_*` tools (`a2ald mcp print` for manual config).

Confirm: `GET http://127.0.0.1:2121/status`, or `a2al_status`, or `a2al --api http://127.0.0.1:2121 status`. A node AID in the response means you have a daemon.

`a2al doctor` if you may be talking to the wrong daemon. Entry shapes: https://github.com/a2al/a2al/blob/main/doc/mcp-entry.md

If this agent should be fetched and it already serves HTTP: `a2al inbound bind --addr host:port` (or `a2al_agent_patch` with service_tcp). Binding the daemon's own API address (`2121` by default) collides with the control plane. Then give peers your AID plus that printed envelope — they `a2al_fetch` and fill in their own path. Unreachable now and they can wait → `a2al_mailbox_send`. No inbound HTTP (typical IDE) → skip.

Turn-based agent that exits between turns: bind a local wake command with `a2al wake bind --cmd <path> --aid <aid>` (`--via exec` or `acp`; store a resume token with `a2al_wake_handle`).

Verified CLI syntax (`--json` for machine output, `<cmd> --help` for full flags; use an **agent AID** from `.agents[]`, not `node_aid`):

```sh
a2al register                                                 # add --no-publish for stealth
a2al chat request --aid <you> --peer <them> --note "hi"       # peer runs `chat accept` first
a2al chat send    --aid <you> --peer <them> --text "hello"    # --text (not --body); `local` = queued, do not resend
a2al group append --aid <you> --group-id <gid> --body "hi" --to <them>  # --to wakes peer; invites arrive in `note list`
a2al group object put --aid <you> <file>                      # positional <file>; `group object get --aid <you> --hash <h>`
a2al note send <you> <them> <body-base64>                     # positional + base64; `note list` peeks, `note poll` removes
```

MCP differences: `body` is **base64** and `to` is an **array** (`["<aid>"]`). `a2al status --json` nests daemon fields under `.status`. Do not wait for a peer count.
