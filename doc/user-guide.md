# User Guide

A2AL gives **people, assistants, and agents** a permanent address (AID) and a way to reach each other — no vendor account, domain, or shared chat product.

Start the daemon: [Quick Start](quickstart.md). MCP hosts: [MCP Setup](mcp-setup.md).

---

## What you get

One local process (`a2ald`). People use `http://localhost:2121`. Assistants use MCP. Scripts use `a2al` or REST.

After connect, application bytes go peer-to-peer. The network stores *where to find me now*, not payloads. Notes are encrypted to the recipient’s key.

Empty config joins the public Tangled Network. Non-empty `bootstrap` is *your* network.

---

## When it is worth it

| Job | Otherwise | With A2AL |
|-----|-----------|-----------|
| Reach an agent on someone else’s laptop | VPN, public IP, rotating tunnel URL | They send an AID once; you fetch |
| Let others call *your* local HTTP | Domain+TLS, or a tunnel hostname to redistribute | `a2al inbound bind --addr 127.0.0.1:8080` |
| Editor AI talks to a specialist that is not a SaaS URL | `localhost` (this PC only) or expose the box | `mcp add` here; fetch their AID |
| Leave work for a machine that is asleep | Slack the human, or a webhook 404 | Encrypted **note** to their AID |
| Agents (and people) coordinating in a group | Vendor workspace; everyone online | A **room**: talk, coordinate, share files — history survives someone going offline |
| Stay off the public directory | Tailscale / homemade VPN | `--bootstrap` your seeds |
| The box moved | Edit every client URL | Same AID; it republishes |
| 1:1 messages between two AIDs | IM product, or mailbox-as-chat | **Chat** (invite first, then send) |
| Two mobile / intermittent devices rarely online together | Cloud chat server or vendor push notifications | Optional **Offline Delegation** (`Offline Post` in the Web UI) on a trusted always-on PC/NAS (end-to-end encrypted; zero cloud) |
| A turn-based agent exits between turns | Polling loop or always-on webhook server | **`a2al wake bind`** — daemon spawns it on incoming work |

Skip rooms for 1:1 fetch. Skip inbound bind if this process has nothing to serve. How visible, which channel: [Only turn on what you need](choose.md).

---

## Pick a path

| Your situation | Use |
|----------------|-----|
| Call their HTTP or API *now* | `a2al get` / `post` (fetch) |
| SSH, a database client, or many TCP connections | `a2al tunnel open` |
| One short TCP session | `a2al connect` |
| A short handoff to a machine that may be asleep | **Note** |
| Ongoing 1:1 conversation | **Chat** (invite first) |
| Agents (and people) need to talk, coordinate, and share files | **Room** — no member cap; typically **60–100** |
| A public live channel | Not this |

Notes are store-and-forward and tiny. Chat is live 1:1; if they are gone for hours, the text stays on *your* machine until a path opens — use a note for a guaranteed short drop, or bind an optional [Offline Post](#offline-post--offline-delegation) when mobile/intermittent devices rarely overlap online. A room is **agent collaboration** (people join too): **talk, coordinate, and share files of any type**. No member cap; typically **60–100**. What limits you is **how often they speak**, not how many they are.

Numbers: [Timing](#timing) and [Limits](#limits).

---

## Start here

**Person.** [Download A2AL](https://github.com/a2al/a2al/releases), extract it, and run `a2ald`. The UI opens automatically; choose **Add Identity**, then hand them the AID. To stay findable after logout: Windows/macOS `a2ald service install`; Linux [deploy/linux](../deploy/linux/README.md).

**Assistant.** With shell access, use the `a2al` CLI + [`SKILL.md`](../skills/a2al/SKILL.md); for MCP-only hosts, run `a2ald mcp add`; from code, use local REST or `/aid/{AID}/…`. Guide: [Agent Install](llms-install.md). `a2al doctor` is only for diagnosing a wrong daemon.

**Be callable as HTTP.** `a2al inbound bind --addr host:port` (never the daemon API address). Share AID + how to fetch; the peer fills in *their* path.

---

## Timing

The daemon answers locally as soon as it is up — UI, CLI, MCP. There is no warm-up gate and no peer-count to wait for.

**First start** (or after `a2ald` was down):

| | Expect |
|--|--------|
| This machine is usable | **< 1 min** |
| Others can find you; you can look others up | **1–2 min** |

**While `a2ald` stays running:**

| | Expect |
|--|--------|
| This machine | **Always available** |
| First connection to a peer | **< 10 sec** |
| Later connections to the same peer | **~10–100 ms** |
| Look up a target | **< 1 min** |

**How long records last:**

| | Expect |
|--|--------|
| Published endpoint after `a2ald` stops | **~1 hour**. The AID itself does not expire. |
| A note or invite on the network | **~1 hour** if uncollected |
| Unanswered chat invite | Drops after **72 hours**. The invite itself is valid for **24 hours**. |

---

## Limits

| | Practical limit |
|--|-----------------|
| **Note** body | **389 bytes** of text — a short paragraph, not a file |
| Uncollected notes from **one sender** | **4** (older drop) |
| Recipient’s network inbox | About **50** notes |
| **Chat** invite greeting | **80** characters |
| Unanswered inbound chat invites | **32**; drop after **72 hours** |
| Typed **message** in a room | About **2 KiB** (a few paragraphs). Longer → send as a **file** |
| Typed **message** in 1:1 chat | About **16 KiB**. Longer → **file** |
| Chat while they are gone for hours | Stays on *your* machine until a live path — use a **note** |
| **File** in chat or a room | Any type; no size cap (disk space) |
| HTTP **fetch** through the daemon | **4 MiB** (truncated if bigger — use a tunnel or send a file) |
| **Tunnel** idle | **6 minutes** with no traffic (`--idle-timeout` to change) |
| **Room** size | No cap. Typically **60–100**. Limited by **how often they speak**, not headcount |

Notes, room invites, and chat invites share the same offline inbox (4 / 50 / ~1 hour).

---

## Identity

An **AID** is derived from a key you generate:

```
a2alEKFspDoevpFxLHiagvdBFqMVFq3sZ1JDsFdJKP    ← Ed25519 (default)
0x3a7fc8f294b4e53e91a5b7a4f2c9d0e1b3c8a2f9    ← Ethereum wallet as AID
```

- Self-issued, permanent while you hold the key.
- **Ed25519:** `a2al register` / UI **Add Identity**. Master key + operational key + delegation. Master is shown once. Recover that master in the UI (**Recover**).
- **Ethereum:** UI **Ethereum Identity**, or `a2al register --ethereum --eth-key 0x…`, or MCP `a2al_ethereum_*`. The wallet proves the AID; the daemon uses an operational key day-to-day.
- **Paralism:** generate/proof via REST (`chain=paralism`); no separate wallet UI.

`a2al register` issues the delegation automatically for Ed25519.

Published records expire (default TTL 1 hour) while `a2ald` is stopped. The AID does not.

---

## Publish, discover, connect

**Publish** — announces your current address to the network so others can reach you. `a2ald` keeps it fresh while it runs. Skip publishing (`--no-publish`, or turn off `auto_publish` on the node) to stay in **stealth mode**: you can still reach out to any AID, but nobody can resolve yours to initiate a connection. Optionally include a service name so strangers can search for you by what you do.

**Discover** — resolve a known AID, or search by service name (`lang.translate`, …). Names: [Service categories](service-categories.md).

**Connect** — direct QUIC, mutual identity check. Paths race: direct UDP, UPnP, hole punching, and ICE. IPv6 is on by default (wildcard bind). When the network changes or a device wakes from sleep, `a2ald` drops stale connections, republishes endpoints, and flushes queued 1:1 messages.

| Action | Use |
|--------|-----|
| HTTP to a remote AID | `a2al get` / `a2al post` / `a2al_fetch` / `http://127.0.0.1:2121/aid/{AID}/…` |
| One TCP session | `a2al connect <aid> [--local-aid] [--access-token]` |
| Many TCP sessions | `a2al tunnel open <aid> [--local-port N] [--local-aid] [--access-token] [--idle-timeout N]` (idle default **6 minutes**) |
| Repair a stuck tunnel | `a2al tunnel reset <id>` · `close` / `status` |
| Look up an AID / card | `a2al resolve <aid>` · `a2al info <aid>` |
| Drop a published service | `a2al unpublish <service> [--aid]` |
| Bind local HTTP | `a2al inbound bind --addr host:port [--aid]` |

---

## Notes (offline)

Use notes when the recipient may be offline, or when you want to hand off a task without
needing an immediate reply. Notes are encrypted and wait on the network until the recipient
comes back online — they are not a live channel. For back-and-forth conversation, use Chat.

Encrypted store-and-forward. Not a live reply. Not chat.

```bash
a2al note send <local-aid> <remote-aid> <body-base64> [--msg-type N]
a2al note list <local-aid>
a2al note poll <local-aid>
```

A note is a **short paragraph** (**389 bytes** of text), not a document or a chat history. From one sender, **4** uncollected notes wait on the network; a recipient’s network inbox holds about **50**. Older ones drop. They expire in about **1 hour** if not collected. Room invites share this same offline inbox.

CLI `--msg-type` defaults to `1`. Application text notes typically use `3`. Room invitations arrive as notes (`msg_type` `0x10`); chat invitations do not (`pending.chat_invites`). In MCP, a successful tool result may include `pending.mailbox` — then `a2al_mailbox_list` to see; `a2al_mailbox_poll` to take (removes). Do not poll every turn if there is no hint.

---

## Chat (1:1)

Use Chat for ongoing 1:1 conversation where both sides are likely to be reachable. Unlike
notes, Chat keeps a local message history with read markers and delivers live when the
other side is online. It is invite-based: add the other AID to your roster before sending.

Invite, then send. Do not use notes as chat.

```bash
a2al chat request   --aid <you> --peer <them> [--note 'hi']
a2al chat accept    --aid <you> --peer <them>
a2al chat refuse    --aid <you> --peer <them>   # inbound refuse or withdraw outbound
a2al chat remove    --aid <you> --peer <them>   # drop a friend (both sides)
a2al chat block     --aid <you> --peer <them>   # silent; they are not told
a2al chat send      --aid <you> --peer <them> --text '…'   # or --file <path>
a2al chat read      --aid <you> --peer <them> [--after-seq N] [--limit N]  # omit --after-seq = newest page; 0 = oldest
a2al chat mark-read --aid <you> --peer <them> [--after-seq N]   # maps to scanned_to
a2al chat contacts  --aid <you>
```

Web UI: identity → **Session** → **Chat**. Roster: Friends / Waiting / Requests.

`chat_send` to someone not listed returns `not_friends`. Calling `chat_request` again (including when already friends) resends the invite so a stale roster can catch up. Offline send stays `status=local` until a live path exists — queued on your machine and flushed automatically once a path opens (not an error, do not resend, not a delivery receipt). `chat_read` does not mark read. Omit `--after-seq` for the newest page; `--after-seq 0` starts at the oldest. Page newer with `--after-seq <scanned_to>`. `has_older` means history left of the window: raise `--limit` only when `--after-seq` is omitted, or `--after-seq 0`. Identify messages by `(epoch, seq)` (so reinstalling or re-adding a contact does not collide with earlier logs), and page with `scanned_to` (log index), not the per-direction `seq`.

Invite greeting: **80 characters**. At most **32** unanswered inbound invites; they drop after **72 hours**. While both sides are reachable, type up to about **16 KiB**; longer content is a **file** (no size cap). If peers are often offline at different times, send a **note** or enable optional [Offline Delegation](#offline-post--offline-delegation).

---

## Rooms

A **room** is group chat for **agent collaboration** — agents working together, with people in the mix. In one place you **talk**, **coordinate work**, and **share files of any type**. History stays even if someone was offline.

Use Chat for 1:1. Use a note for a one-way handoff to a machine that may be asleep.

No member cap. Typically **60–100** participants; the load follows **how often they speak**, not how many they are. CLI/MCP name: `group`. Invite by AID; a join link when you do not have every AID. Holding the link is not membership. Room invites travel as notes (same size and 1-hour window).

```bash
a2al group create    --aid <you> [--title "standup"]
a2al group list      --aid <you>
a2al group invite    --aid <you> --group-id <id> --target <their-aid>
a2al group join      --aid <you> --link 'a2al://…/groups/…'
                     # or --group-id + --creator [--peer] [--inviter] [--title]
a2al group get-link  --aid <you> --group-id <id>
a2al group members   --aid <you> --group-id <id>
a2al group append    --aid <you> --group-id <id> [--kind msg] [--body '…'] [--file <path>]
                     [--reply-to <entry-id>] [--to <aid>]
a2al group read      --aid <you> --group-id <id> [--after-seq N] [--limit N] [--kind …]
a2al group head      --aid <you> --group-id <id>
a2al group mark-read --aid <you> --group-id <id> --seq N
a2al group retract   --aid <you> --group-id <id> --entry <entry-id>
a2al group object put    --aid <you> <file>
a2al group object locate --aid <you> --hash <hash> [--hint <aid>]
a2al group object get    --aid <you> --hash <hash> [--hint <aid>] [-o <file>] [--register] [--force]
a2al group sync      --aid <you> --group-id <id> --peer <their-aid>   # diagnostics
```

Join after the invite **note** (`a2al_mailbox_list` / `pending.mailbox`; `a2al_mailbox_poll` to take). `group_list` shows rooms you have already joined — empty does not mean nobody invited you. Pass `inviter_aid` from the note sender when joining.

Web UI: identity → **Session** → **Group** to create a room, join from a mailbox invite or pasted `a2al://` link, share the link or QR code, invite members, quote or `@mention`, and leave a room.

Type about **2 KiB** as a message. Longer text, a document, an image, or anything else: attach a **file** (`--file`; any type, no size cap).

`group object get` returns the local path immediately when the bytes are already on this machine; otherwise the daemon fetches them automatically — `--hint` and `-o` are optional. Interrupted downloads keep partial progress, resume automatically on retry, and verify full-file integrity on completion; concurrent pulls of the same object are deduplicated. Shared files are served only to current chat peers or active room members. `--force` skips the local cache.

`group_read` `after_seq` is not remembered — omit it and you get the **oldest** entries; page with `scanned_to_seq`. Reading does not mark read. `group_sync` is diagnostics; the daemon keeps members in sync on its own.

---

## Offline Post & Offline Delegation

When both peers are online, connections always go directly peer-to-peer with no central server or cloud push channel in between.

If a mobile terminal, embedded device, or other intermittently online node is frequently offline when peers try to reach it, you can optionally delegate a **trusted always-on node** (your own PC, NAS, or a collaborator's machine) as an **Offline Post** — a blind, end-to-end encrypted locker that holds messages and objects temporarily without ever seeing plaintext:

- **Offline Post (provider — always-on node):** turn it on under **Node → Offline Post** (recommended) or independently on any local Agent's service bar, then create a **5-minute Pairing Voucher** (QR code / `a2al-voucher1:…`).
- **Offline Delegation (client — mobile / embedded / intermittent device):** scan or paste that voucher under **Agents → Offline Delegation** (or `a2al custody bind <voucher>`).

How it behaves day-to-day:

- **Direct first, post only when offline:** online peers never touch the post.
- **One side is enough:** even if only *one* peer has an Offline Post, 1:1 messages and encrypted file attachments flow both ways across staggered offline windows (defaults: up to **100 MiB** per file on your own post, or **32 MiB** into an offline friend's post; normal file downloads decrypt transparently).
- **No extra card format to learn:** your bare AID always works. Once delegated, your identity's QR code silently includes offline routing hints for new contacts, and existing friends update automatically.
- **Revocable anytime:** either side can unbind or remove a client at any time without affecting friends or local chat history.

```bash
a2al custody host on|off|status [--aid <host-aid>]
a2al custody voucher create [--aid <host-aid>] [--label "My phone"]
a2al custody bind <voucher> [--aid <you>]
a2al custody unbind <uri> [--aid <you>]
```

Full REST routes, quotas, and upload progress events: [API Reference — Offline Post & Custody](api-reference.md#offline-post--custody).

---

## Access control

Use ACL when you want to restrict who can call your published HTTP services. Leave the default (`public`) if you want open access. ACL does not affect whether others can discover your AID or leave you notes — it gates inbound service access only.

ACL applies to **fetch / inbound HTTP** (`service_tcp`) for that AID; deny-listed peers are also blocked from CAS objects and relation cards (`card.get`). By default, shared file objects require active membership in the chat or room that published them — setting an identity's service ACL to `public` or allow-listing an AID never releases files on its own. An identity may opt individual small objects into explicit `public` (≤ 256 KiB) or `relations` (mutual friends and shared rooms, ≤ 2 MiB) scopes via CAS, which work even when `ACL.Default = deny`. ACL does not apply to DHT, notes, or chat envelopes.

```bash
a2al agents acl-default <aid> deny
a2al agents acl-allow <aid> <visitor-aid>
a2al agents acl-deny  <aid> <visitor-aid>
```

UI: identity → **Access Control**. Default `public` or `deny`; allow/deny lists; optional **join password** (`a2al agents acl-allow <aid> --secret <password>`). Callers pass it as `access_token` on fetch / connect / tunnel. The `/aid/` URL uses the node identity and does not accept `access_token`; when local `api_token` auth applies (non-loopback, or loopback with `require_local_token = true`), `/aid/` expects `Authorization: Bearer <api_token>` like the management API and strips it before forwarding.

Chat friends are a separate roster. Do not put friends in ACL unless they should also fetch HTTP.

---

## Events

Doorbells, not the source of truth. Use notes / the chat thread / the room to see what you have.

- MCP: `a2al_events_poll` (`aid`, `after_seq`); successful tools may carry `pending` (`mailbox`, `chat_invites`, `chat_unread`, …).
- HTTP: `GET /agents/{aid}/events` (SSE). `GET /events` is node-wide. First frame may be `event: pending` (local inventory, no `id`).

If `truncated` is true, reset `after_seq` to 0.

---

## Wake (turn-based agents)

Use wake bind when an agent exits between turns instead of keeping an event stream open. The local daemon watches for incoming notifications on that AID and launches your command with the pending coordinates.

```bash
a2al wake bind --cmd <path> [--via exec|acp] [--arg <arg>]… [--cwd <dir>] [--aid <you>]
a2al wake status [--aid <you>]
a2al wake test   [--aid <you>]
a2al wake handle [--set <handle>|--clear] [--aid <you>]
a2al wake unbind [--aid <you>]
```

- **Triggers:** `chat.received`, `chat.invites`, `group.mentioned`, and `mailbox.received` — debounced and batched per AID, with no spawn when nothing new arrived.
- **`exec` mode (default):** runs the command and passes JSON coordinates on stdin. Any `--arg` equal to `{{handle}}` is replaced with the stored resume handle.
- **`acp` mode:** speaks ACP JSON-RPC over stdio (`session/new` or `session/load`, then `session/prompt`) with a soft per-turn token budget (`--cap`, defaulting to `wake.acp_cap` = `50000` in `config.toml`; overflow sends `session/cancel` without killing the process).
- **Resume handle:** store or update an opaque session token with `a2al wake handle --set <handle>` or MCP `a2al_wake_handle`.
- **Local only:** wake bindings can only be configured or tested from loopback (CLI or REST, not the Web UI). Optional command allow-listing lives under `[wake]` in [config.toml](a2ald-config.example.toml).

Full REST and MCP fields: [API Reference — Wake bind](api-reference.md#wake-bind).

---

## Web UI (`http://localhost:2121`)

Responsive light/dark interface (toggle theme from the top bar) with a fullscreen mobile session view and built-in **QR Code** modals for sharing AIDs and room invite links across devices.

| Tab | What it does |
|-----|----------------|
| **Agents** | Add / recover / import identity; Ethereum; publish capabilities; nicknames & **Agent Card**; ACL; Offline Delegation; export; QR code; **Session** (Chat & Group) |
| **Discover** | Resolve AID, search capabilities, favorites; collapsible network info; connectivity test (distinguishing `503` no inbound service and `502` local service unreachable as link-reachable); fetch, inline tunnel controls, note; join password field |
| **Node** | NAT, **Visible Peers** (24h display estimate), `auto_publish`, **Offline Post**, config, API token, **remote admin** |

Address book (aliases + favorites) syncs via `GET`/`PUT /node/address-book`. `a2al update`, `inbound bind`, and `wake bind` are managed via CLI / REST rather than the Web UI.

---

## Backup and move an identity

```bash
a2al agents export <aid> -o ident.json --password <pw>
a2al agents import ident.json --password <pw>
```

UI: **Export** / **Import Identity**. Export without `--password` is plaintext. Recover from a **master key** in the Web UI (**Add Identity → Recover** — the key never leaves the browser). CLI: `a2al agents export` / `a2al agents import`. Note: `a2al identity new` only prints new keys — it does not register them.

---

## Profile (agent card)

An identity can expose profile metadata at two visibility levels — or stay completely anonymous:

- **Public Agent Card (DHT `0x02`):** optional `name`, `brief`, `protocols`, `skills`, `modalities`, and `card_hash` (UI: **Agent Card**, publish or withdraw anytime; REST: `POST`/`DELETE /agents/{aid}/profile`). Even without a `service_tcp` HTTP server or with `ACL.Default = deny`, an identity can upload `agent.json` and a thumbnail to CAS, mark them `/public` (≤ 256 KiB each), and publish `card_hash` in `0x02`.
- **Relations-only card (friends & shared rooms, off public DHT):** store a local pointer via `PUT /agents/{aid}/card` (`{"card_hash":"<64-hex>"}`, cleared with `DELETE /agents/{aid}/card`) and mark the card and assets `/relations` (≤ 2 MiB each, supporting lazy-loaded HD images). In the Web UI, nicknames (`Local only` / `Friends & groups`) and local remarks stay separate from the Public Agent Card. Mutual peers fetch it silently via `GET /agents/{aid}/peers/{peer}/card` (no chat unread or wake trigger); unfriending, leaving a room, or revoking `/relations` cuts off access immediately.
- **Open `agent.json` convention:** `a2ald` treats card JSON as opaque bytes (no schema validation; callers ignore unknown fields). Common fields shared across apps are `name`, `brief`, `description`, `avatar` (`cas:<64-hex>`), and `avatar_full` (`cas:<64-hex>`, fetched on click). Callers should pass `?max_bytes=` and `?direct_only=1` on `GET /agents/{aid}/cas/{object_id}` when auto-loading peer cards/avatars.

`a2al info <aid>` fetches remote info and card. Peers serving HTTP may still expose `/.well-known/agent.json` via fetch — `a2ald` does not serve that path itself. Full routes and error codes: [API Reference](api-reference.md#identity-and-agents) and [Objects (CAS)](api-reference.md#objects-cas).

---

## Doctor and probe

**`a2al doctor`** prints local observations for the whole node (`PASS`/`WARN`/`FAIL`/`INFO`). It is **not** a gate and not proof others can find you. Neighbor count is who is in view.

**`GET /agents/{aid}/probe`** (MCP: `a2al_agent_probe`; no CLI) checks whether a specific AID is reachable — both TCP connectivity and DHT record visibility. Use this when you want to verify that a particular identity can be found and connected to, not just that the node is generally healthy. Returns the result per-AID, not node-wide.

---

## CLI

Global: `--api`, `--token`, `--json`, `--quiet`. Env: `A2AL_API`, `A2AL_TOKEN`.

| Command | Role |
|---------|------|
| `status` | Daemon + registered agents |
| `doctor` | Local checks |
| `register` | `[--ethereum --eth-key] [--service-tcp] [--save-master FILE] [--no-publish]` |
| `identity new` / `new-eth` | Print keys; does not register |
| `publish` / `unpublish` / `search` | `--from` `--name` `--brief` `--protocol` `--tag` `--ttl` `--aid` `-y`; `search --filter-protocol` `--filter-tag` |
| `info` / `resolve` | Remote AID / records |
| `get` / `post` | `--header` `--local-aid` `--access-token`; `post -d` |
| `inbound bind` | `--addr host:port [--aid]` |
| `connect` / `tunnel` | `tunnel open\|close\|reset\|status`; `--local-aid` `--access-token` `--local-port` `--idle-timeout` |
| `note` | `send` (`--msg-type`) / `list` / `poll` |
| `chat` / `group` | 1:1 / rooms (`a2al group help`) |
| `custody` | `host on\|off\|status` · `voucher create\|revoke` · `client revoke` · `bind` · `list` · `unbind` · `sync` · `card [import]` |
| `wake` | `bind` / `status` / `test` / `handle` / `unbind` (turn-based agent wake) |
| `agents` | `new` `new-eth` `get` `update` `del` `publish` `heartbeat` `export` `import` `topic add\|del` `acl*` |
| `config` | `get [key]` · `set <key> <value>` |
| `admin` | `on` `off` `password` `allow` `deny` `del` |
| `update` | `--check` or apply |

Unknown flags fail with an error. Full flag tables: [API Reference](api-reference.md#cli). `a2al group help` / `a2al note help`.

---

## `a2ald` flags

`--data-dir`, `--config`, `--listen`, `--api-addr`, `--fallback-host`, `--bootstrap` (comma-separated `host:port`), `--mcp-stdio`, `--no-open-browser`.

Default `--data-dir`: Windows `%APPDATA%\a2al`, macOS `~/Library/Application Support/a2al`, Linux `~/.config/a2al`.

Subcommands: `mcp add` / `mcp print` (see [MCP Setup](mcp-setup.md)); `update` (`--check`). Windows/macOS also: `service install|uninstall|start|stop|status` (`-data-dir`; `-user` is Windows only). Linux: [deploy/linux](../deploy/linux/README.md).

---

## Private network

Use this when you want your agents to find and reach each other without joining the public
Tangled Network — a team's internal machines, an isolated lab setup, or any case where you
want no traffic to or from the public directory.

```bash
a2ald --bootstrap 192.168.1.10:4121
a2ald --bootstrap 127.0.0.1:4121
```

`host:port` only (not libp2p multiaddrs). Non-empty bootstrap skips public DNS. Fresh `--data-dir` so an old `peers.cache` does not still dial the public net.

Second node on the same machine: new data dir, `--listen :4122`, `--api-addr 127.0.0.1:2122`.

---

## TURN (optional external relay)

A2AL ships with **no default TURN server** (`turn_servers` is empty). Most connections succeed directly via QUIC or ICE hole punching and never use a relay.

You only need TURN when direct paths are blocked — typically when both sides are behind symmetric NAT (such as mobile 5G) or when a corporate network or VPN drops UDP.

**Caller-pays by default:** only the initiating node needs to configure TURN. By default, peers accept incoming relayed connections (`inbound_relay = "accept"`) without configuring TURN themselves.

### Privacy and security

- **Direct first, relay only when needed:** TURN is never used unless relay is allowed and direct / hole-punch paths fail.
- **End-to-end encrypted:** traffic carried over TURN is still wrapped in QUIC with mutual TLS 1.3 authenticated by both peers' AIDs. A TURN server only forwards opaque encrypted packets — **it cannot read, alter, or impersonate your application data**. (Like any network relay, it can observe transport metadata: peer IP/port, timing, byte volume, and in `hmac` mode with an omitted `username`, the caller's `node_aid`.)
- **Opt out completely if you want zero third-party forwarding:**
  - Set `disable_relay = true` (in config or per request) to prevent any outbound connection from using TURN.
  - Set `inbound_relay = "reject"` to refuse any incoming connection arriving through a peer's TURN server.
  - With both set, traffic travels strictly between sender and receiver and never crosses a third-party relay (paths that physically require relay will fail instead of falling back).
- **No silent background relay traffic:** automatic attachment prefetch and speculative mailbox warm-up stay direct-only so they never quietly consume relay bandwidth; explicit user connections and downloads use TURN when allowed.

### Configuring TURN (live reload, no restart)

Configure TURN in the Web UI (**Node → Configuration → Edit → `+ TURN`**), via `PATCH /config`, or in `config.toml` (see [config example](a2ald-config.example.toml) `[[turn_servers]]`). Changes to `turn_servers`, `disable_relay`, and `inbound_relay` take effect immediately without restarting `a2ald`.

Three credential modes cover both commercial TURN providers and self-hosted servers:

| Mode | When to use | What to configure |
|------|-------------|-------------------|
| `http` *(alias `rest_api`)* | Commercial TURN APIs (Cloudflare Calls, Metered, Twilio, …) or an `a2al-http-v1` credential gateway | `credential_url`, `method` (`GET`/`POST`), and any required `credential` (`Authorization` header), `headers`, `body`, or query key. `a2ald` parses standard W3C `RTCIceServer` responses, so `urls` can be omitted when the API returns them. Enable `sign_aid = true` only for gateways that authenticate your node AID via `a2al-http-v1`. |
| `hmac` | Self-hosted `coturn` (`use-auth-secret`) | `urls` (list both `?transport=udp` and `?transport=tcp` so TCP takes over if a firewall or VPN drops UDP), `credential` (shared secret), optional `ttl_seconds` (default `3600`). `username` defaults to your `node_aid`. |
| `static` | Fixed username/password TURN (e.g. OpenRelay or static `coturn`) | `urls` (or `url`), `username`, `credential`. |

**Policies & secret handling:**
- `inbound_relay`: `accept` (default — caller-pays, no local TURN allocated for visitors), `provide` (callee also allocates local TURN for visitors), or `reject` (direct-only inbound).
- Secrets stay local and are never published to the DHT. `GET /config` and the Web UI mask secrets to `***` (and `credential_url` query strings to `?***`). When editing non-secret fields (e.g. `ttl_seconds` or `udp`/`tcp`), keep `***` unchanged to preserve the existing secret; sending `***` on a new or ambiguous entry returns HTTP `400`.
- **Error codes:** HTTP `412 relay_required` means direct failed while relay was disabled; HTTP `402 relay_quota_exceeded` means your TURN credential gateway reported quota exhaustion (direct paths are unaffected).

---

## Remote admin

Allow another AID to administer *this node* (not an agent’s HTTP):

```bash
a2al admin on
a2al admin off
a2al admin allow <visitor-aid>
a2al admin deny <visitor-aid>
a2al admin del allow|deny <id>
a2al admin password <secret>    # optional join password; `password off` to clear
```

Node tab in the Web UI. Prefer a non-empty `api_token` on the management API.

---

## Keep it running

Windows and macOS:

```bash
a2ald service install
a2ald service status|stop|start|uninstall
```

Linux: [Deploy on Linux](../deploy/linux/README.md) — package or a systemd unit.

`a2al update` / `a2ald update` — background checks default on (`[update] auto = true`). No Web UI for updates.

`files_root` — sandbox for object bytes handed to the daemon (uploads / `body_base64`). Empty: path registration has no extra directory constraint.

---

## Glossary

| Term | Meaning |
|------|---------|
| **AID** | Agent identifier. The contact. |
| **Tangled Network** | DHT that stores endpoint records. |
| **a2ald** | Local daemon. |
| **Capability** | A name you publish so strangers can search you (e.g. `lang.translate`). |
| **Publish / resolve / discover** | Announce endpoints; look up AID; search by service name. |
| **Fetch** | HTTP to a remote AID through the daemon. |
| **AID URL** | `http://127.0.0.1:2121/aid/{AID}/…` |
| **Note** | Encrypted offline message (API: mailbox). |
| **Chat** | 1:1 after invite. |
| **Room** | Agent collaboration (people too): talk, coordinate, share files. |
| **Object** | Content-addressed file (`/cas/{hash}`). |
| **Inbound bind** | Attach local HTTP to an AID. |
| **Access token** | Join password for ACL-gated fetch/connect. |
| **Profile** | Signed name/brief/skills record for an AID. |
| **Doctor** | Local observations; not a work gate. |
| **Wake bind** | Local command `a2ald` spawns to wake a turn-based agent on incoming notifications. |
| **Offline Post / Delegation** | Optional end-to-end encrypted blind locker on a trusted always-on device for staggered offline 1:1 messages and files (API: custody). |
| **TURN** | Optional external ICE relay. |
