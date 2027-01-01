# API Reference

REST, MCP, and the Python sidecar. All except embedding Go require `a2ald` (default `http://127.0.0.1:2121`). Go embed: [Go SDK](API.md). MCP hosts: [MCP Setup](mcp-setup.md).

| Path | Use |
|------|-----|
| REST | Any language |
| MCP | Claude, Cursor, Windsurf, … |
| `pip install a2al` | Python `Daemon` + thin `Client` |
| `a2al` CLI | Same daemon; `group` / `chat` call `POST /mcp/call` |

---

## Auth

If `api_token` is set: non-loopback needs `Authorization: Bearer <token>`. Loopback skips the token unless `require_local_token = true`. Empty token = open (intentional). Mutating requests: `Content-Type: application/json`. `GET /agents/{aid}/export` is loopback-only.

JSON bodies on the management API are capped at **1 MiB**. Fetch response bodies are capped at **4 MiB** (`truncated: true` if cut). CAS `POST /agents/{aid}/cas` streams and has no JSON cap.

AID gateway `/aid/…` enforces the **same** Host-header and `api_token` / `require_local_token` auth gate as the management API (when a local `api_token` is required and verified, the daemon strips `Authorization` before forwarding so the local token is never sent to remote AIDs). Unlike the management API, `/aid/…` has no 1 MiB body cap or JSON `Content-Type` rule; remote object/HTTP access uses the **node** identity and that AID’s ACL (no `access_token`).

---

## REST

### Health, config, update

| Method | Path | Notes |
|--------|------|--------|
| `GET` | `/health` | `{"status":"ok"}` |
| `GET` | `/status` | Node AID, publish times, `pending` inventory |
| `GET` `PATCH` | `/config` | GET masks `api_token`, `ice_turn_urls` userinfo, and `turn_servers` secrets (`***` / `?***`). PATCH fields listed below |
| `GET` | `/config/schema` | JSON Schema |
| `GET` | `/update/status` | Current check / last apply |
| `POST` | `/update/apply` | Body ignored. **202** `{message}`; may include `warning` if not a managed service |

`PATCH /config` accepts only: `listen_addr`, `quic_listen_addr`, `bootstrap`, `disable_upnp`, `fallback_host`, `min_observed_peers`, `api_addr`, `api_token`, `key_dir`, `log_format`, `log_level`, `auto_publish`, `turn_servers`, `disable_relay`, `inbound_relay`. Response `{ok, restart_required:[…]}` (`turn_servers`, `disable_relay`, and `inbound_relay` hot-reload with empty `restart_required`). Masked `***` placeholders in `turn_servers` are restored only on an unambiguous existing server match (HTTP 400 otherwise; empty string clears). Other TOML keys: edit `config.toml` and restart.

### Identity and agents

| Method | Path | Notes |
|--------|------|--------|
| `POST` | `/identity/generate` | Ed25519 master + op key + proof. Master shown once |
| `POST` | `/agents/generate` | `{"chain":"ethereum"\|"paralism"}` |
| `POST` | `/agents/ethereum/delegation-message` | See Ethereum body below |
| `POST` | `/agents/ethereum/register` | After wallet `personal_sign` |
| `POST` | `/agents/ethereum/proof` | Local eth private key (automation) |
| `POST` | `/agents/paralism/proof` | Same shape as eth proof, key field `paralism_private_key_hex` |
| `POST` | `/agents` | Register *or* import: `operational_private_key_hex`, `delegation_proof_hex`, optional `service_tcp` |
| `GET` | `/agents` | List (includes `pending`) |
| `GET` | `/agents/{aid}` | One agent |
| `GET` | `/agents/{aid}/export` | Operational credentials (plaintext JSON); loopback only. CLI `--password` encrypts the file |
| `PATCH` | `/agents/{aid}` | `service_tcp` (string or empty to unbind); optional `operational_private_key_hex` |
| `DELETE` | `/agents/{aid}` | Body `{}` |
| `GET` | `/agents/{aid}/probe` | TCP + DHT reachability |
| `POST` | `/agents/{aid}/heartbeat` | Optional; other mutating agent calls already count |
| `POST` | `/agents/{aid}/publish` | Force endpoint publish |
| `POST` | `/agents/{aid}/records` | Custom RecType `0x02`–`0x0f`: `rec_type`, `payload_base64`, `ttl` |
| `POST` `DELETE` | `/agents/{aid}/profile` | Public DHT `0x02` profile; see body below |
| `GET` `PUT` `DELETE` | `/agents/{aid}/card` | Local relation-scoped card pointer `{card_hash, ts}` (never published to DHT `0x02`). PUT `{"card_hash":"<64-hex>"}`; empty `card_hash` or DELETE clears |
| `GET` | `/agents/{aid}/peers/{peer}/card` | Optional `?direct_only=1`. Read-only `a2en card.get` query to a mutual friend or shared-group member → `{peer, card_hash, ts}` (`403 denied`, `402 relay_quota_exceeded`, `412 relay_required`, `502`). Never creates chat logs, unread counts, or wake events |

`POST /identity/generate` → `aid`, `master_private_key_hex`, `operational_private_key_hex`, `delegation_proof_hex`. Recover from a master key in the Web UI (browser signs locally); CLI re-imports via export file or `POST /agents`.

Ethereum (provide **exactly one** of `operational_public_key_hex` or `operational_private_key_seed_hex` on the message call; register needs an op private key or seed):

```http
POST /agents/ethereum/delegation-message
{"agent":"0x…","issued_at":0,"expires_at":0,"scope":0,
 "operational_public_key_hex":"…"}            # or operational_private_key_seed_hex
# → {"message":"<EIP-191 text>"}

POST /agents/ethereum/register
{"agent":"0x…","issued_at":0,"expires_at":0,"eth_signature_hex":"…",
 "service_tcp":"","operational_private_key_hex":"…"}   # or …_seed_hex
# → {"aid","status":"registered"}

POST /agents/ethereum/proof
{"ethereum_private_key_hex":"…","issued_at":0,"expires_at":0}
# op key optional; generated if omitted
```

Profile body (all optional): `name`, `brief`, `protocols`, `skills` (max 3), `modalities`, `card_hash` (SHA-256 of `agent.json`, hex or base64), `meta`. DELETE drops the override.

**Agent card (`agent.json`) convention:** `card_hash` — whether published publicly via `POST /agents/{aid}/profile` (`0x02`) or kept private to friends and shared rooms via `PUT /agents/{aid}/card` — points to an opaque JSON document stored in CAS (mark the card and its assets `/public` or `/relations` accordingly). `a2ald` performs **no schema validation** on card JSON, and consumers should ignore unknown fields. Common interoperable fields: `name`, `brief`, `description`, `avatar` (compact thumbnail, e.g. `cas:<64-hex>`), and `avatar_full` (optional high-resolution image, e.g. `cas:<64-hex>`, lazy-loaded on user action).

### Services and discover

```http
POST /agents/{aid}/services
{"services":["lang.translate"],"name":"…","protocols":["http"],"tags":["legal"],"brief":"…","ttl":3600}

DELETE /agents/{aid}/services/lang.translate
{}

POST /discover
{"services":["lang.translate"],"filter":{"protocols":["mcp"],"tags":["legal"]}}
```

### Resolve, fetch, tunnels

```http
POST /resolve/{aid}
# → {address, endpoints, nat_type, timestamp, seq, ttl, signal?, signals?}
GET  /resolve/{aid}/records?type=0

POST /fetch/{aid}
{"method":"GET","path":"/.well-known/agent.json","local_aid":"…","access_token":"…","headers":{},"body_base64":""}
# → {status, headers, body (base64), truncated}   body cap 4 MiB

POST /connect/{aid}
{"local_aid":"…","access_token":"…","disable_relay":false}
# → {"tunnel":"127.0.0.1:PORT","connected":true,"allowed":true,"is_relayed":false}
# 402 relay_quota_exceeded; 412 relay_required

POST /tunnel/{aid}
{"local_aid":"…","access_token":"…","local_port":18080,"idle_timeout_sec":90,"disable_relay":false}
# → {id, listen, remote_aid, is_relayed}
# same local+remote+port reuses; 402 relay_quota_exceeded; 409 port_in_use; 412 relay_required

GET    /tunnel
GET    /tunnel/{id}
DELETE /tunnel/{id}
POST   /tunnel/{id}/reset
```

`disable_relay: true` skips TURN even if configured. `idle_timeout_sec`: omit/0 = 6 min; `-1` = no idle close.

### Notes (mailbox)

```http
POST /agents/{aid}/mailbox/send
{"recipient":"…","msg_type":1,"body_base64":"…"}

GET /agents/{aid}/mailbox
# → {"messages":[{"message_id","sender","msg_type","body_base64"},…]}
# looking: does not consume, does not heartbeat

POST /agents/{aid}/mailbox/poll
{}
# → same messages[] shape; take-on-read (removes what it returns); heartbeat
```

`msg_type`: CLI default `1`. Application text notes typically `3`. Room invites are `0x10` (daemon-written on `group_invite`). Chat invites never use mailbox. `pending.mailbox` → list to see; poll to take.

### Chat

| Method | Path | Body |
|--------|------|------|
| `POST` | `/agents/{aid}/chat/request` | `{"peer","note?"}` (`peer` accepts a bare AID or contact card URI `a2al://<aid>?…`) |
| `POST` | `/agents/{aid}/chat/accept` | `{"peer"}` |
| `POST` | `/agents/{aid}/chat/refuse` | `{"peer"}` |
| `POST` | `/agents/{aid}/chat/remove` | `{"peer"}` |
| `POST` | `/agents/{aid}/chat/block` | `{"peer"}` |
| `POST` | `/agents/{aid}/chat/send` | `{"peer","text?","name?","stage_blob?":"auto"\|"never"}` plus `path` **or** `object_id` (not both) → `{epoch, seq, status, staged?, blob_upload_task_id?}` |
| `POST` | `/agents/{aid}/chat/mark-read` | `{"peer","scanned_to?"}` |
| `POST` | `/agents/{aid}/chat/prune` | `{"peer","before_idx"}` → `{pruned, base_idx, total, remaining, kept_unsent}` (keeps unsent `local` entries) |
| `GET` | `/agents/{aid}/chat/contacts` | friends / `out_pending` / `in_pending` |
| `GET` | `/agents/{aid}/chat/peers/{peer}` | `?after_seq` `&limit` → `{entries, scanned_to, has_more, has_older, total, read_cursor, unread_count}`. Each entry carries `(epoch, seq)` as message identity (`staged: true` if a `local` message is staged on your own Offline Post; `legacy_conflict` if a pre-epoch peer collided on `epoch=0`; `fetched` lists peers served a file); page with `scanned_to`. Omit `after_seq` → newest page; `after_seq=0` → oldest. `has_more` = newer after `scanned_to`; `has_older` = window starts after idx 1 |

Invite first; send without it → `not_friends`.

### Wake bind

All `/agents/{aid}/wake*` endpoints are **loopback-only** (`403` from non-loopback).

| Method | Path | Body / Notes |
|--------|------|------|
| `GET` `PUT` `DELETE` | `/agents/{aid}/wake` | PUT: `{"cmd","via?","args?","cwd?","session_cwd?","cap?"}`. `via`: `exec` (default; JSON coordinates on stdin, `{{handle}}` substituted in `args`) or `acp` (ACP JSON-RPC over stdio). |
| `POST` | `/agents/{aid}/wake/test` | `{}` — fires the binding immediately |
| `GET` `PUT` `DELETE` | `/agents/{aid}/wake/handle` | PUT: `{"handle"}` — opaque resume token |

Triggers: `chat.received`, `chat.invites`, `group.mentioned`, `mailbox.received` (debounced and batched per AID). `cap`: soft ACP per-turn token budget (defaults to `wake.acp_cap` = `50000` in `config.toml`) — sends `session/cancel` on overflow and waits for the agent to finish its turn. `GET /agents/{aid}/wake` (`wake status`) returns `last.pid`, `last.session_id`, `last.step`, `last.error`, and ACP `last.cost`.

### Rooms

Read-only REST (looking does not count as heartbeat):

| Method | Path | Response / Notes |
|--------|------|-----------------|
| `GET` | `/agents/{aid}/groups` | `{groups:[…]}` — local replicas only |
| `GET` | `/agents/{aid}/groups/{group_id}` | Head / counters |
| `GET` | `/agents/{aid}/groups/{group_id}/entries` | `?after_seq` `&limit` (default and max 50). No kind/author filters on this path |

Write REST (counts as heartbeat):

| Method | Path | Body / Notes |
|--------|------|--------------|
| `POST` | `/agents/{aid}/groups/{group_id}/append` | `{"text"}` **or** `{"object_id","name?"}` (mutually exclusive) → `{entry_id, seq}` |
| `POST` | `/agents/{aid}/groups/{group_id}/leave` | `{}` → `{ok:true}` (creator cannot leave → `409`) |

Other room operations (`create`, `invite`, `join`, `retract`, `members`, `mark_read`, `sync`, filters): MCP `group_*` or `POST /mcp/call` (CLI `a2al group`).

### Objects (CAS)

```http
POST /agents/{aid}/cas?name=file.bin
Content-Type: application/octet-stream
<bytes>
# writes into files_root (or {dataDir}/files); → {object_id, size, name, url}

GET|HEAD /agents/{aid}/cas/{object_id}?hint=<aid>&force=1&max_bytes=<N>&direct_only=1
GET|HEAD /aid/{holder}/cas/{object_id}

PUT    /agents/{aid}/cas/{object_id}/public      # {} → {object_id, public:true, size, url}; cap 256 KiB (413/404/410)
DELETE /agents/{aid}/cas/{object_id}/public      # {} → {object_id, public:false}
PUT    /agents/{aid}/cas/{object_id}/relations   # {} → {object_id, relations:true, size, url}; cap 2 MiB (413/404/410)
DELETE /agents/{aid}/cas/{object_id}/relations   # {} → {object_id, relations:false}
POST   /agents/{aid}/cas/{object_id}/stage       # {"custodian_uri?","to?","ttl_sec?"} → {task_id, status, active_count, cas_ref}
POST   /agents/{aid}/cas/{object_id}/sources     # EncryptedCASRef (or {"cas_ref":…}) → {ok, object_id, sources_count}
```

Remote object authorization is evaluated per object, independently of `service_tcp` `ACL.Default` (identity-level `public`/`allow` ACL never releases unmarked files; `ACL.Deny` and join-password IP lock still block):

- **Chat / room (default):** served only to peers who currently belong to the chat or room that published the object.
- **Public (`/public`, ≤ 256 KiB):** explicit single-object opt-in (e.g. `0x02` `card_hash` `agent.json` and thumbnail); readable by any non-denied peer even when `ACL.Default=deny`.
- **Relations (`/relations`, ≤ 2 MiB):** readable only by current mutual chat friends or active shared-group members (e.g. relation cards and lazy-loaded `avatar_full`); revoked immediately on `chat_remove`, group leave/revoke, or `DELETE /relations`.

Scope `PUT` requires `Content-Type: application/json` and returns `404` if the object is not mapped locally, `410` if the backing file size changed, or `413` (`{error, max_bytes, size}`) if it exceeds the scope cap.

Identity GET (`GET /agents/{aid}/cas/{object_id}`, API token) supports optional guardrails: `?max_bytes=<N>` caps bytes across local cache, partial `.part`, response headers, and stream (`413 max_bytes_exceeded`); `?direct_only=1` uses direct connections only and never falls back to TURN (`412 relay_required`). When direct download fails (or returns `403` while an encrypted blob ref is known), identity GET transparently falls back to Phase 2 resumable chunked AEAD decryption from the referenced Offline Post (`?max_bytes=` pre-checks plaintext size → `413`; Phase 2 unavailability returns `502`, never `403`). Other error codes: `403 forbidden`, `404 object not found`, `402 relay_quota_exceeded`, `502` (unreachable/other remote failure). CAS reads support RFC 9110 single-byte `Range` requests (`Accept-Ranges: bytes`, `ETag`, `206 Partial Content`, `416 Range Not Satisfiable`). Interrupted remote pulls keep partial `.part` progress, resume automatically on retry, verify full-file SHA-256 on completion, and deduplicate concurrent pulls of the same object. Prefer identity get `GET /agents/{aid}/cas/{object_id}` over `GET /aid/{holder}/cas/{object_id}`. Writes are local-only (API token); `group_object_put` with `path` hashes in place without copying when the file is visible to `a2ald`.

### Offline Post & Custody

Offline Post hosting (provider) is disabled by default and managed strictly over REST/CLI/WebUI (not MCP). Both the Node AID (`/node/custody*`) and any registered local Agent AID (`/agents/{aid}/custody/host*`) can host independently with symmetric endpoints; `GET` endpoints are read-only and do not record heartbeats. Node hosting still respects `auto_publish`; enabled Agent hosts auto-publish independently.

| Method | Path | Body / Notes |
|--------|------|--------------|
| `GET` | `/node/custody` · `/agents/{aid}/custody/host` | `{host_aid, custodian_uri, config, clients, vouchers}` (unused vouchers include `voucher` during their 5-min TTL) |
| `PATCH` | `/node/custody` · `/agents/{aid}/custody/host` | Partial `HostConfig`: `enabled`, `default_max_msgs` (500), `default_max_bytes` (64 MiB), `default_max_ttl_sec` (7d), `default_policy` (`bearer_or_pow`\|`bearer_only`\|`owner_only`), `pow_bits` (12), `default_max_blob_bytes` (512 MiB), `default_max_blob_size` (100 MiB), `default_blob_ttl_sec` (7d), `default_max_inbound_blob_bytes` (128 MiB), `default_max_inbound_blob_size` (32 MiB), `default_max_inbound_per_sender_bytes` (64 MiB); `0` disables a blob tier |
| `POST` | `/node/custody/vouchers` · `/agents/{aid}/custody/host/vouchers` | `{"label?","max_msgs?","max_bytes?","max_ttl_sec?","policy?","expires_sec?"}` (default 300s) → `{voucher, host_aid, custodian_uri, record}` |
| `DELETE` | `…/vouchers/{token}` · `…/clients/{owner_aid}` | Revoke voucher, or revoke client and wipe stored envelopes & blobs |
| `GET` | `/agents/{aid}/custody` | Read-only (no heartbeat) → `{aid, route_seq, routes, peer_routes, card_uri}` (`card_uri` is bare AID when unbound, `a2al://<aid>?ek=…&via=…` when bound) |
| `POST` | `/agents/{aid}/custody/bind` · `/unbind` | REST/CLI/WebUI only: `{"voucher":"a2al-voucher1:…"}` · `{"uri":"a2al://…"}` |
| `POST` | `/agents/{aid}/custody/sync` | `{"check_offline_peers?":false}` → `{aid, fetched, fetched_own, picked_peers, acked_staged}` |
| `POST` | `/agents/{aid}/custody/card/import` | `{"card":"a2al://<aid>?…"}` → `{ok, peer, has_enc_pub, routes_count}` |
| `GET` | `/agents/{aid}/custody/uploads` | Read-only (no heartbeat) → `{aid, active_count, uploads:[…]}` |
| `DELETE` | `/agents/{aid}/custody/uploads/{task_id}?delete_remote=1` | Cancel resumable blob upload (and optionally delete remote blob on own box); requires `Content-Type: application/json` |

### ACL (agent HTTP / objects)

```http
GET   /agents/{aid}/acl
PATCH /agents/{aid}/acl          {"default":"public"|"deny"}
POST  /agents/{aid}/acl/allow    {"aid":"…"}  or  {"secret":"…"}
POST  /agents/{aid}/acl/deny     {"aid":"…"}
DELETE /agents/{aid}/acl/allow/{id}
DELETE /agents/{aid}/acl/deny/{id}
```

Gates inbound `service_tcp` HTTP; `ACL.Deny` also blocks CAS objects and `card.get`. Does not gate notes, DHT, or chat.

### Events

- HTTP: `GET /agents/{aid}/events` (SSE). Replay: `?last_event_id=N` or `Last-Event-ID`. Omit the cursor for live only. `after_seq` on this URL is `400`. Filter: `?types=chat.unread,mailbox.received` (comma). `GET /events` is node-wide.
- Poll: MCP `a2al_events_poll` (`after_seq`, not `last_event_id`) or `POST /mcp/call`.

On subscribe, `event: pending` may appear **without** `id`: local counts such as `{"<aid>":{"mailbox":1,"chat_invites":0,"chat_unread":2}}`. Log events: `mailbox.received`, `group.unread`, `group.mentioned`, `group.appended` (own write), `chat.invites` (`count` + `peers`), `chat.unread`, `chat.received` (`{peer, epoch, seq}`), `chat.status` (`{peer, epoch, seq, status}` when a single-sided `staged` message is picked up), and `custody.upload` (`{task_id, object_id, status, uploaded_bytes, total_bytes, active_count, error?}` — throttled ≥ 512 KiB / ≥ 1s; not a wake trigger; on fast LAN uploads `done` may arrive before `POST /chat/send` finishes its offline direct-dial fallback). Events are doorbells; mailbox / chat log / room log are source of truth.

### Node: remote admin, address book, AID gateway

| Method | Path | Notes |
|--------|------|--------|
| `GET` `PATCH` | `/node/remote-admin` | PATCH `{"enabled":true}` |
| `POST` | `/node/remote-admin/allow` / `deny` | `{"aid"}` or allow `{"secret"}` |
| `DELETE` | `/node/remote-admin/allow/{id}` / `deny/{id}` | |
| `GET` `PUT` | `/node/address-book` | `{aliases:{aid:label}, favorites:[{id,aid,skill,protocols,addedAt}]}` |
| `GET` | `/aid/{AID}/{path}` | Forwards any HTTP method except CONNECT. Same Host/`api_token` auth gate as management API (strips local Bearer token before forwarding); no 1 MiB cap. Uses the **node** identity; **no** `access_token`. ACL-gated peers: `POST /fetch` |
| `GET` | `/debug/identity` `/debug/routing` `/debug/store` `/debug/stats` `/debug/host` | DHT / NAT / bind |
| `POST` | `/mcp/call` | `{"tool":"group_create","args":{…}}` → tool JSON; tool errors **422** |
| | `/mcp/` | Streamable HTTP MCP |

`POST /demo/start|stop` and `GET /sessions/{port}` are the built-in demo helper, not general apps.

---

## MCP tools

HTTP: `http://127.0.0.1:2121/mcp/`. Stdio: `a2ald --mcp-stdio` proxies a running daemon; if none is running, that process is the node (no REST/UI).

Successful results may include `pending`. Room invites → mailbox; chat invites → `chat_invites`. No MCP for ACL, remote admin, address book, profile, card, or custody host/bind/unbind.

Required fields in **bold**. `aid` on every `chat_*` / `group_*` is the **local** identity.

### `a2al_*`

| Tool | Arguments |
|------|-----------|
| `a2al_identity_generate` | (none) — save master key |
| `a2al_agents_list` / `a2al_status` / `a2al_tunnel_list` | (none) |
| `a2al_agents_generate_ethereum` | (none) |
| `a2al_ethereum_delegation_message` | **agent**, **issued_at**, **expires_at**, `scope?`; exactly one of `operational_public_key_hex` / `operational_private_key_seed_hex` |
| `a2al_ethereum_register` | **agent**, timestamps, **eth_signature_hex**, `service_tcp?`, op private key **or** seed |
| `a2al_ethereum_proof` | **ethereum_private_key_hex**, timestamps, `scope?`, op key optional |
| `a2al_agent_register` | **operational_private_key_hex**, **delegation_proof_hex**, `service_tcp?` |
| `a2al_agent_get` / `_probe` / `_publish` / `_heartbeat` / `_delete` | **aid** |
| `a2al_agent_patch` | **aid**, `service_tcp`, `operational_private_key_hex?` |
| `a2al_agent_publish_record` | **aid**, **rec_type**, **payload_base64**, `ttl?` |
| `a2al_resolve` | **aid** → `{address, endpoints, nat_type, timestamp, seq, ttl, signal?, signals?}` |
| `a2al_resolve_records` | **aid**, `type` (0 = all) |
| `a2al_discover` | **services[]**, `filter.protocols?`, `filter.tags?` |
| `a2al_service_register` | **aid**, **services[]**, `name`, `protocols[]`, `tags[]`, `brief`, `meta`, `ttl` |
| `a2al_service_unregister` | **aid**, **service** |
| `a2al_fetch` | **remote_aid**, **path**, `method?`, `headers?`, `body_base64?`, `local_aid?`, `access_token?` |
| `a2al_connect` | **remote_aid**, `local_aid?`, `access_token?` (no `disable_relay` on this tool) |
| `a2al_tunnel_open` | **remote_aid**, `local_aid?`, `access_token?`, `local_port?`, `idle_timeout_sec?` |
| `a2al_tunnel_close` | **tunnel_id** |
| `a2al_mailbox_send` | **aid**, **recipient**, **msg_type**, **body_base64** |
| `a2al_mailbox_list` | **aid** — look; does not consume |
| `a2al_mailbox_poll` | **aid** — take; removes |
| `a2al_events_poll` | **aid**, `after_seq` (0 = start of buffer) |
| `a2al_wake_handle` | **aid**, `handle?` (set), `clear?` (boolean; omit both to read) |

`a2al_events_poll` → `{events, last_seq, oldest_seq, truncated}`. Next call: `after_seq = last_seq`. If `truncated`, reset to 0.

### `chat_*`

| Tool | Other args |
|------|------------|
| `chat_request` | **peer** (bare AID or `a2al://<aid>?…` card URI), `note?` |
| `chat_accept` / `chat_refuse` / `chat_remove` / `chat_block` | **peer** |
| `chat_send` | **peer**, `text?`, `name?`, `stage_blob?` (`auto`\|`never`), `path` **or** `object_id` → `{epoch, seq, status, staged?, blob_upload_task_id?}` |
| `chat_read` | **peer**, `after_seq?`, `limit?` (default 50) → page with `scanned_to`. Entries carry `(epoch, seq)` as message identity; cursor is `scanned_to`, not entry `seq`. Omit `after_seq` → newest page; `after_seq=0` → oldest. `has_more` = newer; `has_older` = older left of the window |
| `chat_mark_read` | **peer**, `scanned_to` (0 / omit = all currently in the log) |
| `chat_contacts` | (aid only) |

### `group_*`

| Tool | Other args |
|------|------------|
| `group_create` | `title?` → `{group_id, link}` |
| `group_list` | local replicas only (includes `read_cursor` and `unread_count`) |
| `group_invite` | **group_id**, **target_aid** |
| `group_join` | **link** *or* (`group_id` + `creator_aid`); `peer_aid?`, `inviter_aid?`, `member_hints[]?`, `title?` |
| `group_get_link` / `group_head` / `group_members` | **group_id** |
| `group_append` | **group_id**, `kind?` (default `msg`), `body?` (base64, ≤2 KiB decoded), `ref?`, `reply_to?`, `to[]?` |
| `group_read` | **group_id**, `after_seq?`, `limit?` (default 50), `kind` / `author` / `since_ts` / `until_ts` / `to` / `reply_to`. Page with **`scanned_to_seq`**. Omit `after_seq` → oldest entries |
| `group_mark_read` | **group_id**, **seq** (0 = nothing read) |
| `group_retract` | **group_id**, **entry_id** |
| `group_object_put` | `path` **or** `body_base64` (+ `name?`; needs `files_root`) |
| `group_object_locate` | **object_id**, `hint_aid?` — status only, no download |
| `group_object_get` | **object_id**, `dest?`, `hint_aid?`, `register?`, `force?`, `access_token?` |
| `group_sync` | **group_id**, **peer_aid** — diagnostics |

### `custody_*`

Read and sync helpers only (host config, vouchers, and bind/unbind stay on REST/CLI/WebUI):

| Tool | Arguments |
|------|-----------|
| `custody_list` | **aid** → bound routes, `peer_routes`, and shareable `card_uri` |
| `custody_sync` | **aid**, `check_offline_peers?` (set `true` to also pick up from offline peers' posts) |
| `custody_card_import` | **aid**, **card** (`a2al://<aid>?ek=…&via=…`) |

---

## Python

```bash
pip install a2al
```

```python
from a2al import Daemon, Client

with Daemon() as d:
    c = Client(d.api_base, token=d.api_token)
    c.health()
    c.resolve(remote_aid)
    r = c.fetch(remote_aid, method="GET", path="/.well-known/agent.json")
    t = c.tunnel_open(remote_aid)
    c.tunnel_close(t["id"])
```

`Daemon(a2ald_exe=…, extra_args=["--bootstrap", "127.0.0.1:4121"])`. Env: `A2ALD_PATH`, `A2AL_API_TOKEN`. Sidecar uses a temp data dir and a free API port.

| Method | REST |
|--------|------|
| `health` / `config_get` | `/health`, `/config` |
| `identity_generate` / `agent_register` / `agent_publish` / `agents_list` | identity + agents |
| `resolve` / `connect` / `fetch` | resolve, connect, fetch |
| `tunnel_open` / `tunnel_close` / `tunnel_list` / `tunnel_status` | tunnels |

`Client.fetch` / `connect` / `tunnel_open` do not take `access_token`. No `tunnel_reset`. Everything else: HTTP to `d.api_base` or `a2al` CLI.

---

## CLI

Global: `--api`, `--token`, `--json`, `--quiet`. Env `A2AL_API`, `A2AL_TOKEN`. `chat` / `group` call `POST /mcp/call`. `a2al group help` / `a2al note help`.

| Command | Flags / args |
|---------|----------------|
| `status` `doctor` `version` | |
| `register` | `[--ethereum --eth-key 0x…] [--service-tcp host:port] [--save-master FILE] [--no-publish]` |
| `identity new` / `new-eth` | Raw keys (JSON); does not register |
| `publish` | `<service> [--from URL] [--name] [--brief] [--url] [--aid] [--ttl] [--protocol] [--tag] [-y]` |
| `unpublish` | `<service> [--aid]` |
| `search` | `<service>… [--filter-protocol] [--filter-tag]` |
| `info` `resolve` | `<aid>` |
| `get` | `<aid> <path> [--header K:V] [--local-aid] [--access-token]` |
| `post` | `<aid> <path> [-d JSON] [--header] [--local-aid] [--access-token]` |
| `inbound bind` | `--addr host:port [--aid]` — never the daemon `api_addr` |
| `connect` | `<aid> [--local-aid] [--access-token]` |
| `tunnel` | (list) · `open <aid> [--local-aid] [--local-port N] [--idle-timeout N] [--access-token]` · `close` / `reset` / `status <id>` |
| `note send` | `<local> <remote> <body-base64> [--msg-type N]` (default type `1`) |
| `note list` | `<local>` — look |
| `note poll` | `<local>` — take |
| `chat` / `group` | Same flags as [User Guide](user-guide.md#chat-11) / [rooms](user-guide.md#rooms) |
| `custody` | `host on\|off\|status [--aid]` · `voucher create [--aid --label --max-msgs --max-mb --ttl-days --policy]` · `voucher revoke <token> [--aid]` · `client revoke <owner-aid> [--aid]` · `bind <voucher> [--aid]` · `list [--aid]` · `unbind <uri> [--aid]` · `sync [--aid] [--offline-peers]` · `card [--aid]` · `card import <card-uri> [--aid]` |
| `wake` | `bind --cmd <path> [--via exec\|acp] [--cwd] [--session-cwd] [--cap N] [--arg]… [--aid]` · `status` · `test` · `handle [--set\|--clear]` · `unbind` |
| `agents` | `new` `new-eth` `get` `update --service-tcp` `del` `publish` `heartbeat` `export [-o] [--password]` `import [--password]` `topic add <aid> <svc>… [--name --brief --url --ttl --protocol --tag]` `topic del` `acl` `acl-default` `acl-allow` (`--secret`) `acl-deny` `acl-del` |
| `config` | `get [key]` · `set <key> <value>` (PATCH-able keys only) |
| `admin` | `on` `off` `password <secret>\|off` `allow` `deny` `del allow\|deny <id>` |
| `update` | `[--check]` `[--confirm]` |

### `a2ald`

`--data-dir` `--config` `--listen` `--api-addr` `--fallback-host` `--bootstrap` (comma `host:port`) `--mcp-stdio` `--no-open-browser`

Default data dir: `os.UserConfigDir()/a2al` — Windows `%APPDATA%\a2al`, macOS `~/Library/Application Support/a2al`, Linux `~/.config/a2al`.

`service install|uninstall|start|stop|status` — Windows and macOS (`-data-dir`; `-user` is Windows only: Task Scheduler, stops at logout). Linux: [deploy/linux](../deploy/linux/README.md).

`mcp add [--client auto\|name] [--config PATH] [--transport http\|stdio] [--dry-run] [--npx] [--name a2al] [--data-dir]`

`mcp print [--transport http\|stdio] [--format json\|toml] [--bare] [--npx]`

`update [--check]`
