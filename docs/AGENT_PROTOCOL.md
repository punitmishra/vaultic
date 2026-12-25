# Vaultic Agent Protocol

This document specifies the wire protocol between `vaultic-agent` (the
daemon) and its clients. The agent holds an unlocked vault key in memory and
exposes that capability to local clients — initially the upcoming `vaultic-gui`
binary, eventually browser extensions and other tools.

> Status: **implemented, protocol v1**. The socket listener and all 13 method
> handlers ship, including the read-write methods (`add_entry` / `edit_entry` /
> `delete_entry`, [issue #23](https://github.com/punitmishra/vaultic/issues/23))
> and the additive `capabilities` handshake. `PROTOCOL_VERSION` remains `1`;
> write support is advertised through `capabilities`, not a version bump.
> Original tracking: [issue #9](https://github.com/punitmishra/vaultic/issues/9).

## Architecture

```
                   ┌─────────────────────┐
                   │ vaultic-agent       │
                   │   (daemon)          │
                   │                     │
                   │ - holds master key  │
                   │ - listens on        │
                   │   $sock             │
                   │ - timed lock        │
                   └─────────┬───────────┘
                             │ Unix socket, length-prefixed JSON
                             │ peer-cred auth (same UID only)
            ┌────────────────┼─────────────────┐
            ▼                ▼                 ▼
    ┌──────────────┐ ┌──────────────┐ ┌──────────────────┐
    │ vaultic-gui  │ │ vaultic CLI  │ │ browser-ext      │
    │ (egui app)   │ │ (future)     │ │ (future)         │
    └──────────────┘ └──────────────┘ └──────────────────┘
```

All clients link the `vaultic` library for KDF and protocol types.

## Transport

- **Unix-domain stream socket** (`SOCK_STREAM`).
- One process can hold multiple concurrent connections; each is independent.
- The socket file lives at:
  - Linux: `$XDG_RUNTIME_DIR/vaultic/agent.sock` (falls back to
    `$XDG_CACHE_HOME/vaultic/agent.sock` if `$XDG_RUNTIME_DIR` is unset)
  - macOS: `~/Library/Caches/vaultic/agent.sock`
  - Windows: not supported in v1 (named pipes are a follow-up).
- The parent directory is created with mode `0700`. The socket itself with
  mode `0600`.

## Framing

Each frame is:

```
[ 4 bytes little-endian length N ][ N bytes UTF-8 JSON body ]
```

- Maximum frame size: **1 MiB** (`MAX_FRAME_BYTES`). Oversize → connection
  closed.
- Body must be valid UTF-8 and valid JSON. Invalid → connection closed.
- A clean read of zero bytes at the start of a new frame means the peer has
  disconnected gracefully. A read that returns zero **mid-frame** is an
  error.

This matches the Chrome native messaging framing on purpose: a future browser
extension can use the same wire format with a different transport.

## Message types

Three top-level frame kinds:

```json
{ "type": "request",  "id": "<uuid>", "method": "...", "params": {...} }
{ "type": "response", "id": "<uuid>", "result": ... }
{ "type": "response", "id": "<uuid>", "error":  { "code": "...", "message": "..." } }
{ "type": "event",    "kind": "...", "data": {...} }
```

Clients SHOULD generate a fresh UUID per request. The daemon echoes the
request's `id` in the matching response, allowing pipelined in-flight
requests on a single connection.

### Methods

| Method | Params | Result | Notes |
|---|---|---|---|
| `ping` | — | `{ "agent_version": "x.y.z", "protocol_version": 1, "capabilities": [str] }` | Liveness + version handshake. No vault state required. `capabilities` is additive (see **Capabilities**). |
| `status` | — | `{ "unlocked": bool, "vault_path": str?, "entry_count": uint?, "expires_at": rfc3339? }` | Current agent state. Always succeeds. |
| `unlock` | `{ "vault_path": str, "derived_key_hex": str (64 chars) }` | `{ "unlocked": true }` | See **Authentication**. |
| `lock` | — | `{ "locked": true }` | Idempotent. |
| `list_summary` | — | `[ EntrySummary ]` | Requires unlocked. Sorted by name (case-insensitive). |
| `get_entry` | `{ "id": uuid }` | full entry incl. password/notes | Requires unlocked. |
| `get_totp` | `{ "id": uuid }` | `{ "code": str, "period_remaining_seconds": uint, "period_total_seconds": uint }` | Requires unlocked. Errors with `not_found` if entry has no `totp_secret`. |
| `search` | `{ "query": str }` | `[ EntrySummary ]` | Requires unlocked. Fuzzy match on name/username/url/tags. |
| `list_filtered` | `{ "filter": SearchFilter }` | `[ EntrySummary ]` | Requires unlocked. Same fuzzy + flag filtering the local CLI does (query, entry_type, tags, folder, favorites_only, needs_rotation, weak_passwords, limit, offset). |
| `add_entry` | `{ "entry": VaultEntry }` | `{ "id": uuid }` (`MutationResult`) | Requires unlocked. Validates the entry (non-empty name, parseable TOTP secret). Errors with `already_exists` if the entry id is already present, `bad_request` on validation failure. |
| `edit_entry` | `{ "entry": VaultEntry }` | `{ "id": uuid }` (`MutationResult`) | Requires unlocked. **Server-authoritative** (see below). Errors with `not_found` if no entry has that id, `bad_request` on validation failure. |
| `delete_entry` | `{ "id": uuid }` | `{ "deleted": true }` | Requires unlocked. Errors with `not_found` if the id is absent. |

Schemas for `EntrySummary`, `MutationResult`, and the various views are defined
in the canonical Rust types in `src/agent/protocol.rs`. Their JSON
representations are pinned by tests (`json_shape_*`) so they cannot drift
silently.

#### Server-authoritative writes (`add_entry` / `edit_entry`)

The wire carries a whole `VaultEntry`, so the daemon — not the client — owns
every server-managed field. On `edit_entry` the daemon loads the stored entry
and **overwrites** `id`, `created_at`, `last_accessed`, `password_strength`,
`password_history`, and `password_changed_at` from storage; only user-editable
fields (name, username, password, url, notes, custom_fields, tags, favorite,
folder, totp_secret, entry_type, rotation_days, shared_with, ssh_key_data,
env_mappings) survive from the incoming entry.

**Password history is managed by the server.** When the password changes (or is
removed), the daemon pushes the OLD password into `password_history` and stamps
`password_changed_at` itself, exactly as the CLI `edit` path does. Clients MUST
NOT attempt to manage history or timestamps: any client-supplied
`password_history` / `password_changed_at` is ignored. This mirrors the CLI so
a vault written through the daemon is byte-identical to one written locally.

### Stable error codes

| Code | Meaning |
|---|---|
| `vault_locked` | The method requires an unlocked vault. |
| `not_found` | The requested entry id (or TOTP secret) doesn't exist. |
| `bad_key` | The derived key did not unwrap the vault metadata. Either wrong password or a corrupt vault. |
| `vault_io` | Filesystem / sled / decryption error reading the vault. |
| `ipc` | Wire-format problem: bad framing, invalid JSON, oversized frame. |
| `not_implemented` | This method or feature is not implemented in this daemon version. |
| `protocol_mismatch` | Client and daemon disagree on protocol version. |
| `already_exists` | A mutation would create an entry whose id already exists (`add_entry`). |
| `bad_request` | The request was well-formed on the wire but failed validation: empty entry name, unparseable TOTP secret, or similar. |

New codes will be **added** rather than repurposed.

## Capabilities (additive)

`ping` returns a `capabilities` array alongside the version fields. It is the
**additive** way clients learn what a daemon can do without a breaking version
bump:

- A write-capable daemon (one that serves `add_entry` / `edit_entry` /
  `delete_entry`) includes `"write"` in `capabilities`.
- An older, read-only daemon predates the field and omits it. Clients MUST
  deserialize a missing `capabilities` as an empty list (the Rust type uses
  `#[serde(default)]`).

Therefore a client detects write support by the **presence of `"write"`**, not
by inspecting `PROTOCOL_VERSION` — which stays `1`. A read-only daemon is one
whose `ping` response lacks `"write"`; such a daemon rejects the write methods
with `not_implemented`. This keeps new clients compatible with old daemons and
vice versa.

### Events (daemon → client, unsolicited)

| Kind | Data | When |
|---|---|---|
| `session_expired` | — | Daemon auto-locked because of inactivity. Clients should refresh `status`. |
| `shutdown` | — | Daemon is shutting down (SIGINT / `vaultic-agent stop`). Clients should disconnect. |

## Authentication

### Why peer-cred, no tokens

The socket lives in a per-user directory with mode 0700; only the same user's
processes can `connect()`. On accept, the daemon checks the peer credentials
(`SO_PEERCRED` on Linux, `getpeereid()` on macOS) and **rejects connections
from any UID other than the daemon's own**. There are no shared secrets,
auth tokens, or session cookies; the kernel is the source of truth.

This is the same model SSH and GPG agents use.

### Why the client does the KDF

The `unlock` method takes `derived_key_hex` (32 bytes hex-encoded), **not** a
password. The client is responsible for:

1. Reading `<vault_path>/kdf_params.json`.
2. Running `vaultic::crypto::KeyDeriver::derive_from_password(password,
   &kdf_params)` to produce a `MasterKey`.
3. Hex-encoding `MasterKey::as_bytes()` and sending it over the wire.
4. Zeroizing both the password and the encoded key in client memory after
   send.

The daemon then:

1. Decodes the hex string into a 32-byte buffer.
2. Calls `MasterKey::from_bytes()` and tries to unwrap vault metadata.
3. Returns `bad_key` on failure or stores the master key on success.
4. Zeroes the hex-encoded buffer immediately.

**Why this split:** the user's actual password never crosses a process
boundary. Only the derived key — sufficient to decrypt the vault, but not
sufficient to attack other vaults a user might have with the same password —
is exchanged. The daemon process is therefore not in the password-exposure
path; its compromise leaks only this vault's key, which it would need to
hold anyway.

(Compare ssh-agent, which holds private keys but never the passphrases that
unlock them. The model here is the same shape.)

### Threat model

In scope:
- Other-UID attackers on the same host: blocked at the kernel by socket
  permissions and peer-cred check.
- Malicious code in other applications running as the same user: out of
  scope. Such code can read process memory, ptrace, etc. — there is no
  meaningful defense within the OS process boundary, so we don't try to
  build one.
- Network attackers: out of scope. The agent is local-only; it does not
  open any TCP/UDP port and does not speak any network protocol.
- Malformed frames / oversized frames: rejected by the framing layer
  with bounded resource use.

Out of scope (deferred to follow-up work):
- Anti-forensics. The agent's process memory is not specially mlock'd; the
  master key may swap to disk under memory pressure. Possible follow-up:
  `mlock(MCL_FUTURE)` and a small dedicated allocator for secret bytes.
- Auditable access logs. The daemon does not log which entries were
  accessed; doing so requires careful thought about where the log lives.

## Lifecycle (v1)

The user starts and stops the daemon explicitly:

```
$ vaultic-agent start    # binds the socket, runs in foreground
$ vaultic-agent stop     # signals running daemon to shut down
$ vaultic-agent status   # prints socket path + version + state
```

Login auto-start via `launchd` / `systemd --user` is available through
`vaultic-agent service install | uninstall | status` (added in v2.3.2, #22).

The daemon auto-locks after **15 minutes** of inactivity (configurable in a
later session — same default as the existing CLI session timeout).

## Compatibility

`PROTOCOL_VERSION = 1` will be carried in `ping` responses. Clients that get
a different version back **must** disconnect and surface
`protocol_mismatch`. Backwards-incompatible changes to message schemas bump
this number; additive changes (new methods, new fields with default values)
do not.

## See also

- `src/agent/protocol.rs` — canonical Rust types and JSON shape tests
- `src/agent/paths.rs` — socket path resolution
- `src/bin/vaultic_agent.rs` — binary entry point
- Issue [#9](https://github.com/punitmishra/vaultic/issues/9) — work
  tracking + multi-session arc
