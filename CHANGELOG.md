# Changelog

All notable changes to Vaultic are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.4.0] - 2026-12-25

The A-grade program. The theme is the write path (agent + GUI now mutate
vaults), a real FIDO2 unlock method, a real config system, and — above all —
documentation reconciled to the code. Nothing here claims more than the code
delivers; FIDO2 hardware in particular is honestly labelled as CI-verified
only against a software authenticator (see below).

### Added

- **Agent write methods** ([#23](https://github.com/punitmishra/vaultic/issues/23))
  — `vaultic-agent` now serves `add_entry`, `edit_entry`, and `delete_entry`
  over the Unix-socket protocol, taking it from read-only to read-write. Edits
  are **server-authoritative**: the daemon overwrites every server-managed
  field (`id`, `created_at`, `last_accessed`, `password_strength`,
  `password_history`, `password_changed_at`) from the stored entry and archives
  the old password into history itself, so a client cannot forge or skip
  history. Two new stable error codes (`already_exists`, `bad_request`) and a
  `MutationResult { id }` reply shape accompany the methods.
- **Protocol capabilities handshake** — `ping` now returns a `capabilities`
  array. A write-capable daemon advertises `"write"`; an older read-only daemon
  omits it. Clients detect write support by the presence of `"write"`, **not**
  by a version bump — `PROTOCOL_VERSION` stays `1` (the change is additive).
- **GUI create / edit / delete** ([#97](https://github.com/punitmishra/vaultic/pull/97))
  — `vaultic-gui` gained add/edit/delete worker commands and egui forms, so the
  desktop app is now read-write rather than read-only.
- **FIDO2 real unlock method** ([#25](https://github.com/punitmishra/vaultic/issues/25))
  — a real CTAP2 `hmac-secret` authenticator plus an always-compiled software
  authenticator. The register → unlock round trip derives a domain-separated
  KEK from the `hmac-secret` output and wraps the `VaultKey` with it. Wired into
  the CLI as `vaultic unlock-method add yubikey` (alias `fido2`) and
  `vaultic unlock --fido2`, both requiring a `--features fido2` build. A
  **mandatory sole-method lockout guard** refuses to add a hardware key as the
  only unlock method unless `--force` is given, so losing the key cannot
  permanently brick the vault. The whole register/unlock scheme is CI-verified
  against the **software** authenticator; a physical YubiKey is exercised only
  by an **`#[ignore]`d hardware suite** (`cargo test --features fido2 --test
  fido2_hardware -- --ignored`). Hardware remains **not** CI-verified.
- **Config system** ([#100](https://github.com/punitmishra/vaultic/pull/100))
  — a real `config` module with a `config get | set | list | unset | path` CLI
  over a fixed key set (`ollama.url`, `ollama.model`, `clipboard.clear_secs`,
  `kdf.profile`, `theme`, `vault.path`). Values are honored everywhere with
  strict **CLI > environment > file > built-in default** precedence. A
  `clipboard.clear_secs` of `0` means *never* auto-clear. `kdf.profile`
  (`standard` / `high_security`) feeds `vaultic init`; the `--high-security`
  flag still wins over config.
- **`vaultic share create | receive | open`** ([#98](https://github.com/punitmishra/vaultic/pull/98))
  — the `share` command is now a subcommand group. `create` builds an
  authenticated share (sender signature + recipient authorization + optional
  expiry) and either prints a link or writes a self-contained artifact;
  `receive` (alias `open`) verifies sender signature, recipient authorization,
  and expiry before importing, and reads at most 512 KiB of artifact (bounded
  decode) to prevent an over-size file from exhausting memory. Round-trip and
  forgery tests cover the path.

### Changed

- **`cli/mod.rs` decomposed** ([#96](https://github.com/punitmishra/vaultic/pull/96))
  — the former CLI monolith is now `cli/args.rs` (clap types), `cli/ui.rs`
  (output/prompt helpers), and `cli/handlers/*.rs` (one module per command
  group). `main.rs` is a thin shim.
- **High-security `init` KDF hardened** — the `--high-security` profile now uses
  Argon2id **256 MiB / t=4 / p=8** (standard stays 64 MiB / t=3 / p=4).
- **Session secret mixed with the OS keychain** — the CLI session key is now
  mixed with a keychain-held secret where available, reducing the at-rest
  recomputability called out in #46/#77.

### Security

- **AEAD / at-rest tamper tests** and a **real-KDF integration** test plus an
  end-to-end CLI golden-master test (`tests/at_rest_tamper.rs`,
  `tests/cli_e2e.rs`) guard the encryption and vault-format paths.
- **AI endpoint safety** ([#47](https://github.com/punitmishra/vaultic/issues/47))
  — non-loopback plain-HTTP AI endpoints remain refused; `config`-set endpoints
  go through the same guard (`tests/config_endpoint_safety.rs`).
- **Dependency trim + audit bumps** — unused dependencies removed, `serde_json`
  and `sequoia-openpgp` bumped for their advisories; the gating `cargo audit`
  stays green.

### Known limitations (honest)

- **FIDO2 hardware is not CI-verified** — only the software authenticator is.
  Run the ignored hardware suite with a physical YubiKey to verify a device.
- **`unlock-method remove` is still a stub** — it prints a to-be-implemented
  message and changes nothing, so a FIDO2 key cannot yet be removed or made the
  sole method via the CLI.
- **`--one-time` / `--expires` are not enforced on offline share artifacts** —
  exported files and links can be received more than once; one-time is honored
  only for agent-mediated retrieval.

## [2.3.3] - 2026-11-29

### Security

- **`sequoia-openpgp` 2.3.0 → 2.5.0**
  ([#82](https://github.com/punitmishra/vaultic/pull/82)) — clears seven
  OpenPGP advisories (RUSTSEC-2026-0609/0610/0611/0612/0613/0614/0615:
  ASCII-armor parsing, acceptance of degenerate / low-order keys, s2k
  parameter limits, UID display). Affects the optional `gpg` feature.

### Internal

- Waived the `curve25519-dalek` AVX-512 scalar-multiplication advisory
  (RUSTSEC-2026-0620) — the AVX-512/IFMA backend is not compiled on the
  stable default-target build (serial backend); no upstream fix yet. Keeps
  the gating `cargo audit` green.

## [2.3.2] - 2026-11-22

### Added

- **`vaultic-agent service install | uninstall | status`**
  ([#22](https://github.com/punitmishra/vaultic/pull/79)) — set the agent to
  start at login via a per-user launchd LaunchAgent (macOS) or systemd
  `--user` unit (Linux), with no hand-written service files or root.

### Security

- **AI analysis refuses non-loopback plain-HTTP endpoints**
  ([#47](https://github.com/punitmishra/vaultic/pull/76)) — pointing Ollama /
  llama.cpp at a remote host over `http://` would send entry metadata in
  cleartext. Loopback and `https://` are unaffected; override with
  `VAULTIC_ALLOW_INSECURE_AI=1`.
- **Session-file at-rest limitation documented in code**
  ([#46](https://github.com/punitmishra/vaultic/pull/78)) — the machine-derived
  session key is recomputable from local data; the real protection is the
  15-min expiry. A `SECURITY` comment now says so, with the keychain /
  daemon-held follow-up tracked in #77.

### Fixed

- **Dependency audit back to green + gating**
  ([#75](https://github.com/punitmishra/vaultic/pull/75)) — upgraded
  `rustls-webpki` 0.103.17 and `webpki-root-certs` 1.0.12 (cert-trust
  advisories RUSTSEC-2026-0382/0383); waived the unreachable QUIC/`url`
  advisories with rationale.

## [2.3.1] - 2026-11-12

### Fixed

- **`vaultic init` now creates a v2 (multi-method) vault**
  ([#68](https://github.com/punitmishra/vaultic/pull/68)). A brand-new
  vault is ready for recovery keys, YubiKey, and GPG unlock immediately —
  `recovery generate` / `unlock-method` no longer fail with "This vault
  uses the v1 format. Run 'vaultic migrate' first." right after `init`.
  Existing v1 vaults and `migrate` are unchanged.
- **`vaultic migrate --password` runs non-interactively**
  ([#69](https://github.com/punitmishra/vaultic/pull/69)). Supplying a
  password (or `VAULTIC_PASSWORD`) now also skips the confirmation prompt,
  so migration is scriptable instead of failing with "not a terminal".
- **Homebrew formula publishes correctly**
  ([#66](https://github.com/punitmishra/vaultic/pull/66)). The release
  workflow's formula update no longer fails against protected `main` (it
  opens a PR) and is idempotent, so `brew install vaultic` gets the current
  version with valid checksums.

### Internal

- De-flaked the EFF passphrase test, which could fail ~0.3% of runs when a
  hyphenated wordlist entry (`drop-down`, `t-shirt`, …) was drawn; added
  `generate_passphrase_words` ([#70](https://github.com/punitmishra/vaultic/pull/70)).
- Fixed the sled open-retry so it actually engages on lock contention (it
  had matched the wrong `io::Error` kind and silently no-op'd), eliminating
  intermittent storage-test flakes on CI
  ([#72](https://github.com/punitmishra/vaultic/pull/72),
  [#73](https://github.com/punitmishra/vaultic/pull/73)).
- Fixed the CHANGELOG v2.2.0/v2.3.0 compare links
  ([#67](https://github.com/punitmishra/vaultic/pull/67)).

## [2.3.0] - 2026-10-24

### Security — audit remediation sweep

A full sweep of a read-only security audit's confirmed findings. Each
landed on its own branch/PR; none changes the on-disk format in a way
that requires a vault migration.

- **Authenticated sharing** ([#61](https://github.com/punitmishra/vaultic/pull/61)) —
  shares are now signed with the sender's Ed25519 identity key over a
  domain-separated transcript binding the ephemeral DH key, recipient
  fingerprint, and ciphertext; `open_share` verifies the signature and
  binds the carried keys to the sender fingerprint (TOFU) before
  decrypting. The sender keys/signature are stored in a separate
  `share_auth` tree, so the `SharedSecret` record stays byte-identical
  to the previous layout and existing shares still decode.
- **KDF parameters are honored** ([#59](https://github.com/punitmishra/vaultic/pull/59)) —
  the CLI now derives the master key over the vault's recorded Argon2
  parameters (so `--high-security` is real and CLI/GUI/agent vaults
  interoperate). Pre-existing vaults, whose recorded parameters were
  never actually applied, still unlock via a legacy fallback that
  then self-heals the recorded parameters; the self-heal rewrite of
  `kdf_params.json` is crash-atomic (temp file + fsync + rename) so a
  torn write cannot lose the salt.
- **Constant-time TOTP, unbiased generation, clipboard clear**
  ([#58](https://github.com/punitmishra/vaultic/pull/58)) — TOTP
  verification uses a constant-time comparison; the password/passphrase
  generator uses rejection sampling (no modulo bias) and the full EFF
  large wordlist (7776 words); copying a password to the clipboard now
  clears it after 30 seconds instead of leaving it indefinitely.
- **Secret-lifecycle hardening** ([#60](https://github.com/punitmishra/vaultic/pull/60)) —
  session plaintext buffers and in-memory master keys are zeroized on
  drop across the CLI, TUI, and agent; the TUI clipboard clear is
  inlined so it never writes to stdout.
- **Dependency audit is now gating** ([#4](https://github.com/punitmishra/vaultic/issues/4)) —
  `rustls` bumped to 0.23.46 (clears four reachable TLS advisories);
  the remaining advisories (`rmcp` Streamable-HTTP, `quinn-proto` ×5)
  are verified unreachable in the compiled binaries and waived with
  rationale in `.cargo/audit.toml`; `audit.yml` no longer runs with
  `continue-on-error`, so it fails on any unwaived advisory.

### Internal

- **bincode 1.x → 2.0** ([#62](https://github.com/punitmishra/vaultic/pull/62)) —
  migrated off the unmaintained bincode 1.3 to 2.0 via a centralized
  `serialization` module hard-coding `bincode::config::legacy()`.
  Output is byte-identical to 1.x (proven by golden-vector tests), so
  no vault, backup, or share blob needs migrating.

### Added — MCP server (`vaultic-mcp`) ([#43](https://github.com/punitmishra/vaultic/pull/43))

A fourth binary: an [MCP](https://modelcontextprotocol.io/) server that
lets AI clients (Claude Code, etc.) read vault credentials without the
user pasting secrets into chat.

- Bridges MCP (JSON-RPC over stdio) to `vaultic-agent`'s Unix socket, so
  the vault must be unlocked via `vaultic unlock` first — no password
  ever crosses MCP.
- Six tools. Read-only (`vault_status`, `list_entries`,
  `search_entries`) need no consent; secret-returning tools
  (`get_password`, `get_credential`, `get_totp`) prompt for explicit
  y/N consent on stderr and are rate-limited to 10 requests/minute.
- All credentials stay local; nothing is sent to AI servers.
- `--no-consent` (trusted-env only), `--socket <path>`, and `--verbose`
  flags. New module `src/mcp/` (server, tools, error) and binary
  `src/bin/vaultic_mcp.rs`. Documented in
  [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md).

### Added — MCP consent-policy config

- A `vaultic-mcp` config (`~/.config/vaultic/mcp.toml`, or `--config <path>`)
  pre-authorizes specific entries for secret access without an interactive
  prompt, via `[consent] auto_approve_names` (case-insensitive exact) and
  `auto_approve_tags`. This is the practical path to using `vaultic-mcp` from
  a no-TTY GUI host. Empty/absent config = unchanged behavior; auto-approved
  disclosures are logged to stderr. New module `src/mcp/config.rs`.

### Fixed — MCP correctness pass

A review of the new `vaultic-mcp` server found and fixed five bugs before
its first tagged release:

- **Consent no longer collides with the protocol.** The consent prompt read
  from stdin, which the MCP stdio transport owns — a consent-gated tool would
  steal a JSON-RPC frame or hang. Consent now reads the controlling terminal
  (`/dev/tty`) via `spawn_blocking`, and **fails closed** (new
  `ConsentUnavailable` error) when there is no terminal.
- **Locked-vault errors are actionable again.** `VaultLocked` was never
  constructed, so a locked vault (the most common state) returned a raw
  `Agent error: ...`. It now surfaces `McpError::VaultLocked` with the
  "run `vaultic unlock`" hint.
- **Rate limiting counts only consented disclosures**, not not-found lookups,
  malformed requests, or denials.
- **Malformed tool arguments are rejected** with a clear message instead of
  silently collapsing to defaults (which could ignore a valid `entry_id` or
  turn `list_entries` into list-everything).
- **Removed a redundant `list_summary` round-trip** on every secret fetch.

### Changed

- **`sequoia-openpgp` 1.21 → 2.3**
  ([#42](https://github.com/punitmishra/vaultic/pull/42)) clears
  RUSTSEC-2025-0136. The `gpg` feature is still off by default; this
  removes the advisory for users who opt in.

See [open issues](https://github.com/punitmishra/vaultic/issues) for what's
still in flight. Notable next-up: cut **v2.3.0** and publish to crates.io
(see [`ROADMAP.md`](ROADMAP.md) § Release chores), then `bincode 1 → 2` in
[#6](https://github.com/punitmishra/vaultic/issues/6) Phase B and the
mlock follow-through in [#24](https://github.com/punitmishra/vaultic/issues/24).

## [2.2.0] - 2026-05-28

The CLI and the daemon now share unlock state. When `vaultic-agent` is
running, `vaultic` routes through it; when it isn't, the CLI behaves
exactly as before. This closes
[#21](https://github.com/punitmishra/vaultic/issues/21) (the
CLI ↔ daemon bridge, detailed below). The release also adds the
OSS-foundation docs (`SECURITY.md`, `CONTRIBUTING.md`, `GOVERNANCE.md`,
`VIBE_CODING.md`) that round out the broader repo-hygiene work.

### Added — CLI ↔ daemon bridge ([#21](https://github.com/punitmishra/vaultic/issues/21))

When `vaultic-agent` is running and unlocked for the active vault, the
CLI now routes through it instead of opening sled directly. This is what
lets a CLI user work against a vault that the GUI (or any other client)
is the one holding open.

- **v1 — session sync** ([#29](https://github.com/punitmishra/vaultic/pull/29)):
  `vaultic unlock` writes the CLI session **and** notifies a running
  agent (best-effort; if the agent isn't running, the CLI behaves as
  before). `vaultic lock` clears both. `vaultic status` shows agent
  state alongside vault/session and prefers the agent's entry count
  when unlocked for the same vault.
- **v2 — read routing** ([#30](https://github.com/punitmishra/vaultic/pull/30)):
  `vaultic get` and `vaultic totp show` (including `--watch`) try the
  agent first and fall back to the local-session path on a clean miss.
  The `--watch` loop reconnects per tick and exits cleanly if the agent
  stops being routable.
- **v3 — list + search routing** ([#31](https://github.com/punitmishra/vaultic/pull/31)):
  `vaultic list` and `vaultic search` go through the agent's new
  `Method::ListFiltered { filter: SearchFilter }`. The full
  `SearchFilter` (folder, tags, favorites-only, needs-rotation,
  weak-passwords, limit, offset) is honored over the wire — `list
  --weak` and `list --needs-rotation` produce the same set whether they
  ran locally or through the daemon.

### Changed

- **Agent caches the master key only** (introduced with #29). The
  daemon no longer holds a long-lived sled handle — each request opens
  storage, performs the operation, and drops the handle. This is what
  lets the CLI, TUI, GUI, and agent all share the same vault directory
  without tripping sled's exclusive process lock.
- **`EntrySummary` extended** with `entry_type`, `password_strength`,
  and `last_accessed`, so the CLI's Type / Strength / Last Used columns
  render identically through the agent or locally. The new fields are
  pinned by a `json_shape_*` test for forward-compat.
- **`SearchFilter` is now `Serialize` + `Deserialize`** (every field is
  `#[serde(default)]` so older clients keep working).

### Internal

- New `src/cli/agent_bridge.rs` (~840 lines): three-state
  `Option<Result<...>>` helpers — `None` means "agent isn't routable,
  fall back to local sled"; `Some(Ok)` means success; `Some(Err)` means
  surface this error to the user. Each helper has a `_at`
  `pub(crate)` variant so tests can drive a real daemon on a temp
  socket without touching the global socket path.
- Test count: **359 → 435** (+76 across the three sessions). 16 new
  end-to-end tests boot a real daemon on a temp socket and exercise
  the full request path.

### Documentation

- `docs/AGENT_PROTOCOL.md` updated for `Method::ListFiltered`.
- `ROADMAP.md` refreshed for the v2.2.0+ planning surface
  ([#28](https://github.com/punitmishra/vaultic/pull/28)).
- README refresh for the three-binary layout, the CLI/daemon bridge,
  and three asciinema casts on the front page
  ([#34](https://github.com/punitmishra/vaultic/pull/34)).
- New repo-hygiene docs: `SECURITY.md`, `CONTRIBUTING.md` (DCO sign-off
  required), `GOVERNANCE.md`, `VIBE_CODING.md` (honest report on AI-assisted
  development), and `.github/` issue + PR templates
  ([#32](https://github.com/punitmishra/vaultic/pull/32)).
- CI workflows match the documented test matrix; release tarballs now
  contain all three binaries on native targets; weekly `cargo audit`
  ([#33](https://github.com/punitmishra/vaultic/pull/33)).
- `FUNDING.yml` enables the GitHub Sponsors button
  ([#35](https://github.com/punitmishra/vaultic/pull/35)).

## [2.1.0] - 2026-05-23

Vaultic now ships **three binaries** instead of one. Closes the
beyond-CLI arc tracked in [#9](https://github.com/punitmishra/vaultic/issues/9).

### Added — `vaultic-agent` (new binary)

Long-running Unix-socket daemon that holds an unlocked vault key in
memory and serves clients (the new GUI today; CLI/browser-extension
later). Same model as `ssh-agent` / `gpg-agent`.

- **Wire protocol**: 4-byte LE length-prefixed JSON, 1 MiB cap.
  Documented in [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md).
- **Methods**: `ping`, `status`, `unlock`, `lock`, `list_summary`,
  `get_entry`, `get_totp`, `search`, `shutdown`. Each returns a typed
  `result` or a stable `error` code.
- **Auth**: peer-credential check on accept (`SO_PEERCRED` on Linux,
  `getpeereid()` on macOS). Same UID only.
- **Lifecycle**: `vaultic-agent start` (foreground) /
  `vaultic-agent stop` / `vaultic-agent status`. Stale sockets from
  crashed daemons are detected (`ECONNREFUSED`) and recreated. SIGINT
  triggers graceful shutdown that unlinks the socket.
- **Inactivity timeout**: 15 minutes (mirrors the CLI session
  timeout). Auto-locks and emits a `SessionExpired` event to all
  connected clients.

### Added — `vaultic-gui` (new binary)

eframe / egui desktop app. Connects to `vaultic-agent`. Single
window, no background process of its own.

- **Unlock flow**: vault path + password input. Argon2id KDF runs
  **locally in the GUI**; the daemon never sees the raw password
  (Option B from the protocol's threat model). Wrong-password
  attempts surface as inline form errors (`bad_key`) — they don't
  blank the screen.
- **Entry list**: scrollable, with type-ahead fuzzy search
  (150 ms debounce). Entries with TOTP secrets carry a small "TOTP"
  tag in the accent color.
- **Detail pane**: name, username, password (masked + reveal toggle),
  URL, tags, folder, notes. Copy buttons for username and password.
- **Live TOTP**: when a TOTP entry is selected, the GUI polls
  `Method::GetTotp` every second. Displays the 6-digit code at 18 pt,
  a "{n}s left" label, and a progress bar for the current 30 s
  window. Copy button puts the code on the clipboard.
- **Clipboard auto-clear**: every Copy schedules a 30-second timer.
  On expiry the worker overwrites the clipboard with empty string
  **only if** it still contains the value we copied — so the user's
  later clipboard contents aren't trampled.
- **Themes**: four built-in themes shared by name with the TUI:
  `default`, `dracula`, `solarized-dark`, `monochrome`. Theme picker
  in the header; `--theme <name>` on the CLI; hot-swappable.
- **Keyboard nav**: `j` / `k` / arrow keys move selection (wraps),
  `/` focuses the search box, `Esc` clears the search. Behaves only
  when no text field has focus.

### Added — reusable `AgentClient` library

`src/agent/client.rs` ships a thin async wrapper over the agent's
Unix socket with one typed method per protocol method. Reusable by
the GUI today; available for any future client (CLI-via-agent,
browser-extension host, integration tests).

`src/agent/keys.rs` exposes `derive_for_unlock(vault_path, password)`
— the canonical client-side KDF helper. Returns a `DerivedKeyHex`
wrapped in `Zeroize` with no `Debug` impl (printing it would leak
the key).

### Added — TUI/GUI parity

The `Theme` struct lives in both `src/tui/theme.rs` (ratatui) and
`src/gui/theme.rs` (egui). Different style systems, but the four
named palettes are tuned to coherent looks across CLI and GUI.

### Internal

- New `src/bin/vaultic_agent.rs` and `src/bin/vaultic_gui.rs`
  binaries declared in `Cargo.toml`.
- New `eframe = 0.33` dependency (default features stripped to
  `default_fonts/glow/wayland/x11`).
- Test count: **303 → 359** (+56 over the v2.0.x line):
  - 5 protocol unit tests (framing roundtrip, JSON shape lock-down,
    error code stability)
  - 6 path resolution tests
  - 13 state.rs / server.rs / client.rs unit tests
  - 15 daemon integration tests through real Unix sockets
  - 3 KDF helper tests
  - 5 GUI theme tests
  - 9 misc

### Sequenced PRs

- [#14](https://github.com/punitmishra/vaultic/pull/14) Session 1: protocol + skeleton
- [#15](https://github.com/punitmishra/vaultic/pull/15) Session 2: daemon MVP
- [#16](https://github.com/punitmishra/vaultic/pull/16) Session 3: GUI shell
- [#17](https://github.com/punitmishra/vaultic/pull/17) Session 4: functional GUI (unlock + list + detail)
- [#18](https://github.com/punitmishra/vaultic/pull/18) Session 5: TOTP + theme + keyboard nav + clipboard auto-clear

### Known limitations

- The CLI's `vaultic unlock` (session-file model) and the daemon
  (in-memory key model) are **not bridged**. Unlocking via CLI
  doesn't make the GUI see "unlocked". Bridging is a separate
  workstream. _(Resolved in 2.2.0 — [#21](https://github.com/punitmishra/vaultic/issues/21).)_
- Daemon is **Unix only**: Linux + macOS. Windows is deferred
  (named-pipe transport, peer-cred equivalent).
- No daemonization or `launchd` / `systemd` integration; users
  start the agent manually.
- The master key in the daemon's address space is **not mlock'd**
  (could swap to disk under memory pressure). Possible follow-up.

## [2.0.2] - 2026-05-23

Phase A of the dependency-hardening pass tracked in
[#6](https://github.com/punitmishra/vaultic/issues/6). `cargo audit`
went from 8 vulnerabilities + 8 unmaintained warnings to **1 + 4**.

### Security
- Bumped `reqwest 0.12 → 0.13`, which (combined with `cargo update`)
  cleared 7 advisories: `bytes` integer overflow
  ([RUSTSEC-2026-0007](https://rustsec.org/advisories/RUSTSEC-2026-0007)),
  `quinn-proto` DoS
  ([RUSTSEC-2026-0037](https://rustsec.org/advisories/RUSTSEC-2026-0037)),
  four `rustls-webpki` issues
  ([RUSTSEC-2026-0049](https://rustsec.org/advisories/RUSTSEC-2026-0049),
  [-0098](https://rustsec.org/advisories/RUSTSEC-2026-0098),
  [-0099](https://rustsec.org/advisories/RUSTSEC-2026-0099),
  [-0104](https://rustsec.org/advisories/RUSTSEC-2026-0104)), and `time`
  DoS via stack exhaustion
  ([RUSTSEC-2026-0009](https://rustsec.org/advisories/RUSTSEC-2026-0009)).
- Bumped `ratatui 0.29 → 0.30` and `rqrr 0.9 → 0.10`, clearing the
  `lru 0.12.x` `IterMut` Stacked-Borrows unsoundness
  ([RUSTSEC-2026-0002](https://rustsec.org/advisories/RUSTSEC-2026-0002)).
- The `rand` advisory
  ([RUSTSEC-2026-0097](https://rustsec.org/advisories/RUSTSEC-2026-0097))
  also cleared as a side effect — `cargo update` brought rand to 0.8.6
  / 0.9.4, both beyond the affected version range.

### Changed
- reqwest 0.13's `rustls-tls` feature was renamed to `rustls`. New
  default crypto provider is `aws-lc-rs` (replaced `ring`); platform
  trust store is now used via `rustls-platform-verifier`.
- ratatui 0.30 made `Backend::Error` a generic associated type instead
  of `std::io::Error`. Internal: `run_app` now adds a
  `where B::Error: Display` bound and converts via `map_err →
  TuiError::Terminal`. No behavioural change for users.

### Known
- Phase A1 (`rand 0.8 → 0.9` direct bump) is **blocked upstream** until
  the RustCrypto stable releases (`chacha20poly1305 0.11`,
  `ed25519-dalek 3.0`, `x25519-dalek 3.0`) ship. They are currently RC
  / pre-release only. The advisory does not bite our actual usage
  (we don't ship a custom panic logger). Tracked in #6.

## [2.0.1] - 2026-05-23

### Added
- TUI themes: `--theme {default,dracula,solarized-dark,monochrome}` on
  `vaultic tui`. Default theme preserves the original look exactly.
- `benches/vault_ops.rs` — criterion benchmarks for `list_entries`,
  `search_entries` (4 query shapes), `get_entry`, `add_entry`, and
  `unlock` against a deterministic 10k-entry vault.

### Changed
- `VaultStorage::list_entries` is ~22% faster on 10k-entry vaults via
  `Vec::with_capacity(tree.len())` and `sort_by_cached_key`. All search
  paths inherit ~19-20% of that win since they call `list_entries`
  internally. No change to on-disk format or sort order.
- `[profile.bench]` in `Cargo.toml` overrides the size-tuned release
  profile so benchmark numbers reflect realistic optimization.

### Fixed
- `cargo clippy --release --all-features` is warning-clean: cleaned up
  `match_like_matches_macro` in `src/gpg/mod.rs` and a needless borrow
  in `src/fido2/mod.rs`.

### Removed
- Unused `proptest` from `[dev-dependencies]`. No tests reference it.

### Internal
- Test count: **303** (122 bin + 126 lib + 44 integration + 5 doc + 6 new theme tests).

## [2.0.0] - 2026-02-08

### Added
- **Multi-method unlock**: password, BIP39 recovery key, or hardware key.
- **BIP39 recovery keys** with QR code display and verify/unlock flows.
- **Identity management & secure sharing** using X25519 key exchange.
- **AI auto-tagging** for vault entries (rule-based + Ollama-enhanced).
- **Shell integration**: `exec` (run a command with vault secrets as env
  vars) and `shell-init` (bash/zsh/fish/powershell).
- **TOTP QR scanning**: `vaultic totp scan` reads PNG/JPEG QR codes
  containing `otpauth://` URIs.
- Full CLI surface: `get`, `edit`, `delete`, `search`, `health`,
  `history`, `batch`, `credential` (git credential helper).
- Vault format **v1 → v2 migration** with backup + rollback.

### Test Results
- 264 tests passing at release.

## [0.1.0] - 2025-12-29

Initial release. Core functionality: vault init/unlock/lock, encrypted
storage with XChaCha20-Poly1305 + Argon2id, password generation, basic
add/list/get commands, session management.

[Unreleased]: https://github.com/punitmishra/vaultic/compare/v2.3.3...HEAD
[2.3.3]: https://github.com/punitmishra/vaultic/compare/v2.3.2...v2.3.3
[2.3.2]: https://github.com/punitmishra/vaultic/compare/v2.3.1...v2.3.2
[2.3.1]: https://github.com/punitmishra/vaultic/compare/v2.3.0...v2.3.1
<!-- v2.2.0 shipped on 2026-05-28 but was never git-tagged, so these two
     links use its release commit (c6b778a) in place of a `v2.2.0` tag. -->
[2.3.0]: https://github.com/punitmishra/vaultic/compare/c6b778ac4afef23457d9729aa1b0d93e6d531a69...v2.3.0
[2.2.0]: https://github.com/punitmishra/vaultic/compare/v2.1.0...c6b778ac4afef23457d9729aa1b0d93e6d531a69
[2.1.0]: https://github.com/punitmishra/vaultic/compare/v2.0.2...v2.1.0
[2.0.2]: https://github.com/punitmishra/vaultic/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/punitmishra/vaultic/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/punitmishra/vaultic/compare/v0.1.0...v2.0.0
[0.1.0]: https://github.com/punitmishra/vaultic/releases/tag/v0.1.0
