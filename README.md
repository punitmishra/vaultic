# Vaultic

A **local-first, encrypted password manager** in Rust. No cloud account, no telemetry.

> **Experimental and unaudited.** No external security audit has been
> performed. Try Vaultic with non-critical credentials and keep your
> existing password manager; see [`SECURITY.md`](SECURITY.md) and
> [`docs/audit-tasks.md`](docs/audit-tasks.md) for known limits.
Your vault is a directory of encrypted files on your machine — CLI, TUI, daemon, GUI, and
MCP server all sharing one on-disk format.

```
 ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗██╗ ██████╗
 ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝██║██╔════╝
 ██║   ██║███████║██║   ██║██║     ██║   ██║██║
 ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   ██║██║
  ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   ██║╚██████╗
   ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝   ╚═╝ ╚═════╝

   Local-first  ·  Hardware-backed  ·  Yours, on disk
```

## Quick Install

```bash
# From source (works today)
cargo install --git https://github.com/punitmishra/vaultic

# Then:
vaultic init -n "My Vault"
vaultic unlock
```

> Current release: **v2.3.3**. The Homebrew formula in `Formula/` carries
> real checksums kept current by the release workflow, and pre-built
> binaries are published on the
> [releases page](https://github.com/punitmishra/vaultic/releases).
> `cargo install vaultic` from crates.io is not yet available; use
> `cargo install --git` (above), Homebrew, or a release tarball.

## Security

**Argon2id** key derivation (64 MB default), **XChaCha20-Poly1305** authenticated encryption,
**X25519** key exchange for sharing. All crypto from vetted Rust crates (`argon2`, `chacha20poly1305`,
`x25519-dalek`) — **no home-rolled cryptography**.

- **Threat model**: [`SECURITY.md`](SECURITY.md) — what we defend against and what's out of scope
- **Report vulnerabilities**: [GitHub Security Advisories](https://github.com/punitmishra/vaultic/security/advisories/new)
- **License**: MIT

## Four binaries

Vaultic ships four programs that share one library and one on-disk
vault format. The newest, `vaultic-mcp`, landed after the 2.2.0
release and ships since v2.3.0:

| Binary | What it does |
|---|---|
| `vaultic` | The CLI + TUI. Original surface — init, unlock, add, list, search, import/export, recovery key, sharing, TOTP, and a full-screen ratatui mode (`vaultic tui`). When `vaultic-agent` is running and unlocked for the active vault, list/get/search/totp automatically route through it instead of opening the on-disk vault directly. |
| `vaultic-agent` | A long-running Unix-socket daemon, like `ssh-agent`. Holds an unlocked vault key in memory; serves the CLI, GUI, and MCP server over a typed JSON-over-Unix-socket protocol. Peer-credential auth, 15-minute inactivity lock, graceful shutdown. |
| `vaultic-gui` | An [eframe](https://github.com/emilk/egui)/egui desktop app. Talks to `vaultic-agent`. Unlock screen, entry list with fuzzy search, detail view, add/edit/delete forms (read-write), live TOTP codes, four built-in themes, vim-style keyboard nav, 30-second clipboard auto-clear. Runs Argon2id locally so the password never leaves the GUI process. |
| `vaultic-mcp` | [Model Context Protocol](https://modelcontextprotocol.io/) server for AI tool integration (experimental). Lets MCP-compatible assistants request vault credentials with per-request user consent instead of pasted secrets. Note: a secret returned to an MCP client enters that client's context, and consent does not defend against other same-user processes — see [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) and [`SECURITY.md`](SECURITY.md). |

Wire format and threat model for the agent ↔ client conversation are
documented in [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md). The
overall component layout lives in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## What it looks like

Three short asciinema casts — click any to play.

CLI quick-start — init, unlock, add, list, search, lock:

[![asciicast — CLI quickstart](https://asciinema.org/a/w23jPRl4ss1w5mRu.svg)](https://asciinema.org/a/w23jPRl4ss1w5mRu)

`vaultic-agent` + CLI bridge — agent holds the key, CLI routes through it:

[![asciicast — vaultic-agent bridge](https://asciinema.org/a/wL5jACbOQlLTcdd0.svg)](https://asciinema.org/a/wL5jACbOQlLTcdd0)

Full-screen TUI — vim-keys, fuzzy search, detail view, themes:

[![asciicast — TUI](https://asciinema.org/a/xWYM1mUaz00Klnaa.svg)](https://asciinema.org/a/xWYM1mUaz00Klnaa)

To play locally without the asciinema.org embeds:

```bash
asciinema play demos/quickstart.cast
asciinema play demos/daemon.cast
asciinema play demos/tui.cast
```

To re-record after a CLI change, see [`demos/quickstart.sh`](demos/quickstart.sh),
[`demos/daemon.sh`](demos/daemon.sh), and [`demos/tui.sh`](demos/tui.sh).
The TUI cast is recorded interactively (the TUI takes keystrokes); the other
two run unattended via `--command`.

## Features

### Security
- **XChaCha20-Poly1305** - Authenticated encryption with 256-bit keys
- **Argon2id KDF** - Memory-hard key derivation (64MB default)
- **Multi-Method Unlock** - Password, BIP39 recovery keys, or hardware keys
- **X25519 Key Exchange** - Secure sharing with perfect forward secrecy
- **Compressed Sessions** - DEFLATE-compressed, encrypted session files
- **Zero Memory Leaks** - Sensitive data auto-zeroed with `zeroize`
- **Local-Only** - No cloud, no servers, your data stays with you

### What's Working

#### Vault & crypto
- Vault init/unlock/lock with XChaCha20-Poly1305 + Argon2id
- Multi-method unlock (password, BIP39 recovery keys)
- BIP39 recovery keys with QR display
- Session management (15-min auto-expiry)
- Identity management & secure sharing (X25519 key exchange)

#### CLI / TUI (`vaultic`)
- Add / list / get / edit / delete / search entries (fuzzy search)
- Password generation with entropy analysis
- Tag / folder filtering, favorites, password history
- Import: Bitwarden, LastPass, 1Password
- Export: JSON, CSV, encrypted backup
- Full-screen TUI mode (`vaultic tui`) with vim-style keys + 4 themes
- Shell completions: bash / zsh / fish / powershell
- Shell integration (`exec`, `shell-init`)
- TOTP/2FA: scan QR codes (PNG/JPEG), display codes with countdown
- AI analysis (Ollama) + auto-tagging
- HIBP breach checking
- Health audit with scoring
- Batch operations (tag, delete, move, favorite)
- Git credential helper

#### Daemon (`vaultic-agent`)
- Unix-socket server with peer-credential auth (same UID only)
- 13 protocol methods: ping, status, unlock, lock, list_summary,
  list_filtered, get_entry, get_totp, search, shutdown, **add_entry,
  edit_entry, delete_entry** (the daemon is now read-write)
- Writes are **server-authoritative**: the daemon owns `id`, timestamps,
  and password history, so a client cannot forge or skip history
- `ping` advertises a `capabilities` array; clients detect write
  support by the presence of `"write"` (additive — `PROTOCOL_VERSION`
  stays `1`)
- Holds unlocked vault key in memory until 15-min inactivity timeout
  or explicit lock / shutdown
- Caches the master key only — opens sled per request so the CLI,
  TUI, GUI, and agent can share the same vault directory without
  fighting sled's process-wide lock
- Detects stale sockets from crashed daemons and recreates them
- Graceful SIGINT shutdown unlinks the socket

#### CLI ↔ daemon bridge
When `vaultic-agent` is running and unlocked for the active vault:
- `vaultic unlock` writes the CLI session AND notifies the agent;
  `vaultic lock` clears both. `vaultic status` shows agent state
  alongside vault/session.
- `vaultic list`, `search`, `get`, and `totp show` (including
  `--watch`) route through the agent's protocol methods. Same
  filters and same output as the local-sled path; falls back to
  local sled cleanly if the agent isn't routable.
- See [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md) for the wire
  format and [`CHANGELOG.md`](CHANGELOG.md) for the rollout.

#### GUI (`vaultic-gui`)
- Connects to `vaultic-agent` over its Unix socket
- Unlock dialog runs Argon2id KDF locally; daemon never sees the
  password
- Entry list with type-ahead fuzzy search
- Detail pane with name, username, password (masked + reveal),
  URL, tags, folder, notes
- **Add / edit / delete entries** via egui forms (read-write, routed
  through the daemon's write methods)
- Live TOTP code with 1-second refresh + countdown progress bar
- Copy-to-clipboard with **30-second auto-clear in the GUI/TUI**
  (long-lived processes; sentinel-matched so your later clipboard
  contents aren't trampled). Short-lived CLI copies cannot guarantee
  auto-clear — the clearing thread exits with the CLI process.
- Four themes shared by name with the TUI: `default`, `dracula`,
  `solarized-dark`, `monochrome`. Hot-swappable.
- Vim-style keyboard nav: `j` / `k` / arrows / `/` / `Esc`

#### AI tool integration (`vaultic-mcp`)
- [Model Context Protocol](https://modelcontextprotocol.io/) server so
  Claude Code and other MCP clients can read credentials without you
  pasting secrets into a chat
- Talks to `vaultic-agent` over its Unix socket — the vault must be
  unlocked via `vaultic unlock` first; no password ever crosses MCP
- Secret-returning tools (`get_password`, `get_credential`, `get_totp`)
  prompt for **explicit consent on /dev/tty** (fail-closed without a
  TTY); read-only tools
  (`vault_status`, `list_entries`, `search_entries`) don't
- Rate-limited to 10 credential requests/minute. Secrets are returned
  only to the local MCP client, but once returned they are in that
  client's context — treat MCP access as scoped/throwaway credentials
  while this is experimental
- See [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) for setup

#### FIDO2 / YubiKey unlock (`--features fido2`)
- Real CTAP2 `hmac-secret` unlock method: `vaultic unlock-method add
  yubikey` (alias `fido2`) registers a credential; `vaultic unlock
  --fido2` unlocks with it. The hardware output derives a
  domain-separated KEK that wraps the VaultKey.
- A **mandatory sole-method guard** refuses to add a hardware key as
  the only unlock method unless you pass `--force` — losing the key
  would otherwise permanently brick the vault. Keep a password or
  recovery key.
- **Honest hardware caveat:** CI verifies only the *software*
  authenticator (the full register → unlock round trip). A **physical
  YubiKey is required** for real use and is exercised **only** by an
  `#[ignore]`d suite (`cargo test --features fido2 --test
  fido2_hardware -- --ignored`). Hardware is **not** CI-verified.
- `unlock-method remove` is not yet implemented, so a FIDO2 key cannot
  currently be removed or made the sole method via the CLI.

#### Pending / experimental
- **GPG support** — code structure in place (`--features gpg`), on
  `sequoia-openpgp 2.x` (the 1.x advisory
  [RUSTSEC-2025-0136](https://rustsec.org/advisories/RUSTSEC-2025-0136)
  was cleared by the 2.3 bump in
  [#42](https://github.com/punitmishra/vaultic/pull/42)). Off by
  default; opt in with `--features gpg`.

---

## Installation

Current release: **v2.3.3**. Homebrew, release tarballs, and building
from source are all supported; crates.io is not yet published.

### Homebrew (macOS/Linux)

```bash
brew tap punitmishra/vaultic
brew install vaultic
```

### From Source (works today)

```bash
# Clone repository
git clone https://github.com/punitmishra/vaultic.git
cd vaultic

# Build release binary (default features)
cargo build --release

# FIDO2 / YubiKey hardware unlock is OPT-IN — it is not in the default
# build. Add --features fido2 (needs libudev-dev on Linux):
cargo build --release --features fido2

# Install to PATH (optional)
cp target/release/vaultic /usr/local/bin/

# Verify installation
vaultic --version
```

### Direct Download

Download pre-built binaries from the [releases page](https://github.com/punitmishra/vaultic/releases).
Each tarball ships `vaultic`, `vaultic-agent`, and `vaultic-mcp`; the
x86_64 macOS/Linux builds also include `vaultic-gui`:
- macOS (Intel): `vaultic-macos-x86_64.tar.gz`
- macOS (Apple Silicon): `vaultic-macos-aarch64.tar.gz`
- Linux (x86_64): `vaultic-linux-x86_64.tar.gz`
- Linux (ARM64): `vaultic-linux-aarch64.tar.gz`
- Linux (musl): `vaultic-linux-x86_64-musl.tar.gz`

### Shell Completions

```bash
# Bash
vaultic completions bash > ~/.local/share/bash-completion/completions/vaultic

# Zsh
vaultic completions zsh > ~/.zfunc/_vaultic

# Fish
vaultic completions fish > ~/.config/fish/completions/vaultic.fish
```

---

## Quick Start

```bash
# Initialize vault
vaultic init --name "My Vault"

# Unlock (creates 15-min session)
vaultic unlock

# Add entries
vaultic add "GitHub" -u "user@example.com" -p "secret" --tags "dev"
vaultic add "AWS" -u "admin" --generate --url "https://aws.amazon.com"

# List entries
vaultic list

# Search entries
vaultic search "git"

# Generate password
vaultic generate --length 24

# Check vault health
vaultic health

# Lock when done
vaultic lock
```

### Run the daemon + GUI

```bash
# Build everything (four binaries)
cargo build --release

# Start the agent in one terminal (foreground; SIGINT to stop)
./target/release/vaultic-agent start

# Launch the GUI from another terminal — pick a theme
./target/release/vaultic-gui --theme dracula

# Inside the GUI:
#  1. Vault path defaults to ~/.vaultic; adjust if needed
#  2. Type your master password, hit Enter
#  3. Browse + fuzzy-search entries
#  4. Live TOTP codes appear in the detail pane for entries that have them
#  5. Copy auto-clears the clipboard after 30 seconds (GUI process)

# In a third terminal you can probe the daemon
./target/release/vaultic-agent status

# Stop the daemon when done
./target/release/vaultic-agent stop
```

The agent, GUI, and CLI use the same on-disk vault. Unlock/lock state
is bridged (shipped in 2.2.0): `vaultic unlock` notifies a running
agent, `vaultic lock` clears it, and the CLI's `list`/`get`/`search`/
`totp show` commands route through the agent when one is available.
See [`CHANGELOG.md`](CHANGELOG.md) for the exact rollout (PRs
#29/#30/#31).

### Let an AI assistant use your vault (MCP)

`vaultic-mcp` exposes the vault to [MCP](https://modelcontextprotocol.io/)
clients like Claude Code, so the assistant can pull a credential
instead of you pasting it into chat. The vault must already be
unlocked, and every secret access asks for your consent.

```bash
# 1. Unlock the vault and start the agent (see above)
vaultic unlock
./target/release/vaultic-agent start &

# 2. Register the MCP server with your client. For Claude Code,
#    add this to ~/.claude/settings.json:
#
#      { "mcpServers": { "vaultic": { "command": "vaultic-mcp" } } }
#
#    Then ask: "What's my vault status?" or "Get my GitHub password."
#    Secret requests prompt for y/N consent on the terminal.
```

Read-only tools (`vault_status`, `list_entries`, `search_entries`)
need no consent; `get_password`, `get_credential`, and `get_totp`
prompt every time and are rate-limited. Full setup and the security
model are in [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md).

---

## Usage

### Vault Management

```bash
# Create a new vault
vaultic init --name "Personal"

# Create with high-security KDF (256MB memory)
vaultic init --name "Work" --high-security

# Unlock vault (default: 15 minute session)
vaultic unlock

# Unlock with custom timeout
vaultic unlock --timeout 60

# Check status
vaultic status

# Lock vault
vaultic lock
```

### Multi-Method Unlock (v2.0)

```bash
# Migrate existing vault to v2 format
vaultic migrate

# Generate BIP39 recovery key
vaultic recovery generate --qr

# Unlock with recovery phrase
vaultic recovery unlock

# List configured unlock methods
vaultic unlock-method list

# Add a FIDO2 / YubiKey hardware key (requires a --features fido2 build).
# "fido2" is an alias for "yubikey". Refuses to be the SOLE method unless
# you pass --force (losing the key would otherwise brick the vault).
vaultic unlock-method add yubikey --label "YubiKey 5"

# Unlock with the registered hardware key instead of a password
vaultic unlock --fido2
```

> **FIDO2 note.** The software authenticator is CI-verified; a physical
> YubiKey is required for real use and is tested only via the ignored
> hardware suite. Always keep a password or recovery key so you are not
> locked out.

### Password Entries

```bash
# Add entry interactively
vaultic add "Service Name"

# Add with all options
vaultic add "GitHub" \
  --username "user@example.com" \
  --password "your-password" \
  --url "https://github.com" \
  --tags "dev,work" \
  --folder "Development"

# Add with generated password
vaultic add "New Service" -u "user" --generate --length 24

# Get entry details
vaultic get "GitHub"

# Edit an entry
vaultic edit "GitHub"

# Delete an entry
vaultic delete "GitHub"

# Search entries
vaultic search "git"

# List all entries
vaultic list

# Filter by tags
vaultic list --tags "work"
```

### Identity & Sharing

```bash
# View/create your identity
vaultic identity show

# Export your identity (share with others)
vaultic identity export

# Add someone's identity
vaultic identity add "Alice" "<exported_identity_string>"

# List trusted identities
vaultic identity list

# Share an entry securely (prints a link, or writes an artifact with --out)
vaultic share create "GitHub" --to "Alice"

# Share with expiration (24 hours) and write a self-contained artifact
vaultic share create "AWS" --to "Bob" --expires 24 --one-time --out aws.share

# Receive a share from a link or a file (alias: `vaultic share open`).
# Verifies sender signature + recipient authorization + expiry before import.
vaultic share receive "<share-link>"
vaultic share receive aws.share --from-file
```

> `--one-time` / `--expires` are honored only for agent-mediated
> retrieval; exported artifacts and links can be received more than once.

### Shell Integration

```bash
# Run command with vault secrets as environment variables
vaultic exec "AWS" -- aws s3 ls

# Generate shell aliases
eval "$(vaultic shell-init bash)"
eval "$(vaultic shell-init zsh)"
vaultic shell-init fish | source

# Use convenient aliases (after shell-init)
vg GitHub          # Get entry
vcp GitHub         # Copy password
vrun GitHub aws    # Run with secrets
```

### Configuration

Vaultic reads a TOML config (`~/.config/vaultic/config.toml` on Linux,
`~/Library/Application Support/vaultic/config.toml` on macOS). Values are
honored everywhere with **CLI > environment > file > built-in default**
precedence.

```bash
# Show the effective value of a key and which layer it came from
vaultic config get ollama.url

# Set a key (persisted to the config file)
vaultic config set ollama.model "llama3.2:3b"
vaultic config set kdf.profile high_security

# Disable clipboard auto-clear (0 = never)
vaultic config set clipboard.clear_secs 0

# List every key with its effective value and source
vaultic config list

# Reset a key to its built-in default
vaultic config unset theme

# Print the config file path
vaultic config path
```

Keys: `ollama.url`, `ollama.model`, `clipboard.clear_secs`, `kdf.profile`
(`standard` / `high_security`), `theme`, `vault.path`.

### AI Features

```bash
# Get AI-powered tag suggestions
vaultic suggest --auto-tag

# Apply suggested tags
vaultic suggest --auto-tag --apply

# Analyze password strength
vaultic suggest --analyze

# Check for breaches
vaultic suggest --check-breaches
```

### TOTP / Two-Factor Authentication

```bash
# Scan a QR code image to add TOTP
vaultic totp scan ~/Downloads/github-2fa-qr.png

# Scan and attach to existing entry
vaultic totp scan ~/Downloads/qr.png --entry "GitHub"

# Scan and preview without saving
vaultic totp scan ~/Downloads/qr.png --dry-run

# Add entry with TOTP secret directly
vaultic add "GitHub" -u "user@example.com" --totp-secret "JBSWY3DPEHPK3PXP"

# Add entry with otpauth:// URI
vaultic add "GitHub" --totp-uri "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

# Show current TOTP code
vaultic totp show "GitHub"

# Watch TOTP code with live countdown
vaultic totp show "GitHub" --watch

# Copy TOTP code to clipboard
vaultic totp show "GitHub" --copy
```

### Password Generation

```bash
# Generate secure password (20 chars)
vaultic generate

# Custom length
vaultic generate --length 32

# Without symbols
vaultic generate --no-symbols

# Digits only (PIN)
vaultic generate --length 6 --no-uppercase --no-lowercase --no-symbols
```

### Import/Export

```bash
# Import from Bitwarden
vaultic import bitwarden_export.json --format bitwarden

# Import from LastPass
vaultic import lastpass_export.csv --format lastpass

# Import from 1Password
vaultic import 1password_export.csv --format onepassword

# Export to JSON (plaintext - handle carefully!)
vaultic export backup.json --format json

# Export encrypted backup
vaultic export backup.vaultic --format encrypted
```

### Security Health Check

```bash
# Run security audit
vaultic health

# Verbose output with recommendations
vaultic health --verbose
```

### Password History

```bash
# View password history for an entry
vaultic history GitHub

# Restore a previous password
vaultic history GitHub --restore 2
```

### Batch Operations

```bash
# Add tags to multiple entries
vaultic batch tag --add "work" GitHub AWS GitLab

# Move entries to a folder
vaultic batch move --folder "Cloud" AWS GCP Azure

# Delete multiple entries (with confirmation)
vaultic batch delete OldService1 OldService2
```

### Git Credential Helper

```bash
# Configure git to use vaultic
git config --global credential.helper vaultic

# Or for a specific repository
git config credential.helper vaultic

# Vaultic will now provide credentials for git operations
```

### Interactive TUI

Launch a full-screen terminal interface for managing your passwords:

```bash
# Make sure vault is unlocked first
vaultic unlock

# Launch terminal UI
vaultic tui
```

```
┌──────────────────────────────────────────────────────────────┐
│  Vaultic - Password Manager                                  │
├──────────────────────────────────────────────────────────────┤
│ Entries (3)                                                  │
│                                                              │
│ ▶ AWS Console  admin@company.com  [cloud, work]             │
│   GitHub       dev@example.com    [dev, code]               │
│   Gmail        user@gmail.com     [personal]                │
│                                                              │
├──────────────────────────────────────────────────────────────┤
│ j/k:nav  /:search  Enter:view  y:copy  d:delete  ?:help     │
└──────────────────────────────────────────────────────────────┘
```

**Keybindings:**

| Key | Action |
|-----|--------|
| `j` / `↓` | Move down |
| `k` / `↑` | Move up |
| `g` | Go to first entry |
| `G` | Go to last entry |
| `/` | Search entries |
| `Enter` | View entry details |
| `y` | Copy password to clipboard |
| `p` | Toggle password visibility |
| `d` | Delete entry (with confirmation) |
| `r` | Refresh entries |
| `?` | Show help screen |
| `Esc` | Cancel / go back |
| `q` | Quit |

---

## Architecture

Vaultic ships four binaries — `vaultic` (CLI/TUI), `vaultic-agent`
(Unix-socket daemon), `vaultic-gui` (eframe app), and `vaultic-mcp`
(MCP server for AI clients) — that all share one library and one
on-disk vault format.

For a contributor-oriented overview of how the pieces fit together
(component diagram, threading model, where to find each module,
known seams), see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

For the daemon's wire format and threat model, see
[`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md).

### File Structure

```
~/.vaultic/
├── db/                 # sled database (encrypted entries)
├── kdf_params.json     # Argon2id parameters + salt
├── keyring.json        # v2 multi-method unlock (encrypted wrappings)
└── session/            # CLI-only: encrypted session files
```

The agent keeps its unlocked state purely in memory; it doesn't
read or write `session/`.

---

## Security Model

### Encryption Stack

1. **Key Derivation**: Password → Argon2id → 32-byte master key. Standard
   profile is 64 MB / 3 iterations / 4 lanes; `--high-security` (or
   `kdf.profile = high_security`) is **256 MB / 4 iterations / 8 lanes**.
2. **Key Expansion**: Master key → HKDF → encryption key + auth key
3. **Data Encryption**: XChaCha20-Poly1305 with random nonces
4. **Session Storage**: DEFLATE compression → XChaCha20-Poly1305 → file
5. **Sharing**: X25519 ephemeral key exchange → XChaCha20-Poly1305

### Multi-Method Unlock (v2)

- **VaultKey**: the 256-bit key that encrypts all vault data. For a normal
  vault it is the **Argon2id-derived master key** (not a random value) — the
  same key `vaultic init` derives from your password — which is then wrapped
  under a password KEK. (A random `VaultKey` exists in the codebase and is used
  by the FIDO2 round-trip tests, but the default/migrated vault's VaultKey is
  password-derived.)
- **KEK (Key Encryption Key)**: Derived from an unlock method — password
  (Argon2id), recovery key (BIP39), or hardware key (a domain-separated KEK
  from the FIDO2 CTAP2 `hmac-secret` output).
- **Wrapped Keys**: the VaultKey encrypted under each KEK, stored in keyring.json
- **Recovery Keys**: BIP39 24-word mnemonic for emergency recovery

> **No external security audit has been performed.** Vaultic uses vetted
> crypto crates and ships AEAD / at-rest / KDF tests, but "audited" is not a
> claim it makes.

---

## Development

```bash
# Run tests
cargo test

# Build debug
cargo build

# Build release
cargo build --release

# Run with debug logging
VAULTIC_DEBUG=1 cargo run -- <command>

# Format code
cargo fmt

# Lint
cargo clippy
```

---

## Documentation

- [`SECURITY.md`](SECURITY.md) — vulnerability reporting (private GitHub Security Advisories), threat model, supported versions
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — DCO sign-off, dev setup, test/lint commands, code style, crypto-PR bar
- [`GOVERNANCE.md`](GOVERNANCE.md) — single-maintainer-with-trusted-reviewers model, decision-making, release process
- [`VIBE_CODING.md`](VIBE_CODING.md) — honest essay on how Vaultic is built with heavy AI assistance: what works, what fails, where the maintainer overrode the assistant
- [`CHANGELOG.md`](CHANGELOG.md) — what shipped in each release
- [`ROADMAP.md`](ROADMAP.md) — what's planned, what's in flight
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — component layout
- [`docs/AGENT_PROTOCOL.md`](docs/AGENT_PROTOCOL.md) — daemon wire protocol + threat model
- [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) — MCP server setup, tools, and consent model

---

## Sponsor the project

Vaultic is maintained by one person and funded by [GitHub Sponsors](https://github.com/sponsors/punitmishra).
The work that gets paid for: dependency bumps, security advisory follow-up,
real-hardware FIDO2 testing, the mlock follow-through in
[#24](https://github.com/punitmishra/vaultic/issues/24), and keeping the
GUI alive across egui releases.

Sponsoring does **not** unlock features that aren't already free — Vaultic is
MIT-licensed and the open-source build has every feature. It funds the
maintenance work that lives behind those features.

---

## Contributing

PRs welcome. The short version:

- For anything beyond a typo or small fix, open an issue first so we can align on shape.
- Every commit needs a `Signed-off-by:` line — Vaultic uses the [Developer Certificate of Origin](https://developercertificate.org/), the same sign-off as the Linux kernel. `git commit -s` does it for you.
- `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo fmt --all -- --check` must be clean before merge.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full guide.

---

## License

MIT License - see [LICENSE](LICENSE) for details.

---

## Acknowledgments

- [RustCrypto](https://github.com/RustCrypto) - Cryptographic primitives
- [Sequoia PGP](https://sequoia-pgp.org/) - OpenPGP implementation
- [Sled](https://sled.rs/) - Embedded database
- [ratatui](https://ratatui.rs/) - Terminal UI framework

---

**Security Notice**: Vaultic stores secrets. Review the code before
trusting it with real credentials. **Don't open a public GitHub issue
for security problems** — use the private channel documented in
[`SECURITY.md`](SECURITY.md) or
[GitHub Security Advisories](https://github.com/punitmishra/vaultic/security/advisories/new).
