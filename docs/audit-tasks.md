# Audit tasks — 2026-12-25 review

Remaining design-needed items from the 2026-12-25 audit, written so a
contributor (human or agent) can pick one up without re-deriving context.
Vaultic is experimental and unaudited; none of these should be described
as fixed until the acceptance criteria are met and tested.

## 1. MCP consent model vs same-UID processes (design)

The daemon authorizes clients by UID. Consent prompts in `vaultic-mcp`
therefore check the MCP-client path only; they are not a boundary
against other processes running as the same user, and read-only
metadata tools (list/search/status) do not prompt or rate-limit.

Acceptance criteria:
- Decide and document the intended boundary in `SECURITY.md` /
  `docs/THREAT_MODEL.md` in one paragraph a non-expert can parse.
- Either gate/rate-limit metadata enumeration, or explicitly document
  it as accepted exposure in the MCP docs and README.
- Consent prompt shows requesting action + entry, with entry names
  sanitized for terminal output (no ANSI/newline spoofing).
- No copy anywhere claims secrets "never reach AI servers" or that
  consent protects secrets from a same-user agent.

## 2. Random VaultKey + password rotation + method removal (design)

Default/migrated vaults derive the VaultKey from the password, so
changing the password means export → fresh vault, and
`unlock-method remove` is not implemented (a lost hardware/recovery
method cannot be revoked).

Acceptance criteria:
- New vaults use a random VaultKey wrapped per unlock method.
- Password change re-wraps without re-encrypting entries.
- `unlock-method remove` works with the sole-method guard.
- Migration path for existing password-derived vaults, tested with a
  fixture vault created by the old format.
- Docs updated: rotation/revocation story stated plainly.

## 3. Session and plaintext-file handling

- Session file creation is owner-only, but the no-keychain fallback
  key derivation and the single global session (not vault-bound) need
  a design pass: cap timeout, bind session to vault, warn once.
- Plaintext export/share artifacts: require explicit confirmation
  before writing and create files owner-only (0600, no follow of
  pre-existing symlinks where feasible).

Acceptance criteria: tests for permission modes and for refusing /
confirming plaintext writes; docs match behavior.

## 4. Storage integrity (AAD / rollback)

Entries are AEAD-encrypted without binding ciphertext to entry id /
tree, so substitution or rollback by a disk attacker is not detected.

Acceptance criteria: AAD includes vault id + entry id (with migration
for existing entries), tamper tests cover swap/rollback, metadata
entry count reconciled on unlock.

## 5. Recovery and password surfaces

- Recovery fingerprint currently stores identifying mnemonic material
  in plaintext keyring metadata; replace with a non-secret identifier.
- Warn (or refuse) when master password / recovery phrase is supplied
  via argv or environment.
- Minimum master-password strength gate beyond length 8.

Acceptance criteria: no mnemonic words persisted; CLI warnings tested;
docs updated.

## 6. FIDO2 hardware verification

CI verifies the software authenticator only. Publish a named physical
YubiKey test report (device, firmware, commands, date) and keep
"experimental, software-verified" language until then. PIN via
environment variable should warn or be removed.

## 7. Dependency and release hygiene

- Prune unused direct dependencies; re-verify each `.cargo/audit.toml`
  waiver per release with reachability notes.
- Verify Homebrew, release tarballs, and (when published) crates.io
  installs end-to-end on clean machines; record results in the
  release notes.
- Commission a focused external review (crypto, session, daemon, MCP)
  before any "use for real credentials" language.
