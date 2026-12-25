//! End-to-end CLI tests driving the REAL compiled `vaultic` binary.
//!
//! This is the **behavioral golden master** for the CLI. It feeds argv into the
//! shipped binary and asserts on exit code + stdout/stderr — nothing more. It
//! deliberately depends on NOTHING internal (no `use vaultic::...`), so it will
//! keep guarding the Wave 2 `src/cli/mod.rs` decomposition: if a handler's
//! observable behavior changes, a test here fails, even as the internal module
//! layout is rearranged underneath it.
//!
//! ## Hermetic isolation (why every command goes through [`TestVault`])
//!
//! Two pieces of state are NOT addressed by `--vault`:
//!   * the session file lives at `$HOME/.vaultic/.session`
//!     (`src/session/mod.rs`), derived from `$HOME`, independent of `--vault`;
//!   * the agent socket the CLI probes lives under the per-user cache/runtime
//!     dir (`src/agent/paths.rs`) — `$HOME/Library/Caches` on macOS,
//!     `$XDG_RUNTIME_DIR` / `$XDG_CACHE_HOME` on Linux.
//!
//! So every `Command` gets a private `$HOME` **and** private `$XDG_*` dirs in a
//! fresh tempdir. That makes each test's session file unique (no cross-test or
//! developer-session collisions under `cargo test`'s default threading) and
//! guarantees we never attach to a real `vaultic-agent` the developer is
//! running — probing a nonexistent socket simply falls through to the local
//! session path.
//!
//! One more piece of state is NOT keyed by `$HOME`: the CH-1 keychain session
//! secret (`src/session/keychain.rs`) uses a fixed OS-keychain entry, so
//! parallel tests would race to write it and would share state with the
//! developer's real vaultic. Every `Command` therefore sets
//! `VAULTIC_SESSION_NO_KEYCHAIN=1`, which opts the session out of the keychain
//! and onto the `$HOME`-isolated machine-only derivation — keeping the harness
//! fully deterministic and keychain-free.
//!
//! The master password is supplied non-interactively via `VAULTIC_PASSWORD`
//! (wired on `init`/`unlock` in `src/cli/mod.rs`), so no PTY is required.

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::{contains, is_match};
use std::path::PathBuf;
use tempfile::TempDir;

/// Correct master password used by [`TestVault`]. Must be >= 8 chars (enforced
/// by the `init` handler).
const PASSWORD: &str = "correct-horse-battery-staple";

/// A fully isolated vault + home for one test. Every [`Command`] it builds is
/// pinned to private `$HOME`/`$XDG_*` dirs and `--vault`, so tests are
/// hermetic and safe to run in parallel.
struct TestVault {
    // Held to keep the tempdirs alive for the test's lifetime.
    _home_dir: TempDir,
    _vault_dir: TempDir,
    home: PathBuf,
    vault: PathBuf,
}

impl TestVault {
    fn new() -> Self {
        let home_dir = TempDir::new().expect("create home tempdir");
        let vault_dir = TempDir::new().expect("create vault tempdir");
        let home = home_dir.path().to_path_buf();
        // A path *inside* the vault tempdir, so the sled DB is created fresh
        // and the tempdir cleans it up.
        let vault = vault_dir.path().join("vault");
        Self {
            home,
            vault,
            _home_dir: home_dir,
            _vault_dir: vault_dir,
        }
    }

    /// A base command with full env isolation and `--vault` set, but no
    /// subcommand yet.
    fn base(&self) -> Command {
        let mut cmd = Command::cargo_bin("vaultic").expect("locate vaultic binary");
        cmd.env("HOME", &self.home)
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_RUNTIME_DIR", self.home.join("run"))
            .env("VAULTIC_PASSWORD", PASSWORD)
            // Opt out of the OS keychain: the CH-1 keychain session secret lives
            // at a FIXED entry (service "vaultic", account "session-secret-v1")
            // that is NOT isolated by $HOME, so parallel tests on a fresh
            // keychain would race to write it and would share state with the
            // developer's real vaultic. This env var makes the session use the
            // machine-only (v1) derivation and touch no shared keychain state,
            // keeping the harness hermetic and deterministic (see
            // `src/session/mod.rs::SESSION_NO_KEYCHAIN_ENV`).
            .env("VAULTIC_SESSION_NO_KEYCHAIN", "1")
            // Keep output deterministic regardless of the developer's shell.
            .env_remove("VAULTIC_DEBUG")
            .env_remove("NO_COLOR")
            .arg("--vault")
            .arg(&self.vault);
        cmd
    }

    /// A command with the given subcommand args appended.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = self.base();
        cmd.args(args);
        cmd
    }

    /// Create the vault and open a CLI session. Used by flows that assume an
    /// unlocked vault.
    fn init_and_unlock(&self) {
        self.cmd(&["init", "-n", "TestVault"]).assert().success();
        self.cmd(&["unlock"]).assert().success();
    }
}

/// Full happy-path lifecycle through the shipped binary, asserting behavior at
/// every step: init -> unlock -> add (with all the common flags) -> list ->
/// get (masked by default; plaintext only on request) -> delete -> list.
#[test]
fn lifecycle_add_get_delete() {
    let v = TestVault::new();

    // init
    v.cmd(&["init", "-n", "TestVault"])
        .assert()
        .success()
        .stdout(contains("Vault created"));

    // unlock creates a session
    v.cmd(&["unlock"])
        .assert()
        .success()
        .stdout(contains("Vault unlocked"));

    // add, exercising --username/--password/--url/--field/--notes/--favorite
    v.cmd(&[
        "add",
        "GitHub",
        "--username",
        "octocat",
        "--password",
        "s3cr3t-pw",
        "--url",
        "https://github.com",
        "--field",
        "api=abc123",
        "--notes",
        "launch codes",
        "--favorite",
    ])
    .assert()
    .success()
    .stdout(contains("Entry 'GitHub' added"))
    .stdout(contains("Username: octocat"));

    // list shows the entry name
    v.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("GitHub"));

    // get (default): username + URL present, password MASKED and the plaintext
    // secret must NOT appear anywhere on stdout.
    v.cmd(&["get", "GitHub"])
        .assert()
        .success()
        .stdout(contains("Username: octocat"))
        .stdout(contains("URL: https://github.com"))
        .stdout(contains("Password:"))
        .stdout(contains("s3cr3t-pw").not());

    // get --show reveals the password.
    v.cmd(&["get", "GitHub", "--show"])
        .assert()
        .success()
        .stdout(contains("s3cr3t-pw"));

    // get --field returns a single raw value (used by scripts / git helper).
    v.cmd(&["get", "GitHub", "--field", "password"])
        .assert()
        .success()
        .stdout(contains("s3cr3t-pw"));
    v.cmd(&["get", "GitHub", "--field", "username"])
        .assert()
        .success()
        .stdout(contains("octocat"));
    v.cmd(&["get", "GitHub", "--field", "notes"])
        .assert()
        .success()
        .stdout(contains("launch codes"));
    // Custom field round-trips by name.
    v.cmd(&["get", "GitHub", "--field", "api"])
        .assert()
        .success()
        .stdout(contains("abc123"));

    // delete --force removes it without an interactive confirmation.
    v.cmd(&["delete", "GitHub", "--force"])
        .assert()
        .success()
        .stdout(contains("Deleted 'GitHub'"));

    // ...and it's gone from the list.
    v.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("GitHub").not());
}

/// Export to JSON, verify the on-disk artifact, then import a Bitwarden export
/// into a brand-new vault and confirm the entry round-trips.
///
/// NOTE: the shipped `import` command does not accept Vaultic's own JSON export
/// (`import --format json` is rejected — see `Commands::Import`), so a literal
/// JSON export->import loop is not a supported path through the binary. We
/// therefore golden-master the two real handlers independently: the JSON
/// *export* writer (artifact exists + parses + contains the entry) and the
/// *import* reader (Bitwarden fixture lands in a fresh vault and is readable).
#[test]
fn export_json_and_import_bitwarden_roundtrip() {
    // --- export side ---
    let src = TestVault::new();
    src.init_and_unlock();
    src.cmd(&[
        "add",
        "ExportMe",
        "--username",
        "exporter",
        "--password",
        "export-pw-1",
        "--url",
        "https://export.example",
    ])
    .assert()
    .success();

    let json_path = src.vault.with_extension("export.json");
    let json_str = json_path.to_str().unwrap();
    src.cmd(&["export", json_str, "--format", "json"])
        .assert()
        .success()
        .stdout(contains("Exported 1 entries"));

    // Artifact exists, is valid JSON, and carries the entry.
    let raw = std::fs::read_to_string(&json_path).expect("export file exists");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("export is valid JSON");
    let names: Vec<&str> = parsed["entries"]
        .as_array()
        .expect("entries array")
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert!(
        names.contains(&"ExportMe"),
        "exported JSON should contain the entry, got names: {names:?}"
    );

    // --- import side: a fresh vault with a DIFFERENT home/key ---
    let dst = TestVault::new();
    dst.init_and_unlock();

    let bw_path = dst.vault.with_extension("bitwarden.json");
    std::fs::write(
        &bw_path,
        r#"{"items":[{"name":"ImportedSite","type":1,"notes":"imported note",
        "login":{"username":"importuser","password":"import-pw-123",
        "uris":[{"uri":"https://imported.example"}],"totp":null}}]}"#,
    )
    .expect("write bitwarden fixture");

    dst.cmd(&["import", bw_path.to_str().unwrap(), "--format", "bitwarden"])
        .assert()
        .success()
        .stdout(contains("Imported 1 entries"));

    dst.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("ImportedSite"));

    // The imported secret is retrievable through the real get handler.
    dst.cmd(&["get", "ImportedSite", "--field", "password"])
        .assert()
        .success()
        .stdout(contains("import-pw-123"));
    dst.cmd(&["get", "ImportedSite", "--field", "username"])
        .assert()
        .success()
        .stdout(contains("importuser"));
}

/// `add --totp-secret` configures a TOTP, and `totp show` renders a 6-digit
/// code plus a countdown.
#[test]
fn totp_add_and_show() {
    let v = TestVault::new();
    v.init_and_unlock();

    // A password is required non-interactively; the point here is the TOTP.
    v.cmd(&[
        "add",
        "TotpSvc",
        "--password",
        "pw",
        "--totp-secret",
        "JBSWY3DPEHPK3PXP",
    ])
    .assert()
    .success()
    .stdout(contains("TOTP: configured"));

    // Rendered as "NNN NNN  [progress]  Ns remaining".
    v.cmd(&["totp", "show", "TotpSvc"])
        .assert()
        .success()
        .stdout(is_match(r"\d{3} \d{3}").unwrap())
        .stdout(contains("remaining"));
}

/// `edit` is an interactive handler (dialoguer prompts need a TTY), so its
/// *persistence* cannot be driven non-interactively through the binary. We
/// still golden-master the part that CAN be observed black-box: the handler
/// loads the session, resolves the query to a real entry, and begins editing
/// it. A regression in session-load or entry lookup for `edit` breaks this.
#[test]
fn edit_resolves_existing_entry() {
    let v = TestVault::new();
    v.init_and_unlock();
    v.cmd(&["add", "EditMe", "--password", "pw"])
        .assert()
        .success();

    // Found: the handler announces it is editing the resolved entry before it
    // reaches the first interactive prompt.
    v.cmd(&["edit", "EditMe"])
        .assert()
        .stdout(contains("Editing 'EditMe'"));

    // Not found: the lookup reports no match (on stderr via the error helper).
    v.cmd(&["edit", "does-not-exist"])
        .assert()
        .stderr(contains("No entry found matching"));
}

/// `edit` PERSISTENCE through the binary — currently NOT runnable black-box.
///
/// INTENT: feed stdin lines for every non-password prompt, answer "n" to
/// "Change password?" (skipping the password TTY path), and prove the edits
/// round-trip through a follow-up `get`, closing the Wave-2 edit-handler
/// persistence coverage gap for everything except the password field.
///
/// BLOCKER (why `#[ignore]`): the `edit` handler's prompts are `dialoguer`
/// `Input`/`Confirm`, and dialoguer 0.11 (`input.rs::interact_text_on`,
/// `confirm.rs::interact_on`) unconditionally returns `NotConnected "not a
/// terminal"` when `Term::stderr()` is not a TTY — it does NOT fall back to
/// reading piped stdin. Under `assert_cmd` stdio is piped, so the handler fails
/// at the first `Input` ("Name") before any persistence happens. Driving it
/// needs a PTY-backed harness (a new dev-dependency, e.g. `rexpect`/
/// `portable-pty`), which is out of scope for this PR's allowed files. The test
/// body below is kept, with the verified prompt order, as the ready-to-enable
/// golden master: drop `#[ignore]` once a PTY helper allocates a terminal for
/// the child's stderr+stdin.
///
/// Prompt order in the `edit` handler (`src/cli/mod.rs`), one stdin line each:
///   1. Name (Input)                    2. Username (Input)
///   3. "Change password?" (Confirm)    4. URL (Input)
///   5. Tags (Input)                    6. Folder (Input)
///   7. "Favorite?" (Confirm)
#[test]
#[ignore = "dialoguer 0.11 rejects non-TTY stderr; needs a PTY harness (see doc comment)"]
fn edit_persists_non_password_fields() {
    let v = TestVault::new();
    v.init_and_unlock();
    v.cmd(&[
        "add",
        "EditTarget",
        "--username",
        "before-user",
        "--url",
        "https://before.example",
        "--password",
        "pw",
    ])
    .assert()
    .success();

    // Keep the name, change username + URL, skip the password, keep tags/folder,
    // decline favorite.
    let stdin = concat!(
        "EditTarget\n",            // Name: keep
        "after-user\n",            // Username: change
        "n\n",                     // Change password? -> no (skip TTY path)
        "https://after.example\n", // URL: change
        "\n",                      // Tags: keep (empty -> default)
        "\n",                      // Folder: keep (empty -> default)
        "n\n",                     // Favorite? -> no
    );
    v.cmd(&["edit", "EditTarget"])
        .write_stdin(stdin)
        .assert()
        .success()
        .stdout(contains("Updated 'EditTarget'"));

    // The edits PERSISTED: a fresh `get` reads the new values, not the old ones.
    v.cmd(&["get", "EditTarget", "--field", "username"])
        .assert()
        .success()
        .stdout(contains("after-user"))
        .stdout(contains("before-user").not());
    v.cmd(&["get", "EditTarget", "--field", "url"])
        .assert()
        .success()
        .stdout(contains("https://after.example"))
        .stdout(contains("https://before.example").not());
}

/// Wrong master password: non-zero exit, and no stored plaintext secret leaks
/// to stdout.
#[test]
fn wrong_password_fails_without_leaking_secret() {
    let v = TestVault::new();
    v.init_and_unlock();
    v.cmd(&["add", "Secret", "--password", "do-not-leak-xyz"])
        .assert()
        .success();
    v.cmd(&["lock"]).assert().success();

    v.base()
        .env("VAULTIC_PASSWORD", "totally-wrong-password")
        .arg("unlock")
        .assert()
        .failure()
        .stdout(contains("do-not-leak-xyz").not())
        // Errors go to stderr, so the no-leak guarantee must cover it too.
        .stderr(contains("do-not-leak-xyz").not());
}

/// Operations on a locked vault exit non-zero with a clear message.
#[test]
fn locked_vault_reads_fail() {
    let v = TestVault::new();
    v.init_and_unlock();
    // Store a secret, then lock, so we can also prove the locked-path errors
    // never echo stored plaintext.
    v.cmd(&["add", "Secret", "--password", "do-not-leak-locked"])
        .assert()
        .success();
    v.cmd(&["lock"]).assert().success();

    v.cmd(&["list"])
        .assert()
        .failure()
        .stderr(contains("Vault is locked"))
        .stderr(contains("do-not-leak-locked").not());

    v.cmd(&["get", "Secret"])
        .assert()
        .failure()
        .stderr(contains("Vault is locked"))
        .stderr(contains("do-not-leak-locked").not());
}

/// `unlock` before `init` fails rather than silently creating state.
#[test]
fn unlock_before_init_fails() {
    let v = TestVault::new();
    v.cmd(&["unlock"])
        .assert()
        .failure()
        .stderr(contains("Vault not found"));
}
