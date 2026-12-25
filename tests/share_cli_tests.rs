//! End-to-end CLI tests for `vaultic share create|receive` driving the REAL
//! compiled `vaultic` binary.
//!
//! These prove the full create -> file -> receive round-trip across two
//! independent, fully isolated vaults (Alice and Bob), and that a forged
//! artifact, a share addressed to someone else, and an expired share are each
//! rejected with no state change on the recipient.
//!
//! Isolation mirrors `cli_e2e.rs`: every command gets a private `$HOME` and
//! private `$XDG_*` dirs (so the session file at `$HOME/.vaultic/.session` and
//! the agent socket under the cache/runtime dir are per-test), plus
//! `VAULTIC_SESSION_NO_KEYCHAIN=1` so the session never touches the shared OS
//! keychain, and `VAULTIC_PASSWORD` for non-interactive unlock.

use assert_cmd::Command;
use predicates::prelude::*;
use predicates::str::contains;
use std::path::PathBuf;
use tempfile::TempDir;

const PASSWORD: &str = "correct-horse-battery-staple";

/// A fully isolated vault + home for one participant.
struct TestVault {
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
        let vault = vault_dir.path().join("vault");
        Self {
            home,
            vault,
            _home_dir: home_dir,
            _vault_dir: vault_dir,
        }
    }

    fn base(&self) -> Command {
        let mut cmd = Command::cargo_bin("vaultic").expect("locate vaultic binary");
        cmd.env("HOME", &self.home)
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_RUNTIME_DIR", self.home.join("run"))
            .env("VAULTIC_PASSWORD", PASSWORD)
            .env("VAULTIC_SESSION_NO_KEYCHAIN", "1")
            .env_remove("VAULTIC_DEBUG")
            .env_remove("NO_COLOR")
            .arg("--vault")
            .arg(&self.vault);
        cmd
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut cmd = self.base();
        cmd.args(args);
        cmd
    }

    fn init_and_unlock(&self) {
        self.cmd(&["init", "-n", "TestVault"]).assert().success();
        self.cmd(&["unlock"]).assert().success();
    }

    /// Materialize this vault's own keypair (non-interactive `identity show`)
    /// and return its fingerprint.
    fn materialize_identity(&self) -> String {
        let out = self.cmd(&["identity", "show"]).assert().success();
        let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        parse_fingerprint(&stdout)
    }

    /// The base64 exported identity string (`identity export`).
    fn export_identity(&self) -> String {
        let out = self.cmd(&["identity", "export"]).assert().success();
        let stdout = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        // The exported blob is the single long base64 token on its own line.
        stdout
            .lines()
            .map(str::trim)
            .find(|l| l.len() > 40 && !l.contains(' '))
            .expect("exported identity token on its own line")
            .to_string()
    }
}

/// Pull the "Fingerprint: <hex>" value out of `identity show` output.
fn parse_fingerprint(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix("Fingerprint:"))
        .map(|s| s.trim().to_string())
        .expect("identity show prints a fingerprint")
}

/// Set up Alice and Bob with materialized identities and Bob trusted by Alice.
/// Returns (alice, bob, bob_fingerprint).
fn alice_and_bob() -> (TestVault, TestVault, String) {
    let alice = TestVault::new();
    let bob = TestVault::new();
    alice.init_and_unlock();
    bob.init_and_unlock();

    alice.materialize_identity();
    let bob_fp = bob.materialize_identity();

    // Alice trusts Bob by importing his exported identity.
    let bob_identity = bob.export_identity();
    alice
        .cmd(&["identity", "add", "Bob", &bob_identity])
        .assert()
        .success();

    (alice, bob, bob_fp)
}

/// Full create -> file -> receive round-trip imports the entry with the correct
/// secret, username, TOTP, and `imported` tag.
#[test]
fn share_create_file_receive_roundtrip() {
    let (alice, bob, bob_fp) = alice_and_bob();

    // Alice adds a feature-rich entry.
    alice
        .cmd(&[
            "add",
            "SharedGitHub",
            "--username",
            "octocat",
            "--password",
            "s3cr3t-pw",
            "--totp-secret",
            "JBSWY3DPEHPK3PXP",
        ])
        .assert()
        .success();

    // Alice writes a share artifact to a file in her home dir.
    let share_path = alice.home.join("s.vshare");
    let share_str = share_path.to_str().unwrap();
    alice
        .cmd(&[
            "share",
            "create",
            "SharedGitHub",
            "--to",
            &bob_fp,
            "--out",
            share_str,
        ])
        .assert()
        .success()
        .stdout(contains("Wrote share artifact"));
    assert!(share_path.is_file(), "share artifact must exist on disk");

    // Bob receives it (file path auto-detected).
    bob.cmd(&["share", "receive", share_str])
        .assert()
        .success()
        .stdout(contains("imported"));

    // The shared secret, username, and TOTP round-trip through Bob's vault.
    bob.cmd(&["get", "SharedGitHub", "--field", "password"])
        .assert()
        .success()
        .stdout(contains("s3cr3t-pw"));
    bob.cmd(&["get", "SharedGitHub", "--field", "username"])
        .assert()
        .success()
        .stdout(contains("octocat"));
    bob.cmd(&["totp", "show", "SharedGitHub"])
        .assert()
        .success()
        .stdout(contains("remaining"));

    // The imported tag is applied (list filtered by it shows the entry).
    bob.cmd(&["list", "--tags", "imported"])
        .assert()
        .success()
        .stdout(contains("SharedGitHub"));
}

/// A tampered artifact is refused via the sender-verification path, and no
/// entry is written to the recipient's vault.
#[test]
fn share_receive_rejects_forged_artifact() {
    let (alice, bob, bob_fp) = alice_and_bob();

    alice
        .cmd(&["add", "ForgedTarget", "--password", "do-not-leak-forge"])
        .assert()
        .success();

    let share_path = alice.home.join("forge.vshare");
    let share_str = share_path.to_str().unwrap();
    alice
        .cmd(&[
            "share",
            "create",
            "ForgedTarget",
            "--to",
            &bob_fp,
            "--out",
            share_str,
        ])
        .assert()
        .success();

    // Flip a byte well inside the ciphertext region (past the 5-byte
    // magic+version frame and the entry_id + length prefix), so the signed
    // transcript no longer matches and verify_sender rejects it.
    let mut bytes = std::fs::read(&share_path).expect("read share artifact");
    assert!(bytes.len() > 60, "artifact unexpectedly small");
    bytes[45] ^= 0xFF;
    std::fs::write(&share_path, &bytes).expect("rewrite tampered artifact");

    bob.cmd(&["share", "receive", share_str])
        .assert()
        .failure()
        .stderr(contains("verification failed"))
        // The refusal must never echo the stored plaintext.
        .stderr(contains("do-not-leak-forge").not());

    // Nothing was imported.
    bob.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("ForgedTarget").not());
}

/// A share addressed to a different fingerprint is refused (NotAuthorized), and
/// nothing is imported.
#[test]
fn share_receive_rejects_wrong_recipient() {
    let (alice, bob, _bob_fp) = alice_and_bob();

    // A third party Carol, trusted by Alice — the share will target her.
    let carol = TestVault::new();
    carol.init_and_unlock();
    let carol_fp = carol.materialize_identity();
    let carol_identity = carol.export_identity();
    alice
        .cmd(&["identity", "add", "Carol", &carol_identity])
        .assert()
        .success();

    alice
        .cmd(&["add", "NotForBob", "--password", "pw-not-for-bob"])
        .assert()
        .success();

    let share_path = alice.home.join("carol.vshare");
    let share_str = share_path.to_str().unwrap();
    alice
        .cmd(&[
            "share",
            "create",
            "NotForBob",
            "--to",
            &carol_fp,
            "--out",
            share_str,
        ])
        .assert()
        .success();

    // Bob (not the recipient) is refused.
    bob.cmd(&["share", "receive", share_str])
        .assert()
        .failure()
        .stderr(contains("Not authorized"));

    bob.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("NotForBob").not());
}

/// An expired share is refused, and nothing is imported.
#[test]
fn share_receive_rejects_expired_share() {
    let (alice, bob, bob_fp) = alice_and_bob();

    alice
        .cmd(&["add", "ExpiredEntry", "--password", "pw-expired"])
        .assert()
        .success();

    // `--expires 0` sets expiry to creation time; by the time the separate
    // receive process runs, it is in the past.
    let share_path = alice.home.join("expired.vshare");
    let share_str = share_path.to_str().unwrap();
    alice
        .cmd(&[
            "share",
            "create",
            "ExpiredEntry",
            "--to",
            &bob_fp,
            "--expires",
            "0",
            "--out",
            share_str,
        ])
        .assert()
        .success();

    bob.cmd(&["share", "receive", share_str])
        .assert()
        .failure()
        .stderr(contains("expired"));

    bob.cmd(&["list"])
        .assert()
        .success()
        .stdout(contains("ExpiredEntry").not());
}

/// The `open` alias is accepted for `receive`.
#[test]
fn share_open_alias_works() {
    let (alice, bob, bob_fp) = alice_and_bob();

    alice
        .cmd(&["add", "AliasEntry", "--password", "alias-pw"])
        .assert()
        .success();

    let share_path = alice.home.join("alias.vshare");
    let share_str = share_path.to_str().unwrap();
    alice
        .cmd(&[
            "share",
            "create",
            "AliasEntry",
            "--to",
            &bob_fp,
            "--out",
            share_str,
        ])
        .assert()
        .success();

    bob.cmd(&["share", "open", share_str]).assert().success();
    bob.cmd(&["get", "AliasEntry", "--field", "password"])
        .assert()
        .success()
        .stdout(contains("alias-pw"));
}
