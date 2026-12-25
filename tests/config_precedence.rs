//! End-to-end tests for `vaultic config` and the CLI > env > file > default
//! precedence of the persistent configuration, driving the REAL compiled
//! `vaultic` binary.
//!
//! ## Why discover the config path at runtime
//!
//! The config file lives at `dirs::config_dir()/vaultic/config.toml`, which is
//! `$XDG_CONFIG_HOME/vaultic/...` on Linux but `$HOME/Library/Application
//! Support/vaultic/...` on macOS. To stay platform-agnostic *and* hermetic,
//! every test pins both `$HOME` and `$XDG_CONFIG_HOME` into a fresh tempdir and
//! then asks the binary itself (`config path`) where the file belongs before
//! writing it — so the test never touches the developer's real config, on any
//! OS.
//!
//! Each test also scrubs the ambient `VAULTIC_*` config env vars so a stray
//! export in the developer's shell can't perturb the precedence assertions, and
//! sets them explicitly only in the env-layer cases.

use assert_cmd::Command;
use predicates::str::contains;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

/// A fully isolated `$HOME` + `$XDG_CONFIG_HOME` for one test.
struct Env {
    _home: TempDir,
    home: PathBuf,
    xdg_config: PathBuf,
}

impl Env {
    fn new() -> Self {
        let home = TempDir::new().expect("create home tempdir");
        let home_path = home.path().to_path_buf();
        let xdg_config = home_path.join("xdg-config");
        Self {
            home: home_path,
            xdg_config,
            _home: home,
        }
    }

    /// A base command with env isolation but no subcommand yet. All config env
    /// vars are removed so only what a test sets explicitly takes effect.
    fn base(&self) -> Command {
        let mut cmd = Command::cargo_bin("vaultic").expect("locate vaultic binary");
        cmd.env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("XDG_RUNTIME_DIR", self.home.join("run"))
            .env("VAULTIC_SESSION_NO_KEYCHAIN", "1")
            .env_remove("VAULTIC_VAULT")
            .env_remove("VAULTIC_THEME")
            .env_remove("VAULTIC_CLIPBOARD_CLEAR_SECS")
            .env_remove("VAULTIC_KDF_PROFILE")
            .env_remove("VAULTIC_OLLAMA_URL")
            .env_remove("VAULTIC_OLLAMA_MODEL")
            .env_remove("VAULTIC_DEBUG")
            .env_remove("NO_COLOR");
        cmd
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = self.base();
        c.args(args);
        c
    }

    /// Ask the binary where its config file lives (platform-agnostic).
    fn config_path(&self) -> PathBuf {
        let out = self
            .cmd(&["config", "path"])
            .output()
            .expect("run config path");
        assert!(out.status.success(), "config path should succeed");
        let s = String::from_utf8(out.stdout).expect("utf8 path");
        PathBuf::from(s.trim())
    }

    /// Write raw TOML to wherever the binary expects its config file.
    fn write_config(&self, body: &str) {
        let p = self.config_path();
        fs::create_dir_all(p.parent().unwrap()).expect("create config parent");
        fs::write(&p, body).expect("write config");
    }
}

// --- per-key precedence: clipboard.clear_secs ---------------------------------

#[test]
fn default_when_no_file_and_no_env() {
    let env = Env::new();
    env.cmd(&["config", "get", "clipboard.clear_secs"])
        .assert()
        .success()
        .stdout(contains("clipboard.clear_secs = 30 (default)"));
}

#[test]
fn file_overrides_default() {
    let env = Env::new();
    env.write_config("clipboard_clear_secs = 45\n");
    env.cmd(&["config", "get", "clipboard.clear_secs"])
        .assert()
        .success()
        .stdout(contains("clipboard.clear_secs = 45 (file)"));
}

#[test]
fn env_overrides_file() {
    let env = Env::new();
    env.write_config("clipboard_clear_secs = 45\n");
    env.cmd(&["config", "get", "clipboard.clear_secs"])
        .env("VAULTIC_CLIPBOARD_CLEAR_SECS", "99")
        .assert()
        .success()
        .stdout(contains("clipboard.clear_secs = 99 (env)"));
}

// --- per-key precedence across all four layers: vault.path --------------------
//
// vault.path is the one key with a global CLI flag (`--vault`), so it can
// exercise the full cli > env > file > default chain end to end.

#[test]
fn vault_path_default_is_not_set() {
    let env = Env::new();
    env.cmd(&["config", "get", "vault.path"])
        .assert()
        .success()
        .stdout(contains("vault.path = (not set) (default)"));
}

#[test]
fn vault_path_file_then_env_then_cli() {
    let env = Env::new();
    env.write_config("default_vault_path = \"/from/file\"\n");

    // file layer
    env.cmd(&["config", "get", "vault.path"])
        .assert()
        .success()
        .stdout(contains("vault.path = /from/file (file)"));

    // env overrides file
    env.cmd(&["config", "get", "vault.path"])
        .env("VAULTIC_VAULT", "/from/env")
        .assert()
        .success()
        .stdout(contains("vault.path = /from/env (env)"));

    // cli (--vault) overrides env and file
    env.cmd(&["--vault", "/from/cli", "config", "get", "vault.path"])
        .env("VAULTIC_VAULT", "/from/env")
        .assert()
        .success()
        .stdout(contains("vault.path = /from/cli (cli)"));
}

// --- set / unset persistence --------------------------------------------------

#[test]
fn set_persists_across_process_restarts() {
    let env = Env::new();
    // A separate process writes the value...
    env.cmd(&["config", "set", "theme", "dracula"])
        .assert()
        .success()
        .stdout(contains("Set theme = dracula"));

    // ...and a fresh process reads it back from disk.
    env.cmd(&["config", "get", "theme"])
        .assert()
        .success()
        .stdout(contains("theme = dracula (file)"));
}

#[test]
fn unset_restores_default() {
    let env = Env::new();
    env.cmd(&["config", "set", "theme", "dracula"])
        .assert()
        .success();
    env.cmd(&["config", "unset", "theme"]).assert().success();
    env.cmd(&["config", "get", "theme"])
        .assert()
        .success()
        .stdout(contains("theme = default (default)"));
}

#[test]
fn list_shows_all_keys_with_source() {
    let env = Env::new();
    env.write_config("clipboard_clear_secs = 45\n");
    env.cmd(&["config", "list"])
        .assert()
        .success()
        .stdout(contains("ollama.url"))
        .stdout(contains("ollama.model"))
        .stdout(contains("clipboard.clear_secs"))
        .stdout(contains("kdf.profile"))
        .stdout(contains("theme"))
        .stdout(contains("vault.path"))
        // the one key set in the file is credited to the file layer
        .stdout(contains("45"))
        .stdout(contains("(file)"))
        // untouched keys read as default
        .stdout(contains("(default)"));
}

// --- --json -------------------------------------------------------------------

#[test]
fn json_output_for_get() {
    let env = Env::new();
    env.cmd(&["--json", "config", "get", "clipboard.clear_secs"])
        .assert()
        .success()
        .stdout(contains("\"value\": \"30\""))
        .stdout(contains("\"source\": \"default\""));
}

#[test]
fn json_output_for_list() {
    let env = Env::new();
    env.cmd(&["--json", "config", "list"])
        .assert()
        .success()
        .stdout(contains("\"ollama.url\""))
        .stdout(contains("\"source\""));
}

// --- failure modes (clear, non-zero, no panic) --------------------------------

#[test]
fn malformed_config_fails_clearly() {
    let env = Env::new();
    env.write_config("this is = not valid = toml\n");
    env.cmd(&["config", "list"])
        .assert()
        .failure()
        .stderr(contains("invalid TOML"));
}

#[test]
fn unknown_key_fails_clearly() {
    let env = Env::new();
    env.cmd(&["config", "get", "bogus.key"])
        .assert()
        .failure()
        .stderr(contains("unknown config key"));
}

#[test]
fn bad_value_fails_clearly() {
    let env = Env::new();
    env.cmd(&["config", "set", "clipboard.clear_secs", "notanumber"])
        .assert()
        .failure()
        .stderr(contains("invalid value"));
}

#[test]
fn unknown_theme_value_fails_clearly() {
    let env = Env::new();
    env.cmd(&["config", "set", "theme", "neon"])
        .assert()
        .failure()
        .stderr(contains("invalid value"));
}
