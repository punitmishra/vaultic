//! Security-invariant tests for the headline issue-#47 property across the
//! persistent-config wiring: a **config- or env-supplied** non-loopback
//! plain-HTTP `ollama.url` must STILL be refused by the AI endpoint-safety gate
//! (`PasswordAi::ensure_endpoint_safe`, exercised here through its `#[doc(hidden)]`
//! `endpoint_safety_check` shim) *before any network use* — the config layer must
//! not become a way to smuggle vault metadata to a remote host in cleartext.
//!
//! ## Why this is a library test, not a `vaultic …` subprocess test
//!
//! The CLI commands that reach the AI endpoint (`suggest --analyze`,
//! `suggest --check-breaches`) intentionally *swallow* a failed AI query so a
//! misconfigured backend never aborts the rule-based analysis — see
//! `src/cli/handlers/ai.rs` (`if let Ok(..) = rt.block_on(ai.analyze_vault(..))`)
//! and `analyze_vault` itself (`if let Ok(ai_suggestions) = …`). As a result the
//! refusal is *silent* at the process boundary: the command still exits `0`. So
//! an exit-code assertion against the compiled binary would prove nothing about
//! the gate. Instead we drive the exact same wiring the CLI uses —
//! `VaulticConfig` → effective `ollama.url` → the endpoint-safety gate — at the
//! library level, where the refusal is observable and deterministic (the gate
//! fires before any socket is opened, so no real Ollama is needed).
//!
//! Each test scrubs the ambient `VAULTIC_OLLAMA_*` vars so a stray developer
//! export can't perturb the precedence, and restores them afterward.

use std::sync::{Mutex, MutexGuard};

use vaultic::ai::PasswordAi;
use vaultic::config::{CliOverrides, VaulticConfig};

const UNSAFE_URL: &str = "http://10.0.0.5:11434"; // non-loopback, plain HTTP
const LOOPBACK_URL: &str = "http://127.0.0.1:11434"; // loopback, plain HTTP (allowed)

/// These tests mutate process-global env vars, so they must not run
/// concurrently with one another (cargo runs tests in a file in parallel by
/// default). Each test holds this lock for its whole body.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Scrub the env vars that feed the AI-endpoint config for the duration of a
/// test, restoring whatever was there on drop so tests stay hermetic and don't
/// leak state into one another.
struct ScrubbedAiEnv {
    saved: Vec<(&'static str, Option<String>)>,
}

impl ScrubbedAiEnv {
    fn new() -> Self {
        let keys = [
            "VAULTIC_OLLAMA_URL",
            "VAULTIC_OLLAMA_MODEL",
            "VAULTIC_ALLOW_INSECURE_AI",
        ];
        let saved = keys
            .iter()
            .map(|k| {
                let prev = std::env::var(k).ok();
                std::env::remove_var(k);
                (*k, prev)
            })
            .collect();
        Self { saved }
    }

    fn set(&self, key: &str, val: &str) {
        std::env::set_var(key, val);
    }
}

impl Drop for ScrubbedAiEnv {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

/// The exact URL that the CLI's `effective_ai_backend()` would hand to the gate,
/// given a config base plus CLI overrides, honoring the env layer in between.
fn effective_ollama_url(base: VaulticConfig, cli: &CliOverrides) -> String {
    VaulticConfig::effective_from(base, cli).ollama_url
}

// --- the #47 invariant: a config-supplied unsafe URL is refused ---------------

/// A **file-supplied** (config.toml) non-loopback plain-HTTP `ollama.url` must
/// (a) propagate through the config layer unchanged (the wiring) and (b) be
/// refused by the endpoint-safety gate before any network use (the invariant).
#[test]
fn file_supplied_unsafe_ollama_url_is_refused_by_gate() {
    let _lock = env_guard();
    let _env = ScrubbedAiEnv::new();

    // A config file that sets an unsafe endpoint, loaded the same way the app
    // loads its on-disk config.
    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_path = tmp.path().join("config.toml");
    std::fs::write(&cfg_path, format!("ollama_url = \"{UNSAFE_URL}\"\n")).expect("write config");
    let base = VaulticConfig::load_from(&cfg_path).expect("load config");

    // Wiring: the file value survives into the effective config (no env/CLI
    // override in play).
    let url = effective_ollama_url(base, &CliOverrides::default());
    assert_eq!(url, UNSAFE_URL, "config file ollama.url should propagate");

    // Invariant: the gate refuses it, with the cleartext-leak refusal message.
    let err = PasswordAi::endpoint_safety_check(&url)
        .expect_err("non-loopback plain-HTTP config URL must be refused");
    assert!(
        err.contains("Refusing to send vault metadata") && err.contains("plain HTTP"),
        "unexpected refusal message: {err}"
    );
    assert!(
        err.contains(UNSAFE_URL),
        "refusal should name the offending URL"
    );
}

/// An **env-supplied** (`VAULTIC_OLLAMA_URL`) non-loopback plain-HTTP endpoint
/// must likewise propagate through the env layer and be refused by the gate.
#[test]
fn env_supplied_unsafe_ollama_url_is_refused_by_gate() {
    let _lock = env_guard();
    let env = ScrubbedAiEnv::new();
    env.set("VAULTIC_OLLAMA_URL", UNSAFE_URL);

    // Wiring: env overrides the (default-loopback) base.
    let url = effective_ollama_url(VaulticConfig::default(), &CliOverrides::default());
    assert_eq!(
        url, UNSAFE_URL,
        "VAULTIC_OLLAMA_URL should override the default"
    );

    // Invariant: still refused — the env layer is not an escape hatch.
    let err = PasswordAi::endpoint_safety_check(&url)
        .expect_err("non-loopback plain-HTTP env URL must be refused");
    assert!(
        err.contains("Refusing to send vault metadata") && err.contains("plain HTTP"),
        "unexpected refusal message: {err}"
    );
}

// --- positive counterpart: a loopback URL is accepted by the gate -------------

/// The gate must NOT refuse a loopback plain-HTTP endpoint supplied via config:
/// local Ollama is the intended default. (It may still fail to *connect* if no
/// server is listening — that is a separate concern; here we assert only that
/// the safety gate itself accepts it.)
#[test]
fn config_supplied_loopback_url_is_accepted_by_gate() {
    let _lock = env_guard();
    let _env = ScrubbedAiEnv::new();

    let tmp = tempfile::tempdir().expect("tempdir");
    let cfg_path = tmp.path().join("config.toml");
    std::fs::write(&cfg_path, format!("ollama_url = \"{LOOPBACK_URL}\"\n")).expect("write config");
    let base = VaulticConfig::load_from(&cfg_path).expect("load config");

    let url = effective_ollama_url(base, &CliOverrides::default());
    assert_eq!(url, LOOPBACK_URL);

    assert!(
        PasswordAi::endpoint_safety_check(&url).is_ok(),
        "loopback plain-HTTP endpoint must be accepted by the safety gate"
    );

    // The built-in default is also loopback, so an untouched config is accepted.
    let default_url = VaulticConfig::default().ollama_url;
    assert!(
        PasswordAi::endpoint_safety_check(&default_url).is_ok(),
        "default ollama.url ({default_url}) must be accepted by the safety gate"
    );
}
