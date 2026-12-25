//! Persistent user configuration for Vaultic.
//!
//! This module defines [`VaulticConfig`], the on-disk settings file that lets a
//! user override the few behaviours that were previously hardcoded constants:
//! the Ollama endpoint and model, the clipboard auto-clear delay, the KDF
//! profile, the UI theme, and a default vault path.
//!
//! Every field has a documented default equal to the value Vaultic uses today,
//! so an absent or empty config file reproduces the current behaviour exactly.
//!
//! # Format (`$XDG_CONFIG_HOME/vaultic/config.toml`)
//!
//! The file lives at [`VaulticConfig::default_path`], which resolves to
//! `~/.config/vaultic/config.toml` on Linux and
//! `~/Library/Application Support/vaultic/config.toml` on macOS — never a
//! hardcoded literal.
//!
//! ```toml
//! ollama_url = "http://localhost:11434"
//! ollama_model = "llama3.2:3b"
//! clipboard_clear_secs = 30
//! kdf_profile = "standard"
//! theme = "default"
//! # default_vault_path = "/home/me/.vaultic"
//! ```
//!
//! # Precedence
//!
//! [`VaulticConfig::effective`] merges four layers with strict precedence
//! **CLI > environment > file > built-in default**. The file (or default) is
//! the base; environment variables overlay it; explicit CLI overrides win over
//! everything.
//!
//! # Stringly interface
//!
//! For a table-driven `config get/set/unset/list` CLI (wired up in a later
//! wave), [`VaulticConfig::get`], [`set`](VaulticConfig::set),
//! [`unset`](VaulticConfig::unset) and [`iter`](VaulticConfig::iter) operate on
//! the fixed key set in [`CONFIG_KEYS`]. Unknown keys and unparseable values
//! are rejected rather than silently dropped.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default Ollama endpoint, matching `AiBackend::default` in `src/ai/mod.rs`.
const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";
/// Default Ollama model, matching `AiBackend::default` in `src/ai/mod.rs`.
const DEFAULT_OLLAMA_MODEL: &str = "llama3.2:3b";
/// Default clipboard auto-clear delay in seconds.
const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;
/// Default UI theme name.
const DEFAULT_THEME: &str = "default";

/// The fixed, documented set of stringly config keys.
///
/// Each entry maps a dotted CLI key to the struct field it addresses. The CLI
/// `config get/set/unset/list` commands are driven entirely off this table, so
/// adding a key here is the single place a new setting becomes addressable.
pub const CONFIG_KEYS: &[&str] = &[
    "ollama.url",
    "ollama.model",
    "clipboard.clear_secs",
    "kdf.profile",
    "theme",
    "vault.path",
];

/// Errors loading, parsing, or mutating the config.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// An explicit config path was given but no file exists there.
    #[error("config file not found: {0}")]
    NotFound(PathBuf),

    /// The config file could not be read or written.
    #[error("could not access config {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The config file contained invalid TOML.
    #[error("invalid TOML in {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },

    /// A stringly `set` referenced a key outside [`CONFIG_KEYS`].
    #[error("unknown config key: {0}")]
    UnknownKey(String),

    /// A stringly `set` value failed to parse for its key's type.
    #[error("invalid value for {key}: {message}")]
    InvalidValue { key: String, message: String },
}

/// Key-derivation hardness profile.
///
/// `Standard` matches the parameters Vaultic ships with today; `HighSecurity`
/// is a reserved, more-expensive profile for callers who prefer latency over
/// throughput. The serialized form is lowercase (`"standard"` /
/// `"high_security"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KdfProfile {
    /// Current default KDF parameters.
    #[default]
    Standard,
    /// Hardened, more-expensive KDF parameters.
    HighSecurity,
}

impl KdfProfile {
    /// The canonical lowercase string form, as serialized.
    pub fn as_str(self) -> &'static str {
        match self {
            KdfProfile::Standard => "standard",
            KdfProfile::HighSecurity => "high_security",
        }
    }

    /// Parse a profile from its string form, accepting a couple of friendly
    /// spellings. Returns `None` for anything unrecognized.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "standard" => Some(KdfProfile::Standard),
            "high_security" | "high-security" | "highsecurity" => Some(KdfProfile::HighSecurity),
            _ => None,
        }
    }
}

/// The recognized UI themes. A `theme` value is rejected unless it is one of
/// these (mirrors the TUI/GUI themes documented in CLAUDE.md).
pub const VALID_THEMES: &[&str] = &["default", "dracula", "solarized-dark", "monochrome"];

/// Persistent user configuration.
///
/// `#[serde(default)]` means any omitted field falls back to its documented
/// default, so a partial or empty file is always valid and round-trips the
/// built-in defaults. `#[serde(deny_unknown_fields)]` means an unknown or
/// typo'd key (e.g. `ollama_urll`) is a hard parse error rather than being
/// silently ignored — a typo never silently reverts to a default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VaulticConfig {
    /// Ollama endpoint URL. Default: `http://localhost:11434`.
    pub ollama_url: String,
    /// Ollama model tag. Default: `llama3.2:3b`.
    pub ollama_model: String,
    /// Seconds before a copied secret is cleared from the clipboard.
    /// Default: `30`.
    pub clipboard_clear_secs: u64,
    /// Key-derivation hardness profile. Default: [`KdfProfile::Standard`].
    pub kdf_profile: KdfProfile,
    /// UI theme name. Default: `default`.
    pub theme: String,
    /// Optional default vault path. Default: `None` (use the built-in
    /// location / `--vault`).
    pub default_vault_path: Option<String>,
}

impl Default for VaulticConfig {
    fn default() -> Self {
        Self {
            ollama_url: DEFAULT_OLLAMA_URL.to_string(),
            ollama_model: DEFAULT_OLLAMA_MODEL.to_string(),
            clipboard_clear_secs: DEFAULT_CLIPBOARD_CLEAR_SECS,
            kdf_profile: KdfProfile::default(),
            theme: DEFAULT_THEME.to_string(),
            default_vault_path: None,
        }
    }
}

/// CLI-level overrides, one `Option` per overridable field. A `Some` value
/// wins over the environment and file layers in [`VaulticConfig::effective`].
#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub ollama_url: Option<String>,
    pub ollama_model: Option<String>,
    pub clipboard_clear_secs: Option<u64>,
    pub kdf_profile: Option<KdfProfile>,
    pub theme: Option<String>,
    pub default_vault_path: Option<String>,
}

impl VaulticConfig {
    /// The default config path: `$XDG_CONFIG_HOME/vaultic/config.toml`
    /// (`~/.config/vaultic/config.toml` on Linux, `~/Library/Application
    /// Support/vaultic/config.toml` on macOS). `None` if no config dir
    /// resolves. Never hardcode a literal path — always route through here.
    pub fn default_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("vaultic").join("config.toml"))
    }

    /// Load config from an explicit path. The file must exist and parse;
    /// otherwise a typed [`ConfigError`] is returned.
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Err(ConfigError::NotFound(path.to_path_buf()));
        }
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Resolve the on-disk config:
    /// - The default path is used if it exists and parses.
    /// - If it is **absent**, [`VaulticConfig::default`] is returned.
    /// - If it is **present but malformed**, a typed [`ConfigError::Parse`] is
    ///   returned — a typo never silently reverts to defaults.
    pub fn resolve() -> Result<Self, ConfigError> {
        match Self::default_path() {
            Some(p) if p.exists() => Self::load_from(&p),
            _ => Ok(Self::default()),
        }
    }

    /// Serialize to TOML and write to [`default_path`](Self::default_path),
    /// creating the parent directory on demand and restricting the file to
    /// `0600` on Unix.
    pub fn save(&self) -> Result<(), ConfigError> {
        let path = Self::default_path().ok_or_else(|| ConfigError::Io {
            path: PathBuf::from("<config-dir>"),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve a config directory",
            ),
        })?;
        self.save_to(&path)
    }

    /// Serialize to TOML and write to an explicit path, creating the parent
    /// directory on demand and restricting the file to `0600` on Unix.
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let text = toml::to_string_pretty(self).map_err(|e| ConfigError::InvalidValue {
            key: "<serialize>".to_string(),
            message: e.to_string(),
        })?;

        // Create the file with mode 0600 from the start on Unix, so it is never
        // briefly world-readable (writing first and chmod-ing afterward leaves a
        // window where the default umask makes it group/world-readable).
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        file.write_all(text.as_bytes())
            .map_err(|source| ConfigError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(())
    }

    /// Build the effective config by merging four layers with strict
    /// precedence **CLI > env > file > default**.
    ///
    /// The base is the resolved on-disk file (or defaults if absent). Each
    /// recognized environment variable then overlays the base, and finally any
    /// `Some` field in `cli` overlays everything.
    ///
    /// Environment variables: `VAULTIC_OLLAMA_URL`, `VAULTIC_OLLAMA_MODEL`,
    /// `VAULTIC_CLIPBOARD_CLEAR_SECS`, `VAULTIC_KDF_PROFILE`, `VAULTIC_THEME`,
    /// `VAULTIC_VAULT`.
    ///
    /// An unparseable env var (e.g. a non-numeric clipboard delay or unknown
    /// KDF profile) does not abort — the previous value is kept so a stray shell
    /// export never bricks the tool — but a one-line warning naming the
    /// offending variable is printed to stderr so the bad value is not silently
    /// dropped. CLI overrides, which are validated at parse time, are
    /// authoritative.
    pub fn effective(cli: &CliOverrides) -> Self {
        let base = Self::resolve().unwrap_or_default();
        Self::effective_from(base, cli)
    }

    /// Same as [`effective`](Self::effective) but starting from an explicit
    /// base config instead of the resolved on-disk file. Exposed for testing
    /// the precedence logic without touching the real config path.
    pub fn effective_from(base: Self, cli: &CliOverrides) -> Self {
        let mut cfg = base;

        // --- Environment layer ---
        if let Ok(v) = std::env::var("VAULTIC_OLLAMA_URL") {
            if !v.is_empty() {
                cfg.ollama_url = v;
            }
        }
        if let Ok(v) = std::env::var("VAULTIC_OLLAMA_MODEL") {
            if !v.is_empty() {
                cfg.ollama_model = v;
            }
        }
        if let Ok(v) = std::env::var("VAULTIC_CLIPBOARD_CLEAR_SECS") {
            match v.parse::<u64>() {
                Ok(n) => cfg.clipboard_clear_secs = n,
                Err(_) => eprintln!(
                    "vaultic: warning: ignoring VAULTIC_CLIPBOARD_CLEAR_SECS={v:?} \
                     (expected a non-negative integer); keeping previous value"
                ),
            }
        }
        if let Ok(v) = std::env::var("VAULTIC_KDF_PROFILE") {
            match KdfProfile::parse(&v) {
                Some(p) => cfg.kdf_profile = p,
                None => eprintln!(
                    "vaultic: warning: ignoring VAULTIC_KDF_PROFILE={v:?} \
                     (expected one of: standard, high_security); keeping previous value"
                ),
            }
        }
        if let Ok(v) = std::env::var("VAULTIC_THEME") {
            if !v.is_empty() {
                cfg.theme = v;
            }
        }
        if let Ok(v) = std::env::var("VAULTIC_VAULT") {
            if !v.is_empty() {
                cfg.default_vault_path = Some(v);
            }
        }

        // --- CLI layer (highest precedence) ---
        if let Some(v) = &cli.ollama_url {
            cfg.ollama_url = v.clone();
        }
        if let Some(v) = &cli.ollama_model {
            cfg.ollama_model = v.clone();
        }
        if let Some(v) = cli.clipboard_clear_secs {
            cfg.clipboard_clear_secs = v;
        }
        if let Some(v) = cli.kdf_profile {
            cfg.kdf_profile = v;
        }
        if let Some(v) = &cli.theme {
            cfg.theme = v.clone();
        }
        if let Some(v) = &cli.default_vault_path {
            cfg.default_vault_path = Some(v.clone());
        }

        cfg
    }

    /// Read a config value by its dotted key as a string. Returns `None` for an
    /// unknown key or an unset optional (`vault.path`).
    pub fn get(&self, key: &str) -> Option<String> {
        match key {
            "ollama.url" => Some(self.ollama_url.clone()),
            "ollama.model" => Some(self.ollama_model.clone()),
            "clipboard.clear_secs" => Some(self.clipboard_clear_secs.to_string()),
            "kdf.profile" => Some(self.kdf_profile.as_str().to_string()),
            "theme" => Some(self.theme.clone()),
            "vault.path" => self.default_vault_path.clone(),
            _ => None,
        }
    }

    /// Set a config value by its dotted key, validating both the key and the
    /// value. Unknown keys yield [`ConfigError::UnknownKey`]; unparseable
    /// values yield [`ConfigError::InvalidValue`] — nothing is silently
    /// dropped.
    pub fn set(&mut self, key: &str, val: &str) -> Result<(), ConfigError> {
        match key {
            "ollama.url" => self.ollama_url = val.to_string(),
            "ollama.model" => self.ollama_model = val.to_string(),
            "clipboard.clear_secs" => {
                self.clipboard_clear_secs =
                    val.parse::<u64>().map_err(|e| ConfigError::InvalidValue {
                        key: key.to_string(),
                        message: format!("expected a non-negative integer: {e}"),
                    })?;
            }
            "kdf.profile" => {
                self.kdf_profile =
                    KdfProfile::parse(val).ok_or_else(|| ConfigError::InvalidValue {
                        key: key.to_string(),
                        message: "expected one of: standard, high_security".to_string(),
                    })?;
            }
            "theme" => {
                if !VALID_THEMES.contains(&val) {
                    return Err(ConfigError::InvalidValue {
                        key: key.to_string(),
                        message: format!("expected one of: {}", VALID_THEMES.join(", ")),
                    });
                }
                self.theme = val.to_string();
            }
            "vault.path" => self.default_vault_path = Some(val.to_string()),
            _ => return Err(ConfigError::UnknownKey(key.to_string())),
        }
        Ok(())
    }

    /// Reset a config value to its default. For `vault.path` this clears the
    /// optional; for every other key it restores the built-in default.
    /// Unknown keys yield [`ConfigError::UnknownKey`].
    pub fn unset(&mut self, key: &str) -> Result<(), ConfigError> {
        let defaults = Self::default();
        match key {
            "ollama.url" => self.ollama_url = defaults.ollama_url,
            "ollama.model" => self.ollama_model = defaults.ollama_model,
            "clipboard.clear_secs" => self.clipboard_clear_secs = defaults.clipboard_clear_secs,
            "kdf.profile" => self.kdf_profile = defaults.kdf_profile,
            "theme" => self.theme = defaults.theme,
            "vault.path" => self.default_vault_path = None,
            _ => return Err(ConfigError::UnknownKey(key.to_string())),
        }
        Ok(())
    }

    /// Iterate over every known key and its current string value, in the fixed
    /// order of [`CONFIG_KEYS`]. An unset optional (`vault.path`) yields an
    /// empty string.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, String)> + '_ {
        CONFIG_KEYS
            .iter()
            .map(move |&k| (k, self.get(k).unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serializes tests that mutate process-wide environment variables so they
    /// don't bleed into each other (no `serial_test` dependency available).
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    /// RAII guard that sets env vars and removes them on drop.
    struct EnvGuard {
        keys: Vec<&'static str>,
    }
    impl EnvGuard {
        fn new() -> Self {
            EnvGuard { keys: Vec::new() }
        }
        fn set(&mut self, k: &'static str, v: &str) {
            self.keys.push(k);
            std::env::set_var(k, v);
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for k in &self.keys {
                std::env::remove_var(k);
            }
        }
    }

    fn clear_all_env() {
        for k in [
            "VAULTIC_OLLAMA_URL",
            "VAULTIC_OLLAMA_MODEL",
            "VAULTIC_CLIPBOARD_CLEAR_SECS",
            "VAULTIC_KDF_PROFILE",
            "VAULTIC_THEME",
            "VAULTIC_VAULT",
        ] {
            std::env::remove_var(k);
        }
    }

    #[test]
    fn default_equals_parsed_empty_toml() {
        let parsed: VaulticConfig = toml::from_str("").unwrap();
        assert_eq!(parsed, VaulticConfig::default());
    }

    #[test]
    fn documented_defaults() {
        let c = VaulticConfig::default();
        assert_eq!(c.ollama_url, "http://localhost:11434");
        assert_eq!(c.ollama_model, "llama3.2:3b");
        assert_eq!(c.clipboard_clear_secs, 30);
        assert_eq!(c.kdf_profile, KdfProfile::Standard);
        assert_eq!(c.theme, "default");
        assert_eq!(c.default_vault_path, None);
    }

    #[test]
    fn toml_round_trips_byte_stably() {
        let c = VaulticConfig {
            ollama_url: "http://example:1234".to_string(),
            ollama_model: "custom:7b".to_string(),
            clipboard_clear_secs: 45,
            kdf_profile: KdfProfile::HighSecurity,
            theme: "dracula".to_string(),
            default_vault_path: Some("/tmp/v".to_string()),
        };
        let text = toml::to_string_pretty(&c).unwrap();
        let back: VaulticConfig = toml::from_str(&text).unwrap();
        assert_eq!(c, back);
        // Byte-stable: re-serializing the parsed value yields identical bytes.
        let text2 = toml::to_string_pretty(&back).unwrap();
        assert_eq!(text, text2);
    }

    #[test]
    fn load_from_missing_path_is_not_found() {
        let err =
            VaulticConfig::load_from(Path::new("/nonexistent/vaultic-config.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::NotFound(_)));
    }

    #[test]
    fn load_from_malformed_is_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "ollama_url = \nthis is = not toml").unwrap();
        let err = VaulticConfig::load_from(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn unknown_toml_key_is_parse_error() {
        // A typo'd/unknown key must be a hard parse error, never silently
        // ignored (acceptance: "unknown keys ... error (never silent default)").
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "ollama_urll = \"http://typo:1\"\n").unwrap();
        let err = VaulticConfig::load_from(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));

        // The same key direct through the parser is also rejected.
        assert!(toml::from_str::<VaulticConfig>("ollama_urll = \"x\"\n").is_err());
    }

    #[test]
    fn save_creates_parent_and_is_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.toml");
        let c = VaulticConfig::default();
        c.save_to(&path).unwrap();
        assert!(path.exists());
        let reloaded = VaulticConfig::load_from(&path).unwrap();
        assert_eq!(reloaded, c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn precedence_cli_over_env_over_file_over_default() {
        let _lock = ENV_LOCK.lock().unwrap();
        clear_all_env();

        // File layer sets a distinct value.
        let file_base = VaulticConfig {
            ollama_url: "http://from-file".to_string(),
            ..Default::default()
        };

        // Env layer overlays a distinct value.
        let mut env = EnvGuard::new();
        env.set("VAULTIC_OLLAMA_URL", "http://from-env");

        // CLI layer overlays a distinct value — should win.
        let cli = CliOverrides {
            ollama_url: Some("http://from-cli".to_string()),
            ..Default::default()
        };
        let eff = VaulticConfig::effective_from(file_base.clone(), &cli);
        assert_eq!(eff.ollama_url, "http://from-cli");

        // Drop CLI -> env wins.
        let eff = VaulticConfig::effective_from(file_base.clone(), &CliOverrides::default());
        assert_eq!(eff.ollama_url, "http://from-env");

        // Drop env -> file wins.
        drop(env);
        let eff = VaulticConfig::effective_from(file_base.clone(), &CliOverrides::default());
        assert_eq!(eff.ollama_url, "http://from-file");

        // Drop file (use default base) -> built-in default wins.
        let eff = VaulticConfig::effective_from(VaulticConfig::default(), &CliOverrides::default());
        assert_eq!(eff.ollama_url, "http://localhost:11434");
    }

    #[test]
    fn env_parses_all_typed_fields() {
        let _lock = ENV_LOCK.lock().unwrap();
        clear_all_env();
        let mut env = EnvGuard::new();
        env.set("VAULTIC_CLIPBOARD_CLEAR_SECS", "99");
        env.set("VAULTIC_KDF_PROFILE", "high_security");
        env.set("VAULTIC_THEME", "monochrome");
        env.set("VAULTIC_VAULT", "/opt/vault");
        let eff = VaulticConfig::effective_from(VaulticConfig::default(), &CliOverrides::default());
        assert_eq!(eff.clipboard_clear_secs, 99);
        assert_eq!(eff.kdf_profile, KdfProfile::HighSecurity);
        assert_eq!(eff.theme, "monochrome");
        assert_eq!(eff.default_vault_path, Some("/opt/vault".to_string()));
    }

    #[test]
    fn bad_env_value_is_ignored_and_keeps_prior_value() {
        // An unparseable env var warns on stderr (not asserted here) but must
        // not abort and must leave the base value intact.
        let _lock = ENV_LOCK.lock().unwrap();
        clear_all_env();
        let mut env = EnvGuard::new();
        env.set("VAULTIC_CLIPBOARD_CLEAR_SECS", "soon");
        env.set("VAULTIC_KDF_PROFILE", "paranoid");
        let base = VaulticConfig {
            clipboard_clear_secs: 7,
            kdf_profile: KdfProfile::HighSecurity,
            ..Default::default()
        };
        let eff = VaulticConfig::effective_from(base, &CliOverrides::default());
        assert_eq!(eff.clipboard_clear_secs, 7);
        assert_eq!(eff.kdf_profile, KdfProfile::HighSecurity);
    }

    #[test]
    fn get_set_unset_each_known_key() {
        let mut c = VaulticConfig::default();

        c.set("ollama.url", "http://h:1").unwrap();
        assert_eq!(c.get("ollama.url").as_deref(), Some("http://h:1"));

        c.set("ollama.model", "m:1").unwrap();
        assert_eq!(c.get("ollama.model").as_deref(), Some("m:1"));

        c.set("clipboard.clear_secs", "12").unwrap();
        assert_eq!(c.get("clipboard.clear_secs").as_deref(), Some("12"));

        c.set("kdf.profile", "high_security").unwrap();
        assert_eq!(c.get("kdf.profile").as_deref(), Some("high_security"));

        c.set("theme", "dracula").unwrap();
        assert_eq!(c.get("theme").as_deref(), Some("dracula"));

        c.set("vault.path", "/x").unwrap();
        assert_eq!(c.get("vault.path").as_deref(), Some("/x"));

        // unset restores defaults / clears the optional.
        c.unset("clipboard.clear_secs").unwrap();
        assert_eq!(c.get("clipboard.clear_secs").as_deref(), Some("30"));
        c.unset("vault.path").unwrap();
        assert_eq!(c.get("vault.path"), None);
    }

    #[test]
    fn unknown_key_errors_on_get_set_unset() {
        let mut c = VaulticConfig::default();
        assert!(c.get("nope.nope").is_none());
        assert!(matches!(
            c.set("nope.nope", "x").unwrap_err(),
            ConfigError::UnknownKey(_)
        ));
        assert!(matches!(
            c.unset("nope.nope").unwrap_err(),
            ConfigError::UnknownKey(_)
        ));
    }

    #[test]
    fn non_numeric_clipboard_secs_errors() {
        let mut c = VaulticConfig::default();
        let err = c.set("clipboard.clear_secs", "soon").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidValue { .. }));
        // The bad value was not applied.
        assert_eq!(c.clipboard_clear_secs, 30);
    }

    #[test]
    fn unknown_kdf_profile_and_theme_error() {
        let mut c = VaulticConfig::default();
        assert!(matches!(
            c.set("kdf.profile", "paranoid").unwrap_err(),
            ConfigError::InvalidValue { .. }
        ));
        assert!(matches!(
            c.set("theme", "neon").unwrap_err(),
            ConfigError::InvalidValue { .. }
        ));
    }

    #[test]
    fn iter_covers_fixed_key_set_in_order() {
        let c = VaulticConfig::default();
        let keys: Vec<&str> = c.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, CONFIG_KEYS);
    }
}
