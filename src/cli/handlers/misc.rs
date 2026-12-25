//! Miscellaneous commands: tui, config, completions.

use std::io;

use clap::CommandFactory;
use clap_complete::{generate, Shell};

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;
use crate::config::{CliOverrides, KdfProfile, VaulticConfig, CONFIG_KEYS};

pub fn tui(ctx: &CommandCtx, theme: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();
    // `--theme` wins when given; otherwise fall back to the configured theme,
    // then "default". The effective config's `theme` already encodes the
    // env/file/default chain and defaults to "default", so a single
    // `unwrap_or` expresses the whole fallback.
    let theme_name =
        theme.unwrap_or_else(|| VaulticConfig::effective(&CliOverrides::default()).theme);
    let resolved_theme = crate::tui::theme::Theme::from_name(&theme_name).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown theme '{}'. Available: {}",
            theme_name,
            crate::tui::theme::THEME_NAMES.join(", ")
        )
    })?;
    Output::info("Starting TUI mode...");
    crate::tui::run_with_vault(Some(&vault_path), resolved_theme)?;
    Ok(())
}

/// `vaultic config <get|set|unset|list|path>`.
///
/// Reading commands (`get`/`list`) report the *effective* value — the config
/// file overlaid by env and the relevant global CLI flags — and which layer it
/// came from. Writing commands (`set`/`unset`) mutate the file-backed config
/// and persist immediately. A malformed config file makes every reading/writing
/// command fail with a clear parse error (never a silent default); unknown keys
/// and unparseable values also exit non-zero via the typed `ConfigError`.
pub fn config(
    _ctx: &CommandCtx,
    json: bool,
    vault_override: Option<String>,
    command: ConfigCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ConfigCommands::Path => config_path(json),
        ConfigCommands::Get { key } => config_get(json, &vault_override, &key),
        ConfigCommands::List => config_list(json, &vault_override),
        ConfigCommands::Set { key, value } => config_set(json, &key, &value),
        ConfigCommands::Unset { key } => config_unset(json, &key),
    }
}

/// Reject a key outside the fixed set with a clear, non-panicking message.
fn ensure_known_key(key: &str) -> Result<(), Box<dyn std::error::Error>> {
    if CONFIG_KEYS.contains(&key) {
        Ok(())
    } else {
        Err(format!(
            "unknown config key '{}'. Known keys: {}",
            key,
            CONFIG_KEYS.join(", ")
        )
        .into())
    }
}

/// Only `vault.path` has a corresponding global CLI flag (`--vault`); the other
/// keys have no per-invocation flag, so the CLI layer never sets them here.
fn cli_overrides(vault_override: &Option<String>) -> CliOverrides {
    CliOverrides {
        default_vault_path: vault_override.clone(),
        ..Default::default()
    }
}

/// Would the environment variable for `key` actually apply, mirroring the
/// acceptance rules in [`VaulticConfig::effective`] (non-empty strings;
/// parseable typed values)?
fn env_applies(key: &str) -> bool {
    let var = match key {
        "ollama.url" => "VAULTIC_OLLAMA_URL",
        "ollama.model" => "VAULTIC_OLLAMA_MODEL",
        "clipboard.clear_secs" => "VAULTIC_CLIPBOARD_CLEAR_SECS",
        "kdf.profile" => "VAULTIC_KDF_PROFILE",
        "theme" => "VAULTIC_THEME",
        "vault.path" => "VAULTIC_VAULT",
        _ => return false,
    };
    match std::env::var(var) {
        Ok(v) => match key {
            "clipboard.clear_secs" => v.parse::<u64>().is_ok(),
            "kdf.profile" => KdfProfile::parse(&v).is_some(),
            _ => !v.is_empty(),
        },
        Err(_) => false,
    }
}

/// Does the CLI layer set `key`?
fn cli_applies(key: &str, cli: &CliOverrides) -> bool {
    match key {
        "ollama.url" => cli.ollama_url.is_some(),
        "ollama.model" => cli.ollama_model.is_some(),
        "clipboard.clear_secs" => cli.clipboard_clear_secs.is_some(),
        "kdf.profile" => cli.kdf_profile.is_some(),
        "theme" => cli.theme.is_some(),
        "vault.path" => cli.default_vault_path.is_some(),
        _ => false,
    }
}

/// Determine which layer supplies the effective value of `key`, honoring the
/// precedence **cli > env > file > default**. The file layer is credited only
/// when its value actually differs from the built-in default (so a key written
/// back at its default value, or absent entirely, reads as "default").
fn source_of(
    key: &str,
    file: &VaulticConfig,
    default: &VaulticConfig,
    cli: &CliOverrides,
) -> &'static str {
    if cli_applies(key, cli) {
        "cli"
    } else if env_applies(key) {
        "env"
    } else if file.get(key) != default.get(key) {
        "file"
    } else {
        "default"
    }
}

fn config_get(
    json: bool,
    vault_override: &Option<String>,
    key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_known_key(key)?;
    // `resolve()` surfaces a malformed config file as a parse error instead of
    // silently falling back to defaults.
    let file = VaulticConfig::resolve()?;
    let default = VaulticConfig::default();
    let cli = cli_overrides(vault_override);
    let effective = VaulticConfig::effective_from(file.clone(), &cli);
    let value = effective.get(key);
    let source = source_of(key, &file, &default, &cli);

    if json {
        let out = serde_json::json!({ "key": key, "value": value, "source": source });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let shown = value.unwrap_or_else(|| "(not set)".to_string());
        println!("{} = {} ({})", key, shown, source);
    }
    Ok(())
}

fn config_list(
    json: bool,
    vault_override: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = VaulticConfig::resolve()?;
    let default = VaulticConfig::default();
    let cli = cli_overrides(vault_override);
    let effective = VaulticConfig::effective_from(file.clone(), &cli);

    if json {
        let mut map = serde_json::Map::new();
        for &key in CONFIG_KEYS {
            let source = source_of(key, &file, &default, &cli);
            map.insert(
                key.to_string(),
                serde_json::json!({ "value": effective.get(key), "source": source }),
            );
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::Value::Object(map))?
        );
    } else {
        Output::header("Configuration");
        for &key in CONFIG_KEYS {
            let source = source_of(key, &file, &default, &cli);
            let shown = effective
                .get(key)
                .unwrap_or_else(|| "(not set)".to_string());
            println!("  {:<22} {}  ({})", key, shown, source);
        }
        println!();
    }
    Ok(())
}

fn config_set(json: bool, key: &str, value: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = VaulticConfig::resolve()?;
    // `set` validates both the key and the value, returning a typed
    // ConfigError (unknown key / invalid value) that bubbles up as a clear,
    // non-zero-exit message.
    cfg.set(key, value)?;
    cfg.save()?;

    if json {
        let out = serde_json::json!({ "key": key, "value": value, "status": "set" });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        Output::success(&format!("Set {} = {}", key, value));
    }
    Ok(())
}

fn config_unset(json: bool, key: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = VaulticConfig::resolve()?;
    cfg.unset(key)?;
    cfg.save()?;

    let default_value = VaulticConfig::default().get(key);
    if json {
        let out = serde_json::json!({ "key": key, "value": default_value, "status": "unset" });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        match default_value {
            Some(v) => Output::success(&format!("Unset {} (reverted to default: {})", key, v)),
            None => Output::success(&format!("Unset {} (reverted to default)", key)),
        }
    }
    Ok(())
}

fn config_path(json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let path = VaulticConfig::default_path()
        .ok_or("could not resolve a config directory for this platform")?;
    if json {
        let out = serde_json::json!({ "path": path.display().to_string() });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("{}", path.display());
    }
    Ok(())
}

pub fn completions(_ctx: &CommandCtx, shell: Shell) -> Result<(), Box<dyn std::error::Error>> {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    generate(shell, &mut cmd, name, &mut io::stdout());
    Ok(())
}
