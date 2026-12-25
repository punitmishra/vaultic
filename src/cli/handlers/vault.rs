//! Vault lifecycle commands: init, unlock, lock, status, migrate.

use colored::Colorize;

use crate::cli::ui::*;
use crate::cli::{agent_bridge, CommandCtx};

pub fn init(
    ctx: &CommandCtx,
    name: String,
    fido2: bool,
    high_security: bool,
    cli_password: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    Output::info(&format!("Initializing vault '{}'...", name));
    if fido2 {
        Output::info("FIDO2 hardware key support enabled");
    }

    // KDF hardness: the `--high-security` flag forces the hardened profile;
    // when it is absent, the effective config's `kdf.profile` (file / env /
    // default) decides. The flag always wins over config.
    let cfg = crate::config::VaulticConfig::effective(&crate::config::CliOverrides::default());
    let use_high_security =
        high_security || cfg.kdf_profile == crate::config::KdfProfile::HighSecurity;
    if use_high_security {
        Output::info("Using high-security KDF parameters");
    }

    // Get master password (from flag or interactive prompt)
    let password = match cli_password {
        Some(p) => p,
        None => Prompts::master_password(true)?,
    };
    if password.len() < 8 {
        return Err("Password must be at least 8 characters".into());
    }

    let vault_path = ctx.vault_path.clone();

    // Create KDF params (each helper generates a fresh random salt).
    let kdf_params = if use_high_security {
        crate::crypto::KeyDeriver::generate_high_security_params()
    } else {
        crate::crypto::KeyDeriver::generate_params()
    };

    // Derive the master key honoring the stored KDF parameters so the
    // recorded metadata is truthful and `--high-security` is real. This
    // keeps the vault interoperable with the GUI/agent, which always
    // derive from the stored parameters.
    let master_key =
        crate::crypto::KeyDeriver::derive_from_password(password.as_bytes(), &kdf_params)
            .map_err(|e| format!("Key derivation failed: {}", e))?;

    let storage = crate::storage::VaultStorage::create(
        &vault_path,
        &name,
        &master_key,
        kdf_params.clone(),
        "local".to_string(),
    )?;

    // Make the new vault multi-method-ready (v2) from the start, so
    // recovery keys / YubiKey / GPG unlock work immediately without a
    // separate `vaultic migrate`. The vault key is the password-derived
    // master key wrapped under a password KEK — identical to what
    // `migrate` produces, so `unlock` and the GUI/agent are unaffected.
    let vault_id = storage
        .metadata()
        .map(|m| m.id)
        .unwrap_or_else(uuid::Uuid::new_v4);
    drop(storage);
    crate::migration::write_password_keyring(
        &vault_path,
        vault_id,
        &master_key,
        password.as_bytes(),
        &kdf_params,
    )?;

    Output::success(&format!("Vault created at {:?}", vault_path));
    Ok(())
}

pub fn unlock(
    ctx: &CommandCtx,
    timeout: u32,
    cli_password: Option<String>,
    fido2: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;

    // Check if already unlocked
    if let Some(info) = session_mgr.info() {
        Output::info(&format!(
            "Vault already unlocked ({} min remaining)",
            info.minutes_remaining()
        ));
        return Ok(());
    }

    // FIDO2 hardware-key unlock takes a completely separate path (no master
    // password): recover the vault key from a registered passkey credential.
    if fido2 {
        return unlock_with_fido2(&ctx.vault_path, &session_mgr, timeout);
    }

    let vault_path = ctx.vault_path.clone();

    // Check vault exists
    if !vault_path.exists() {
        return Err(format!(
            "Vault not found at {:?}. Run 'vaultic init' first.",
            vault_path
        )
        .into());
    }

    // Get password (from flag or interactive prompt)
    let password = match cli_password {
        Some(p) => p,
        None => Prompts::master_password(false)?,
    };

    // Derive and verify the master key. This honors the stored KDF
    // parameters and transparently falls back to the pre-2.3 legacy
    // derivation for older CLI vaults whose recorded parameters were
    // never actually applied.
    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
    let (master_key, was_legacy) = storage.unlock_with_password_ext(password.as_bytes())?;

    // Self-heal a legacy vault: rewrite its KDF metadata to record the
    // true parameters so future unlocks are single-derivation and the
    // GUI/agent (which honor the stored parameters) can open it too.
    // Metadata-only — the vault key is unchanged, nothing is re-encrypted.
    if was_legacy {
        match storage.heal_legacy_kdf_params() {
            Ok(()) => Output::info(
                "Upgraded legacy KDF metadata to record its true parameters \
                         (no re-encryption needed).",
            ),
            Err(e) => Output::warning(&format!(
                "Vault unlocked, but could not upgrade its KDF metadata: {}",
                e
            )),
        }
    }

    // Create session
    session_mgr.create(&vault_path, &master_key, timeout)?;

    // Drop our sled handle before talking to the agent. sled's
    // exclusive lock means the agent can't open the same vault while
    // we hold it; without this drop, notify_agent_unlock fails with
    // "could not acquire lock". The session file we wrote above
    // already has everything the CLI needs for subsequent commands.
    drop(storage);

    // Best-effort: also unlock the daemon if it's running, so the
    // GUI / browser-extension see the same state. Failure here is a
    // diagnostic, not a hard error — the CLI itself is unlocked.
    match agent_bridge::notify_agent_unlock(&vault_path, &master_key) {
        Ok(true) => {
            Output::info("Also unlocked vaultic-agent.");
        }
        Ok(false) => {} // agent not running; silent
        Err(e) => {
            Output::warning(&format!(
                "CLI unlocked, but agent did not accept unlock: {}",
                e
            ));
        }
    }

    Output::success(&format!("Vault unlocked for {} minutes", timeout));
    Ok(())
}

/// Unlock the vault with a registered FIDO2/YubiKey hardware credential.
///
/// Builds the default authenticator (real CTAP2 under `--features fido2`),
/// finds the `Passkey` entry in the keyring, replays the `hmac-secret`
/// ceremony to recover the vault key, and creates a session exactly as the
/// password path does. Compiled only under the `fido2` feature; the non-feature
/// build below returns a clear "rebuild" error instead of panicking.
#[cfg(feature = "fido2")]
fn unlock_with_fido2(
    vault_path: &std::path::Path,
    session_mgr: &crate::session::SessionManager,
    timeout: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::crypto::keys::UnlockMethod;
    use crate::crypto::MasterKey;
    use crate::storage::keyring::{detect_vault_version, KeyringStorage, VaultVersion};

    if detect_vault_version(vault_path) != VaultVersion::V2 {
        return Err(
            "This vault has no keyring; FIDO2 unlock requires a v2 vault. Run 'vaultic migrate' first."
                .into(),
        );
    }

    let keyring_storage = KeyringStorage::new(vault_path);
    let mut keyring = keyring_storage.load()?;

    // Locate the registered passkey credential.
    let passkey = keyring
        .list_methods()
        .into_iter()
        .find(|k| matches!(k.method, UnlockMethod::Passkey { .. }))
        .ok_or(
            "No FIDO2/passkey unlock method configured. \
             Add one with 'vaultic unlock-method add yubikey'.",
        )?
        .clone();

    let auth = crate::fido2::default_authenticator();
    let vault_key = crate::fido2::unlock::unlock_fido2(&*auth, &passkey)
        .map_err(|e| format!("FIDO2 unlock failed: {}", e))?;

    // In a v2 CLI vault the wrapped vault key IS the master key.
    let master_key = MasterKey::from_bytes(*vault_key.expose());
    session_mgr.create(vault_path, &master_key, timeout)?;

    // Record the use of this method (best-effort).
    let id = passkey.id;
    if let Some(k) = keyring.keys.iter_mut().find(|k| k.id == id) {
        k.mark_used();
        let _ = keyring_storage.save(&keyring);
    }

    // Best-effort: also unlock the daemon so GUI/extension see the same state.
    match agent_bridge::notify_agent_unlock(vault_path, &master_key) {
        Ok(true) => Output::info("Also unlocked vaultic-agent."),
        Ok(false) => {}
        Err(e) => Output::warning(&format!(
            "CLI unlocked, but agent did not accept unlock: {}",
            e
        )),
    }

    Output::success(&format!(
        "Vault unlocked with FIDO2 hardware key for {} minutes",
        timeout
    ));
    Ok(())
}

/// Non-`fido2` build: every FIDO2 path errors gracefully, never panics.
#[cfg(not(feature = "fido2"))]
fn unlock_with_fido2(
    _vault_path: &std::path::Path,
    _session_mgr: &crate::session::SessionManager,
    _timeout: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("FIDO2 unlock is not available in this build. Rebuild with --features fido2.".into())
}

pub fn lock(_ctx: &CommandCtx) -> Result<(), Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;
    session_mgr.destroy()?;

    // Best-effort: also lock the daemon if it's running. Same
    // policy as unlock — diagnostic on failure, silent on
    // not-running.
    match agent_bridge::notify_agent_lock() {
        Ok(true) => {
            Output::info("Also locked vaultic-agent.");
        }
        Ok(false) => {}
        Err(e) => {
            Output::warning(&format!("CLI locked, but agent did not accept lock: {}", e));
        }
    }

    Output::success("Vault locked");
    Ok(())
}

pub fn status(ctx: &CommandCtx) -> Result<(), Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;
    let vault_path = ctx.vault_path.clone();
    let agent = agent_bridge::probe();

    if let Some(info) = session_mgr.info() {
        println!();
        Output::header("Vault Status");

        // Reading metadata locally requires opening the sled DB,
        // which conflicts with the agent's exclusive lock when
        // the agent has the same vault open. Prefer the agent's
        // already-known entry count in that case; fall back to
        // a local read otherwise.
        if agent.is_unlocked_for(&vault_path) {
            if let Some(count) = agent.status.as_ref().and_then(|s| s.entry_count) {
                Output::field("Entries", &count.to_string());
            }
        } else {
            let (_, master_key) = session_mgr.load()?;
            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;
            let metadata = storage.metadata();
            let name = metadata.map(|m| m.name.as_str()).unwrap_or("Vault");
            let count = metadata.map(|m| m.entry_count).unwrap_or(0);
            Output::field("Name", name);
            Output::field("Entries", &count.to_string());
        }

        Output::field("CLI session", "Unlocked");
        Output::field(
            "Session expires in",
            &format!("{} min", info.minutes_remaining()),
        );
        print_agent_status(&agent, &vault_path);
        println!();
    } else if vault_path.exists() {
        // Vault exists but CLI session locked
        println!();
        Output::header("Vault Status");
        Output::field("Path", &vault_path.to_string_lossy());
        Output::field("CLI session", "Locked");
        print_agent_status(&agent, &vault_path);
        if !agent.is_unlocked_for(&vault_path) {
            Output::info("Run 'vaultic unlock' to access the vault");
        }
        println!();
    } else {
        // No vault
        println!();
        Output::header("Vault Status");
        Output::field("Status", "No vault found");
        Output::info("Run 'vaultic init <name>' to create a vault");
        println!();
    }
    Ok(())
}

pub fn migrate(
    ctx: &CommandCtx,
    dry_run: bool,
    password: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();

    use crate::migration::VaultMigrator;
    use crate::storage::keyring::VaultVersion;

    let migrator = VaultMigrator::new(&vault_path);

    // Check if migration is needed
    if !migrator.needs_migration() {
        let version = migrator.current_version();
        match version {
            VaultVersion::V2 => {
                Output::info("Vault is already using v2 format (multi-method unlock)");
                return Ok(());
            }
            VaultVersion::Unknown => {
                Output::error("Not a valid vault directory");
                return Ok(());
            }
            VaultVersion::V1 => {
                // Should not happen since needs_migration returned false
                Output::error("Unexpected vault state");
                return Ok(());
            }
        }
    }

    Output::header("Vault Migration v1 → v2");
    Output::info("This will upgrade your vault to support multiple unlock methods");
    Output::info("(password, recovery key, YubiKey, GPG)");
    println!();

    // Get password. Supplying --password (or VAULTIC_PASSWORD) signals
    // non-interactive use, which also skips the confirmation prompt
    // below so `migrate` is fully scriptable.
    let non_interactive = password.is_some();
    let password = match password {
        Some(p) => p,
        None => Prompts::master_password(false)?,
    };

    if dry_run {
        let spinner = Output::spinner("Checking migration compatibility...");
        match migrator.dry_run(&password) {
            Ok(report) => {
                spinner.finish_with_message("Compatible".green().to_string());
                println!();
                Output::field("Entries", &report.entry_count.to_string());
                Output::field("Vault ID", &report.vault_id.to_string());
                Output::info("Run without --dry-run to perform the migration");
            }
            Err(e) => {
                spinner.finish_with_message("Failed".red().to_string());
                Output::error(&format!("Migration check failed: {}", e));
            }
        }
    } else {
        // Confirm migration (skipped when non-interactive, i.e. a
        // password was supplied via --password / VAULTIC_PASSWORD).
        if !non_interactive && !Prompts::confirm("Proceed with migration?", true)? {
            Output::info("Migration cancelled");
            return Ok(());
        }

        let spinner = Output::spinner("Migrating vault...");
        match migrator.migrate(&password) {
            Ok(report) => {
                spinner.finish_with_message("Complete".green().to_string());
                println!();
                Output::success("Vault migrated to v2 format!");
                Output::field("Entries", &report.entry_count.to_string());
                if let Some(backup_path) = &report.backup_path {
                    Output::field("Backup", &backup_path.display().to_string());
                }
                println!();
                Output::info("You can now add additional unlock methods with:");
                Output::info("  vaultic unlock-method add recovery");
                Output::info("  vaultic unlock-method add yubikey");
            }
            Err(e) => {
                spinner.finish_with_message("Failed".red().to_string());
                Output::error(&format!("Migration failed: {}", e));
            }
        }
    }

    Ok(())
}
