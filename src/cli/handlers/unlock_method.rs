//! Unlock method management.

use colored::Colorize;

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn unlock_method(
    ctx: &CommandCtx,
    command: UnlockMethodCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();

    use crate::storage::keyring::{detect_vault_version, KeyringStorage, VaultVersion};

    // Check vault version
    let version = detect_vault_version(&vault_path);
    if version == VaultVersion::V1 {
        Output::error("This vault uses the v1 format. Run 'vaultic migrate' first.");
        return Ok(());
    }
    if version == VaultVersion::Unknown {
        Output::error("Not a valid vault directory");
        return Ok(());
    }

    match command {
        UnlockMethodCommands::List => {
            let keyring_storage = KeyringStorage::new(&vault_path);
            if !keyring_storage.exists() {
                Output::error("No keyring found. Run 'vaultic migrate' first.");
                return Ok(());
            }

            let keyring = keyring_storage.load()?;

            Output::header("Configured Unlock Methods");
            println!();

            if keyring.keys.is_empty() {
                Output::info("No unlock methods configured");
            } else {
                for key in keyring.list_methods() {
                    let method_str = key.method.to_string();
                    let label = key.label.as_deref().unwrap_or("-");
                    let last_used = key
                        .last_used
                        .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_else(|| "never".to_string());

                    println!(
                        "  {} {} ({}) - Last used: {}",
                        "•".bright_blue(),
                        method_str.bright_white(),
                        label.dimmed(),
                        last_used.dimmed()
                    );
                }
            }
            println!();
            Output::field("Total methods", &keyring.method_count().to_string());
        }

        UnlockMethodCommands::Add {
            method,
            label,
            password,
            force,
        } => match method {
            UnlockMethodType::Password => {
                Output::info(
                    "Password method is configured during 'vaultic init' or 'vaultic migrate'",
                );
            }
            UnlockMethodType::Recovery => {
                use crate::crypto::keys::UnlockMethod;
                use crate::crypto::wrap::unwrap_vault_key;
                use crate::recovery::RecoveryKey;
                use crate::storage::keyring::{detect_vault_version, KeyringStorage, VaultVersion};
                use crate::storage::KdfParamsStorage;

                // Check vault version
                let version = detect_vault_version(&vault_path);
                if version == VaultVersion::V1 {
                    Output::error("This vault uses the v1 format. Run 'vaultic migrate' first.");
                    return Ok(());
                }
                if version == VaultVersion::Unknown {
                    Output::error("Not a valid vault directory. Run 'vaultic init' first.");
                    return Ok(());
                }

                // Check if recovery key already exists
                let keyring_storage = KeyringStorage::new(&vault_path);
                let mut keyring = keyring_storage.load()?;

                if keyring.has_recovery() {
                    Output::warning("A recovery key is already configured for this vault.");
                    if !Prompts::confirm(
                        "Do you want to replace it with a new recovery key?",
                        false,
                    )? {
                        return Ok(());
                    }
                    // Remove old recovery key
                    if let Some(old_key) = keyring.find_by_method(&UnlockMethod::RecoveryKey) {
                        let old_id = old_key.id;
                        keyring.remove_key(&old_id)?;
                    }
                }

                // Get master password to unlock vault and get vault key
                let master_password = if let Some(p) = password {
                    p
                } else {
                    Prompts::master_password(false)?
                };

                // Derive KEK from password
                let kdf_params = KdfParamsStorage::load(&vault_path)?;
                let password_kek = crate::crypto::kek::derive_from_password(
                    master_password.as_bytes(),
                    &kdf_params,
                )?;

                // Get the password encrypted vault key and unwrap it
                let password_encrypted = match keyring.find_by_method(&UnlockMethod::Password) {
                    Some(key) => key,
                    None => {
                        Output::error("Password unlock method not found in keyring.");
                        return Ok(());
                    }
                };

                let vault_key = unwrap_vault_key(password_encrypted, &password_kek)?;

                // Generate new recovery key
                let recovery_key = RecoveryKey::generate()?;

                Output::header("Recovery Key Generated");
                println!();
                Output::warning("IMPORTANT: Write down these 24 words and store them safely!");
                Output::warning(
                    "This is the ONLY way to recover your vault if you forget your password.",
                );
                Output::warning("Anyone with these words can access your vault!");
                println!();

                // Display formatted recovery key
                println!("{}", recovery_key.display_formatted());

                // Wrap vault key with recovery key
                let recovery_label = label.unwrap_or_else(|| "Recovery Key".to_string());
                let (encrypted_key, _salt) =
                    recovery_key.wrap_vault_key(&vault_key, Some(recovery_label))?;

                // Add to keyring and save
                keyring.add_key(encrypted_key);
                keyring_storage.save(&keyring)?;

                println!();
                Output::success("Recovery key has been added to your vault.");
                Output::info(&format!("Fingerprint: {}", recovery_key.fingerprint()));
                Output::info(&format!("Checksum: {}", recovery_key.checksum()));
                Output::info("Tip: Use 'vaultic recovery generate --qr' to display a QR code.");
            }
            UnlockMethodType::Yubikey => {
                add_yubikey_method(&vault_path, label, password, force)?;
            }
            UnlockMethodType::Gpg => {
                Output::warning("GPG unlock method will be implemented in Phase 5");
                Output::info("Coming soon: vaultic unlock-method add gpg --key-id <KEY>");
            }
        },

        UnlockMethodCommands::Remove { id, password: _ } => {
            Output::warning(&format!(
                "Remove unlock method '{}' - to be implemented",
                id
            ));
            Output::info("This will require master password verification");
        }

        UnlockMethodCommands::Test { method } => match method {
            UnlockMethodType::Yubikey => test_yubikey_method(&vault_path)?,
            other => {
                Output::info(&format!("Testing {} unlock method...", other));
                Output::warning("Test functionality will be implemented with each method");
            }
        },
    }

    Ok(())
}

/// The MANDATORY sole-method lockout rule, extracted so the real handler and
/// its tests share ONE implementation.
///
/// A FIDO2/hardware key must never become the ONLY way into the vault: losing
/// it would permanently brick the vault. Adding a passkey never removes an
/// existing password/recovery method, so the add is safe exactly when the
/// keyring already has a [`has_password`]/[`has_recovery`] method — or when the
/// user explicitly passes `--force`.
///
/// Returns `true` when adding a hardware key is allowed, `false` when it must
/// be refused. NOT feature-gated: it only inspects the keyring, so its test
/// runs on the normal default-build `cargo test`.
///
/// [`has_password`]: crate::crypto::keys::VaultKeyring::has_password
/// [`has_recovery`]: crate::crypto::keys::VaultKeyring::has_recovery
pub fn fido2_lockout_ok(keyring: &crate::crypto::keys::VaultKeyring, force: bool) -> bool {
    force || keyring.has_password() || keyring.has_recovery()
}

/// Register a FIDO2/YubiKey credential as a new unlock method.
///
/// Models the recovery-add flow: unlock the vault key with the master
/// password, then wrap it under a KEK derived from the hardware key's
/// `hmac-secret` output. Compiled only under `--features fido2`; the
/// non-feature build errors clearly instead of registering a useless
/// software passkey.
#[cfg(feature = "fido2")]
fn add_yubikey_method(
    vault_path: &std::path::Path,
    label: Option<String>,
    password: Option<String>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::crypto::keys::UnlockMethod;
    use crate::crypto::wrap::unwrap_vault_key;
    use crate::storage::keyring::KeyringStorage;
    use crate::storage::KdfParamsStorage;

    let keyring_storage = KeyringStorage::new(vault_path);
    let mut keyring = keyring_storage.load()?;

    // MANDATORY lockout guard (locked program decision): a hardware key must
    // never become the ONLY way into the vault, or losing it permanently
    // bricks the vault. Adding a passkey never removes a password/recovery
    // method, so it is safe exactly when one of those already exists.
    if !fido2_lockout_ok(&keyring, force) {
        Output::error(
            "Refusing to add a FIDO2 key as the sole unlock method: losing it would \
             permanently lock you out of this vault.",
        );
        Output::info("Keep a password or recovery key, or pass --force to override.");
        return Ok(());
    }

    // Unlock the vault key with the master password (same pattern as
    // recovery-add) so we have plaintext to re-wrap under the hardware KEK.
    let master_password = match password {
        Some(p) => p,
        None => Prompts::master_password(false)?,
    };
    let kdf_params = KdfParamsStorage::load(vault_path)?;
    let password_kek =
        crate::crypto::kek::derive_from_password(master_password.as_bytes(), &kdf_params)?;
    let password_encrypted = match keyring.find_by_method(&UnlockMethod::Password) {
        Some(key) => key,
        None => {
            Output::error("Password unlock method not found in keyring.");
            return Ok(());
        }
    };
    let vault_key = unwrap_vault_key(password_encrypted, &password_kek)?;

    // Enroll the credential and wrap the vault key under the hmac-secret KEK.
    let auth = crate::fido2::default_authenticator();
    let fido_label = label.or_else(|| Some("YubiKey".to_string()));
    let encrypted = crate::fido2::unlock::register_fido2(&*auth, &vault_key, fido_label)
        .map_err(|e| format!("FIDO2 registration failed: {}", e))?;

    keyring.add_key(encrypted);
    keyring_storage.save(&keyring)?;

    Output::success("FIDO2 hardware key added as an unlock method.");
    Output::info("Unlock with it via 'vaultic unlock --fido2'.");
    Ok(())
}

/// Non-`fido2` build: refuse gracefully, never panic.
#[cfg(not(feature = "fido2"))]
fn add_yubikey_method(
    _vault_path: &std::path::Path,
    _label: Option<String>,
    _password: Option<String>,
    _force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    Output::error("FIDO2/YubiKey support is not compiled into this build.");
    Output::info("Rebuild with --features fido2 to add a hardware key.");
    Ok(())
}

/// Attempt the FIDO2 hmac-secret unlock ceremony and report success/failure
/// WITHOUT modifying the keyring (the keyring is only read, never saved).
#[cfg(feature = "fido2")]
fn test_yubikey_method(vault_path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    use crate::crypto::keys::UnlockMethod;
    use crate::storage::keyring::KeyringStorage;

    let keyring_storage = KeyringStorage::new(vault_path);
    let keyring = keyring_storage.load()?;
    let passkey = keyring
        .list_methods()
        .into_iter()
        .find(|k| matches!(k.method, UnlockMethod::Passkey { .. }));

    let Some(passkey) = passkey else {
        Output::error("No FIDO2/passkey unlock method is configured.");
        Output::info("Add one with 'vaultic unlock-method add yubikey'.");
        return Ok(());
    };

    Output::info("Touch your FIDO2 device to test the unlock ceremony...");
    let auth = crate::fido2::default_authenticator();
    match crate::fido2::unlock::unlock_fido2(&*auth, passkey) {
        Ok(_vault_key) => {
            Output::success("FIDO2 unlock ceremony succeeded (keyring left unchanged).")
        }
        Err(e) => Output::error(&format!("FIDO2 unlock ceremony failed: {}", e)),
    }
    Ok(())
}

/// Non-`fido2` build: refuse gracefully, never panic.
#[cfg(not(feature = "fido2"))]
fn test_yubikey_method(_vault_path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    Output::error("FIDO2/YubiKey support is not compiled into this build.");
    Output::info("Rebuild with --features fido2 to test a hardware key.");
    Ok(())
}
