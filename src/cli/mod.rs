//! Beautiful CLI interface for Vaultic
//!
//! Features:
//! - Fuzzy search
//! - Interactive TUI mode
//! - Quick commands
//! - Clipboard integration
//! - QR code generation for sharing

pub mod agent_bridge;
pub mod args;
pub mod handlers;
pub mod ui;

pub use args::*;
pub use ui::*;

use std::io::{self, IsTerminal};
use std::time::Duration;

use colored::Colorize;
use dialoguer::{theme::ColorfulTheme, FuzzySelect, Input, Password};

use crate::models::{EntryType, VaultEntry};

use std::path::PathBuf;

/// Minimal per-invocation context shared with command handlers.
pub struct CommandCtx {
    pub vault_path: PathBuf,
}

/// Run the CLI command
pub fn run_command(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let ctx = CommandCtx {
        vault_path: ui::default_vault_path(&cli.vault),
    };
    match cli.command {
        Commands::Init {
            name,
            fido2,
            high_security,
            password: cli_password,
        } => {
            Output::info(&format!("Initializing vault '{}'...", name));
            if fido2 {
                Output::info("FIDO2 hardware key support enabled");
            }
            if high_security {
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

            let vault_path = default_vault_path(&cli.vault);

            // Create KDF params with generated salt
            let mut kdf_params = crate::models::KdfParams::default();
            if high_security {
                kdf_params.memory_cost = 131072; // 128 MiB
                kdf_params.time_cost = 4;
            }
            // Generate salt
            let mut salt = vec![0u8; 32];
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut salt);
            kdf_params.salt = salt.clone();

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

        Commands::Unlock {
            timeout,
            password: cli_password,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;

            // Check if already unlocked
            if let Some(info) = session_mgr.info() {
                Output::info(&format!(
                    "Vault already unlocked ({} min remaining)",
                    info.minutes_remaining()
                ));
                return Ok(());
            }

            let vault_path = default_vault_path(&cli.vault);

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

        Commands::Lock => handlers::vault::lock(&ctx),

        Commands::Add {
            name,
            r#type,
            username,
            password,
            generate,
            length,
            url,
            tags,
            folder,
            favorite,
            fields,
            notes,
            auto_tag,
            totp_secret,
            totp_uri,
        } => {
            // Require unlocked vault
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

            // Refresh session on activity
            let _ = session_mgr.refresh(15);

            let password_value = if generate {
                let pwd = generate_and_display_password(length, true, true, true, true, false);
                Some(pwd)
            } else if let Some(p) = password {
                Some(p)
            } else {
                let p = Prompts::password("Password (leave empty for none)")?;
                if p.is_empty() {
                    None
                } else {
                    Some(p)
                }
            };

            // Convert entry type
            let entry_type = match r#type {
                EntryTypeArg::Password => crate::models::EntryType::Password,
                EntryTypeArg::Note => crate::models::EntryType::SecureNote,
                EntryTypeArg::Card => crate::models::EntryType::CreditCard,
                EntryTypeArg::Identity => crate::models::EntryType::Identity,
                EntryTypeArg::Ssh => crate::models::EntryType::SshKey,
                EntryTypeArg::Api => crate::models::EntryType::ApiKey,
                EntryTypeArg::Totp => crate::models::EntryType::Totp,
            };

            // Build entry
            let mut entry = crate::models::VaultEntry::new(&name, entry_type);
            if let Some(u) = &username {
                entry = entry.with_username(u);
            }
            if let Some(p) = password_value {
                entry = entry.with_password(p);
            }
            if let Some(u) = &url {
                entry = entry.with_url(u);
            }
            // Parse tags from comma-separated string
            let mut tag_list: Vec<String> = tags
                .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();

            // Auto-suggest tags if enabled
            if auto_tag {
                entry = entry.with_tags(tag_list.clone());
                let suggested_tags = crate::ai::PasswordAi::suggest_tags(&entry);
                if !suggested_tags.is_empty() {
                    Output::info(&format!(
                        "Auto-suggested tags: {}",
                        suggested_tags.join(", ")
                    ));
                    tag_list.extend(suggested_tags);
                }
            }

            entry = entry.with_tags(tag_list.clone());
            entry.folder = folder;
            entry.favorite = favorite;

            // Add notes
            if let Some(n) = notes {
                entry.notes = Some(crate::models::SensitiveString::new(n));
            }

            // Parse and add custom fields
            for field_str in fields {
                if let Some((key, value)) = field_str.split_once('=') {
                    entry.custom_fields.push(crate::models::CustomField {
                        name: key.trim().to_string(),
                        value: crate::models::SensitiveString::new(value.trim()),
                        is_hidden: true, // Default to hidden for security
                    });
                } else {
                    Output::warning(&format!(
                        "Invalid field format '{}', expected key=value",
                        field_str
                    ));
                }
            }

            // Handle TOTP secret/URI
            if let Some(ref uri) = totp_uri {
                match crate::totp::Totp::from_uri(uri) {
                    Ok(totp) => {
                        entry.totp_secret =
                            Some(crate::models::SensitiveString::new(totp.secret_base32()));
                        Output::info(&format!(
                            "TOTP configured{}",
                            totp.get_issuer()
                                .map(|i| format!(" (issuer: {})", i))
                                .unwrap_or_default()
                        ));
                    }
                    Err(e) => {
                        Output::error(&format!("Invalid TOTP URI: {}", e));
                        return Ok(());
                    }
                }
            } else if let Some(ref secret) = totp_secret {
                match crate::totp::Totp::new(secret) {
                    Ok(_) => {
                        entry.totp_secret =
                            Some(crate::models::SensitiveString::new(secret.clone()));
                        Output::info("TOTP secret configured");
                    }
                    Err(e) => {
                        Output::error(&format!("Invalid TOTP secret: {}", e));
                        return Ok(());
                    }
                }
            }

            // Save to vault
            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;
            storage.add_entry(&entry)?;

            Output::success(&format!("Entry '{}' added", name));
            if let Some(u) = &username {
                Output::field("Username", u);
            }
            if let Some(u) = &url {
                Output::field("URL", u);
            }
            if !tag_list.is_empty() {
                Output::field("Tags", &tag_list.join(", "));
            }
            if !entry.custom_fields.is_empty() {
                Output::field("Custom fields", &entry.custom_fields.len().to_string());
            }
            if entry.totp_secret.is_some() {
                Output::field("TOTP", "configured");
            }
            Ok(())
        }

        Commands::Get {
            query,
            copy,
            show,
            qr,
            field,
        } => {
            let vault_path = default_vault_path(&cli.vault);

            // Try the agent first. If it's unlocked for this vault, we don't
            // need a CLI session. Falls through to the local sled path on
            // `None` (agent absent / locked / wrong vault).
            let entry = match agent_bridge::route_get_entry(&vault_path, &query, |summaries| {
                let names: Vec<String> = summaries.iter().map(|s| s.name.clone()).collect();
                FuzzySelect::with_theme(&ColorfulTheme::default())
                    .with_prompt("Multiple matches found. Select one:")
                    .items(&names)
                    .default(0)
                    .interact()
                    .ok()
            }) {
                Some(Ok(entry)) => entry,
                Some(Err(msg)) => {
                    Output::error(&msg);
                    return Ok(());
                }
                None => {
                    // Local fallback: requires a CLI session.
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vp, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
                    let _ = session_mgr.refresh(15);

                    let mut storage = crate::storage::VaultStorage::open(&vp)?;
                    storage.unlock(&master_key)?;

                    let filter = crate::models::SearchFilter {
                        query: Some(query.clone()),
                        entry_type: None,
                        tags: vec![],
                        folder: None,
                        favorites_only: false,
                        needs_rotation: false,
                        weak_passwords: false,
                        offset: 0,
                        limit: Some(10),
                    };
                    let entries = storage.search_entries(&filter)?;

                    if entries.is_empty() {
                        Output::error(&format!("No entry found matching '{}'", query));
                        return Ok(());
                    }
                    if entries.len() == 1 {
                        entries.into_iter().next().unwrap()
                    } else {
                        let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
                        let selection = FuzzySelect::with_theme(&ColorfulTheme::default())
                            .with_prompt("Multiple matches found. Select one:")
                            .items(&names)
                            .default(0)
                            .interact()?;
                        entries.into_iter().nth(selection).unwrap()
                    }
                }
            };

            // Handle specific field request
            if let Some(ref field_name) = field {
                let value = match field_name.to_lowercase().as_str() {
                    "password" | "pass" | "p" => entry
                        .password
                        .as_ref()
                        .map(|p| p.expose().to_string())
                        .unwrap_or_else(|| "(no password)".to_string()),
                    "username" | "user" | "u" => entry
                        .username
                        .clone()
                        .unwrap_or_else(|| "(no username)".to_string()),
                    "url" => entry.url.clone().unwrap_or_else(|| "(no url)".to_string()),
                    "notes" => entry
                        .notes
                        .as_ref()
                        .map(|n| n.expose().to_string())
                        .unwrap_or_else(|| "(no notes)".to_string()),
                    "totp" | "otp" => {
                        if let Some(ref secret) = entry.totp_secret {
                            match crate::totp::Totp::new(secret.expose()) {
                                Ok(totp) => match totp.generate() {
                                    Ok(code) => code,
                                    Err(_) => "(failed to generate TOTP)".to_string(),
                                },
                                Err(_) => "(invalid TOTP secret)".to_string(),
                            }
                        } else {
                            "(no TOTP configured)".to_string()
                        }
                    }
                    _ => {
                        // Try custom fields
                        entry
                            .custom_fields
                            .iter()
                            .find(|f| f.name.to_lowercase() == field_name.to_lowercase())
                            .map(|f| f.value.expose().to_string())
                            .unwrap_or_else(|| format!("(field '{}' not found)", field_name))
                    }
                };

                if copy {
                    copy_to_clipboard(&value, 30)?;
                } else {
                    println!("{}", value);
                }
                return Ok(());
            }

            // Show QR code if requested
            if qr {
                if let Some(ref password) = entry.password {
                    use qrcode::render::unicode;
                    use qrcode::QrCode;

                    match QrCode::new(password.expose()) {
                        Ok(code) => {
                            let qr_string = code
                                .render::<unicode::Dense1x2>()
                                .dark_color(unicode::Dense1x2::Light)
                                .light_color(unicode::Dense1x2::Dark)
                                .build();
                            println!("\n{}", qr_string);
                        }
                        Err(e) => Output::error(&format!("Failed to generate QR: {}", e)),
                    }
                } else {
                    Output::warning("No password to display as QR");
                }
                return Ok(());
            }

            // Display the entry
            display_entry(&entry, show);

            // Copy password to clipboard if requested
            if copy {
                if let Some(ref password) = entry.password {
                    copy_to_clipboard(password.expose(), 30)?;
                } else {
                    Output::warning("No password to copy");
                }
            }

            Ok(())
        }

        Commands::List {
            query,
            folder,
            tags,
            favorites,
            needs_rotation,
            weak,
            limit,
        } => {
            let vault_path = default_vault_path(&cli.vault);

            let tag_list: Vec<String> = tags
                .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();

            let filter = crate::models::SearchFilter {
                query,
                entry_type: None,
                tags: tag_list,
                folder,
                favorites_only: favorites,
                needs_rotation,
                weak_passwords: weak,
                offset: 0,
                limit,
            };

            // Try the agent first. If it's unlocked for this vault, we don't
            // need a CLI session — the daemon runs the same filter against
            // its open vault and returns summaries.
            match agent_bridge::route_list_filtered(&vault_path, filter.clone()) {
                Some(Ok(summaries)) => {
                    display_summaries_table(&summaries);
                    return Ok(());
                }
                Some(Err(msg)) => {
                    Output::error(&msg);
                    return Ok(());
                }
                None => {
                    // Fall through to local-session path.
                }
            }

            // Local fallback: requires a CLI session.
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            let entries = storage.search_entries(&filter)?;
            display_entries_table(&entries);

            Ok(())
        }

        Commands::Edit {
            query,
            interactive: _,
        } => {
            // Require unlocked vault
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

            // Refresh session
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            // Search for the entry
            let filter = crate::models::SearchFilter {
                query: Some(query.clone()),
                entry_type: None,
                tags: vec![],
                folder: None,
                favorites_only: false,
                needs_rotation: false,
                weak_passwords: false,
                offset: 0,
                limit: Some(10),
            };

            let entries = storage.search_entries(&filter)?;

            if entries.is_empty() {
                Output::error(&format!("No entry found matching '{}'", query));
                return Ok(());
            }

            // If multiple matches, let user choose
            let mut entry = if entries.len() == 1 {
                entries.into_iter().next().unwrap()
            } else {
                let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
                let selection = FuzzySelect::with_theme(&ColorfulTheme::default())
                    .with_prompt("Multiple matches found. Select one to edit:")
                    .items(&names)
                    .default(0)
                    .interact()?;
                entries.into_iter().nth(selection).unwrap()
            };

            // Show current values and allow editing
            Output::info(&format!(
                "Editing '{}' (press Enter to keep current value)",
                entry.name
            ));
            println!();

            // Edit name
            let new_name: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Name")
                .default(entry.name.clone())
                .interact_text()?;
            entry.name = new_name;

            // Edit username
            let current_username = entry.username.clone().unwrap_or_default();
            let new_username: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Username")
                .default(current_username)
                .allow_empty(true)
                .interact_text()?;
            entry.username = if new_username.is_empty() {
                None
            } else {
                Some(new_username)
            };

            // Edit password
            if Prompts::confirm("Change password?", false)? {
                let new_password = Password::with_theme(&ColorfulTheme::default())
                    .with_prompt("New password")
                    .allow_empty_password(true)
                    .interact()?;
                if !new_password.is_empty() {
                    // Save old password to history
                    if let Some(ref old_password) = entry.password {
                        entry
                            .password_history
                            .push(crate::models::PasswordHistoryEntry {
                                password: old_password.clone(),
                                changed_at: chrono::Utc::now(),
                            });
                    }
                    entry.password = Some(crate::models::SensitiveString::new(new_password));
                    entry.password_changed_at = Some(chrono::Utc::now());
                }
            }

            // Edit URL
            let current_url = entry.url.clone().unwrap_or_default();
            let new_url: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("URL")
                .default(current_url)
                .allow_empty(true)
                .interact_text()?;
            entry.url = if new_url.is_empty() {
                None
            } else {
                Some(new_url)
            };

            // Edit tags
            let current_tags = entry.tags.join(", ");
            let new_tags: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Tags (comma-separated)")
                .default(current_tags)
                .allow_empty(true)
                .interact_text()?;
            entry.tags = new_tags
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();

            // Edit folder
            let current_folder = entry.folder.clone().unwrap_or_default();
            let new_folder: String = Input::with_theme(&ColorfulTheme::default())
                .with_prompt("Folder")
                .default(current_folder)
                .allow_empty(true)
                .interact_text()?;
            entry.folder = if new_folder.is_empty() {
                None
            } else {
                Some(new_folder)
            };

            // Toggle favorite
            entry.favorite = Prompts::confirm("Favorite?", entry.favorite)?;

            // Update timestamp
            entry.updated_at = chrono::Utc::now();

            // Save the entry
            storage.update_entry(&entry)?;
            Output::success(&format!("Updated '{}'", entry.name));
            Ok(())
        }

        Commands::Delete { query, force } => {
            // Require unlocked vault
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

            // Refresh session
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            // Search for the entry
            let filter = crate::models::SearchFilter {
                query: Some(query.clone()),
                entry_type: None,
                tags: vec![],
                folder: None,
                favorites_only: false,
                needs_rotation: false,
                weak_passwords: false,
                offset: 0,
                limit: Some(10),
            };

            let entries = storage.search_entries(&filter)?;

            if entries.is_empty() {
                Output::error(&format!("No entry found matching '{}'", query));
                return Ok(());
            }

            // If multiple matches, let user choose
            let entry = if entries.len() == 1 {
                entries.into_iter().next().unwrap()
            } else {
                let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
                let selection = FuzzySelect::with_theme(&ColorfulTheme::default())
                    .with_prompt("Multiple matches found. Select one to delete:")
                    .items(&names)
                    .default(0)
                    .interact()?;
                entries.into_iter().nth(selection).unwrap()
            };

            // Confirm deletion
            if !force {
                let confirm = Prompts::confirm(&format!("Delete '{}'?", entry.name), false)?;
                if !confirm {
                    Output::info("Cancelled");
                    return Ok(());
                }
            }

            // Delete the entry
            storage.delete_entry(&entry.id)?;
            Output::success(&format!("Deleted '{}'", entry.name));
            Ok(())
        }

        Commands::Generate {
            length,
            no_uppercase,
            no_lowercase,
            no_digits,
            no_symbols,
            passphrase,
            words,
            copy,
        } => {
            if passphrase {
                Output::info(&format!("Generating {}-word passphrase...", words));
                let generator =
                    crate::crypto::PasswordGenerator::new(words * 5).with_lowercase(true);
                println!("\n  {}\n", generator.generate());
            } else {
                generate_and_display_password(
                    length,
                    !no_uppercase,
                    !no_lowercase,
                    !no_digits,
                    !no_symbols,
                    copy,
                );
            }
            Ok(())
        }

        Commands::Search { query } => {
            let vault_path = default_vault_path(&cli.vault);

            let filter = crate::models::SearchFilter {
                query: query.clone(),
                entry_type: None,
                tags: vec![],
                folder: None,
                favorites_only: false,
                needs_rotation: false,
                weak_passwords: false,
                offset: 0,
                limit: None,
            };

            // Try the agent first: list_filtered to populate the picker,
            // then get_entry_by_id for the selected row's full record.
            match agent_bridge::route_list_filtered(&vault_path, filter.clone()) {
                Some(Ok(summaries)) => {
                    if summaries.is_empty() {
                        if let Some(ref q) = query {
                            Output::warning(&format!("No entries found matching '{}'", q));
                        } else {
                            Output::warning("No entries in vault");
                        }
                        return Ok(());
                    }
                    let names: Vec<String> = summaries
                        .iter()
                        .map(|s| {
                            let username = s.username.as_deref().unwrap_or("-");
                            format!("{} ({})", s.name, username)
                        })
                        .collect();
                    let selection = FuzzySelect::with_theme(&ColorfulTheme::default())
                        .with_prompt("Search entries")
                        .items(&names)
                        .default(0)
                        .interact()?;
                    let id = summaries[selection].id;
                    let entry = match agent_bridge::route_get_entry_by_id(&vault_path, id) {
                        Some(Ok(e)) => e,
                        Some(Err(msg)) => {
                            Output::error(&msg);
                            return Ok(());
                        }
                        None => {
                            // Agent went away between the list and the fetch.
                            // Honest failure rather than a silent fall-through
                            // to a stale local session — the user picked from
                            // the agent's view, so re-running is the right
                            // call.
                            Output::error("Agent stopped responding mid-search; please retry.");
                            return Ok(());
                        }
                    };
                    display_entry(&entry, false);
                    if let Some(ref password) = entry.password {
                        if Prompts::confirm("Copy password to clipboard?", true)? {
                            copy_to_clipboard(password.expose(), 30)?;
                        }
                    }
                    return Ok(());
                }
                Some(Err(msg)) => {
                    Output::error(&msg);
                    return Ok(());
                }
                None => {
                    // Fall through to local-session path.
                }
            }

            // Local fallback: requires a CLI session.
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            let entries = storage.search_entries(&filter)?;

            if entries.is_empty() {
                if let Some(ref q) = query {
                    Output::warning(&format!("No entries found matching '{}'", q));
                } else {
                    Output::warning("No entries in vault");
                }
                return Ok(());
            }

            let names: Vec<String> = entries
                .iter()
                .map(|e| {
                    let username = e.username.as_deref().unwrap_or("-");
                    format!("{} ({})", e.name, username)
                })
                .collect();

            let selection = FuzzySelect::with_theme(&ColorfulTheme::default())
                .with_prompt("Search entries")
                .items(&names)
                .default(0)
                .interact()?;

            let entry = &entries[selection];
            display_entry(entry, false);

            if let Some(ref password) = entry.password {
                if Prompts::confirm("Copy password to clipboard?", true)? {
                    copy_to_clipboard(password.expose(), 30)?;
                }
            }

            Ok(())
        }

        Commands::Share {
            query,
            to,
            one_time,
            expires,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            // Get our own keypair
            let own_keypair = storage
                .get_own_keypair()?
                .ok_or("No identity set up. Run 'vaultic identity show' first to create one.")?;
            let owner_name = storage
                .get_owner_name()?
                .unwrap_or_else(|| "Unknown".to_string());
            let sharing_manager = crate::sharing::SharingManager::new(own_keypair, owner_name);

            // Find the entry to share
            let entries = storage.list_entries()?;
            let entry = entries
                .iter()
                .find(|e| e.name.to_lowercase().contains(&query.to_lowercase()))
                .ok_or_else(|| format!("Entry '{}' not found", query))?;

            // Find the recipient
            let recipient = storage
                .get_identity_by_fingerprint(&to)?
                .or_else(|| {
                    storage
                        .list_identities()
                        .ok()
                        .and_then(|ids| ids.into_iter().find(|i| i.name.to_lowercase() == to.to_lowercase()))
                })
                .ok_or_else(|| format!("Recipient '{}' not found. Add their identity first with 'vaultic identity add'.", to))?;

            // Create the share
            let share = sharing_manager.create_share(
                entry,
                &recipient,
                one_time,
                expires,
                if one_time { Some(1) } else { None },
            )?;

            // Store the share
            storage.add_shared_secret(&share)?;

            Output::success(&format!("Shared '{}' with {}", entry.name, recipient.name));
            println!();
            Output::info("Share details:");
            println!("  Share ID:    {}", share.id);
            println!(
                "  Recipient:   {} ({})",
                recipient.name,
                &recipient.fingerprint[..16]
            );
            if let Some(exp) = share.expires_at {
                println!("  Expires:     {}", exp.format("%Y-%m-%d %H:%M UTC"));
            } else {
                println!("  Expires:     Never");
            }
            println!("  One-time:    {}", if one_time { "Yes" } else { "No" });

            // Generate share link
            let link = sharing_manager.create_share_link(&share);
            println!();
            Output::info(&format!("Share link: {}", link));

            Ok(())
        }

        Commands::Identity { command } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            match command {
                IdentityCommands::Show => {
                    Output::header("Your Identity");

                    // Check if we have a keypair, create one if not
                    let (keypair, owner_name) = if let Some(kp) = storage.get_own_keypair()? {
                        let name = storage
                            .get_owner_name()?
                            .unwrap_or_else(|| "Unknown".to_string());
                        (kp, name)
                    } else {
                        // Create new identity
                        Output::info("Creating your identity...");
                        let keypair = crate::crypto::IdentityKeyPair::generate();

                        // Prompt for name
                        let name = if std::io::stdin().is_terminal() {
                            print!("Enter your name: ");
                            std::io::Write::flush(&mut std::io::stdout())?;
                            let mut input = String::new();
                            std::io::stdin().read_line(&mut input)?;
                            input.trim().to_string()
                        } else {
                            "Vaultic User".to_string()
                        };

                        storage.store_own_keypair(&keypair)?;
                        storage.store_owner_name(&name)?;
                        Output::success("Identity created!");
                        println!();
                        (keypair, name)
                    };

                    let fingerprint = keypair.fingerprint();

                    println!("  Name:        {}", owner_name);
                    println!("  Fingerprint: {}", fingerprint);
                    println!();
                    Output::info("Share your identity with 'vaultic identity export'");
                }

                IdentityCommands::Add { name, public_key } => {
                    // Import identity from exported string
                    let identity = crate::sharing::SharingManager::import_identity(&public_key)
                        .map_err(|_| "Invalid identity format. Make sure you're using the full exported string.")?;

                    // Override the imported name with the provided name
                    let mut identity = identity;
                    if !name.is_empty() {
                        identity.name = name.clone();
                    }

                    // Check for duplicates
                    if storage
                        .get_identity_by_fingerprint(&identity.fingerprint)?
                        .is_some()
                    {
                        Output::warning(&format!(
                            "Identity '{}' already exists",
                            identity.fingerprint
                        ));
                        return Ok(());
                    }

                    storage.add_identity(&identity)?;
                    Output::success(&format!("Added identity '{}'", identity.name));
                    println!("  Fingerprint: {}", identity.fingerprint);
                }

                IdentityCommands::List => {
                    Output::header("Trusted Identities");

                    let identities = storage.list_identities()?;
                    if identities.is_empty() {
                        Output::info("No trusted identities. Add one with 'vaultic identity add <name> <public_key>'");
                    } else {
                        for identity in identities {
                            println!("  {} ({})", identity.name, &identity.fingerprint[..16]);
                            if let Some(email) = &identity.email {
                                println!("    Email: {}", email);
                            }
                            println!("    Added: {}", identity.created_at.format("%Y-%m-%d"));
                            println!(
                                "    Trusted: {}",
                                if identity.trusted { "Yes" } else { "No" }
                            );
                            println!();
                        }
                    }
                }

                IdentityCommands::Remove { query } => {
                    // Find identity by fingerprint or name
                    let identity = storage
                        .get_identity_by_fingerprint(&query)?
                        .or_else(|| {
                            storage.list_identities().ok().and_then(|ids| {
                                ids.into_iter()
                                    .find(|i| i.name.to_lowercase() == query.to_lowercase())
                            })
                        })
                        .ok_or_else(|| format!("Identity '{}' not found", query))?;

                    storage.delete_identity(&identity.id)?;
                    Output::success(&format!("Removed identity '{}'", identity.name));
                }

                IdentityCommands::Export => {
                    Output::header("Export Your Identity");

                    let keypair = storage
                        .get_own_keypair()?
                        .ok_or("No identity set up. Run 'vaultic identity show' first.")?;
                    let owner_name = storage
                        .get_owner_name()?
                        .unwrap_or_else(|| "Unknown".to_string());
                    let sharing_manager = crate::sharing::SharingManager::new(keypair, owner_name);

                    let exported = sharing_manager.export_identity();
                    println!();
                    Output::info("Share this with others so they can send you entries:");
                    println!();
                    println!("{}", exported);
                    println!();
                    Output::info("They can add you with: vaultic identity add \"Your Name\" \"<the above string>\"");
                }
            }
            Ok(())
        }

        Commands::Suggest {
            analyze,
            check_breaches,
            auto_tag,
            apply,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;
            let entries = storage.list_entries()?;

            if entries.is_empty() {
                Output::info("Vault is empty. Add some entries first.");
                return Ok(());
            }

            Output::header("AI Suggestions");

            // Auto-tagging analysis
            if auto_tag {
                Output::info("Analyzing entries for tag suggestions...");
                println!();

                let mut entries_to_update: Vec<(crate::models::VaultEntry, Vec<String>)> =
                    Vec::new();

                for entry in &entries {
                    let suggested_tags = crate::ai::PasswordAi::suggest_tags(entry);
                    if !suggested_tags.is_empty() {
                        entries_to_update.push((entry.clone(), suggested_tags));
                    }
                }

                if entries_to_update.is_empty() {
                    Output::success("All entries are already well-tagged!");
                } else {
                    Output::info(&format!(
                        "Found {} entries that could use additional tags:",
                        entries_to_update.len()
                    ));
                    println!();

                    for (entry, suggested_tags) in &entries_to_update {
                        println!(
                            "  {} {} → {}",
                            "•".bright_blue(),
                            entry.name.bright_white(),
                            suggested_tags.join(", ").bright_cyan()
                        );
                        if !entry.tags.is_empty() {
                            println!("    Current tags: {}", entry.tags.join(", ").dimmed());
                        }
                    }

                    println!();

                    // Apply if requested or prompt
                    let should_apply = apply
                        || Prompts::confirm(
                            &format!("Apply tags to {} entries?", entries_to_update.len()),
                            false,
                        )?;

                    if should_apply {
                        let mut updated_count = 0;
                        for (mut entry, suggested_tags) in entries_to_update {
                            for tag in suggested_tags {
                                if !entry.tags.iter().any(|t| t.eq_ignore_ascii_case(&tag)) {
                                    entry.tags.push(tag);
                                }
                            }
                            entry.updated_at = chrono::Utc::now();
                            storage.update_entry(&entry)?;
                            updated_count += 1;
                        }
                        Output::success(&format!("Updated tags on {} entries", updated_count));
                    } else {
                        Output::info("No changes applied.");
                    }
                }
            }

            // Run general analysis if requested
            if analyze {
                println!();
                Output::info("Running vault analysis...");

                let ai = crate::ai::PasswordAi::new(crate::ai::AiConfig {
                    check_breaches,
                    ..Default::default()
                });

                // Use tokio runtime for async operations
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed to create runtime: {}", e))?;

                let suggestions = rt.block_on(ai.analyze_vault(&entries));

                if suggestions.is_empty() {
                    Output::success("No issues found. Your vault looks great!");
                } else {
                    println!();
                    Output::warning(&format!("Found {} suggestions:", suggestions.len()));
                    println!();

                    for suggestion in suggestions {
                        let priority_color = match suggestion.priority {
                            crate::models::SuggestionPriority::Critical => "red",
                            crate::models::SuggestionPriority::High => "yellow",
                            crate::models::SuggestionPriority::Medium => "cyan",
                            crate::models::SuggestionPriority::Low => "dimmed",
                        };
                        let priority_str = format!("[{:?}]", suggestion.priority);
                        println!(
                            "  {} {} {}",
                            "•".bright_blue(),
                            match priority_color {
                                "red" => priority_str.bright_red().to_string(),
                                "yellow" => priority_str.bright_yellow().to_string(),
                                "cyan" => priority_str.bright_cyan().to_string(),
                                _ => priority_str.dimmed().to_string(),
                            },
                            suggestion.message
                        );
                    }
                }
            }

            // Check breaches if requested (and not already done by analyze)
            if check_breaches && !analyze {
                println!();
                Output::info("Checking passwords against breach databases...");

                let ai = crate::ai::PasswordAi::new(crate::ai::AiConfig {
                    check_breaches: true,
                    ..Default::default()
                });

                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("Failed to create runtime: {}", e))?;

                let mut breached_count = 0;
                for entry in &entries {
                    if let Some(ref password) = entry.password {
                        if let Ok(is_breached) = rt.block_on(ai.check_breach(password.expose())) {
                            if is_breached {
                                breached_count += 1;
                                println!(
                                    "  {} {} - Password found in data breaches!",
                                    "⚠".bright_red(),
                                    entry.name.bright_white()
                                );
                            }
                        }
                    }
                }

                if breached_count == 0 {
                    Output::success("No breached passwords found!");
                } else {
                    println!();
                    Output::warning(&format!(
                        "{} password(s) found in breach databases. Change them immediately!",
                        breached_count
                    ));
                }
            }

            if !auto_tag && !analyze && !check_breaches {
                Output::info("Use --auto-tag, --analyze, or --check-breaches to get suggestions");
            }

            Ok(())
        }

        Commands::Exec {
            entry,
            command,
            env_mappings,
            dry_run,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            // Find the entry
            let entries = storage.list_entries()?;
            let vault_entry = entries
                .iter()
                .find(|e| {
                    e.name.to_lowercase() == entry.to_lowercase() || e.id.to_string() == entry
                })
                .ok_or_else(|| format!("Entry '{}' not found", entry))?;

            // Build environment variables
            let mut env_vars: Vec<(String, String)> = Vec::new();

            // Default mappings based on entry fields
            if let Some(ref username) = vault_entry.username {
                env_vars.push(("VAULTIC_USERNAME".to_string(), username.clone()));
            }
            if let Some(ref password) = vault_entry.password {
                env_vars.push((
                    "VAULTIC_PASSWORD".to_string(),
                    password.expose().to_string(),
                ));
            }
            if let Some(ref url) = vault_entry.url {
                env_vars.push(("VAULTIC_URL".to_string(), url.clone()));
            }

            // Add custom fields
            for field in &vault_entry.custom_fields {
                let env_name = format!(
                    "VAULTIC_{}",
                    field.name.to_uppercase().replace([' ', '-'], "_")
                );
                env_vars.push((env_name, field.value.expose().to_string()));
            }

            // Add entry's env mappings
            for mapping in &vault_entry.env_mappings {
                let value = match mapping.field.as_str() {
                    "password" => vault_entry
                        .password
                        .as_ref()
                        .map(|p| p.expose().to_string()),
                    "username" => vault_entry.username.clone(),
                    "url" => vault_entry.url.clone(),
                    field_name => vault_entry
                        .custom_fields
                        .iter()
                        .find(|f| f.name == field_name)
                        .map(|f| f.value.expose().to_string()),
                };
                if let Some(val) = value {
                    env_vars.push((mapping.env_var.clone(), val));
                }
            }

            // Add CLI-specified mappings (override defaults)
            for mapping in &env_mappings {
                if let Some((env_var, field_name)) = mapping.split_once('=') {
                    let value = match field_name {
                        "password" => vault_entry
                            .password
                            .as_ref()
                            .map(|p| p.expose().to_string()),
                        "username" => vault_entry.username.clone(),
                        "url" => vault_entry.url.clone(),
                        field_name => vault_entry
                            .custom_fields
                            .iter()
                            .find(|f| f.name == field_name)
                            .map(|f| f.value.expose().to_string()),
                    };
                    if let Some(val) = value {
                        env_vars.push((env_var.to_string(), val));
                    } else {
                        Output::warning(&format!("Field '{}' not found in entry", field_name));
                    }
                } else {
                    Output::warning(&format!(
                        "Invalid env mapping format '{}', expected ENV_VAR=field",
                        mapping
                    ));
                }
            }

            if dry_run {
                Output::header("Environment Variables");
                for (name, value) in &env_vars {
                    // Mask passwords in output
                    let display_value = if name.contains("PASSWORD")
                        || name.contains("SECRET")
                        || name.contains("KEY")
                    {
                        format!("{}...", value.chars().take(4).collect::<String>())
                    } else {
                        value.clone()
                    };
                    Output::field(name, &display_value);
                }
                Output::info(&format!("Command: {}", command.join(" ")));
                return Ok(());
            }

            if command.is_empty() {
                return Err("No command specified. Use: vaultic exec <entry> -- <command>".into());
            }

            // Run the command with environment variables
            let mut cmd = std::process::Command::new(&command[0]);
            cmd.args(&command[1..]);
            for (name, value) in &env_vars {
                cmd.env(name, value);
            }

            let status = cmd
                .status()
                .map_err(|e| format!("Failed to run command: {}", e))?;

            if !status.success() {
                if let Some(code) = status.code() {
                    std::process::exit(code);
                } else {
                    return Err("Command terminated by signal".into());
                }
            }

            Ok(())
        }

        Commands::ShellInit { shell, fzf } => {
            let script = match shell {
                ShellType::Bash => generate_bash_init(fzf),
                ShellType::Zsh => generate_zsh_init(fzf),
                ShellType::Fish => generate_fish_init(fzf),
                ShellType::Powershell => generate_powershell_init(fzf),
            };
            println!("{}", script);
            Ok(())
        }

        Commands::Export { output, format } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;
            let entries = storage.list_entries()?;

            if entries.is_empty() {
                Output::warning("No entries to export");
                return Ok(());
            }

            match format {
                ExportFormat::Json => {
                    let data = crate::export::export_json(&entries)?;
                    std::fs::write(&output, &data)?;
                    Output::success(&format!(
                        "Exported {} entries to '{}'",
                        entries.len(),
                        output
                    ));
                    Output::warning("Note: Passwords exported in plaintext. Handle with care!");
                }
                ExportFormat::Csv => {
                    let data = crate::export::export_csv(&entries)?;
                    std::fs::write(&output, &data)?;
                    Output::success(&format!(
                        "Exported {} entries to '{}'",
                        entries.len(),
                        output
                    ));
                    Output::warning("Note: Passwords exported in plaintext. Handle with care!");
                }
                ExportFormat::Encrypted => {
                    let bytes = crate::export::export_encrypted(&entries, &master_key)?;
                    std::fs::write(&output, &bytes)?;
                    Output::success(&format!(
                        "Exported {} entries to '{}' (encrypted)",
                        entries.len(),
                        output
                    ));
                }
            }
            Ok(())
        }

        Commands::Import { input, format } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
            let _ = session_mgr.refresh(15);

            let entries = match format {
                ImportFormat::Bitwarden => {
                    let data = std::fs::read_to_string(&input)?;
                    crate::import::import_bitwarden(&data)?
                }
                ImportFormat::Lastpass => {
                    let data = std::fs::read_to_string(&input)?;
                    crate::import::import_lastpass(&data)?
                }
                ImportFormat::Onepassword => {
                    let data = std::fs::read_to_string(&input)?;
                    crate::import::import_1password(&data)?
                }
                ImportFormat::Encrypted => {
                    let bytes = std::fs::read(&input)?;
                    crate::import::import_encrypted(&bytes, &master_key)?
                }
                ImportFormat::Json | ImportFormat::Csv => {
                    return Err(
                        "Use --format bitwarden, lastpass, onepassword, or encrypted".into(),
                    );
                }
            };

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            let mut imported = 0;
            for entry in entries {
                storage.add_entry(&entry)?;
                imported += 1;
            }

            Output::success(&format!("Imported {} entries from '{}'", imported, input));
            Ok(())
        }

        Commands::Status => handlers::vault::status(&ctx),

        Commands::Health {
            verbose,
            check_breaches,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (_, master_key) = session_mgr.load()?;

            let vault_path = default_vault_path(&cli.vault);
            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            let entries = storage.list_entries()?;

            if entries.is_empty() {
                Output::info("No entries in vault to analyze.");
                return Ok(());
            }

            println!();
            Output::header("Vault Health Report");
            println!();

            let mut weak_passwords = Vec::new();
            let mut reused_passwords: std::collections::HashMap<String, Vec<String>> =
                std::collections::HashMap::new();
            let mut old_passwords = Vec::new();
            let mut no_password = Vec::new();
            let total = entries.len();
            let now = chrono::Utc::now();
            let ninety_days_ago = now - chrono::Duration::days(90);

            for entry in &entries {
                // Check for missing passwords
                if entry.password.is_none() {
                    no_password.push(entry.name.clone());
                    continue;
                }

                let Some(pw) = entry.password.as_ref() else {
                    continue;
                };
                let password = pw.expose();

                // Check password strength
                let strength = crate::crypto::PasswordAnalyzer::strength(password);
                let _entropy = crate::crypto::PasswordAnalyzer::entropy(password);
                let score = match strength {
                    crate::models::PasswordStrength::VeryWeak => 1,
                    crate::models::PasswordStrength::Weak => 2,
                    crate::models::PasswordStrength::Fair => 3,
                    crate::models::PasswordStrength::Strong => 4,
                    crate::models::PasswordStrength::VeryStrong => 5,
                };
                if score < 3 || password.len() < 12 {
                    weak_passwords.push((entry.name.clone(), score, password.len()));
                }

                // Check for reuse
                let hash = format!("{:x}", md5_hash(password));
                reused_passwords
                    .entry(hash)
                    .or_default()
                    .push(entry.name.clone());

                // Check age
                if entry.updated_at < ninety_days_ago {
                    let days = (now - entry.updated_at).num_days();
                    old_passwords.push((entry.name.clone(), days));
                }
            }

            // Filter to only show reused (more than 1 entry with same password)
            let reused: Vec<_> = reused_passwords
                .into_iter()
                .filter(|(_, names)| names.len() > 1)
                .collect();

            // Calculate health score. checked_div returns None for total == 0,
            // which we treat as a perfect score.
            let issues = weak_passwords.len() + reused.len() + old_passwords.len();
            let score = (issues * 100)
                .checked_div(total)
                .map(|pct| 100usize.saturating_sub(pct.min(100)))
                .unwrap_or(100);

            let score_color = if score >= 80 {
                "\x1b[32m"
            }
            // Green
            else if score >= 60 {
                "\x1b[33m"
            }
            // Yellow
            else {
                "\x1b[31m"
            }; // Red

            println!("  Health Score: {}{}%\x1b[0m", score_color, score);
            println!("  Total Entries: {}", total);
            println!();

            // Weak passwords
            if !weak_passwords.is_empty() {
                Output::warning(&format!("{} weak passwords", weak_passwords.len()));
                if verbose {
                    for (name, score, len) in &weak_passwords {
                        println!("    • {} (score: {}/5, {} chars)", name, score, len);
                    }
                }
            } else {
                Output::success("No weak passwords found");
            }

            // Reused passwords
            if !reused.is_empty() {
                let count: usize = reused.iter().map(|(_, n)| n.len()).sum();
                Output::warning(&format!(
                    "{} entries share passwords ({} unique reused)",
                    count,
                    reused.len()
                ));
                if verbose {
                    for (_, names) in &reused {
                        println!("    • Shared by: {}", names.join(", "));
                    }
                }
            } else {
                Output::success("No reused passwords");
            }

            // Old passwords
            if !old_passwords.is_empty() {
                Output::warning(&format!(
                    "{} passwords older than 90 days",
                    old_passwords.len()
                ));
                if verbose {
                    for (name, days) in &old_passwords {
                        println!("    • {} ({} days old)", name, days);
                    }
                }
            } else {
                Output::success("All passwords updated within 90 days");
            }

            // No password entries
            if !no_password.is_empty() {
                Output::info(&format!(
                    "{} entries without passwords (notes/cards)",
                    no_password.len()
                ));
            }

            // Breach check (optional)
            if check_breaches {
                println!();
                Output::info("Checking passwords against Have I Been Pwned...");
                let rt = tokio::runtime::Runtime::new()?;
                let config = crate::ai::AiConfig {
                    check_breaches: true,
                    enable_suggestions: false,
                    ..Default::default()
                };
                let ai = crate::ai::PasswordAi::new(config);
                let mut breached = Vec::new();

                for entry in &entries {
                    if let Some(password) = &entry.password {
                        if let Ok(is_breached) = rt.block_on(ai.check_breach(password.expose())) {
                            if is_breached {
                                breached.push(entry.name.clone());
                            }
                        }
                    }
                }

                if breached.is_empty() {
                    Output::success("No breached passwords found");
                } else {
                    Output::error(&format!("{} passwords found in breaches!", breached.len()));
                    for name in &breached {
                        println!("    • {}", name);
                    }
                }
            }

            println!();
            if !verbose && (weak_passwords.len() + reused.len() + old_passwords.len() > 0) {
                Output::info("Run with --verbose for detailed breakdown");
            }
            Ok(())
        }

        Commands::History {
            query,
            show,
            restore,
        } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            // Find entry
            let entries = storage.list_entries()?;
            let entry = entries
                .iter()
                .find(|e| {
                    e.name.to_lowercase().contains(&query.to_lowercase())
                        || e.id.to_string() == query
                })
                .ok_or_else(|| format!("Entry '{}' not found", query))?;

            let history = entry.get_password_history();

            if let Some(index) = restore {
                if index == 0 || index > history.len() {
                    return Err(
                        format!("Invalid history index. Available: 1-{}", history.len()).into(),
                    );
                }

                // Get a mutable copy
                let mut entry_clone = entry.clone();
                entry_clone.restore_password(index - 1);
                storage.update_entry(&entry_clone)?;

                Output::success(&format!(
                    "Restored password #{} for '{}'",
                    index, entry.name
                ));
                return Ok(());
            }

            if history.is_empty() {
                Output::info(&format!("No password history for '{}'", entry.name));
                return Ok(());
            }

            println!();
            Output::header(&format!("Password History: {}", entry.name));
            println!();

            for (i, hist) in history.iter().enumerate() {
                let age = chrono::Utc::now() - hist.changed_at;
                let age_str = if age.num_days() > 0 {
                    format!("{} days ago", age.num_days())
                } else if age.num_hours() > 0 {
                    format!("{} hours ago", age.num_hours())
                } else {
                    format!("{} minutes ago", age.num_minutes())
                };

                if show {
                    println!("  {}. {} ({})", i + 1, hist.password.expose(), age_str);
                } else {
                    let masked = "*".repeat(hist.password.len().min(12));
                    println!(
                        "  {}. {} ({} chars, {})",
                        i + 1,
                        masked,
                        hist.password.len(),
                        age_str
                    );
                }
            }

            println!();
            if !show {
                Output::info("Use --show to reveal passwords");
            }
            Output::info("Use --restore <N> to restore a password from history");

            Ok(())
        }

        Commands::Tui { theme } => handlers::misc::tui(&ctx, theme),

        Commands::Config { key, value } => handlers::misc::config(&ctx, key, value),

        Commands::Completions { shell } => handlers::misc::completions(&ctx, shell),

        Commands::Batch { command } => {
            let session_mgr = crate::session::SessionManager::new()?;
            let (vault_path, master_key) = session_mgr
                .load()
                .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

            let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
            storage.unlock(&master_key)?;

            let all_entries = storage.list_entries()?;

            match command {
                BatchCommands::Tag {
                    filter,
                    folder,
                    add,
                    remove,
                } => {
                    // Filter entries
                    let matches: Vec<_> = all_entries
                        .iter()
                        .filter(|e| {
                            let name_match = filter
                                .as_ref()
                                .map(|f| e.name.to_lowercase().contains(&f.to_lowercase()))
                                .unwrap_or(true);
                            let folder_match = folder
                                .as_ref()
                                .map(|f| e.folder.as_ref().map(|ef| ef == f).unwrap_or(false))
                                .unwrap_or(true);
                            name_match && folder_match
                        })
                        .collect();

                    if matches.is_empty() {
                        Output::warning("No entries match the filter");
                        return Ok(());
                    }

                    let add_tags: Vec<String> = add
                        .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                        .unwrap_or_default();
                    let remove_tags: Vec<String> = remove
                        .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                        .unwrap_or_default();

                    let mut updated = 0;
                    for entry in matches {
                        let mut entry_clone = entry.clone();
                        let mut changed = false;

                        for tag in &add_tags {
                            if !entry_clone.tags.contains(tag) {
                                entry_clone.tags.push(tag.clone());
                                changed = true;
                            }
                        }

                        for tag in &remove_tags {
                            if let Some(pos) = entry_clone.tags.iter().position(|t| t == tag) {
                                entry_clone.tags.remove(pos);
                                changed = true;
                            }
                        }

                        if changed {
                            entry_clone.updated_at = chrono::Utc::now();
                            storage.update_entry(&entry_clone)?;
                            updated += 1;
                        }
                    }

                    Output::success(&format!("Updated tags on {} entries", updated));
                    Ok(())
                }

                BatchCommands::Delete {
                    filter,
                    tags,
                    folder,
                    yes,
                } => {
                    let tag_list: Vec<String> = tags
                        .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                        .unwrap_or_default();

                    let matches: Vec<_> = all_entries
                        .iter()
                        .filter(|e| {
                            let name_match = filter
                                .as_ref()
                                .map(|f| e.name.to_lowercase().contains(&f.to_lowercase()))
                                .unwrap_or(true);
                            let folder_match = folder
                                .as_ref()
                                .map(|f| e.folder.as_ref().map(|ef| ef == f).unwrap_or(false))
                                .unwrap_or(true);
                            let tag_match = if tag_list.is_empty() {
                                true
                            } else {
                                tag_list.iter().any(|t| e.tags.contains(t))
                            };
                            name_match && folder_match && tag_match
                        })
                        .collect();

                    if matches.is_empty() {
                        Output::warning("No entries match the filter");
                        return Ok(());
                    }

                    println!("Entries to delete:");
                    for entry in &matches {
                        println!("  • {} ({})", entry.name, entry.id);
                    }
                    println!();

                    if !yes {
                        let confirm = Prompts::confirm(
                            &format!("Delete {} entries? This cannot be undone", matches.len()),
                            false,
                        )?;
                        if !confirm {
                            Output::info("Cancelled");
                            return Ok(());
                        }
                    }

                    for entry in &matches {
                        storage.delete_entry(&entry.id)?;
                    }

                    Output::success(&format!("Deleted {} entries", matches.len()));
                    Ok(())
                }

                BatchCommands::Move { filter, tags, to } => {
                    let tag_list: Vec<String> = tags
                        .map(|t| t.split(',').map(|s| s.trim().to_string()).collect())
                        .unwrap_or_default();

                    let matches: Vec<_> = all_entries
                        .iter()
                        .filter(|e| {
                            let name_match = filter
                                .as_ref()
                                .map(|f| e.name.to_lowercase().contains(&f.to_lowercase()))
                                .unwrap_or(true);
                            let tag_match = if tag_list.is_empty() {
                                true
                            } else {
                                tag_list.iter().any(|t| e.tags.contains(t))
                            };
                            name_match && tag_match
                        })
                        .collect();

                    if matches.is_empty() {
                        Output::warning("No entries match the filter");
                        return Ok(());
                    }

                    for entry in &matches {
                        let mut entry_clone = (*entry).clone();
                        entry_clone.folder = Some(to.clone());
                        entry_clone.updated_at = chrono::Utc::now();
                        storage.update_entry(&entry_clone)?;
                    }

                    Output::success(&format!(
                        "Moved {} entries to folder '{}'",
                        matches.len(),
                        to
                    ));
                    Ok(())
                }

                BatchCommands::Favorite {
                    filter,
                    folder,
                    set,
                } => {
                    let matches: Vec<_> = all_entries
                        .iter()
                        .filter(|e| {
                            let name_match = filter
                                .as_ref()
                                .map(|f| e.name.to_lowercase().contains(&f.to_lowercase()))
                                .unwrap_or(true);
                            let folder_match = folder
                                .as_ref()
                                .map(|f| e.folder.as_ref().map(|ef| ef == f).unwrap_or(false))
                                .unwrap_or(true);
                            name_match && folder_match
                        })
                        .collect();

                    if matches.is_empty() {
                        Output::warning("No entries match the filter");
                        return Ok(());
                    }

                    let mut updated = 0;
                    for entry in &matches {
                        if entry.favorite != set {
                            let mut entry_clone = (*entry).clone();
                            entry_clone.favorite = set;
                            entry_clone.updated_at = chrono::Utc::now();
                            storage.update_entry(&entry_clone)?;
                            updated += 1;
                        }
                    }

                    let action = if set { "favorited" } else { "unfavorited" };
                    Output::success(&format!(
                        "{} {} entries",
                        action
                            .to_string()
                            .chars()
                            .next()
                            .unwrap()
                            .to_uppercase()
                            .to_string()
                            + &action[1..],
                        updated
                    ));
                    Ok(())
                }
            }
        }

        Commands::Credential { command } => {
            // Git credential helper
            // Used with: git config credential.helper '!vaultic credential'
            match command {
                CredentialCommands::Get => {
                    // Read credential request from stdin
                    let mut input = String::new();
                    loop {
                        let mut line = String::new();
                        if io::stdin().read_line(&mut line)? == 0 || line.trim().is_empty() {
                            break;
                        }
                        input.push_str(&line);
                    }

                    // Parse the input
                    let mut protocol = String::new();
                    let mut host = String::new();
                    let mut path = String::new();

                    for line in input.lines() {
                        if let Some((key, value)) = line.split_once('=') {
                            match key {
                                "protocol" => protocol = value.to_string(),
                                "host" => host = value.to_string(),
                                "path" => path = value.to_string(),
                                _ => {}
                            }
                        }
                    }

                    if host.is_empty() {
                        return Ok(()); // No host, nothing to do
                    }

                    // Look for matching entry
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vault_path, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

                    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
                    storage.unlock(&master_key)?;
                    let entries = storage.list_entries()?;

                    // Search for entries matching the host
                    let _url_to_match = if path.is_empty() {
                        format!("{}://{}", protocol, host)
                    } else {
                        format!("{}://{}/{}", protocol, host, path)
                    };

                    // Find best match - first try exact URL match, then host match
                    let matching_entry = entries
                        .iter()
                        .filter(|e| e.url.is_some() && e.username.is_some() && e.password.is_some())
                        .find(|e| {
                            e.url
                                .as_deref()
                                .map(str::to_lowercase)
                                .is_some_and(|u| u.contains(&host.to_lowercase()))
                        });

                    if let Some(entry) = matching_entry {
                        if let (Some(username), Some(password)) = (&entry.username, &entry.password)
                        {
                            println!("username={}", username);
                            println!("password={}", password.expose());
                        }
                    }

                    Ok(())
                }

                CredentialCommands::Store => {
                    // Read credential data from stdin
                    let mut input = String::new();
                    loop {
                        let mut line = String::new();
                        if io::stdin().read_line(&mut line)? == 0 || line.trim().is_empty() {
                            break;
                        }
                        input.push_str(&line);
                    }

                    // Parse the input
                    let mut protocol = String::new();
                    let mut host = String::new();
                    let mut username = String::new();
                    let mut password = String::new();
                    let mut path = String::new();

                    for line in input.lines() {
                        if let Some((key, value)) = line.split_once('=') {
                            match key {
                                "protocol" => protocol = value.to_string(),
                                "host" => host = value.to_string(),
                                "username" => username = value.to_string(),
                                "password" => password = value.to_string(),
                                "path" => path = value.to_string(),
                                _ => {}
                            }
                        }
                    }

                    if host.is_empty() || username.is_empty() || password.is_empty() {
                        return Ok(()); // Not enough info
                    }

                    // Check if entry already exists
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vault_path, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

                    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
                    storage.unlock(&master_key)?;
                    let entries = storage.list_entries()?;

                    let url = if path.is_empty() {
                        format!("{}://{}", protocol, host)
                    } else {
                        format!("{}://{}/{}", protocol, host, path)
                    };

                    let existing = entries.iter().find(|e| {
                        e.url
                            .as_ref()
                            .map(|u| u.to_lowercase().contains(&host.to_lowercase()))
                            .unwrap_or(false)
                            && e.username.as_ref().map(|u| u == &username).unwrap_or(false)
                    });

                    if let Some(entry) = existing {
                        // Update existing entry
                        let mut updated = entry.clone();
                        updated.set_password(password);
                        storage.update_entry(&updated)?;
                    } else {
                        // Create new entry
                        let entry_name = format!("git:{}", host);
                        let entry = VaultEntry::new(&entry_name, EntryType::Password)
                            .with_username(&username)
                            .with_password(password)
                            .with_url(&url)
                            .with_tags(vec!["git".to_string()]);
                        storage.add_entry(&entry)?;
                    }

                    Ok(())
                }

                CredentialCommands::Erase => {
                    // Read credential data from stdin
                    let mut input = String::new();
                    loop {
                        let mut line = String::new();
                        if io::stdin().read_line(&mut line)? == 0 || line.trim().is_empty() {
                            break;
                        }
                        input.push_str(&line);
                    }

                    // Parse the input
                    let mut host = String::new();
                    let mut username = String::new();

                    for line in input.lines() {
                        if let Some((key, value)) = line.split_once('=') {
                            match key {
                                "host" => host = value.to_string(),
                                "username" => username = value.to_string(),
                                _ => {}
                            }
                        }
                    }

                    if host.is_empty() {
                        return Ok(());
                    }

                    // Find and delete matching entry
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vault_path, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;

                    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
                    storage.unlock(&master_key)?;
                    let entries = storage.list_entries()?;

                    let matching_entry = entries.iter().find(|e| {
                        let url_match = e
                            .url
                            .as_ref()
                            .map(|u| u.to_lowercase().contains(&host.to_lowercase()))
                            .unwrap_or(false);
                        let user_match = if username.is_empty() {
                            true
                        } else {
                            e.username.as_ref().map(|u| u == &username).unwrap_or(false)
                        };
                        url_match && user_match
                    });

                    if let Some(entry) = matching_entry {
                        storage.delete_entry(&entry.id)?;
                    }

                    Ok(())
                }
            }
        }

        Commands::Migrate { dry_run, password } => {
            let vault_path = default_vault_path(&cli.vault);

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

        Commands::UnlockMethod { command } => {
            let vault_path = default_vault_path(&cli.vault);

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
                } => match method {
                    UnlockMethodType::Password => {
                        Output::info("Password method is configured during 'vaultic init' or 'vaultic migrate'");
                    }
                    UnlockMethodType::Recovery => {
                        use crate::crypto::keys::UnlockMethod;
                        use crate::crypto::wrap::unwrap_vault_key;
                        use crate::recovery::RecoveryKey;
                        use crate::storage::keyring::{
                            detect_vault_version, KeyringStorage, VaultVersion,
                        };
                        use crate::storage::KdfParamsStorage;

                        // Check vault version
                        let version = detect_vault_version(&vault_path);
                        if version == VaultVersion::V1 {
                            Output::error(
                                "This vault uses the v1 format. Run 'vaultic migrate' first.",
                            );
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
                            if let Some(old_key) =
                                keyring.find_by_method(&UnlockMethod::RecoveryKey)
                            {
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
                        let password_encrypted =
                            match keyring.find_by_method(&UnlockMethod::Password) {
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
                        Output::warning(
                            "IMPORTANT: Write down these 24 words and store them safely!",
                        );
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
                        Output::info(
                            "Tip: Use 'vaultic recovery generate --qr' to display a QR code.",
                        );
                    }
                    UnlockMethodType::Yubikey => {
                        Output::warning("YubiKey setup will be implemented in Phase 3");
                        Output::info("Coming soon: vaultic setup hardware");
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

                UnlockMethodCommands::Test { method } => {
                    Output::info(&format!("Testing {} unlock method...", method));
                    Output::warning("Test functionality will be implemented with each method");
                }
            }

            Ok(())
        }

        Commands::Recovery { command } => {
            let vault_path = default_vault_path(&cli.vault);

            use crate::crypto::keys::UnlockMethod;
            use crate::crypto::wrap::unwrap_vault_key;
            use crate::crypto::MasterKey;
            use crate::recovery::RecoveryKey;
            use crate::storage::keyring::{detect_vault_version, KeyringStorage, VaultVersion};
            use crate::storage::KdfParamsStorage;

            match command {
                RecoveryCommands::Generate {
                    qr,
                    label,
                    password,
                } => {
                    // Check vault version
                    let version = detect_vault_version(&vault_path);
                    if version == VaultVersion::V1 {
                        Output::error(
                            "This vault uses the v1 format. Run 'vaultic migrate' first.",
                        );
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
                    Output::warning(
                        "⚠️  IMPORTANT: Write down these 24 words and store them safely!",
                    );
                    Output::warning("⚠️  This is the ONLY way to recover your vault if you forget your password.");
                    Output::warning("⚠️  Anyone with these words can access your vault!");
                    println!();

                    // Display formatted recovery key
                    println!("{}", recovery_key.display_formatted());

                    // Show QR code if requested
                    if qr {
                        println!();
                        Output::info("QR Code (for backup scanning):");
                        println!();
                        println!("{}", recovery_key.generate_qr()?);
                    }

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

                    Ok(())
                }

                RecoveryCommands::Verify { phrase } => {
                    // Get phrase from argument or prompt
                    let recovery_phrase = if let Some(p) = phrase {
                        p
                    } else {
                        Output::info("Enter your 24-word recovery phrase:");
                        dialoguer::Input::<String>::new()
                            .with_prompt("Recovery phrase")
                            .interact()?
                    };

                    // Validate the phrase
                    match RecoveryKey::from_phrase(&recovery_phrase) {
                        Ok(recovery_key) => {
                            Output::success("✓ Valid BIP39 recovery phrase!");
                            println!();
                            Output::info(&format!("Fingerprint: {}", recovery_key.fingerprint()));
                            Output::info(&format!("Checksum: {}", recovery_key.checksum()));

                            // Check if it matches the configured recovery key
                            let version = detect_vault_version(&vault_path);
                            if version == VaultVersion::V2 {
                                let keyring_storage = KeyringStorage::new(&vault_path);
                                if let Ok(keyring) = keyring_storage.load() {
                                    if let Some(configured) =
                                        keyring.find_by_method(&UnlockMethod::RecoveryKey)
                                    {
                                        if let crate::crypto::keys::MethodData::Recovery {
                                            fingerprint,
                                            ..
                                        } = &configured.method_data
                                        {
                                            if *fingerprint == recovery_key.fingerprint() {
                                                println!();
                                                Output::success("✓ This recovery key matches the configured vault recovery key!");
                                            } else {
                                                println!();
                                                Output::warning("⚠ This recovery key does NOT match the configured vault recovery key.");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            Output::error(&format!("✗ Invalid recovery phrase: {}", e));
                            Output::info("Make sure you entered all 24 words correctly.");
                        }
                    }

                    Ok(())
                }

                RecoveryCommands::Show => {
                    let version = detect_vault_version(&vault_path);
                    if version != VaultVersion::V2 {
                        Output::error("This vault doesn't support recovery keys. Run 'vaultic migrate' first.");
                        return Ok(());
                    }

                    let keyring_storage = KeyringStorage::new(&vault_path);
                    let keyring = keyring_storage.load()?;

                    if let Some(recovery) = keyring.find_by_method(&UnlockMethod::RecoveryKey) {
                        Output::header("Recovery Key Information");
                        println!();

                        if let Some(label) = &recovery.label {
                            println!("  Label:       {}", label);
                        }
                        if let crate::crypto::keys::MethodData::Recovery { fingerprint, .. } =
                            &recovery.method_data
                        {
                            println!("  Fingerprint: {} ...", fingerprint);
                        }
                        println!(
                            "  Created:     {}",
                            recovery.created_at.format("%Y-%m-%d %H:%M:%S UTC")
                        );
                        if let Some(last_used) = recovery.last_used {
                            println!(
                                "  Last used:   {}",
                                last_used.format("%Y-%m-%d %H:%M:%S UTC")
                            );
                        } else {
                            println!("  Last used:   Never");
                        }
                        println!("  ID:          {}", recovery.id);
                    } else {
                        Output::warning("No recovery key configured for this vault.");
                        Output::info("Run 'vaultic recovery generate' to create one.");
                    }

                    Ok(())
                }

                RecoveryCommands::Unlock { phrase, timeout } => {
                    let version = detect_vault_version(&vault_path);
                    if version != VaultVersion::V2 {
                        Output::error("This vault doesn't support recovery key unlock. Run 'vaultic migrate' first.");
                        return Ok(());
                    }

                    let keyring_storage = KeyringStorage::new(&vault_path);
                    let mut keyring = keyring_storage.load()?;

                    // Check if recovery key is configured
                    let recovery_encrypted =
                        match keyring.find_by_method(&UnlockMethod::RecoveryKey) {
                            Some(key) => key,
                            None => {
                                Output::error("No recovery key configured for this vault.");
                                Output::info("Run 'vaultic recovery generate' to create one.");
                                return Ok(());
                            }
                        };

                    // Get recovery phrase
                    let recovery_phrase = if let Some(p) = phrase {
                        p
                    } else {
                        Output::info("Enter your 24-word recovery phrase:");
                        dialoguer::Input::<String>::new()
                            .with_prompt("Recovery phrase")
                            .interact()?
                    };

                    // Parse and derive KEK from recovery phrase
                    let recovery_key = RecoveryKey::from_phrase(&recovery_phrase)?;

                    // Get salt from method data
                    let salt =
                        if let crate::crypto::keys::MethodData::Recovery { salt, fingerprint } =
                            &recovery_encrypted.method_data
                        {
                            // Verify fingerprint matches
                            if *fingerprint != recovery_key.fingerprint() {
                                Output::error(
                                    "Recovery phrase does not match the configured recovery key.",
                                );
                                return Ok(());
                            }
                            salt.clone()
                        } else {
                            Output::error("Invalid recovery key data format");
                            return Ok(());
                        };

                    let kek = recovery_key.derive_kek(&salt)?;

                    // Unwrap vault key
                    let vault_key = match unwrap_vault_key(recovery_encrypted, &kek) {
                        Ok(key) => key,
                        Err(_) => {
                            Output::error("Failed to unlock vault. Invalid recovery phrase.");
                            return Ok(());
                        }
                    };

                    // Convert VaultKey to MasterKey for session
                    let master_key = MasterKey::from_bytes(*vault_key.expose());

                    // Create session
                    let session_mgr = crate::session::SessionManager::new()?;
                    session_mgr.create(&vault_path, &master_key, timeout)?;

                    // Update last_used timestamp
                    if let Some(recovery_mut) =
                        keyring.find_by_method_mut(&UnlockMethod::RecoveryKey)
                    {
                        recovery_mut.mark_used();
                        keyring_storage.save(&keyring)?;
                    }

                    Output::success(&format!(
                        "Vault unlocked with recovery key (expires in {} minutes)",
                        timeout
                    ));

                    Ok(())
                }
            }
        }

        Commands::TotpCmd { command } => {
            match command {
                TotpCommands::Scan {
                    image,
                    entry,
                    name,
                    dry_run,
                } => {
                    let path = std::path::Path::new(&image);

                    if !path.exists() {
                        Output::error(&format!("File not found: {}", image));
                        return Ok(());
                    }

                    // Scan the QR code
                    let spinner = Output::spinner("Scanning QR code...");
                    let totp = match crate::totp::Totp::scan_qr_image(path) {
                        Ok(totp) => {
                            spinner.finish_and_clear();
                            totp
                        }
                        Err(e) => {
                            spinner.finish_and_clear();
                            Output::error(&format!("Failed to scan QR code: {}", e));
                            return Ok(());
                        }
                    };

                    let secret = totp.secret_base32();
                    let uri = totp.to_uri();
                    let issuer = totp.get_issuer().map(String::from);
                    let account = totp.get_account().map(String::from);

                    // Display decoded information
                    Output::success("QR code decoded successfully");
                    if let Some(ref issuer) = issuer {
                        Output::field("Issuer", issuer);
                    }
                    if let Some(ref account) = account {
                        Output::field("Account", account);
                    }
                    Output::field("URI", &uri);

                    if dry_run {
                        Output::field("Secret", &secret);
                        return Ok(());
                    }

                    // Require unlocked vault for save operations
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vault_path, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
                    let _ = session_mgr.refresh(15);

                    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
                    storage.unlock(&master_key)?;

                    if let Some(ref entry_query) = entry {
                        // Attach to existing entry
                        let filter = crate::models::SearchFilter {
                            query: Some(entry_query.clone()),
                            entry_type: None,
                            tags: vec![],
                            folder: None,
                            favorites_only: false,
                            needs_rotation: false,
                            weak_passwords: false,
                            offset: 0,
                            limit: Some(10),
                        };
                        let entries = storage.search_entries(&filter)?;

                        if entries.is_empty() {
                            Output::error(&format!("No entry found matching '{}'", entry_query));
                            return Ok(());
                        }

                        let mut target = if entries.len() == 1 {
                            entries.into_iter().next().unwrap()
                        } else {
                            let idx =
                                Prompts::select_entry(&entries, "Select entry to add TOTP to:")?;
                            entries.into_iter().nth(idx).unwrap()
                        };

                        // Warn if entry already has TOTP
                        if target.totp_secret.is_some()
                            && !Prompts::confirm(
                                &format!(
                                    "'{}' already has TOTP configured. Overwrite?",
                                    target.name
                                ),
                                false,
                            )?
                        {
                            Output::info("Cancelled");
                            return Ok(());
                        }

                        target.totp_secret = Some(crate::models::SensitiveString::new(secret));
                        target.updated_at = chrono::Utc::now();
                        storage.update_entry(&target)?;
                        Output::success(&format!("TOTP added to '{}'", target.name));
                    } else {
                        // Create new entry
                        let entry_name = if let Some(ref n) = name {
                            n.clone()
                        } else {
                            // Auto-generate name from issuer/account
                            match (&issuer, &account) {
                                (Some(i), Some(a)) => format!("{} ({})", i, a),
                                (Some(i), None) => i.clone(),
                                (None, Some(a)) => a.clone(),
                                (None, None) => dialoguer::Input::<String>::new()
                                    .with_prompt("Entry name")
                                    .interact()?,
                            }
                        };

                        let mut new_entry = crate::models::VaultEntry::new(
                            &entry_name,
                            crate::models::EntryType::Totp,
                        );
                        new_entry.totp_secret = Some(crate::models::SensitiveString::new(secret));
                        if let Some(ref a) = account {
                            new_entry.username = Some(a.clone());
                        }

                        storage.add_entry(&new_entry)?;
                        Output::success(&format!("Entry '{}' created with TOTP", entry_name));
                    }

                    // Show current TOTP code
                    if let Ok(display) = crate::totp::TotpDisplay::from_totp(&totp) {
                        println!(
                            "\n  {} {} {} ({}s remaining)",
                            "Current code:".dimmed(),
                            display.formatted_code().bold(),
                            display.progress_bar(15),
                            display.remaining,
                        );
                    }

                    Ok(())
                }

                TotpCommands::Show { query, copy, watch } => {
                    let vault_path = default_vault_path(&cli.vault);

                    // Try the agent first. Returns (entry id, name, current
                    // TotpView) so a --watch loop can refresh by id without
                    // re-running search every tick.
                    let routed = agent_bridge::route_get_totp(&vault_path, &query, |summaries| {
                        let names: Vec<String> = summaries.iter().map(|s| s.name.clone()).collect();
                        FuzzySelect::with_theme(&ColorfulTheme::default())
                            .with_prompt("Multiple matches found. Select one:")
                            .items(&names)
                            .default(0)
                            .interact()
                            .ok()
                    });

                    match routed {
                        Some(Ok((id, name, view))) => {
                            let display = crate::totp::TotpDisplay {
                                code: view.code.clone(),
                                remaining: view.period_remaining_seconds as u64,
                                period: view.period_total_seconds as u64,
                            };
                            if watch {
                                Output::info(&format!(
                                    "Showing TOTP codes for '{}' (Ctrl+C to stop)",
                                    name
                                ));
                                // First tick uses the view we already have.
                                print_totp_line(&display);
                                loop {
                                    std::thread::sleep(Duration::from_secs(1));
                                    match agent_bridge::route_get_totp_for_id(&vault_path, id) {
                                        Some(Ok(v)) => {
                                            let d = crate::totp::TotpDisplay {
                                                code: v.code,
                                                remaining: v.period_remaining_seconds as u64,
                                                period: v.period_total_seconds as u64,
                                            };
                                            print_totp_line(&d);
                                        }
                                        Some(Err(msg)) => {
                                            println!();
                                            Output::error(&msg);
                                            return Ok(());
                                        }
                                        None => {
                                            println!();
                                            Output::warning(
                                                "Agent locked or unreachable; stopping watch.",
                                            );
                                            return Ok(());
                                        }
                                    }
                                }
                            } else {
                                println!(
                                    "  {} {} {}",
                                    display.formatted_code().bold(),
                                    display.progress_bar(20),
                                    format!("{}s remaining", display.remaining).dimmed(),
                                );
                                if copy {
                                    copy_to_clipboard(&view.code, 30)?;
                                }
                                return Ok(());
                            }
                        }
                        Some(Err(msg)) => {
                            Output::error(&msg);
                            return Ok(());
                        }
                        None => { /* fall through to local path */ }
                    }

                    // Local fallback: requires a CLI session.
                    let session_mgr = crate::session::SessionManager::new()?;
                    let (vp, master_key) = session_mgr
                        .load()
                        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
                    let _ = session_mgr.refresh(15);

                    let mut storage = crate::storage::VaultStorage::open(&vp)?;
                    storage.unlock(&master_key)?;

                    let filter = crate::models::SearchFilter {
                        query: Some(query.clone()),
                        entry_type: None,
                        tags: vec![],
                        folder: None,
                        favorites_only: false,
                        needs_rotation: false,
                        weak_passwords: false,
                        offset: 0,
                        limit: Some(10),
                    };
                    let entries = storage.search_entries(&filter)?;

                    if entries.is_empty() {
                        Output::error(&format!("No entry found matching '{}'", query));
                        return Ok(());
                    }

                    let entry_ref = if entries.len() == 1 {
                        &entries[0]
                    } else {
                        let idx = Prompts::select_entry(&entries, "Select entry:")?;
                        &entries[idx]
                    };

                    let secret = match &entry_ref.totp_secret {
                        Some(s) => s.expose().to_string(),
                        None => {
                            Output::error(&format!("'{}' has no TOTP configured", entry_ref.name));
                            return Ok(());
                        }
                    };

                    let totp = crate::totp::Totp::new(&secret)?;

                    if watch {
                        Output::info(&format!(
                            "Showing TOTP codes for '{}' (Ctrl+C to stop)",
                            entry_ref.name
                        ));
                        loop {
                            if let Ok(display) = crate::totp::TotpDisplay::from_totp(&totp) {
                                print_totp_line(&display);
                            }
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    } else {
                        let display = crate::totp::TotpDisplay::from_totp(&totp)?;
                        println!(
                            "  {} {} {}",
                            display.formatted_code().bold(),
                            display.progress_bar(20),
                            format!("{}s remaining", display.remaining).dimmed(),
                        );

                        if copy {
                            copy_to_clipboard(&totp.generate()?, 30)?;
                        }
                    }

                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    // Mirrors the exact filter+find selection used by `credential get`
    // (CredentialCommands::Get). Kept in sync so the regression test below
    // guards the non-panicking url matching against a mixed entry set.
    fn credential_get_select<'a>(entries: &'a [VaultEntry], host: &str) -> Option<&'a VaultEntry> {
        entries
            .iter()
            .filter(|e| e.url.is_some() && e.username.is_some() && e.password.is_some())
            .find(|e| {
                e.url
                    .as_deref()
                    .map(str::to_lowercase)
                    .is_some_and(|u| u.contains(&host.to_lowercase()))
            })
    }

    #[test]
    fn test_credential_get_mixed_url_no_panic() {
        // One entry with url = None (must not panic the matcher) and one with a
        // url that matches the host. The matcher must skip the None entry and
        // select the matching one.
        let entries = vec![
            VaultEntry::new("NoUrl", EntryType::Password)
                .with_username("alice")
                .with_password("pw-none"),
            VaultEntry::new("GitHub", EntryType::Password)
                .with_username("bob")
                .with_password("pw-github")
                .with_url("https://github.com/login"),
        ];

        let selected = credential_get_select(&entries, "github.com");
        assert!(selected.is_some(), "expected a match for github.com");
        let selected = selected.unwrap();
        assert_eq!(selected.name, "GitHub");
        assert_eq!(selected.username.as_deref(), Some("bob"));

        // A host with no matching url yields None (and still no panic on the
        // url = None entry).
        assert!(credential_get_select(&entries, "example.org").is_none());
    }

    #[test]
    fn test_entry_row_conversion() {
        let entry = VaultEntry::new("Test", EntryType::Password)
            .with_username("user@test.com")
            .with_tags(vec!["work".to_string()]);

        let row = EntryRow::from(&entry);
        assert_eq!(row.name, "Test");
        assert_eq!(row.username, "user@test.com");
    }

    #[test]
    fn test_cli_add_with_fields() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "MyEntry",
            "--username",
            "user@example.com",
            "--password",
            "secret",
            "--field",
            "key1=value1",
            "--field",
            "key2=value2",
            "--notes",
            "Some notes",
            "--favorite",
        ])
        .unwrap();

        match cli.command {
            Commands::Add {
                name,
                fields,
                notes,
                favorite,
                ..
            } => {
                assert_eq!(name, "MyEntry");
                assert_eq!(fields.len(), 2);
                assert_eq!(fields[0], "key1=value1");
                assert_eq!(fields[1], "key2=value2");
                assert_eq!(notes, Some("Some notes".to_string()));
                assert!(favorite);
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_batch_delete() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "batch",
            "delete",
            "--filter",
            "test",
            "--tags",
            "old,unused",
            "--yes",
        ])
        .unwrap();

        match cli.command {
            Commands::Batch {
                command:
                    BatchCommands::Delete {
                        filter, tags, yes, ..
                    },
            } => {
                assert_eq!(filter, Some("test".to_string()));
                assert_eq!(tags, Some("old,unused".to_string()));
                assert!(yes);
            }
            _ => panic!("Expected Batch Delete command"),
        }
    }

    #[test]
    fn test_cli_batch_move() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "batch",
            "move",
            "--filter",
            "github",
            "--to",
            "work/development",
        ])
        .unwrap();

        match cli.command {
            Commands::Batch {
                command: BatchCommands::Move { filter, to, .. },
            } => {
                assert_eq!(filter, Some("github".to_string()));
                assert_eq!(to, "work/development");
            }
            _ => panic!("Expected Batch Move command"),
        }
    }

    #[test]
    fn test_cli_credential_get() {
        let cli = Cli::try_parse_from(["vaultic", "credential", "get"]).unwrap();

        match cli.command {
            Commands::Credential {
                command: CredentialCommands::Get,
            } => {}
            _ => panic!("Expected Credential Get command"),
        }
    }

    #[test]
    fn test_cli_credential_store() {
        let cli = Cli::try_parse_from(["vaultic", "credential", "store"]).unwrap();

        match cli.command {
            Commands::Credential {
                command: CredentialCommands::Store,
            } => {}
            _ => panic!("Expected Credential Store command"),
        }
    }

    #[test]
    fn test_cli_history() {
        let cli = Cli::try_parse_from(["vaultic", "history", "github", "--show"]).unwrap();

        match cli.command {
            Commands::History {
                query,
                show,
                restore,
            } => {
                assert_eq!(query, "github");
                assert!(show);
                assert_eq!(restore, None);
            }
            _ => panic!("Expected History command"),
        }
    }

    #[test]
    fn test_cli_add_with_totp_secret() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "GitHub",
            "--username",
            "user@example.com",
            "--totp-secret",
            "JBSWY3DPEHPK3PXP",
        ])
        .unwrap();

        match cli.command {
            Commands::Add {
                name,
                totp_secret,
                totp_uri,
                ..
            } => {
                assert_eq!(name, "GitHub");
                assert_eq!(totp_secret, Some("JBSWY3DPEHPK3PXP".to_string()));
                assert_eq!(totp_uri, None);
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_add_with_totp_uri() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "GitHub",
            "--totp-uri",
            "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        ])
        .unwrap();

        match cli.command {
            Commands::Add { totp_uri, .. } => {
                assert!(totp_uri.is_some());
                assert!(totp_uri.unwrap().starts_with("otpauth://"));
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_totp_scan() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "totp",
            "scan",
            "/path/to/qr.png",
            "--entry",
            "GitHub",
        ])
        .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command:
                    TotpCommands::Scan {
                        image,
                        entry,
                        name,
                        dry_run,
                    },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert_eq!(entry, Some("GitHub".to_string()));
                assert_eq!(name, None);
                assert!(!dry_run);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_scan_dry_run() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "scan", "/path/to/qr.png", "--dry-run"])
            .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Scan { image, dry_run, .. },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert!(dry_run);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_scan_with_name() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "totp",
            "scan",
            "/path/to/qr.png",
            "--name",
            "My Service",
        ])
        .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command:
                    TotpCommands::Scan {
                        image, name, entry, ..
                    },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert_eq!(name, Some("My Service".to_string()));
                assert_eq!(entry, None);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_show() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "show", "GitHub", "--copy"]).unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Show { query, copy, watch },
            } => {
                assert_eq!(query, "GitHub");
                assert!(copy);
                assert!(!watch);
            }
            _ => panic!("Expected Totp Show command"),
        }
    }

    #[test]
    fn test_cli_totp_show_watch() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "show", "GitHub", "--watch"]).unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Show { query, copy, watch },
            } => {
                assert_eq!(query, "GitHub");
                assert!(!copy);
                assert!(watch);
            }
            _ => panic!("Expected Totp Show command"),
        }
    }
}
