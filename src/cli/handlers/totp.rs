//! TOTP operations.

use std::time::Duration;

use colored::Colorize;
use dialoguer::{theme::ColorfulTheme, FuzzySelect};

use crate::cli::agent_bridge;

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn totp(ctx: &CommandCtx, command: TotpCommands) -> Result<(), Box<dyn std::error::Error>> {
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
                    let idx = Prompts::select_entry(&entries, "Select entry to add TOTP to:")?;
                    entries.into_iter().nth(idx).unwrap()
                };

                // Warn if entry already has TOTP
                if target.totp_secret.is_some()
                    && !Prompts::confirm(
                        &format!("'{}' already has TOTP configured. Overwrite?", target.name),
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

                let mut new_entry =
                    crate::models::VaultEntry::new(&entry_name, crate::models::EntryType::Totp);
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
            let vault_path = ctx.vault_path.clone();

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
                                    Output::warning("Agent locked or unreachable; stopping watch.");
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
                            copy_to_clipboard(&view.code, clipboard_clear_secs())?;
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
                    copy_to_clipboard(&totp.generate()?, clipboard_clear_secs())?;
                }
            }

            Ok(())
        }
    }
}
