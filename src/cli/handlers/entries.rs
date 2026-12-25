//! Entry CRUD commands: add, get, list, edit, delete, search.

use dialoguer::{theme::ColorfulTheme, FuzzySelect, Input, Password};

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::{agent_bridge, CommandCtx};
use crate::models::VaultEntry;

#[allow(clippy::too_many_arguments)]
pub fn add(
    _ctx: &CommandCtx,
    name: String,
    r#type: EntryTypeArg,
    username: Option<String>,
    password: Option<String>,
    generate: bool,
    length: usize,
    url: Option<String>,
    tags: Option<String>,
    folder: Option<String>,
    favorite: bool,
    fields: Vec<String>,
    notes: Option<String>,
    auto_tag: bool,
    totp_secret: Option<String>,
    totp_uri: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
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
                entry.totp_secret = Some(crate::models::SensitiveString::new(totp.secret_base32()));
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
                entry.totp_secret = Some(crate::models::SensitiveString::new(secret.clone()));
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

pub fn get(
    ctx: &CommandCtx,
    query: String,
    copy: bool,
    show: bool,
    qr: bool,
    field: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();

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
            copy_to_clipboard(&value, clipboard_clear_secs())?;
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
            copy_to_clipboard(password.expose(), clipboard_clear_secs())?;
        } else {
            Output::warning("No password to copy");
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn list(
    ctx: &CommandCtx,
    query: Option<String>,
    folder: Option<String>,
    tags: Option<String>,
    favorites: bool,
    needs_rotation: bool,
    weak: bool,
    limit: Option<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();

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

pub fn delete(
    _ctx: &CommandCtx,
    query: String,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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

pub fn search(ctx: &CommandCtx, query: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();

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
                    copy_to_clipboard(password.expose(), clipboard_clear_secs())?;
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
            copy_to_clipboard(password.expose(), clipboard_clear_secs())?;
        }
    }

    Ok(())
}

/// The set of field changes gathered from an interactive `edit` session.
pub struct EditChanges {
    pub name: String,
    pub username: Option<String>,
    pub new_password: Option<String>,
    pub url: Option<String>,
    pub tags: Vec<String>,
    pub folder: Option<String>,
    pub favorite: bool,
}

/// Apply gathered edit changes to a stored entry, archiving the previous
/// password into history when the password changes. Kept separate from the
/// interactive prompts so the mutate+persist logic is unit-testable.
pub fn apply_edit(mut entry: VaultEntry, changes: EditChanges) -> VaultEntry {
    entry.name = changes.name;
    entry.username = changes.username;
    if let Some(new_password) = changes.new_password {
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
    entry.url = changes.url;
    entry.tags = changes.tags;
    entry.folder = changes.folder;
    entry.favorite = changes.favorite;
    entry.updated_at = chrono::Utc::now();
    entry
}

/// Gather the user's intended changes to `entry` via interactive prompts.
fn gather_edit_changes(entry: &VaultEntry) -> Result<EditChanges, Box<dyn std::error::Error>> {
    // Edit name
    let new_name: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("Name")
        .default(entry.name.clone())
        .interact_text()?;

    // Edit username
    let current_username = entry.username.clone().unwrap_or_default();
    let new_username: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("Username")
        .default(current_username)
        .allow_empty(true)
        .interact_text()?;
    let username = if new_username.is_empty() {
        None
    } else {
        Some(new_username)
    };

    // Edit password
    let new_password = if Prompts::confirm("Change password?", false)? {
        let new_password = Password::with_theme(&ColorfulTheme::default())
            .with_prompt("New password")
            .allow_empty_password(true)
            .interact()?;
        if new_password.is_empty() {
            None
        } else {
            Some(new_password)
        }
    } else {
        None
    };

    // Edit URL
    let current_url = entry.url.clone().unwrap_or_default();
    let new_url: String = Input::with_theme(&ColorfulTheme::default())
        .with_prompt("URL")
        .default(current_url)
        .allow_empty(true)
        .interact_text()?;
    let url = if new_url.is_empty() {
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
    let tags = new_tags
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
    let folder = if new_folder.is_empty() {
        None
    } else {
        Some(new_folder)
    };

    // Toggle favorite
    let favorite = Prompts::confirm("Favorite?", entry.favorite)?;

    Ok(EditChanges {
        name: new_name,
        username,
        new_password,
        url,
        tags,
        folder,
        favorite,
    })
}

pub fn edit(_ctx: &CommandCtx, query: String) -> Result<(), Box<dyn std::error::Error>> {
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

    // Gather intended changes (interactive), then apply+persist (pure).
    let changes = gather_edit_changes(&entry)?;
    let entry = apply_edit(entry, changes);

    // Save the entry
    storage.update_entry(&entry)?;
    Output::success(&format!("Updated '{}'", entry.name));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::EntryType;

    #[test]
    fn apply_edit_updates_fields_and_archives_old_password() {
        let entry = VaultEntry::new("Old", EntryType::Password)
            .with_username("olduser")
            .with_password("oldpass");
        assert_eq!(entry.password_history.len(), 0);

        let changes = EditChanges {
            name: "New".to_string(),
            username: Some("newuser".to_string()),
            new_password: Some("newpass".to_string()),
            url: Some("https://example.com".to_string()),
            tags: vec!["a".to_string(), "b".to_string()],
            folder: Some("work".to_string()),
            favorite: true,
        };

        let updated = apply_edit(entry, changes);
        assert_eq!(updated.name, "New");
        assert_eq!(updated.username.as_deref(), Some("newuser"));
        assert_eq!(
            updated.password.as_ref().map(|p| p.expose().to_string()),
            Some("newpass".to_string())
        );
        assert_eq!(updated.password_history.len(), 1);
        assert_eq!(updated.password_history[0].password.expose(), "oldpass");
        assert_eq!(updated.url.as_deref(), Some("https://example.com"));
        assert_eq!(updated.tags, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(updated.folder.as_deref(), Some("work"));
        assert!(updated.favorite);
        assert!(updated.password_changed_at.is_some());
    }

    #[test]
    fn apply_edit_without_password_change_leaves_history_and_password() {
        let entry = VaultEntry::new("Keep", EntryType::Password).with_password("oldpass");
        let changes = EditChanges {
            name: "Keep".to_string(),
            username: None,
            new_password: None,
            url: None,
            tags: vec![],
            folder: None,
            favorite: false,
        };
        let updated = apply_edit(entry, changes);
        assert_eq!(updated.password_history.len(), 0);
        assert_eq!(
            updated.password.as_ref().map(|p| p.expose().to_string()),
            Some("oldpass".to_string())
        );
    }
}
