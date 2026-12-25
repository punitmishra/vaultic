//! Batch operations.

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn batch(_ctx: &CommandCtx, command: BatchCommands) -> Result<(), Box<dyn std::error::Error>> {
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
