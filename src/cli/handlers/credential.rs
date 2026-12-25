//! Git credential helper.

use std::io;

use crate::models::{EntryType, VaultEntry};

use crate::cli::args::*;
use crate::cli::CommandCtx;

pub fn credential(
    _ctx: &CommandCtx,
    command: CredentialCommands,
) -> Result<(), Box<dyn std::error::Error>> {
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
                if let (Some(username), Some(password)) = (&entry.username, &entry.password) {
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
