//! Secure entry sharing.

use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn share(
    _ctx: &CommandCtx,
    query: String,
    to: String,
    one_time: bool,
    expires: Option<u32>,
) -> Result<(), Box<dyn std::error::Error>> {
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
            storage.list_identities().ok().and_then(|ids| {
                ids.into_iter()
                    .find(|i| i.name.to_lowercase() == to.to_lowercase())
            })
        })
        .ok_or_else(|| {
            format!(
                "Recipient '{}' not found. Add their identity first with 'vaultic identity add'.",
                to
            )
        })?;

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
