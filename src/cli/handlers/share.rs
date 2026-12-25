//! Secure entry sharing.

use std::path::PathBuf;

use crate::cli::args::ShareCommands;
use crate::cli::ui::*;
use crate::cli::CommandCtx;
use crate::sharing::{ShareEnvelope, SharingManager};

/// Dispatch the `share` subcommand group.
pub fn share(ctx: &CommandCtx, command: ShareCommands) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ShareCommands::Create {
            query,
            to,
            one_time,
            expires,
            out,
        } => create(ctx, query, to, one_time, expires, out),
        ShareCommands::Receive { input, from_file } => receive(ctx, input, from_file),
    }
}

/// Load the CLI session + master key and open the unlocked vault.
///
/// Shared preamble for both `create` and `receive`; mirrors the session
/// handling used across the other handlers.
fn open_unlocked_vault() -> Result<crate::storage::VaultStorage, Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;
    let (vault_path, master_key) = session_mgr
        .load()
        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
    let _ = session_mgr.refresh(15);

    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
    storage.unlock(&master_key)?;
    Ok(storage)
}

/// Build a [`SharingManager`] from the vault owner's own keypair.
///
/// Both share paths need the owner's identity; the error hint is identical so
/// a user without an identity is pointed at `identity show` the same way.
fn own_sharing_manager(
    storage: &crate::storage::VaultStorage,
) -> Result<SharingManager, Box<dyn std::error::Error>> {
    let own_keypair = storage
        .get_own_keypair()?
        .ok_or("No identity set up. Run 'vaultic identity show' first to create one.")?;
    let owner_name = storage
        .get_owner_name()?
        .unwrap_or_else(|| "Unknown".to_string());
    Ok(SharingManager::new(own_keypair, owner_name))
}

/// Create a share for a recipient. Preserves the previous `share` behavior:
/// resolves the entry + recipient, builds the authenticated share, records it,
/// and either writes a self-contained artifact to `--out` or prints a link.
fn create(
    _ctx: &CommandCtx,
    query: String,
    to: String,
    one_time: bool,
    expires: Option<u32>,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let storage = open_unlocked_vault()?;
    let sharing_manager = own_sharing_manager(&storage)?;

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

    // Create the authenticated share
    let share = sharing_manager.create_share(
        entry,
        &recipient,
        one_time,
        expires,
        if one_time { Some(1) } else { None },
    )?;

    // Record it on the sender side (unchanged from the previous behavior).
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

    let envelope = ShareEnvelope::from_shared_secret(&share);

    match out {
        Some(path) => {
            // Write the self-contained artifact as bytes for file transport.
            let bytes = envelope.to_bytes()?;
            std::fs::write(&path, &bytes)?;
            println!();
            Output::success(&format!("Wrote share artifact to {}", path.display()));
        }
        None => {
            // Print the self-contained link for the recipient to receive.
            let link = envelope.to_link();
            println!();
            Output::info(&format!("Share link: {}", link));
        }
    }

    if one_time {
        println!();
        Output::info(
            "Note: --one-time is enforced only for agent-mediated retrieval; exported files and links can be received more than once.",
        );
    }

    Ok(())
}

/// Receive a share (from a link or a file), verify it, and import the entry.
fn receive(
    _ctx: &CommandCtx,
    input: String,
    from_file: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut storage = open_unlocked_vault()?;
    let sharing_manager = own_sharing_manager(&storage)?;

    // Parse the artifact. Treat `input` as a file when asked explicitly, or
    // when it names an existing path; otherwise parse it as a link.
    let as_file = from_file || std::path::Path::new(&input).is_file();
    let envelope = if as_file {
        // Mirror `sharing::MAX_ENVELOPE_BYTES` (512 KiB). That constant is
        // private to the sharing module, so keep an equal local cap here and
        // reject an over-size file *before* reading it. Otherwise
        // `std::fs::read` would allocate the entire attacker-named file into
        // memory before `from_bytes` ever applied its cap, letting a multi-GB
        // file OOM/abort the process.
        const MAX_ENVELOPE_BYTES: u64 = 512 * 1024;
        let len = std::fs::metadata(&input)?.len();
        if len > MAX_ENVELOPE_BYTES {
            return Err(format!(
                "Share file is too large ({} bytes; max {} bytes)",
                len, MAX_ENVELOPE_BYTES
            )
            .into());
        }
        let bytes = std::fs::read(&input)?;
        ShareEnvelope::from_bytes(&bytes)?
    } else {
        ShareEnvelope::from_link(&input)?
    };

    // open_envelope runs sender-signature + recipient-authorization + expiry
    // verification; on any failure it returns before an entry is written.
    let data = sharing_manager.open_envelope(&envelope)?;

    // Import the decrypted entry (tagged imported + from:<sender>).
    let entry = sharing_manager.import_from_share(&data);
    storage.add_entry(&entry)?;

    Output::success(&format!(
        "Received and imported '{}' from {}",
        entry.name, data.sender_name
    ));
    if let Some(username) = &entry.username {
        println!("  Username: {}", username);
    }
    Output::info(&format!(
        "Stored with tags: imported, from:{}",
        data.sender_name
    ));

    Ok(())
}
