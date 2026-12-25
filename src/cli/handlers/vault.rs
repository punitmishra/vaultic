//! Vault lifecycle commands: init, unlock, lock, status, migrate.

use crate::cli::ui::*;
use crate::cli::{agent_bridge, CommandCtx};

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
