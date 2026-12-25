//! Audit commands: health, history.

use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn health(
    ctx: &CommandCtx,
    verbose: bool,
    check_breaches: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;
    let (_, master_key) = session_mgr.load()?;

    let vault_path = ctx.vault_path.clone();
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
            backend: effective_ai_backend(),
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

pub fn history(
    _ctx: &CommandCtx,
    query: String,
    show: bool,
    restore: Option<usize>,
) -> Result<(), Box<dyn std::error::Error>> {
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
            e.name.to_lowercase().contains(&query.to_lowercase()) || e.id.to_string() == query
        })
        .ok_or_else(|| format!("Entry '{}' not found", query))?;

    let history = entry.get_password_history();

    if let Some(index) = restore {
        if index == 0 || index > history.len() {
            return Err(format!("Invalid history index. Available: 1-{}", history.len()).into());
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
