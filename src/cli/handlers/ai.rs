//! AI-assisted commands: suggest, exec, shell-init.

use colored::Colorize;

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn suggest(
    _ctx: &CommandCtx,
    analyze: bool,
    check_breaches: bool,
    auto_tag: bool,
    apply: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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

        let mut entries_to_update: Vec<(crate::models::VaultEntry, Vec<String>)> = Vec::new();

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
            backend: effective_ai_backend(),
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
            backend: effective_ai_backend(),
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

pub fn exec(
    _ctx: &CommandCtx,
    entry: String,
    command: Vec<String>,
    env_mappings: Vec<String>,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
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
        .find(|e| e.name.to_lowercase() == entry.to_lowercase() || e.id.to_string() == entry)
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
            let display_value =
                if name.contains("PASSWORD") || name.contains("SECRET") || name.contains("KEY") {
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

pub fn shell_init(
    _ctx: &CommandCtx,
    shell: ShellType,
    fzf: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let script = match shell {
        ShellType::Bash => generate_bash_init(fzf),
        ShellType::Zsh => generate_zsh_init(fzf),
        ShellType::Fish => generate_fish_init(fzf),
        ShellType::Powershell => generate_powershell_init(fzf),
    };
    println!("{}", script);
    Ok(())
}
