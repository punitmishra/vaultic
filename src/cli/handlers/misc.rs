//! Miscellaneous commands: tui, config, completions.

use std::io;

use clap::CommandFactory;
use clap_complete::{generate, Shell};

use crate::cli::args::*;
use crate::cli::ui::*;
use crate::cli::CommandCtx;

pub fn tui(ctx: &CommandCtx, theme: String) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = ctx.vault_path.clone();
    let resolved_theme = crate::tui::theme::Theme::from_name(&theme).ok_or_else(|| {
        anyhow::anyhow!(
            "Unknown theme '{}'. Available: {}",
            theme,
            crate::tui::theme::THEME_NAMES.join(", ")
        )
    })?;
    Output::info("Starting TUI mode...");
    crate::tui::run_with_vault(Some(&vault_path), resolved_theme)?;
    Ok(())
}

pub fn config(
    _ctx: &CommandCtx,
    key: Option<String>,
    value: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    match (key, value) {
        (Some(k), Some(v)) => {
            Output::info(&format!("Setting {} = {}", k, v));
        }
        (Some(k), None) => {
            Output::info(&format!("Getting config: {}", k));
        }
        (None, _) => {
            Output::header("Configuration");
            Output::warning("Config management not yet implemented");
        }
    }
    Ok(())
}

pub fn completions(_ctx: &CommandCtx, shell: Shell) -> Result<(), Box<dyn std::error::Error>> {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    generate(shell, &mut cmd, name, &mut io::stdout());
    Ok(())
}
