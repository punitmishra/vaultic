//! Presentation helpers: output formatting, prompts, tables, clipboard,
//! QR codes, status rendering, and shell-init script builders.

use std::io;
use std::time::Duration;

use colored::Colorize;
use dialoguer::{theme::ColorfulTheme, Confirm, FuzzySelect, Input, Password, Select};
use indicatif::{ProgressBar, ProgressStyle};
use tabled::{settings::Style, Table, Tabled};

use crate::crypto::{PasswordAnalyzer, PasswordGenerator};
use crate::models::{PasswordStrength, VaultEntry};

use super::agent_bridge;

/// CLI output helpers
pub struct Output;

impl Output {
    /// Print a success message
    pub fn success(message: &str) {
        println!("{} {}", "✓".green().bold(), message);
    }

    /// Print an error message
    pub fn error(message: &str) {
        eprintln!("{} {}", "✗".red().bold(), message);
    }

    /// Print a warning message
    pub fn warning(message: &str) {
        println!("{} {}", "⚠".yellow().bold(), message);
    }

    /// Print an info message
    pub fn info(message: &str) {
        println!("{} {}", "ℹ".blue().bold(), message);
    }

    /// Print a header
    pub fn header(title: &str) {
        println!("\n{}", title.bold().underline());
    }

    /// Create a progress spinner
    pub fn spinner(message: &str) -> ProgressBar {
        let pb = ProgressBar::new_spinner();
        pb.set_style(
            ProgressStyle::default_spinner()
                .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
                .template("{spinner:.cyan} {msg}")
                .unwrap(),
        );
        pb.set_message(message.to_string());
        pb.enable_steady_tick(Duration::from_millis(80));
        pb
    }

    /// Print a key-value pair
    pub fn field(key: &str, value: &str) {
        println!("  {}: {}", key.dimmed(), value);
    }

    /// Print a masked password
    pub fn masked_password(password: &str) {
        let masked = "*".repeat(password.len().min(20));
        println!("  {}: {}", "Password".dimmed(), masked);
    }

    /// Print password strength indicator
    pub fn strength(strength: PasswordStrength) {
        let (label, color) = match strength {
            PasswordStrength::VeryWeak => ("Very Weak", "red"),
            PasswordStrength::Weak => ("Weak", "yellow"),
            PasswordStrength::Fair => ("Fair", "cyan"),
            PasswordStrength::Strong => ("Strong", "green"),
            PasswordStrength::VeryStrong => ("Very Strong", "bright green"),
        };
        println!(
            "  {}: {} {}",
            "Strength".dimmed(),
            strength.emoji(),
            label.color(color)
        );
    }
}

/// Interactive prompts
pub struct Prompts;

impl Prompts {
    /// Get master password
    pub fn master_password(confirm: bool) -> io::Result<String> {
        let theme = ColorfulTheme::default();

        let password = Password::with_theme(&theme)
            .with_prompt("Master password")
            .interact()
            .map_err(|e| io::Error::other(e.to_string()))?;

        if confirm {
            let confirm_pwd = Password::with_theme(&theme)
                .with_prompt("Confirm password")
                .interact()
                .map_err(|e| io::Error::other(e.to_string()))?;

            if password != confirm_pwd {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Passwords don't match",
                ));
            }
        }

        Ok(password)
    }

    /// Select an entry from a list
    pub fn select_entry(entries: &[VaultEntry], prompt: &str) -> io::Result<usize> {
        let items: Vec<String> = entries
            .iter()
            .map(|e| {
                let username = e.username.as_deref().unwrap_or("-");
                format!("{} ({})", e.name, username)
            })
            .collect();

        FuzzySelect::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .items(&items)
            .default(0)
            .interact()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Confirm an action
    pub fn confirm(prompt: &str, default: bool) -> io::Result<bool> {
        Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .default(default)
            .interact()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Get text input
    pub fn input(prompt: &str, default: Option<&str>) -> io::Result<String> {
        let theme = ColorfulTheme::default();
        let mut input = Input::with_theme(&theme).with_prompt(prompt);

        if let Some(d) = default {
            input = input.default(d.to_string());
        }

        input
            .interact_text()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Get password input (hidden)
    pub fn password(prompt: &str) -> io::Result<String> {
        Password::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .allow_empty_password(true)
            .interact()
            .map_err(|e| io::Error::other(e.to_string()))
    }

    /// Select from options
    pub fn select(prompt: &str, options: &[&str], default: usize) -> io::Result<usize> {
        Select::with_theme(&ColorfulTheme::default())
            .with_prompt(prompt)
            .items(options)
            .default(default)
            .interact()
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

/// Entry table display
#[derive(Tabled)]
pub struct EntryRow {
    #[tabled(rename = "Name")]
    pub name: String,
    #[tabled(rename = "Type")]
    pub entry_type: String,
    #[tabled(rename = "Username")]
    pub username: String,
    #[tabled(rename = "Strength")]
    pub strength: String,
    #[tabled(rename = "Last Used")]
    pub last_used: String,
    #[tabled(rename = "Tags")]
    pub tags: String,
}

impl From<&VaultEntry> for EntryRow {
    fn from(entry: &VaultEntry) -> Self {
        Self {
            name: if entry.favorite {
                format!("★ {}", entry.name)
            } else {
                entry.name.clone()
            },
            entry_type: entry.entry_type.to_string(),
            username: entry.username.clone().unwrap_or_else(|| "-".to_string()),
            strength: entry
                .password_strength
                .as_ref()
                .map(|s| format!("{} {:?}", s.emoji(), s))
                .unwrap_or_else(|| "-".to_string()),
            last_used: entry
                .last_accessed
                .map(|t| t.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "Never".to_string()),
            tags: if entry.tags.is_empty() {
                "-".to_string()
            } else {
                entry.tags.join(", ")
            },
        }
    }
}

impl From<&crate::agent::protocol::EntrySummary> for EntryRow {
    fn from(s: &crate::agent::protocol::EntrySummary) -> Self {
        Self {
            name: if s.favorite {
                format!("★ {}", s.name)
            } else {
                s.name.clone()
            },
            entry_type: s.entry_type.to_string(),
            username: s.username.clone().unwrap_or_else(|| "-".to_string()),
            strength: s
                .password_strength
                .as_ref()
                .map(|st| format!("{} {:?}", st.emoji(), st))
                .unwrap_or_else(|| "-".to_string()),
            last_used: s
                .last_accessed
                .map(|t| t.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "Never".to_string()),
            tags: if s.tags.is_empty() {
                "-".to_string()
            } else {
                s.tags.join(", ")
            },
        }
    }
}

/// Display a table of entries
pub fn display_entries_table(entries: &[VaultEntry]) {
    if entries.is_empty() {
        Output::info("No entries found");
        return;
    }

    let rows: Vec<EntryRow> = entries.iter().map(EntryRow::from).collect();
    let table = Table::new(rows).with(Style::rounded()).to_string();
    println!("{}", table);
    println!("\n{} entries", entries.len());
}

/// Display a table of entry summaries (the agent-routed equivalent of
/// `display_entries_table`).
pub fn display_summaries_table(summaries: &[crate::agent::protocol::EntrySummary]) {
    if summaries.is_empty() {
        Output::info("No entries found");
        return;
    }

    let rows: Vec<EntryRow> = summaries.iter().map(EntryRow::from).collect();
    let table = Table::new(rows).with(Style::rounded()).to_string();
    println!("{}", table);
    println!("\n{} entries", summaries.len());
}

/// Display a single entry
pub fn display_entry(entry: &VaultEntry, show_password: bool) {
    println!();
    println!(
        "{}{}",
        if entry.favorite { "★ " } else { "" },
        entry.name.bold()
    );
    println!("{}", "─".repeat(40));

    Output::field("ID", &entry.id.to_string());
    Output::field("Type", &entry.entry_type.to_string());

    if let Some(ref username) = entry.username {
        Output::field("Username", username);
    }

    if let Some(ref password) = entry.password {
        if show_password {
            Output::field("Password", password.expose());
        } else {
            Output::masked_password("••••••••••••");
        }
    }

    if let Some(ref strength) = entry.password_strength {
        Output::strength(*strength);
    }

    if let Some(ref url) = entry.url {
        Output::field("URL", url);
    }

    if let Some(ref totp_secret) = entry.totp_secret {
        match crate::totp::Totp::new(totp_secret.expose()) {
            Ok(totp) => {
                if let Ok(display) = crate::totp::TotpDisplay::from_totp(&totp) {
                    Output::field(
                        "TOTP",
                        &format!(
                            "{} {} ({}s remaining)",
                            display.formatted_code(),
                            display.progress_bar(15),
                            display.remaining,
                        ),
                    );
                }
            }
            Err(_) => {
                Output::field("TOTP", "(invalid secret)");
            }
        }
    }

    if let Some(ref folder) = entry.folder {
        Output::field("Folder", folder);
    }

    if !entry.tags.is_empty() {
        Output::field("Tags", &entry.tags.join(", "));
    }

    if let Some(days) = entry.days_until_rotation() {
        if days <= 0 {
            Output::field(
                "Rotation",
                &format!("{} days overdue!", -days).red().to_string(),
            );
        } else {
            Output::field("Rotation", &format!("in {} days", days));
        }
    }

    Output::field(
        "Created",
        &entry.created_at.format("%Y-%m-%d %H:%M").to_string(),
    );
    Output::field(
        "Updated",
        &entry.updated_at.format("%Y-%m-%d %H:%M").to_string(),
    );

    if let Some(accessed) = entry.last_accessed {
        Output::field(
            "Last accessed",
            &accessed.format("%Y-%m-%d %H:%M").to_string(),
        );
    }

    println!();
}

/// Generate and display a password
pub fn generate_and_display_password(
    length: usize,
    use_uppercase: bool,
    use_lowercase: bool,
    use_digits: bool,
    use_symbols: bool,
    copy: bool,
) -> String {
    let generator = PasswordGenerator::new(length)
        .with_uppercase(use_uppercase)
        .with_lowercase(use_lowercase)
        .with_digits(use_digits)
        .with_symbols(use_symbols);

    let password = generator.generate();
    let strength = PasswordAnalyzer::strength(&password);
    let entropy = PasswordAnalyzer::entropy(&password);

    println!();
    println!("  {}", password.bold());
    println!();
    Output::strength(strength);
    Output::field("Entropy", &format!("{:.1} bits", entropy));
    Output::field("Length", &length.to_string());

    if copy {
        // Use the auto-clearing helper so a generated password does not linger
        // on the clipboard indefinitely (it also prints the success message).
        // The delay honors the effective config (0 = never auto-clear).
        let _ = copy_to_clipboard(&password, clipboard_clear_secs());
    }

    println!();
    password
}

/// Internal clipboard helper
fn copy_to_clipboard_internal(text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut clipboard = arboard::Clipboard::new()?;
    clipboard.set_text(text)?;
    Ok(())
}

/// Print one line of a TOTP watch display: `\r  CODE  [bar]  Ns  ` and flush.
/// Used by `vaultic totp show --watch` from both the agent-routed and
/// local-fallback paths.
pub(crate) fn print_totp_line(display: &crate::totp::TotpDisplay) {
    use std::io::Write;
    print!(
        "\r  {} {} {}  ",
        display.formatted_code().bold(),
        display.progress_bar(20),
        format!("{}s", display.remaining).dimmed(),
    );
    let _ = std::io::stdout().flush();
}

/// Simple hash for password reuse detection (not cryptographic)
pub(crate) fn md5_hash(input: &str) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    input.hash(&mut hasher);
    hasher.finish()
}

/// Copy to clipboard with auto-clear
pub fn copy_to_clipboard(text: &str, clear_seconds: u64) -> io::Result<()> {
    copy_to_clipboard_internal(text).map_err(|e| io::Error::other(e.to_string()))?;

    // `0` disables auto-clear entirely: copy, say so, and do not spawn the
    // clearing thread (the secret stays until the user replaces it).
    if clear_seconds == 0 {
        Output::success("Copied to clipboard (auto-clear disabled)");
        return Ok(());
    }

    Output::success(&format!(
        "Copied to clipboard (clears in {}s)",
        clear_seconds
    ));

    // Spawn background thread to clear clipboard
    let clear_text = text.to_string();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(clear_seconds));
        if let Ok(mut clipboard) = arboard::Clipboard::new() {
            // Only clear if content hasn't changed
            if let Ok(current) = clipboard.get_text() {
                if current == clear_text {
                    let _ = clipboard.set_text(String::new());
                }
            }
        }
    });

    Ok(())
}

/// Display QR code in terminal
pub fn display_qr_code(data: &str) -> io::Result<()> {
    use qrcode::QrCode;

    let code = QrCode::new(data.as_bytes()).map_err(|e| io::Error::other(e.to_string()))?;

    let string = code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .build();

    println!("{}", string);
    Ok(())
}

/// Vault status display
pub fn display_status(
    vault_name: &str,
    entry_count: usize,
    is_locked: bool,
    weak_count: usize,
    rotation_count: usize,
    size_bytes: u64,
) {
    Output::header("Vault Status");

    let lock_status = if is_locked {
        "🔒 Locked".red().to_string()
    } else {
        "🔓 Unlocked".green().to_string()
    };

    Output::field("Name", vault_name);
    Output::field("Status", &lock_status);
    Output::field("Entries", &entry_count.to_string());
    Output::field("Size", &format_bytes(size_bytes));

    if !is_locked {
        println!();
        Output::header("Health");

        if weak_count > 0 {
            Output::warning(&format!("{} weak passwords", weak_count));
        }
        if rotation_count > 0 {
            Output::warning(&format!("{} passwords need rotation", rotation_count));
        }
        if weak_count == 0 && rotation_count == 0 {
            Output::success("All passwords are healthy");
        }
    }

    println!();
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;

    if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} bytes", bytes)
    }
}

/// Get default vault path.
///
/// Delegates to the single shared resolver ([`crate::resolve_vault_path`]) so
/// the CLI honors `--vault > VAULTIC_VAULT env > config default_vault_path >
/// ~/.vaultic`.
pub(crate) fn default_vault_path(cli_vault: &Option<String>) -> std::path::PathBuf {
    crate::resolve_vault_path(cli_vault.as_deref())
}

/// The effective clipboard auto-clear delay in seconds, honoring the config
/// file and `VAULTIC_CLIPBOARD_CLEAR_SECS` env (default `30`). `0` means never
/// auto-clear. Used at every `copy_to_clipboard` call site.
pub fn clipboard_clear_secs() -> u64 {
    crate::config::VaulticConfig::effective(&crate::config::CliOverrides::default())
        .clipboard_clear_secs
}

/// Build an AI backend from the effective config (`ollama.url` / `ollama.model`),
/// honoring the config file and `VAULTIC_OLLAMA_URL` / `VAULTIC_OLLAMA_MODEL`
/// env. The non-loopback plain-HTTP safety check in [`crate::ai::PasswordAi`]
/// still applies at request time, so a config-supplied non-loopback `http://`
/// endpoint is still refused.
pub fn effective_ai_backend() -> crate::ai::AiBackend {
    let cfg = crate::config::VaulticConfig::effective(&crate::config::CliOverrides::default());
    crate::ai::AiBackend::Ollama {
        url: cfg.ollama_url,
        model: cfg.ollama_model,
    }
}

/// Render the agent's slice of `vaultic status`. Three lines worth of
/// output, dropped silently when the agent isn't running.
pub(crate) fn print_agent_status(
    agent: &agent_bridge::AgentSnapshot,
    vault_path: &std::path::Path,
) {
    if !agent.is_running() {
        Output::field("Agent", "Not running");
        return;
    }
    if agent.is_unlocked_for(vault_path) {
        Output::field("Agent", "Unlocked (this vault)");
    } else if agent.is_unlocked() {
        Output::field("Agent", "Unlocked (different vault)");
    } else {
        Output::field("Agent", "Running, locked");
    }
}

/// Generate bash shell init script
pub(crate) fn generate_bash_init(fzf: bool) -> String {
    let mut script = r#"# Vaultic shell integration for Bash
# Add this to your ~/.bashrc:
#   eval "$(vaultic shell-init bash)"

# Aliases
alias vu='vaultic unlock'
alias vl='vaultic lock'
alias vs='vaultic status'
alias va='vaultic add'
alias vg='vaultic get'
alias vls='vaultic list'
alias ve='vaultic exec'

# Quick copy password to clipboard
vcp() {
    vaultic get "$1" --copy
}

# Quick search
vsearch() {
    vaultic search "$@"
}

# Run command with entry credentials
vrun() {
    local entry="$1"
    shift
    vaultic exec "$entry" -- "$@"
}
"#
    .to_string();

    if fzf {
        script.push_str(
            r#"
# FZF integration (requires fzf)
vf() {
    local entry
    entry=$(vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if [ -n "$entry" ]; then
        vaultic get "$entry" --copy
        echo "Password copied for: $entry"
    fi
}

# FZF exec
vfe() {
    local entry
    entry=$(vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if [ -n "$entry" ]; then
        shift
        vaultic exec "$entry" -- "$@"
    fi
}
"#,
        );
    }

    script
}

/// Generate zsh shell init script
pub(crate) fn generate_zsh_init(fzf: bool) -> String {
    let mut script = r#"# Vaultic shell integration for Zsh
# Add this to your ~/.zshrc:
#   eval "$(vaultic shell-init zsh)"

# Aliases
alias vu='vaultic unlock'
alias vl='vaultic lock'
alias vs='vaultic status'
alias va='vaultic add'
alias vg='vaultic get'
alias vls='vaultic list'
alias ve='vaultic exec'

# Quick copy password to clipboard
vcp() {
    vaultic get "$1" --copy
}

# Quick search
vsearch() {
    vaultic search "$@"
}

# Run command with entry credentials
vrun() {
    local entry="$1"
    shift
    vaultic exec "$entry" -- "$@"
}

# Completion
if type compdef &>/dev/null; then
    _vaultic_entries() {
        local entries
        entries=(${(f)"$(vaultic list --json 2>/dev/null | jq -r '.[].name' 2>/dev/null)"})
        _describe 'entries' entries
    }
    compdef _vaultic_entries vg vcp vrun
fi
"#
    .to_string();

    if fzf {
        script.push_str(
            r#"
# FZF integration (requires fzf)
vf() {
    local entry
    entry=$(vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if [[ -n "$entry" ]]; then
        vaultic get "$entry" --copy
        echo "Password copied for: $entry"
    fi
}

# FZF exec
vfe() {
    local entry
    entry=$(vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if [[ -n "$entry" ]]; then
        shift
        vaultic exec "$entry" -- "$@"
    fi
}
"#,
        );
    }

    script
}

/// Generate fish shell init script
pub(crate) fn generate_fish_init(fzf: bool) -> String {
    let mut script = r#"# Vaultic shell integration for Fish
# Add this to your ~/.config/fish/config.fish:
#   vaultic shell-init fish | source

# Aliases
alias vu='vaultic unlock'
alias vl='vaultic lock'
alias vs='vaultic status'
alias va='vaultic add'
alias vg='vaultic get'
alias vls='vaultic list'
alias ve='vaultic exec'

# Quick copy password to clipboard
function vcp
    vaultic get $argv[1] --copy
end

# Quick search
function vsearch
    vaultic search $argv
end

# Run command with entry credentials
function vrun
    set entry $argv[1]
    set -e argv[1]
    vaultic exec $entry -- $argv
end
"#
    .to_string();

    if fzf {
        script.push_str(
            r#"
# FZF integration (requires fzf)
function vf
    set entry (vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if test -n "$entry"
        vaultic get "$entry" --copy
        echo "Password copied for: $entry"
    end
end

# FZF exec
function vfe
    set entry (vaultic list --json 2>/dev/null | jq -r '.[].name' | fzf --prompt="Select entry: ")
    if test -n "$entry"
        set -e argv[1]
        vaultic exec "$entry" -- $argv
    end
end
"#,
        );
    }

    script
}

/// Generate PowerShell init script
pub(crate) fn generate_powershell_init(fzf: bool) -> String {
    let mut script = r#"# Vaultic shell integration for PowerShell
# Add this to your $PROFILE:
#   Invoke-Expression (vaultic shell-init powershell)

# Aliases
Set-Alias -Name vu -Value { vaultic unlock }
Set-Alias -Name vl -Value { vaultic lock }
Set-Alias -Name vs -Value { vaultic status }
Set-Alias -Name va -Value { vaultic add }
Set-Alias -Name vg -Value { vaultic get }
Set-Alias -Name vls -Value { vaultic list }
Set-Alias -Name ve -Value { vaultic exec }

# Quick copy password to clipboard
function vcp {
    param([string]$Entry)
    vaultic get $Entry --copy
}

# Quick search
function vsearch {
    vaultic search @args
}

# Run command with entry credentials
function vrun {
    param(
        [string]$Entry,
        [Parameter(ValueFromRemainingArguments)]
        [string[]]$Command
    )
    vaultic exec $Entry -- @Command
}
"#
    .to_string();

    if fzf {
        script.push_str(r#"
# FZF integration (requires fzf)
function vf {
    $entry = vaultic list --json 2>$null | ConvertFrom-Json | ForEach-Object { $_.name } | fzf --prompt="Select entry: "
    if ($entry) {
        vaultic get $entry --copy
        Write-Host "Password copied for: $entry"
    }
}
"#);
    }

    script
}
