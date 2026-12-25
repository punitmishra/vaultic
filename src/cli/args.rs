//! Command-line argument definitions (clap types).

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::models::EntryType;

/// Vaultic - Secure, local-first password manager
#[derive(Parser)]
#[command(name = "vaultic")]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true)]
pub struct Cli {
    /// Vault path (default: ~/.vaultic)
    #[arg(short, long, global = true)]
    pub vault: Option<String>,

    /// Use JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Quiet mode (minimal output)
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new vault
    Init {
        /// Vault name
        #[arg(short, long, default_value = "My Vault")]
        name: String,

        /// Use FIDO2/YubiKey for authentication
        #[arg(long)]
        fido2: bool,

        /// Use high-security KDF parameters
        #[arg(long)]
        high_security: bool,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,
    },

    /// Unlock the vault
    Unlock {
        /// Timeout in minutes (0 = no timeout)
        #[arg(short, long, default_value = "15")]
        timeout: u32,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,

        /// Unlock with a registered FIDO2/YubiKey hardware key instead of the
        /// master password (requires a build with `--features fido2`).
        #[arg(long)]
        fido2: bool,
    },

    /// Lock the vault
    Lock,

    /// Add a new entry
    Add {
        /// Entry name
        name: String,

        /// Entry type
        #[arg(short, long, value_enum, default_value = "password")]
        r#type: EntryTypeArg,

        /// Username
        #[arg(short, long)]
        username: Option<String>,

        /// Password (will prompt if not provided)
        #[arg(short, long)]
        password: Option<String>,

        /// Generate password
        #[arg(short, long)]
        generate: bool,

        /// Password length for generation
        #[arg(long, default_value = "20")]
        length: usize,

        /// URL
        #[arg(long)]
        url: Option<String>,

        /// Tags (comma-separated)
        #[arg(long)]
        tags: Option<String>,

        /// Folder
        #[arg(short, long)]
        folder: Option<String>,

        /// Mark as favorite
        #[arg(long)]
        favorite: bool,

        /// Custom field (format: key=value, can be used multiple times)
        #[arg(long = "field", value_name = "KEY=VALUE")]
        fields: Vec<String>,

        /// Notes
        #[arg(short, long)]
        notes: Option<String>,

        /// Auto-suggest tags based on entry name, URL, and type
        #[arg(long)]
        auto_tag: bool,

        /// TOTP secret (base32 encoded)
        #[arg(long)]
        totp_secret: Option<String>,

        /// TOTP URI (otpauth:// format, e.g. from QR code)
        #[arg(long)]
        totp_uri: Option<String>,
    },

    /// Get/show an entry
    Get {
        /// Entry name or ID (fuzzy search if not exact)
        query: String,

        /// Copy password to clipboard
        #[arg(short, long)]
        copy: bool,

        /// Show password in terminal
        #[arg(short, long)]
        show: bool,

        /// Show QR code
        #[arg(long)]
        qr: bool,

        /// Field to get (password, username, url, notes)
        #[arg(short, long)]
        field: Option<String>,
    },

    /// List entries
    #[command(alias = "ls")]
    List {
        /// Search query (fuzzy)
        query: Option<String>,

        /// Filter by folder
        #[arg(short, long)]
        folder: Option<String>,

        /// Filter by tags (comma-separated)
        #[arg(short, long)]
        tags: Option<String>,

        /// Show only favorites
        #[arg(long)]
        favorites: bool,

        /// Show entries needing rotation
        #[arg(long)]
        needs_rotation: bool,

        /// Show weak passwords
        #[arg(long)]
        weak: bool,

        /// Limit results
        #[arg(short, long)]
        limit: Option<usize>,
    },

    /// Edit an entry
    Edit {
        /// Entry name or ID
        query: String,

        /// Interactive edit mode
        #[arg(short, long)]
        interactive: bool,
    },

    /// Delete an entry
    #[command(alias = "rm")]
    Delete {
        /// Entry name or ID
        query: String,

        /// Skip confirmation
        #[arg(short, long)]
        force: bool,
    },

    /// Generate a password
    #[command(alias = "gen")]
    Generate {
        /// Password length
        #[arg(short, long, default_value = "20")]
        length: usize,

        /// No uppercase letters
        #[arg(long)]
        no_uppercase: bool,

        /// No lowercase letters
        #[arg(long)]
        no_lowercase: bool,

        /// No digits
        #[arg(long)]
        no_digits: bool,

        /// No symbols
        #[arg(long)]
        no_symbols: bool,

        /// Generate passphrase instead
        #[arg(long)]
        passphrase: bool,

        /// Number of words for passphrase
        #[arg(long, default_value = "4")]
        words: usize,

        /// Copy to clipboard
        #[arg(short, long)]
        copy: bool,
    },

    /// Search entries interactively
    Search {
        /// Initial query
        query: Option<String>,
    },

    /// Share an entry (create a share artifact or receive one)
    Share {
        #[command(subcommand)]
        command: ShareCommands,
    },

    /// Manage identities (for sharing)
    Identity {
        #[command(subcommand)]
        command: IdentityCommands,
    },

    /// AI-powered suggestions
    Suggest {
        /// Run analysis and show suggestions
        #[arg(long)]
        analyze: bool,

        /// Check for breached passwords
        #[arg(long)]
        check_breaches: bool,

        /// Auto-tag entries based on URL, name, and type
        #[arg(long)]
        auto_tag: bool,

        /// Apply suggested tags without confirmation
        #[arg(long)]
        apply: bool,
    },

    /// Run a command with vault secrets as environment variables
    Exec {
        /// Entry name or ID to use for environment variables
        entry: String,

        /// Command to run (everything after --)
        #[arg(last = true, required = true)]
        command: Vec<String>,

        /// Custom env var mapping (format: ENV_VAR=field_name, can be used multiple times)
        #[arg(short = 'e', long = "env", value_name = "ENV_VAR=field")]
        env_mappings: Vec<String>,

        /// Only show the environment variables without running command
        #[arg(long)]
        dry_run: bool,
    },

    /// Generate shell integration script
    ShellInit {
        /// Shell type
        #[arg(value_enum)]
        shell: ShellType,

        /// Include FZF integration for fuzzy search
        #[arg(long)]
        fzf: bool,
    },

    /// Export vault
    Export {
        /// Output file
        output: String,

        /// Export format
        #[arg(short, long, value_enum, default_value = "encrypted")]
        format: ExportFormat,
    },

    /// Import entries
    Import {
        /// Input file
        input: String,

        /// Import format
        #[arg(short, long, value_enum, default_value = "encrypted")]
        format: ImportFormat,
    },

    /// Show vault status and statistics
    Status,

    /// Vault health check and security audit
    Health {
        /// Show detailed analysis
        #[arg(short, long)]
        verbose: bool,

        /// Check against Have I Been Pwned (requires internet)
        #[arg(long)]
        check_breaches: bool,
    },

    /// View password history for an entry
    History {
        /// Entry name or ID
        query: String,

        /// Show passwords in plain text
        #[arg(short, long)]
        show: bool,

        /// Restore password from history by index (1-based)
        #[arg(short, long)]
        restore: Option<usize>,
    },

    /// Open interactive TUI mode
    Tui {
        /// Color theme: default, dracula, solarized-dark, monochrome.
        /// When omitted, falls back to the configured `theme`, then "default".
        #[arg(long)]
        theme: Option<String>,
    },

    /// Manage vault configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },

    /// Batch operations on multiple entries
    Batch {
        #[command(subcommand)]
        command: BatchCommands,
    },

    /// Git credential helper (use with git config credential.helper)
    #[command(name = "credential")]
    Credential {
        #[command(subcommand)]
        command: CredentialCommands,
    },

    /// Migrate vault from v1 to v2 format (multi-method unlock)
    Migrate {
        /// Preview migration without making changes
        #[arg(long)]
        dry_run: bool,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,
    },

    /// Manage unlock methods (password, recovery key, hardware key)
    #[command(name = "unlock-method")]
    UnlockMethod {
        #[command(subcommand)]
        command: UnlockMethodCommands,
    },

    /// Manage BIP39 recovery keys
    Recovery {
        #[command(subcommand)]
        command: RecoveryCommands,
    },

    /// TOTP operations (scan QR codes, show codes)
    #[command(name = "totp")]
    TotpCmd {
        #[command(subcommand)]
        command: TotpCommands,
    },
}

/// Configuration management subcommands.
///
/// Operate on the persistent config file (`vaultic config path` shows its
/// location). `Get`/`List` report the *effective* value and which layer it
/// came from (cli / env / file / default); `Set`/`Unset` mutate the file.
#[derive(Subcommand)]
pub enum ConfigCommands {
    /// Show the effective value of a key and its source layer
    Get {
        /// Config key (e.g. ollama.url, clipboard.clear_secs, theme)
        key: String,
    },

    /// Set a key in the config file (persisted immediately)
    Set {
        /// Config key
        key: String,
        /// New value
        value: String,
    },

    /// Reset a key to its built-in default (removes it from the file)
    Unset {
        /// Config key
        key: String,
    },

    /// List every config key with its effective value and source
    List,

    /// Print the path to the config file
    Path,
}

/// Batch operation subcommands
#[derive(Subcommand)]
pub enum BatchCommands {
    /// Add tags to matching entries
    Tag {
        /// Filter by name (fuzzy match)
        #[arg(long)]
        filter: Option<String>,

        /// Filter by folder
        #[arg(long)]
        folder: Option<String>,

        /// Tags to add (comma-separated)
        #[arg(long)]
        add: Option<String>,

        /// Tags to remove (comma-separated)
        #[arg(long)]
        remove: Option<String>,
    },

    /// Delete matching entries
    Delete {
        /// Filter by name (fuzzy match)
        #[arg(long)]
        filter: Option<String>,

        /// Filter by tags (comma-separated)
        #[arg(long)]
        tags: Option<String>,

        /// Filter by folder
        #[arg(long)]
        folder: Option<String>,

        /// Skip confirmation
        #[arg(long)]
        yes: bool,
    },

    /// Move entries to a folder
    Move {
        /// Filter by name (fuzzy match)
        #[arg(long)]
        filter: Option<String>,

        /// Filter by tags (comma-separated)
        #[arg(long)]
        tags: Option<String>,

        /// Target folder
        #[arg(long)]
        to: String,
    },

    /// Mark/unmark entries as favorites
    Favorite {
        /// Filter by name (fuzzy match)
        #[arg(long)]
        filter: Option<String>,

        /// Filter by folder
        #[arg(long)]
        folder: Option<String>,

        /// Set favorite status (true/false)
        #[arg(long)]
        set: bool,
    },
}

/// Git credential helper subcommands
#[derive(Subcommand)]
pub enum CredentialCommands {
    /// Get credentials for a URL
    Get,
    /// Store credentials for a URL
    Store,
    /// Erase credentials for a URL
    Erase,
}

/// Secure sharing subcommands
#[derive(Subcommand)]
pub enum ShareCommands {
    /// Create a share for a recipient (prints a link, or writes a file)
    Create {
        /// Entry to share
        query: String,

        /// Recipient fingerprint or name
        #[arg(short, long)]
        to: String,

        /// One-time share (deleted after access)
        #[arg(long)]
        one_time: bool,

        /// Expiration in hours
        #[arg(long)]
        expires: Option<u32>,

        /// Write the share artifact to this file instead of printing a link
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Receive a share (from a link or a file) and import the entry
    #[command(alias = "open")]
    Receive {
        /// Share link, or path to a share file
        input: String,

        /// Treat `input` as a file path rather than a link
        #[arg(long)]
        from_file: bool,
    },
}

#[derive(Subcommand)]
pub enum IdentityCommands {
    /// Show your identity
    Show,

    /// Add a trusted identity
    Add {
        /// Name for the identity
        name: String,
        /// Public key (base64)
        public_key: String,
    },

    /// List trusted identities
    List,

    /// Remove a trusted identity
    Remove {
        /// Identity fingerprint or name
        query: String,
    },

    /// Export your public identity
    Export,
}

/// Unlock method management subcommands
#[derive(Subcommand)]
pub enum UnlockMethodCommands {
    /// List all configured unlock methods
    List,

    /// Add a new unlock method
    Add {
        /// Method type to add
        #[arg(value_enum)]
        method: UnlockMethodType,

        /// Label for this unlock method
        #[arg(short, long)]
        label: Option<String>,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,

        /// Allow adding a hardware key even when it would become the sole
        /// unlock method (no password / recovery key left). Losing the key
        /// would then permanently brick the vault — use with care.
        #[arg(long)]
        force: bool,
    },

    /// Remove an unlock method
    Remove {
        /// Method ID or label to remove
        id: String,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,
    },

    /// Test an unlock method
    Test {
        /// Method type to test
        #[arg(value_enum)]
        method: UnlockMethodType,
    },
}

#[derive(Clone, ValueEnum)]
pub enum UnlockMethodType {
    /// Master password (Argon2id)
    Password,
    /// BIP39 24-word recovery key
    Recovery,
    /// FIDO2 hardware key (YubiKey, etc.) via the CTAP2 hmac-secret extension
    #[value(alias = "fido2")]
    Yubikey,
    /// GPG/OpenPGP key
    Gpg,
}

impl std::fmt::Display for UnlockMethodType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnlockMethodType::Password => write!(f, "password"),
            UnlockMethodType::Recovery => write!(f, "recovery"),
            UnlockMethodType::Yubikey => write!(f, "yubikey"),
            UnlockMethodType::Gpg => write!(f, "gpg"),
        }
    }
}

/// Recovery key management subcommands
#[derive(Subcommand)]
pub enum RecoveryCommands {
    /// Generate a new BIP39 recovery key
    Generate {
        /// Show QR code for backup
        #[arg(long)]
        qr: bool,

        /// Label for this recovery key
        #[arg(short, long)]
        label: Option<String>,

        /// Master password (for non-interactive use)
        #[arg(long, env = "VAULTIC_PASSWORD", hide = true)]
        password: Option<String>,
    },

    /// Verify a recovery phrase
    Verify {
        /// The recovery phrase to verify (or will prompt)
        phrase: Option<String>,
    },

    /// Show recovery key info (if configured)
    Show,

    /// Unlock vault using recovery key
    Unlock {
        /// The recovery phrase (or will prompt)
        phrase: Option<String>,

        /// Session timeout in minutes
        #[arg(short, long, default_value = "15")]
        timeout: u32,
    },
}

/// TOTP subcommands
#[derive(Subcommand)]
pub enum TotpCommands {
    /// Scan a QR code image to extract TOTP secret
    Scan {
        /// Path to QR code image file (PNG or JPEG)
        image: String,

        /// Add to an existing entry (name or ID)
        #[arg(short, long)]
        entry: Option<String>,

        /// Create a new entry with this name
        #[arg(short, long)]
        name: Option<String>,

        /// Show the decoded URI without saving
        #[arg(long)]
        dry_run: bool,
    },

    /// Show current TOTP code for an entry
    Show {
        /// Entry name or ID
        query: String,

        /// Copy code to clipboard
        #[arg(short, long)]
        copy: bool,

        /// Continuously show codes (refresh every period)
        #[arg(short, long)]
        watch: bool,
    },
}

#[derive(Clone, ValueEnum)]
pub enum EntryTypeArg {
    Password,
    Note,
    Card,
    Identity,
    Ssh,
    Api,
    Totp,
}

impl From<EntryTypeArg> for EntryType {
    fn from(arg: EntryTypeArg) -> Self {
        match arg {
            EntryTypeArg::Password => EntryType::Password,
            EntryTypeArg::Note => EntryType::SecureNote,
            EntryTypeArg::Card => EntryType::CreditCard,
            EntryTypeArg::Identity => EntryType::Identity,
            EntryTypeArg::Ssh => EntryType::SshKey,
            EntryTypeArg::Api => EntryType::ApiKey,
            EntryTypeArg::Totp => EntryType::Totp,
        }
    }
}

#[derive(Clone, ValueEnum)]
pub enum ExportFormat {
    Encrypted,
    Json,
    Csv,
}

#[derive(Clone, ValueEnum)]
pub enum ShellType {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Clone, ValueEnum)]
pub enum ImportFormat {
    Encrypted,
    Json,
    Csv,
    Bitwarden,
    Lastpass,
    Onepassword,
}
