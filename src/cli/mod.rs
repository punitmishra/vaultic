//! Beautiful CLI interface for Vaultic
//!
//! Features:
//! - Fuzzy search
//! - Interactive TUI mode
//! - Quick commands
//! - Clipboard integration
//! - QR code generation for sharing

pub mod agent_bridge;
pub mod args;
pub mod handlers;
pub mod ui;

pub use args::*;
pub use ui::*;

use std::path::PathBuf;

/// Minimal per-invocation context shared with command handlers.
pub struct CommandCtx {
    pub vault_path: PathBuf,
}

/// Run the CLI command
#[rustfmt::skip]
pub fn run_command(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let ctx = CommandCtx { vault_path: ui::default_vault_path(&cli.vault) };
    match cli.command {
        Commands::Init { name, fido2, high_security, password: cli_password } => handlers::vault::init(&ctx, name, fido2, high_security, cli_password),
        Commands::Unlock { timeout, password: cli_password } => handlers::vault::unlock(&ctx, timeout, cli_password),
        Commands::Lock => handlers::vault::lock(&ctx),
        Commands::Add { name, r#type, username, password, generate, length, url, tags, folder, favorite, fields, notes, auto_tag, totp_secret, totp_uri } => handlers::entries::add(&ctx, name, r#type, username, password, generate, length, url, tags, folder, favorite, fields, notes, auto_tag, totp_secret, totp_uri),
        Commands::Get { query, copy, show, qr, field } => handlers::entries::get(&ctx, query, copy, show, qr, field),
        Commands::List { query, folder, tags, favorites, needs_rotation, weak, limit } => handlers::entries::list(&ctx, query, folder, tags, favorites, needs_rotation, weak, limit),
        Commands::Edit { query, interactive: _ } => handlers::entries::edit(&ctx, query),
        Commands::Delete { query, force } => handlers::entries::delete(&ctx, query, force),
        Commands::Generate { length, no_uppercase, no_lowercase, no_digits, no_symbols, passphrase, words, copy } => handlers::generate::generate(&ctx, length, no_uppercase, no_lowercase, no_digits, no_symbols, passphrase, words, copy),
        Commands::Search { query } => handlers::entries::search(&ctx, query),
        Commands::Share { query, to, one_time, expires } => handlers::share::share(&ctx, query, to, one_time, expires),
        Commands::Identity { command } => handlers::identity::identity(&ctx, command),
        Commands::Suggest { analyze, check_breaches, auto_tag, apply } => handlers::ai::suggest(&ctx, analyze, check_breaches, auto_tag, apply),
        Commands::Exec { entry, command, env_mappings, dry_run } => handlers::ai::exec(&ctx, entry, command, env_mappings, dry_run),
        Commands::ShellInit { shell, fzf } => handlers::ai::shell_init(&ctx, shell, fzf),
        Commands::Export { output, format } => handlers::transfer::export(&ctx, output, format),
        Commands::Import { input, format } => handlers::transfer::import(&ctx, input, format),
        Commands::Status => handlers::vault::status(&ctx),
        Commands::Health { verbose, check_breaches } => handlers::audit::health(&ctx, verbose, check_breaches),
        Commands::History { query, show, restore } => handlers::audit::history(&ctx, query, show, restore),
        Commands::Tui { theme } => handlers::misc::tui(&ctx, theme),
        Commands::Config { command } => handlers::misc::config(&ctx, cli.json, cli.vault.clone(), command),
        Commands::Completions { shell } => handlers::misc::completions(&ctx, shell),
        Commands::Batch { command } => handlers::batch::batch(&ctx, command),
        Commands::Credential { command } => handlers::credential::credential(&ctx, command),
        Commands::Migrate { dry_run, password } => handlers::vault::migrate(&ctx, dry_run, password),
        Commands::UnlockMethod { command } => handlers::unlock_method::unlock_method(&ctx, command),
        Commands::Recovery { command } => handlers::recovery::recovery(&ctx, command),
        Commands::TotpCmd { command } => handlers::totp::totp(&ctx, command),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    use crate::models::{EntryType, VaultEntry};

    // Mirrors the exact filter+find selection used by `credential get`
    // (CredentialCommands::Get). Kept in sync so the regression test below
    // guards the non-panicking url matching against a mixed entry set.
    fn credential_get_select<'a>(entries: &'a [VaultEntry], host: &str) -> Option<&'a VaultEntry> {
        entries
            .iter()
            .filter(|e| e.url.is_some() && e.username.is_some() && e.password.is_some())
            .find(|e| {
                e.url
                    .as_deref()
                    .map(str::to_lowercase)
                    .is_some_and(|u| u.contains(&host.to_lowercase()))
            })
    }

    #[test]
    fn test_credential_get_mixed_url_no_panic() {
        // One entry with url = None (must not panic the matcher) and one with a
        // url that matches the host. The matcher must skip the None entry and
        // select the matching one.
        let entries = vec![
            VaultEntry::new("NoUrl", EntryType::Password)
                .with_username("alice")
                .with_password("pw-none"),
            VaultEntry::new("GitHub", EntryType::Password)
                .with_username("bob")
                .with_password("pw-github")
                .with_url("https://github.com/login"),
        ];

        let selected = credential_get_select(&entries, "github.com");
        assert!(selected.is_some(), "expected a match for github.com");
        let selected = selected.unwrap();
        assert_eq!(selected.name, "GitHub");
        assert_eq!(selected.username.as_deref(), Some("bob"));

        // A host with no matching url yields None (and still no panic on the
        // url = None entry).
        assert!(credential_get_select(&entries, "example.org").is_none());
    }

    #[test]
    fn test_entry_row_conversion() {
        let entry = VaultEntry::new("Test", EntryType::Password)
            .with_username("user@test.com")
            .with_tags(vec!["work".to_string()]);

        let row = EntryRow::from(&entry);
        assert_eq!(row.name, "Test");
        assert_eq!(row.username, "user@test.com");
    }

    #[test]
    fn test_cli_add_with_fields() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "MyEntry",
            "--username",
            "user@example.com",
            "--password",
            "secret",
            "--field",
            "key1=value1",
            "--field",
            "key2=value2",
            "--notes",
            "Some notes",
            "--favorite",
        ])
        .unwrap();

        match cli.command {
            Commands::Add {
                name,
                fields,
                notes,
                favorite,
                ..
            } => {
                assert_eq!(name, "MyEntry");
                assert_eq!(fields.len(), 2);
                assert_eq!(fields[0], "key1=value1");
                assert_eq!(fields[1], "key2=value2");
                assert_eq!(notes, Some("Some notes".to_string()));
                assert!(favorite);
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_batch_delete() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "batch",
            "delete",
            "--filter",
            "test",
            "--tags",
            "old,unused",
            "--yes",
        ])
        .unwrap();

        match cli.command {
            Commands::Batch {
                command:
                    BatchCommands::Delete {
                        filter, tags, yes, ..
                    },
            } => {
                assert_eq!(filter, Some("test".to_string()));
                assert_eq!(tags, Some("old,unused".to_string()));
                assert!(yes);
            }
            _ => panic!("Expected Batch Delete command"),
        }
    }

    #[test]
    fn test_cli_batch_move() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "batch",
            "move",
            "--filter",
            "github",
            "--to",
            "work/development",
        ])
        .unwrap();

        match cli.command {
            Commands::Batch {
                command: BatchCommands::Move { filter, to, .. },
            } => {
                assert_eq!(filter, Some("github".to_string()));
                assert_eq!(to, "work/development");
            }
            _ => panic!("Expected Batch Move command"),
        }
    }

    #[test]
    fn test_cli_credential_get() {
        let cli = Cli::try_parse_from(["vaultic", "credential", "get"]).unwrap();

        match cli.command {
            Commands::Credential {
                command: CredentialCommands::Get,
            } => {}
            _ => panic!("Expected Credential Get command"),
        }
    }

    #[test]
    fn test_cli_credential_store() {
        let cli = Cli::try_parse_from(["vaultic", "credential", "store"]).unwrap();

        match cli.command {
            Commands::Credential {
                command: CredentialCommands::Store,
            } => {}
            _ => panic!("Expected Credential Store command"),
        }
    }

    #[test]
    fn test_cli_history() {
        let cli = Cli::try_parse_from(["vaultic", "history", "github", "--show"]).unwrap();

        match cli.command {
            Commands::History {
                query,
                show,
                restore,
            } => {
                assert_eq!(query, "github");
                assert!(show);
                assert_eq!(restore, None);
            }
            _ => panic!("Expected History command"),
        }
    }

    #[test]
    fn test_cli_add_with_totp_secret() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "GitHub",
            "--username",
            "user@example.com",
            "--totp-secret",
            "JBSWY3DPEHPK3PXP",
        ])
        .unwrap();

        match cli.command {
            Commands::Add {
                name,
                totp_secret,
                totp_uri,
                ..
            } => {
                assert_eq!(name, "GitHub");
                assert_eq!(totp_secret, Some("JBSWY3DPEHPK3PXP".to_string()));
                assert_eq!(totp_uri, None);
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_add_with_totp_uri() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "add",
            "GitHub",
            "--totp-uri",
            "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        ])
        .unwrap();

        match cli.command {
            Commands::Add { totp_uri, .. } => {
                assert!(totp_uri.is_some());
                assert!(totp_uri.unwrap().starts_with("otpauth://"));
            }
            _ => panic!("Expected Add command"),
        }
    }

    #[test]
    fn test_cli_totp_scan() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "totp",
            "scan",
            "/path/to/qr.png",
            "--entry",
            "GitHub",
        ])
        .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command:
                    TotpCommands::Scan {
                        image,
                        entry,
                        name,
                        dry_run,
                    },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert_eq!(entry, Some("GitHub".to_string()));
                assert_eq!(name, None);
                assert!(!dry_run);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_scan_dry_run() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "scan", "/path/to/qr.png", "--dry-run"])
            .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Scan { image, dry_run, .. },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert!(dry_run);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_scan_with_name() {
        let cli = Cli::try_parse_from([
            "vaultic",
            "totp",
            "scan",
            "/path/to/qr.png",
            "--name",
            "My Service",
        ])
        .unwrap();

        match cli.command {
            Commands::TotpCmd {
                command:
                    TotpCommands::Scan {
                        image, name, entry, ..
                    },
            } => {
                assert_eq!(image, "/path/to/qr.png");
                assert_eq!(name, Some("My Service".to_string()));
                assert_eq!(entry, None);
            }
            _ => panic!("Expected Totp Scan command"),
        }
    }

    #[test]
    fn test_cli_totp_show() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "show", "GitHub", "--copy"]).unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Show { query, copy, watch },
            } => {
                assert_eq!(query, "GitHub");
                assert!(copy);
                assert!(!watch);
            }
            _ => panic!("Expected Totp Show command"),
        }
    }

    #[test]
    fn test_cli_totp_show_watch() {
        let cli = Cli::try_parse_from(["vaultic", "totp", "show", "GitHub", "--watch"]).unwrap();

        match cli.command {
            Commands::TotpCmd {
                command: TotpCommands::Show { query, copy, watch },
            } => {
                assert_eq!(query, "GitHub");
                assert!(!copy);
                assert!(watch);
            }
            _ => panic!("Expected Totp Show command"),
        }
    }
}
