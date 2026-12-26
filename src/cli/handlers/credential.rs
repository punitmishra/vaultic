//! Git credential helper.
//!
//! Matching is exact: protocol, host (including effective port), and —
//! when the request supplies one — username must all match the stored
//! entry. Substring/host-suffix matching would hand a stored password to
//! a different host that merely resembles the stored one, so it is never
//! used here.

use std::io;

use crate::models::{EntryType, VaultEntry};

use crate::cli::args::*;
use crate::cli::CommandCtx;

/// A parsed git credential request (the key=value block git sends on stdin).
#[derive(Default)]
struct CredentialRequest {
    protocol: String,
    host: String,
    path: String,
    username: String,
    password: String,
}

fn read_request() -> io::Result<CredentialRequest> {
    let mut req = CredentialRequest::default();
    loop {
        let mut line = String::new();
        if io::stdin().read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((key, value)) = line.trim_end_matches(['\r', '\n']).split_once('=') {
            match key {
                "protocol" => req.protocol = value.to_string(),
                "host" => req.host = value.to_string(),
                "path" => req.path = value.to_string(),
                "username" => req.username = value.to_string(),
                "password" => req.password = value.to_string(),
                _ => {}
            }
        }
    }
    Ok(req)
}

/// Split an authority (`[user@]host[:port]`) into (host, port).
/// Handles bracketed IPv6 literals. Returns None on malformed input.
fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let authority = authority.rsplit('@').next()?;
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if tail.is_empty() => None,
            None => return None,
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            Some((
                host.trim_end_matches('.').to_ascii_lowercase(),
                Some(port.parse().ok()?),
            ))
        }
        _ => Some((authority.trim_end_matches('.').to_ascii_lowercase(), None)),
    }
}

fn default_port(protocol: &str) -> Option<u16> {
    match protocol.to_ascii_lowercase().as_str() {
        "http" => Some(80),
        "https" => Some(443),
        "git" => Some(9418),
        "ssh" => Some(22),
        "ftp" => Some(21),
        _ => None,
    }
}

/// Parse a stored entry URL into (scheme, host, port, path).
/// Scheme is None for bare `host[/path]` values.
fn parse_entry_url(url: &str) -> Option<(Option<String>, String, Option<u16>, String)> {
    let url = url.trim();
    if url.is_empty() {
        return None;
    }
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, url),
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, p.to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = split_authority(authority)?;
    Some((scheme, host, port, path))
}

/// Exact-match predicate shared by get/store/erase.
///
/// - Host must match exactly (case-insensitive); substrings and suffixes
///   never match.
/// - Effective ports must match (explicit port, else the scheme default).
/// - If the request names a protocol, the entry URL must carry the same
///   scheme; a scheme-less stored URL does not satisfy a protocol request.
/// - If the request names a username, it must match exactly.
/// - If both sides name a non-root path, the paths must match exactly.
fn credential_matches(
    entry_url: Option<&str>,
    entry_username: Option<&str>,
    req: &CredentialRequest,
) -> bool {
    let Some((scheme, host, port, path)) = entry_url.and_then(parse_entry_url) else {
        return false;
    };
    let Some((req_host, req_port)) = split_authority(&req.host) else {
        return false;
    };
    if host != req_host {
        return false;
    }
    if !req.protocol.is_empty() {
        match &scheme {
            Some(s) if s.eq_ignore_ascii_case(&req.protocol) => {}
            _ => return false,
        }
    }
    let entry_port = port.or_else(|| scheme.as_deref().and_then(default_port));
    let request_port = req_port.or_else(|| default_port(&req.protocol));
    if entry_port.is_some() && request_port.is_some() && entry_port != request_port {
        return false;
    }
    if !req.username.is_empty() && entry_username != Some(req.username.as_str()) {
        return false;
    }
    let norm = |p: &str| p.trim_matches('/').to_string();
    let (entry_path, req_path) = (norm(&path), norm(&req.path));
    if !entry_path.is_empty() && !req_path.is_empty() && entry_path != req_path {
        return false;
    }
    true
}

fn open_unlocked_storage() -> Result<crate::storage::VaultStorage, Box<dyn std::error::Error>> {
    let session_mgr = crate::session::SessionManager::new()?;
    let (vault_path, master_key) = session_mgr
        .load()
        .map_err(|_| "Vault is locked. Run 'vaultic unlock' first.")?;
    let mut storage = crate::storage::VaultStorage::open(&vault_path)?;
    storage.unlock(&master_key)?;
    Ok(storage)
}

pub fn credential(
    _ctx: &CommandCtx,
    command: CredentialCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    // Git credential helper
    // Used with: git config credential.helper '!vaultic credential'
    match command {
        CredentialCommands::Get => {
            let req = read_request()?;
            if req.host.is_empty() {
                return Ok(());
            }
            let storage = open_unlocked_storage()?;
            let entries = storage.list_entries()?;
            let matching_entry = entries
                .iter()
                .filter(|e| e.url.is_some() && e.username.is_some() && e.password.is_some())
                .find(|e| credential_matches(e.url.as_deref(), e.username.as_deref(), &req));
            if let Some(entry) = matching_entry {
                if let (Some(username), Some(password)) = (&entry.username, &entry.password) {
                    println!("username={}", username);
                    println!("password={}", password.expose());
                }
            }
            Ok(())
        }

        CredentialCommands::Store => {
            let req = read_request()?;
            if req.host.is_empty() || req.username.is_empty() || req.password.is_empty() {
                return Ok(());
            }
            let mut storage = open_unlocked_storage()?;
            let entries = storage.list_entries()?;
            let url = if req.path.is_empty() {
                format!("{}://{}", req.protocol, req.host)
            } else {
                format!("{}://{}/{}", req.protocol, req.host, req.path)
            };
            let existing = entries
                .iter()
                .find(|e| credential_matches(e.url.as_deref(), e.username.as_deref(), &req));
            if let Some(entry) = existing {
                let mut updated = entry.clone();
                updated.set_password(req.password.clone());
                storage.update_entry(&updated)?;
            } else {
                let entry_name = format!("git:{}", req.host);
                let entry = VaultEntry::new(&entry_name, EntryType::Password)
                    .with_username(&req.username)
                    .with_password(req.password.clone())
                    .with_url(&url)
                    .with_tags(vec!["git".to_string()]);
                storage.add_entry(&entry)?;
            }
            Ok(())
        }

        CredentialCommands::Erase => {
            let req = read_request()?;
            if req.host.is_empty() {
                return Ok(());
            }
            let mut storage = open_unlocked_storage()?;
            let entries = storage.list_entries()?;
            let matching_entry = entries
                .iter()
                .find(|e| credential_matches(e.url.as_deref(), e.username.as_deref(), &req));
            if let Some(entry) = matching_entry {
                storage.delete_entry(&entry.id)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(protocol: &str, host: &str, username: &str) -> CredentialRequest {
        CredentialRequest {
            protocol: protocol.to_string(),
            host: host.to_string(),
            username: username.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn exact_match_works() {
        assert!(credential_matches(
            Some("https://github.com"),
            Some("alice"),
            &req("https", "github.com", "alice")
        ));
        // Host case-insensitive; username omitted in request matches any.
        assert!(credential_matches(
            Some("https://GitHub.com"),
            Some("alice"),
            &req("https", "github.COM", "")
        ));
    }

    #[test]
    fn substring_and_suffix_hosts_never_match() {
        for host in [
            "github.co",
            "hub.com",
            "ithub.com",
            "github.com.evil.example",
            "evilgithub.com",
        ] {
            assert!(
                !credential_matches(
                    Some("https://github.com"),
                    Some("alice"),
                    &req("https", host, "alice")
                ),
                "host {host} must not match github.com entry"
            );
        }
    }

    #[test]
    fn protocol_mismatch_rejected() {
        assert!(!credential_matches(
            Some("https://github.com"),
            Some("alice"),
            &req("http", "github.com", "alice")
        ));
        // Scheme-less stored URL does not satisfy a protocol request.
        assert!(!credential_matches(
            Some("github.com"),
            Some("alice"),
            &req("https", "github.com", "alice")
        ));
    }

    #[test]
    fn wrong_username_rejected() {
        assert!(!credential_matches(
            Some("https://github.com"),
            Some("alice"),
            &req("https", "github.com", "someoneelse")
        ));
        assert!(!credential_matches(
            Some("https://github.com"),
            None,
            &req("https", "github.com", "alice")
        ));
    }

    #[test]
    fn port_must_match_effectively() {
        assert!(credential_matches(
            Some("https://example.com:443"),
            Some("alice"),
            &req("https", "example.com", "alice")
        ));
        assert!(!credential_matches(
            Some("https://example.com:8443"),
            Some("alice"),
            &req("https", "example.com", "alice")
        ));
        assert!(!credential_matches(
            Some("https://example.com"),
            Some("alice"),
            &req("https", "example.com:8443", "alice")
        ));
    }

    #[test]
    fn path_mismatch_rejected_when_both_named() {
        let mut r = req("https", "example.com", "alice");
        r.path = "other/repo.git".to_string();
        assert!(!credential_matches(
            Some("https://example.com/team/repo.git"),
            Some("alice"),
            &r
        ));
        r.path = "team/repo.git".to_string();
        assert!(credential_matches(
            Some("https://example.com/team/repo.git"),
            Some("alice"),
            &r
        ));
    }
}
