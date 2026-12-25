//! OS keychain backing for the CLI session key.
//!
//! The session file is not password-derived (see `docs/THREAT_MODEL.md`
//! §3.1/§3.3). Historically it was encrypted under a *machine-derived* key
//! that any disk-image attacker could recompute. This module adds a
//! non-recomputable secret held by the OS keychain (macOS Keychain, Linux
//! Secret Service, Windows Credential Manager) so the session key additionally
//! depends on something that never lands in the vault directory or a backup
//! image.
//!
//! Access goes through the small [`SessionSecretProvider`] trait so tests can
//! deterministically inject a present/absent backend without touching the real
//! OS store, and so a missing/locked/sandboxed keychain degrades gracefully to
//! the legacy machine-only path instead of panicking or hanging.

use zeroize::Zeroizing;

/// Keychain service name (stable across binary rebuilds).
const SERVICE: &str = "vaultic";
/// Keychain account/entry name for the session-mixing secret.
const ACCOUNT: &str = "session-secret-v1";

/// Supplies the 32-byte secret that is mixed into the session key.
///
/// Implementations MUST NOT panic and MUST NOT block indefinitely: a backend
/// that is unavailable, locked, or sandboxed is reported as `None` so the
/// caller can fall back to the machine-only derivation.
pub trait SessionSecretProvider {
    /// Return the stable session secret, creating and persisting it on first
    /// use. Returns `None` if no usable backend is available.
    fn get_or_create(&self) -> Option<[u8; 32]>;
}

/// Real provider backed by the OS keychain via the `keyring` crate.
pub struct KeyringSecretProvider;

impl SessionSecretProvider for KeyringSecretProvider {
    fn get_or_create(&self) -> Option<[u8; 32]> {
        // `Entry::new` can fail if no credential store is configured for the
        // platform (e.g. a headless Linux build without Secret Service). Any
        // such error is a graceful signal to fall back, never a panic.
        let entry = keyring::Entry::new(SERVICE, ACCOUNT).ok()?;

        match entry.get_secret() {
            // Existing secret of the right size: reuse it (stable across unlocks).
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                if bytes.len() == 32 {
                    // Wrap the intermediate copy in `Zeroizing` so the local
                    // stack buffer is wiped on drop; the returned value is the
                    // caller-owned secret (zeroized by `SessionManager` on drop).
                    let mut key = Zeroizing::new([0u8; 32]);
                    key.copy_from_slice(&bytes);
                    Some(*key)
                } else {
                    // Malformed existing entry — do not clobber it, just fall back.
                    None
                }
            }
            // No entry yet: generate 32 fresh OsRng bytes and store them.
            Err(keyring::Error::NoEntry) => {
                use rand::rngs::OsRng;
                use rand::RngCore;

                let mut key = [0u8; 32];
                OsRng.fill_bytes(&mut key);
                match entry.set_secret(&key) {
                    Ok(()) => Some(key),
                    // Store rejected the write (locked/sandboxed/ACL): fall back.
                    Err(_) => {
                        key.iter_mut().for_each(|b| *b = 0);
                        None
                    }
                }
            }
            // Backend unavailable/locked/sandboxed/etc: fall back to machine key.
            Err(_) => None,
        }
    }
}
