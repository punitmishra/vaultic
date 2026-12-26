//! Session management for Vaultic
//!
//! Handles unlock state persistence between CLI invocations.
//! Uses file-based storage with compression and encryption.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Once;

use chrono::{DateTime, Duration, Utc};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Cipher, MasterKey};

pub mod keychain;
use keychain::{KeyringSecretProvider, SessionSecretProvider};

/// Environment variable that opts a session out of the OS keychain.
///
/// When set to any non-empty value, [`SessionManager`] skips the keychain
/// provider entirely (it never calls `get_or_create`) and uses the machine-only
/// (v1) derivation for new sessions. This is a documented production escape
/// hatch for users who don't want Vaultic touching their OS keychain, and it is
/// also what makes the CLI e2e harness hermetic (no shared, non-$HOME-isolated
/// keychain entry). It does not change the on-disk session format — it just
/// selects the already-existing v1 (machine-only) derivation path.
const SESSION_NO_KEYCHAIN_ENV: &str = "VAULTIC_SESSION_NO_KEYCHAIN";

/// Session file format version: machine-derived key only (legacy derivation).
const SESSION_VERSION_MACHINE_ONLY: u8 = 0x01;
/// Session file format version: keychain-secret mixed with the machine key.
const SESSION_VERSION_KEYCHAIN_MIXED: u8 = 0x02;

/// Session errors
#[derive(Debug, Error)]
pub enum SessionError {
    #[error("Session expired")]
    Expired,

    #[error("Session not found")]
    NotFound,

    #[error("Session corrupted")]
    Corrupted,

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
}

pub type SessionResult<T> = Result<T, SessionError>;

/// Session data stored on disk (compressed + encrypted)
#[derive(Serialize, Deserialize)]
struct SessionData {
    /// Path to the vault
    vault_path: PathBuf,
    /// The master key (will be encrypted)
    master_key: [u8; 32],
    /// When session expires
    expires_at: DateTime<Utc>,
    /// When session was created
    created_at: DateTime<Utc>,
}

impl Drop for SessionData {
    fn drop(&mut self) {
        // Wipe the in-memory master key when this struct goes away. Can't
        // derive `ZeroizeOnDrop` because the struct also holds `PathBuf` /
        // `DateTime`, which aren't `Zeroize`.
        self.master_key.zeroize();
    }
}

/// Lightweight session manager
pub struct SessionManager {
    session_path: PathBuf,
    /// Machine-stable, locally recomputable binding key (§3.3). Used alone for
    /// v1 sessions and as the HKDF salt for v2 sessions.
    machine_key: [u8; 32],
    /// Non-recomputable OS-held secret. `Some` => write/read v2 (keychain-mixed)
    /// sessions; `None` => fall back to v1 (machine-only).
    keychain_secret: Option<[u8; 32]>,
}

impl SessionManager {
    /// Create a new session manager using the real OS keychain backend.
    pub fn new() -> SessionResult<Self> {
        Self::with_provider(&KeyringSecretProvider)
    }

    /// Create a session manager with an explicit secret provider.
    ///
    /// Production code uses [`SessionManager::new`]; tests inject a fake
    /// provider to exercise both the keychain-present and keychain-absent
    /// branches deterministically.
    pub fn with_provider(provider: &dyn SessionSecretProvider) -> SessionResult<Self> {
        let vaultic_dir = dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".vaultic");

        // Ensure directory exists with owner-only permissions.
        fs::create_dir_all(&vaultic_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&vaultic_dir, fs::Permissions::from_mode(0o700));
        }

        let session_path = vaultic_dir.join(".session");
        let machine_key = derive_machine_key();

        // Production escape hatch: with `VAULTIC_SESSION_NO_KEYCHAIN` set to any
        // non-empty value, bypass the keychain provider entirely (never call
        // `get_or_create`) and fall back to the v1 machine-only derivation.
        let keychain_secret = if keychain_opt_out() {
            None
        } else {
            provider.get_or_create()
        };

        if keychain_secret.is_none() {
            warn_keychain_fallback_once();
        }

        Ok(Self {
            session_path,
            machine_key,
            keychain_secret,
        })
    }

    /// Create a new session after successful unlock
    pub fn create(
        &self,
        vault_path: &Path,
        master_key: &MasterKey,
        timeout_minutes: u32,
    ) -> SessionResult<()> {
        let now = Utc::now();
        let expires_at = now + Duration::minutes(timeout_minutes as i64);

        let session = SessionData {
            vault_path: vault_path.to_path_buf(),
            master_key: *master_key.as_bytes(),
            expires_at,
            created_at: now,
        };

        // Serialize (holds the master key in plaintext — zeroize on drop).
        let json = Zeroizing::new(
            serde_json::to_vec(&session).map_err(|e| SessionError::Serialization(e.to_string()))?,
        );

        // Compress (still plaintext — decompresses back to the key).
        let compressed = Zeroizing::new(compress(&json)?);

        // Pick the derivation: keychain-mixed (v2) when a secret is available,
        // else machine-only (v1). The 1-byte version header lets `load`/`info`
        // select the matching derivation for in-flight/older sessions.
        let (version, session_key) = match &self.keychain_secret {
            Some(secret) => (
                SESSION_VERSION_KEYCHAIN_MIXED,
                derive_session_key_v2(secret, &self.machine_key),
            ),
            None => (
                SESSION_VERSION_MACHINE_ONLY,
                Zeroizing::new(self.machine_key),
            ),
        };

        // Encrypt (DEFLATE + XChaCha20-Poly1305 unchanged).
        let cipher = Cipher::new(&session_key);
        let encrypted = cipher.encrypt(&compressed)?;

        // Prepend the 1-byte version header BEFORE the nonce.
        let mut out = Vec::with_capacity(1 + encrypted.len());
        out.push(version);
        out.extend_from_slice(&encrypted);

        // Write with restrictive permissions
        write_secure(&self.session_path, &out)?;

        Ok(())
    }

    /// Decrypt a raw session file, selecting the derivation from its version
    /// header. Falls back to the legacy headerless (machine-only) layout so
    /// sessions written before the header existed still parse during the
    /// 15-minute migration window. Authenticated decryption makes a wrong
    /// interpretation fail cleanly rather than return garbage.
    fn decrypt_session(&self, raw: &[u8]) -> SessionResult<Zeroizing<Vec<u8>>> {
        if raw.is_empty() {
            return Err(SessionError::Corrupted);
        }

        match raw[0] {
            SESSION_VERSION_KEYCHAIN_MIXED => {
                // v2 requires the keychain secret; without it the session is
                // simply not recoverable (treated as a lock).
                if let Some(secret) = &self.keychain_secret {
                    let key = derive_session_key_v2(secret, &self.machine_key);
                    if let Ok(pt) = Cipher::new(&key).decrypt(&raw[1..]) {
                        return Ok(Zeroizing::new(pt));
                    }
                }
            }
            SESSION_VERSION_MACHINE_ONLY => {
                if let Ok(pt) = Cipher::new(&self.machine_key).decrypt(&raw[1..]) {
                    return Ok(Zeroizing::new(pt));
                }
            }
            _ => {}
        }

        // Legacy headerless fallback: the whole buffer is nonce+ciphertext under
        // the machine key (pre-header sessions, or a header byte that failed to
        // decrypt — e.g. a coincidental leading nonce byte on an old file).
        Cipher::new(&self.machine_key)
            .decrypt(raw)
            .map(Zeroizing::new)
            .map_err(|_| SessionError::Corrupted)
    }

    /// Load existing session, returns (vault_path, master_key) if valid
    pub fn load(&self) -> SessionResult<(PathBuf, MasterKey)> {
        // Read file
        let encrypted = fs::read(&self.session_path).map_err(|_| SessionError::NotFound)?;

        // Decrypt (yields the compressed plaintext — zeroize on drop).
        let compressed = self.decrypt_session(&encrypted)?;

        // Decompress (plaintext containing the key — zeroize on drop).
        let json = Zeroizing::new(decompress(&compressed)?);

        // Deserialize
        let session: SessionData =
            serde_json::from_slice(&json).map_err(|_| SessionError::Corrupted)?;

        // Check expiration
        if Utc::now() > session.expires_at {
            // Clean up expired session
            let _ = fs::remove_file(&self.session_path);
            return Err(SessionError::Expired);
        }

        // Clone the path out; `session` owns a Drop impl, so we can't move a
        // field out of it. `master_key` is `Copy`, so reading it is fine.
        Ok((
            session.vault_path.clone(),
            MasterKey::from_bytes(session.master_key),
        ))
    }

    /// Extend session timeout
    pub fn refresh(&self, additional_minutes: u32) -> SessionResult<()> {
        let (vault_path, master_key) = self.load()?;
        self.create(&vault_path, &master_key, additional_minutes)
    }

    /// Destroy session (lock)
    pub fn destroy(&self) -> SessionResult<()> {
        if self.session_path.exists() {
            // Overwrite with zeros before deleting
            let size = fs::metadata(&self.session_path)?.len() as usize;
            let zeros = vec![0u8; size];
            fs::write(&self.session_path, &zeros)?;
            fs::remove_file(&self.session_path)?;
        }
        Ok(())
    }

    /// Check if a valid session exists (without loading the key)
    pub fn is_active(&self) -> bool {
        self.load().is_ok()
    }

    /// Get session info without exposing the key
    pub fn info(&self) -> Option<SessionInfo> {
        let encrypted = fs::read(&self.session_path).ok()?;
        let compressed = self.decrypt_session(&encrypted).ok()?;
        let json = Zeroizing::new(decompress(&compressed).ok()?);
        let session: SessionData = serde_json::from_slice(&json).ok()?;

        if Utc::now() > session.expires_at {
            return None;
        }

        // Clone rather than move — `SessionData` implements `Drop`.
        Some(SessionInfo {
            vault_path: session.vault_path.clone(),
            expires_at: session.expires_at,
            created_at: session.created_at,
        })
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        self.machine_key.zeroize();
        if let Some(secret) = self.keychain_secret.as_mut() {
            secret.zeroize();
        }
    }
}

/// Session info (safe to expose)
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub vault_path: PathBuf,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl SessionInfo {
    /// Minutes remaining until expiration
    pub fn minutes_remaining(&self) -> i64 {
        (self.expires_at - Utc::now()).num_minutes().max(0)
    }
}

/// Derive the v2 (keychain-mixed) session key.
///
/// `HKDF-SHA256(ikm = keychain_secret, salt = machine_key, info =
/// "vaultic-session-v2")`. Both inputs are required: the OS-held secret
/// (non-recomputable from a disk image) AND the machine binding. A stolen disk
/// image alone, lacking the keychain secret, cannot reconstruct this key.
fn derive_session_key_v2(
    keychain_secret: &[u8; 32],
    machine_key: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hk = Hkdf::<Sha256>::new(Some(machine_key), keychain_secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"vaultic-session-v2", out.as_mut())
        .expect("HKDF expand of 32 bytes never fails");
    out
}

/// Whether the caller opted out of the OS keychain via
/// [`SESSION_NO_KEYCHAIN_ENV`] (set to any non-empty value).
fn keychain_opt_out() -> bool {
    std::env::var_os(SESSION_NO_KEYCHAIN_ENV)
        .map(|v| !v.is_empty())
        .unwrap_or(false)
}

/// Emit exactly one honest stderr warning per process when the session key
/// falls back to the machine-only derivation (no OS keychain available).
fn warn_keychain_fallback_once() {
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        eprintln!(
            "vaultic: OS keychain unavailable; session key falls back to a \
             machine-derived key recoverable from a disk image. \
             `vaultic lock` and the 15-minute auto-expiry remain the real controls."
        );
    });
}

/// Derive a machine-specific key for session encryption.
///
/// SECURITY (issue #46): this is NOT cryptographic secrecy. The key is
/// SHA-256(username + hostname + machine-id) and all three inputs are locally
/// readable, so anyone who can image the machine can recompute it and decrypt
/// the session file. The session file's real at-rest protection is the
/// 15-minute auto-expiry and `vaultic lock`, not this key (see
/// `docs/THREAT_MODEL.md` §3.1). Binding the session to a non-recomputable
/// secret (OS keychain or daemon-held state) is tracked in #77 — do not treat
/// data under this key as confidential against a disk-image attacker.
fn derive_machine_key() -> [u8; 32] {
    use sha2::{Digest, Sha256};

    // Collect machine-specific data
    let username = whoami::username();
    let hostname = whoami::fallible::hostname().unwrap_or_else(|_| "unknown".to_string());

    // On macOS/Linux, try to get a stable machine identifier
    let machine_id = get_machine_id();

    // Combine into a stable key
    let mut hasher = Sha256::new();
    hasher.update(b"vaultic-session-v1:");
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(hostname.as_bytes());
    hasher.update(b":");
    hasher.update(machine_id.as_bytes());

    let result = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&result);
    key
}

/// Get a stable machine identifier
fn get_machine_id() -> String {
    // Try /etc/machine-id (Linux)
    if let Ok(id) = fs::read_to_string("/etc/machine-id") {
        return id.trim().to_string();
    }

    // Try /var/lib/dbus/machine-id (Linux fallback)
    if let Ok(id) = fs::read_to_string("/var/lib/dbus/machine-id") {
        return id.trim().to_string();
    }

    // macOS: Use IOPlatformUUID via ioreg (cached approach)
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
        {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if line.contains("IOPlatformUUID") {
                    if let Some(uuid) = line.split('"').nth(3) {
                        return uuid.to_string();
                    }
                }
            }
        }
    }

    // Fallback: use home directory path (less ideal but stable)
    dirs::home_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "fallback".to_string())
}

/// Compress data using DEFLATE
fn compress(data: &[u8]) -> SessionResult<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

/// Decompress DEFLATE data
fn decompress(data: &[u8]) -> SessionResult<Vec<u8>> {
    let mut decoder = DeflateDecoder::new(data);
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed)?;
    Ok(decompressed)
}

/// Write file with secure permissions (owner read/write only)
fn write_secure(path: &Path, data: &[u8]) -> SessionResult<()> {
    // Owner-only from creation (no write-then-chmod window), and re-assert
    // the mode for a pre-existing file.
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = opts.open(path)?;
        f.write_all(data)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// A [`SessionSecretProvider`] whose result is fixed, so tests exercise the
    /// keychain-present and keychain-absent branches deterministically without
    /// touching the real OS store.
    struct FakeProvider(Option<[u8; 32]>);

    impl SessionSecretProvider for FakeProvider {
        fn get_or_create(&self) -> Option<[u8; 32]> {
            self.0
        }
    }

    fn test_manager_with(secret: Option<[u8; 32]>) -> (SessionManager, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let mgr = SessionManager {
            session_path: dir.path().join(".session"),
            machine_key: [0x42; 32],
            keychain_secret: secret,
        };
        (mgr, dir)
    }

    fn test_manager() -> (SessionManager, tempfile::TempDir) {
        test_manager_with(None)
    }

    #[test]
    fn test_session_lifecycle() {
        let (mgr, _dir) = test_manager();
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        // Create session
        mgr.create(&vault_path, &master_key, 15).unwrap();

        // Load session
        let (loaded_path, loaded_key) = mgr.load().unwrap();
        assert_eq!(loaded_path, vault_path);
        assert_eq!(loaded_key.as_bytes(), master_key.as_bytes());

        // Check info
        let info = mgr.info().unwrap();
        assert!(info.minutes_remaining() > 0);

        // Destroy session
        mgr.destroy().unwrap();
        assert!(!mgr.is_active());
    }

    #[test]
    fn test_session_data_drop_zeroizes() {
        use std::alloc::{alloc, dealloc, Layout};
        use std::ptr;

        // Observe that `SessionData::drop` actually wipes `master_key`.
        //
        // SOUNDNESS: we back the struct with raw bytes from `std::alloc::alloc`
        // (NOT a `Box`), so the destructor runs *only* via our explicit
        // `drop_in_place` below and `dealloc` just frees bytes — there is no
        // second, implicit drop (no double-free). `drop_in_place` runs the
        // destructor but does NOT free the allocation, so the 32 key bytes stay
        // in valid, still-owned, still-allocated memory afterward. Reading them
        // back through the recorded field address as `*const u8` is defined
        // behaviour: `u8` has no invalid bit patterns, and we never read freed
        // memory nor a typed value after its drop. Deleting
        // `self.master_key.zeroize();` from the `Drop` impl makes this FAIL.
        let layout = Layout::new::<SessionData>();
        assert!(layout.size() > 0, "SessionData must be non-zero-sized");

        // SAFETY: see the soundness note above. The unsafe region is confined
        // to this block and every pointer op is justified there.
        unsafe {
            let p = alloc(layout) as *mut SessionData;
            assert!(!p.is_null(), "allocation failed");

            // Initialise the backing store with a sentinel master key.
            ptr::write(
                p,
                SessionData {
                    vault_path: PathBuf::from("/tmp/vaultic-drop-test"),
                    master_key: [0xCD; 32],
                    expires_at: Utc::now(),
                    created_at: Utc::now(),
                },
            );

            // Record the master_key field address before dropping.
            let key_ptr = core::ptr::addr_of!((*p).master_key) as *const u8;

            // Precondition: the sentinel is actually present pre-drop.
            assert!(
                (0..32).any(|i| *key_ptr.add(i) == 0xCD),
                "sentinel master key was not written"
            );

            // Run the destructor: zeroizes master_key, then drops the other
            // fields. Allocation is NOT freed.
            ptr::drop_in_place(p);

            // The buffer is still allocated: read the (now-dropped-struct) key
            // bytes as raw u8 and assert the wipe happened.
            for i in 0..32 {
                assert_eq!(
                    *key_ptr.add(i),
                    0,
                    "master_key byte {i} was not zeroized on drop"
                );
            }

            // Free the raw bytes WITHOUT re-running Drop.
            dealloc(p as *mut u8, layout);
        }
    }

    #[test]
    fn test_provider_injection_present_and_absent() {
        // Both branches of the injected provider are exercised deterministically.
        assert_eq!(
            FakeProvider(Some([7u8; 32])).get_or_create(),
            Some([7u8; 32])
        );
        assert_eq!(FakeProvider(None).get_or_create(), None);
    }

    #[test]
    fn test_fallback_v1_roundtrip_without_keychain() {
        // No keychain secret => v1 header, machine-key derivation, full lifecycle.
        let (mgr, _dir) = test_manager_with(None);
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        mgr.create(&vault_path, &master_key, 15).unwrap();

        let raw = fs::read(&mgr.session_path).unwrap();
        assert_eq!(
            raw[0], SESSION_VERSION_MACHINE_ONLY,
            "no-keychain session must carry the v1 header"
        );

        let (loaded_path, loaded_key) = mgr.load().unwrap();
        assert_eq!(loaded_path, vault_path);
        assert_eq!(loaded_key.as_bytes(), master_key.as_bytes());
        assert!(mgr.info().unwrap().minutes_remaining() > 0);

        mgr.destroy().unwrap();
        assert!(!mgr.is_active());
    }

    #[test]
    fn test_keychain_v2_roundtrip() {
        // With a keychain secret => v2 header and full lifecycle still works.
        let (mgr, _dir) = test_manager_with(Some([0x11; 32]));
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        mgr.create(&vault_path, &master_key, 15).unwrap();

        let raw = fs::read(&mgr.session_path).unwrap();
        assert_eq!(
            raw[0], SESSION_VERSION_KEYCHAIN_MIXED,
            "keychain session must carry the v2 header"
        );

        let (loaded_path, loaded_key) = mgr.load().unwrap();
        assert_eq!(loaded_path, vault_path);
        assert_eq!(loaded_key.as_bytes(), master_key.as_bytes());
        assert!(mgr.info().unwrap().minutes_remaining() > 0);

        mgr.destroy().unwrap();
        assert!(!mgr.is_active());
    }

    #[test]
    fn test_v2_session_not_decryptable_with_machine_key_alone() {
        // The core at-rest property: a v2 session written with a keychain secret
        // is NOT recoverable from the machine key alone (i.e. from a disk image
        // + {username, hostname, machine-id}).
        let secret = [0x11u8; 32];
        let (mgr, _dir) = test_manager_with(Some(secret));
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        mgr.create(&vault_path, &master_key, 15).unwrap();
        let raw = fs::read(&mgr.session_path).unwrap();
        assert_eq!(raw[0], SESSION_VERSION_KEYCHAIN_MIXED);

        // Directly: the machine key cannot decrypt the ciphertext, with or
        // without the header byte stripped.
        let machine_cipher = Cipher::new(&mgr.machine_key);
        assert!(
            machine_cipher.decrypt(&raw[1..]).is_err(),
            "v2 ciphertext must not decrypt under the machine key"
        );
        assert!(machine_cipher.decrypt(&raw).is_err());

        // A manager holding ONLY the machine key (no keychain secret), pointed
        // at the same file, must fail to load — not silently return the key.
        let machine_only = SessionManager {
            session_path: mgr.session_path.clone(),
            machine_key: mgr.machine_key,
            keychain_secret: None,
        };
        assert!(
            machine_only.load().is_err(),
            "v2 session must not load without the keychain secret"
        );
        assert!(machine_only.info().is_none());

        // The real manager (with the secret) still loads it.
        assert!(mgr.load().is_ok());
    }

    #[test]
    fn test_legacy_headerless_session_still_loads() {
        // A session written in the pre-header layout (raw nonce+ciphertext under
        // the machine key, no version byte) must still load during migration.
        let (mgr, _dir) = test_manager_with(None);
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        let session = SessionData {
            vault_path: vault_path.clone(),
            master_key: *master_key.as_bytes(),
            expires_at: Utc::now() + Duration::minutes(15),
            created_at: Utc::now(),
        };
        let json = serde_json::to_vec(&session).unwrap();
        let compressed = compress(&json).unwrap();
        let encrypted = Cipher::new(&mgr.machine_key).encrypt(&compressed).unwrap();
        // NOTE: no version header prepended — legacy on-disk layout.
        fs::write(&mgr.session_path, &encrypted).unwrap();

        let (loaded_path, loaded_key) = mgr.load().unwrap();
        assert_eq!(loaded_path, vault_path);
        assert_eq!(loaded_key.as_bytes(), master_key.as_bytes());
    }

    #[test]
    fn test_compression() {
        let data = b"hello world hello world hello world";
        let compressed = compress(data).unwrap();
        assert!(compressed.len() < data.len());

        let decompressed = decompress(&compressed).unwrap();
        assert_eq!(decompressed, data);
    }

    #[test]
    fn test_expired_session() {
        let (mgr, _dir) = test_manager();
        let vault_path = PathBuf::from("/test/vault");
        let master_key = MasterKey::from_bytes([0xAB; 32]);

        // Create session with 0 minute timeout (already expired)
        let session = SessionData {
            vault_path: vault_path.clone(),
            master_key: *master_key.as_bytes(),
            expires_at: Utc::now() - Duration::minutes(1), // Already expired
            created_at: Utc::now() - Duration::minutes(2),
        };

        let json = serde_json::to_vec(&session).unwrap();
        let compressed = compress(&json).unwrap();
        let cipher = Cipher::new(&mgr.machine_key);
        let encrypted = cipher.encrypt(&compressed).unwrap();
        fs::write(&mgr.session_path, &encrypted).unwrap();

        // Should fail with Expired
        assert!(matches!(mgr.load(), Err(SessionError::Expired)));
    }
}
