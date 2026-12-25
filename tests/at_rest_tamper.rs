//! At-rest AEAD tamper tests (TH3)
//!
//! These tests build a REAL vault through the production path
//! (`KeyDeriver::derive_from_password` -> `MasterKey::derive_keys` -> `Cipher`),
//! then act as a second process that opens the sled database directly, flips a
//! single byte of an authenticated ciphertext at rest, and writes it back.
//!
//! The contract under test: tampering any stored ciphertext must surface as an
//! error from the normal read path — NEVER a silently-wrong plaintext
//! (`Ok(Some(wrong))`) and NEVER a panic. If the AEAD were replaced by an
//! unauthenticated cipher, these tests would fail.

use std::path::Path;

use vaultic::crypto::KeyDeriver;
use vaultic::models::{EntryType, KdfParams, VaultEntry};
use vaultic::storage::{StorageError, VaultStorage};

/// Fast Argon2id parameters for tests.
///
/// Deliberate test tradeoff: we keep a real randomly-generated salt (so the
/// derive path is exercised honestly) but drop the memory/time cost to the
/// Argon2 minimum so each derivation is milliseconds, not hundreds of ms. The
/// at-rest tamper behaviour we assert is independent of the cost parameters.
fn fast_params() -> KdfParams {
    let mut p = KeyDeriver::generate_params();
    p.memory_cost = 8; // KiB — Argon2 minimum is 8 * parallelism
    p.time_cost = 1;
    p.parallelism = 1;
    p
}

/// Open a sled DB directly, retrying on the transient advisory-lock race that
/// occurs when a `VaultStorage` handle was only just dropped.
///
/// Mirrors `VaultStorage::open_db_with_retry` (src/storage/mod.rs): sled
/// reports contention as an `io::Error` whose message contains "could not
/// acquire lock" (kind `Other`, not `WouldBlock`), so we match the message as
/// well as the kind. Documented flake class: memory note vaultic-ci-flakes.md.
fn open_sled_with_retry(path: &Path) -> sled::Db {
    use std::io::ErrorKind;
    use std::time::Duration;

    const MAX_ATTEMPTS: usize = 50;
    const BACKOFF: Duration = Duration::from_millis(100);

    let mut attempt = 0;
    loop {
        attempt += 1;
        match sled::open(path) {
            Ok(db) => return db,
            Err(sled::Error::Io(e))
                if attempt < MAX_ATTEMPTS
                    && (e.kind() == ErrorKind::WouldBlock
                        || e.to_string().contains("could not acquire lock")) =>
            {
                std::thread::sleep(BACKOFF);
            }
            Err(e) => panic!("failed to open sled db directly: {e}"),
        }
    }
}

/// Flip one bit in the ciphertext BODY of a sled value.
///
/// The stored value is `nonce(24) ‖ ciphertext ‖ Poly1305 tag`, so any index
/// at or after byte 24 lies past the prepended nonce. We target the middle of
/// the body to avoid depending on the exact length.
fn flip_body_byte(value: &[u8]) -> Vec<u8> {
    assert!(
        value.len() > 24,
        "stored value must be at least nonce + some body, got {} bytes",
        value.len()
    );
    let mut bytes = value.to_vec();
    let idx = 24 + (bytes.len() - 24) / 2;
    bytes[idx] ^= 0x01;
    bytes
}

#[test]
fn tampered_entry_ciphertext_is_rejected_not_silently_wrong() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");

    let params = fast_params();
    let key = KeyDeriver::derive_from_password(b"pw", &params).unwrap();

    // Build a real vault and add a real entry through the production path.
    let entry = VaultEntry::new("GitHub", EntryType::Password)
        .with_username("octocat@example.com")
        .with_password("correct-horse-battery-staple");
    let entry_id = entry.id;

    {
        let mut storage = VaultStorage::create(
            &vault_path,
            "Tamper Vault",
            &key,
            params.clone(),
            "test-fingerprint".to_string(),
        )
        .expect("create vault");
        storage.unlock(&key).expect("unlock");
        storage.add_entry(&entry).expect("add entry");
        // Sanity: it reads back correctly before any tampering.
        let got = storage.get_entry(&entry_id).unwrap().unwrap();
        assert_eq!(got.name, "GitHub");
        // Drop `storage` here, releasing sled's advisory lock.
    }

    // Second actor: open the DB directly and corrupt the single entry blob.
    {
        let db = open_sled_with_retry(&vault_path);
        let tree = db.open_tree("entries").expect("open entries tree");

        let (k, v) = tree
            .iter()
            .next()
            .expect("entries tree should have one record")
            .expect("iter record");
        let tampered = flip_body_byte(&v);
        tree.insert(k, tampered).expect("insert tampered blob");
        tree.flush().expect("flush");
        db.flush().expect("flush db");
        // Drop db -> release lock.
    }

    // Reopen through the normal path and attempt to read the entry.
    let mut storage = VaultStorage::open(&vault_path).expect("reopen vault");
    storage
        .unlock(&key)
        .expect("unlock still works (metadata untouched)");

    let result = storage.get_entry(&entry_id);
    match result {
        Err(StorageError::Crypto(_)) => { /* expected: AEAD rejected the forgery */ }
        other => panic!(
            "tampered entry must yield StorageError::Crypto, got {:?}",
            other.map(|o| o.map(|e| e.name))
        ),
    }
}

#[test]
fn tampered_metadata_makes_unlock_fail() {
    let temp = tempfile::tempdir().unwrap();
    let vault_path = temp.path().join("vault");

    let params = fast_params();
    let key = KeyDeriver::derive_from_password(b"pw", &params).unwrap();

    {
        let mut storage = VaultStorage::create(
            &vault_path,
            "Meta Tamper Vault",
            &key,
            params.clone(),
            "test-fingerprint".to_string(),
        )
        .expect("create vault");
        storage.unlock(&key).expect("unlock");
        let entry = VaultEntry::new("Gmail", EntryType::Password).with_password("hunter2");
        storage.add_entry(&entry).expect("add entry");
    }

    // Corrupt the encrypted vault metadata record directly.
    {
        let db = open_sled_with_retry(&vault_path);
        let tree = db.open_tree("metadata").expect("open metadata tree");
        let v = tree
            .get(b"vault_metadata")
            .expect("get metadata")
            .expect("metadata record present");
        let tampered = flip_body_byte(&v);
        tree.insert(b"vault_metadata", tampered)
            .expect("insert tampered metadata");
        tree.flush().expect("flush");
        db.flush().expect("flush db");
    }

    // A forged/corrupt vault must be rejected at unlock time, not opened.
    let mut storage = VaultStorage::open(&vault_path).expect("reopen vault");
    match storage.unlock(&key) {
        Err(StorageError::Crypto(_)) => { /* expected */ }
        other => panic!("tampered metadata must make unlock fail with Crypto, got {other:?}"),
    }
}
