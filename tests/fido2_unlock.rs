//! FIDO2 vault-key round-trip tests on the DEFAULT build.
//!
//! These exercise the full register → persist → reload → unlock flow against
//! the always-compiled [`SoftwareAuthenticator`], so they need no `fido2`
//! feature and no physical hardware. They model exactly what the CLI
//! `unlock-method add yubikey` / `unlock --fido2` handlers do: a v2 keyring is
//! built with a password-wrapped vault key, the vault key is recovered with the
//! master password, a passkey entry is registered and persisted alongside it,
//! and a fresh load of the keyring unlocks back to the identical vault key.
//!
//! The lockout-guard test calls the handler's own [`fido2_lockout_ok`] decision
//! function directly (the CLI add path is feature-gated behind `fido2`, but the
//! guard itself only inspects the keyring and is not gated). Sharing the real
//! code means a regression that dropped or inverted the guard fails this test.

use tempfile::tempdir;
use uuid::Uuid;

use vaultic::cli::handlers::unlock_method::fido2_lockout_ok;
use vaultic::crypto::kek::derive_from_password;
use vaultic::crypto::keys::{EncryptedVaultKey, MethodData, UnlockMethod, VaultKey, VaultKeyring};
use vaultic::crypto::wrap::{unwrap_vault_key, wrap_vault_key};
use vaultic::crypto::MasterKey;
use vaultic::fido2::authenticator::SoftwareAuthenticator;
use vaultic::fido2::unlock::{register_fido2, unlock_fido2};
use vaultic::migration::write_password_keyring;
use vaultic::models::KdfParams;
use vaultic::storage::keyring::KeyringStorage;

const PASSWORD: &[u8] = b"correct-horse-battery-staple";

/// Cheap-but-real KDF params so the Argon2 derivation in the test stays fast.
fn test_kdf_params() -> KdfParams {
    KdfParams {
        algorithm: "argon2id".to_string(),
        memory_cost: 8, // KiB — minimal, for test speed only
        time_cost: 1,
        parallelism: 1,
        salt: vec![0x11u8; 32],
    }
}

/// Create a v2 vault keyring on disk (password-wrapped vault key) and return
/// the storage handle plus the plaintext vault key recovered via the password.
fn setup_v2_vault() -> (tempfile::TempDir, KeyringStorage, VaultKey, KdfParams) {
    let dir = tempdir().unwrap();
    let kdf_params = test_kdf_params();

    // The master key IS the vault key in a v2 CLI vault.
    let master_key = MasterKey::from_bytes([0x42u8; 32]);
    write_password_keyring(
        dir.path(),
        Uuid::new_v4(),
        &master_key,
        PASSWORD,
        &kdf_params,
    )
    .unwrap();

    // Recover the vault key the same way the CLI does: derive the password KEK
    // and unwrap the password method's encrypted key.
    let storage = KeyringStorage::new(dir.path());
    let keyring = storage.load().unwrap();
    let password_entry = keyring.find_by_method(&UnlockMethod::Password).unwrap();
    let password_kek = derive_from_password(PASSWORD, &kdf_params).unwrap();
    let vault_key = unwrap_vault_key(password_entry, &password_kek).unwrap();

    (dir, storage, vault_key, kdf_params)
}

#[test]
fn register_persist_reload_unlock_recovers_identical_vault_key() {
    let auth = SoftwareAuthenticator::new();
    let (_dir, storage, vault_key, _kdf) = setup_v2_vault();

    // Register a FIDO2 credential bound to the recovered vault key, add it to
    // the keyring, and persist.
    let encrypted = register_fido2(&auth, &vault_key, Some("YubiKey 5".to_string())).unwrap();
    let mut keyring = storage.load().unwrap();
    keyring.add_key(encrypted);
    storage.save(&keyring).unwrap();

    // Reload from disk (a fresh keyring) and locate the passkey entry.
    let reloaded = storage.load().unwrap();
    assert!(reloaded.has_password(), "password method must survive");
    let passkey = reloaded
        .list_methods()
        .into_iter()
        .find(|k| matches!(k.method, UnlockMethod::Passkey { .. }))
        .expect("passkey entry persisted");
    assert_eq!(passkey.label.as_deref(), Some("YubiKey 5"));

    // The hmac-secret unlock must recover the exact same vault key.
    let recovered = unlock_fido2(&auth, passkey).unwrap();
    assert_eq!(recovered.expose(), vault_key.expose());
}

#[test]
fn unlock_fails_with_tampered_salt() {
    let auth = SoftwareAuthenticator::new();
    let (_dir, _storage, vault_key, _kdf) = setup_v2_vault();

    let mut encrypted = register_fido2(&auth, &vault_key, None).unwrap();
    if let MethodData::Passkey { hmac_salt, .. } = &mut encrypted.method_data {
        hmac_salt[0] ^= 0x01; // flip a bit -> different KEK -> AEAD unwrap fails
    } else {
        panic!("expected passkey method data");
    }

    assert!(unlock_fido2(&auth, &encrypted).is_err());
}

#[test]
fn unlock_fails_with_unknown_credential() {
    let auth = SoftwareAuthenticator::new();
    let (_dir, _storage, vault_key, _kdf) = setup_v2_vault();

    let mut encrypted = register_fido2(&auth, &vault_key, None).unwrap();
    let bogus = vec![0xFEu8; 32];
    encrypted.method = UnlockMethod::Passkey {
        credential_id: bogus.clone(),
    };
    if let MethodData::Passkey { credential_id, .. } = &mut encrypted.method_data {
        *credential_id = bogus;
    } else {
        panic!("expected passkey method data");
    }

    assert!(unlock_fido2(&auth, &encrypted).is_err());
}

#[test]
fn unlock_fails_with_corrupted_ciphertext() {
    let auth = SoftwareAuthenticator::new();
    let (_dir, _storage, vault_key, _kdf) = setup_v2_vault();

    let mut encrypted = register_fido2(&auth, &vault_key, None).unwrap();
    // Corrupt the wrapped key: the correct KEK is re-derived, but the AEAD tag
    // no longer matches, so the unwrap must fail (never panic).
    encrypted.ciphertext[0] ^= 0xFF;

    assert!(unlock_fido2(&auth, &encrypted).is_err());
}

#[test]
fn lockout_guard_refuses_sole_fido2_method_without_force() {
    // Exercises the handler's REAL guard decision (`fido2_lockout_ok`) rather
    // than an inline copy of the predicate, so a regression that dropped or
    // inverted the guard would fail here.
    let auth = SoftwareAuthenticator::new();
    let vault_key = VaultKey::generate();
    let passkey = register_fido2(&auth, &vault_key, Some("Sole Key".to_string())).unwrap();
    let passkey_id = passkey.id;

    // A keyring whose ONLY method is the passkey (no password, no recovery): the
    // real guard must REFUSE without --force, and ALLOW with --force.
    let mut sole = VaultKeyring::new(Uuid::new_v4());
    sole.add_key(passkey.clone());

    assert!(
        !fido2_lockout_ok(&sole, false),
        "a keyring with only a passkey must trip the lockout guard"
    );
    assert!(
        fido2_lockout_ok(&sole, true),
        "--force must override the sole-method lockout guard"
    );
    assert!(sole.is_sole_unlock_method(&passkey_id));

    // With a password present, the same add is safe and the guard allows it.
    let mut with_password = VaultKeyring::new(Uuid::new_v4());
    with_password.add_key(EncryptedVaultKey::new(
        UnlockMethod::Password,
        vec![0u8; 48],
        [0u8; 24],
        MethodData::Password {
            params: KdfParams::default(),
        },
        Some("Master Password".to_string()),
    ));
    let vk2 = VaultKey::generate();
    let kek = derive_from_password(b"pw", &test_kdf_params()).unwrap();
    let second_passkey = wrap_vault_key(
        &vk2,
        &kek,
        UnlockMethod::Passkey {
            credential_id: vec![1, 2, 3],
        },
        MethodData::Passkey {
            credential_id: vec![1, 2, 3],
            public_key: Vec::new(),
            rp_id: "vaultic.local".to_string(),
            hmac_salt: vec![0u8; 32],
        },
        None,
    )
    .unwrap();
    with_password.add_key(second_passkey);

    assert!(
        fido2_lockout_ok(&with_password, false),
        "adding a passkey alongside a password must be allowed"
    );
    assert!(!with_password.is_sole_unlock_method(&passkey_id));
}
