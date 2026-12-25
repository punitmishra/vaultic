//! FIDO2 vault-key wrapping: bind a [`VaultKey`] to a hardware credential.
//!
//! These helpers tie the [`Authenticator`] abstraction to the vault key
//! hierarchy. They are generic over `&dyn Authenticator`, so the exact same
//! register → unlock round trip runs against the always-compiled
//! [`SoftwareAuthenticator`](super::authenticator::SoftwareAuthenticator) on
//! the default build and against the real CTAP2 device under the `fido2`
//! feature.
//!
//! The scheme:
//! 1. `register_fido2` draws a random 32-byte `hmac-secret` salt, asks the
//!    authenticator to create a credential and return the extension output for
//!    that salt, derives a domain-separated KEK from the output via
//!    [`crypto::kek::derive_from_passkey_prf`], and wraps the `VaultKey` with
//!    it. The credential id *and the salt* are persisted in the returned
//!    [`EncryptedVaultKey`] (inside [`MethodData::Passkey`]) — the salt is what
//!    lets the identical KEK be re-derived on every unlock.
//! 2. `unlock_fido2` reads the credential id + salt back out, replays the
//!    `hmac-secret` call, re-derives the same KEK, and unwraps the `VaultKey`.
//!
//! The 32-byte `hmac-secret` output never touches disk; only the salt and the
//! credential handle do. Tampering with either (a changed salt, a different
//! credential) yields a different KEK and the AEAD unwrap fails with a clear
//! error rather than a panic.

use crate::crypto::kek::derive_from_passkey_prf;
use crate::crypto::keys::{EncryptedVaultKey, MethodData, UnlockMethod, VaultKey};
use crate::crypto::wrap::{generate_challenge, unwrap_vault_key, wrap_vault_key};

use super::authenticator::Authenticator;
use super::{Fido2Error, Fido2Result, RP_ID};

/// Default user name recorded with a Vaultic passkey credential.
const PASSKEY_USER_NAME: &str = "vaultic";

/// Convert a salt slice into the fixed 32-byte array the `hmac-secret`
/// extension requires, erroring (never panicking) on a wrong length.
fn salt_array(salt: &[u8]) -> Fido2Result<[u8; 32]> {
    <[u8; 32]>::try_from(salt).map_err(|_| {
        Fido2Error::AuthenticationFailed(format!(
            "hmac-secret salt must be 32 bytes, got {}",
            salt.len()
        ))
    })
}

/// Register a new FIDO2 credential and wrap `vault_key` under it.
///
/// Generates a fresh random `hmac-secret` salt, registers a non-resident
/// credential requesting the extension, derives a KEK from the extension
/// output, and returns the wrapped [`EncryptedVaultKey`]. The returned key
/// carries [`UnlockMethod::Passkey`] plus a [`MethodData::Passkey`] holding the
/// credential id, relying-party id and the salt needed to unlock later.
pub fn register_fido2(
    auth: &dyn Authenticator,
    vault_key: &VaultKey,
    label: Option<String>,
) -> Fido2Result<EncryptedVaultKey> {
    // 32-byte salt for the hmac-secret extension (same generator the rest of
    // the key hierarchy uses for challenges/salts).
    let salt = generate_challenge();
    let salt32 = salt_array(&salt)?;

    // A stable per-credential user id. For non-resident credentials this is not
    // needed at assertion time, but CTAP2 make_credential still wants a user.
    let user_id = generate_challenge();

    let reg = auth.make_credential(RP_ID, &user_id, PASSKEY_USER_NAME, &salt32)?;

    if !reg.supports_hmac_secret {
        return Err(Fido2Error::HmacSecretNotSupported);
    }

    // Domain-separated KEK from the high-entropy hmac-secret output.
    let kek = derive_from_passkey_prf(&reg.hmac_secret, &salt)
        .map_err(|e| Fido2Error::RegistrationFailed(e.to_string()))?;

    let method = UnlockMethod::Passkey {
        credential_id: reg.credential_id.clone(),
    };
    let method_data = MethodData::Passkey {
        credential_id: reg.credential_id.clone(),
        public_key: Vec::new(),
        rp_id: RP_ID.to_string(),
        hmac_salt: salt,
    };

    wrap_vault_key(vault_key, &kek, method, method_data, label)
        .map_err(|e| Fido2Error::RegistrationFailed(e.to_string()))
}

/// Unlock (unwrap) a `VaultKey` that was wrapped by [`register_fido2`].
///
/// Reads the credential id and salt from the [`MethodData::Passkey`] record,
/// replays the `hmac-secret` call against `auth`, re-derives the KEK, and
/// unwraps the key. A tampered salt, a different credential, or a corrupted
/// ciphertext all surface as a [`Fido2Error`], never a panic.
pub fn unlock_fido2(
    auth: &dyn Authenticator,
    encrypted_key: &EncryptedVaultKey,
) -> Fido2Result<VaultKey> {
    let (credential_id, hmac_salt, rp_id) = match &encrypted_key.method_data {
        MethodData::Passkey {
            credential_id,
            hmac_salt,
            rp_id,
            ..
        } => (credential_id, hmac_salt, rp_id),
        _ => {
            return Err(Fido2Error::AuthenticationFailed(
                "unlock method is not a passkey".to_string(),
            ))
        }
    };

    let salt32 = salt_array(hmac_salt)?;
    // Drive the assertion with the rp_id stored at registration time so
    // register and unlock use the same relying-party scope.
    let hmac_output = auth.get_hmac_secret(rp_id, credential_id, &salt32)?;

    let kek = derive_from_passkey_prf(&hmac_output, hmac_salt)
        .map_err(|e| Fido2Error::AuthenticationFailed(e.to_string()))?;

    unwrap_vault_key(encrypted_key, &kek)
        .map_err(|e| Fido2Error::AuthenticationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fido2::authenticator::SoftwareAuthenticator;

    #[test]
    fn register_then_unlock_round_trips_to_exact_vault_key() {
        let auth = SoftwareAuthenticator::new();
        let vault_key = VaultKey::generate();

        let encrypted = register_fido2(&auth, &vault_key, Some("YubiKey 5".to_string())).unwrap();

        // The wrapped key advertises the Passkey method and carries a salt.
        assert!(matches!(encrypted.method, UnlockMethod::Passkey { .. }));
        match &encrypted.method_data {
            MethodData::Passkey {
                hmac_salt, rp_id, ..
            } => {
                assert_eq!(hmac_salt.len(), 32);
                assert_eq!(rp_id, RP_ID);
            }
            other => panic!("expected Passkey method data, got {:?}", other),
        }

        let unlocked = unlock_fido2(&auth, &encrypted).unwrap();
        assert_eq!(unlocked.expose(), vault_key.expose());
    }

    #[test]
    fn unlock_is_repeatable() {
        let auth = SoftwareAuthenticator::new();
        let vault_key = VaultKey::generate();
        let encrypted = register_fido2(&auth, &vault_key, None).unwrap();

        let first = unlock_fido2(&auth, &encrypted).unwrap();
        let second = unlock_fido2(&auth, &encrypted).unwrap();
        assert_eq!(first.expose(), vault_key.expose());
        assert_eq!(second.expose(), vault_key.expose());
    }

    #[test]
    fn tampered_hmac_salt_fails_cleanly() {
        let auth = SoftwareAuthenticator::new();
        let vault_key = VaultKey::generate();
        let mut encrypted = register_fido2(&auth, &vault_key, None).unwrap();

        // Flip a bit in the persisted salt: the re-derived KEK changes, so the
        // AEAD unwrap must fail with an error (never panic).
        if let MethodData::Passkey { hmac_salt, .. } = &mut encrypted.method_data {
            hmac_salt[0] ^= 0x01;
        } else {
            panic!("expected Passkey method data");
        }

        let err = unlock_fido2(&auth, &encrypted).unwrap_err();
        assert!(matches!(err, Fido2Error::AuthenticationFailed(_)));
    }

    #[test]
    fn unknown_credential_fails_cleanly() {
        let auth = SoftwareAuthenticator::new();
        let vault_key = VaultKey::generate();
        let mut encrypted = register_fido2(&auth, &vault_key, None).unwrap();

        // Point at a credential the authenticator has never seen.
        let bogus = vec![0xFEu8; 32];
        encrypted.method = UnlockMethod::Passkey {
            credential_id: bogus.clone(),
        };
        if let MethodData::Passkey { credential_id, .. } = &mut encrypted.method_data {
            *credential_id = bogus;
        } else {
            panic!("expected Passkey method data");
        }

        let err = unlock_fido2(&auth, &encrypted).unwrap_err();
        // CredentialNotFound bubbles straight up from the authenticator.
        assert!(matches!(err, Fido2Error::CredentialNotFound));
    }

    #[test]
    fn non_passkey_method_is_rejected() {
        use crate::crypto::keys::EncryptedVaultKey;
        use crate::models::KdfParams;

        let auth = SoftwareAuthenticator::new();
        let not_a_passkey = EncryptedVaultKey::new(
            UnlockMethod::Password,
            vec![0; 48],
            [0; 24],
            MethodData::Password {
                params: KdfParams::default(),
            },
            None,
        );

        let err = unlock_fido2(&auth, &not_a_passkey).unwrap_err();
        assert!(matches!(err, Fido2Error::AuthenticationFailed(_)));
    }

    #[test]
    fn two_registrations_bind_distinct_credentials() {
        let auth = SoftwareAuthenticator::new();
        let vk1 = VaultKey::generate();
        let vk2 = VaultKey::generate();

        let e1 = register_fido2(&auth, &vk1, None).unwrap();
        let e2 = register_fido2(&auth, &vk2, None).unwrap();

        // Each unlock returns its own vault key.
        assert_eq!(unlock_fido2(&auth, &e1).unwrap().expose(), vk1.expose());
        assert_eq!(unlock_fido2(&auth, &e2).unwrap().expose(), vk2.expose());
    }
}
