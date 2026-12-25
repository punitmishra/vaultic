//! Authenticator abstraction and a software virtual authenticator.
//!
//! The [`Authenticator`] trait captures exactly the CTAP2 operations the vault
//! unlock flow needs, expressed only in plain byte slices and arrays so that
//! callers never see any hardware-crate type. A physical YubiKey/CTAP2 backend
//! (feature `fido2`, implemented in a later wave over `ctap-hid-fido2`) and the
//! [`SoftwareAuthenticator`] below both satisfy this one trait.
//!
//! [`SoftwareAuthenticator`] is always compiled (never behind `feature = "fido2"`)
//! so it is usable from tests and headless flows on the default build. It models
//! the CTAP2 `hmac-secret` extension faithfully: each credential holds a random
//! 32-byte *CredRandom*, and `get_hmac_secret(salt)` returns
//! `HMAC-SHA256(CredRandom, SHA256(salt))`. The HMAC-SHA256 output is exactly 32
//! bytes, matching the extension's secret size, so the result is stable for a
//! given `(credential, salt)` pair and differs for any other salt or credential.

use std::collections::HashMap;
use std::sync::Mutex;

use std::fmt;

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

use super::{DeviceInfo, Fido2Error, Fido2Result};

type HmacSha256 = Hmac<Sha256>;

/// Outcome of registering a new credential via [`Authenticator::make_credential`].
///
/// Holds a derived 32-byte secret, so it deliberately does not derive `Debug`
/// (a manual, redacting impl is provided) and zeroizes its fields on drop.
#[derive(Clone, ZeroizeOnDrop)]
pub struct RegisteredCredential {
    /// Opaque credential handle, later passed to [`Authenticator::get_hmac_secret`].
    pub credential_id: Vec<u8>,
    /// Whether the authenticator supports the CTAP2 `hmac-secret` extension.
    pub supports_hmac_secret: bool,
    /// The `hmac-secret` output for the salt supplied at registration time.
    pub hmac_secret: [u8; 32],
}

impl fmt::Debug for RegisteredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredCredential")
            .field("credential_id", &self.credential_id)
            .field("supports_hmac_secret", &self.supports_hmac_secret)
            .field("hmac_secret", &"[redacted; 32 bytes]")
            .finish()
    }
}

/// The CTAP2 operations the vault unlock flow depends on.
///
/// Every method speaks in plain byte slices/arrays; no hardware-crate type is
/// exposed, so this trait (and its callers) compile on the default feature set.
pub trait Authenticator {
    /// Enumerate the authenticator devices currently available.
    fn list_devices(&self) -> Fido2Result<Vec<DeviceInfo>>;

    /// Register a new credential for `rp_id`/`user`, requesting the
    /// `hmac-secret` extension, and return the credential handle together with
    /// the extension output for `salt`.
    fn make_credential(
        &self,
        rp_id: &str,
        user_id: &[u8],
        user_name: &str,
        salt: &[u8; 32],
    ) -> Fido2Result<RegisteredCredential>;

    /// Return the `hmac-secret` output for an existing credential and `salt`.
    ///
    /// `rp_id` is the relying-party id the credential was registered under; it
    /// must match the value passed to [`make_credential`](Self::make_credential)
    /// so register and unlock drive the authenticator with the same assertion
    /// scope. Stable for a given `(credential_id, salt)` pair across calls.
    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Fido2Result<[u8; 32]>;
}

/// Compute the `hmac-secret` output the way CTAP2 does: `HMAC-SHA256` keyed by
/// the credential's CredRandom over `SHA256(salt)`. HMAC-SHA256 yields exactly
/// 32 bytes, so no truncation or expansion is required.
fn hmac_secret(cred_random: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let salt_hash = Sha256::digest(salt);
    let mut mac =
        HmacSha256::new_from_slice(cred_random).expect("HMAC-SHA256 accepts a key of any length");
    mac.update(&salt_hash);
    let out = mac.finalize().into_bytes();
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&out);
    secret
}

/// In-memory CredRandom + metadata for one software credential.
///
/// The CredRandom is a derived secret, so the struct zeroizes its fields on
/// drop and never derives `Debug`.
#[derive(ZeroizeOnDrop)]
struct SoftwareCredential {
    cred_random: [u8; 32],
    #[allow(dead_code)]
    rp_id: String,
    #[allow(dead_code)]
    user_id: Vec<u8>,
    #[allow(dead_code)]
    user_name: String,
}

/// A deterministic, hardware-free [`Authenticator`] implementation.
///
/// Credentials and their CredRandom live only in memory for the lifetime of the
/// instance. Always compiled, so tests on the default build can exercise the
/// full `make_credential` → `get_hmac_secret` round trip.
#[derive(Default)]
pub struct SoftwareAuthenticator {
    credentials: Mutex<HashMap<Vec<u8>, SoftwareCredential>>,
}

impl SoftwareAuthenticator {
    /// Create an empty software authenticator.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Authenticator for SoftwareAuthenticator {
    fn list_devices(&self) -> Fido2Result<Vec<DeviceInfo>> {
        Ok(vec![DeviceInfo {
            path: "software://vaultic".to_string(),
            manufacturer: "Vaultic".to_string(),
            product: "Software Authenticator".to_string(),
            serial: None,
        }])
    }

    fn make_credential(
        &self,
        rp_id: &str,
        user_id: &[u8],
        user_name: &str,
        salt: &[u8; 32],
    ) -> Fido2Result<RegisteredCredential> {
        let mut rng = rand::thread_rng();

        let mut credential_id = vec![0u8; 32];
        rng.fill_bytes(&mut credential_id);

        let mut cred_random = [0u8; 32];
        rng.fill_bytes(&mut cred_random);

        let secret = hmac_secret(&cred_random, salt);

        let credential = SoftwareCredential {
            cred_random,
            rp_id: rp_id.to_string(),
            user_id: user_id.to_vec(),
            user_name: user_name.to_string(),
        };

        self.credentials
            .lock()
            .expect("software authenticator credential store poisoned")
            .insert(credential_id.clone(), credential);

        Ok(RegisteredCredential {
            credential_id,
            supports_hmac_secret: true,
            hmac_secret: secret,
        })
    }

    fn get_hmac_secret(
        &self,
        _rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Fido2Result<[u8; 32]> {
        // The software authenticator binds secrets to the credential id only;
        // rp_id is accepted for trait parity with the hardware backend.
        let credentials = self
            .credentials
            .lock()
            .expect("software authenticator credential store poisoned");
        let credential = credentials
            .get(credential_id)
            .ok_or(Fido2Error::CredentialNotFound)?;
        Ok(hmac_secret(&credential.cred_random, salt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT_A: [u8; 32] = [0x11; 32];

    #[test]
    fn get_hmac_secret_is_stable_for_registration_salt() {
        let auth = SoftwareAuthenticator::new();
        let reg = auth
            .make_credential(super::super::RP_ID, b"user-1", "alice", &SALT_A)
            .unwrap();
        assert!(reg.supports_hmac_secret);

        let again = auth
            .get_hmac_secret(super::super::RP_ID, &reg.credential_id, &SALT_A)
            .unwrap();
        // Registration output and a later retrieval must match byte-for-byte,
        // and repeated retrievals must be identical too.
        assert_eq!(reg.hmac_secret, again);
        let third = auth
            .get_hmac_secret(super::super::RP_ID, &reg.credential_id, &SALT_A)
            .unwrap();
        assert_eq!(again, third);
    }

    #[test]
    fn different_salt_yields_different_secret() {
        let auth = SoftwareAuthenticator::new();
        let reg = auth
            .make_credential(super::super::RP_ID, b"user-1", "alice", &SALT_A)
            .unwrap();

        // A salt differing by a single bit must produce a different secret.
        let mut salt_b = SALT_A;
        salt_b[0] ^= 0x01;
        let secret_b = auth
            .get_hmac_secret(super::super::RP_ID, &reg.credential_id, &salt_b)
            .unwrap();
        assert_ne!(reg.hmac_secret, secret_b);
    }

    #[test]
    fn different_credential_same_salt_yields_different_secret() {
        let auth = SoftwareAuthenticator::new();
        let reg1 = auth
            .make_credential(super::super::RP_ID, b"user-1", "alice", &SALT_A)
            .unwrap();
        let reg2 = auth
            .make_credential(super::super::RP_ID, b"user-2", "bob", &SALT_A)
            .unwrap();

        assert_ne!(reg1.credential_id, reg2.credential_id);
        assert_ne!(reg1.hmac_secret, reg2.hmac_secret);

        let s1 = auth
            .get_hmac_secret(super::super::RP_ID, &reg1.credential_id, &SALT_A)
            .unwrap();
        let s2 = auth
            .get_hmac_secret(super::super::RP_ID, &reg2.credential_id, &SALT_A)
            .unwrap();
        assert_ne!(s1, s2);
    }

    #[test]
    fn list_devices_returns_non_empty_stub_list() {
        let auth = SoftwareAuthenticator::new();
        let devices = auth.list_devices().unwrap();
        assert!(!devices.is_empty());
    }

    #[test]
    fn unknown_credential_is_not_found() {
        let auth = SoftwareAuthenticator::new();
        let err = auth
            .get_hmac_secret(super::super::RP_ID, b"nope", &SALT_A)
            .unwrap_err();
        assert!(matches!(err, Fido2Error::CredentialNotFound));
    }
}
