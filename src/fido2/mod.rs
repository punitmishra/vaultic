//! FIDO2/WebAuthn authentication for Vaultic
//!
//! Supports hardware security keys (YubiKey, etc.) for vault unlock via the
//! CTAP2 `hmac-secret` extension, which lets a credential derive a stable
//! 32-byte secret from a per-vault salt.
//!
//! The [`authenticator::Authenticator`] trait abstracts exactly the CTAP2
//! operations the unlock flow needs, in terms of plain byte slices/arrays, so
//! callers never depend on any hardware crate.
//! [`authenticator::SoftwareAuthenticator`] is an always-compiled in-memory
//! implementation used for tests and headless flows; the physical YubiKey/CTAP2
//! implementation (over `ctap-hid-fido2`) lives behind the `fido2` feature and
//! satisfies the same trait.

pub mod authenticator;
#[cfg(feature = "fido2")]
pub mod ctap;
pub mod unlock;

use authenticator::Authenticator;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// FIDO2 authentication errors
#[derive(Debug, Error)]
pub enum Fido2Error {
    #[error("No FIDO2 device found")]
    NoDeviceFound,

    #[error("Multiple FIDO2 devices found, please specify which one")]
    MultipleDevicesFound,

    #[error("Device error: {0}")]
    DeviceError(String),

    #[error("User verification failed")]
    VerificationFailed,

    #[error("Credential not found")]
    CredentialNotFound,

    #[error("Registration failed: {0}")]
    RegistrationFailed(String),

    #[error("Authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("HMAC-Secret extension not supported")]
    HmacSecretNotSupported,

    #[error("User cancelled operation")]
    UserCancelled,
}

pub type Fido2Result<T> = Result<T, Fido2Error>;

/// Relying party configuration
pub const RP_ID: &str = "vaultic.local";
pub const RP_NAME: &str = "Vaultic Password Manager";

/// Stored credential information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub id: Uuid,
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub user_id: Vec<u8>,
    pub device_name: String,
    pub created_at: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
    /// Counter to detect cloned authenticators
    pub counter: u32,
    /// Whether this credential supports HMAC-Secret
    pub supports_hmac_secret: bool,
}

/// FIDO2 device information
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub path: String,
    pub manufacturer: String,
    pub product: String,
    pub serial: Option<String>,
}

/// Return the default [`Authenticator`] for this build.
///
/// Under the `fido2` feature (and outside tests) this is the real CTAP2
/// [`ctap::CtapAuthenticator`] talking to a physical security key. On the
/// default build, in tests, or any build without the feature, it is the
/// always-compiled [`authenticator::SoftwareAuthenticator`], so the
/// register/unlock flow is fully exercisable without hardware.
pub fn default_authenticator() -> Box<dyn Authenticator> {
    #[cfg(all(feature = "fido2", not(test)))]
    {
        Box::new(ctap::CtapAuthenticator::new())
    }
    #[cfg(not(all(feature = "fido2", not(test))))]
    {
        Box::new(authenticator::SoftwareAuthenticator::new())
    }
}
