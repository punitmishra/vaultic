//! Real CTAP2 authenticator over `ctap-hid-fido2` (feature `fido2`).
//!
//! [`CtapAuthenticator`] implements the crate's [`Authenticator`] trait against
//! a physical security key (YubiKey, SoloKey, Nitrokey, …) using the CTAP2
//! `hmac-secret` extension. It is compiled only under the `fido2` feature; the
//! always-available [`SoftwareAuthenticator`](super::authenticator::SoftwareAuthenticator)
//! covers the default build and all tests, so this module cannot be exercised
//! without hardware and is validated by `cargo check --features fido2`.
//!
//! Design choices matching the project conventions:
//! - Credentials are **non-resident** (`rp_id = "vaultic.local"`); the opaque
//!   credential id is persisted by the caller in `keyring.json`, so nothing is
//!   stored on the device itself.
//! - User-presence/touch and keep-alive messages are routed to **stderr**
//!   (`LibCfg::with_keep_alive_msg_to_stderr(true)`), and any device-PIN prompt
//!   is written to stderr as well.
//! - `make_credential` enables the `hmac-secret` extension, then immediately
//!   performs a `get_assertion` for the registration salt to read back the
//!   32-byte extension output (CTAP2 only surfaces the output via an
//!   assertion, never from registration itself).

use std::io::Write;

use ctap_hid_fido2::fidokey::{
    get_assertion::GetAssertionArgsBuilder, make_credential::MakeCredentialArgsBuilder,
    AssertionExtension, CredentialExtension,
};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{get_fidokey_devices, FidoKeyHid, FidoKeyHidFactory, LibCfg};

use super::authenticator::{Authenticator, RegisteredCredential};
use super::{DeviceInfo, Fido2Error, Fido2Result};

/// Environment variable supplying the authenticator PIN non-interactively.
const PIN_ENV: &str = "VAULTIC_FIDO2_PIN";

/// A CTAP2 hardware authenticator.
#[derive(Default)]
pub struct CtapAuthenticator {
    _priv: (),
}

impl CtapAuthenticator {
    /// Create a CTAP2 authenticator bound to the attached FIDO device.
    pub fn new() -> Self {
        Self { _priv: () }
    }

    /// Build the library config, routing keep-alive/touch prompts to stderr.
    fn cfg() -> LibCfg {
        let mut cfg = LibCfg::init();
        cfg.enable_log = false;
        cfg = cfg.with_keep_alive_msg_to_stderr(true);
        cfg
    }

    /// Open the single attached FIDO device, mapping the "none"/"multiple"
    /// cases to the dedicated error variants.
    fn open_device() -> Fido2Result<FidoKeyHid> {
        let devices = get_fidokey_devices();
        match devices.len() {
            0 => return Err(Fido2Error::NoDeviceFound),
            1 => {}
            _ => return Err(Fido2Error::MultipleDevicesFound),
        }
        FidoKeyHidFactory::create(&Self::cfg()).map_err(map_device_err)
    }

    /// Resolve an optional device PIN: `$VAULTIC_FIDO2_PIN` if set, otherwise an
    /// interactive prompt written to stderr.
    fn resolve_pin() -> Fido2Result<Option<String>> {
        if let Ok(pin) = std::env::var(PIN_ENV) {
            if !pin.is_empty() {
                return Ok(Some(pin));
            }
        }
        prompt_pin().map(Some)
    }
}

/// Prompt for a device PIN on stderr (project convention: prompts go to stderr).
fn prompt_pin() -> Fido2Result<String> {
    eprint!("Enter FIDO2 device PIN: ");
    std::io::stderr()
        .flush()
        .map_err(|e| Fido2Error::DeviceError(e.to_string()))?;
    let mut pin = String::new();
    std::io::stdin()
        .read_line(&mut pin)
        .map_err(|e| Fido2Error::DeviceError(e.to_string()))?;
    Ok(pin.trim_end_matches(['\r', '\n']).to_string())
}

/// Heuristically map a `ctap-hid-fido2` error to a [`Fido2Error`], recognising
/// the common PIN/UV/user-cancel/hmac-secret signatures from its message.
///
/// NOTE: `ctap-hid-fido2` 3.5.11 surfaces every failure as an opaque
/// `anyhow::Error` (a formatted string) rather than a typed error/status enum,
/// so there is nothing to `match` on — substring matching on the message is the
/// only classification available at this crate version. This is brittle (an
/// upstream wording change can silently reroute an error to `DeviceError`), but
/// acceptable because: (a) the fallback arm is `DeviceError(msg)`, which still
/// preserves the original message for the user; and (b) the matched variants
/// only pick a friendlier error kind, never change crypto or control flow.
/// Revisit if a future release exposes typed CTAP status codes.
fn map_device_err(err: anyhow::Error) -> Fido2Error {
    let msg = err.to_string();
    let lower = msg.to_lowercase();
    if lower.contains("not found") && lower.contains("device") {
        Fido2Error::NoDeviceFound
    } else if lower.contains("multiple") {
        Fido2Error::MultipleDevicesFound
    } else if lower.contains("hmac") {
        Fido2Error::HmacSecretNotSupported
    } else if lower.contains("cancel") {
        Fido2Error::UserCancelled
    } else {
        Fido2Error::DeviceError(msg)
    }
}

/// Does this error message indicate the operation needs a client PIN / UV?
///
/// Same caveat as [`map_device_err`]: 3.5.11 gives us only a message string, so
/// this is a substring probe. A false negative here just means the no-PIN
/// attempt's original error propagates unchanged (we never silently succeed),
/// so the brittleness is bounded.
fn needs_pin(err: &anyhow::Error) -> bool {
    let lower = err.to_string().to_lowercase();
    lower.contains("pin") || lower.contains("uv") || lower.contains("user verification")
}

impl Authenticator for CtapAuthenticator {
    fn list_devices(&self) -> Fido2Result<Vec<DeviceInfo>> {
        let devices = get_fidokey_devices()
            .into_iter()
            .map(|d| DeviceInfo {
                path: d.info.clone(),
                manufacturer: format!("{:04x}", d.vid),
                product: if d.product_string.is_empty() {
                    format!("{:04x}:{:04x}", d.vid, d.pid)
                } else {
                    d.product_string.clone()
                },
                serial: None,
            })
            .collect();
        Ok(devices)
    }

    /// Enroll a new credential. This requires **two** user touches by design:
    /// one for the `make_credential` ceremony that creates the credential, and
    /// a second for the immediate `get_assertion` that reads back the
    /// `hmac-secret` output — CTAP2 never returns that output from registration
    /// itself, only from an assertion. The two-touch flow is therefore
    /// unavoidable at enrollment; subsequent unlocks need only a single touch.
    /// The `eprintln!` prompts below announce each touch so the user knows a
    /// second tap is expected. The crate's per-call device handles mean the two
    /// ceremonies cannot share one open handle without reworking the trait, so
    /// each ceremony opens its own device.
    fn make_credential(
        &self,
        rp_id: &str,
        user_id: &[u8],
        user_name: &str,
        salt: &[u8; 32],
    ) -> Fido2Result<RegisteredCredential> {
        let device = Self::open_device()?;
        let user =
            PublicKeyCredentialUserEntity::new(Some(user_id), Some(user_name), Some(user_name));

        // Random client-data challenge for the registration ceremony.
        let challenge = crate::crypto::wrap::generate_challenge();
        let extensions = vec![CredentialExtension::HmacSecret(Some(true))];

        eprintln!("Touch your FIDO2 device to register a Vaultic credential...");

        // Non-resident credential (no `.resident_key()`) requesting hmac-secret.
        // Try without a PIN first; retry once with a PIN if the device demands
        // user verification. `pin_holder` keeps the resolved PIN alive for the
        // lifetime of the args that borrow it.
        let no_pin = MakeCredentialArgsBuilder::new(rp_id, &challenge)
            .user_entity(&user)
            .extensions(&extensions)
            .build();

        let pin_holder;
        let attestation = match device.make_credential_with_args(&no_pin) {
            Ok(att) => att,
            Err(e) if needs_pin(&e) => {
                pin_holder = Self::resolve_pin()?;
                let mut builder = MakeCredentialArgsBuilder::new(rp_id, &challenge)
                    .user_entity(&user)
                    .extensions(&extensions);
                if let Some(pin) = pin_holder.as_deref() {
                    builder = builder.pin(pin);
                }
                device
                    .make_credential_with_args(&builder.build())
                    .map_err(map_device_err)?
            }
            Err(e) => return Err(map_device_err(e)),
        };

        let credential_id = attestation.credential_descriptor.id.clone();
        if credential_id.is_empty() {
            return Err(Fido2Error::RegistrationFailed(
                "device returned an empty credential id".to_string(),
            ));
        }

        // CTAP2 only yields the hmac-secret output through an assertion, so read
        // it back for the registration salt immediately. A success here is the
        // definitive proof that the device supports the extension.
        let hmac_secret = self.get_hmac_secret(rp_id, &credential_id, salt)?;

        Ok(RegisteredCredential {
            credential_id,
            supports_hmac_secret: true,
            hmac_secret,
        })
    }

    fn get_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Fido2Result<[u8; 32]> {
        let device = Self::open_device()?;
        let challenge = crate::crypto::wrap::generate_challenge();

        eprintln!("Touch your FIDO2 device to authenticate...");

        let hmac_ext = [AssertionExtension::HmacSecret(Some(*salt))];
        let no_pin = GetAssertionArgsBuilder::new(rp_id, &challenge)
            .credential_id(credential_id)
            .extensions(&hmac_ext)
            .build();

        let pin_holder;
        let assertions = match device.get_assertion_with_args(&no_pin) {
            Ok(a) => a,
            Err(e) if needs_pin(&e) => {
                pin_holder = Self::resolve_pin()?;
                let mut builder = GetAssertionArgsBuilder::new(rp_id, &challenge)
                    .credential_id(credential_id)
                    .extensions(&hmac_ext);
                if let Some(pin) = pin_holder.as_deref() {
                    builder = builder.pin(pin);
                }
                device
                    .get_assertion_with_args(&builder.build())
                    .map_err(map_device_err)?
            }
            Err(e) => return Err(map_device_err(e)),
        };

        let assertion = assertions
            .into_iter()
            .next()
            .ok_or(Fido2Error::AuthenticationFailed(
                "device returned no assertion".to_string(),
            ))?;

        for ext in &assertion.extensions {
            if let AssertionExtension::HmacSecret(Some(output)) = ext {
                return Ok(*output);
            }
        }

        Err(Fido2Error::HmacSecretNotSupported)
    }
}
