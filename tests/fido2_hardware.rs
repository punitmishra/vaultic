//! Real-hardware FIDO2 tests (physical YubiKey required).
//!
//! These drive the actual CTAP2 `hmac-secret` ceremony against a connected
//! security key via [`CtapAuthenticator`], so they are:
//!   * compiled only under `--features fido2` (the whole file is cfg-gated), and
//!   * marked `#[ignore]` so a normal `cargo test` never blocks waiting for a
//!     device touch.
//!
//! Hardware prerequisites:
//!   * exactly one FIDO2 authenticator attached (YubiKey 5 or compatible) that
//!     supports the CTAP2 `hmac-secret` extension;
//!   * if the device enforces user verification, set `VAULTIC_FIDO2_PIN` so the
//!     ceremonies run non-interactively.
//!
//! Each test touch-prompts on stderr. Run them explicitly with:
//!
//! ```text
//! cargo test --features fido2 --test fido2_hardware -- --ignored
//! ```
//!
//! Registration requires two touches (make-credential + the immediate
//! assertion that reads back the hmac-secret output); each subsequent unlock
//! needs a single touch.
#![cfg(feature = "fido2")]

use vaultic::crypto::keys::VaultKey;
use vaultic::fido2::ctap::CtapAuthenticator;
use vaultic::fido2::unlock::{register_fido2, unlock_fido2};

#[test]
#[ignore = "requires a physical YubiKey 5; run with --features fido2 -- --ignored"]
fn hardware_register_then_unlock_round_trips() {
    let auth = CtapAuthenticator::new();
    let vault_key = VaultKey::generate();

    // Two touches expected here (register + hmac-secret read-back).
    let encrypted =
        register_fido2(&auth, &vault_key, Some("Integration YubiKey".to_string())).unwrap();

    // One touch expected here.
    let recovered = unlock_fido2(&auth, &encrypted).unwrap();
    assert_eq!(recovered.expose(), vault_key.expose());
}

#[test]
#[ignore = "requires a physical YubiKey 5; run with --features fido2 -- --ignored"]
fn hardware_unlock_is_repeatable() {
    let auth = CtapAuthenticator::new();
    let vault_key = VaultKey::generate();

    let encrypted = register_fido2(&auth, &vault_key, None).unwrap();

    // Two independent assertions (one touch each) must both recover the key.
    let first = unlock_fido2(&auth, &encrypted).unwrap();
    let second = unlock_fido2(&auth, &encrypted).unwrap();
    assert_eq!(first.expose(), vault_key.expose());
    assert_eq!(second.expose(), vault_key.expose());
}
