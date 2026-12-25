//! Cryptographic primitives for Vaultic
//!
//! This module provides all cryptographic operations used by Vaultic,
//! implementing industry-standard algorithms with secure defaults.
//!
//! # Security Design
//!
//! | Purpose | Algorithm | Key Size |
//! |---------|-----------|----------|
//! | Symmetric encryption | XChaCha20-Poly1305 | 256-bit |
//! | Key derivation | Argon2id | 256-bit output |
//! | Key exchange | X25519 | 256-bit |
//! | Signatures | Ed25519 | 256-bit |
//! | Key expansion | HKDF-SHA256 | Variable |
//!
//! # Key derivation and the master key
//!
//! In the **default password flow there is no random "data key"**: the vault
//! master key ([`MasterKey`]) is *derived deterministically from the password*
//! with Argon2id ([`KeyDeriver::derive_from_password`]); the same password and
//! recorded [`KdfParams`](crate::models::KdfParams) always reproduce the same
//! 256-bit key. (The optional v2 multi-method keyring and the FIDO2 path differ:
//! they use a *randomly generated* Vault Key
//! [`VaultKey::generate`](keys::VaultKey::generate) /
//! [`MasterKey::generate`] that is then *wrapped* per unlock method — see the
//! key-hierarchy section below.) Two subkeys are then HKDF-SHA256-expanded from it
//! ([`MasterKey::derive_keys`]) — an encryption key and an auth key — with
//! domain-separation labels (`vaultic-encryption-key-v1` /
//! `vaultic-auth-key-v1`). Entry data is encrypted with the encryption subkey.
//!
//! Argon2id runs with configurable parameters:
//! - Memory: 64 MiB (default) to 256 MiB (high security)
//! - Iterations: 3 (default) to 8 (high security)
//! - Parallelism: 4 threads
//!
//! # Symmetric encryption
//!
//! All ciphertext is produced by XChaCha20-Poly1305 (AEAD). [`Cipher`] generates
//! a fresh random 192-bit (24-byte) nonce per message and **prepends** it to the
//! ciphertext (`nonce ‖ ciphertext ‖ tag`); decryption splits the nonce back off.
//! The Poly1305 tag authenticates the message, so any tampering — of the nonce,
//! the body, or the tag — makes decryption fail rather than return garbage.
//!
//! # Multi-method unlock key hierarchy (v2)
//!
//! The [`keys`] module ([`VaultKey`](keys::VaultKey),
//! [`KeyEncryptionKey`](keys::KeyEncryptionKey),
//! [`VaultKeyring`](keys::VaultKeyring)) layers an optional key hierarchy on top
//! to support unlocking the *same* vault by several independent methods:
//!
//! ```text
//! ┌───────────────┐  ┌──────────────┐  ┌──────────────┐
//! │Master Password│  │ Recovery Key │  │ YubiKey/FIDO │
//! │  (Argon2id)   │  │  (BIP39 24w) │  │   (HMAC)     │
//! └──────┬────────┘  └──────┬───────┘  └──────┬───────┘
//!        │   each derives a KEK (Key Encryption Key)   │
//!        ▼                  ▼                  ▼
//! ┌─────────────────────────────────────────────────────────┐
//! │   each KEK WRAPS (encrypts) the one shared Vault Key      │
//! └─────────────────────────┬───────────────────────────────┘
//!                           ▼
//!                  ┌─────────────────┐
//!                  │   Vault Key     │  unwrapped by any enrolled method
//!                  └────────┬────────┘
//!                           ▼
//!                  ┌─────────────────┐
//!                  │  Entry Data     │
//!                  │ XChaCha20-Poly  │
//!                  └─────────────────┘
//! ```
//!
//! Here the Vault Key is generated once and then *wrapped* (encrypted) once per
//! enrolled unlock method, so password / recovery key / hardware token each
//! unwrap the identical Vault Key.
//!
//! # Password rotation
//!
//! Changing the master password is done by **export → import into a fresh
//! vault**: there is intentionally no in-place re-encryption of an existing
//! vault's entries under a new key.
//!
//! # Example
//!
//! ```
//! use vaultic::crypto::{Cipher, MasterKey, PasswordGenerator};
//!
//! // Generate a strong password
//! let password = PasswordGenerator::new(20).generate();
//!
//! // Encrypt data. (The all-zero key here is only an illustration of the
//! // Cipher API — real keys come from KeyDeriver::derive_from_password.)
//! let key = MasterKey::from_bytes([0u8; 32]);
//! let cipher = Cipher::new(key.as_bytes());
//! let encrypted = cipher.encrypt(b"secret data").unwrap();
//! let decrypted = cipher.decrypt(&encrypted).unwrap();
//! ```

// Key hierarchy modules (v2)
pub mod kek;
pub mod keys;
pub mod wrap;

use argon2::{password_hash::SaltString, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::models::KdfParams;

/// Cryptographic errors
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),

    #[error("Key derivation failed: {0}")]
    KeyDerivationFailed(String),

    #[error("Invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("Signature verification failed")]
    SignatureVerificationFailed,

    #[error("Invalid nonce length")]
    InvalidNonceLength,

    #[error("Key exchange failed: {0}")]
    KeyExchangeFailed(String),
}

pub type CryptoResult<T> = Result<T, CryptoError>;

/// Master key derived from password/FIDO2
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Generate a random master key (for FIDO2 flow)
    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self(key)
    }

    /// Derive encryption and authentication keys
    pub fn derive_keys(&self) -> DerivedKeys {
        let hk = Hkdf::<Sha256>::new(None, &self.0);

        let mut encryption_key = [0u8; 32];
        let mut auth_key = [0u8; 32];

        hk.expand(b"vaultic-encryption-key-v1", &mut encryption_key)
            .expect("HKDF expansion failed");
        hk.expand(b"vaultic-auth-key-v1", &mut auth_key)
            .expect("HKDF expansion failed");

        DerivedKeys {
            encryption_key,
            auth_key,
        }
    }
}

/// Keys derived from master key
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DerivedKeys {
    pub encryption_key: [u8; 32],
    pub auth_key: [u8; 32],
}

/// Main encryption/decryption engine
pub struct Cipher {
    cipher: XChaCha20Poly1305,
}

impl Cipher {
    /// Create a new cipher with the given key
    pub fn new(key: &[u8; 32]) -> Self {
        let cipher = XChaCha20Poly1305::new(key.into());
        Self { cipher }
    }

    /// Encrypt plaintext, returning nonce + ciphertext
    pub fn encrypt(&self, plaintext: &[u8]) -> CryptoResult<Vec<u8>> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = self
            .cipher
            .encrypt(&nonce, plaintext)
            .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

        // Prepend nonce to ciphertext
        let mut result = Vec::with_capacity(24 + ciphertext.len());
        result.extend_from_slice(&nonce);
        result.extend(ciphertext);
        Ok(result)
    }

    /// Decrypt ciphertext (expects nonce prepended)
    pub fn decrypt(&self, ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        if ciphertext.len() < 24 {
            return Err(CryptoError::InvalidNonceLength);
        }

        let (nonce_bytes, encrypted) = ciphertext.split_at(24);
        let nonce = XNonce::from_slice(nonce_bytes);

        self.cipher
            .decrypt(nonce, encrypted)
            .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
    }

    /// Encrypt with additional authenticated data
    pub fn encrypt_aad(&self, plaintext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        use chacha20poly1305::aead::Payload;

        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let payload = Payload {
            msg: plaintext,
            aad,
        };

        let ciphertext = self
            .cipher
            .encrypt(&nonce, payload)
            .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

        let mut result = Vec::with_capacity(24 + ciphertext.len());
        result.extend_from_slice(&nonce);
        result.extend(ciphertext);
        Ok(result)
    }

    /// Decrypt with additional authenticated data
    pub fn decrypt_aad(&self, ciphertext: &[u8], aad: &[u8]) -> CryptoResult<Vec<u8>> {
        use chacha20poly1305::aead::Payload;

        if ciphertext.len() < 24 {
            return Err(CryptoError::InvalidNonceLength);
        }

        let (nonce_bytes, encrypted) = ciphertext.split_at(24);
        let nonce = XNonce::from_slice(nonce_bytes);
        let payload = Payload {
            msg: encrypted,
            aad,
        };

        self.cipher
            .decrypt(nonce, payload)
            .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
    }
}

/// Key derivation using Argon2id
pub struct KeyDeriver;

impl KeyDeriver {
    /// Derive a master key from a password
    pub fn derive_from_password(password: &[u8], params: &KdfParams) -> CryptoResult<MasterKey> {
        let argon2_params = Params::new(
            params.memory_cost,
            params.time_cost,
            params.parallelism,
            Some(32),
        )
        .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;

        let argon2 = Argon2::new(argon2::Algorithm::Argon2id, Version::V0x13, argon2_params);

        let mut output = [0u8; 32];
        argon2
            .hash_password_into(password, &params.salt, &mut output)
            .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;

        Ok(MasterKey(output))
    }

    /// Generate new KDF parameters with random salt
    pub fn generate_params() -> KdfParams {
        let salt = SaltString::generate(&mut OsRng);
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_cost: 65536, // 64 MiB
            time_cost: 3,
            parallelism: 4,
            salt: salt.as_str().as_bytes().to_vec(),
        }
    }

    /// Higher security params for sensitive vaults
    pub fn generate_high_security_params() -> KdfParams {
        let salt = SaltString::generate(&mut OsRng);
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_cost: 262144, // 256 MiB
            time_cost: 4,
            parallelism: 8,
            salt: salt.as_str().as_bytes().to_vec(),
        }
    }

    /// Derive a master key the way pre-2.3 CLI vaults did.
    ///
    /// Before the CLI honored its own recorded KDF metadata, `vaultic init`
    /// and `vaultic unlock` derived the master key with `Argon2::default()`
    /// (19 MiB / t2 / p1) and *ignored* the cost parameters written to
    /// `kdf_params.json`. Those files therefore record parameters that were
    /// never actually applied. This reproduces that legacy derivation from the
    /// salt alone, so such vaults can still be opened; it is only ever used as
    /// a fallback after the honest [`derive_from_password`](Self::derive_from_password)
    /// derivation fails to unlock.
    pub fn derive_legacy_default(password: &[u8], salt: &[u8]) -> CryptoResult<MasterKey> {
        let mut output = [0u8; 32];
        Argon2::default()
            .hash_password_into(password, salt, &mut output)
            .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;
        Ok(MasterKey(output))
    }

    /// The KDF parameters `Argon2::default()` actually applies, paired with the
    /// given salt.
    ///
    /// Recording these makes a healed legacy vault's metadata *honest*: feeding
    /// them back through [`derive_from_password`](Self::derive_from_password)
    /// reproduces the exact key [`derive_legacy_default`](Self::derive_legacy_default)
    /// produced, so the correction is metadata-only and requires no
    /// re-encryption. (`hash_password_into` sizes its output from the 32-byte
    /// buffer, so `Params::default()`'s `output_len: None` and the explicit
    /// `Some(32)` used by `derive_from_password` yield identical bytes.)
    pub fn legacy_default_params(salt: Vec<u8>) -> KdfParams {
        let p = Params::default();
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_cost: p.m_cost(),
            time_cost: p.t_cost(),
            parallelism: p.p_cost(),
            salt,
        }
    }
}

/// Identity keypair for signing and key exchange
pub struct IdentityKeyPair {
    /// Ed25519 signing key
    signing_key: SigningKey,
    /// X25519 static secret for key exchange
    exchange_secret: StaticSecret,
}

impl IdentityKeyPair {
    /// Generate a new identity keypair
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let mut exchange_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut exchange_bytes);
        let exchange_secret = StaticSecret::from(exchange_bytes);

        Self {
            signing_key,
            exchange_secret,
        }
    }

    /// Get the signing public key
    pub fn signing_public_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Get the exchange public key
    pub fn exchange_public_key(&self) -> X25519PublicKey {
        X25519PublicKey::from(&self.exchange_secret)
    }

    /// Sign a message
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Perform key exchange with a recipient's public key
    pub fn key_exchange(&self, recipient_public: &X25519PublicKey) -> [u8; 32] {
        self.exchange_secret
            .diffie_hellman(recipient_public)
            .to_bytes()
    }

    /// Export keys for storage (encrypted with master key)
    pub fn export(&self, cipher: &Cipher) -> CryptoResult<Vec<u8>> {
        let mut data = Vec::with_capacity(64);
        data.extend_from_slice(self.signing_key.as_bytes());
        data.extend_from_slice(self.exchange_secret.as_bytes());
        cipher.encrypt(&data)
    }

    /// Import keys from encrypted storage
    pub fn import(encrypted: &[u8], cipher: &Cipher) -> CryptoResult<Self> {
        let data = cipher.decrypt(encrypted)?;
        if data.len() != 64 {
            return Err(CryptoError::InvalidKeyLength {
                expected: 64,
                actual: data.len(),
            });
        }

        let signing_bytes: [u8; 32] = data[..32].try_into().unwrap();
        let exchange_bytes: [u8; 32] = data[32..].try_into().unwrap();

        let signing_key = SigningKey::from_bytes(&signing_bytes);
        let exchange_secret = StaticSecret::from(exchange_bytes);

        Ok(Self {
            signing_key,
            exchange_secret,
        })
    }

    /// Compute fingerprint (truncated hash of public keys)
    pub fn fingerprint(&self) -> String {
        fingerprint_from_public_keys(
            self.signing_public_key().as_bytes(),
            self.exchange_public_key().as_bytes(),
        )
    }
}

/// Compute an identity fingerprint from raw public key bytes.
///
/// Single source of truth for the fingerprint format so that code which only
/// has the transported public keys (e.g. verifying a share's authenticity) can
/// recompute the exact same value as [`IdentityKeyPair::fingerprint`]:
/// `SHA256(signing_pubkey ‖ exchange_pubkey)`, first 16 bytes, formatted as
/// ":"-joined groups of 4 hex chars.
pub fn fingerprint_from_public_keys(signing_key: &[u8], exchange_key: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(signing_key);
    hasher.update(exchange_key);
    let hash = hasher.finalize();

    // Format as groups of 4 hex chars
    hash[..16]
        .chunks(4)
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(":")
}

/// Key exchange for sharing secrets
pub struct KeyExchange;

impl KeyExchange {
    /// Create a shared secret for encrypting data to share
    /// Returns (encrypted_key, symmetric_key)
    pub fn create_shared_secret(
        _sender_keypair: &IdentityKeyPair,
        recipient_public: &X25519PublicKey,
    ) -> ([u8; 32], Vec<u8>) {
        // Ephemeral key for perfect forward secrecy
        let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
        let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

        // DH with ephemeral
        let shared_secret = ephemeral_secret.diffie_hellman(recipient_public);

        // Derive actual encryption key
        let hk = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
        let mut symmetric_key = [0u8; 32];
        hk.expand(b"vaultic-shared-secret-v1", &mut symmetric_key)
            .expect("HKDF expansion failed");

        // Return ephemeral public key (to send) and symmetric key (for encryption)
        (symmetric_key, ephemeral_public.as_bytes().to_vec())
    }

    /// Recover shared secret from ephemeral public key
    pub fn recover_shared_secret(
        recipient_keypair: &IdentityKeyPair,
        ephemeral_public_bytes: &[u8],
    ) -> CryptoResult<[u8; 32]> {
        if ephemeral_public_bytes.len() != 32 {
            return Err(CryptoError::InvalidKeyLength {
                expected: 32,
                actual: ephemeral_public_bytes.len(),
            });
        }

        let ephemeral_public_array: [u8; 32] = ephemeral_public_bytes.try_into().unwrap();
        let ephemeral_public = X25519PublicKey::from(ephemeral_public_array);

        let shared_secret = recipient_keypair.key_exchange(&ephemeral_public);

        let hk = Hkdf::<Sha256>::new(None, &shared_secret);
        let mut symmetric_key = [0u8; 32];
        hk.expand(b"vaultic-shared-secret-v1", &mut symmetric_key)
            .expect("HKDF expansion failed");

        Ok(symmetric_key)
    }
}

/// Signature verification utilities
pub struct SignatureVerifier;

impl SignatureVerifier {
    pub fn verify(
        public_key: &VerifyingKey,
        message: &[u8],
        signature: &Signature,
    ) -> CryptoResult<()> {
        public_key
            .verify(message, signature)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }
}

/// Password strength analyzer
pub struct PasswordAnalyzer;

impl PasswordAnalyzer {
    /// Calculate password entropy in bits
    pub fn entropy(password: &str) -> f64 {
        let len = password.len() as f64;
        let mut charset_size = 0u32;

        let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
        let has_digit = password.chars().any(|c| c.is_ascii_digit());
        let has_special = password.chars().any(|c| !c.is_alphanumeric());

        if has_lower {
            charset_size += 26;
        }
        if has_upper {
            charset_size += 26;
        }
        if has_digit {
            charset_size += 10;
        }
        if has_special {
            charset_size += 32;
        }

        len * (charset_size as f64).log2()
    }

    /// Assess password strength
    pub fn strength(password: &str) -> crate::models::PasswordStrength {
        use crate::models::PasswordStrength;

        let entropy = Self::entropy(password);

        if entropy < 28.0 {
            PasswordStrength::VeryWeak
        } else if entropy < 36.0 {
            PasswordStrength::Weak
        } else if entropy < 60.0 {
            PasswordStrength::Fair
        } else if entropy < 80.0 {
            PasswordStrength::Strong
        } else {
            PasswordStrength::VeryStrong
        }
    }

    /// Check for common password patterns
    pub fn has_common_patterns(password: &str) -> bool {
        let lower = password.to_lowercase();

        // Common sequences
        let sequences = [
            "123456", "qwerty", "password", "abc123", "111111", "letmein",
        ];

        sequences.iter().any(|seq| lower.contains(seq))
    }
}

/// Secure password generator
pub struct PasswordGenerator {
    length: usize,
    use_uppercase: bool,
    use_lowercase: bool,
    use_digits: bool,
    use_symbols: bool,
    exclude_ambiguous: bool,
    custom_symbols: Option<String>,
}

impl Default for PasswordGenerator {
    fn default() -> Self {
        Self {
            length: 20,
            use_uppercase: true,
            use_lowercase: true,
            use_digits: true,
            use_symbols: true,
            exclude_ambiguous: true,
            custom_symbols: None,
        }
    }
}

impl PasswordGenerator {
    pub fn new(length: usize) -> Self {
        Self {
            length,
            ..Default::default()
        }
    }

    pub fn with_uppercase(mut self, use_it: bool) -> Self {
        self.use_uppercase = use_it;
        self
    }

    pub fn with_lowercase(mut self, use_it: bool) -> Self {
        self.use_lowercase = use_it;
        self
    }

    pub fn with_digits(mut self, use_it: bool) -> Self {
        self.use_digits = use_it;
        self
    }

    pub fn with_symbols(mut self, use_it: bool) -> Self {
        self.use_symbols = use_it;
        self
    }

    pub fn exclude_ambiguous(mut self, exclude: bool) -> Self {
        self.exclude_ambiguous = exclude;
        self
    }

    pub fn generate(&self) -> String {
        let mut charset = String::new();

        const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
        const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const DIGITS: &str = "0123456789";
        const SYMBOLS: &str = "!@#$%^&*()_+-=[]{}|;:,.<>?";
        const AMBIGUOUS: &str = "0O1lI";

        if self.use_lowercase {
            charset.push_str(LOWERCASE);
        }
        if self.use_uppercase {
            charset.push_str(UPPERCASE);
        }
        if self.use_digits {
            charset.push_str(DIGITS);
        }
        if self.use_symbols {
            if let Some(ref custom) = self.custom_symbols {
                charset.push_str(custom);
            } else {
                charset.push_str(SYMBOLS);
            }
        }

        if self.exclude_ambiguous {
            charset = charset
                .chars()
                .filter(|c| !AMBIGUOUS.contains(*c))
                .collect();
        }

        let charset: Vec<char> = charset.chars().collect();
        if charset.is_empty() {
            return String::new();
        }

        let mut password = String::with_capacity(self.length);
        let mut rng = OsRng;

        for _ in 0..self.length {
            let idx = uniform_index(&mut rng, charset.len());
            password.push(charset[idx]);
        }

        password
    }

    /// Generate a memorable passphrase from the EFF large wordlist
    /// (7776 words → ~12.9 bits of entropy per word).
    /// Pick `word_count` words, each drawn uniformly (rejection-sampled, no
    /// modulo bias) from the EFF large wordlist.
    ///
    /// Exposed alongside [`generate_passphrase`] so callers and tests can
    /// inspect the chosen words directly: the EFF list contains a few
    /// hyphenated words (e.g. `drop-down`, `t-shirt`), so a `-`-joined
    /// passphrase cannot be split back into exactly `word_count` words.
    pub fn generate_passphrase_words(word_count: usize) -> Vec<&'static str> {
        let words = eff_wordlist();
        let mut rng = OsRng;
        (0..word_count)
            .map(|_| words[uniform_index(&mut rng, words.len())])
            .collect()
    }

    pub fn generate_passphrase(word_count: usize) -> String {
        Self::generate_passphrase_words(word_count).join("-")
    }
}

/// The EFF large wordlist (7776 words). Embedded verbatim from EFF's published
/// file (`dice-number<TAB>word` per line) so it can be diffed against the
/// upstream source; we return just the words.
fn eff_wordlist() -> Vec<&'static str> {
    include_str!("eff_large_wordlist.txt")
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .collect()
}

/// Draw a uniformly distributed index in `0..n` from a CSPRNG using rejection
/// sampling. This removes the modulo bias of `next_u32() % n`, which slightly
/// over-weights the first `u32::MAX % n` residues. `n` must be non-zero and
/// fit in a `u32` (all call sites use small alphabets / wordlists).
fn uniform_index<R: RngCore>(rng: &mut R, n: usize) -> usize {
    debug_assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u32;
    // Accept only values in the largest multiple of `n` below 2^32 so every
    // residue class is represented equally often.
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = rng.next_u32();
        if v < zone {
            return (v % n) as usize;
        }
    }
}

// Hex encoding utility
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [0u8; 32];
        let cipher = Cipher::new(&key);
        let plaintext = b"Hello, Vaultic!";

        let encrypted = cipher.encrypt(plaintext).unwrap();
        let decrypted = cipher.decrypt(&encrypted).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_key_derivation() {
        let password = b"super_secret_password";
        let params = KeyDeriver::generate_params();

        let key1 = KeyDeriver::derive_from_password(password, &params).unwrap();
        let key2 = KeyDeriver::derive_from_password(password, &params).unwrap();

        assert_eq!(key1.as_bytes(), key2.as_bytes());
    }

    #[test]
    fn test_legacy_default_heal_reproduces_key() {
        // The self-heal in `VaultStorage::heal_legacy_kdf_params` rewrites
        // `kdf_params.json` with `legacy_default_params(salt)` and relies on
        // the honest `derive_from_password` path then reproducing the *exact*
        // key the legacy `Argon2::default()` path produced — otherwise healing
        // would silently brick the vault. Lock that invariant in.
        let password = b"correct horse battery staple";
        let salt = b"a-sixteen-byte!!".to_vec();

        let legacy = KeyDeriver::derive_legacy_default(password, &salt).unwrap();

        let healed_params = KeyDeriver::legacy_default_params(salt.clone());
        let via_honest = KeyDeriver::derive_from_password(password, &healed_params).unwrap();

        assert_eq!(
            legacy.as_bytes(),
            via_honest.as_bytes(),
            "healed params must reproduce the legacy key with no re-encryption"
        );

        // The recorded parameters must match what Argon2::default() applies.
        let d = Params::default();
        assert_eq!(healed_params.memory_cost, d.m_cost());
        assert_eq!(healed_params.time_cost, d.t_cost());
        assert_eq!(healed_params.parallelism, d.p_cost());
    }

    #[test]
    fn test_identity_keypair() {
        let keypair = IdentityKeyPair::generate();
        let message = b"Sign this message";

        let signature = keypair.sign(message);
        let public_key = keypair.signing_public_key();

        SignatureVerifier::verify(&public_key, message, &signature).unwrap();
    }

    #[test]
    fn test_password_generator() {
        let password = PasswordGenerator::new(24).generate();
        assert_eq!(password.len(), 24);

        let entropy = PasswordAnalyzer::entropy(&password);
        assert!(entropy > 60.0);
    }

    #[test]
    fn test_password_uses_only_selected_charset() {
        // A digits-only generator must never emit a non-digit, even over a
        // long run — guards against the rejection-sampling change regressing.
        let pw = PasswordGenerator::new(256)
            .with_lowercase(false)
            .with_uppercase(false)
            .with_digits(true)
            .with_symbols(false)
            .generate();
        assert_eq!(pw.len(), 256);
        assert!(pw.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_passphrase_uses_eff_wordlist() {
        let words = eff_wordlist();
        assert_eq!(words.len(), 7776, "EFF large wordlist must have 7776 words");
        let set: std::collections::HashSet<&str> = words.iter().copied().collect();

        // Inspect the chosen words directly rather than splitting the joined
        // string: the EFF list has a few hyphenated words (drop-down, t-shirt,
        // felt-tip, yo-yo), so `split('-')` would not round-trip to exactly 6
        // words and the old assertion flaked whenever one was drawn.
        let chosen = PasswordGenerator::generate_passphrase_words(6);
        assert_eq!(chosen.len(), 6);
        for w in &chosen {
            assert!(set.contains(w), "word `{w}` is not from the EFF wordlist");
        }

        // The joined passphrase is those words separated by '-', so it is
        // non-empty and only lowercase letters and hyphens.
        let phrase = PasswordGenerator::generate_passphrase(6);
        assert!(!phrase.is_empty());
        assert!(phrase.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
    }

    #[test]
    fn test_uniform_index_in_range() {
        let mut rng = OsRng;
        for _ in 0..2000 {
            assert!(uniform_index(&mut rng, 10) < 10);
            assert!(uniform_index(&mut rng, 94) < 94);
        }
        // n == 1 is a degenerate case that must always yield 0.
        assert_eq!(uniform_index(&mut rng, 1), 0);
    }

    #[test]
    fn test_key_exchange() {
        let alice = IdentityKeyPair::generate();
        let bob = IdentityKeyPair::generate();

        let (alice_key, ephemeral) =
            KeyExchange::create_shared_secret(&alice, &bob.exchange_public_key());
        let bob_key = KeyExchange::recover_shared_secret(&bob, &ephemeral).unwrap();

        assert_eq!(alice_key, bob_key);
    }

    #[test]
    fn test_fingerprint_from_public_keys_matches_keypair() {
        // The free function must reproduce IdentityKeyPair::fingerprint exactly
        // — this is what lets share verification recompute a sender's
        // fingerprint from only the transported public keys.
        let kp = IdentityKeyPair::generate();
        let recomputed = fingerprint_from_public_keys(
            kp.signing_public_key().as_bytes(),
            kp.exchange_public_key().as_bytes(),
        );
        assert_eq!(recomputed, kp.fingerprint());
    }

    // ========================================================================
    // AEAD integrity tests (TH2)
    //
    // The happy-path `test_encrypt_decrypt` above proves nothing about
    // authentication. These tests assert that XChaCha20-Poly1305 actually
    // rejects tampered nonce/ciphertext/tag, wrong keys, altered AAD and
    // truncated input. They use a REAL random key, never [0u8; 32], so
    // swapping the AEAD for any non-authenticating transform fails them.
    // ========================================================================

    /// Build a Cipher from a fresh random master key's encryption subkey.
    /// Never uses an all-zero key.
    fn random_cipher() -> Cipher {
        let derived = MasterKey::generate().derive_keys();
        Cipher::new(&derived.encryption_key)
    }

    #[test]
    fn test_decrypt_rejects_tampered_ciphertext_body() {
        let cipher = random_cipher();
        let plaintext = b"the quick brown fox jumps over the lazy dog";
        let ct = cipher.encrypt(plaintext).unwrap();

        // Sanity: the untampered ciphertext still roundtrips.
        assert_eq!(cipher.decrypt(&ct).unwrap().as_slice(), plaintext);

        // The body (incl. the trailing Poly1305 tag) starts at index 24,
        // past the prepended 24-byte nonce. Flip bits at several positions
        // and bit offsets; AEAD must reject every one.
        let body_positions = [24, 25, 24 + (ct.len() - 24) / 2, ct.len() - 1];
        for &pos in &body_positions {
            for bit in [0x01u8, 0x40, 0x80] {
                let mut tampered = ct.clone();
                tampered[pos] ^= bit;
                assert!(
                    matches!(
                        cipher.decrypt(&tampered),
                        Err(CryptoError::DecryptionFailed(_))
                    ),
                    "flipping bit {bit:#x} at body index {pos} must fail authentication"
                );
            }
        }
    }

    #[test]
    fn test_decrypt_rejects_tampered_nonce() {
        let cipher = random_cipher();
        let ct = cipher.encrypt(b"nonce tamper target").unwrap();

        // Every byte of the 24-byte prepended nonce is authenticated context;
        // flipping any of it must make decryption fail.
        for pos in 0..24 {
            let mut tampered = ct.clone();
            tampered[pos] ^= 0x01;
            assert!(
                matches!(
                    cipher.decrypt(&tampered),
                    Err(CryptoError::DecryptionFailed(_))
                ),
                "flipping nonce byte {pos} must fail"
            );
        }
    }

    #[test]
    fn test_decrypt_rejects_short_input() {
        let cipher = random_cipher();
        // Anything shorter than the 24-byte nonce can't even be parsed.
        for len in [0usize, 1, 10, 23] {
            let short = vec![0u8; len];
            assert!(matches!(
                cipher.decrypt(&short),
                Err(CryptoError::InvalidNonceLength)
            ));
        }
    }

    #[test]
    fn test_decrypt_rejects_dropped_tag_byte() {
        let cipher = random_cipher();
        let ct = cipher.encrypt(b"drop the last tag byte").unwrap();
        // Removing the final byte truncates the Poly1305 tag -> auth fails.
        let truncated = &ct[..ct.len() - 1];
        assert!(matches!(
            cipher.decrypt(truncated),
            Err(CryptoError::DecryptionFailed(_))
        ));
    }

    #[test]
    fn test_decrypt_rejects_wrong_key() {
        let cipher = random_cipher();
        let ct = cipher.encrypt(b"encrypted under one key").unwrap();

        // A different random key must never decrypt the ciphertext.
        let other = random_cipher();
        assert!(matches!(
            other.decrypt(&ct),
            Err(CryptoError::DecryptionFailed(_))
        ));
    }

    #[test]
    fn test_encrypt_aad_roundtrip_and_tamper() {
        let cipher = random_cipher();
        let plaintext = b"associated-data payload";
        let aad = b"entry-id:0123456789abcdef";
        let ct = cipher.encrypt_aad(plaintext, aad).unwrap();

        // Correct AAD roundtrips.
        assert_eq!(cipher.decrypt_aad(&ct, aad).unwrap().as_slice(), plaintext);

        // Altered AAD -> authentication failure (the AAD is bound to the tag).
        assert!(matches!(
            cipher.decrypt_aad(&ct, b"entry-id:ffffffffffffffff"),
            Err(CryptoError::DecryptionFailed(_))
        ));
        // Empty AAD when it was encrypted with AAD -> also a mismatch.
        assert!(matches!(
            cipher.decrypt_aad(&ct, b""),
            Err(CryptoError::DecryptionFailed(_))
        ));

        // Tampered body with correct AAD -> still fails.
        let mut body_tampered = ct.clone();
        body_tampered[24] ^= 0x01;
        assert!(matches!(
            cipher.decrypt_aad(&body_tampered, aad),
            Err(CryptoError::DecryptionFailed(_))
        ));

        // Tampered nonce with correct AAD -> fails.
        let mut nonce_tampered = ct.clone();
        nonce_tampered[0] ^= 0x01;
        assert!(matches!(
            cipher.decrypt_aad(&nonce_tampered, aad),
            Err(CryptoError::DecryptionFailed(_))
        ));

        // Short input -> parse failure before any auth check.
        assert!(matches!(
            cipher.decrypt_aad(&ct[..23], aad),
            Err(CryptoError::InvalidNonceLength)
        ));

        // Dropped tag byte -> auth failure.
        assert!(matches!(
            cipher.decrypt_aad(&ct[..ct.len() - 1], aad),
            Err(CryptoError::DecryptionFailed(_))
        ));

        // A different key can't decrypt even with the right AAD.
        let other = random_cipher();
        assert!(matches!(
            other.decrypt_aad(&ct, aad),
            Err(CryptoError::DecryptionFailed(_))
        ));
    }

    // ========================================================================
    // Key-type zeroization observation (TH2)
    //
    // MasterKey and DerivedKeys both #[derive(Zeroize, ZeroizeOnDrop)]. These
    // tests prove the derives actually fire: if either derive is removed, the
    // secret bytes survive `drop_in_place` and the assertion fails.
    //
    // Soundness: we place the value in a heap allocation we own, run its
    // destructor *in place*, then read the SAME still-allocated buffer before
    // deallocating it. The backing allocation outlives the drop, so this is
    // NOT a use-after-free — we only read memory we still own, and only free
    // it after inspecting. Both types are plain byte-array newtypes/structs
    // (no padding, no non-byte fields), so the whole size is observable bytes.
    // ========================================================================

    #[test]
    fn test_master_key_zeroized_on_drop() {
        use std::alloc::{alloc, dealloc, Layout};
        use std::ptr;

        unsafe {
            let layout = Layout::new::<MasterKey>();
            let p = alloc(layout) as *mut MasterKey;
            assert!(!p.is_null());

            let secret = [0xABu8; 32];
            ptr::write(p, MasterKey::from_bytes(secret));
            // Secret is present before drop.
            assert_eq!((*p).as_bytes(), &secret);

            // Run the destructor (ZeroizeOnDrop fires here).
            ptr::drop_in_place(p);

            // Read the raw bytes of the dropped-but-still-allocated value.
            let raw = std::slice::from_raw_parts(p as *const u8, std::mem::size_of::<MasterKey>());
            assert!(
                raw.iter().all(|&b| b == 0),
                "MasterKey secret bytes must be zeroized on drop (is ZeroizeOnDrop still derived?)"
            );

            dealloc(p as *mut u8, layout);
        }
    }

    #[test]
    fn test_derived_keys_zeroized_on_drop() {
        use std::alloc::{alloc, dealloc, Layout};
        use std::ptr;

        unsafe {
            let layout = Layout::new::<DerivedKeys>();
            let p = alloc(layout) as *mut DerivedKeys;
            assert!(!p.is_null());

            ptr::write(
                p,
                DerivedKeys {
                    encryption_key: [0xCDu8; 32],
                    auth_key: [0xEFu8; 32],
                },
            );
            assert_eq!((*p).encryption_key, [0xCDu8; 32]);
            assert_eq!((*p).auth_key, [0xEFu8; 32]);

            ptr::drop_in_place(p);

            let raw =
                std::slice::from_raw_parts(p as *const u8, std::mem::size_of::<DerivedKeys>());
            assert!(
                raw.iter().all(|&b| b == 0),
                "DerivedKeys subkeys must be zeroized on drop (is ZeroizeOnDrop still derived?)"
            );

            dealloc(p as *mut u8, layout);
        }
    }
}
