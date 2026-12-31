//! Generic sealed secret envelope (Argon2id v0x13 + XChaCha20-Poly1305).
//!
//! Used by the Phase 3 connector vault. v1 pins exact KDF parameters and binds
//! the domain/AAD so a header tamper or cross-domain replay fails closed.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{encoding::b64url_decode, error::CryptoError, kdf::derive_key};

pub const SEALED_FORMAT: &str = "peergent-sealed";
pub const SEALED_VERSION: u8 = 1;
pub const SEALED_MAX_ENVELOPE_BYTES: usize = 128 * 1024;
pub const SEALED_MAX_DOMAIN_BYTES: usize = 128;
pub const MIN_SEALED_PASSPHRASE_BYTES: usize = 12;
pub const MAX_SEALED_PASSPHRASE_BYTES: usize = 1024;
const KDF_NAME: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const M_COST_KIB: u32 = 65_536;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedFile {
    format: String,
    version: u8,
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

fn validate_passphrase(passphrase: &str) -> Result<(), CryptoError> {
    let len = passphrase.len();
    if !(MIN_SEALED_PASSPHRASE_BYTES..=MAX_SEALED_PASSPHRASE_BYTES).contains(&len) {
        return Err(CryptoError::InvalidSealed(format!(
            "sealed passphrase must be {MIN_SEALED_PASSPHRASE_BYTES}..={MAX_SEALED_PASSPHRASE_BYTES} UTF-8 bytes"
        )));
    }
    if passphrase.chars().any(char::is_control) {
        return Err(CryptoError::InvalidSealed(
            "sealed passphrase must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), CryptoError> {
    if domain.is_empty()
        || domain.len() > SEALED_MAX_DOMAIN_BYTES
        || domain.chars().any(char::is_control)
    {
        return Err(CryptoError::InvalidSealed(
            "sealed domain must be 1..=128 printable bytes".to_string(),
        ));
    }
    Ok(())
}

fn aad_for(domain: &str) -> Vec<u8> {
    format!(
        "peergent-sealed\0v{SEALED_VERSION}\0{KDF_NAME}\0m{M_COST_KIB}\0t{T_COST}\0p{P_COST}\0{domain}"
    )
    .into_bytes()
}

/// Seal plaintext bytes into a versioned AEAD envelope JSON string.
pub fn seal_secret(
    passphrase: &str,
    domain: &str,
    plaintext: &[u8],
    max_plaintext: usize,
) -> Result<String, CryptoError> {
    validate_passphrase(passphrase)?;
    validate_domain(domain)?;
    if plaintext.is_empty() || plaintext.len() > max_plaintext {
        return Err(CryptoError::InvalidSealed(format!(
            "sealed plaintext must be 1..={max_plaintext} bytes"
        )));
    }
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(passphrase, &salt, M_COST_KIB, T_COST, P_COST)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidSealed(e.to_string()))?;
    let aad = aad_for(domain);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::InvalidSealed("sealed encryption failed".to_string()))?;
    let file = SealedFile {
        format: SEALED_FORMAT.to_string(),
        version: SEALED_VERSION,
        kdf: KDF_NAME.to_string(),
        m_cost_kib: M_COST_KIB,
        t_cost: T_COST,
        p_cost: P_COST,
        salt: crate::encoding::b64url_encode(salt),
        nonce: crate::encoding::b64url_encode(nonce),
        ciphertext: crate::encoding::b64url_encode(ciphertext),
    };
    let json =
        serde_json::to_string(&file).map_err(|e| CryptoError::InvalidSealed(e.to_string()))?;
    if json.len() > SEALED_MAX_ENVELOPE_BYTES {
        return Err(CryptoError::InvalidSealed(format!(
            "sealed envelope exceeds {SEALED_MAX_ENVELOPE_BYTES} bytes"
        )));
    }
    Ok(json)
}

struct ParsedSealed {
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// Pure pre-KDF envelope validation (format/version/KDF params/base64/bounds).
/// Used by `open_secret` and fuzz/seeded tests so malformed headers fail before
/// any expensive Argon2 work.
fn parse_sealed_envelope(
    envelope: &str,
    max_plaintext: usize,
) -> Result<ParsedSealed, CryptoError> {
    if envelope.is_empty() || envelope.len() > SEALED_MAX_ENVELOPE_BYTES {
        return Err(CryptoError::InvalidSealed(format!(
            "sealed envelope must be 1..={SEALED_MAX_ENVELOPE_BYTES} bytes"
        )));
    }
    let file: SealedFile = serde_json::from_str(envelope)
        .map_err(|e| CryptoError::InvalidSealed(format!("invalid sealed JSON: {e}")))?;
    if file.format != SEALED_FORMAT {
        return Err(CryptoError::InvalidSealed(
            "unsupported sealed format".to_string(),
        ));
    }
    if file.version != SEALED_VERSION {
        return Err(CryptoError::InvalidSealed(
            "unsupported sealed version".to_string(),
        ));
    }
    if file.kdf != KDF_NAME {
        return Err(CryptoError::InvalidSealed(
            "unsupported sealed kdf".to_string(),
        ));
    }
    if file.m_cost_kib != M_COST_KIB || file.t_cost != T_COST || file.p_cost != P_COST {
        return Err(CryptoError::InvalidSealed(
            "sealed KDF parameters are not the pinned v1 values".to_string(),
        ));
    }
    let salt_vec = b64url_decode(&file.salt)
        .map_err(|_| CryptoError::InvalidSealed("invalid sealed salt".to_string()))?;
    let nonce_vec = b64url_decode(&file.nonce)
        .map_err(|_| CryptoError::InvalidSealed("invalid sealed nonce".to_string()))?;
    let ciphertext = b64url_decode(&file.ciphertext)
        .map_err(|_| CryptoError::InvalidSealed("invalid sealed ciphertext".to_string()))?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidSealed("sealed salt must be 16 bytes".to_string()))?;
    let nonce: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidSealed("sealed nonce must be 24 bytes".to_string()))?;
    if ciphertext.is_empty() || ciphertext.len() > max_plaintext.saturating_add(16) {
        return Err(CryptoError::InvalidSealed(
            "sealed ciphertext size out of bounds".to_string(),
        ));
    }
    Ok(ParsedSealed {
        salt,
        nonce,
        ciphertext,
    })
}

/// Validate a sealed envelope's format/header/base64/ciphertext bounds without
/// running the KDF or decrypting. Pure, bounded, and suitable for fuzzing.
pub fn validate_sealed_envelope(envelope: &str, max_plaintext: usize) -> Result<(), CryptoError> {
    parse_sealed_envelope(envelope, max_plaintext).map(|_| ())
}

/// Open a sealed envelope; header/format errors are `InvalidSealed`, AEAD/auth
/// failures (wrong passphrase or tamper) are `DecryptionFailed`.
pub fn open_secret(
    passphrase: &str,
    domain: &str,
    envelope: &str,
    max_plaintext: usize,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    validate_passphrase(passphrase)?;
    validate_domain(domain)?;
    let parsed = parse_sealed_envelope(envelope, max_plaintext)?;
    let salt = parsed.salt;
    let nonce = parsed.nonce;
    let ciphertext = parsed.ciphertext;
    let key = derive_key(passphrase, &salt, M_COST_KIB, T_COST, P_COST)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidSealed(e.to_string()))?;
    let aad = aad_for(domain);
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    if plaintext.is_empty() || plaintext.len() > max_plaintext {
        return Err(CryptoError::InvalidSealed(
            "sealed plaintext size out of bounds".to_string(),
        ));
    }
    Ok(Zeroizing::new(plaintext))
}
