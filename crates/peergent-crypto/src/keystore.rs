use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    identity::Identity,
    kdf::derive_key,
    secrets::IdentitySecretsV3,
};

const KEYSTORE_VERSION_V1: u8 = 1;
const KEYSTORE_VERSION_V2: u8 = 2;
const KEYSTORE_VERSION_V3: u8 = 3;
const KDF_NAME: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const DEFAULT_M_COST_KIB: u32 = 19 * 1024;
const DEFAULT_T_COST: u32 = 2;
const DEFAULT_P_COST: u32 = 1;
const MIN_M_COST_KIB: u32 = 8 * 1024;
const MAX_M_COST_KIB: u32 = 1024 * 1024;
const MAX_T_COST: u32 = 10;
const MAX_P_COST: u32 = 4;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeystoreFile {
    version: u8,
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
struct SecretPayloadV1 {
    ed25519_secret_hex: String,
    x25519_secret_hex: String,
}

#[derive(Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
struct SecretPayloadV2 {
    ed25519_secret_hex: String,
    x25519_secret_hex: String,
    ml_dsa_seed_hex: String,
    ml_kem_seed_hex: String,
}

fn aad_for(version: u8, m_cost_kib: u32, t_cost: u32, p_cost: u32) -> String {
    format!("peergent-keystore-v{version}|{KDF_NAME}|{m_cost_kib}|{t_cost}|{p_cost}")
}

fn parse_keystore(json: &str) -> Result<KeystoreFile, CryptoError> {
    serde_json::from_str(json)
        .map_err(|e| CryptoError::Keystore(format!("invalid keystore JSON: {e}")))
}

/// Return the keystore file version (1, 2, or 3) without decrypting or running
/// the KDF.
pub fn keystore_version(json: &str) -> Result<u8, CryptoError> {
    let file = parse_keystore(json)?;
    match file.version {
        KEYSTORE_VERSION_V1 | KEYSTORE_VERSION_V2 | KEYSTORE_VERSION_V3 => Ok(file.version),
        other => Err(CryptoError::Keystore(format!(
            "unsupported keystore version {other}"
        ))),
    }
}

/// Encrypt an identity into a JSON keystore document (version 3).
///
/// Uses Argon2id (19 MiB, t=2, p=1) and XChaCha20-Poly1305 with a random salt
/// and nonce. The resulting JSON contains no plaintext key material.
pub fn encrypt_keystore(identity: &Identity, passphrase: &str) -> Result<String, CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let payload = Zeroizing::new(IdentitySecretsV3::from_identity(identity));
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&*payload).map_err(|e| CryptoError::Serialization(e.to_string()))?,
    );

    let key = derive_key(
        passphrase,
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::Keystore(e.to_string()))?;
    let aad = aad_for(
        KEYSTORE_VERSION_V3,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    );
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::Keystore("encryption failed".to_string()))?;

    let file = KeystoreFile {
        version: KEYSTORE_VERSION_V3,
        kdf: KDF_NAME.to_string(),
        m_cost_kib: DEFAULT_M_COST_KIB,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
        salt: b64url_encode(salt),
        nonce: b64url_encode(nonce_bytes),
        ciphertext: b64url_encode(ciphertext),
    };
    serde_json::to_string(&file).map_err(|e| CryptoError::Serialization(e.to_string()))
}

/// Decrypt a keystore document produced by [`encrypt_keystore`] (v3) or a
/// legacy v1/v2 keystore. Legacy files are never rewritten here.
///
/// Wrong passphrases and tampered documents return [`CryptoError::DecryptionFailed`].
pub fn decrypt_keystore(json: &str, passphrase: &str) -> Result<Identity, CryptoError> {
    let file = parse_keystore(json)?;
    if file.version != KEYSTORE_VERSION_V1
        && file.version != KEYSTORE_VERSION_V2
        && file.version != KEYSTORE_VERSION_V3
    {
        return Err(CryptoError::Keystore(format!(
            "unsupported keystore version {}",
            file.version
        )));
    }
    if file.kdf != KDF_NAME {
        return Err(CryptoError::Keystore(format!(
            "unsupported kdf {}",
            file.kdf
        )));
    }
    if file.m_cost_kib < MIN_M_COST_KIB
        || file.m_cost_kib > MAX_M_COST_KIB
        || file.t_cost == 0
        || file.t_cost > MAX_T_COST
        || file.p_cost == 0
        || file.p_cost > MAX_P_COST
    {
        return Err(CryptoError::Keystore(
            "keystore KDF parameters outside accepted bounds".to_string(),
        ));
    }

    let salt = b64url_decode(&file.salt)
        .map_err(|_| CryptoError::Keystore("invalid keystore salt".to_string()))?;
    let nonce = b64url_decode(&file.nonce)
        .map_err(|_| CryptoError::Keystore("invalid keystore nonce".to_string()))?;
    let ciphertext = b64url_decode(&file.ciphertext)
        .map_err(|_| CryptoError::Keystore("invalid keystore ciphertext".to_string()))?;
    if salt.len() != SALT_LEN || nonce.len() != NONCE_LEN {
        return Err(CryptoError::Keystore(
            "invalid keystore salt/nonce length".to_string(),
        ));
    }

    let key = derive_key(passphrase, &salt, file.m_cost_kib, file.t_cost, file.p_cost)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::Keystore(e.to_string()))?;
    let aad = aad_for(file.version, file.m_cost_kib, file.t_cost, file.p_cost);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );

    match file.version {
        KEYSTORE_VERSION_V3 => {
            let payload: Zeroizing<IdentitySecretsV3> = Zeroizing::new(
                serde_json::from_slice(&plaintext).map_err(|_| CryptoError::DecryptionFailed)?,
            );
            payload
                .to_identity()
                .map_err(|_| CryptoError::DecryptionFailed)
        }
        KEYSTORE_VERSION_V2 => {
            let payload: Zeroizing<SecretPayloadV2> = Zeroizing::new(
                serde_json::from_slice(&plaintext).map_err(|_| CryptoError::DecryptionFailed)?,
            );
            let ed = Zeroizing::new(decode_secret_hex::<32>(&payload.ed25519_secret_hex)?);
            let x = Zeroizing::new(decode_secret_hex::<32>(&payload.x25519_secret_hex)?);
            let dsa = Zeroizing::new(decode_secret_hex::<32>(&payload.ml_dsa_seed_hex)?);
            let kem = Zeroizing::new(decode_secret_hex::<64>(&payload.ml_kem_seed_hex)?);
            Identity::from_secret_material(&ed, &x, &dsa, &kem)
        }
        KEYSTORE_VERSION_V1 => {
            let payload: Zeroizing<SecretPayloadV1> = Zeroizing::new(
                serde_json::from_slice(&plaintext).map_err(|_| CryptoError::DecryptionFailed)?,
            );
            let ed = Zeroizing::new(decode_secret_hex::<32>(&payload.ed25519_secret_hex)?);
            let x = Zeroizing::new(decode_secret_hex::<32>(&payload.x25519_secret_hex)?);
            Identity::from_legacy_secret_bytes(&ed, &x)
        }
        _ => unreachable!("keystore version checked above"),
    }
}

fn decode_secret_hex<const N: usize>(value: &str) -> Result<[u8; N], CryptoError> {
    let bytes = Zeroizing::new(hex::decode(value).map_err(|_| CryptoError::DecryptionFailed)?);
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)
}
