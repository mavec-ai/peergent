use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    encoding::{b64url_decode, b64url_encode},
    error::CryptoError,
    identity::Identity,
    kdf::derive_key,
    recovery::RecoveryCode,
};

pub const BACKUP_FORMAT: &str = "peergent-backup";
pub const BACKUP_VERSION: u8 = 1;
pub const MAX_BACKUP_FILE_BYTES: usize = 64 * 1024;
pub const MAX_BACKUP_CIPHERTEXT_BYTES: usize = 32 * 1024;
const KDF_NAME: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const DEFAULT_M_COST_KIB: u32 = 65_536;
const DEFAULT_T_COST: u32 = 3;
const DEFAULT_P_COST: u32 = 1;
const MIN_M_COST_KIB: u32 = 19_456;
const MAX_M_COST_KIB: u32 = 262_144;
const MIN_T_COST: u32 = 2;
const MAX_T_COST: u32 = 6;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 2;
const MIN_PASSPHRASE_BYTES: usize = 12;
const MAX_PASSPHRASE_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupUnlockMode {
    Passphrase,
    RecoveryCode,
}

impl BackupUnlockMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::RecoveryCode => "recovery_code",
        }
    }

    fn parse(value: &str) -> Result<Self, CryptoError> {
        match value {
            "passphrase" => Ok(Self::Passphrase),
            "recovery_code" => Ok(Self::RecoveryCode),
            other => Err(CryptoError::InvalidBackup(format!(
                "unsupported backup unlock mode '{other}'"
            ))),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupFile {
    format: String,
    version: u8,
    unlock: String,
    kdf: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Validated backup header/ciphertext metadata (never contains secrets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupHeader {
    pub unlock: BackupUnlockMode,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Result of decrypting a valid backup.
pub struct RestoredBackup {
    pub identity: Identity,
    pub display_name: String,
    pub unlock_mode: BackupUnlockMode,
}

fn aad_for(unlock: BackupUnlockMode, m_cost_kib: u32, t_cost: u32, p_cost: u32) -> String {
    format!(
        "peergent-backup-v{BACKUP_VERSION}|{}|{KDF_NAME}|{m_cost_kib}|{t_cost}|{p_cost}",
        unlock.as_str()
    )
}

fn decode_canonical_b64(value: &str, field: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = b64url_decode(value)
        .map_err(|_| CryptoError::InvalidBackup(format!("{field} is not valid base64url")))?;
    if b64url_encode(&bytes) != value {
        return Err(CryptoError::InvalidBackup(format!(
            "{field} is not canonical base64url"
        )));
    }
    Ok(bytes)
}

/// Validate a backup file's strict header, format/version, KDF bounds, and
/// ciphertext caps without running the KDF or AEAD.
pub fn parse_backup_header(file_json: &str) -> Result<BackupHeader, CryptoError> {
    if file_json.len() > MAX_BACKUP_FILE_BYTES {
        return Err(CryptoError::InvalidBackup(format!(
            "backup file exceeds {MAX_BACKUP_FILE_BYTES} bytes"
        )));
    }
    let file: BackupFile = serde_json::from_str(file_json)
        .map_err(|e| CryptoError::InvalidBackup(format!("invalid backup JSON: {e}")))?;
    if file.format != BACKUP_FORMAT {
        return Err(CryptoError::InvalidBackup(format!(
            "unsupported backup format '{}'",
            file.format
        )));
    }
    if file.version != BACKUP_VERSION {
        return Err(CryptoError::InvalidBackup(format!(
            "unsupported backup version {}",
            file.version
        )));
    }
    let unlock = BackupUnlockMode::parse(&file.unlock)?;
    if file.kdf != KDF_NAME {
        return Err(CryptoError::InvalidBackup(format!(
            "unsupported backup kdf '{}'",
            file.kdf
        )));
    }
    if file.m_cost_kib < MIN_M_COST_KIB
        || file.m_cost_kib > MAX_M_COST_KIB
        || file.t_cost < MIN_T_COST
        || file.t_cost > MAX_T_COST
        || file.p_cost < MIN_P_COST
        || file.p_cost > MAX_P_COST
    {
        return Err(CryptoError::InvalidBackup(
            "backup KDF parameters outside accepted bounds".to_string(),
        ));
    }
    let salt_vec = decode_canonical_b64(&file.salt, "salt")?;
    let nonce_vec = decode_canonical_b64(&file.nonce, "nonce")?;
    let ciphertext = decode_canonical_b64(&file.ciphertext, "ciphertext")?;
    let salt: [u8; SALT_LEN] = salt_vec
        .try_into()
        .map_err(|_| CryptoError::InvalidBackup(format!("backup salt must be {SALT_LEN} bytes")))?;
    let nonce: [u8; NONCE_LEN] = nonce_vec.try_into().map_err(|_| {
        CryptoError::InvalidBackup(format!("backup nonce must be {NONCE_LEN} bytes"))
    })?;
    if ciphertext.is_empty() || ciphertext.len() > MAX_BACKUP_CIPHERTEXT_BYTES {
        return Err(CryptoError::InvalidBackup(format!(
            "backup ciphertext must be 1..={MAX_BACKUP_CIPHERTEXT_BYTES} bytes"
        )));
    }
    Ok(BackupHeader {
        unlock,
        m_cost_kib: file.m_cost_kib,
        t_cost: file.t_cost,
        p_cost: file.p_cost,
        salt,
        nonce,
        ciphertext,
    })
}

fn validate_backup_passphrase(passphrase: &str) -> Result<(), CryptoError> {
    let len = passphrase.len();
    if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&len) {
        return Err(CryptoError::InvalidBackup(format!(
            "backup passphrase must be {MIN_PASSPHRASE_BYTES}..={MAX_PASSPHRASE_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

fn encrypt_backup_inner(
    identity: &Identity,
    display_name: &str,
    mode: BackupUnlockMode,
    kdf_secret: &str,
) -> Result<String, CryptoError> {
    let bundle = identity.export_secret_bundle(display_name)?;
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(
        kdf_secret,
        &salt,
        DEFAULT_M_COST_KIB,
        DEFAULT_T_COST,
        DEFAULT_P_COST,
    )?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidBackup(e.to_string()))?;
    let aad = aad_for(mode, DEFAULT_M_COST_KIB, DEFAULT_T_COST, DEFAULT_P_COST);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: bundle.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::InvalidBackup("backup encryption failed".to_string()))?;
    let file = BackupFile {
        format: BACKUP_FORMAT.to_string(),
        version: BACKUP_VERSION,
        unlock: mode.as_str().to_string(),
        kdf: KDF_NAME.to_string(),
        m_cost_kib: DEFAULT_M_COST_KIB,
        t_cost: DEFAULT_T_COST,
        p_cost: DEFAULT_P_COST,
        salt: b64url_encode(salt),
        nonce: b64url_encode(nonce),
        ciphertext: b64url_encode(ciphertext),
    };
    let json =
        serde_json::to_string(&file).map_err(|e| CryptoError::InvalidBackup(e.to_string()))?;
    if json.len() > MAX_BACKUP_FILE_BYTES {
        return Err(CryptoError::InvalidBackup(format!(
            "backup file exceeds {MAX_BACKUP_FILE_BYTES} bytes"
        )));
    }
    Ok(json)
}

/// Encrypt the identity secret bundle into a passphrase-protected backup.
pub fn encrypt_backup_with_passphrase(
    identity: &Identity,
    display_name: &str,
    passphrase: &str,
) -> Result<String, CryptoError> {
    validate_backup_passphrase(passphrase)?;
    encrypt_backup_inner(
        identity,
        display_name,
        BackupUnlockMode::Passphrase,
        passphrase,
    )
}

/// Encrypt the identity secret bundle with a freshly generated recovery code.
pub fn encrypt_backup_with_recovery_code(
    identity: &Identity,
    display_name: &str,
) -> Result<(String, RecoveryCode), CryptoError> {
    let code = RecoveryCode::generate();
    let canonical = Zeroizing::new(code.to_words());
    let json = encrypt_backup_inner(
        identity,
        display_name,
        BackupUnlockMode::RecoveryCode,
        &canonical,
    )?;
    Ok((json, code))
}

/// Parse and decrypt a backup file using a passphrase or recovery code
/// matching the file's unlock mode.
pub fn decrypt_backup(file_json: &str, secret: &str) -> Result<RestoredBackup, CryptoError> {
    let header = parse_backup_header(file_json)?;
    let kdf_secret: Zeroizing<String> = match header.unlock {
        BackupUnlockMode::Passphrase => {
            validate_backup_passphrase(secret)?;
            Zeroizing::new(secret.to_string())
        }
        BackupUnlockMode::RecoveryCode => {
            let code = RecoveryCode::parse(secret)?;
            Zeroizing::new(code.to_words())
        }
    };
    let key = derive_key(
        &kdf_secret,
        &header.salt,
        header.m_cost_kib,
        header.t_cost,
        header.p_cost,
    )?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidBackup(e.to_string()))?;
    let aad = aad_for(
        header.unlock,
        header.m_cost_kib,
        header.t_cost,
        header.p_cost,
    );
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&header.nonce),
                Payload {
                    msg: &header.ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?,
    );
    let text = std::str::from_utf8(&plaintext).map_err(|_| {
        CryptoError::InvalidSecretBundle("backup plaintext is not UTF-8".to_string())
    })?;
    let (identity, display_name) = Identity::import_secret_bundle(text)
        .map_err(|e| CryptoError::InvalidSecretBundle(e.to_string()))?;
    Ok(RestoredBackup {
        identity,
        display_name,
        unlock_mode: header.unlock,
    })
}
