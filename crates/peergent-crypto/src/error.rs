use thiserror::Error;

/// Errors produced by peergent-crypto.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("keystore error: {0}")]
    Keystore(String),
    #[error("invalid invite: {0}")]
    InvalidInvite(String),
    #[error("invalid enrollment: {0}")]
    InvalidEnrollment(String),
    #[error("invalid recovery code: {0}")]
    InvalidRecoveryCode(String),
    #[error("invalid backup: {0}")]
    InvalidBackup(String),
    #[error("invalid sealed secret: {0}")]
    InvalidSealed(String),
    #[error("invalid secret bundle: {0}")]
    InvalidSecretBundle(String),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("key derivation error: {0}")]
    Kdf(String),
    #[error("serialization error: {0}")]
    Serialization(String),
}
