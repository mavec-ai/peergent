#![forbid(unsafe_code)]
//! Cryptographic primitives for Peergent: hybrid post-quantum identities
//! (Ed25519 + ML-DSA-65 signatures, X25519 + ML-KEM-768 key exchange),
//! encrypted keystore, signed invites, and SAS derivation.
//!
//! Uses RustCrypto / dalek primitives. No custom cryptographic constructions
//! are implemented here beyond standard domain separation and hybrid combiners.

pub mod backup;
pub mod encoding;
pub mod enrollment;
pub mod error;
pub mod identity;
pub mod invite;
mod kdf;
pub mod keystore;
pub mod postbox;
pub mod recovery;
pub mod sas;
pub mod sealed;
mod secrets;
pub mod transcripts;

pub use backup::{
    BACKUP_FORMAT, BACKUP_VERSION, BackupHeader, BackupUnlockMode, MAX_BACKUP_CIPHERTEXT_BYTES,
    MAX_BACKUP_FILE_BYTES, RestoredBackup, decrypt_backup, encrypt_backup_with_passphrase,
    encrypt_backup_with_recovery_code, parse_backup_header,
};
pub use encoding::{b64url_decode, b64url_encode};
pub use enrollment::{
    DEVICE_ENROLL_DIAL_TIMEOUT, DEVICE_ENROLL_PREFIX, DEVICE_ENROLL_SCHEME_PREFIX,
    DEVICE_ENROLL_TTL_MS, DEVICE_ENROLL_VERSION, DecodedDeviceEnrollment, DeviceEnrollmentPayload,
    MAX_DEVICE_ENROLL_CODE_BYTES, create_device_enrollment_code, decode_device_enrollment_code,
};
pub use error::CryptoError;
pub use identity::{
    ED25519_SIGNATURE_LEN, Identity, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
    ML_KEM_768_PUBLIC_KEY_LEN, PeerKeyState, PeerPublicKeys, PqKeyOrigin, PublicIdentity,
    RootPublicKeys, SignatureDomain, agent_id_for, classify_peer_pins, decode_root_public_keys,
    is_valid_agent_id, ml_dsa_fingerprint, verify_hybrid_signature,
};
pub use invite::{
    DecodedInvite, INVITE_PREFIX, INVITE_VERSION, InvitePayload, MAX_INVITE_CODE_BYTES,
    create_invite, decode_invite, encode_invite, invite_secret_hash_hex, secret_hash_hex,
};
pub use keystore::{decrypt_keystore, encrypt_keystore, keystore_version};
pub use postbox::{
    PostboxAadFields, PostboxKeyContext, PostboxSealedBytes, postbox_aad_bytes,
    postbox_derive_message_key, postbox_open, postbox_routing_id, postbox_routing_secret,
    postbox_seal,
};
pub use recovery::RecoveryCode;
pub use sas::{Sas, WORDLIST, derive_sas};
pub use sealed::{
    MAX_SEALED_PASSPHRASE_BYTES, MIN_SEALED_PASSPHRASE_BYTES, SEALED_FORMAT,
    SEALED_MAX_DOMAIN_BYTES, SEALED_MAX_ENVELOPE_BYTES, SEALED_VERSION, open_secret, seal_secret,
    validate_sealed_envelope,
};
pub use secrets::MAX_SECRET_BUNDLE_BYTES;
pub use transcripts::{
    channel_auth_responder_bytes, device_enroll_complete_signing_bytes,
    device_enroll_confirm_signing_bytes, device_enroll_open_signing_bytes,
    identity_rotation_signing_bytes, pair_confirm_signing_bytes, pair_open_signing_bytes,
};
