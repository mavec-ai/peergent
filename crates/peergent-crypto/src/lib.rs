#![forbid(unsafe_code)]
//! Cryptographic primitives for Peergent: identities, encrypted keystore,
//! signed invites, and SAS derivation.
//!
//! Uses audited RustCrypto / dalek primitives. No custom cryptographic
//! constructions are implemented here beyond standard domain separation.

pub mod encoding;
pub mod error;
pub mod identity;
pub mod invite;
pub mod keystore;
pub mod sas;

pub use encoding::{b64url_decode, b64url_encode};
pub use error::CryptoError;
pub use identity::{Identity, PublicIdentity, agent_id_for, verify_signature};
pub use invite::{
    DecodedInvite, INVITE_PREFIX, INVITE_VERSION, InvitePayload, create_invite, decode_invite,
    encode_invite, invite_secret_hash_hex,
};
pub use keystore::{decrypt_keystore, encrypt_keystore};
pub use sas::{Sas, WORDLIST, derive_sas};
