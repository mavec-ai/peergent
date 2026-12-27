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
pub mod postbox;
pub mod sas;

pub use encoding::{b64url_decode, b64url_encode};
pub use error::CryptoError;
pub use identity::{Identity, PublicIdentity, agent_id_for, verify_signature};
pub use invite::{
    DecodedInvite, INVITE_PREFIX, INVITE_VERSION, InvitePayload, create_invite, decode_invite,
    encode_invite, invite_secret_hash_hex,
};
pub use keystore::{decrypt_keystore, encrypt_keystore};
pub use postbox::{
    PostboxAadFields, PostboxKeyContext, PostboxSealedBytes, postbox_aad_bytes,
    postbox_derive_message_key, postbox_open, postbox_routing_id, postbox_routing_secret,
    postbox_seal,
};
pub use sas::{Sas, WORDLIST, derive_sas};
