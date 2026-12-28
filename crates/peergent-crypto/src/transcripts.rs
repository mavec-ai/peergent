//! Domain-separated transcript byte builders shared by signing and vectors.

use crate::{error::CryptoError, identity::PublicIdentity};

/// Transcript signed by both identities for `InviteOpen` (`SignatureDomain::PairOpen`).
pub fn pair_open_signing_bytes(channel_binding: &[u8; 32], secret_hash_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"peergent/pair/open/v3\0");
    out.extend_from_slice(hex::encode(channel_binding).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(secret_hash_hex.as_bytes());
    out
}

/// Transcript signed by both identities for `PairingConfirm` (`SignatureDomain::PairConfirm`).
pub fn pair_confirm_signing_bytes(channel_binding: &[u8; 32], rel_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"peergent/pair/confirm/v3\0");
    out.extend_from_slice(hex::encode(channel_binding).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(rel_id.as_bytes());
    out
}

/// Transcript signed by the responder's `ChannelAuth`
/// (`SignatureDomain::ChannelAuth`).
pub fn channel_auth_responder_bytes(channel_binding: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(b"peergent/channel-auth/v3/responder\0");
    out.extend_from_slice(channel_binding);
    out
}

/// Signed rotation bytes shared by the root-signed `rotation_cert` and the
/// previous-generation operational `previous_cert` (`SignatureDomain::IdentityRotate`).
#[allow(clippy::too_many_arguments)]
pub fn identity_rotation_signing_bytes(
    agent_id: &str,
    generation: u32,
    root_ed25519_pub: &[u8; 32],
    root_x25519_pub: &[u8; 32],
    root_ml_dsa_pub: &[u8; 1952],
    ed25519_pub: &[u8; 32],
    x25519_pub: &[u8; 32],
    ml_dsa_pub: &[u8; 1952],
    ml_kem_pub: &[u8; 1184],
) -> Vec<u8> {
    let agent_bytes = agent_id.as_bytes();
    let len = u32::try_from(agent_bytes.len()).unwrap_or(u32::MAX);
    let mut out =
        Vec::with_capacity(31 + 4 + agent_bytes.len() + 4 + 32 + 32 + 1952 + 32 + 32 + 1952 + 1184);
    out.extend_from_slice(b"peergent/identity/rotate/v3\0");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(agent_bytes);
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(root_ed25519_pub);
    out.extend_from_slice(root_x25519_pub);
    out.extend_from_slice(root_ml_dsa_pub);
    out.extend_from_slice(ed25519_pub);
    out.extend_from_slice(x25519_pub);
    out.extend_from_slice(ml_dsa_pub);
    out.extend_from_slice(ml_kem_pub);
    out
}

/// Signed bytes for the existing device's `device_enroll_open` transcript.
pub fn device_enroll_open_signing_bytes(
    channel_binding: &[u8; 32],
    secret_hash_hex: &str,
    device_id: &str,
    device_name: &str,
    identity: &PublicIdentity,
) -> Result<Vec<u8>, CryptoError> {
    let identity_json =
        serde_json::to_vec(identity).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let mut out = Vec::with_capacity(128 + identity_json.len());
    out.extend_from_slice(b"peergent/device-enroll/v1/open\0");
    out.extend_from_slice(hex::encode(channel_binding).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(secret_hash_hex.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(device_id.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(device_name.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&identity_json);
    Ok(out)
}

/// Signed bytes for the joining device's `device_enroll_confirm` transcript.
pub fn device_enroll_confirm_signing_bytes(
    channel_binding: &[u8; 32],
    secret_hash_hex: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(b"peergent/device-enroll/v1/confirm\0");
    out.extend_from_slice(hex::encode(channel_binding).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(secret_hash_hex.as_bytes());
    out
}

/// Signed bytes for the joining device's `device_enroll_complete` transcript.
pub fn device_enroll_complete_signing_bytes(
    channel_binding: &[u8; 32],
    secret_hash_hex: &str,
    new_device_id: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"peergent/device-enroll/v1/complete\0");
    out.extend_from_slice(hex::encode(channel_binding).as_bytes());
    out.push(b'\n');
    out.extend_from_slice(secret_hash_hex.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(new_device_id.as_bytes());
    out
}
