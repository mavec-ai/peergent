//! Domain-separated transcript byte builders shared by signing and vectors.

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
