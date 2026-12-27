//! Postbox store-and-forward cryptographic primitives.
//!
//! Two independent constructions with strict domain separation:
//! - **Routing IDs** derive from static X25519 DH(local static secret, peer pinned
//!   static public key) + relationship id + generation + 24h epoch. They are opaque
//!   128-bit rotating mailbox identifiers; anyone with either static secret can derive
//!   them (metadata linkability residual documented in the threat model).
//! - **Message encryption** seals a plaintext to the recipient's pinned X25519 public
//!   key using a fresh ephemeral sender key (X25519) + XChaCha20Poly1305 with a fixed
//!   binary AAD that binds the ephemeral public key. Sender authenticity does NOT come
//!   from AEAD: anyone with the recipient public key and public context can create a
//!   valid ciphertext. It comes solely from the Ed25519-signed envelope inside the
//!   plaintext, verified by the recipient against the pinned peer key.
//!
//! All byte layouts are pinned (u32 big-endian length prefixes, big-endian integers,
//! raw decoded IDs in AAD) and tested with fixed vectors for M6 interop.
//!
//! Published vectors (used by `docs/PROTOCOL.md`):
//! - Routing secret = DH(static secret `[1u8; 32]`, public of `[2u8; 32]`);
//!   `postbox_routing_id(secret, "rel_0123456789abcdef", 7, 1234)` =
//!   `UisGVlnhj1r_zP2LP0f9Vg`.
//! - Message key with shared `[9u8; 32]`, context (`prg_alice`, `prg_bob`,
//!   `rel_0123456789abcdef`, generation 7), ephemeral public `[3u8; 32]`, recipient
//!   public `[4u8; 32]` =
//!   `a48846c8714ad671e28bbbf187831f2ca854f7e570efe6f833ec7de732113db1`.
//! - AAD with version 1, routing ID `[5u8; 16]`, deposit ID `[6u8; 16]`, expiry 42,
//!   ephemeral public `[3u8; 32]` =
//!   `7065657267656e742f706f7374626f782f6161642f763100010505050505050505050505050505050506060606060606060606060606060606000000000000002a0303030303030303030303030303030303030303030303030303030303030303`.
//! - Deterministic seal (test-only): ephemeral secret `[11u8; 32]`, nonce `[12u8; 24]`,
//!   recipient secret `[2u8; 32]`, context above, AAD fields (v1, routing `[5u8; 16]`,
//!   deposit `[6u8; 16]`, expiry 42), plaintext `b"hello postbox"` -> ciphertext
//!   `067f000836bd0aa500361e758f810c74fda87ac99e97564d220cd66a8f`.

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{encoding::b64url_encode, error::CryptoError};

const ROUTE_DOMAIN: &[u8] = b"peergent/postbox/route/v1\0";
const KEY_DOMAIN: &[u8] = b"peergent/postbox/key/v1\0";
const AAD_DOMAIN: &[u8] = b"peergent/postbox/aad/v1\0";

/// Context bound into every Postbox message key. The recipient always supplies
/// `sender_agent_id = stored.relationship.peer_agent_id`, `recipient_agent_id = local
/// agent id`, `relationship_id = stored.relationship.id`, and `generation =
/// stored.relationship.generation`.
#[derive(Debug, Clone, Copy)]
pub struct PostboxKeyContext<'a> {
    pub sender_agent_id: &'a str,
    pub recipient_agent_id: &'a str,
    pub relationship_id: &'a str,
    pub generation: u64,
}

/// Fixed AAD fields for one Postbox record. The ephemeral public key is generated
/// inside [`postbox_seal`] (or read from the record in [`postbox_open`]) and appended
/// to the AAD automatically, so callers cannot forget to bind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostboxAadFields {
    pub version: u8,
    pub routing_id: [u8; 16],
    pub deposit_id: [u8; 16],
    pub expires_at_ms: u64,
}

/// Sealed bytes produced by [`postbox_seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostboxSealedBytes {
    pub ephemeral_pub: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn push_len_prefixed(out: &mut Vec<u8>, value: &str) -> Result<(), CryptoError> {
    let len = u32::try_from(value.len())
        .map_err(|_| CryptoError::InvalidKey("postbox context field too long".to_string()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Static X25519 DH shared secret used for Postbox routing IDs.
pub fn postbox_routing_secret(
    local_x25519_secret: &[u8; 32],
    peer_x25519_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let secret = StaticSecret::from(*local_x25519_secret);
    let shared = secret.diffie_hellman(&PublicKey::from(*peer_x25519_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "postbox peer X25519 key is low-order".to_string(),
        ));
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

/// Derive a rotating 16-byte routing ID for one relationship/generation/epoch.
///
/// Exact bytes: `SHA-256("peergent/postbox/route/v1\0" || routing_secret[32] ||
/// lp(relationship_id) || generation_be[8] || epoch_be[8])[..16]`, base64url no pad.
pub fn postbox_routing_id(
    routing_secret: &[u8; 32],
    relationship_id: &str,
    generation: u64,
    epoch: u64,
) -> String {
    let mut input = Vec::with_capacity(ROUTE_DOMAIN.len() + 32 + 4 + relationship_id.len() + 16);
    input.extend_from_slice(ROUTE_DOMAIN);
    input.extend_from_slice(routing_secret);
    push_len_prefixed(&mut input, relationship_id)
        .expect("representation relationship ids are bounded");
    input.extend_from_slice(&generation.to_be_bytes());
    input.extend_from_slice(&epoch.to_be_bytes());
    let digest = Sha256::digest(&input);
    b64url_encode(&digest[..16])
}

/// Derive the 32-byte XChaCha20Poly1305 key for one sealed Postbox message.
///
/// Exact bytes: `SHA-256("peergent/postbox/key/v1\0" || ephemeral_shared[32] ||
/// lp(sender_agent_id) || lp(recipient_agent_id) || lp(relationship_id) ||
/// generation_be[8] || ephemeral_pub[32] || recipient_x25519_pub[32])`.
pub fn postbox_derive_message_key(
    ephemeral_shared: &[u8; 32],
    context: &PostboxKeyContext<'_>,
    ephemeral_pub: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut input = Vec::with_capacity(
        KEY_DOMAIN.len()
            + 32
            + 4
            + context.sender_agent_id.len()
            + 4
            + context.recipient_agent_id.len()
            + 4
            + context.relationship_id.len()
            + 8
            + 32
            + 32,
    );
    input.extend_from_slice(KEY_DOMAIN);
    input.extend_from_slice(ephemeral_shared);
    push_len_prefixed(&mut input, context.sender_agent_id)?;
    push_len_prefixed(&mut input, context.recipient_agent_id)?;
    push_len_prefixed(&mut input, context.relationship_id)?;
    input.extend_from_slice(&context.generation.to_be_bytes());
    input.extend_from_slice(ephemeral_pub);
    input.extend_from_slice(recipient_x25519_pub);
    let digest = Sha256::digest(&input);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest);
    Ok(key)
}

/// Build the exact Postbox AAD bytes:
/// `b"peergent/postbox/aad/v1\0" || version || routing_id_raw[16] ||
/// deposit_id_raw[16] || expires_at_ms_be[8] || ephemeral_pub[32]`.
pub fn postbox_aad_bytes(
    version: u8,
    routing_id_raw: &[u8; 16],
    deposit_id_raw: &[u8; 16],
    expires_at_ms: u64,
    ephemeral_pub: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_DOMAIN.len() + 1 + 16 + 16 + 8 + 32);
    out.extend_from_slice(AAD_DOMAIN);
    out.push(version);
    out.extend_from_slice(routing_id_raw);
    out.extend_from_slice(deposit_id_raw);
    out.extend_from_slice(&expires_at_ms.to_be_bytes());
    out.extend_from_slice(ephemeral_pub);
    out
}

fn seal_with_ephemeral(
    ephemeral_secret: &StaticSecret,
    nonce: &[u8; 24],
    recipient_x25519_pub: &[u8; 32],
    context: &PostboxKeyContext<'_>,
    fields: &PostboxAadFields,
    plaintext: &[u8],
) -> Result<PostboxSealedBytes, CryptoError> {
    let ephemeral_pub_bytes = PublicKey::from(ephemeral_secret).to_bytes();
    let shared = ephemeral_secret.diffie_hellman(&PublicKey::from(*recipient_x25519_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "postbox recipient X25519 key is low-order".to_string(),
        ));
    }
    let key = postbox_derive_message_key(
        shared.as_bytes(),
        context,
        &ephemeral_pub_bytes,
        recipient_x25519_pub,
    )?;
    let aad = postbox_aad_bytes(
        fields.version,
        &fields.routing_id,
        &fields.deposit_id,
        fields.expires_at_ms,
        &ephemeral_pub_bytes,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(PostboxSealedBytes {
        ephemeral_pub: ephemeral_pub_bytes,
        nonce: *nonce,
        ciphertext,
    })
}

/// Seal `plaintext` to the recipient's pinned X25519 public key with a fresh ephemeral
/// sender key and random 24-byte XChaCha20Poly1305 nonce. The AAD is derived from
/// `fields` and the generated ephemeral public key.
pub fn postbox_seal(
    recipient_x25519_pub: &[u8; 32],
    context: &PostboxKeyContext<'_>,
    fields: &PostboxAadFields,
    plaintext: &[u8],
) -> Result<PostboxSealedBytes, CryptoError> {
    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    seal_with_ephemeral(
        &ephemeral_secret,
        &nonce,
        recipient_x25519_pub,
        context,
        fields,
        plaintext,
    )
}

/// Open a sealed Postbox payload with the recipient's static X25519 secret. The AAD is
/// reconstructed from `fields` and `ephemeral_pub` exactly as in [`postbox_seal`].
pub fn postbox_open(
    recipient_x25519_secret: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    context: &PostboxKeyContext<'_>,
    fields: &PostboxAadFields,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let secret = StaticSecret::from(*recipient_x25519_secret);
    let shared = secret.diffie_hellman(&PublicKey::from(*ephemeral_pub));
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidKey(
            "postbox ephemeral X25519 key is low-order".to_string(),
        ));
    }
    let recipient_pub = PublicKey::from(&secret).to_bytes();
    let key =
        postbox_derive_message_key(shared.as_bytes(), context, ephemeral_pub, &recipient_pub)?;
    let aad = postbox_aad_bytes(
        fields.version,
        &fields.routing_id,
        &fields.deposit_id,
        fields.expires_at_ms,
        ephemeral_pub,
    );
    let cipher = XChaCha20Poly1305::new_from_slice(&*key)
        .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const POSTBOX_ROUTING_ID_VECTOR: &str = "UisGVlnhj1r_zP2LP0f9Vg";

    fn keypair(secret: [u8; 32]) -> (StaticSecret, [u8; 32]) {
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret).to_bytes();
        (secret, public)
    }

    fn fixed_context() -> PostboxKeyContext<'static> {
        PostboxKeyContext {
            sender_agent_id: "prg_alice",
            recipient_agent_id: "prg_bob",
            relationship_id: "rel_0123456789abcdef",
            generation: 7,
        }
    }

    fn fixed_fields() -> PostboxAadFields {
        PostboxAadFields {
            version: 1,
            routing_id: [5u8; 16],
            deposit_id: [6u8; 16],
            expires_at_ms: 42,
        }
    }

    #[test]
    fn routing_secret_is_symmetric_and_rejects_low_order_keys() {
        let (_, alice_pub) = keypair([1u8; 32]);
        let (_, bob_pub) = keypair([2u8; 32]);
        let a = postbox_routing_secret(&[1u8; 32], &bob_pub).unwrap();
        let b = postbox_routing_secret(&[2u8; 32], &alice_pub).unwrap();
        assert_eq!(*a, *b);
        // Low-order (all-zero) public key must be rejected.
        assert!(postbox_routing_secret(&[1u8; 32], &[0u8; 32]).is_err());
    }

    #[test]
    fn routing_id_pinned_vector_and_domain_separation() {
        let secret = postbox_routing_secret(&[1u8; 32], &keypair([2u8; 32]).1).unwrap();
        let id = postbox_routing_id(&secret, "rel_0123456789abcdef", 7, 1234);
        assert_eq!(id, POSTBOX_ROUTING_ID_VECTOR);
        assert_ne!(
            id,
            postbox_routing_id(&secret, "rel_0123456789abcdef", 7, 1235)
        );
        assert_ne!(
            id,
            postbox_routing_id(&secret, "rel_0123456789abcdef", 8, 1234)
        );
        assert_ne!(id, postbox_routing_id(&secret, "rel_other", 7, 1234));
    }

    #[test]
    fn message_key_and_aad_pinned_vectors() {
        let shared = [9u8; 32];
        let ephemeral_pub = [3u8; 32];
        let recipient_pub = [4u8; 32];
        let context = fixed_context();
        let key =
            postbox_derive_message_key(&shared, &context, &ephemeral_pub, &recipient_pub).unwrap();
        assert_eq!(
            hex::encode(*key),
            "a48846c8714ad671e28bbbf187831f2ca854f7e570efe6f833ec7de732113db1"
        );
        let aad = postbox_aad_bytes(1, &[5u8; 16], &[6u8; 16], 42, &ephemeral_pub);
        assert_eq!(
            hex::encode(&aad),
            "7065657267656e742f706f7374626f782f6161642f763100010505050505050505050505050505050506060606060606060606060606060606000000000000002a0303030303030303030303030303030303030303030303030303030303030303"
        );
    }

    #[test]
    fn seal_open_roundtrip_and_fixed_nonce_vector() {
        let (_, bob_pub) = keypair([2u8; 32]);
        let context = fixed_context();
        let fields = fixed_fields();
        // Test-only deterministic ephemeral/nonce to pin the ciphertext vector.
        let eph_secret = StaticSecret::from([11u8; 32]);
        let eph_pub = PublicKey::from(&eph_secret).to_bytes();
        let sealed = seal_with_ephemeral(
            &eph_secret,
            &[12u8; 24],
            &bob_pub,
            &context,
            &fields,
            b"hello postbox",
        )
        .unwrap();
        assert_eq!(sealed.ephemeral_pub, eph_pub);
        assert_eq!(
            hex::encode(&sealed.ciphertext),
            "067f000836bd0aa500361e758f810c74fda87ac99e97564d220cd66a8f"
        );
        let opened = postbox_open(
            &[2u8; 32],
            &sealed.ephemeral_pub,
            &context,
            &fields,
            &sealed.nonce,
            &sealed.ciphertext,
        )
        .unwrap();
        assert_eq!(&*opened, b"hello postbox");

        let sealed_random = postbox_seal(&bob_pub, &context, &fields, b"fresh nonce").unwrap();
        assert_ne!(sealed_random.nonce, sealed.nonce);
        assert!(
            postbox_open(
                &[2u8; 32],
                &sealed_random.ephemeral_pub,
                &context,
                &fields,
                &sealed_random.nonce,
                &sealed_random.ciphertext,
            )
            .is_ok()
        );
    }

    #[test]
    fn tamper_wrong_context_and_low_order_ephemeral_rejected() {
        let (_, bob_pub) = keypair([2u8; 32]);
        let context = fixed_context();
        let fields = fixed_fields();
        let sealed = postbox_seal(&bob_pub, &context, &fields, b"secret").unwrap();
        // Wrong recipient secret.
        assert!(
            postbox_open(
                &[9u8; 32],
                &sealed.ephemeral_pub,
                &context,
                &fields,
                &sealed.nonce,
                &sealed.ciphertext
            )
            .is_err()
        );
        // Wrong context fields.
        for wrong in [
            PostboxKeyContext {
                sender_agent_id: "prg_mallory",
                ..context
            },
            PostboxKeyContext {
                recipient_agent_id: "prg_carol",
                ..context
            },
            PostboxKeyContext {
                relationship_id: "rel_other",
                ..context
            },
            PostboxKeyContext {
                generation: 8,
                ..context
            },
        ] {
            assert!(
                postbox_open(
                    &[2u8; 32],
                    &sealed.ephemeral_pub,
                    &wrong,
                    &fields,
                    &sealed.nonce,
                    &sealed.ciphertext
                )
                .is_err()
            );
        }
        // Tampered AAD fields.
        for wrong in [
            PostboxAadFields {
                expires_at_ms: 43,
                ..fields
            },
            PostboxAadFields {
                routing_id: [9u8; 16],
                ..fields
            },
            PostboxAadFields {
                deposit_id: [9u8; 16],
                ..fields
            },
            PostboxAadFields {
                version: 2,
                ..fields
            },
        ] {
            assert!(
                postbox_open(
                    &[2u8; 32],
                    &sealed.ephemeral_pub,
                    &context,
                    &wrong,
                    &sealed.nonce,
                    &sealed.ciphertext
                )
                .is_err()
            );
        }
        // Tampered ciphertext, nonce, ephemeral pub.
        let mut tampered = sealed.ciphertext.clone();
        tampered[0] ^= 1;
        assert!(
            postbox_open(
                &[2u8; 32],
                &sealed.ephemeral_pub,
                &context,
                &fields,
                &sealed.nonce,
                &tampered
            )
            .is_err()
        );
        let mut nonce = sealed.nonce;
        nonce[0] ^= 1;
        assert!(
            postbox_open(
                &[2u8; 32],
                &sealed.ephemeral_pub,
                &context,
                &fields,
                &nonce,
                &sealed.ciphertext
            )
            .is_err()
        );
        let mut ephemeral = sealed.ephemeral_pub;
        ephemeral[0] ^= 1;
        assert!(
            postbox_open(
                &[2u8; 32],
                &ephemeral,
                &context,
                &fields,
                &sealed.nonce,
                &sealed.ciphertext
            )
            .is_err()
        );
        // Low-order ephemeral key.
        assert!(
            postbox_open(
                &[2u8; 32],
                &[0u8; 32],
                &context,
                &fields,
                &sealed.nonce,
                &sealed.ciphertext
            )
            .is_err()
        );
        // Low-order recipient public key rejected at seal.
        assert!(postbox_seal(&[0u8; 32], &context, &fields, b"secret").is_err());
    }
}
