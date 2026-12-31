use argon2::{Algorithm, Argon2, Params, Version as Argon2Version};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use peergent_core::EndpointDescriptor;
use peergent_crypto::{
    CryptoError, INVITE_PREFIX, INVITE_VERSION, Identity, InvitePayload, MAX_INVITE_CODE_BYTES,
    PeerKeyState, PublicIdentity, SignatureDomain, WORDLIST, b64url_decode, b64url_encode,
    classify_peer_pins, create_invite, decode_invite, decrypt_keystore, derive_sas, encode_invite,
    encrypt_keystore, invite_secret_hash_hex, verify_hybrid_signature,
};

fn tcp(addr: &str) -> EndpointDescriptor {
    EndpointDescriptor::tcp(addr)
}

fn iroh_for(identity: &Identity, relay: Option<&str>, direct: Vec<&str>) -> EndpointDescriptor {
    EndpointDescriptor::iroh(
        b64url_encode(identity.ed25519_public()),
        relay.map(str::to_string),
        direct.into_iter().map(str::to_string).collect(),
    )
}

fn sign_and_verify(
    signer: &Identity,
    verifier: &Identity,
    domain: SignatureDomain,
    message: &[u8],
) {
    let sig = signer.sign(domain, message);
    verify_hybrid_signature(
        &verifier.ed25519_public(),
        &verifier.ml_dsa_public(),
        domain,
        message,
        &sig,
    )
    .unwrap();
    assert!(
        verify_hybrid_signature(
            &verifier.ed25519_public(),
            &verifier.ml_dsa_public(),
            domain,
            b"tampered",
            &sig,
        )
        .is_err()
    );
}

#[test]
fn identity_is_deterministic_and_hybrid_signatures_verify() {
    let alice = Identity::generate();
    assert!(alice.agent_id().starts_with("prg_"));
    assert_eq!(alice.agent_id().len(), 4 + 26);
    assert!(
        alice
            .agent_id()
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    );

    let cloned = Identity::from_secret_material(
        &alice.ed25519_secret_bytes(),
        &alice.x25519_secret_bytes(),
        &alice.ml_dsa_seed_bytes(),
        &alice.ml_kem_seed_bytes(),
    )
    .unwrap();
    assert_eq!(cloned.agent_id(), alice.agent_id());
    assert_eq!(cloned.ed25519_public(), alice.ed25519_public());
    assert_eq!(cloned.x25519_public(), alice.x25519_public());
    assert_eq!(cloned.ml_dsa_public(), alice.ml_dsa_public());
    assert_eq!(cloned.ml_kem_public(), alice.ml_kem_public());

    let legacy = Identity::from_legacy_secret_bytes(
        &alice.ed25519_secret_bytes(),
        &alice.x25519_secret_bytes(),
    )
    .unwrap();
    assert_eq!(legacy.agent_id(), alice.agent_id());
    assert_ne!(legacy.ml_dsa_public(), alice.ml_dsa_public());
    assert_ne!(legacy.ml_kem_public(), alice.ml_kem_public());

    let msg = b"hello peergent";
    for domain in SignatureDomain::ALL {
        sign_and_verify(&alice, &alice, domain, msg);
        let sig = alice.sign(domain, msg);
        assert_eq!(
            sig,
            alice.sign(domain, msg),
            "hybrid signatures deterministic"
        );
        assert_eq!(sig.ed25519.len(), 86);
        assert_eq!(sig.ml_dsa.len(), 4412);

        let bob = Identity::generate();
        assert!(
            verify_hybrid_signature(
                &bob.ed25519_public(),
                &bob.ml_dsa_public(),
                domain,
                msg,
                &sig
            )
            .is_err()
        );

        // Mutating either half must fail verification (both required).
        let mut bad_ed = sig.clone();
        bad_ed.ed25519 = b64url_encode([0u8; 64]);
        assert!(
            verify_hybrid_signature(
                &alice.ed25519_public(),
                &alice.ml_dsa_public(),
                domain,
                msg,
                &bad_ed
            )
            .is_err()
        );

        let mut bad_ml = sig.clone();
        let mut bytes = b64url_decode(&bad_ml.ml_dsa).unwrap();
        bytes[0] ^= 0x01;
        bad_ml.ml_dsa = b64url_encode(bytes);
        assert!(
            verify_hybrid_signature(
                &alice.ed25519_public(),
                &alice.ml_dsa_public(),
                domain,
                msg,
                &bad_ml
            )
            .is_err()
        );

        // Swapping the two signature fields fails.
        let mut swapped = sig.clone();
        swapped.ed25519 = sig.ml_dsa.clone();
        swapped.ml_dsa = sig.ed25519.clone();
        assert!(
            verify_hybrid_signature(
                &alice.ed25519_public(),
                &alice.ml_dsa_public(),
                domain,
                msg,
                &swapped
            )
            .is_err()
        );
    }

    // Cross-purpose replay fails even for identical message bytes.
    let invite_sig = alice.sign(SignatureDomain::Invite, msg);
    assert!(
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Envelope,
            msg,
            &invite_sig
        )
        .is_err()
    );

    // Missing/non-canonical/wrong-length encodings fail.
    let sig = alice.sign(SignatureDomain::Invite, msg);
    let mut empty = sig.clone();
    empty.ed25519.clear();
    assert!(
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Invite,
            msg,
            &empty
        )
        .is_err()
    );
    let mut padded = sig.clone();
    padded.ed25519.push('=');
    assert!(
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Invite,
            msg,
            &padded
        )
        .is_err()
    );

    let pub_a = alice.public_identity("Alice", vec![tcp("127.0.0.1:7777")]);
    assert_eq!(pub_a.agent_id, alice.agent_id());
    pub_a.validate().unwrap();

    let mut bad_pub = pub_a.clone();
    bad_pub.display_name = "Mallory".to_string();
    bad_pub.agent_id = bob_agent_id();
    assert!(bad_pub.validate().is_err());
}

fn bob_agent_id() -> String {
    Identity::generate().agent_id().to_string()
}

#[test]
fn public_identity_rejects_malformed_and_invalid_keys() {
    let alice = Identity::generate();
    let pub_a = alice.public_identity("Alice", vec![]);
    pub_a.validate().unwrap();

    let mut bad = pub_a.clone();
    bad.ed25519_pub = "!!!".to_string();
    assert!(bad.validate().is_err());

    bad = pub_a.clone();
    bad.x25519_pub = b64url_encode([1u8; 3]);
    assert!(bad.validate().is_err());

    bad = pub_a.clone();
    bad.ml_dsa_pub = b64url_encode([1u8; 10]);
    assert!(bad.validate().is_err());

    bad = pub_a.clone();
    bad.ml_kem_pub = b64url_encode([1u8; 10]);
    assert!(bad.validate().is_err());

    // Non-canonical base64url (padding) is rejected.
    bad = pub_a.clone();
    bad.ed25519_pub.push('=');
    assert!(bad.validate().is_err());

    // Invalid Ed25519 point (not on curve / non-decompressible bytes).
    let mut ed_bytes = [0u8; 32];
    ed_bytes[0] = 0x02; // y=2 is not a valid compressed Edwards point
    let x_pub = alice.x25519_public();
    bad = pub_a.clone();
    bad.ed25519_pub = b64url_encode(ed_bytes);
    bad.agent_id = peergent_crypto::agent_id_for(&ed_bytes, &x_pub);
    assert!(bad.validate().is_err());
    assert!(bad.ed25519_pub_bytes().is_err());

    // All-zero / low-order X25519 public key is rejected.
    bad = pub_a.clone();
    bad.x25519_pub = b64url_encode([0u8; 32]);
    bad.agent_id = peergent_crypto::agent_id_for(&alice.ed25519_public(), &[0u8; 32]);
    assert!(bad.validate().is_err());
    assert!(bad.x25519_pub_bytes().is_err());

    // Invalid ML-KEM encapsulation key (modulus check fails for 0xff..).
    bad = pub_a.clone();
    bad.ml_kem_pub = b64url_encode([0xffu8; 1184]);
    assert!(bad.validate().is_err());

    // Missing PQ field / unknown field in JSON.
    let mut value: serde_json::Value = serde_json::to_value(&pub_a).unwrap();
    value.as_object_mut().unwrap().remove("ml_dsa_pub");
    assert!(serde_json::from_value::<PublicIdentity>(value).is_err());
    let mut value: serde_json::Value = serde_json::to_value(&pub_a).unwrap();
    value["extra"] = serde_json::json!(true);
    assert!(serde_json::from_value::<PublicIdentity>(value).is_err());
}

#[test]
fn peer_pin_classification_is_tri_state() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let ed = b64url_encode(alice.ed25519_public());
    let x = b64url_encode(alice.x25519_public());
    let dsa = b64url_encode(alice.ml_dsa_public());
    let kem = b64url_encode(alice.ml_kem_public());

    let state = classify_peer_pins(&ed, &x, &dsa, &kem);
    match state {
        PeerKeyState::Complete(keys) => {
            assert_eq!(keys.ed25519, alice.ed25519_public());
            assert_eq!(keys.x25519, alice.x25519_public());
            assert_eq!(keys.ml_dsa.as_ref(), &alice.ml_dsa_public());
            assert_eq!(keys.ml_kem.as_ref(), &alice.ml_kem_public());
        }
        other => panic!("expected complete, got {other:?}"),
    }
    assert_eq!(classify_peer_pins(&ed, &x, "", ""), PeerKeyState::LegacyV2);
    assert!(matches!(
        classify_peer_pins(&ed, &x, &dsa, ""),
        PeerKeyState::Corrupt(_)
    ));
    assert!(matches!(
        classify_peer_pins(&ed, &x, "", &kem),
        PeerKeyState::Corrupt(_)
    ));
    assert!(matches!(
        classify_peer_pins(&ed, &x, &dsa, "!!!"),
        PeerKeyState::Corrupt(_)
    ));
    assert!(matches!(
        classify_peer_pins(&ed, &x, &b64url_encode(bob.ml_dsa_public()), "not-base64"),
        PeerKeyState::Corrupt(_)
    ));
    assert!(matches!(
        classify_peer_pins("!!!", &x, "", ""),
        PeerKeyState::Corrupt(_)
    ));
    assert!(matches!(
        classify_peer_pins(&ed, &b64url_encode([0u8; 32]), "", ""),
        PeerKeyState::Corrupt(_)
    ));
}

#[test]
fn keystore_v3_roundtrip_and_wrong_passphrase() {
    let alice = Identity::generate();
    let json = encrypt_keystore(&alice, "correct horse battery staple").unwrap();
    assert!(!json.contains("correct horse"));
    assert!(!json.contains(&hex::encode(*alice.ed25519_secret_bytes())));
    assert!(!json.contains(&hex::encode(*alice.ml_kem_seed_bytes())));
    let file: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(file["version"], 3);
    assert!(file["ciphertext"].as_str().unwrap().len() > 200);

    let restored = decrypt_keystore(&json, "correct horse battery staple").unwrap();
    assert_eq!(restored.agent_id(), alice.agent_id());
    assert_eq!(restored.ed25519_public(), alice.ed25519_public());
    assert_eq!(restored.x25519_public(), alice.x25519_public());
    assert_eq!(restored.ml_dsa_public(), alice.ml_dsa_public());
    assert_eq!(restored.ml_kem_public(), alice.ml_kem_public());
    let sig = restored.sign(SignatureDomain::Envelope, b"roundtrip");
    verify_hybrid_signature(
        &alice.ed25519_public(),
        &alice.ml_dsa_public(),
        SignatureDomain::Envelope,
        b"roundtrip",
        &sig,
    )
    .unwrap();

    let err = decrypt_keystore(&json, "wrong passphrase").unwrap_err();
    assert!(matches!(err, CryptoError::DecryptionFailed));
    assert!(decrypt_keystore("not json", "x").is_err());
}

#[test]
fn keystore_rejects_tampered_ciphertext_and_header() {
    let alice = Identity::generate();
    let json = encrypt_keystore(&alice, "passphrase-123").unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();

    let ciphertext = value["ciphertext"].as_str().unwrap().to_string();
    let mut bytes = b64url_decode(&ciphertext).unwrap();
    bytes[0] ^= 0x01;
    let original_ct = value["ciphertext"].as_str().unwrap().to_string();
    value["ciphertext"] = serde_json::Value::String(b64url_encode(&bytes));
    assert!(matches!(
        decrypt_keystore(&value.to_string(), "passphrase-123"),
        Err(CryptoError::DecryptionFailed)
    ));

    // Version/AAD confusion fails: v2 ciphertext presented as v1 or unknown version.
    value["ciphertext"] = serde_json::Value::String(original_ct);
    value["version"] = serde_json::json!(1);
    assert!(matches!(
        decrypt_keystore(&value.to_string(), "passphrase-123"),
        Err(CryptoError::DecryptionFailed)
    ));
    value["version"] = serde_json::json!(2);
    assert!(decrypt_keystore(&value.to_string(), "passphrase-123").is_err());

    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let t_cost = value["t_cost"].as_u64().unwrap();
    value["t_cost"] = serde_json::Value::from(t_cost + 1);
    assert!(decrypt_keystore(&value.to_string(), "passphrase-123").is_err());

    let mut value2: serde_json::Value = serde_json::from_str(&json).unwrap();
    value2["unknown_field"] = serde_json::Value::Bool(true);
    assert!(decrypt_keystore(&value2.to_string(), "passphrase-123").is_err());
}

fn legacy_v1_keystore(ed_seed: &[u8; 32], x_secret: &[u8; 32], passphrase: &str) -> String {
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 24];
    let m_cost = 8192u32;
    let t_cost = 1u32;
    let p_cost = 1u32;
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
    let payload = serde_json::json!({
        "ed25519_secret_hex": hex::encode(ed_seed),
        "x25519_secret_hex": hex::encode(x_secret),
    });
    let plaintext = serde_json::to_vec(&payload).unwrap();
    let aad = format!("peergent-keystore-v1|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    serde_json::to_string(&serde_json::json!({
        "version": 1,
        "kdf": "argon2id",
        "m_cost_kib": m_cost,
        "t_cost": t_cost,
        "p_cost": p_cost,
        "salt": b64url_encode(salt),
        "nonce": b64url_encode(nonce),
        "ciphertext": b64url_encode(ciphertext),
    }))
    .unwrap()
}

#[test]
fn keystore_v1_reads_with_migration_only_pq_seed_derivation() {
    let ed = [0x31u8; 32];
    let x = [0x32u8; 32];
    let json = legacy_v1_keystore(&ed, &x, "legacy-pass");
    let expected = Identity::from_legacy_secret_bytes(&ed, &x).unwrap();
    let restored = decrypt_keystore(&json, "legacy-pass").unwrap();
    assert_eq!(restored.agent_id(), expected.agent_id());
    assert_eq!(restored.ed25519_public(), expected.ed25519_public());
    assert_eq!(restored.x25519_public(), expected.x25519_public());
    assert_eq!(restored.ml_dsa_public(), expected.ml_dsa_public());
    assert_eq!(restored.ml_kem_public(), expected.ml_kem_public());

    // A fresh explicit four-seed identity with the same classical keys has
    // independent PQ keys (proves legacy derivation is NOT used by default).
    let independent =
        Identity::from_secret_material(&ed, &x, &[0x41u8; 32], &[0x42u8; 64]).unwrap();
    assert_eq!(independent.agent_id(), expected.agent_id());
    assert_ne!(independent.ml_dsa_public(), expected.ml_dsa_public());
    assert_ne!(independent.ml_kem_public(), expected.ml_kem_public());

    assert!(matches!(
        decrypt_keystore(&json, "wrong"),
        Err(CryptoError::DecryptionFailed)
    ));
    // v1 payload presented with v2 version fails AAD/payload checks.
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    value["version"] = serde_json::json!(2);
    assert!(decrypt_keystore(&value.to_string(), "legacy-pass").is_err());
}

#[test]
fn generated_identities_have_independent_random_pq_keys() {
    let a = Identity::generate();
    let b = Identity::generate();
    assert_ne!(a.agent_id(), b.agent_id());
    assert_ne!(a.ml_dsa_public(), b.ml_dsa_public());
    assert_ne!(a.ml_kem_public(), b.ml_kem_public());
    assert_ne!(
        a.ml_dsa_seed_bytes().as_slice(),
        a.ed25519_secret_bytes().as_slice()
    );
    // Fresh identities must not use the deterministic v1 migration KDF for
    // their PQ keys: the legacy-derived identity shares agent_id but has
    // different PQ seeds/public keys.
    let legacy =
        Identity::from_legacy_secret_bytes(&a.ed25519_secret_bytes(), &a.x25519_secret_bytes())
            .unwrap();
    assert_eq!(legacy.agent_id(), a.agent_id());
    assert_ne!(
        a.ml_dsa_seed_bytes().as_slice(),
        legacy.ml_dsa_seed_bytes().as_slice()
    );
    assert_ne!(
        a.ml_kem_seed_bytes().as_slice(),
        legacy.ml_kem_seed_bytes().as_slice()
    );
    assert_ne!(a.ml_dsa_public(), legacy.ml_dsa_public());
    assert_ne!(a.ml_kem_public(), legacy.ml_kem_public());
}

#[test]
fn b64url_helpers_roundtrip_and_reject_garbage() {
    let data = [0u8, 1, 2, 250, 251, 252, 253, 254, 255];
    let enc = b64url_encode(data);
    assert!(!enc.contains('='));
    assert!(!enc.contains('+'));
    assert!(!enc.contains('/'));
    assert_eq!(b64url_decode(&enc).unwrap(), data);
    assert!(b64url_decode("***").is_err());
}

#[test]
fn invite_roundtrip_and_verification() {
    let alice = Identity::generate();
    let now = 1_000_000u64;
    let ttl = 7 * 24 * 3600 * 1000u64;
    let endpoints = vec![
        tcp("127.0.0.1:7777"),
        iroh_for(
            &alice,
            Some("https://relay.example.com"),
            vec!["192.0.2.5:4433"],
        ),
    ];
    let (code, secret_hash) =
        create_invite(&alice, "Alice", &endpoints, "rel-1", ttl, now, false).unwrap();
    assert!(code.starts_with("prg3."));
    assert_eq!(INVITE_PREFIX, "prg3");
    assert_eq!(INVITE_VERSION, 3);
    assert_eq!(secret_hash.len(), 64);
    assert!(
        code.len() > 11_000 && code.len() <= MAX_INVITE_CODE_BYTES,
        "unexpected v3 invite code length {}",
        code.len()
    );

    let decoded = decode_invite(&code).unwrap();
    assert_eq!(decoded.payload.rel_id, "rel-1");
    assert_eq!(decoded.payload.inviter.agent_id, alice.agent_id());
    assert_eq!(decoded.payload.inviter.display_name, "Alice");
    assert_eq!(decoded.payload.v, INVITE_VERSION);
    assert_eq!(decoded.payload.v, 3);
    assert_eq!(decoded.payload.endpoints, endpoints);
    assert_eq!(decoded.payload.inviter.endpoints, endpoints);
    assert_eq!(decoded.payload.expires_at_ms, now + ttl);
    assert!(!decoded.payload.space_only);
    decoded.payload.verify().unwrap();
    assert!(!decoded.payload.is_expired(now + ttl - 1));
    assert!(decoded.payload.is_expired(now + ttl));
    assert_eq!(invite_secret_hash_hex(&decoded.secret), secret_hash);

    let full_url = format!("peergent://pair#{code}");
    let decoded_url = decode_invite(&full_url).unwrap();
    assert_eq!(decoded_url.payload.rel_id, "rel-1");
    assert_eq!(decoded_url.secret, decoded.secret);
}

#[test]
fn tampered_invite_is_rejected() {
    let alice = Identity::generate();
    let endpoints = vec![tcp("127.0.0.1:7777")];
    let (code, _) = create_invite(&alice, "Alice", &endpoints, "rel-1", 10_000, 1, false).unwrap();
    let parts: Vec<&str> = code.split('.').collect();
    assert_eq!(parts.len(), 3);

    let mut payload_json: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();
    payload_json["endpoints"][0]["addr"] = serde_json::Value::String("10.0.0.9:1".to_string());
    let tampered_payload = b64url_encode(serde_json::to_vec(&payload_json).unwrap());
    let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    let err = decode_invite(&tampered).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));

    // Mutating either hybrid signature half fails verification.
    let mut sig_json: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();
    let mut ml = b64url_decode(sig_json["sig"]["ml_dsa"].as_str().unwrap()).unwrap();
    ml[0] ^= 0x01;
    sig_json["sig"]["ml_dsa"] = serde_json::json!(b64url_encode(ml));
    let sig_encoded = b64url_encode(serde_json::to_vec(&sig_json).unwrap());
    let sig_tampered = format!("{}.{}.{}", parts[0], sig_encoded, parts[2]);
    assert!(decode_invite(&sig_tampered).is_err());

    // Legacy prefix prg1 is rejected with the explicit v2 message.
    let legacy = code.replacen("prg3.", "prg1.", 1);
    let err = decode_invite(&legacy).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));
    assert!(
        err.to_string()
            .contains("protocol v2 invites are rejected; create a new v3 invite"),
        "unexpected error: {err}"
    );

    // Unknown prefixes and malformed/foreign deep links are rejected.
    let unknown_prefix = code.replacen("prg3.", "prg2.", 1);
    let err = decode_invite(&unknown_prefix).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));
    assert!(err.to_string().contains("unsupported invite prefix"));
    let foreign_link = format!("peergent-other://pair#{code}");
    assert!(matches!(
        decode_invite(&foreign_link).unwrap_err(),
        CryptoError::InvalidInvite(_)
    ));
    assert!(decode_invite("prg3.only-two-parts").is_err());
    assert!(decode_invite("peergent://pair#garbage").is_err());

    // Oversize code rejected before decode.
    let oversize = format!("prg3.{}", "A".repeat(MAX_INVITE_CODE_BYTES));
    let err = decode_invite(&oversize).unwrap_err();
    assert!(err.to_string().contains("exceeds"), "unexpected: {err}");

    let bad_secret = encode_invite(&decode_invite(&code).unwrap().payload, &[7u8; 32]);
    let decoded_bad = decode_invite(&bad_secret).unwrap();
    assert_ne!(
        invite_secret_hash_hex(&decoded_bad.secret),
        invite_secret_hash_hex(&decode_invite(&code).unwrap().secret)
    );
}

#[test]
fn invite_v3_rejects_mismatched_endpoints_and_old_payload_versions() {
    let alice = Identity::generate();
    let bob = Identity::generate();

    // iroh descriptor naming someone else's key is refused at creation time.
    let wrong_identity = vec![iroh_for(&bob, Some("https://relay.example.com"), vec![])];
    let err =
        create_invite(&alice, "Alice", &wrong_identity, "rel-1", 10_000, 1, false).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));

    // Empty endpoints are refused.
    let err = create_invite(&alice, "Alice", &[], "rel-1", 10_000, 1, false).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));

    // A signed payload whose inviter identity disagrees with endpoints is rejected.
    let endpoints = vec![tcp("127.0.0.1:7777")];
    let (code, _) = create_invite(&alice, "Alice", &endpoints, "rel-1", 10_000, 1, false).unwrap();
    let mut decoded = decode_invite(&code).unwrap();
    decoded.payload.inviter.endpoints = vec![tcp("10.0.0.9:1")];
    assert!(decoded.payload.verify().is_err());

    let parts: Vec<&str> = code.split('.').collect();
    let payload_value: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();

    // Payload v2 and v1 are rejected with clear version errors (even with prg3).
    for wrong_v in [1u64, 2u64] {
        let mut payload_json = payload_value.clone();
        payload_json["v"] = serde_json::json!(wrong_v);
        let encoded = b64url_encode(serde_json::to_vec(&payload_json).unwrap());
        let wrong_code = format!("prg3.{encoded}.{}", parts[2]);
        let err = decode_invite(&wrong_code).unwrap_err();
        assert!(
            err.to_string().contains(&format!(
                "unsupported invite version {wrong_v}; protocol v3 requires payload v=3"
            )),
            "unexpected error for v{wrong_v}: {err}"
        );
    }

    // Missing version.
    let mut payload_json = payload_value.clone();
    payload_json.as_object_mut().unwrap().remove("v");
    let encoded = b64url_encode(serde_json::to_vec(&payload_json).unwrap());
    let missing_v = format!("prg3.{encoded}.{}", parts[2]);
    let err = decode_invite(&missing_v).unwrap_err();
    assert!(err.to_string().contains("missing invite payload version"));

    // Legacy string sig fails strict typed parsing even with v=3.
    let mut legacy_sig = payload_value.clone();
    legacy_sig["sig"] = serde_json::json!("c2lnbmF0dXJl");
    let encoded = b64url_encode(serde_json::to_vec(&legacy_sig).unwrap());
    let legacy_sig_code = format!("prg3.{encoded}.{}", parts[2]);
    assert!(decode_invite(&legacy_sig_code).is_err());

    // Unknown JSON fields in the invite payload are rejected strictly.
    let mut extra_json = payload_value.clone();
    extra_json["unexpected"] = serde_json::json!(true);
    let extra_encoded = b64url_encode(serde_json::to_vec(&extra_json).unwrap());
    let extra_code = format!("prg3.{extra_encoded}.{}", parts[2]);
    assert!(decode_invite(&extra_code).is_err());

    // Struct-level verify catches a swapped iroh endpoint_id even if the outer
    // endpoints list matches the inviter (crafted deserialization).
    let mut payload: InvitePayload = decode_invite(&code).unwrap().payload;
    payload.endpoints = vec![iroh_for(&bob, Some("https://relay.example.com"), vec![])];
    payload.inviter.endpoints = payload.endpoints.clone();
    assert!(payload.verify().is_err());
}

#[test]
fn invite_payload_serialization_shape_is_stable() {
    let alice = Identity::generate();
    let endpoints = vec![
        tcp("127.0.0.1:7777"),
        iroh_for(&alice, Some("https://relay.example.com"), vec![]),
    ];
    let (code, _) = create_invite(&alice, "Alice", &endpoints, "rel-1", 10_000, 1, true).unwrap();
    let decoded = decode_invite(&code).unwrap();
    let value: serde_json::Value = serde_json::to_value(&decoded.payload).unwrap();
    for key in [
        "v",
        "rel_id",
        "inviter",
        "endpoints",
        "expires_at_ms",
        "nonce",
        "space_only",
        "sig",
    ] {
        assert!(value.get(key).is_some(), "missing key {key}");
    }
    for key in ["ed25519", "ml_dsa"] {
        assert!(value["sig"].get(key).is_some(), "missing sig key {key}");
    }
    assert!(value.get("listen_addr").is_none());
    assert_eq!(value["v"], 3);
    assert_eq!(value["space_only"], true);
    let payload: InvitePayload = serde_json::from_value(value).unwrap();
    assert_eq!(payload, decoded.payload);
}

#[test]
fn invite_rejects_malformed_relationship_ids_at_create_and_decode() {
    let alice = Identity::generate();
    let endpoints = vec![tcp("127.0.0.1:7777")];
    for bad in [
        "",
        "   ",
        "rel\nFAKE",
        "rel\u{1b}[31mred",
        "rel\u{202e}spoof",
        "rel id",
        "rel/../x",
    ] {
        let err = create_invite(&alice, "Alice", &endpoints, bad, 10_000, 1, false)
            .expect_err("malformed rel_id must be rejected");
        assert!(
            matches!(err, CryptoError::InvalidInvite(_)),
            "{bad:?}: {err}"
        );
        assert!(err.to_string().contains("rel_id"), "{bad:?}: {err}");
    }
    let too_long = "a".repeat(129);
    assert!(create_invite(&alice, "Alice", &endpoints, &too_long, 10_000, 1, false).is_err());

    // A valid invite signed over a malicious rel_id must fail verification.
    let (code, _) = create_invite(&alice, "Alice", &endpoints, "rel-1", 10_000, 1, false).unwrap();
    let decoded = decode_invite(&code).unwrap();
    let mut payload = decoded.payload;
    payload.rel_id = "rel\nFAKE".to_string();
    payload.sig = alice.sign(SignatureDomain::Invite, &payload.signing_bytes().unwrap());
    let malicious = encode_invite(&payload, &decoded.secret);
    let err = decode_invite(&malicious).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));
    assert!(err.to_string().contains("rel_id"), "{err}");

    let (valid, _) =
        create_invite(&alice, "Alice", &endpoints, "rel-valid_1", 10_000, 1, false).unwrap();
    assert_eq!(decode_invite(&valid).unwrap().payload.rel_id, "rel-valid_1");
}

#[test]
fn sas_is_deterministic_and_bounded() {
    let hash_a = [1u8; 32];
    let hash_b = [2u8; 32];
    let sas_a = derive_sas(&hash_a);
    assert_eq!(sas_a, derive_sas(&hash_a));
    assert_ne!(sas_a, derive_sas(&hash_b));
    assert_eq!(sas_a.digits.len(), 6);
    assert!(sas_a.digits.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(sas_a.words.len(), 2);
    for word in &sas_a.words {
        assert!(WORDLIST.contains(&word.as_str()));
    }
}

#[test]
fn public_identity_json_roundtrip() {
    let alice = Identity::generate();
    let p = PublicIdentity::from_identity(&alice, "Alice", vec![tcp("127.0.0.1:7777")]);
    let json = serde_json::to_string(&p).unwrap();
    let back: PublicIdentity = serde_json::from_str(&json).unwrap();
    assert_eq!(back, p);
    back.validate().unwrap();
}
