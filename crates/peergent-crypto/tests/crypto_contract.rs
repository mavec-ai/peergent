use peergent_core::EndpointDescriptor;
use peergent_crypto::{
    CryptoError, INVITE_VERSION, Identity, InvitePayload, PublicIdentity, WORDLIST, b64url_decode,
    b64url_encode, create_invite, decode_invite, decrypt_keystore, derive_sas, encode_invite,
    encrypt_keystore, invite_secret_hash_hex, verify_signature,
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

#[test]
fn identity_is_deterministic_and_signatures_verify() {
    let alice = Identity::generate();
    assert!(alice.agent_id().starts_with("prg_"));
    assert_eq!(alice.agent_id().len(), 4 + 26);
    assert!(
        alice
            .agent_id()
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    );

    let cloned =
        Identity::from_secret_bytes(&alice.ed25519_secret_bytes(), &alice.x25519_secret_bytes())
            .unwrap();
    assert_eq!(cloned.agent_id(), alice.agent_id());
    assert_eq!(cloned.ed25519_public(), alice.ed25519_public());

    let msg = b"hello peergent";
    let sig = alice.sign(msg);
    verify_signature(&alice.ed25519_public(), msg, &sig).unwrap();
    assert!(verify_signature(&alice.ed25519_public(), b"tampered", &sig).is_err());
    let bob = Identity::generate();
    assert!(verify_signature(&bob.ed25519_public(), msg, &sig).is_err());
    assert!(verify_signature(&alice.ed25519_public(), msg, "not-base64!").is_err());

    let pub_a = alice.public_identity("Alice", vec![tcp("127.0.0.1:7777")]);
    assert_eq!(pub_a.agent_id, alice.agent_id());
    pub_a.validate().unwrap();

    let mut bad_pub = pub_a.clone();
    bad_pub.display_name = "Mallory".to_string();
    bad_pub.agent_id = bob.agent_id().to_string();
    assert!(bad_pub.validate().is_err());
}

#[test]
fn public_identity_rejects_malformed_keys() {
    let alice = Identity::generate();
    let mut pub_a = alice.public_identity("Alice", vec![]);
    pub_a.ed25519_pub = "!!!".to_string();
    assert!(pub_a.validate().is_err());
    pub_a = alice.public_identity("Alice", vec![]);
    pub_a.x25519_pub = b64url_encode([1u8; 3]);
    assert!(pub_a.validate().is_err());
}

#[test]
fn keystore_roundtrip_and_wrong_passphrase() {
    let alice = Identity::generate();
    let json = encrypt_keystore(&alice, "correct horse battery staple").unwrap();
    assert!(!json.contains("correct horse"));
    assert!(!json.contains(&hex::encode(*alice.ed25519_secret_bytes())));

    let restored = decrypt_keystore(&json, "correct horse battery staple").unwrap();
    assert_eq!(restored.agent_id(), alice.agent_id());
    let sig = restored.sign(b"roundtrip");
    verify_signature(&alice.ed25519_public(), b"roundtrip", &sig).unwrap();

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

    value["ciphertext"] = serde_json::Value::String(original_ct);
    let t_cost = value["t_cost"].as_u64().unwrap();
    value["t_cost"] = serde_json::Value::from(t_cost + 1);
    assert!(decrypt_keystore(&value.to_string(), "passphrase-123").is_err());

    let mut value2: serde_json::Value = serde_json::from_str(&json).unwrap();
    value2["unknown_field"] = serde_json::Value::Bool(true);
    assert!(decrypt_keystore(&value2.to_string(), "passphrase-123").is_err());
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
    assert!(code.starts_with("prg1."));
    assert_eq!(secret_hash.len(), 64);

    let decoded = decode_invite(&code).unwrap();
    assert_eq!(decoded.payload.rel_id, "rel-1");
    assert_eq!(decoded.payload.inviter.agent_id, alice.agent_id());
    assert_eq!(decoded.payload.inviter.display_name, "Alice");
    assert_eq!(decoded.payload.v, INVITE_VERSION);
    assert_eq!(decoded.payload.v, 2);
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

    // Unknown prefixes and malformed/foreign deep links are rejected.
    let unknown_prefix = code.replacen("prg1.", "prg2.", 1);
    let err = decode_invite(&unknown_prefix).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));
    assert!(err.to_string().contains("unsupported invite prefix"));
    let foreign_link = format!("peergent-other://pair#{code}");
    assert!(matches!(
        decode_invite(&foreign_link).unwrap_err(),
        CryptoError::InvalidInvite(_)
    ));
    let unknown_prefixed_link = format!("peergent://pair#{unknown_prefix}");
    assert!(matches!(
        decode_invite(&unknown_prefixed_link).unwrap_err(),
        CryptoError::InvalidInvite(_)
    ));
    assert!(decode_invite("prg1.only-two-parts").is_err());
    assert!(decode_invite("peergent://pair#garbage").is_err());

    let bad_secret = encode_invite(&decode_invite(&code).unwrap().payload, &[7u8; 32]);
    let decoded_bad = decode_invite(&bad_secret).unwrap();
    assert_ne!(
        invite_secret_hash_hex(&decoded_bad.secret),
        invite_secret_hash_hex(&decode_invite(&code).unwrap().secret)
    );
}

#[test]
fn invite_v2_rejects_mismatched_or_missing_endpoints_and_v1_payloads() {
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

    // A signed payload with an iroh descriptor not matching inviter ed25519 is rejected.
    let mut payload_json: serde_json::Value =
        serde_json::from_slice(&b64url_decode(code.split('.').nth(1).unwrap()).unwrap()).unwrap();
    payload_json["v"] = serde_json::json!(1);
    payload_json["listen_addr"] = serde_json::json!("127.0.0.1:7777");
    payload_json.as_object_mut().unwrap().remove("endpoints");
    payload_json["inviter"]
        .as_object_mut()
        .unwrap()
        .remove("endpoints");
    let v1_encoded = b64url_encode(serde_json::to_vec(&payload_json).unwrap());
    let v1_code = format!("prg1.{v1_encoded}.{}", code.split('.').nth(2).unwrap());
    let err = decode_invite(&v1_code).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));
    assert!(err.to_string().contains("unsupported invite version"));

    // Unknown JSON fields in the invite payload are rejected strictly.
    let mut extra_json: serde_json::Value =
        serde_json::from_slice(&b64url_decode(code.split('.').nth(1).unwrap()).unwrap()).unwrap();
    extra_json["unexpected"] = serde_json::json!(true);
    let extra_encoded = b64url_encode(serde_json::to_vec(&extra_json).unwrap());
    let extra_code = format!("prg1.{extra_encoded}.{}", code.split('.').nth(2).unwrap());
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
    assert!(value.get("listen_addr").is_none());
    assert_eq!(value["v"], 2);
    assert_eq!(value["space_only"], true);
    let payload: InvitePayload = serde_json::from_value(value).unwrap();
    assert_eq!(payload, decoded.payload);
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
