use tensord_crypto::{
    CryptoError, Identity, InvitePayload, PublicIdentity, WORDLIST, b64url_decode, b64url_encode,
    create_invite, decode_invite, decrypt_keystore, derive_sas, encode_invite, encrypt_keystore,
    invite_secret_hash_hex, verify_signature,
};

#[test]
fn identity_is_deterministic_and_signatures_verify() {
    let alice = Identity::generate();
    assert!(alice.agent_id().starts_with("td_"));
    assert_eq!(alice.agent_id().len(), 3 + 26);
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

    let msg = b"hello tensord";
    let sig = alice.sign(msg);
    verify_signature(&alice.ed25519_public(), msg, &sig).unwrap();
    assert!(verify_signature(&alice.ed25519_public(), b"tampered", &sig).is_err());
    let bob = Identity::generate();
    assert!(verify_signature(&bob.ed25519_public(), msg, &sig).is_err());
    assert!(verify_signature(&alice.ed25519_public(), msg, "not-base64!").is_err());

    let pub_a = alice.public_identity("Alice", Some("127.0.0.1:7777".to_string()));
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
    let mut pub_a = alice.public_identity("Alice", None);
    pub_a.ed25519_pub = "!!!".to_string();
    assert!(pub_a.validate().is_err());
    pub_a = alice.public_identity("Alice", None);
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
    let (code, secret_hash) =
        create_invite(&alice, "Alice", "127.0.0.1:7777", "rel-1", ttl, now, false).unwrap();
    assert!(code.starts_with("tsd1."));
    assert_eq!(secret_hash.len(), 64);

    let decoded = decode_invite(&code).unwrap();
    assert_eq!(decoded.payload.rel_id, "rel-1");
    assert_eq!(decoded.payload.inviter.agent_id, alice.agent_id());
    assert_eq!(decoded.payload.inviter.display_name, "Alice");
    assert_eq!(decoded.payload.listen_addr, "127.0.0.1:7777");
    assert_eq!(decoded.payload.expires_at_ms, now + ttl);
    assert!(!decoded.payload.space_only);
    decoded.payload.verify().unwrap();
    assert!(!decoded.payload.is_expired(now + ttl - 1));
    assert!(decoded.payload.is_expired(now + ttl));
    assert_eq!(invite_secret_hash_hex(&decoded.secret), secret_hash);

    let full_url = format!("tensord://pair#{code}");
    let decoded_url = decode_invite(&full_url).unwrap();
    assert_eq!(decoded_url.payload.rel_id, "rel-1");
    assert_eq!(decoded_url.secret, decoded.secret);
}

#[test]
fn tampered_invite_is_rejected() {
    let alice = Identity::generate();
    let (code, _) =
        create_invite(&alice, "Alice", "127.0.0.1:7777", "rel-1", 10_000, 1, false).unwrap();
    let parts: Vec<&str> = code.split('.').collect();
    assert_eq!(parts.len(), 3);

    let mut payload_json: serde_json::Value =
        serde_json::from_slice(&b64url_decode(parts[1]).unwrap()).unwrap();
    payload_json["listen_addr"] = serde_json::Value::String("10.0.0.9:1".to_string());
    let tampered_payload = b64url_encode(serde_json::to_vec(&payload_json).unwrap());
    let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    let err = decode_invite(&tampered).unwrap_err();
    assert!(matches!(err, CryptoError::InvalidInvite(_)));

    let bad_prefix = code.replacen("tsd1.", "tsd2.", 1);
    assert!(decode_invite(&bad_prefix).is_err());
    assert!(decode_invite("tsd1.only-two-parts").is_err());
    assert!(decode_invite("tensord://pair#garbage").is_err());

    let bad_secret = encode_invite(&decode_invite(&code).unwrap().payload, &[7u8; 32]);
    let decoded_bad = decode_invite(&bad_secret).unwrap();
    assert_ne!(
        invite_secret_hash_hex(&decoded_bad.secret),
        invite_secret_hash_hex(&decode_invite(&code).unwrap().secret)
    );
}

#[test]
fn invite_payload_serialization_shape_is_stable() {
    let alice = Identity::generate();
    let (code, _) =
        create_invite(&alice, "Alice", "127.0.0.1:7777", "rel-1", 10_000, 1, true).unwrap();
    let decoded = decode_invite(&code).unwrap();
    let value: serde_json::Value = serde_json::to_value(&decoded.payload).unwrap();
    for key in [
        "v",
        "rel_id",
        "inviter",
        "listen_addr",
        "expires_at_ms",
        "nonce",
        "space_only",
        "sig",
    ] {
        assert!(value.get(key).is_some(), "missing key {key}");
    }
    assert_eq!(value["v"], 1);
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
    let p = PublicIdentity::from_identity(&alice, "Alice", None);
    let json = serde_json::to_string(&p).unwrap();
    let back: PublicIdentity = serde_json::from_str(&json).unwrap();
    assert_eq!(back, p);
    back.validate().unwrap();
}
