//! Keystore v3, PQ provenance, and secret bundle contract tests.

use argon2::{Algorithm, Argon2, Params, Version as Argon2Version};
use chacha20poly1305::{
    KeyInit as _, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use peergent_crypto::{
    CryptoError, Identity, MAX_SECRET_BUNDLE_BYTES, PqKeyOrigin, SignatureDomain, b64url_encode,
    decrypt_keystore, encrypt_keystore, keystore_version,
};
use zeroize::Zeroizing;

const PASS: &str = "correct horse battery staple";
const MAX_BUNDLE: usize = MAX_SECRET_BUNDLE_BYTES;

fn fixed_identity() -> Identity {
    Identity::from_secret_material(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 64]).unwrap()
}

fn assert_same_identity(actual: &Identity, expected: &Identity) {
    assert_eq!(actual.agent_id(), expected.agent_id());
    assert_eq!(actual.generation(), expected.generation());
    assert_eq!(actual.pq_key_origin(), expected.pq_key_origin());
    assert_eq!(actual.root_pq_origin(), expected.root_pq_origin());
    assert_eq!(actual.ed25519_public(), expected.ed25519_public());
    assert_eq!(actual.x25519_public(), expected.x25519_public());
    assert_eq!(actual.ml_dsa_public(), expected.ml_dsa_public());
    assert_eq!(actual.ml_kem_public(), expected.ml_kem_public());
    assert_eq!(actual.root_public_keys(), expected.root_public_keys());
    assert_eq!(actual.rotation_cert(), expected.rotation_cert());
    assert_eq!(actual.previous_cert(), expected.previous_cert());
}

fn seal_keystore_v3(payload: &serde_json::Value, passphrase: &str) -> String {
    let salt = [0x11u8; 16];
    let nonce = [0x22u8; 24];
    let m_cost = 19_456u32;
    let t_cost = 2u32;
    let p_cost = 1u32;
    seal_keystore_v3_raw(payload, passphrase, salt, nonce, m_cost, t_cost, p_cost)
}

fn seal_keystore_v3_raw(
    payload: &serde_json::Value,
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 24],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> String {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key[..])
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let plaintext = Zeroizing::new(serde_json::to_vec(payload).unwrap());
    let aad = format!("peergent-keystore-v3|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    serde_json::to_string(&serde_json::json!({
        "version": 3,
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

fn legacy_v1_keystore(ed_seed: &[u8; 32], x_secret: &[u8; 32], passphrase: &str) -> String {
    let salt = [0x31u8; 16];
    let nonce = [0x32u8; 24];
    let m_cost = 8192u32;
    let t_cost = 1u32;
    let p_cost = 1u32;
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key[..])
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let payload = serde_json::json!({
        "ed25519_secret_hex": hex::encode(ed_seed),
        "x25519_secret_hex": hex::encode(x_secret),
    });
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
    let aad = format!("peergent-keystore-v1|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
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

fn legacy_v2_keystore(
    ed_seed: &[u8; 32],
    x_secret: &[u8; 32],
    dsa_seed: &[u8; 32],
    kem_seed: &[u8; 64],
    passphrase: &str,
) -> String {
    let salt = [0x41u8; 16];
    let nonce = [0x42u8; 24];
    let m_cost = 19_456u32;
    let t_cost = 2u32;
    let p_cost = 1u32;
    let params = Params::new(m_cost, t_cost, p_cost, Some(32)).unwrap();
    let argon2 = Argon2::new(Algorithm::Argon2id, Argon2Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key[..])
        .unwrap();
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).unwrap();
    let payload = serde_json::json!({
        "ed25519_secret_hex": hex::encode(ed_seed),
        "x25519_secret_hex": hex::encode(x_secret),
        "ml_dsa_seed_hex": hex::encode(dsa_seed),
        "ml_kem_seed_hex": hex::encode(kem_seed),
    });
    let plaintext = Zeroizing::new(serde_json::to_vec(&payload).unwrap());
    let aad = format!("peergent-keystore-v2|argon2id|{m_cost}|{t_cost}|{p_cost}");
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    serde_json::to_string(&serde_json::json!({
        "version": 2,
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
fn keystore_v3_roundtrips_fresh_rotated_and_legacy_provenance() {
    let fresh = fixed_identity();
    let rotated = fresh.rotate().unwrap().rotate().unwrap();
    let legacy = Identity::from_legacy_secret_bytes(&[0x51; 32], &[0x52; 32]).unwrap();
    let rotated_legacy = legacy.rotate().unwrap();

    for identity in [&fresh, &rotated, &legacy, &rotated_legacy] {
        let json = encrypt_keystore(identity, PASS).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["version"], 3);
        assert_eq!(value["kdf"], "argon2id");
        assert_eq!(keystore_version(&json).unwrap(), 3);
        assert!(!json.contains(&hex::encode(*identity.ed25519_secret_bytes())));
        assert!(!json.contains(&hex::encode(*identity.ml_kem_seed_bytes())));
        assert!(!json.contains(PASS));

        let restored = decrypt_keystore(&json, PASS).unwrap();
        assert_same_identity(&restored, identity);
        assert!(matches!(
            decrypt_keystore(&json, "wrong-passphrase"),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    let legacy_json = encrypt_keystore(&legacy, PASS).unwrap();
    let restored = decrypt_keystore(&legacy_json, PASS).unwrap();
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
    let rl_json = encrypt_keystore(&rotated_legacy, PASS).unwrap();
    let restored = decrypt_keystore(&rl_json, PASS).unwrap();
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::Fresh);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
}

#[test]
fn v1_and_v2_keystores_still_read_without_rewriting() {
    let ed = [0x61u8; 32];
    let x = [0x62u8; 32];
    let dsa = [0x63u8; 32];
    let kem = [0x64u8; 64];

    let v1 = legacy_v1_keystore(&ed, &x, "legacy-pass");
    assert_eq!(keystore_version(&v1).unwrap(), 1);
    let expected_v1 = Identity::from_legacy_secret_bytes(&ed, &x).unwrap();
    let restored = decrypt_keystore(&v1, "legacy-pass").unwrap();
    assert_same_identity(&restored, &expected_v1);
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(v1, legacy_v1_keystore(&ed, &x, "legacy-pass"));
    assert!(matches!(
        decrypt_keystore(&v1, "wrong"),
        Err(CryptoError::DecryptionFailed)
    ));

    let v2 = legacy_v2_keystore(&ed, &x, &dsa, &kem, "v2-pass");
    assert_eq!(keystore_version(&v2).unwrap(), 2);
    let expected_v2 = Identity::from_secret_material(&ed, &x, &dsa, &kem).unwrap();
    let restored = decrypt_keystore(&v2, "v2-pass").unwrap();
    assert_same_identity(&restored, &expected_v2);
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::Fresh);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::Fresh);
}

#[test]
fn keystore_version_helper_and_header_validation() {
    let alice = fixed_identity();
    let json = encrypt_keystore(&alice, PASS).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(keystore_version(&json).unwrap(), 3);

    let original_ct = value["ciphertext"].clone();
    value["ciphertext"] = serde_json::json!(format!("{}A", original_ct.as_str().unwrap()));
    assert!(decrypt_keystore(&value.to_string(), PASS).is_err());

    let mut wrong_header: serde_json::Value = serde_json::from_str(&json).unwrap();
    wrong_header["t_cost"] = serde_json::json!(3);
    assert!(decrypt_keystore(&wrong_header.to_string(), PASS).is_err());

    for bad_version in [0, 4, 255] {
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v["version"] = serde_json::json!(bad_version);
        assert!(keystore_version(&v.to_string()).is_err());
        assert!(decrypt_keystore(&v.to_string(), PASS).is_err());
    }
    let mut extra: serde_json::Value = serde_json::from_str(&json).unwrap();
    extra["extra"] = serde_json::json!(true);
    assert!(keystore_version(&extra.to_string()).is_err());
    assert!(decrypt_keystore(&extra.to_string(), PASS).is_err());
    let mut kdf: serde_json::Value = serde_json::from_str(&json).unwrap();
    kdf["kdf"] = serde_json::json!("scrypt");
    assert!(decrypt_keystore(&kdf.to_string(), PASS).is_err());
    for (field, bad) in [
        ("m_cost_kib", 100u64),
        ("t_cost", 0u64),
        ("t_cost", 11u64),
        ("p_cost", 0u64),
        ("p_cost", 5u64),
    ] {
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v[field] = serde_json::json!(bad);
        assert!(decrypt_keystore(&v.to_string(), PASS).is_err());
    }
    assert!(keystore_version("not json").is_err());
}

#[test]
fn v3_payload_is_strict_about_generation_roots_and_provenance() {
    let alice0 = fixed_identity();
    let alice1 = alice0.rotate().unwrap();
    let alice2 = alice1.rotate().unwrap();
    let payload0 = |id: &Identity| -> serde_json::Value {
        let bundle: serde_json::Value =
            serde_json::from_str(&id.export_secret_bundle("Alice").unwrap()).unwrap();
        bundle["identity"].clone()
    };

    let base0 = payload0(&alice0);
    let sealed0 = seal_keystore_v3(&base0, PASS);
    assert_same_identity(&decrypt_keystore(&sealed0, PASS).unwrap(), &alice0);

    // Generation 0 rejects any root/previous field.
    for (field, value) in [
        ("root_ed25519_seed_hex", serde_json::json!("00".repeat(32))),
        ("root_ml_dsa_seed_hex", serde_json::json!("00".repeat(32))),
        ("root_x25519_pub_hex", serde_json::json!("00".repeat(32))),
        (
            "previous_cert",
            serde_json::json!({"ed25519":"AA","ml_dsa":"AA"}),
        ),
    ] {
        let mut bad = base0.clone();
        bad[field] = value;
        let sealed = seal_keystore_v3(&bad, PASS);
        assert!(decrypt_keystore(&sealed, PASS).is_err(), "gen0 {field}");
    }

    // Generation 1 payload baseline works; removing/mutating required fields fails.
    let base1 = payload0(&alice1);
    assert!(decrypt_keystore(&seal_keystore_v3(&base1, PASS), PASS).is_ok());
    for field in [
        "root_ed25519_seed_hex",
        "root_ml_dsa_seed_hex",
        "root_x25519_pub_hex",
        "previous_cert",
    ] {
        let mut missing = base1.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            decrypt_keystore(&seal_keystore_v3(&missing, PASS), PASS).is_err(),
            "gen1 missing {field}"
        );
    }
    let mut legacy_operational = base1.clone();
    legacy_operational["pq_key_origin"] = serde_json::json!("legacy_v1_derived");
    assert!(decrypt_keystore(&seal_keystore_v3(&legacy_operational, PASS), PASS).is_err());

    let mut legacy_root = base1.clone();
    legacy_root["root_pq_origin"] = serde_json::json!("legacy_v1_derived");
    let restored = decrypt_keystore(&seal_keystore_v3(&legacy_root, PASS), PASS).unwrap();
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::Fresh);

    let mut bad_previous = base1.clone();
    let other_sig = alice0.sign(SignatureDomain::IdentityRotate, b"other");
    bad_previous["previous_cert"] = serde_json::to_value(&other_sig).unwrap();
    assert!(decrypt_keystore(&seal_keystore_v3(&bad_previous, PASS), PASS).is_err());

    let mut unknown = base1.clone();
    unknown["unknown"] = serde_json::json!(true);
    assert!(decrypt_keystore(&seal_keystore_v3(&unknown, PASS), PASS).is_err());

    // Generation 2 roundtrips with its previous-generation co-signature.
    let base2 = payload0(&alice2);
    let restored2 = decrypt_keystore(&seal_keystore_v3(&base2, PASS), PASS).unwrap();
    assert_same_identity(&restored2, &alice2);
    let mut legacy2 = base2.clone();
    legacy2["pq_key_origin"] = serde_json::json!("legacy_v1_derived");
    assert!(decrypt_keystore(&seal_keystore_v3(&legacy2, PASS), PASS).is_err());
}

#[test]
fn secret_bundle_roundtrips_and_preserves_provenance() {
    let fresh = fixed_identity();
    let rotated = fresh.rotate().unwrap().rotate().unwrap();
    let legacy = Identity::from_legacy_secret_bytes(&[0x71; 32], &[0x72; 32]).unwrap();
    let rotated_legacy = legacy.rotate().unwrap();

    for identity in [&fresh, &rotated, &legacy, &rotated_legacy] {
        let exported: Zeroizing<String> = identity.export_secret_bundle("Alice").unwrap();
        assert!(exported.len() <= MAX_BUNDLE);
        let value: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["agent_id"], identity.agent_id());
        assert_eq!(value["display_name"], "Alice");
        assert!(value.get("pq_key_origin").is_none());

        let (restored, display) = Identity::import_secret_bundle(&exported).unwrap();
        assert_eq!(display, "Alice");
        assert_same_identity(&restored, identity);
        let pi = restored.public_identity("Alice", vec![]);
        pi.validate().unwrap();
    }

    let legacy_exported = legacy.export_secret_bundle("Legacy").unwrap();
    let (restored, _) = Identity::import_secret_bundle(&legacy_exported).unwrap();
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
    let rotated_exported = rotated_legacy.export_secret_bundle("Legacy").unwrap();
    let (restored, _) = Identity::import_secret_bundle(&rotated_exported).unwrap();
    assert_eq!(restored.pq_key_origin(), PqKeyOrigin::Fresh);
    assert_eq!(restored.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
}

#[test]
fn secret_bundle_rejects_caps_tampering_and_unknown_fields() {
    let alice = fixed_identity();
    let exported = alice.export_secret_bundle("Alice").unwrap();
    let value: serde_json::Value = serde_json::from_str(&exported).unwrap();

    let too_large = format!("{}{}", " ".repeat(MAX_BUNDLE), exported.as_str());
    assert!(matches!(
        Identity::import_secret_bundle(&too_large),
        Err(CryptoError::InvalidSecretBundle(_))
    ));

    let mut unknown = value.clone();
    unknown["extra"] = serde_json::json!(true);
    assert!(matches!(
        Identity::import_secret_bundle(&unknown.to_string()),
        Err(CryptoError::InvalidSecretBundle(_))
    ));

    let mut wrong_version = value.clone();
    wrong_version["v"] = serde_json::json!(2);
    assert!(matches!(
        Identity::import_secret_bundle(&wrong_version.to_string()),
        Err(CryptoError::InvalidSecretBundle(_))
    ));

    let mut wrong_agent = value.clone();
    wrong_agent["agent_id"] = serde_json::json!(Identity::generate().agent_id());
    assert!(matches!(
        Identity::import_secret_bundle(&wrong_agent.to_string()),
        Err(CryptoError::InvalidSecretBundle(_))
    ));

    let mut wrong_display = value.clone();
    wrong_display["display_name"] = serde_json::json!("   ");
    assert!(matches!(
        Identity::import_secret_bundle(&wrong_display.to_string()),
        Err(CryptoError::InvalidSecretBundle(_))
    ));

    let mut tampered_secret = value.clone();
    let secret = tampered_secret["identity"]["ed25519_secret_hex"]
        .as_str()
        .unwrap()
        .to_string();
    let mut bytes = hex::decode(&secret).unwrap();
    bytes[0] ^= 0x01;
    tampered_secret["identity"]["ed25519_secret_hex"] = serde_json::json!(hex::encode(bytes));
    assert!(Identity::import_secret_bundle(&tampered_secret.to_string()).is_err());

    let mut wrong_identity_field = value.clone();
    wrong_identity_field["identity"]["root_ed25519_seed_hex"] = serde_json::json!("00".repeat(32));
    assert!(Identity::import_secret_bundle(&wrong_identity_field.to_string()).is_err());

    assert!(Identity::import_secret_bundle("").is_err());
    assert!(Identity::import_secret_bundle("{").is_err());
}

#[test]
fn v3_keystore_rejects_rotated_identity_reusing_root_key() {
    use peergent_crypto::{SignatureDomain, identity_rotation_signing_bytes};
    let alice0 = fixed_identity();
    let fresh_x = [0x91u8; 32];
    let fresh_dsa = [0x92u8; 32];
    let fresh_kem = [0x93u8; 64];
    let reused_ed_seed = alice0.ed25519_secret_bytes();
    let candidate =
        Identity::from_secret_material(&reused_ed_seed, &fresh_x, &fresh_dsa, &fresh_kem).unwrap();
    let root = alice0.root_public_keys();
    let bytes = identity_rotation_signing_bytes(
        alice0.agent_id(),
        1,
        &root.ed25519,
        &root.x25519,
        &root.ml_dsa,
        &candidate.ed25519_public(),
        &candidate.x25519_public(),
        &candidate.ml_dsa_public(),
        &candidate.ml_kem_public(),
    );
    let previous_cert = alice0.sign(SignatureDomain::IdentityRotate, &bytes);
    let payload = serde_json::json!({
        "key_generation": 1,
        "pq_key_origin": "fresh",
        "root_pq_origin": "fresh",
        "ed25519_secret_hex": hex::encode(*reused_ed_seed),
        "x25519_secret_hex": hex::encode(fresh_x),
        "ml_dsa_seed_hex": hex::encode(fresh_dsa),
        "ml_kem_seed_hex": hex::encode(fresh_kem),
        "root_ed25519_seed_hex": hex::encode(*alice0.ed25519_secret_bytes()),
        "root_ml_dsa_seed_hex": hex::encode(*alice0.ml_dsa_seed_bytes()),
        "root_x25519_pub_hex": hex::encode(alice0.x25519_public()),
        "previous_cert": previous_cert,
    });
    assert!(decrypt_keystore(&seal_keystore_v3(&payload, PASS), PASS).is_err());
}

#[test]
fn seeded_malformed_keystore_payloads_never_panic() {
    let alice = fixed_identity();
    let json = encrypt_keystore(&alice, PASS).unwrap();
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..128 {
        let mut bytes = json.clone().into_bytes();
        let index = (next() as usize) % bytes.len();
        const TABLE: &[u8] = b"{}[]\",:0123456789abcdefghijklmnopqrstuvwxyz";
        bytes[index] = TABLE[(next() as usize) % TABLE.len()];
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = keystore_version(&candidate);
    }
    for _ in 0..16 {
        let mut bytes = json.clone().into_bytes();
        let index = (next() as usize) % bytes.len();
        const TABLE: &[u8] = b"{}[]\",:0123456789abcdefghijklmnopqrstuvwxyz";
        bytes[index] = TABLE[(next() as usize) % TABLE.len()];
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = decrypt_keystore(&candidate, PASS);
    }
    let exported = alice.export_secret_bundle("Alice").unwrap();
    for _ in 0..64 {
        let len = (next() as usize) % 512;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = keystore_version(&candidate);
        let _ = Identity::import_secret_bundle(&candidate);
    }
    for _ in 0..128 {
        let mut bytes = exported.as_bytes().to_vec();
        let index = (next() as usize) % bytes.len();
        const TABLE: &[u8] = b"{}[]\",:0123456789abcdefghijklmnopqrstuvwxyz";
        bytes[index] = TABLE[(next() as usize) % TABLE.len()];
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = Identity::import_secret_bundle(&candidate);
    }
}
