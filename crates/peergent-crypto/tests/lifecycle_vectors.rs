//! M3 Task 2 identity-generation, root-anchor, and rotation-proof vectors.

#[path = "vectors/peergent_v3.rs"]
#[allow(dead_code)]
mod v3;

use peergent_core::{
    EndpointDescriptor, MAX_DEVICE_NAME_CHARS, new_device_id, validate_device_id,
    validate_device_name,
};
use peergent_crypto::{
    Identity, PqKeyOrigin, PublicIdentity, SignatureDomain, agent_id_for, b64url_encode,
    decode_root_public_keys, identity_rotation_signing_bytes, ml_dsa_fingerprint,
    transcripts::identity_rotation_signing_bytes as exported_rotation_bytes,
    verify_hybrid_signature,
};

fn fixed_identity() -> Identity {
    Identity::from_secret_material(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 64]).unwrap()
}

fn seed_fill(byte: u8) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 64]) {
    (
        [byte; 32],
        [byte.wrapping_add(1); 32],
        [byte.wrapping_add(2); 32],
        [byte.wrapping_add(3); 64],
    )
}

fn public_json(identity: &Identity) -> serde_json::Value {
    serde_json::to_value(
        identity.public_identity("Alice", vec![EndpointDescriptor::tcp("127.0.0.1:7777")]),
    )
    .unwrap()
}

#[test]
fn generation_zero_public_identity_shape_is_unchanged_and_canonical() {
    let alice = fixed_identity();
    assert_eq!(alice.generation(), 0);
    assert_eq!(alice.pq_key_origin(), PqKeyOrigin::Fresh);
    assert_eq!(alice.root_pq_origin(), PqKeyOrigin::Fresh);
    let pi = alice.public_identity("Alice", vec![EndpointDescriptor::tcp("127.0.0.1:7777")]);
    let value = serde_json::to_value(&pi).unwrap();
    for absent in [
        "key_generation",
        "root_ed25519_pub",
        "root_x25519_pub",
        "root_ml_dsa_pub",
        "rotation_cert",
        "previous_cert",
    ] {
        assert!(value.get(absent).is_none(), "gen0 must omit {absent}");
    }
    assert_eq!(public_json(&alice), value);
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "agent_id",
            "display_name",
            "ed25519_pub",
            "endpoints",
            "ml_dsa_pub",
            "ml_kem_pub",
            "x25519_pub"
        ]
    );
    let serialized = serde_json::to_string(&pi).unwrap();
    let positions: Vec<usize> = [
        "\"agent_id\"",
        "\"display_name\"",
        "\"ed25519_pub\"",
        "\"x25519_pub\"",
        "\"ml_dsa_pub\"",
        "\"ml_kem_pub\"",
        "\"endpoints\"",
    ]
    .iter()
    .map(|key| serialized.find(key).unwrap())
    .collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));

    // Explicit zero is accepted and canonicalizes to omitted.
    let mut explicit_zero = value.clone();
    explicit_zero["key_generation"] = serde_json::json!(0);
    let parsed: PublicIdentity = serde_json::from_value(explicit_zero).unwrap();
    assert_eq!(parsed.key_generation, 0);
    assert!(
        !serde_json::to_value(&parsed)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("key_generation")
    );

    // null, negative, non-integer, and unknown fields are rejected.
    for (field, bad) in [
        ("key_generation", serde_json::Value::Null),
        ("key_generation", serde_json::json!(-1)),
        ("key_generation", serde_json::json!("1")),
        ("unknown", serde_json::json!(1)),
    ] {
        let mut mutated = value.clone();
        mutated[field] = bad;
        assert!(
            serde_json::from_value::<PublicIdentity>(mutated).is_err(),
            "{field} mutation must fail"
        );
    }

    // Any root/certificate field at generation 0 fails validation.
    for field in [
        "root_ed25519_pub",
        "root_x25519_pub",
        "root_ml_dsa_pub",
        "rotation_cert",
        "previous_cert",
    ] {
        let mut mutated = value.clone();
        mutated[field] = serde_json::json!("");
        let rejected = match serde_json::from_value::<PublicIdentity>(mutated) {
            Ok(parsed) => parsed.validate().is_err(),
            Err(_) => true,
        };
        assert!(rejected, "gen0 must reject {field}");
    }
    let mut with_empty_root_object = value.clone();
    with_empty_root_object["rotation_cert"] = serde_json::json!({"ed25519":"","ml_dsa":""});
    let parsed: PublicIdentity = serde_json::from_value(with_empty_root_object).unwrap();
    assert!(parsed.validate().is_err());
}

#[test]
fn generation_zero_root_anchor_is_implicit_and_legacy_origin_is_explicit() {
    let fresh = fixed_identity();
    let root = fresh.root_public_keys();
    assert_eq!(root.ed25519, fresh.ed25519_public());
    assert_eq!(root.x25519, fresh.x25519_public());
    assert_eq!(*root.ml_dsa, fresh.ml_dsa_public());

    let legacy = Identity::from_legacy_secret_bytes(&[0x55; 32], &[0x66; 32]).unwrap();
    assert_eq!(legacy.generation(), 0);
    assert_eq!(legacy.pq_key_origin(), PqKeyOrigin::LegacyV1Derived);
    assert_eq!(legacy.root_pq_origin(), PqKeyOrigin::LegacyV1Derived);
    let pi = legacy.public_identity("Legacy", vec![]);
    assert_eq!(pi.key_generation, 0);
    pi.validate().unwrap();
    assert_eq!(
        pi.root_public_keys().unwrap().ed25519,
        legacy.ed25519_public()
    );
}

#[test]
fn first_rotation_produces_matching_root_and_previous_certificates() {
    let alice0 = fixed_identity();
    let alice1 = alice0.rotate().unwrap();
    assert_eq!(alice1.generation(), 1);
    assert_eq!(alice1.agent_id(), alice0.agent_id());
    assert_eq!(alice1.pq_key_origin(), PqKeyOrigin::Fresh);
    assert_eq!(alice1.root_pq_origin(), PqKeyOrigin::Fresh);
    let root0 = alice0.root_public_keys();
    let root1 = alice1.root_public_keys();
    assert_eq!(root0.ed25519, root1.ed25519);
    assert_eq!(root0.x25519, root1.x25519);
    assert_eq!(root0.ml_dsa, root1.ml_dsa);

    assert_ne!(alice1.ed25519_public(), alice0.ed25519_public());
    assert_ne!(alice1.x25519_public(), alice0.x25519_public());
    assert_ne!(alice1.ml_dsa_public(), alice0.ml_dsa_public());
    assert_ne!(alice1.ml_kem_public(), alice0.ml_kem_public());
    assert!(alice1.rotation_cert().is_some());
    assert_eq!(alice1.rotation_cert(), alice1.previous_cert());

    let pi = alice1.public_identity("Alice", vec![EndpointDescriptor::tcp("127.0.0.1:7777")]);
    pi.validate().unwrap();
    assert_eq!(pi.key_generation, 1);
    assert_eq!(
        pi.root_ed25519_pub.as_deref(),
        Some(b64url_encode(root1.ed25519).as_str())
    );
    assert_eq!(pi.agent_id, agent_id_for(&root1.ed25519, &root1.x25519));

    let bytes = pi.rotation_signing_bytes().unwrap();
    assert_eq!(
        bytes,
        identity_rotation_signing_bytes(
            &pi.agent_id,
            1,
            &root1.ed25519,
            &root1.x25519,
            &root1.ml_dsa,
            &alice1.ed25519_public(),
            &alice1.x25519_public(),
            &alice1.ml_dsa_public(),
            &alice1.ml_kem_public(),
        )
    );
    assert_eq!(
        bytes,
        exported_rotation_bytes(
            &pi.agent_id,
            1,
            &root1.ed25519,
            &root1.x25519,
            &root1.ml_dsa,
            &alice1.ed25519_public(),
            &alice1.x25519_public(),
            &alice1.ml_dsa_public(),
            &alice1.ml_kem_public(),
        )
    );
    // Domain prefix + lp_u32(agent_id len) + generation BE u32.
    assert!(bytes.starts_with(b"peergent/identity/rotate/v3\0"));
    let domain_len = b"peergent/identity/rotate/v3\0".len();
    assert_eq!(domain_len, 28);
    let len = u32::from_be_bytes(bytes[domain_len..domain_len + 4].try_into().unwrap()) as usize;
    assert_eq!(len, pi.agent_id.len());
    assert_eq!(
        &bytes[domain_len + 4..domain_len + 4 + len],
        pi.agent_id.as_bytes()
    );
    assert_eq!(
        &bytes[domain_len + 4 + len..domain_len + 4 + len + 4],
        &1u32.to_be_bytes()
    );

    verify_hybrid_signature(
        &root1.ed25519,
        &root1.ml_dsa,
        SignatureDomain::IdentityRotate,
        &bytes,
        &pi.rotation_cert.clone().unwrap(),
    )
    .unwrap();
    verify_hybrid_signature(
        &root1.ed25519,
        &root1.ml_dsa,
        SignatureDomain::IdentityRotate,
        &bytes,
        &pi.previous_cert.clone().unwrap(),
    )
    .unwrap();
    assert_eq!(
        pi.rotation_cert, pi.previous_cert,
        "gen1 previous cert equals root-signed rotation cert"
    );

    pi.verify_previous_rotation(&alice0.ed25519_public(), &alice0.ml_dsa_public())
        .unwrap();
    pi.verify_pinned_rotation(&root0, &alice0.ed25519_public(), &alice0.ml_dsa_public())
        .unwrap();
    let other = Identity::generate();
    assert!(
        pi.verify_previous_rotation(&other.ed25519_public(), &other.ml_dsa_public())
            .is_err()
    );
    assert!(
        pi.verify_pinned_rotation(
            &other.root_public_keys(),
            &alice0.ed25519_public(),
            &alice0.ml_dsa_public()
        )
        .is_err()
    );
    assert!(
        pi.verify_pinned_rotation(&root0, &other.ed25519_public(), &other.ml_dsa_public())
            .is_err()
    );
}

#[test]
fn subsequent_rotations_chain_previous_operational_keys_and_root_anchor() {
    let alice0 = fixed_identity();
    let alice1 = alice0.rotate().unwrap();
    let alice2 = alice1.rotate().unwrap();
    assert_eq!(alice2.generation(), 2);
    assert_eq!(alice2.agent_id(), alice0.agent_id());
    assert_eq!(alice2.root_public_keys(), alice0.root_public_keys());
    assert_ne!(alice2.ed25519_public(), alice1.ed25519_public());
    assert_ne!(alice2.x25519_public(), alice1.x25519_public());
    assert_ne!(alice2.ml_dsa_public(), alice1.ml_dsa_public());
    assert_ne!(alice2.ml_kem_public(), alice1.ml_kem_public());
    assert_ne!(alice2.rotation_cert(), alice2.previous_cert());

    let pi2 = alice2.public_identity("Alice", vec![]);
    pi2.validate().unwrap();
    let bytes2 = pi2.rotation_signing_bytes().unwrap();
    assert_ne!(
        bytes2,
        alice1
            .public_identity("Alice", vec![])
            .rotation_signing_bytes()
            .unwrap()
    );
    verify_hybrid_signature(
        &alice0.root_public_keys().ed25519,
        &alice0.root_public_keys().ml_dsa,
        SignatureDomain::IdentityRotate,
        &bytes2,
        &pi2.rotation_cert.clone().unwrap(),
    )
    .unwrap();
    // gen2 previous cert is signed by the gen1 operational keys.
    pi2.verify_previous_rotation(&alice1.ed25519_public(), &alice1.ml_dsa_public())
        .unwrap();
    assert!(
        pi2.verify_previous_rotation(&alice0.ed25519_public(), &alice0.ml_dsa_public())
            .is_err()
    );
    pi2.verify_pinned_rotation(
        &alice0.root_public_keys(),
        &alice1.ed25519_public(),
        &alice1.ml_dsa_public(),
    )
    .unwrap();
    assert!(
        pi2.verify_pinned_rotation(
            &alice0.root_public_keys(),
            &alice0.ed25519_public(),
            &alice0.ml_dsa_public(),
        )
        .is_err()
    );

    let alice3 = alice2.rotate().unwrap();
    assert_eq!(alice3.generation(), 3);
    let len1 = serde_json::to_string(&alice1.public_identity("Alice", vec![]))
        .unwrap()
        .len();
    let len2 = serde_json::to_string(&alice2.public_identity("Alice", vec![]))
        .unwrap()
        .len();
    let len3 = serde_json::to_string(&alice3.public_identity("Alice", vec![]))
        .unwrap()
        .len();
    assert_eq!(len1, len2);
    assert_eq!(len2, len3);
    let rotated_bytes = serde_json::to_string(&alice1.public_identity("Alice", vec![]))
        .unwrap()
        .len();
    let gen0_bytes = serde_json::to_string(&alice0.public_identity("Alice", vec![]))
        .unwrap()
        .len();
    assert!(rotated_bytes > gen0_bytes + 10_000);
}

#[test]
fn generation_overflow_is_rejected() {
    let alice0 = fixed_identity();
    let (ed, x, dsa, kem) = seed_fill(0x70);
    let candidate = Identity::from_secret_material(&ed, &x, &dsa, &kem).unwrap();
    let bytes = identity_rotation_signing_bytes(
        alice0.agent_id(),
        u32::MAX,
        &alice0.root_public_keys().ed25519,
        &alice0.root_public_keys().x25519,
        &alice0.root_public_keys().ml_dsa,
        &candidate.ed25519_public(),
        &candidate.x25519_public(),
        &candidate.ml_dsa_public(),
        &candidate.ml_kem_public(),
    );
    let prev = alice0.sign(SignatureDomain::IdentityRotate, &bytes);
    let maxed = Identity::from_rotated_material(
        &ed,
        &x,
        &dsa,
        &kem,
        u32::MAX,
        &alice0.ed25519_secret_bytes(),
        &alice0.ml_dsa_seed_bytes(),
        &alice0.x25519_public(),
        prev,
        alice0.root_pq_origin(),
    )
    .unwrap();
    assert_eq!(maxed.generation(), u32::MAX);
    assert!(maxed.rotate().is_err());
}

#[test]
fn public_identity_validation_rejects_tampering_and_root_reuse() {
    let alice0 = fixed_identity();
    let alice1 = alice0.rotate().unwrap();
    let pi1 = alice1.public_identity("Alice", vec![]);
    let value = serde_json::to_value(&pi1).unwrap();

    // Wrong agent_id for root keys.
    let mut wrong_agent = value.clone();
    wrong_agent["agent_id"] = serde_json::json!(Identity::generate().agent_id());
    let parsed: PublicIdentity = serde_json::from_value(wrong_agent).unwrap();
    assert!(parsed.validate().is_err());

    // Operational key equal to the root key is rejected by PublicIdentity::validate itself.
    let mut root_reuse_json = value.clone();
    root_reuse_json["ed25519_pub"] = serde_json::json!(pi1.root_ed25519_pub.clone().unwrap());
    let parsed: PublicIdentity = serde_json::from_value(root_reuse_json).unwrap();
    match parsed.validate() {
        Err(peergent_crypto::CryptoError::InvalidKey(message)) => {
            assert!(message.contains("must differ from root"), "{message}");
        }
        other => panic!("expected root-key reuse rejection, got {other:?}"),
    }

    // Gen1 previous_cert must equal rotation_cert.
    let mut wrong_prev = value.clone();
    let other_sig = alice0.sign(SignatureDomain::IdentityRotate, b"other");
    wrong_prev["previous_cert"] = serde_json::to_value(&other_sig).unwrap();
    let parsed: PublicIdentity = serde_json::from_value(wrong_prev).unwrap();
    assert!(parsed.validate().is_err());

    // Missing one required root field at gen>0.
    for field in [
        "root_ed25519_pub",
        "root_x25519_pub",
        "root_ml_dsa_pub",
        "rotation_cert",
        "previous_cert",
    ] {
        let mut missing = value.clone();
        missing.as_object_mut().unwrap().remove(field);
        let parsed: PublicIdentity = serde_json::from_value(missing).unwrap();
        assert!(
            parsed.validate().is_err(),
            "missing {field} must fail validation"
        );
    }

    // Invalid low-order root X25519 key.
    let mut bad_x = value.clone();
    bad_x["root_x25519_pub"] = serde_json::json!(b64url_encode([0u8; 32]));
    assert!(
        serde_json::from_value::<PublicIdentity>(bad_x)
            .unwrap()
            .validate()
            .is_err()
    );

    // Root cert signed over a different message.
    let mut bad_cert = value.clone();
    let bad_root_sig = alice0.sign(SignatureDomain::IdentityRotate, b"not rotation bytes");
    bad_cert["rotation_cert"] = serde_json::to_value(&bad_root_sig).unwrap();
    let parsed: PublicIdentity = serde_json::from_value(bad_cert).unwrap();
    assert!(parsed.validate().is_err());

    // Root key reuse operationally (constructible via hidden material builder).
    let (_ed, x, dsa, kem) = seed_fill(0x21);
    let candidate =
        Identity::from_secret_material(&alice0.ed25519_secret_bytes(), &x, &dsa, &kem).unwrap();
    let bytes = identity_rotation_signing_bytes(
        alice0.agent_id(),
        1,
        &alice0.root_public_keys().ed25519,
        &alice0.root_public_keys().x25519,
        &alice0.root_public_keys().ml_dsa,
        &candidate.ed25519_public(),
        &candidate.x25519_public(),
        &candidate.ml_dsa_public(),
        &candidate.ml_kem_public(),
    );
    let root_sig = alice0.sign(SignatureDomain::IdentityRotate, &bytes);
    let reused_err = Identity::from_rotated_material(
        &alice0.ed25519_secret_bytes(),
        &x,
        &dsa,
        &kem,
        1,
        &alice0.ed25519_secret_bytes(),
        &alice0.ml_dsa_seed_bytes(),
        &alice0.x25519_public(),
        root_sig,
        PqKeyOrigin::Fresh,
    )
    .unwrap_err();
    assert!(matches!(
        reused_err,
        peergent_crypto::CryptoError::InvalidKey(_)
    ));
}

#[test]
fn root_public_keys_and_fingerprint_helpers_are_pinned() {
    let alice = fixed_identity();
    let pi = alice.public_identity("Alice", vec![]);
    let from_parts =
        decode_root_public_keys(&pi.ed25519_pub, &pi.x25519_pub, &pi.ml_dsa_pub).unwrap();
    assert_eq!(from_parts, pi.root_public_keys().unwrap());
    assert!(decode_root_public_keys("", &pi.x25519_pub, &pi.ml_dsa_pub).is_err());
    assert!(decode_root_public_keys(&pi.ed25519_pub, "", &pi.ml_dsa_pub).is_err());
    assert!(decode_root_public_keys(&pi.ed25519_pub, &pi.x25519_pub, "").is_err());
    assert!(
        decode_root_public_keys(&pi.ed25519_pub, &pi.x25519_pub, &b64url_encode([0u8; 1951]),)
            .is_err()
    );

    assert_eq!(
        ml_dsa_fingerprint(v3::IDENTITY_ML_DSA_PUB),
        "sha256:663f26006bbbbd92"
    );
    assert_eq!(ml_dsa_fingerprint(""), "none");
    // Undecodable non-empty pins hash raw string bytes.
    assert_eq!(ml_dsa_fingerprint("not-base64!"), "sha256:a970764d4e2153fd");
    assert_eq!(
        ml_dsa_fingerprint(&pi.ml_dsa_pub),
        format!(
            "sha256:{}",
            hex::encode(&sha2::Sha256::digest(alice.ml_dsa_public())[..8])
        )
    );
}

#[test]
fn signature_domains_and_device_validation_helpers() {
    assert_eq!(SignatureDomain::IdentityRotate.purpose(), "identity-rotate");
    assert_eq!(SignatureDomain::DeviceEnroll.purpose(), "device-enroll");
    assert_eq!(SignatureDomain::ALL.len(), 7);
    assert!(SignatureDomain::ALL.contains(&SignatureDomain::IdentityRotate));
    assert!(SignatureDomain::ALL.contains(&SignatureDomain::DeviceEnroll));

    let alice = fixed_identity();
    for domain in [
        SignatureDomain::IdentityRotate,
        SignatureDomain::DeviceEnroll,
    ] {
        let sig = alice.sign(domain, b"message");
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            domain,
            b"message",
            &sig,
        )
        .unwrap();
    }

    assert_eq!(validate_device_name("  Laptop  ").unwrap(), "Laptop");
    for bad in [
        "",
        "   ",
        "line\nbreak",
        "tab\tname",
        "nul\0name",
        "c1\u{0085}name",
    ] {
        assert!(validate_device_name(bad).is_err(), "must reject {bad:?}");
    }
    let at_limit = "é".repeat(MAX_DEVICE_NAME_CHARS);
    assert_eq!(validate_device_name(&at_limit).unwrap(), at_limit);
    assert!(validate_device_name(&"é".repeat(MAX_DEVICE_NAME_CHARS + 1)).is_err());

    let id = new_device_id();
    assert_eq!(id.len(), 32);
    assert!(
        id.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    );
    validate_device_id(&id).unwrap();
    for bad in [
        "",
        "abc",
        &id.to_ascii_uppercase(),
        &"g".repeat(32),
        &"0".repeat(31),
        &"0".repeat(33),
    ] {
        assert!(validate_device_id(bad).is_err(), "must reject {bad:?}");
    }
}

use sha2::Digest as _;

#[test]
fn rotated_invite_and_enrollment_code_sizes_are_bounded() {
    use peergent_crypto::{
        MAX_DEVICE_ENROLL_CODE_BYTES, MAX_INVITE_CODE_BYTES, create_device_enrollment_code,
        create_invite,
    };
    let alice0 = fixed_identity();
    let alice1 = alice0.rotate().unwrap();
    let (invite, _) = create_invite(
        &alice1,
        "Alice",
        &[EndpointDescriptor::tcp("127.0.0.1:7777")],
        "rel-size",
        60_000,
        1_000_000,
        false,
    )
    .unwrap();
    let (enrollment, _) = create_device_enrollment_code(
        &alice0,
        "0123456789abcdef0123456789abcdef",
        "New Laptop",
        &[EndpointDescriptor::tcp("127.0.0.1:7777")],
        600_000,
        1_000_000,
    )
    .unwrap();
    assert_eq!(invite.len(), 28_084);
    assert_eq!(enrollment.len(), 12_331);
    assert!(invite.len() <= MAX_INVITE_CODE_BYTES);
    assert!(enrollment.len() <= MAX_DEVICE_ENROLL_CODE_BYTES);
}
