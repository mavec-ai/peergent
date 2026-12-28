//! Device enrollment code and transcript contract tests.

use peergent_core::{EndpointDescriptor, HybridSignature};
use peergent_crypto::{
    CryptoError, DeviceEnrollmentPayload, Identity, SignatureDomain, b64url_encode,
    create_device_enrollment_code, decode_device_enrollment_code,
    device_enroll_complete_signing_bytes, device_enroll_confirm_signing_bytes,
    device_enroll_open_signing_bytes, invite_secret_hash_hex, secret_hash_hex,
    verify_hybrid_signature,
};

use sha2::Digest as _;

const DEVICE_ID: &str = "0123456789abcdef0123456789abcdef";

fn fixed_temp_identity() -> Identity {
    Identity::from_secret_material(&[0x11; 32], &[0x22; 32], &[0x33; 32], &[0x44; 64]).unwrap()
}

fn tcp() -> EndpointDescriptor {
    EndpointDescriptor::tcp("127.0.0.1:7777")
}

fn fixed_payload(identity: &Identity) -> DeviceEnrollmentPayload {
    let mut payload = DeviceEnrollmentPayload {
        v: 1,
        device_id: DEVICE_ID.to_string(),
        device_name: "New Laptop".to_string(),
        device: identity.public_identity("New Laptop", vec![tcp()]),
        endpoints: vec![tcp()],
        expires_at_ms: 1_767_000_000_000,
        nonce: "00112233445566778899aabbccddeeff".to_string(),
        sig: HybridSignature::default(),
    };
    let bytes = payload.signing_bytes().unwrap();
    payload.sig = identity.sign(SignatureDomain::DeviceEnroll, &bytes);
    payload
}

#[test]
fn enrollment_code_roundtrip_and_signed_payload_shape() {
    let temp = fixed_temp_identity();
    let (code, secret) = create_device_enrollment_code(
        &temp,
        DEVICE_ID,
        "  New Laptop  ",
        &[tcp()],
        600_000,
        1_000_000,
    )
    .unwrap();
    assert!(code.starts_with("dev1."));
    assert!(code.len() <= peergent_crypto::MAX_DEVICE_ENROLL_CODE_BYTES);
    assert_eq!(secret.len(), 32);

    let decoded = decode_device_enrollment_code(&code).unwrap();
    assert_eq!(decoded.secret, secret);
    assert_eq!(decoded.payload.v, 1);
    assert_eq!(decoded.payload.device_id, DEVICE_ID);
    assert_eq!(decoded.payload.device_name, "New Laptop");
    assert_eq!(decoded.payload.device.display_name, "New Laptop");
    assert_eq!(decoded.payload.device.endpoints, vec![tcp()]);
    assert_eq!(decoded.payload.endpoints, vec![tcp()]);
    assert_eq!(decoded.payload.expires_at_ms, 1_600_000);
    assert_eq!(decoded.payload.nonce.len(), 32);
    assert!(
        decoded
            .payload
            .nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(decoded.payload.device.key_generation, 0);

    // Full scheme prefix and surrounding whitespace decode identically.
    let full = format!("  peergent://device#{}  ", code);
    let decoded_full = decode_device_enrollment_code(&full).unwrap();
    assert_eq!(decoded_full.payload, decoded.payload);
    assert_eq!(decoded_full.secret, decoded.secret);

    let bytes = decoded.payload.signing_bytes().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains(r#""sig":{"ed25519":"","ml_dsa":""}"#));
    verify_hybrid_signature(
        &temp.ed25519_public(),
        &temp.ml_dsa_public(),
        SignatureDomain::DeviceEnroll,
        &bytes,
        &decoded.payload.sig,
    )
    .unwrap();
    assert_eq!(secret_hash_hex(&secret), invite_secret_hash_hex(&secret));
}

#[test]
fn enrollment_signed_bytes_are_pinned() {
    let temp = fixed_temp_identity();
    let mut payload = fixed_payload(&temp);
    let bytes = payload.signing_bytes().unwrap();
    let digest = sha2::Sha256::digest(&bytes);
    assert_eq!(
        hex::encode(digest),
        "abeffc91d091ca3431b70bd9634d43283f783e1acb12907bd47b79e1e0dc99ab"
    );
    payload.sig = temp.sign(SignatureDomain::DeviceEnroll, &bytes);
    payload.verify().unwrap();

    // Exact prefix and field ordering of the signed payload.
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with(r#"{"v":1,"device_id":"0123456789abcdef0123456789abcdef","device_name":"New Laptop","device":{"#));
    assert!(text.ends_with(r#""expires_at_ms":1767000000000,"nonce":"00112233445566778899aabbccddeeff","sig":{"ed25519":"","ml_dsa":""}}"#));
}

#[test]
fn enrollment_payload_validation_rejects_malformed_variants() {
    let temp = fixed_temp_identity();
    let base = fixed_payload(&temp);
    base.verify().unwrap();

    let check_err = |payload: DeviceEnrollmentPayload| {
        assert!(matches!(
            payload.verify(),
            Err(CryptoError::InvalidEnrollment(_))
        ));
    };

    let mut bad = base.clone();
    bad.v = 2;
    check_err(bad);

    for bad_id in [
        String::new(),
        DEVICE_ID.to_ascii_uppercase(),
        "g".repeat(32),
        "0".repeat(31),
        "0".repeat(33),
    ] {
        let mut bad = base.clone();
        bad.device_id = bad_id;
        check_err(bad);
    }

    for bad_name in [
        "",
        "   ",
        "bad\nname",
        "bad\tname",
        &"n".repeat(65),
        " padded",
    ] {
        let mut bad = base.clone();
        bad.device_name = bad_name.to_string();
        bad.device = temp.public_identity(bad_name, vec![tcp()]);
        check_err(bad);
    }

    let mut bad = base.clone();
    bad.device.display_name = "Other".to_string();
    check_err(bad);

    for bad_endpoints in [
        Vec::new(),
        vec![EndpointDescriptor::tcp("0.0.0.0:7777")],
        vec![
            EndpointDescriptor::tcp("127.0.0.1:7777"),
            EndpointDescriptor::tcp("127.0.0.1:7778"),
        ],
        vec![EndpointDescriptor::iroh(
            b64url_encode(temp.ed25519_public()),
            None,
            Vec::new(),
        )],
    ] {
        let mut bad = base.clone();
        bad.device.endpoints = bad_endpoints.clone();
        bad.endpoints = bad_endpoints;
        check_err(bad);
    }

    let mut bad = base.clone();
    bad.device.key_generation = 1;
    check_err(bad);

    for bad_nonce in [
        String::new(),
        "0011".to_string(),
        "00112233445566778899AABBCCDDEEFF".to_string(),
        "zz112233445566778899aabbccddeeff".to_string(),
        "00112233445566778899aabbccddeeff00".to_string(),
    ] {
        let mut bad = base.clone();
        bad.nonce = bad_nonce;
        check_err(bad);
    }

    let mut bad = base.clone();
    bad.sig = HybridSignature::default();
    check_err(bad);

    let mut bad = base.clone();
    bad.sig = temp.sign(SignatureDomain::Invite, &base.signing_bytes().unwrap());
    check_err(bad);

    let mut bad = base.clone();
    bad.expires_at_ms = 0;
    let bytes = bad.signing_bytes().unwrap();
    bad.sig = temp.sign(SignatureDomain::DeviceEnroll, &bytes);
    bad.verify().unwrap();
}

#[test]
fn enrollment_code_decode_rejects_bad_prefix_segments_caps_and_fields() {
    let temp = fixed_temp_identity();
    let (code, secret) =
        create_device_enrollment_code(&temp, DEVICE_ID, "New Laptop", &[tcp()], 600_000, 1_000_000)
            .unwrap();
    let parts: Vec<&str> = code.split('.').collect();
    assert_eq!(parts.len(), 3);
    let payload_json =
        String::from_utf8(peergent_crypto::b64url_decode(parts[1]).unwrap()).unwrap();

    let err = |input: String| {
        assert!(
            matches!(
                decode_device_enrollment_code(&input),
                Err(CryptoError::InvalidEnrollment(_))
            ),
            "expected InvalidEnrollment for {input:.80}"
        );
    };

    err(String::new());
    err(code.replacen("dev1.", "dev0.", 1));
    err(code.replacen("dev1.", "prg3.", 1));
    err(format!("{code}.extra"));
    err(code.replacen(&format!(".{}", parts[2]), "", 1));
    err(code.replacen(&format!(".{}", parts[2]), ".AAAA", 1));
    err(format!("dev1.{}.{}", parts[1], b64url_encode([0u8; 31])));
    err(format!("dev1.!!!.{}", parts[2]));
    let oversized = format!("dev1.{}.{}", "A".repeat(32 * 1024), parts[2]);
    err(format!("peergent://device#{}", oversized));
    err(oversized);

    // Unknown field, wrong version, and unsigned/tampered payloads fail.
    let mut value: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
    value["extra"] = serde_json::json!(true);
    let changed = format!(
        "dev1.{}.{}",
        b64url_encode(serde_json::to_vec(&value).unwrap()),
        parts[2]
    );
    err(changed);

    let mut value: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
    value["v"] = serde_json::json!(2);
    let changed = format!(
        "dev1.{}.{}",
        b64url_encode(serde_json::to_vec(&value).unwrap()),
        parts[2]
    );
    err(changed);

    let mut value: serde_json::Value = serde_json::from_str(&payload_json).unwrap();
    value["device_name"] = serde_json::json!("Tampered");
    let changed = format!(
        "dev1.{}.{}",
        b64url_encode(serde_json::to_vec(&value).unwrap()),
        parts[2]
    );
    err(changed);

    // Valid version checks the secret length too.
    let good_payload = parts[1];
    err(format!(
        "dev1.{}.{}",
        good_payload,
        b64url_encode([0u8; 31])
    ));
    let _ = secret;
}

#[test]
fn create_enrollment_code_validates_inputs_and_ttl() {
    let temp = fixed_temp_identity();
    let check_err = |result: Result<(String, [u8; 32]), CryptoError>| {
        assert!(matches!(result, Err(CryptoError::InvalidEnrollment(_))));
    };
    check_err(create_device_enrollment_code(
        &temp,
        "bad",
        "Laptop",
        &[tcp()],
        600_000,
        1,
    ));
    check_err(create_device_enrollment_code(
        &temp,
        DEVICE_ID,
        "bad\nname",
        &[tcp()],
        600_000,
        1,
    ));
    check_err(create_device_enrollment_code(
        &temp,
        DEVICE_ID,
        "Laptop",
        &[],
        600_000,
        1,
    ));
    check_err(create_device_enrollment_code(
        &temp,
        DEVICE_ID,
        "Laptop",
        &[tcp()],
        0,
        1,
    ));
    check_err(create_device_enrollment_code(
        &temp,
        DEVICE_ID,
        "Laptop",
        &[tcp()],
        u64::MAX,
        1,
    ));
    let rotated = temp.rotate().unwrap();
    check_err(create_device_enrollment_code(
        &rotated,
        DEVICE_ID,
        "Laptop",
        &[tcp()],
        600_000,
        1,
    ));
}

#[test]
fn device_enrollment_transcripts_are_domain_separated_and_exact() {
    let temp = fixed_temp_identity();
    let binding = [0xAAu8; 32];
    let secret_hash = "00".repeat(32);
    let identity = temp.public_identity("Existing", vec![]);

    let open = device_enroll_open_signing_bytes(
        &binding,
        &secret_hash,
        "existingdeviceid0000000000000000",
        "Existing device",
        &identity,
    )
    .unwrap();
    let mut expected = Vec::new();
    expected.extend_from_slice(b"peergent/device-enroll/v1/open\0");
    expected.extend_from_slice(hex::encode(binding).as_bytes());
    expected.push(b'\n');
    expected.extend_from_slice(secret_hash.as_bytes());
    expected.push(b'\n');
    expected.extend_from_slice(b"existingdeviceid0000000000000000");
    expected.push(b'\n');
    expected.extend_from_slice(b"Existing device");
    expected.push(b'\n');
    expected.extend_from_slice(&serde_json::to_vec(&identity).unwrap());
    assert_eq!(open, expected);

    let confirm = device_enroll_confirm_signing_bytes(&binding, &secret_hash);
    let mut expected_confirm = Vec::new();
    expected_confirm.extend_from_slice(b"peergent/device-enroll/v1/confirm\0");
    expected_confirm.extend_from_slice(hex::encode(binding).as_bytes());
    expected_confirm.push(b'\n');
    expected_confirm.extend_from_slice(secret_hash.as_bytes());
    assert_eq!(confirm, expected_confirm);

    let complete = device_enroll_complete_signing_bytes(&binding, &secret_hash, DEVICE_ID);
    let mut expected_complete = Vec::new();
    expected_complete.extend_from_slice(b"peergent/device-enroll/v1/complete\0");
    expected_complete.extend_from_slice(hex::encode(binding).as_bytes());
    expected_complete.push(b'\n');
    expected_complete.extend_from_slice(secret_hash.as_bytes());
    expected_complete.push(b'\n');
    expected_complete.extend_from_slice(DEVICE_ID.as_bytes());
    assert_eq!(complete, expected_complete);

    assert_ne!(open, confirm);
    assert_ne!(confirm, complete);

    // Any field change changes the open transcript.
    let other = device_enroll_open_signing_bytes(
        &binding,
        &secret_hash,
        DEVICE_ID,
        "Existing device",
        &identity,
    )
    .unwrap();
    assert_ne!(open, other);
    let changed_hash = "11".repeat(32);
    assert_ne!(
        confirm,
        device_enroll_confirm_signing_bytes(&binding, &changed_hash)
    );
    assert_ne!(
        complete,
        device_enroll_complete_signing_bytes(&binding, &secret_hash, "other")
    );
}

#[test]
fn seeded_malformed_enrollment_codes_never_panic() {
    let temp = fixed_temp_identity();
    let (code, _) =
        create_device_enrollment_code(&temp, DEVICE_ID, "New Laptop", &[tcp()], 600_000, 1_000_000)
            .unwrap();
    let mut state = 0x0dd0_cafe_1234_5678u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    const TABLE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789.-_:/";
    for _ in 0..512 {
        let mut bytes = code.clone().into_bytes();
        if !bytes.is_empty() {
            let index = (next() as usize) % bytes.len();
            bytes[index] = TABLE[(next() as usize) % TABLE.len()];
        }
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = decode_device_enrollment_code(&candidate);
    }
    for _ in 0..128 {
        let len = (next() as usize) % 512;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = decode_device_enrollment_code(&candidate);
    }
}
