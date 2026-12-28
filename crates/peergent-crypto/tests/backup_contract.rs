//! Encrypted backup and recovery-code contract tests.

use peergent_crypto::{
    BackupHeader, BackupUnlockMode, CryptoError, Identity, RecoveryCode, WORDLIST, b64url_encode,
    decrypt_backup, encrypt_backup_with_passphrase, encrypt_backup_with_recovery_code,
    parse_backup_header,
};
use sha2::{Digest as _, Sha256};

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
    assert_eq!(actual.previous_cert(), expected.previous_cert());
}

#[test]
fn recovery_code_vector_canonicalization_and_parse_errors() {
    let code = RecoveryCode::from_data_indices([0u8; 23]).unwrap();
    let words = code.to_words();
    let parts: Vec<&str> = words.split(' ').collect();
    assert_eq!(parts.len(), 24);
    assert!(parts[..23].iter().all(|word| *word == "acorn"));
    assert_eq!(parts[23], "kite");
    assert_eq!(code.to_string(), words);

    let data = parts[..23].join(" ");
    let digest = Sha256::digest(format!("peergent/recovery-code/v1\0{data}").as_bytes());
    let expected_checksum = WORDLIST[usize::from(digest[0] >> 2)];
    assert_eq!(parts[23], expected_checksum);

    // Case and whitespace variants normalize to the same canonical code.
    let messy = format!("  {}  ", words.to_ascii_uppercase().replace(' ', " \t\n "));
    assert_eq!(RecoveryCode::parse(&messy).unwrap(), code);
    assert_eq!(RecoveryCode::parse(&words).unwrap().to_words(), words);

    // Debug never prints words.
    let debug = format!("{code:?}");
    assert!(!debug.contains("acorn"));
    assert!(!debug.contains("kite"));
    assert!(debug.contains("redacted"));

    // Wrong count, unknown word, bad checksum, bad indices.
    let mut short: Vec<&str> = parts[..23].to_vec();
    assert!(matches!(
        RecoveryCode::parse(&short.join(" ")),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    short.push("kite");
    short.push("acorn");
    assert!(matches!(
        RecoveryCode::parse(&short.join(" ")),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    let mut unknown = parts.clone();
    unknown[0] = "notaword";
    assert!(matches!(
        RecoveryCode::parse(&unknown.join(" ")),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    let mut bad_checksum = parts.clone();
    bad_checksum[23] = if parts[23] == "kite" { "acorn" } else { "kite" };
    assert!(matches!(
        RecoveryCode::parse(&bad_checksum.join(" ")),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    let mut indices = [0u8; 23];
    indices[10] = 64;
    assert!(matches!(
        RecoveryCode::from_data_indices(indices),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    assert!(RecoveryCode::parse("").is_err());
    assert!(RecoveryCode::parse(&format!("{} {}", words, "x".repeat(2000))).is_err());
}

#[test]
fn generated_recovery_codes_are_valid_and_distinct() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..16 {
        let code = RecoveryCode::generate();
        let words = code.to_words();
        assert_eq!(words.split(' ').count(), 24);
        assert_eq!(RecoveryCode::parse(&words).unwrap(), code);
        assert!(seen.insert(words));
    }
}

#[test]
fn passphrase_backup_roundtrips_all_generations_and_origins() {
    let fresh = fixed_identity();
    let rotated = fresh.rotate().unwrap().rotate().unwrap();
    let legacy = Identity::from_legacy_secret_bytes(&[0x51; 32], &[0x52; 32]).unwrap();
    let rotated_legacy = legacy.rotate().unwrap();

    for identity in [&fresh, &rotated, &legacy, &rotated_legacy] {
        let json = encrypt_backup_with_passphrase(identity, "Alice", "backup passphrase").unwrap();
        let header = parse_backup_header(&json).unwrap();
        assert_eq!(header.unlock, BackupUnlockMode::Passphrase);
        assert_eq!(
            (header.m_cost_kib, header.t_cost, header.p_cost),
            (65_536, 3, 1)
        );
        assert_eq!((header.salt.len(), header.nonce.len()), (16, 24));

        // No plaintext identity metadata/secrets in the file.
        assert!(!json.contains("Alice"));
        assert!(!json.contains(identity.agent_id()));
        assert!(!json.contains(&hex::encode(*identity.ed25519_secret_bytes())));
        assert!(!json.contains(&hex::encode(*identity.ml_dsa_seed_bytes())));
        assert!(!json.contains("backup passphrase"));

        let restored = decrypt_backup(&json, "backup passphrase").unwrap();
        assert_eq!(restored.display_name, "Alice");
        assert_eq!(restored.unlock_mode, BackupUnlockMode::Passphrase);
        assert_same_identity(&restored.identity, identity);

        assert!(matches!(
            decrypt_backup(&json, "wrong passphrase!"),
            Err(CryptoError::DecryptionFailed)
        ));
    }
}

#[test]
fn recovery_code_backup_roundtrips_and_rejects_wrong_or_malformed_codes() {
    let identity = fixed_identity().rotate().unwrap();
    let (json, code) = encrypt_backup_with_recovery_code(&identity, "Alice").unwrap();
    let words = code.to_words();
    let header = parse_backup_header(&json).unwrap();
    assert_eq!(header.unlock, BackupUnlockMode::RecoveryCode);
    assert!(!json.contains(&words));
    assert!(!json.contains("acorn"));
    assert!(!json.contains("Alice"));

    let restored = decrypt_backup(&json, &words).unwrap();
    assert_eq!(restored.display_name, "Alice");
    assert_eq!(restored.unlock_mode, BackupUnlockMode::RecoveryCode);
    assert_same_identity(&restored.identity, &identity);

    let upper = format!("  {} ", words.to_ascii_uppercase());
    let restored_upper = decrypt_backup(&json, &upper).unwrap();
    assert_same_identity(&restored_upper.identity, &identity);

    let other_code = RecoveryCode::generate();
    assert!(matches!(
        decrypt_backup(&json, &other_code.to_words()),
        Err(CryptoError::DecryptionFailed)
    ));
    assert!(matches!(
        decrypt_backup(&json, "not a valid recovery code"),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    assert!(matches!(
        decrypt_backup(&json, "123456789012"),
        Err(CryptoError::InvalidRecoveryCode(_))
    ));
    // Wrong secret type for passphrase-mode files fails AEAD, not parse.
    let passphrase_json =
        encrypt_backup_with_passphrase(&identity, "Alice", "backup passphrase").unwrap();
    assert!(matches!(
        decrypt_backup(&passphrase_json, &other_code.to_words()),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn backup_passphrase_bounds_are_enforced_before_kdf() {
    let identity = fixed_identity();
    for bad in ["short", &"x".repeat(11), &"x".repeat(1025)] {
        assert!(matches!(
            encrypt_backup_with_passphrase(&identity, "Alice", bad),
            Err(CryptoError::InvalidBackup(_))
        ));
    }
    let json = encrypt_backup_with_passphrase(&identity, "Alice", "123456789012").unwrap();
    let restored = decrypt_backup(&json, "123456789012").unwrap();
    assert_same_identity(&restored.identity, &identity);
    for bad in ["x".repeat(11), "x".repeat(1025)] {
        assert!(matches!(
            decrypt_backup(&json, &bad),
            Err(CryptoError::InvalidBackup(_))
        ));
    }
    let long = "y".repeat(1024);
    let long_json = encrypt_backup_with_passphrase(&identity, "Alice", &long).unwrap();
    assert_same_identity(
        &decrypt_backup(&long_json, &long).unwrap().identity,
        &identity,
    );
}

#[test]
fn backup_header_rejects_bad_format_bounds_caps_and_tampering() {
    let identity = fixed_identity();
    let json = encrypt_backup_with_passphrase(&identity, "Alice", "backup passphrase").unwrap();
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let header: BackupHeader = parse_backup_header(&json).unwrap();
    assert_eq!(header.unlock.as_str(), "passphrase");

    let assert_invalid = |mutated: serde_json::Value| {
        let text = serde_json::to_string(&mutated).unwrap();
        assert!(
            matches!(
                parse_backup_header(&text),
                Err(CryptoError::InvalidBackup(_))
            ),
            "expected InvalidBackup for {mutated}"
        );
        assert!(matches!(
            decrypt_backup(&text, "backup passphrase"),
            Err(CryptoError::InvalidBackup(_))
        ));
    };

    for (field, bad) in [
        ("format", serde_json::json!("other")),
        ("version", serde_json::json!(2)),
        ("unlock", serde_json::json!("other")),
        ("kdf", serde_json::json!("argon2i")),
        ("m_cost_kib", serde_json::json!(19_455)),
        ("m_cost_kib", serde_json::json!(262_145)),
        ("t_cost", serde_json::json!(1)),
        ("t_cost", serde_json::json!(7)),
        ("p_cost", serde_json::json!(0)),
        ("p_cost", serde_json::json!(3)),
        ("salt", serde_json::json!(b64url_encode([0u8; 15]))),
        ("nonce", serde_json::json!(b64url_encode([0u8; 23]))),
        ("ciphertext", serde_json::json!("")),
    ] {
        let mut mutated = value.clone();
        mutated[field] = bad;
        assert_invalid(mutated);
    }

    // Non-canonical base64 (padding) and oversize ciphertext.
    let mut padded = value.clone();
    padded["salt"] = serde_json::json!(format!("{}==", value["salt"].as_str().unwrap()));
    assert_invalid(padded);
    let mut large_ct = value.clone();
    large_ct["ciphertext"] = serde_json::json!(b64url_encode(vec![0u8; 32 * 1024 + 1]));
    assert_invalid(large_ct);

    // Unknown/missing header fields.
    let mut extra = value.clone();
    extra["extra"] = serde_json::json!(true);
    assert_invalid(extra);
    let mut missing = value.clone();
    missing.as_object_mut().unwrap().remove("salt");
    assert_invalid(missing);

    // Raw cap before JSON parsing.
    assert!(matches!(
        parse_backup_header(&" ".repeat(64 * 1024 + 1)),
        Err(CryptoError::InvalidBackup(_))
    ));
    assert!(matches!(
        parse_backup_header("not json"),
        Err(CryptoError::InvalidBackup(_))
    ));

    // Tampering with salt/nonce/ciphertext/header AAD fails AEAD.
    let mut salt_tamper = value.clone();
    let mut salt = peergent_crypto::b64url_decode(value["salt"].as_str().unwrap()).unwrap();
    salt[0] ^= 1;
    salt_tamper["salt"] = serde_json::json!(b64url_encode(&salt));
    assert!(matches!(
        decrypt_backup(&salt_tamper.to_string(), "backup passphrase"),
        Err(CryptoError::DecryptionFailed)
    ));
    let mut nonce_tamper = value.clone();
    let mut nonce = peergent_crypto::b64url_decode(value["nonce"].as_str().unwrap()).unwrap();
    nonce[0] ^= 1;
    nonce_tamper["nonce"] = serde_json::json!(b64url_encode(&nonce));
    assert!(matches!(
        decrypt_backup(&nonce_tamper.to_string(), "backup passphrase"),
        Err(CryptoError::DecryptionFailed)
    ));
    let mut ct_tamper = value.clone();
    let mut ciphertext =
        peergent_crypto::b64url_decode(value["ciphertext"].as_str().unwrap()).unwrap();
    ciphertext[0] ^= 1;
    ct_tamper["ciphertext"] = serde_json::json!(b64url_encode(&ciphertext));
    assert!(matches!(
        decrypt_backup(&ct_tamper.to_string(), "backup passphrase"),
        Err(CryptoError::DecryptionFailed)
    ));
    // Header AAD mismatch: KDF params changed but ciphertext left intact.
    let mut aad_tamper = value.clone();
    aad_tamper["t_cost"] = serde_json::json!(4);
    assert!(matches!(
        decrypt_backup(&aad_tamper.to_string(), "backup passphrase"),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn seeded_malformed_backup_inputs_never_panic() {
    let identity = fixed_identity();
    let json = encrypt_backup_with_passphrase(&identity, "Alice", "backup passphrase").unwrap();
    let mut state = 0xfeed_face_cafe_beefu64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    const TABLE: &[u8] = b"{}[]\",:0123456789abcdefghijklmnopqrstuvwxyz";
    for _ in 0..256 {
        let mut bytes = json.clone().into_bytes();
        let index = (next() as usize) % bytes.len();
        bytes[index] = TABLE[(next() as usize) % TABLE.len()];
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = parse_backup_header(&candidate);
    }
    for _ in 0..128 {
        let len = (next() as usize) % 1024;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let candidate = String::from_utf8_lossy(&bytes).into_owned();
        let _ = parse_backup_header(&candidate);
        let _ = RecoveryCode::parse(&candidate);
    }
}
