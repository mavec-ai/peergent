use peergent_crypto::{CryptoError, open_secret, seal_secret};

const PASS: &str = "correct horse battery staple";
const DOMAIN: &str = "peergent-connector-vault-v1";

#[test]
fn sealed_roundtrip_and_domain_binding() {
    let plaintext = br#"{"version":1,"accounts":[]}"#;
    let sealed = seal_secret(PASS, DOMAIN, plaintext, 4096).unwrap();
    assert!(!sealed.contains("accounts"));
    let opened = open_secret(PASS, DOMAIN, &sealed, 4096).unwrap();
    assert_eq!(&opened[..], plaintext);
    // Wrong domain / passphrase fail AEAD closed.
    assert!(matches!(
        open_secret(PASS, "other-domain", &sealed, 4096),
        Err(CryptoError::DecryptionFailed)
    ));
    assert!(matches!(
        open_secret("wrong passphrase value", DOMAIN, &sealed, 4096),
        Err(CryptoError::DecryptionFailed)
    ));
    // Fresh salt/nonce produce different ciphertext each time.
    let sealed2 = seal_secret(PASS, DOMAIN, plaintext, 4096).unwrap();
    assert_ne!(sealed, sealed2);
}

#[test]
fn sealed_rejects_tamper_bounds_and_bad_params_before_kdf() {
    let sealed = seal_secret(PASS, DOMAIN, b"secret bytes", 64).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    let ct = value["ciphertext"].as_str().unwrap().to_string();
    let mut bytes = ct.into_bytes();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
    value["ciphertext"] = serde_json::Value::String(String::from_utf8(bytes).unwrap());
    assert!(open_secret(PASS, DOMAIN, &value.to_string(), 64).is_err());

    // Oversized plaintext rejected at seal; ciphertext bound at open.
    assert!(seal_secret(PASS, DOMAIN, &[0u8; 65], 64).is_err());
    assert!(open_secret(PASS, DOMAIN, &sealed, 4).is_err());

    // Pinned KDF params: huge cost or weak cost rejected before running Argon2.
    let mut huge: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    huge["m_cost_kib"] = serde_json::json!(4_000_000_000u32);
    let started = std::time::Instant::now();
    assert!(matches!(
        open_secret(PASS, DOMAIN, &huge.to_string(), 64),
        Err(CryptoError::InvalidSealed(_))
    ));
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    let mut weak: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    weak["t_cost"] = serde_json::json!(1);
    assert!(matches!(
        open_secret(PASS, DOMAIN, &weak.to_string(), 64),
        Err(CryptoError::InvalidSealed(_))
    ));
    let mut extra: serde_json::Value = serde_json::from_str(&sealed).unwrap();
    extra["extra"] = serde_json::json!(1);
    assert!(matches!(
        open_secret(PASS, DOMAIN, &extra.to_string(), 64),
        Err(CryptoError::InvalidSealed(_))
    ));
    assert!(matches!(
        seal_secret("short", DOMAIN, b"x", 64),
        Err(CryptoError::InvalidSealed(_))
    ));
    assert!(matches!(
        seal_secret("bad\npassphrase value", DOMAIN, b"x", 64),
        Err(CryptoError::InvalidSealed(_))
    ));
    assert!(matches!(
        seal_secret(PASS, "", b"x", 64),
        Err(CryptoError::InvalidSealed(_))
    ));
}
