//! Release-mode identity lifecycle crypto performance measurements (ignored by default).
//!
//! Run: `cargo test --release -p peergent-crypto --test perf_lifecycle -- --ignored --nocapture`

use std::time::Instant;

use peergent_crypto::{
    Identity, RecoveryCode, SignatureDomain, decrypt_backup, encrypt_backup_with_passphrase,
    verify_hybrid_signature,
};

fn avg_ms(start: Instant, iterations: u32) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0 / f64::from(iterations)
}

#[test]
#[ignore = "release-mode performance measurement"]
fn measure_identity_lifecycle_crypto_performance() {
    let gen0 =
        Identity::from_secret_material(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 64]).unwrap();
    let gen1 = gen0.rotate().unwrap();
    let public = gen1.public_identity("Alice", vec![]);
    let root = gen0.root_public_keys();

    let iterations = 20;
    let start = Instant::now();
    for _ in 0..iterations {
        let rotated = gen0.rotate().unwrap();
        rotated.public_identity("Alice", vec![]).validate().unwrap();
    }
    let rotate_avg = avg_ms(start, iterations);

    let verify_iterations = 100;
    let start = Instant::now();
    for _ in 0..verify_iterations {
        public
            .verify_pinned_rotation(&root, &gen0.ed25519_public(), &gen0.ml_dsa_public())
            .unwrap();
    }
    let pinned_verify_avg = avg_ms(start, verify_iterations);

    let start = Instant::now();
    for _ in 0..verify_iterations {
        public.validate().unwrap();
        verify_hybrid_signature(
            &root.ed25519,
            &root.ml_dsa,
            SignatureDomain::IdentityRotate,
            &public.rotation_signing_bytes().unwrap(),
            public.rotation_cert.as_ref().unwrap(),
        )
        .unwrap();
    }
    let validate_avg = avg_ms(start, verify_iterations);

    let backup_iterations = 2;
    let start = Instant::now();
    let mut backup = None;
    for _ in 0..backup_iterations {
        backup =
            Some(encrypt_backup_with_passphrase(&gen1, "Alice", "perf-backup-passphrase").unwrap());
    }
    let backup_encrypt_avg = avg_ms(start, backup_iterations);
    let backup = backup.unwrap();

    let start = Instant::now();
    for _ in 0..backup_iterations {
        let restored = decrypt_backup(&backup, "perf-backup-passphrase").unwrap();
        assert_eq!(restored.identity.agent_id(), gen1.agent_id());
    }
    let backup_decrypt_avg = avg_ms(start, backup_iterations);

    let code_iterations = 1000;
    let start = Instant::now();
    for _ in 0..code_iterations {
        let _ = RecoveryCode::generate();
    }
    let recovery_generate_avg = avg_ms(start, code_iterations);
    let code = RecoveryCode::generate();
    let words = code.to_words();
    let start = Instant::now();
    for _ in 0..code_iterations {
        let _ = RecoveryCode::parse(&words).unwrap();
    }
    let recovery_parse_avg = avg_ms(start, code_iterations);

    println!("identity lifecycle crypto performance (release):");
    println!("  rotate + validate gen N+1:          {rotate_avg:.3} ms/op (n={iterations})");
    println!(
        "  pinned rotation verify:             {pinned_verify_avg:.3} ms/op (n={verify_iterations})"
    );
    println!(
        "  PublicIdentity validate + root cert:{validate_avg:.3} ms/op (n={verify_iterations})"
    );
    println!(
        "  backup encrypt (Argon2id 64MiB t3): {backup_encrypt_avg:.3} ms/op (n={backup_iterations})"
    );
    println!(
        "  backup decrypt (Argon2id 64MiB t3): {backup_decrypt_avg:.3} ms/op (n={backup_iterations})"
    );
    println!(
        "  recovery code generate:             {recovery_generate_avg:.4} ms/op (n={code_iterations})"
    );
    println!(
        "  recovery code parse:                {recovery_parse_avg:.4} ms/op (n={code_iterations})"
    );

    if !cfg!(debug_assertions) {
        assert!(rotate_avg < 500.0, "rotation too slow: {rotate_avg} ms");
        assert!(
            pinned_verify_avg < 100.0,
            "pinned rotation verify too slow: {pinned_verify_avg} ms"
        );
        assert!(
            backup_encrypt_avg < 10_000.0,
            "backup encrypt too slow: {backup_encrypt_avg} ms"
        );
        assert!(
            backup_decrypt_avg < 10_000.0,
            "backup decrypt too slow: {backup_decrypt_avg} ms"
        );
        assert!(
            recovery_parse_avg < 5.0,
            "recovery parse too slow: {recovery_parse_avg} ms"
        );
    }
}
