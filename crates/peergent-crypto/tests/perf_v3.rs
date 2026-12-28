//! Release-mode crypto v3 performance measurements (ignored by default).
//!
//! Run: `cargo test --release -p peergent-crypto --test perf_v3 -- --ignored --nocapture`

use std::time::Instant;

use ml_kem::kem::Decapsulate as _;
use ml_kem::ml_kem_768::DecapsulationKey;
use ml_kem::{B32 as MlKemB32, KeyExport as _, Seed as MlKemSeed, TryKeyInit as _};
use peergent_crypto::{
    Identity, ML_DSA_65_PUBLIC_KEY_LEN, SignatureDomain, derive_sas, verify_hybrid_signature,
};

fn avg_ms(start: Instant, iterations: u32) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0 / f64::from(iterations)
}

#[test]
#[ignore = "release-mode performance measurement"]
fn measure_v3_crypto_performance() {
    let iterations = 30;
    let alice =
        Identity::from_secret_material(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 64]).unwrap();
    let message = b"peergent performance measurement message";

    let start = Instant::now();
    let mut sig = None;
    for _ in 0..iterations {
        sig = Some(alice.sign(SignatureDomain::Envelope, message));
    }
    let sign_avg = avg_ms(start, iterations);
    let sig = sig.unwrap();

    let start = Instant::now();
    for _ in 0..iterations {
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Envelope,
            message,
            &sig,
        )
        .unwrap();
    }
    let verify_avg = avg_ms(start, iterations);

    let start = Instant::now();
    for _ in 0..iterations {
        let identity =
            Identity::from_secret_material(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 64]).unwrap();
        let _ = identity.ml_dsa_public();
        let _ = identity.ml_kem_public();
    }
    let identity_keygen_avg = avg_ms(start, iterations);

    let seed = MlKemSeed::from([4u8; 64]);
    let start = Instant::now();
    for _ in 0..iterations {
        let _ = DecapsulationKey::from_seed(seed);
    }
    let mlkem_keygen_avg = avg_ms(start, iterations);

    let dk = DecapsulationKey::from_seed(seed);
    let mut pk = [0u8; 1184];
    pk.copy_from_slice(dk.encapsulation_key().to_bytes().as_slice());
    let ek = ml_kem::ml_kem_768::EncapsulationKey::new_from_slice(&pk).unwrap();
    let m = MlKemB32::from([9u8; 32]);
    let start = Instant::now();
    let mut ct = None;
    for _ in 0..iterations {
        ct = Some(ek.encapsulate_deterministic(&m).0);
    }
    let mlkem_encap_avg = avg_ms(start, iterations);
    let ct = ct.unwrap();

    let start = Instant::now();
    for _ in 0..iterations {
        let ss = dk.decapsulate_slice(ct.as_slice()).unwrap();
        assert_eq!(ss.len(), 32);
    }
    let mlkem_decap_avg = avg_ms(start, iterations);

    let start = Instant::now();
    let mut sas = None;
    for i in 0..iterations {
        let mut binding = [0u8; 32];
        binding[0] = i as u8;
        sas = Some(derive_sas(&binding));
    }
    let sas_avg = avg_ms(start, iterations);
    assert_eq!(sas.unwrap().words.len(), 2);
    assert_eq!(alice.ml_dsa_public().len(), ML_DSA_65_PUBLIC_KEY_LEN);

    println!("v3 crypto performance (iterations={iterations}):");
    println!("  hybrid sign (Ed25519+ML-DSA-65):    {sign_avg:.3} ms/op");
    println!("  hybrid verify (Ed25519+ML-DSA-65):  {verify_avg:.3} ms/op");
    println!("  identity keygen (ML-DSA+ML-KEM):    {identity_keygen_avg:.3} ms/op");
    println!("  ML-KEM-768 keygen (seed expand):    {mlkem_keygen_avg:.3} ms/op");
    println!("  ML-KEM-768 encapsulate:             {mlkem_encap_avg:.3} ms/op");
    println!("  ML-KEM-768 decapsulate:             {mlkem_decap_avg:.3} ms/op");
    println!("  SAS derive (SHA-256):               {sas_avg:.4} ms/op");

    if !cfg!(debug_assertions) {
        assert!(sign_avg < 50.0, "hybrid sign too slow: {sign_avg} ms");
        assert!(verify_avg < 50.0, "hybrid verify too slow: {verify_avg} ms");
        assert!(
            identity_keygen_avg < 100.0,
            "identity keygen too slow: {identity_keygen_avg} ms"
        );
        assert!(
            mlkem_encap_avg < 50.0,
            "ml-kem encap too slow: {mlkem_encap_avg} ms"
        );
        assert!(
            mlkem_decap_avg < 50.0,
            "ml-kem decap too slow: {mlkem_decap_avg} ms"
        );
    }
}
