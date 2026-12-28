//! FIPS 203 / 204 ACVP known-answer tests and pinned Peergent v3 vectors.
//!
//! FIPS provenance is recorded in `vectors/fips_acvp.rs`. Peergent vectors
//! below are generated from the deterministic fixed-seed identity and verified
//! independently with OpenSSL via `scripts/verify-v3-interop.sh`.

#[path = "vectors/fips_acvp.rs"]
mod fips_acvp;

#[path = "vectors/peergent_v3.rs"]
mod v3;

use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair as _, MlDsa65,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    B32 as MlKemB32, Decapsulate as _, ExpandedDecapsulationKey as MlKemExpandedDk, KeyExport as _,
    MlKem768, Seed as MlKemSeed, TryKeyInit as _,
    ml_kem_768::{
        DecapsulationKey as MlKemDecapsulationKey, EncapsulationKey as MlKemEncapsulationKey,
    },
};

fn hex_bytes(hex_str: &str) -> Vec<u8> {
    hex::decode(hex_str).expect("pinned hex vector must decode")
}

fn hex_of(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[test]
fn fips203_ml_kem_768_acvp_keygen_encap_decap_kat() {
    // ML-KEM-768 keyGen (ACVP vsId 42, tcId 26): seed = d || z.
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&hex_bytes(fips_acvp::ML_KEM_KEYGEN_D));
    seed[32..].copy_from_slice(&hex_bytes(fips_acvp::ML_KEM_KEYGEN_Z));
    let dk = MlKemDecapsulationKey::from_seed(MlKemSeed::from(seed));
    assert_eq!(
        hex_of(dk.encapsulation_key().to_bytes().as_slice()),
        fips_acvp::ML_KEM_KEYGEN_EK
    );
    let roundtrip_seed = dk.to_seed().expect("seed-based key exposes seed");
    assert_eq!(roundtrip_seed.as_slice(), seed);

    // Seed-based production path: `from_seed` -> `decapsulate_slice` agrees
    // with encapsulation by the derived key (the ACVP decap vector above uses
    // the published expanded dk because it does not publish that key's seed).
    let (roundtrip_ct, roundtrip_ss) = dk
        .encapsulation_key()
        .encapsulate_deterministic(&MlKemB32::from([0x5a; 32]));
    let roundtrip_decapped = dk
        .decapsulate_slice(roundtrip_ct.as_slice())
        .expect("seed-based decapsulation succeeds");
    assert_eq!(roundtrip_decapped.as_slice(), roundtrip_ss.as_slice());

    // ML-KEM-768 encapsulation (ACVP vsId 42, tgId 2 tcId 26): ek + m -> c, k.
    let enc_ek = hex_bytes(fips_acvp::ML_KEM_ENCAP_EK);
    let enc_key = MlKemEncapsulationKey::new_from_slice(&enc_ek).expect("valid ACVP ek");
    let m: [u8; 32] = hex_bytes(fips_acvp::ML_KEM_ENCAP_M).try_into().unwrap();
    let (ct, ss) = enc_key.encapsulate_deterministic(&MlKemB32::from(m));
    assert_eq!(hex_of(ct.as_slice()), fips_acvp::ML_KEM_ENCAP_C);
    assert_eq!(hex_of(ss.as_slice()), fips_acvp::ML_KEM_ENCAP_K);

    // ML-KEM-768 decapsulation (ACVP vsId 42, tgId 5): the ACVP vector
    // publishes the expanded 2400-byte dk. Seed-based equivalence of our
    // adapter is covered by the keyGen vector above; here we verify the
    // primitive's valid and implicit-rejection (modified ciphertext) outputs.
    let dk_bytes = hex_bytes(fips_acvp::ML_KEM_DECAP_DK);
    let expanded =
        MlKemExpandedDk::<MlKem768>::try_from(dk_bytes.as_slice()).expect("valid ACVP expanded dk");
    #[allow(deprecated)]
    let decap_key = MlKemDecapsulationKey::from_expanded(&expanded).expect("valid expanded dk");
    let ct_valid = hex_bytes(fips_acvp::ML_KEM_DECAP_VALID_C);
    let ss_valid = decap_key.decapsulate_slice(&ct_valid).unwrap();
    assert_eq!(hex_of(ss_valid.as_slice()), fips_acvp::ML_KEM_DECAP_VALID_K);
    let ct_mod = hex_bytes(fips_acvp::ML_KEM_DECAP_MOD_C);
    let ss_mod = decap_key.decapsulate_slice(&ct_mod).unwrap();
    assert_eq!(hex_of(ss_mod.as_slice()), fips_acvp::ML_KEM_DECAP_MOD_K);
    assert_ne!(ss_mod.as_slice(), ss_valid.as_slice());
}

#[test]
#[allow(deprecated)] // ACVP sigGen publishes the expanded key, not its seed
fn fips204_ml_dsa_65_acvp_keygen_sign_verify_kat() {
    // ML-DSA-65 keyGen (ACVP vsId 42, tgId 2 tcId 26): seed -> pk.
    let seed_bytes: [u8; 32] = hex_bytes(fips_acvp::ML_DSA_KEYGEN_SEED).try_into().unwrap();
    let seed: ml_dsa::B32 = seed_bytes.into();
    let signing = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
    let vk_bytes = ml_dsa::KeyExport::to_bytes(&signing.verifying_key());
    assert_eq!(hex_of(vk_bytes.as_slice()), fips_acvp::ML_DSA_KEYGEN_PK);

    // ML-DSA-65 deterministic sigGen (ACVP vsId 42, tgId 3 tcId 30).
    let sk_bytes = hex_bytes(fips_acvp::ML_DSA_SIGGEN_SK);
    let sk_enc = ExpandedSigningKeyBytes::<MlDsa65>::try_from(sk_bytes.as_slice())
        .expect("valid ACVP expanded signing key");
    let expanded = ExpandedSigningKey::<MlDsa65>::from_expanded(&sk_enc);
    let message = hex_bytes(fips_acvp::ML_DSA_SIGGEN_MESSAGE);
    // ACVP sigGen exercises ML-DSA.Sign_internal (no external domain prefix;
    // rnd = 0^32 for the deterministic variant). Peergent production signing
    // uses the FIPS 204 pure-ML-DSA Signer (domain-separated, ctx empty),
    // independently cross-checked with OpenSSL in the pinned vectors below.
    let sig = expanded.sign_internal(&[&message], &ml_dsa::B32::default());
    assert_eq!(
        hex_of(sig.encode().as_slice()),
        fips_acvp::ML_DSA_SIGGEN_SIGNATURE
    );
    assert!(expanded.verifying_key().verify_internal(&message, &sig));

    // ML-DSA-65 sigVer (ACVP vsId 42, tgId 2): valid vector passes, malformed
    // hint vector fails (decode or verify).
    let pk_bytes = hex_bytes(fips_acvp::ML_DSA_SIGVER_PK);
    let pk_enc = ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(pk_bytes.as_slice()).unwrap();
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&pk_enc);
    let verify = |msg: &str, sig_hex: &str| -> bool {
        let msg = hex_bytes(msg);
        let sig_bytes = hex_bytes(sig_hex);
        let Ok(sig) = MlDsaSignature::<MlDsa65>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        // ACVP sigVer exercises ML-DSA.Verify_internal.
        vk.verify_internal(&msg, &sig)
    };
    assert!(verify(
        fips_acvp::ML_DSA_SIGVER_VALID_MESSAGE,
        fips_acvp::ML_DSA_SIGVER_VALID_SIGNATURE
    ));
    assert!(!verify(
        fips_acvp::ML_DSA_SIGVER_BAD_MESSAGE,
        fips_acvp::ML_DSA_SIGVER_BAD_SIGNATURE
    ));
}

use peergent_core::EndpointDescriptor;
use peergent_crypto::{
    Identity, MAX_INVITE_CODE_BYTES, SignatureDomain, WORDLIST, b64url_decode, b64url_encode,
    channel_auth_responder_bytes, create_invite, derive_sas, pair_confirm_signing_bytes,
    pair_open_signing_bytes, verify_hybrid_signature,
};
use sha2::{Digest, Sha256};

fn fixed_identity() -> Identity {
    Identity::from_secret_material(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 64]).unwrap()
}

#[test]
fn pinned_identity_vector() {
    let alice = fixed_identity();
    assert_eq!(alice.agent_id(), v3::IDENTITY_AGENT_ID);
    assert_eq!(
        b64url_encode(alice.ed25519_public()),
        v3::IDENTITY_ED25519_PUB
    );
    assert_eq!(
        b64url_encode(alice.x25519_public()),
        v3::IDENTITY_X25519_PUB
    );
    assert_eq!(
        b64url_encode(alice.ml_dsa_public()),
        v3::IDENTITY_ML_DSA_PUB
    );
    assert_eq!(
        b64url_encode(alice.ml_kem_public()),
        v3::IDENTITY_ML_KEM_PUB
    );
    assert_eq!(b64url_decode(v3::IDENTITY_ML_DSA_PUB).unwrap().len(), 1952);
    assert_eq!(b64url_decode(v3::IDENTITY_ML_KEM_PUB).unwrap().len(), 1184);
}

#[test]
fn pinned_hybrid_signature_vectors() {
    let alice = fixed_identity();
    let msg = b"peergent/test-vector/v3";
    let expected: [(SignatureDomain, &str, &str); 5] = [
        (
            SignatureDomain::Invite,
            v3::SIG_INVITE_ED25519,
            v3::SIG_INVITE_ML_DSA,
        ),
        (
            SignatureDomain::PairOpen,
            v3::SIG_PAIR_OPEN_ED25519,
            v3::SIG_PAIR_OPEN_ML_DSA,
        ),
        (
            SignatureDomain::PairConfirm,
            v3::SIG_PAIR_CONFIRM_ED25519,
            v3::SIG_PAIR_CONFIRM_ML_DSA,
        ),
        (
            SignatureDomain::Envelope,
            v3::SIG_ENVELOPE_ED25519,
            v3::SIG_ENVELOPE_ML_DSA,
        ),
        (
            SignatureDomain::ChannelAuth,
            v3::SIG_CHANNEL_AUTH_ED25519,
            v3::SIG_CHANNEL_AUTH_ML_DSA,
        ),
    ];
    for (domain, ed, ml) in expected {
        let sig = alice.sign(domain, msg);
        assert_eq!(
            sig.ed25519,
            ed,
            "ed25519 vector drift for {}",
            domain.purpose()
        );
        assert_eq!(
            sig.ml_dsa,
            ml,
            "ml-dsa vector drift for {}",
            domain.purpose()
        );
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            domain,
            msg,
            &sig,
        )
        .unwrap();
    }
}

#[test]
fn pinned_transcripts_channel_auth_sas_and_invite_size() {
    let alice = fixed_identity();
    let binding = [0x42u8; 32];
    assert_eq!(
        hex::encode(pair_open_signing_bytes(&binding, &"0".repeat(64))),
        v3::PAIR_OPEN_TRANSCRIPT_HEX
    );
    assert_eq!(
        hex::encode(pair_confirm_signing_bytes(&binding, "rel-test")),
        v3::PAIR_CONFIRM_TRANSCRIPT_HEX
    );
    let channel_auth = channel_auth_responder_bytes(&binding);
    assert_eq!(hex::encode(&channel_auth), v3::CHANNEL_AUTH_TRANSCRIPT_HEX);
    let sig = alice.sign(SignatureDomain::ChannelAuth, &channel_auth);
    assert_eq!(sig.ed25519, v3::CHANNEL_AUTH_SIG_ED25519);
    assert_eq!(sig.ml_dsa, v3::CHANNEL_AUTH_SIG_ML_DSA);
    verify_hybrid_signature(
        &alice.ed25519_public(),
        &alice.ml_dsa_public(),
        SignatureDomain::ChannelAuth,
        &channel_auth,
        &sig,
    )
    .unwrap();

    // SAS v3 pinned vector and difference from the v2 derivation.
    let sas = derive_sas(&[0x42u8; 32]);
    assert_eq!(sas.digits, v3::SAS_V3_DIGITS);
    assert_eq!(sas.words.join(","), v3::SAS_V3_WORDS);
    let mut h = Sha256::new();
    h.update(b"peergent/sas/v1\0");
    h.update([0x42u8; 32]);
    let d = h.finalize();
    let v2_number = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    let v2_words = format!(
        "{},{}",
        WORDLIST[usize::from(d[4]) & 63],
        WORDLIST[usize::from(d[5]) & 63]
    );
    assert_eq!(sas.digits, "427126");
    assert_eq!(v2_number, 328942);
    assert_eq!(v2_words, "breeze,april");
    assert_ne!(sas.digits, format!("{v2_number:06}"));

    // Measured v3 invite size with the fixed identity and one TCP endpoint:
    // 12,281 bytes base64url code (12,232-byte payload part = 9,174-byte JSON).
    let (code, _) = create_invite(
        &alice,
        "Alice",
        &[EndpointDescriptor::tcp("127.0.0.1:7777")],
        "rel-vector",
        10_000,
        1_000_000,
        false,
    )
    .unwrap();
    assert_eq!(code.len(), v3::INVITE_CODE_LEN.parse::<usize>().unwrap());
    assert_eq!(code.len(), 12_281);
    assert_eq!(
        code.split('.').nth(1).unwrap().len(),
        v3::INVITE_PAYLOAD_LEN.parse::<usize>().unwrap()
    );
    assert!(code.len() <= MAX_INVITE_CODE_BYTES);
    assert_eq!(
        b64url_decode(code.split('.').nth(1).unwrap())
            .unwrap()
            .len(),
        9_174
    );
}

#[test]
fn seeded_malformed_v3_parsing_inputs_never_panic() {
    use peergent_core::HybridSignature;
    use peergent_crypto::{InvitePayload, PublicIdentity, decode_invite};

    let valid = create_invite(
        &fixed_identity(),
        "Alice",
        &[EndpointDescriptor::tcp("127.0.0.1:7777")],
        "rel-seeded",
        60_000,
        1_000_000,
        false,
    )
    .unwrap()
    .0;
    let valid_bytes = valid.as_bytes();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        let mut x = state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state = x;
        x
    };
    for _ in 0..400 {
        let len = (next() as usize) % 384;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = serde_json::from_slice::<HybridSignature>(&bytes);
        let _ = serde_json::from_slice::<InvitePayload>(&bytes);
        let _ = serde_json::from_slice::<PublicIdentity>(&bytes);

        // Arbitrary printable strings exercise prefix/size/base64/JSON errors.
        let ascii: String = bytes.iter().map(|b| char::from(32 + (b % 95))).collect();
        let _ = decode_invite(&ascii);

        // Mutate/truncate a valid invite code and schema-less JSON shapes.
        let mut mutated = valid_bytes.to_vec();
        let pos = (next() as usize) % mutated.len();
        mutated[pos] = 32 + (next() as u8 % 95);
        let cut = (next() as usize) % (mutated.len() + 1);
        mutated.truncate(cut);
        if let Ok(text) = std::str::from_utf8(&mutated) {
            let _ = decode_invite(text);
        }
        let shape = format!(
            "{{\"v\":{},\"sig\":{{\"ed25519\":\"{}\",\"ml_dsa\":\"{}\"}}}}",
            next() % 6,
            "A".repeat((next() as usize) % 24),
            "B".repeat((next() as usize) % 24),
        );
        let _ = serde_json::from_str::<HybridSignature>(&shape);
        let _ = serde_json::from_str::<InvitePayload>(&shape);
        let _ = serde_json::from_str::<PublicIdentity>(&shape);
        let _ = decode_invite(&format!("peergent://pair#{shape}"));
    }
}
