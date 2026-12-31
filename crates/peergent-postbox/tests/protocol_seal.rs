use peergent_core::{HybridSignature, MessageEnvelope, MessageKind, Part};
use peergent_crypto::{
    Identity, PostboxAadFields, PostboxKeyContext, SignatureDomain, b64url_decode, b64url_encode,
    postbox_routing_id, postbox_routing_secret, postbox_seal, verify_hybrid_signature,
};
use peergent_postbox::{
    POSTBOX_CLOCK_SKEW_MS, POSTBOX_MAX_TTL_MS, POSTBOX_ROUTING_EPOCH_MS, PostboxError,
    PostboxErrorCode, PostboxOpenError, PostboxPlaintext, PostboxRecord, decode_deposit_id,
    decode_routing_id, open_record, routing_window, seal_envelope,
};

const REL: &str = "rel_0123456789abcdef";
const GEN: u64 = 7;

fn signed_envelope(
    from: &Identity,
    to: &Identity,
    ts_ms: u64,
    parts: Vec<Part>,
) -> MessageEnvelope {
    let mut envelope = MessageEnvelope::new(
        REL,
        GEN,
        "conv-test",
        from.agent_id(),
        to.agent_id(),
        ts_ms,
        MessageKind::Message,
        parts,
    );
    envelope.sig = from.sign(
        SignatureDomain::Envelope,
        &envelope.signing_bytes().unwrap(),
    );
    envelope
}

fn text_envelope(from: &Identity, to: &Identity, ts_ms: u64, text: &str) -> MessageEnvelope {
    signed_envelope(
        from,
        to,
        ts_ms,
        vec![Part::Text {
            text: text.to_string(),
        }],
    )
}

fn window_for(sender: &Identity, recipient: &Identity, now_ms: u64) -> Vec<String> {
    routing_window(recipient, &sender.x25519_public(), REL, GEN, now_ms).unwrap()
}

fn expected_window_ids(
    sender: &Identity,
    recipient: &Identity,
    start_epoch: u64,
    end_epoch: u64,
) -> Vec<String> {
    let secret =
        postbox_routing_secret(&sender.x25519_secret_bytes(), &recipient.x25519_public()).unwrap();
    (start_epoch..=end_epoch)
        .map(|epoch| postbox_routing_id(&secret, REL, GEN, epoch))
        .collect()
}

fn craft_record(
    recipient: &Identity,
    sender_agent_id: &str,
    routing_id: &str,
    deposit_raw: [u8; 16],
    expires_record: u64,
    plaintext: &PostboxPlaintext,
) -> PostboxRecord {
    craft_record_raw(
        recipient,
        sender_agent_id,
        routing_id,
        deposit_raw,
        expires_record,
        &serde_json::to_vec(plaintext).unwrap(),
    )
}

fn craft_record_raw(
    recipient: &Identity,
    sender_agent_id: &str,
    routing_id: &str,
    deposit_raw: [u8; 16],
    expires_record: u64,
    plaintext_bytes: &[u8],
) -> PostboxRecord {
    let fields = PostboxAadFields {
        version: 1,
        routing_id: decode_routing_id(routing_id).unwrap(),
        deposit_id: deposit_raw,
        expires_at_ms: expires_record,
    };
    let context = PostboxKeyContext {
        sender_agent_id,
        recipient_agent_id: recipient.agent_id(),
        relationship_id: REL,
        generation: GEN,
    };
    let sealed = postbox_seal(
        &recipient.x25519_public(),
        &context,
        &fields,
        plaintext_bytes,
    )
    .unwrap();
    PostboxRecord {
        v: 1,
        routing_id: routing_id.to_string(),
        deposit_id: b64url_encode(deposit_raw),
        expires_at_ms: expires_record,
        ephemeral_pub: b64url_encode(sealed.ephemeral_pub),
        nonce: b64url_encode(sealed.nonce),
        ciphertext: b64url_encode(&sealed.ciphertext),
    }
}

fn current_routing_id(sender: &Identity, recipient: &Identity, now_ms: u64) -> String {
    let secret =
        postbox_routing_secret(&sender.x25519_secret_bytes(), &recipient.x25519_public()).unwrap();
    postbox_routing_id(&secret, REL, GEN, now_ms / POSTBOX_ROUTING_EPOCH_MS)
}

#[test]
fn routing_window_matches_independent_derivation_and_handles_boundaries() {
    let alice = Identity::generate();
    let bob = Identity::generate();

    // Tiny logical now must saturate at epoch 0 and include the future epoch.
    assert_eq!(
        window_for(&alice, &bob, 0),
        expected_window_ids(&alice, &bob, 0, 1)
    );
    assert_eq!(
        window_for(&alice, &bob, POSTBOX_ROUTING_EPOCH_MS - 1),
        expected_window_ids(&alice, &bob, 0, 1)
    );
    assert_eq!(
        window_for(&alice, &bob, POSTBOX_ROUTING_EPOCH_MS),
        expected_window_ids(&alice, &bob, 0, 2)
    );
    assert_eq!(
        window_for(&alice, &bob, 4 * POSTBOX_ROUTING_EPOCH_MS),
        expected_window_ids(&alice, &bob, 0, 5)
    );
    assert_eq!(
        window_for(&alice, &bob, 10 * POSTBOX_ROUTING_EPOCH_MS + 12_345),
        expected_window_ids(&alice, &bob, 6, 11)
    );
    for now in [
        0,
        1_000,
        POSTBOX_ROUTING_EPOCH_MS * 3 - 1,
        POSTBOX_ROUTING_EPOCH_MS * 3,
        POSTBOX_ROUTING_EPOCH_MS * 30 + 1,
        u64::MAX / 2,
    ] {
        let window = window_for(&alice, &bob, now);
        assert!(!window.is_empty());
        assert!(window.len() <= 8, "window must never exceed the fetch cap");
        assert_eq!(
            window.len(),
            window
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
        );
    }

    // Low-order pinned peer key is rejected permanently.
    let err = routing_window(&bob, &[0u8; 32], REL, GEN, 0).unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::InvalidRecord));
}

#[test]
fn routing_window_covers_record_until_expiry_and_future_epoch_skew() {
    let alice = Identity::generate();
    let bob = Identity::generate();

    let now_send = 3 * POSTBOX_ROUTING_EPOCH_MS + POSTBOX_ROUTING_EPOCH_MS - 1_000;
    let envelope = text_envelope(&alice, &bob, now_send, "ttl coverage");
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        now_send,
    )
    .unwrap();
    assert_eq!(record.expires_at_ms, now_send + POSTBOX_MAX_TTL_MS);
    let mut checked = 0;
    for step in 0..=72 {
        let now_recv = now_send + step * 60 * 60 * 1000;
        if now_recv >= record.expires_at_ms {
            break;
        }
        let window = window_for(&alice, &bob, now_recv);
        assert!(
            window.contains(&record.routing_id),
            "window must contain record routing id at +{step}h"
        );
        assert!(window.len() <= 8);
        checked += 1;
    }
    assert_eq!(checked, 72);

    // Sender clock one epoch boundary ahead of recipient (within allowed skew):
    // recipient's window includes the future epoch so it still finds the record.
    let now_send = 4 * POSTBOX_ROUTING_EPOCH_MS + 1_000;
    let now_recv = 4 * POSTBOX_ROUTING_EPOCH_MS - 1_000;
    let envelope = text_envelope(&alice, &bob, now_send, "future epoch");
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        now_send,
    )
    .unwrap();
    let window = window_for(&alice, &bob, now_recv);
    assert!(window.contains(&record.routing_id));
    let opened = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now_recv,
    )
    .unwrap();
    assert_eq!(opened, envelope);
}

#[test]
fn seal_open_roundtrip_tiny_clock_and_expiry_handling() {
    let alice = Identity::generate();
    let bob = Identity::generate();

    // now = 0 must work end to end.
    let envelope = text_envelope(&alice, &bob, 0, "epoch zero");
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        0,
    )
    .unwrap();
    let window = window_for(&alice, &bob, 0);
    assert_eq!(
        open_record(
            &bob,
            alice.agent_id(),
            &alice.x25519_public(),
            REL,
            GEN,
            &record,
            &window,
            0,
        )
        .unwrap(),
        envelope
    );

    // Envelope-level expiry earlier than the TTL cap is preserved.
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS + 5_000;
    let mut expiring = text_envelope(&alice, &bob, now, "expires soon");
    expiring.expires_at_ms = Some(now + 60_000);
    expiring.sig = alice.sign(
        SignatureDomain::Envelope,
        &expiring.signing_bytes().unwrap(),
    );
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &expiring,
        now,
    )
    .unwrap();
    assert_eq!(record.expires_at_ms, now + 60_000);
    let window = window_for(&alice, &bob, now + 59_999);
    assert_eq!(
        open_record(
            &bob,
            alice.agent_id(),
            &alice.x25519_public(),
            REL,
            GEN,
            &record,
            &window,
            now + 59_999,
        )
        .unwrap(),
        expiring
    );
    let late_window = window_for(&alice, &bob, now + 60_000);
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &late_window,
        now + 60_000,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::Expired);
    assert_eq!(err.code(), "expired");
}

#[test]
fn seal_rejects_bad_context_expiry_oversize_and_low_order_keys() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let carol = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS;
    let envelope = text_envelope(&alice, &bob, now, "context");

    // Wrong recipient id.
    let err = seal_envelope(
        &alice,
        carol.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::InvalidRecord));
    // Wrong relationship id.
    assert_eq!(
        seal_envelope(
            &alice,
            bob.agent_id(),
            &bob.x25519_public(),
            "rel_other",
            GEN,
            &envelope,
            now
        )
        .unwrap_err(),
        PostboxError::Server(PostboxErrorCode::InvalidRecord)
    );
    // Wrong generation.
    assert_eq!(
        seal_envelope(
            &alice,
            bob.agent_id(),
            &bob.x25519_public(),
            REL,
            GEN + 1,
            &envelope,
            now
        )
        .unwrap_err(),
        PostboxError::Server(PostboxErrorCode::InvalidRecord)
    );
    // Low-order recipient X25519 key.
    assert_eq!(
        seal_envelope(&alice, bob.agent_id(), &[0u8; 32], REL, GEN, &envelope, now).unwrap_err(),
        PostboxError::Server(PostboxErrorCode::InvalidRecord)
    );

    // Non-v3 envelope is rejected at seal time (fail fast instead of only
    // producing a record that open_record would reject as invalid_plaintext).
    let mut wrong_version = text_envelope(&alice, &bob, now, "bad-version");
    wrong_version.v = 2;
    assert_eq!(
        seal_envelope(
            &alice,
            bob.agent_id(),
            &bob.x25519_public(),
            REL,
            GEN,
            &wrong_version,
            now,
        )
        .unwrap_err(),
        PostboxError::Server(PostboxErrorCode::InvalidRecord)
    );

    // Envelope already expired.
    let mut expired = text_envelope(&alice, &bob, now, "expired");
    expired.expires_at_ms = Some(now);
    let err = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &expired,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::Expired));

    // Plaintext over 64 KiB is rejected as RecordTooLarge.
    let huge = text_envelope(&alice, &bob, now, &"a".repeat(70_000));
    let err = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &huge,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxError::Server(PostboxErrorCode::RecordTooLarge));
    assert!(!err.is_retryable());
}

#[test]
fn open_record_rejects_tampering_wrong_context_and_malformed_records() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let carol = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS + 5_000;
    let envelope = text_envelope(&alice, &bob, now, "secret payload");
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        now,
    )
    .unwrap();
    let window = window_for(&alice, &bob, now);

    let open = |candidate: &PostboxRecord, window: &[String]| {
        open_record(
            &bob,
            alice.agent_id(),
            &alice.x25519_public(),
            REL,
            GEN,
            candidate,
            window,
            now,
        )
    };

    // Tampered ciphertext, nonce, ephemeral pub, expiry, deposit ID.
    let mut tampered = record.clone();
    let mut cipher = b64url_decode(&record.ciphertext).unwrap();
    cipher[0] ^= 1;
    tampered.ciphertext = b64url_encode(&cipher);
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    let mut tampered = record.clone();
    let mut nonce = b64url_decode(&record.nonce).unwrap();
    nonce[0] ^= 1;
    tampered.nonce = b64url_encode(&nonce);
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    let mut tampered = record.clone();
    tampered.ephemeral_pub = b64url_encode([9u8; 32]);
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    let mut tampered = record.clone();
    tampered.expires_at_ms += 1;
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    let mut tampered = record.clone();
    tampered.deposit_id = b64url_encode([9u8; 16]);
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    // Different routing ID inside the window passes routing checks but fails AAD.
    let other_window_id = window
        .iter()
        .find(|id| **id != record.routing_id)
        .unwrap()
        .clone();
    let mut tampered = record.clone();
    tampered.routing_id = other_window_id;
    assert_eq!(
        open(&tampered, &window).unwrap_err(),
        PostboxOpenError::DecryptFailed
    );

    // Routing ID outside the window is rejected before decryption even if the
    // caller's expected list wrongly includes it.
    let bogus_routing = b64url_encode([9u8; 16]);
    let mut bogus = record.clone();
    bogus.routing_id = bogus_routing.clone();
    assert_eq!(
        open(&bogus, &window).unwrap_err(),
        PostboxOpenError::RoutingMismatch
    );
    assert_eq!(
        open(&bogus, &[bogus_routing]).unwrap_err(),
        PostboxOpenError::RoutingMismatch
    );
    assert_eq!(
        open(&record, &[]).unwrap_err(),
        PostboxOpenError::RoutingMismatch
    );

    // Wrong recipient identity derives a different window.
    let err = open_record(
        &carol,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::RoutingMismatch);

    // Wrong sender agent id binds the key context and fails decryption.
    let err = open_record(
        &bob,
        carol.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::DecryptFailed);

    // Wrong sender static key, relationship, or generation changes the window.
    let err = open_record(
        &bob,
        alice.agent_id(),
        &carol.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::RoutingMismatch);
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        "rel_other",
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::RoutingMismatch);
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN + 1,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::RoutingMismatch);

    // Version mismatch and structural failures.
    let mut bad = record.clone();
    bad.v = 2;
    assert_eq!(
        open(&bad, &window).unwrap_err(),
        PostboxOpenError::InvalidRecord(PostboxErrorCode::UnsupportedVersion)
    );
    assert_eq!(open(&bad, &window).unwrap_err().code(), "invalid_record");
    let mut bad = record.clone();
    bad.nonce = "not-base64".to_string();
    assert_eq!(
        open(&bad, &window).unwrap_err(),
        PostboxOpenError::InvalidRecord(PostboxErrorCode::InvalidRecord)
    );
    let mut bad = record.clone();
    bad.ciphertext = b64url_encode(vec![0u8; 65_553]);
    assert_eq!(
        open(&bad, &window).unwrap_err(),
        PostboxOpenError::InvalidRecord(PostboxErrorCode::RecordTooLarge)
    );
    let mut low_order = record.clone();
    low_order.ephemeral_pub = b64url_encode([0u8; 32]);
    assert_eq!(
        open(&low_order, &window).unwrap_err(),
        PostboxOpenError::InvalidRecord(PostboxErrorCode::InvalidRecord)
    );
}

#[test]
fn aead_valid_forged_envelope_decrypts_but_fails_signature_verification() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS;
    let envelope = text_envelope(&alice, &bob, now, "authentic");
    let record = seal_envelope(
        &alice,
        bob.agent_id(),
        &bob.x25519_public(),
        REL,
        GEN,
        &envelope,
        now,
    )
    .unwrap();
    let window = window_for(&alice, &bob, now);

    // Anyone knowing public context and an observed routing ID can build an
    // AEAD-valid record: AEAD authenticates the recipient/context, not sender.
    let mut forged_envelope = envelope.clone();
    forged_envelope.sig =
        HybridSignature::new(b64url_encode([7u8; 64]), b64url_encode([8u8; 3309]));
    let plaintext = PostboxPlaintext {
        v: 1,
        expires_at_ms: record.expires_at_ms,
        envelope: forged_envelope.clone(),
    };
    let forged = craft_record(
        &bob,
        alice.agent_id(),
        &record.routing_id,
        [7u8; 16],
        record.expires_at_ms,
        &plaintext,
    );
    let opened = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &forged,
        &window,
        now,
    )
    .unwrap();
    assert_eq!(opened, forged_envelope);
    assert!(
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Envelope,
            &opened.signing_bytes().unwrap(),
            &opened.sig
        )
        .is_err()
    );
    // The authentic record's signature verifies, proving the contrast.
    assert!(
        verify_hybrid_signature(
            &alice.ed25519_public(),
            &alice.ml_dsa_public(),
            SignatureDomain::Envelope,
            &envelope.signing_bytes().unwrap(),
            &envelope.sig
        )
        .is_ok()
    );
}

#[test]
fn open_rejects_plaintext_expiry_mismatch_outer_expiry_inconsistency_and_ttl_bound() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS + 5_000;
    let routing_id = current_routing_id(&alice, &bob, now);
    let window = window_for(&alice, &bob, now);

    let envelope = text_envelope(&alice, &bob, now, "expiry rules");
    let record_expires = now + 1_000;

    // Plaintext expiry differs from outer record expiry (AAD matches outer).
    let mismatch = PostboxPlaintext {
        v: 1,
        expires_at_ms: record_expires + 1,
        envelope: envelope.clone(),
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [1u8; 16],
        record_expires,
        &mismatch,
    );
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::InvalidPlaintext);
    assert_eq!(err.code(), "invalid_plaintext");

    // Envelope expiry earlier than the sealed plaintext/outer expiry.
    let mut short_envelope = envelope.clone();
    short_envelope.expires_at_ms = Some(record_expires - 1);
    let plaintext = PostboxPlaintext {
        v: 1,
        expires_at_ms: record_expires,
        envelope: short_envelope,
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [2u8; 16],
        record_expires,
        &plaintext,
    );
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::InvalidPlaintext);

    // Outer expiry exceeds envelope.ts_ms + MAX_TTL + 2*SKEW.
    let mut old_envelope = text_envelope(&alice, &bob, now - 2 * POSTBOX_MAX_TTL_MS, "old ts");
    old_envelope.expires_at_ms = None;
    let plaintext = PostboxPlaintext {
        v: 1,
        expires_at_ms: record_expires,
        envelope: old_envelope,
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [3u8; 16],
        record_expires,
        &plaintext,
    );
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::InvalidPlaintext);

    // Plaintext version other than 1.
    let plaintext = PostboxPlaintext {
        v: 2,
        expires_at_ms: record_expires,
        envelope: envelope.clone(),
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [4u8; 16],
        record_expires,
        &plaintext,
    );
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::InvalidPlaintext);

    // Sanity: the same envelope with consistent expiry opens.
    let plaintext = PostboxPlaintext {
        v: 1,
        expires_at_ms: record_expires,
        envelope: envelope.clone(),
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [5u8; 16],
        record_expires,
        &plaintext,
    );
    assert_eq!(
        open_record(
            &bob,
            alice.agent_id(),
            &alice.x25519_public(),
            REL,
            GEN,
            &record,
            &window,
            now,
        )
        .unwrap(),
        envelope
    );

    // A record whose outer expiry is beyond now + TTL is still openable only if
    // consistent with envelope.ts_ms + TTL + 2*SKEW; here it exceeds that bound.
    let far_expiry = now + POSTBOX_MAX_TTL_MS + POSTBOX_CLOCK_SKEW_MS * 2 + 1;
    let plaintext = PostboxPlaintext {
        v: 1,
        expires_at_ms: far_expiry,
        envelope: envelope.clone(),
    };
    let record = craft_record(
        &bob,
        alice.agent_id(),
        &routing_id,
        [6u8; 16],
        far_expiry,
        &plaintext,
    );
    let err = open_record(
        &bob,
        alice.agent_id(),
        &alice.x25519_public(),
        REL,
        GEN,
        &record,
        &window,
        now,
    )
    .unwrap_err();
    assert_eq!(err, PostboxOpenError::InvalidPlaintext);
    let _ = decode_deposit_id(&record.deposit_id).unwrap();
}

#[test]
fn open_rejects_legacy_and_non_v3_envelope_plaintext_as_invalid_plaintext() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS + 5_000;
    let routing_id = current_routing_id(&alice, &bob, now);
    let window = window_for(&alice, &bob, now);
    let expires_record = now + 60_000;

    // A sealed plaintext carrying a legacy v1 envelope (string sig).
    let legacy = serde_json::json!({
        "v": 1,
        "expires_at_ms": expires_record,
        "envelope": {
            "v": 1,
            "id": "m-legacy",
            "rel": REL,
            "generation": GEN,
            "conv": "conv-test",
            "from": alice.agent_id(),
            "to": bob.agent_id(),
            "ts_ms": now,
            "kind": "message",
            "parts": [{"type": "text", "text": "legacy"}],
            "in_reply_to": null,
            "expires_at_ms": null,
            "sig": "bGVnYWN5LXNpZw"
        }
    });
    let owned = text_envelope(&alice, &bob, now, "v3");
    let mut v2_envelope = owned.clone();
    v2_envelope.v = 2;
    let non_v3 = serde_json::json!({
        "v": 1,
        "expires_at_ms": expires_record,
        "envelope": v2_envelope,
    });
    for (label, plaintext) in [("legacy", legacy), ("non_v3", non_v3)] {
        let record = craft_record_raw(
            &bob,
            alice.agent_id(),
            &routing_id,
            [7u8; 16],
            expires_record,
            &serde_json::to_vec(&plaintext).unwrap(),
        );
        let err = open_record(
            &bob,
            alice.agent_id(),
            &alice.x25519_public(),
            REL,
            GEN,
            &record,
            &window,
            now,
        )
        .unwrap_err();
        assert!(
            matches!(err, PostboxOpenError::InvalidPlaintext),
            "{label}: unexpected {err:?}"
        );
        assert_eq!(err.code(), "invalid_plaintext", "{label}");
    }
}

#[test]
fn seeded_malformed_plaintext_json_never_panics() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let now = 10 * POSTBOX_ROUTING_EPOCH_MS + 5_000;
    let valid = PostboxPlaintext {
        v: 1,
        expires_at_ms: now + 60_000,
        envelope: text_envelope(&alice, &bob, now, "valid"),
    };
    let valid_bytes = serde_json::to_vec(&valid).unwrap();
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
        let _ = serde_json::from_slice::<PostboxPlaintext>(&bytes);

        let ascii: String = bytes.iter().map(|b| char::from(32 + (b % 95))).collect();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&ascii)
            && let Ok(plaintext) = serde_json::from_value::<PostboxPlaintext>(value)
        {
            let _ = plaintext.envelope.validate_basic(0);
            let _ = serde_json::to_vec(&plaintext);
        }

        let mut mutated = valid_bytes.clone();
        let pos = (next() as usize) % mutated.len();
        mutated[pos] = next() as u8;
        let cut = (next() as usize) % (mutated.len() + 1);
        mutated.truncate(cut);
        if let Ok(plaintext) = serde_json::from_slice::<PostboxPlaintext>(&mutated) {
            let _ = plaintext.envelope.validate_basic(0);
            let _ = serde_json::to_vec(&plaintext);
        }
    }
}

#[test]
fn seeded_malformed_postbox_request_response_and_record_never_panic() {
    use peergent_postbox::protocol::{
        PostboxRecord, PostboxRequest, PostboxResponse, validate_record_shape, validate_request,
    };
    let mut state = 0xa5a5_5a5a_1234_5678u64;
    let mut next = || {
        let mut x = state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state = x;
        x
    };
    let valid_req = serde_json::to_vec(&serde_json::json!({
        "op": "fetch", "v": 1, "routing_ids": ["AAAA"]
    }))
    .unwrap();
    for _ in 0..400 {
        let len = (next() as usize) % 256;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        let _ = serde_json::from_slice::<PostboxRequest>(&bytes);
        let _ = serde_json::from_slice::<PostboxResponse>(&bytes);
        let _ = serde_json::from_slice::<PostboxRecord>(&bytes);
        let _ = validate_record_shape(&PostboxRecord {
            v: next() as u8,
            routing_id: String::new(),
            deposit_id: String::new(),
            expires_at_ms: next(),
            ephemeral_pub: String::new(),
            nonce: String::new(),
            ciphertext: String::new(),
        });
        let mut mutated = valid_req.clone();
        let pos = (next() as usize) % mutated.len();
        mutated[pos] = next() as u8;
        let cut = (next() as usize) % (mutated.len() + 1);
        mutated.truncate(cut);
        if let Ok(request) = serde_json::from_slice::<PostboxRequest>(&mutated) {
            let _ = validate_request(&request);
            let _ = serde_json::to_vec(&request);
        }
    }
}
