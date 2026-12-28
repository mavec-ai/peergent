use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use peergent::{
    AuthenticatedPeer, Daemon, DaemonError, EndpointDescriptor, PairingHost, ResolveOutcome,
    StoredRelationship, SubmitOutcome, TransportListener, verify_inbound_envelope,
};
use peergent_core::{
    ApprovalStatus, Capability, MessageEnvelope, MessageKind, Part, Relationship,
    RelationshipState, RuleEffect, TrustPreset,
};
use peergent_crypto::{Identity, SignatureDomain, b64url_encode};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use tempfile::TempDir;

const PASS: &str = "correct horse battery staple";

fn approve_citation(daemon: &Daemon, approval_id: &str, now: u64) -> &'static [String] {
    let approval = daemon
        .approval(approval_id)
        .unwrap()
        .expect("approval must exist for test citation");
    let message = daemon
        .record_user_message(
            &approval.peer_agent_id,
            "Yes, approve and send it.",
            peergent_core::UserMessageKind::ApprovalReply,
            Some(approval_id),
            None,
            now,
        )
        .unwrap();
    Box::leak(vec![message.id].into_boxed_slice())
}

#[derive(Default)]
struct QueueModel {
    responses: Mutex<VecDeque<Result<String, LlmError>>>,
}

impl QueueModel {
    fn push(&self, raw: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Ok(raw.to_string()));
    }

    fn push_err(&self, message: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Err(LlmError::Model(message.to_string())));
    }
}

impl ChatModel for QueueModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(LlmError::Model("no scripted response".to_string())))
    }
}

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

async fn pair(
    a: &Daemon,
    b: &Daemon,
    display_a: &str,
) -> (PairingHost, TransportListener, PeergentPair) {
    let host = PairingHost::start(
        a,
        "127.0.0.1:0",
        display_a,
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    let rel_a = host_result.unwrap();
    let rel_b = join_result.unwrap();
    (host, b_listener, PeergentPair { rel_a, rel_b })
}

struct PeergentPair {
    rel_a: StoredRelationship,
    rel_b: StoredRelationship,
}

#[tokio::test]
async fn pair_hold_approve_deliver_flow() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (host, b_listener, pair) = pair(&a, &b, "Alice").await;

    assert_eq!(pair.rel_a.relationship.state, RelationshipState::Active);
    assert_eq!(pair.rel_a.relationship.peer_agent_id, b.agent_id());
    assert_eq!(pair.rel_b.relationship.peer_agent_id, a.agent_id());
    assert_eq!(pair.rel_a.relationship.preset, TrustPreset::Restricted);
    assert_eq!(pair.rel_a.relationship.id, pair.rel_b.relationship.id);
    assert_eq!(a.list_peers().unwrap().len(), 1);
    assert_eq!(b.list_peers().unwrap().len(), 1);

    let outcome = a
        .submit_draft(
            b.agent_id(),
            vec![text("Which evenings work next week?")],
            "Coordinate dinner with Bob",
            10_000,
        )
        .await
        .unwrap();
    let approval_id = match outcome {
        SubmitOutcome::Held {
            approval_id,
            reason,
        } => {
            assert!(reason.to_lowercase().contains("no reviewer"));
            approval_id
        }
        other => panic!("expected Held, got {other:?}"),
    };
    let pending = a.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval_id);
    assert_eq!(pending[0].status, ApprovalStatus::Pending);
    assert_eq!(
        pending[0].draft.parts,
        vec![text("Which evenings work next week?")]
    );
    assert!(b.messages(a.agent_id()).unwrap().is_empty());

    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 11_000),
            Some("approved by Alice"),
            11_000
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(3))
    );
    let resolved = resolved.unwrap();
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    let inbound = inbound.unwrap();
    assert!(!inbound.duplicate);
    assert_eq!(inbound.envelope.from, a.agent_id());
    assert_eq!(inbound.envelope.to, b.agent_id());

    let messages = b.messages(a.agent_id()).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(
        messages[0].envelope.parts(),
        vec![text("Which evenings work next week?")]
    );
    assert!(a.pending_approvals().unwrap().is_empty());
    let audit_a: Vec<String> = a
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| entry.event)
        .collect();
    for expected in [
        "identity_created",
        "pairing_completed",
        "draft_held",
        "approval_approved",
        "draft_sent",
    ] {
        assert!(
            audit_a.contains(&expected.to_string()),
            "missing audit event {expected}"
        );
    }
    assert!(a.audit_verify().unwrap() >= 5);
    assert!(b.audit_verify().unwrap() >= 3);
    drop(host);
}

#[tokio::test]
async fn sas_rejected_by_invitee_leaves_nothing_paired() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();

    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| false)
    );
    assert!(matches!(join_result, Err(DaemonError::SasRejected)));
    assert!(matches!(host_result, Err(DaemonError::PeerRejected(_))));
    assert!(a.list_peers().unwrap().is_empty());
    assert!(b.list_peers().unwrap().is_empty());
}

#[tokio::test]
async fn sas_rejected_by_host_leaves_nothing_paired() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();

    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| false),
        b.join_invite(&code, &b_addr, |_| true)
    );
    assert!(matches!(host_result, Err(DaemonError::SasRejected)));
    assert!(matches!(join_result, Err(DaemonError::PeerRejected(_))));
    assert!(a.list_peers().unwrap().is_empty());
    assert!(b.list_peers().unwrap().is_empty());
}

#[tokio::test]
async fn invite_is_single_use() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_dc, c) = init("Carol");
    let (host, _b_listener, _pair) = pair(&a, &b, "Alice").await;
    let code = host.invite_code().to_string();
    let c_listener = c.secure_listener("127.0.0.1:0").await.unwrap();
    let c_addr = c_listener.tcp_local_addr().unwrap().to_string();

    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        c.join_invite(&code, &c_addr, |_| true)
    );
    assert!(matches!(host_result, Err(DaemonError::InviteUnavailable)));
    assert!(matches!(join_result, Err(DaemonError::PeerRejected(_))));
    assert_eq!(c.list_peers().unwrap().len(), 0);
    assert_eq!(a.list_peers().unwrap().len(), 1);
}

#[tokio::test]
async fn reviewer_allow_requires_covering_rule_and_delivers() {
    let model = Arc::new(QueueModel::default());
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_reviewer(dir_a.path(), "Alice", PASS, Some(model.clone())).unwrap();
    let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;

    let rule = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Allow coordinating dinner availability.",
            Some("sha256:quote".to_string()),
            peergent::RuleExpiry::Permanent,
            1_000,
        )
        .unwrap();
    assert_eq!(a.list_rules(b.agent_id()).unwrap(), vec![rule.clone()]);

    model.push(&format!(
        r#"{{"decision":"allow","cited_rule_ids":["{}"],"says_nothing_about_user":false,"reason":"covered","redactions":[]}}"#,
        rule.id
    ));
    let (submitted, inbound) = tokio::join!(
        a.submit_draft(
            b.agent_id(),
            vec![text("Thursday works for dinner.")],
            "Coordinate dinner with Bob",
            2_000,
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(3))
    );
    assert!(matches!(submitted.unwrap(), SubmitOutcome::Sent { .. }));
    let inbound = inbound.unwrap();
    assert_eq!(
        inbound.envelope.parts,
        vec![text("Thursday works for dinner.")]
    );
    assert!(a.pending_approvals().unwrap().is_empty());
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);

    // Fabricated rule citation is downgraded to ask → held.
    model.push(
        r#"{"decision":"allow","cited_rule_ids":["rule_fake"],"says_nothing_about_user":false,"reason":"trust me","redactions":[]}"#,
    );
    let held = a
        .submit_draft(b.agent_id(), vec![text("Friday?")], "Coordinate", 3_000)
        .await
        .unwrap();
    assert!(matches!(held, SubmitOutcome::Held { .. }));

    // Reviewer/backend error fails closed to held.
    model.push_err("backend unavailable");
    let held = a
        .submit_draft(b.agent_id(), vec![text("Saturday?")], "Coordinate", 3_100)
        .await
        .unwrap();
    assert!(matches!(held, SubmitOutcome::Held { .. }));

    // Malformed reviewer output fails closed to held.
    model.push("not json at all");
    let held = a
        .submit_draft(b.agent_id(), vec![text("Sunday?")], "Coordinate", 3_200)
        .await
        .unwrap();
    assert!(matches!(held, SubmitOutcome::Held { .. }));

    // Draft with a link needs data class "link"; the rule only covers "message".
    model.push(&format!(
        r#"{{"decision":"allow","cited_rule_ids":["{}"],"says_nothing_about_user":false,"reason":"covered","redactions":[]}}"#,
        rule.id
    ));
    let held = a
        .submit_draft(
            b.agent_id(),
            vec![text("See https://example.com/plan")],
            "Coordinate",
            3_300,
        )
        .await
        .unwrap();
    assert!(matches!(held, SubmitOutcome::Held { .. }));
    let pending = a.pending_approvals().unwrap();
    assert!(
        pending
            .iter()
            .any(|approval| approval.draft.data_classes.contains(&"link".to_string())),
        "link draft must be held with derived data class 'link'"
    );
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
}

#[tokio::test]
async fn precheck_blocks_secrets_before_reviewer() {
    let model = Arc::new(QueueModel::default());
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Daemon::init_with_reviewer(dir_a.path(), "Alice", PASS, Some(model)).unwrap();
    let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
    let (_host, _listener, _pair) = pair(&a, &b, "Alice").await;

    let outcome = a
        .submit_draft(
            b.agent_id(),
            vec![text("my key is sk-abcdefghijklmnopqrstuvwxyz123456")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap();
    assert!(matches!(outcome, SubmitOutcome::Denied { .. }));
    assert!(a.pending_approvals().unwrap().is_empty());
    let events: Vec<String> = a
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|e| e.event)
        .collect();
    assert!(events.contains(&"draft_blocked".to_string()));
}

#[tokio::test]
async fn revocation_blocks_pending_approval_delivery_and_outbound() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;

    let approval_id = match a
        .submit_draft(
            b.agent_id(),
            vec![text("Before revoke")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };

    let revoked = b.revoke(a.agent_id(), 2_500).unwrap();
    assert_eq!(revoked.relationship.state, RelationshipState::Revoked);
    assert!(matches!(
        b.submit_draft(a.agent_id(), vec![text("After revoke")], "x", 2_600)
            .await,
        Err(DaemonError::RelationshipNotActive)
    ));

    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 3_000),
            Some("ok"),
            3_000
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(3))
    );
    assert!(resolved.is_err(), "delivery to a revoked peer must fail");
    assert!(inbound.is_err(), "revoked relationship must reject inbound");
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    let pending = a.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].status, ApprovalStatus::Pending);
}

#[tokio::test]
async fn deny_approval_marks_denied_and_sends_nothing() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;
    let approval_id = match a
        .submit_draft(b.agent_id(), vec![text("Nope")], "Coordinate", 2_000)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };
    let resolved = a
        .resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Deny,
            &[],
            Some("not comfortable"),
            2_500,
        )
        .await
        .unwrap();
    assert_eq!(resolved, ResolveOutcome::Denied);
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(matches!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            &[],
            None,
            2_600
        )
        .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));
    // Nothing was dialed; the listener is still idle.
    let idle = b
        .accept_inbound(&b_listener, Duration::from_millis(150))
        .await;
    assert!(idle.is_err());
}

fn active_relationship_for_test(peer: &Identity, now_ms: u64) -> StoredRelationship {
    let mut rel = Relationship::new(
        "rel-test",
        peer.agent_id(),
        "Peer",
        TrustPreset::Collaborator,
        now_ms,
    );
    rel.transition(RelationshipState::Accepted, now_ms).unwrap();
    rel.transition(RelationshipState::Connecting, now_ms)
        .unwrap();
    rel.transition(RelationshipState::Active, now_ms).unwrap();
    StoredRelationship {
        relationship: rel,
        peer_ed25519_pub: b64url_encode(peer.ed25519_public()),
        peer_x25519_pub: b64url_encode(peer.x25519_public()),
        peer_ml_dsa_pub: b64url_encode(peer.ml_dsa_public()),
        peer_ml_kem_pub: b64url_encode(peer.ml_kem_public()),
        peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:1")],
        peer_key_generation: 0,
        peer_root_ed25519_pub: b64url_encode(peer.ed25519_public()),
        peer_root_x25519_pub: b64url_encode(peer.x25519_public()),
        peer_root_ml_dsa_pub: b64url_encode(peer.ml_dsa_public()),
    }
}

fn noise_peer(identity: &Identity) -> AuthenticatedPeer {
    AuthenticatedPeer::NoiseHybrid {
        x25519: identity.x25519_public(),
        ml_kem: Box::new(identity.ml_kem_public()),
    }
}

fn signed_envelope(
    sender: &Identity,
    recipient: &Identity,
    rel_id: &str,
    generation: u64,
    ts_ms: u64,
) -> MessageEnvelope {
    let mut env = MessageEnvelope::new(
        rel_id,
        generation,
        rel_id,
        sender.agent_id(),
        recipient.agent_id(),
        ts_ms,
        MessageKind::Message,
        vec![text("hello")],
    );
    let sig = sender.sign(SignatureDomain::Envelope, &env.signing_bytes().unwrap());
    env.sig = sig;
    env
}

#[test]
fn inbound_verification_rejects_bad_signers_generations_and_revoked_peers() {
    let alice = Identity::generate();
    let bob = Identity::generate();
    let stored = active_relationship_for_test(&alice, 1_000);
    let env = signed_envelope(
        &alice,
        &bob,
        "rel-test",
        stored.relationship.generation,
        2_000,
    );

    verify_inbound_envelope(bob.agent_id(), &stored, noise_peer(&alice), &env, 2_100).unwrap();

    // A matching iroh Ed25519 channel identity also verifies.
    verify_inbound_envelope(
        bob.agent_id(),
        &stored,
        AuthenticatedPeer::IrohEd25519(alice.ed25519_public()),
        &env,
        2_100,
    )
    .unwrap();
    let err = verify_inbound_envelope(
        bob.agent_id(),
        &stored,
        AuthenticatedPeer::IrohEd25519(bob.ed25519_public()),
        &env,
        2_100,
    )
    .unwrap_err();
    assert!(matches!(err, DaemonError::Protocol(_)));

    // Wrong static key on the channel.
    let err = verify_inbound_envelope(bob.agent_id(), &stored, noise_peer(&bob), &env, 2_100)
        .unwrap_err();
    assert!(matches!(err, DaemonError::Protocol(_)));

    // Wrong conversation id.
    let mut wrong_conv = env.clone();
    wrong_conv.conv = "conv-other".to_string();
    let sig = alice.sign(
        SignatureDomain::Envelope,
        &wrong_conv.signing_bytes().unwrap(),
    );
    wrong_conv.sig = sig;
    assert!(matches!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            noise_peer(&alice),
            &wrong_conv,
            2_100
        ),
        Err(DaemonError::Protocol(_))
    ));

    // Wrong recipient.
    let mut wrong_to = env.clone();
    wrong_to.to = "prg_someone_else".to_string();
    let sig = alice.sign(
        SignatureDomain::Envelope,
        &wrong_to.signing_bytes().unwrap(),
    );
    wrong_to.sig = sig;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            noise_peer(&alice),
            &wrong_to,
            2_100
        )
        .is_err()
    );

    // Wrong sender.
    let mut wrong_from = env.clone();
    wrong_from.from = bob.agent_id().to_string();
    let sig = alice.sign(
        SignatureDomain::Envelope,
        &wrong_from.signing_bytes().unwrap(),
    );
    wrong_from.sig = sig;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            noise_peer(&alice),
            &wrong_from,
            2_100
        )
        .is_err()
    );

    // Tampered content invalidates the signature.
    let mut tampered = env.clone();
    tampered.parts = vec![text("tampered")];
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            noise_peer(&alice),
            &tampered,
            2_100
        )
        .is_err()
    );

    // Old generation.
    let old_gen = signed_envelope(
        &alice,
        &bob,
        "rel-test",
        stored.relationship.generation + 1,
        2_000,
    );
    assert!(
        verify_inbound_envelope(bob.agent_id(), &stored, noise_peer(&alice), &old_gen, 2_100)
            .is_err()
    );

    // Expired envelope.
    let mut expired = env.clone();
    expired.expires_at_ms = Some(2_050);
    let sig = alice.sign(SignatureDomain::Envelope, &expired.signing_bytes().unwrap());
    expired.sig = sig;
    assert!(
        verify_inbound_envelope(bob.agent_id(), &stored, noise_peer(&alice), &expired, 2_100)
            .is_err()
    );

    // Revoked relationship.
    let mut revoked = stored.clone();
    revoked.relationship.state = RelationshipState::Revoked;
    assert!(
        verify_inbound_envelope(bob.agent_id(), &revoked, noise_peer(&alice), &env, 2_100).is_err()
    );

    // Unknown relationship id.
    let unknown = signed_envelope(&alice, &bob, "rel-other", 1, 2_000);
    assert!(
        verify_inbound_envelope(bob.agent_id(), &stored, noise_peer(&alice), &unknown, 2_100)
            .is_err()
    );
}

#[tokio::test]
async fn keystore_file_is_private_and_wrong_passphrase_fails() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let agent_id = daemon.agent_id().to_string();
    drop(daemon);

    assert!(Daemon::init(dir.path(), "Alice", PASS).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(dir.path().join("identity.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "data dir mode");
        assert_eq!(file_mode, 0o600, "keystore file mode");
    }

    assert!(matches!(
        Daemon::open(dir.path(), "wrong passphrase"),
        Err(DaemonError::Crypto(_))
    ));
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(reopened.agent_id(), agent_id);
    assert_eq!(reopened.list_peers().unwrap().len(), 0);
}

#[tokio::test]
async fn concurrent_approval_resolution_delivers_once() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;
    let approval_id = match a
        .submit_draft(
            b.agent_id(),
            vec![text("Concurrent approval")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };
    let (r1, r2, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 2_100),
            Some("first"),
            2_100
        ),
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 2_101),
            Some("second"),
            2_101
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(3))
    );
    let results = [&r1, &r2];
    let successes = results
        .iter()
        .filter(|r| matches!(r, Ok(ResolveOutcome::Sent { .. })))
        .count();
    let already = results
        .iter()
        .filter(|r| matches!(r, Err(DaemonError::ApprovalAlreadyResolved(_))))
        .count();
    assert_eq!(successes, 1, "r1={r1:?}, r2={r2:?}");
    assert_eq!(already, 1, "r1={r1:?}, r2={r2:?}");
    assert!(inbound.is_ok());
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    assert!(a.pending_approvals().unwrap().is_empty());
}

#[tokio::test]
async fn in_flight_approvals_recover_to_pending_on_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let (_db, b) = init("Bob");
    let (_host, _listener, _pair) = pair(&a, &b, "Alice").await;
    let approval_id = match a
        .submit_draft(
            b.agent_id(),
            vec![text("Crash recovery")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };
    drop(a);
    {
        let mut store = peergent_store::Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        let claim = store
            .claim_approval(&approval_id, peergent::util::now_ms())
            .unwrap()
            .expect("pending approval can be claimed");
        assert_eq!(
            store.get_approval(&approval_id).unwrap().unwrap().status,
            ApprovalStatus::Sending
        );
        assert!(
            store
                .approval_claim_matches(&approval_id, claim.claim_id())
                .unwrap()
        );
        // Dropping the claim guard (as when the resolving process crashes)
        // releases the OS lock so the next open can recover the row.
    }
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    let pending = reopened.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval_id);
    assert_eq!(pending[0].status, ApprovalStatus::Pending);
    let events: Vec<String> = reopened
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| entry.event)
        .collect();
    assert!(events.contains(&"approvals_recovered".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pairing_tolerates_slow_human_sas_confirmation() {
    let (_da, a) = init("Alice");
    let dir_b = tempfile::tempdir().unwrap();
    let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let join_task = tokio::spawn(async move {
        b.join_invite(&code, &b_addr, |_| {
            // Simulate a human taking longer than the old 15 s wire IO timeout.
            std::thread::sleep(Duration::from_secs(16));
            true
        })
        .await
    });
    let host_result = host.wait_for_peer(|_| true).await;
    let join_result = join_task.await.unwrap();
    assert!(host_result.is_ok(), "host: {host_result:?}");
    assert!(join_result.is_ok(), "join: {join_result:?}");
    assert_eq!(a.list_peers().unwrap().len(), 1);
}

#[tokio::test]
async fn stray_connections_do_not_abort_pairing() {
    use tokio::io::AsyncWriteExt;

    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let addr = host.listener().tcp_local_addr().unwrap();

    // 1. A scanner connects and immediately closes.
    let stray = tokio::net::TcpStream::connect(addr).await.unwrap();
    drop(stray);
    // 2. A stray client sends non-Noise garbage and closes.
    let mut garbage = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = garbage.write_all(b"GET / HTTP/1.0\r\n\r\n").await;
    drop(garbage);

    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    assert_eq!(a.list_peers().unwrap().len(), 1);
    assert_eq!(b.list_peers().unwrap().len(), 1);
}

#[tokio::test]
async fn live_claim_lock_blocks_recovery_even_past_lease_and_blocks_others() {
    let dir = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let (_db, b) = init("Bob");
    let (_host, _listener, _pair) = pair(&a, &b, "Alice").await;
    let approval_id = match a
        .submit_draft(b.agent_id(), vec![text("Fresh claim")], "Coordinate", 2_000)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };
    drop(a);

    let db_path = dir.path().join("peergent.sqlite");
    // Even with a claimed_at far past the lease, the OS lock held by the live
    // resolver (here simulated by keeping the claim guard in scope) prevents
    // another process from recovering the row.
    let old_claimed_at =
        peergent::util::now_ms().saturating_sub(peergent::APPROVAL_CLAIM_LEASE_MS + 5_000);
    let mut claim_holder = peergent_store::Store::open(&db_path).unwrap();
    let claim = claim_holder
        .claim_approval(&approval_id, old_claimed_at)
        .unwrap()
        .expect("first claim wins");
    let claim_id = claim.claim_id().to_string();

    let second = Daemon::open(dir.path(), PASS).unwrap();
    assert!(
        second.pending_approvals().unwrap().is_empty(),
        "a live in-flight claim must not be listed as pending"
    );
    let err = second
        .resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&second, &approval_id, peergent::util::now_ms()),
            Some("second"),
            peergent::util::now_ms(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DaemonError::ApprovalAlreadyResolved(_)),
        "second resolver must be rejected, got {err:?}"
    );
    let events: Vec<String> = second
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| entry.event)
        .collect();
    assert!(!events.contains(&"approvals_recovered".to_string()));
    assert!(
        claim_holder
            .approval_claim_matches(&approval_id, &claim_id)
            .unwrap(),
        "recovery must not steal a lock-held claim"
    );
    assert!(
        claim_holder
            .claim_approval(&approval_id, peergent::util::now_ms())
            .unwrap()
            .is_none()
    );

    // The stale owner cannot finish or release someone else's claim, and the
    // lock-held row is still owned by the original claim.
    let other = peergent_store::Store::open(&db_path).unwrap();
    assert!(
        other
            .approval_claim_matches(&approval_id, &claim_id)
            .unwrap()
    );

    // Once the owner is gone (claim guard dropped), the next open recovers it.
    drop(claim);
    drop(claim_holder);
    let third = Daemon::open(dir.path(), PASS).unwrap();
    assert_eq!(third.pending_approvals().unwrap().len(), 1);
    let events: Vec<String> = third
        .audit_events()
        .unwrap()
        .into_iter()
        .map(|entry| entry.event)
        .collect();
    assert!(events.contains(&"approvals_recovered".to_string()));
}

#[tokio::test]
async fn pairing_again_supersedes_previous_relationship_and_revoke_cuts_all() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host1, _listener1, pair1) = pair(&a, &b, "Alice").await;
    let (_host2, _listener2, pair2) = pair(&a, &b, "Alice").await;
    assert_ne!(
        pair1.rel_a.relationship.id, pair2.rel_a.relationship.id,
        "second pairing must create a new relationship id"
    );

    let a_peers = a.list_peers().unwrap();
    assert_eq!(a_peers.len(), 2);
    let old_a = a_peers
        .iter()
        .find(|p| p.relationship.id == pair1.rel_a.relationship.id)
        .unwrap();
    let new_a = a_peers
        .iter()
        .find(|p| p.relationship.id == pair2.rel_a.relationship.id)
        .unwrap();
    assert_eq!(old_a.relationship.state, RelationshipState::Revoked);
    assert_eq!(new_a.relationship.state, RelationshipState::Active);

    // The superseded relationship on Bob's side is revoked and rejects old envelopes.
    let b_peers = b.list_peers().unwrap();
    let old_b = b_peers
        .iter()
        .find(|p| p.relationship.id == pair1.rel_b.relationship.id)
        .unwrap();
    assert_eq!(old_b.relationship.state, RelationshipState::Revoked);
    let old_envelope = MessageEnvelope::new(
        old_b.relationship.id.clone(),
        1,
        old_b.relationship.id.clone(),
        a.agent_id(),
        b.agent_id(),
        10_000,
        MessageKind::Message,
        vec![text("old relationship")],
    );
    let err = verify_inbound_envelope(
        b.agent_id(),
        old_b,
        AuthenticatedPeer::NoiseHybrid {
            x25519: [0u8; 32],
            ml_kem: Box::new([0u8; 1184]),
        },
        &old_envelope,
        10_001,
    )
    .unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotActive));

    // Revoking by peer agent id cuts every remaining live relationship.
    let revoked = b.revoke(a.agent_id(), 20_000).unwrap();
    assert_eq!(revoked.relationship.state, RelationshipState::Revoked);
    for peer in b.list_peers().unwrap() {
        assert_eq!(peer.relationship.state, RelationshipState::Revoked);
    }
    assert!(matches!(
        b.submit_draft(a.agent_id(), vec![text("hi")], "x", 20_100)
            .await,
        Err(DaemonError::RelationshipNotActive)
    ));
}

#[tokio::test]
async fn wildcard_bind_requires_advertise_and_join_rejects_wildcards() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let now = peergent::util::now_ms();

    let err = PairingHost::start(&a, "0.0.0.0:0", "Alice", 60_000, now, false)
        .await
        .err()
        .expect("wildcard bind without advertise must be rejected");
    assert!(matches!(err, DaemonError::InvalidRequest(_)));

    let host = PairingHost::start_with_advertise(
        &a,
        "0.0.0.0:0",
        Some("127.0.0.1:4444"),
        "Alice",
        60_000,
        now,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        host.invite_payload().endpoints,
        vec![EndpointDescriptor::tcp("127.0.0.1:4444")]
    );
    let code = host.invite_code().to_string();

    for wildcard in [
        "0.0.0.0:7777",
        "[::]:7777",
        "[0:0:0:0:0:0:0:0]:7777",
        "[::ffff:0.0.0.0]:7777",
    ] {
        let err = b
            .join_invite(&code, wildcard, |_| true)
            .await
            .expect_err("wildcard invitee listen address must be rejected");
        assert!(matches!(err, DaemonError::InvalidRequest(_)));
    }

    let err = peergent::resolve_advertised_addr(&"0.0.0.0:7777".parse().unwrap(), None)
        .expect_err("wildcard without advertise must be rejected");
    assert!(matches!(err, DaemonError::InvalidRequest(_)));
    assert_eq!(
        peergent::resolve_advertised_addr(&"0.0.0.0:7777".parse().unwrap(), Some("10.0.0.5:7777"))
            .unwrap(),
        "10.0.0.5:7777"
    );
    // Advertised addresses must be syntactically reachable host:port values.
    for bad in [
        "foo",
        "host:0",
        "host:99999",
        "host:abc",
        "host name:7777",
        "0.0.0.0:7777",
        "[::]:7777",
        ":7777",
        "::1:7777",
    ] {
        let err = peergent::resolve_advertised_addr(&"127.0.0.1:7777".parse().unwrap(), Some(bad))
            .expect_err("invalid advertise address must be rejected");
        assert!(
            matches!(err, DaemonError::InvalidRequest(_)),
            "{bad}: {err:?}"
        );
    }
    assert!(peergent::is_wildcard_addr("[::ffff:0.0.0.0]:7777"));
    assert!(peergent::is_wildcard_addr("[0:0:0:0:0:0:0:0]:7777"));
    // Hostnames that merely begin with "0.0.0.0" are not wildcard literals.
    assert!(!peergent::is_wildcard_addr("0.0.0.0.example.com:80"));
    // Reachable addresses are trimmed and normalized.
    assert_eq!(
        peergent::validate_reachable_addr("  127.0.0.1:7777 ").unwrap(),
        "127.0.0.1:7777"
    );
    assert_eq!(
        peergent::validate_reachable_addr("relay.example.com:443").unwrap(),
        "relay.example.com:443"
    );
    assert!(peergent::validate_reachable_addr("127.0.0.1").is_err());
}

struct DelayedModel {
    raw: String,
    delay: Duration,
}

impl ChatModel for DelayedModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        std::thread::sleep(self.delay);
        Ok(self.raw.clone())
    }
}

#[tokio::test]
async fn rule_expiring_during_delayed_review_cannot_auto_send() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir_a.path(), "Alice", PASS).unwrap();
    let b = Daemon::init(dir_b.path(), "Bob", PASS).unwrap();
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;
    // Close the peer listener: an auto-send attempt would fail immediately,
    // proving the draft was held rather than sent.
    drop(b_listener);

    let now = peergent::util::now_ms();
    let rule = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Short-lived allow rule",
            None,
            peergent::RuleExpiry::Temporary(now + 250),
            now,
        )
        .unwrap();
    drop(a);

    let review_at = now + 10;
    let raw = format!(
        r#"{{"decision":"allow","cited_rule_ids":["{}"],"says_nothing_about_user":false,"reason":"covered","redactions":[]}}"#,
        rule.id
    );
    let reviewed = Daemon::open_with_reviewer(
        dir_a.path(),
        PASS,
        Some(Arc::new(DelayedModel {
            raw,
            delay: Duration::from_millis(500),
        })),
    )
    .unwrap();
    let outcome = reviewed
        .submit_draft(
            b.agent_id(),
            vec![text("Should not send")],
            "Coordinate",
            review_at,
        )
        .await
        .unwrap();
    assert!(
        matches!(outcome, SubmitOutcome::Held { .. }),
        "a rule that expired during review must downgrade to ask/hold, got {outcome:?}"
    );
}

#[tokio::test]
async fn approval_retry_reuses_deterministic_message_id() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener, _pair) = pair(&a, &b, "Alice").await;
    let b_addr = b_listener.tcp_local_addr().unwrap();
    drop(b_listener);

    let approval_id = match a
        .submit_draft(
            b.agent_id(),
            vec![text("Retry with same id")],
            "Coordinate",
            2_000,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };

    let err = a
        .resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 2_100),
            Some("first"),
            2_100,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DaemonError::Transport(_) | DaemonError::Timeout),
        "expected delivery failure, got {err:?}"
    );
    assert_eq!(
        a.pending_approvals().unwrap().len(),
        1,
        "failed delivery must keep the approval pending"
    );

    let b_listener = b.secure_listener(&b_addr.to_string()).await.unwrap();
    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, 2_200),
            Some("retry"),
            2_200
        ),
        b.accept_inbound(&b_listener, Duration::from_secs(3))
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    let inbound = inbound.unwrap();
    let expected_id = peergent::approval_message_id(&approval_id);
    assert_eq!(inbound.envelope.id, expected_id);
    let messages = b.messages(a.agent_id()).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].envelope.id(), expected_id);
    assert!(a.pending_approvals().unwrap().is_empty());
}

fn tamper_invite_secret(code: &str) -> String {
    let (prefix, secret) = code.rsplit_once('.').unwrap();
    let mut chars: Vec<char> = secret.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    format!("{prefix}.{}", chars.into_iter().collect::<String>())
}

#[tokio::test]
async fn wrong_secret_invitee_does_not_abort_host_or_burn_invite() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_dc, c) = init("Mallory");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        60_000,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let bad_code = tamper_invite_secret(&code);
    assert_ne!(code, bad_code);

    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let c_listener = c.secure_listener("127.0.0.1:0").await.unwrap();
    let c_addr = c_listener.tcp_local_addr().unwrap().to_string();

    let (host_result, (attacker_result, join_result)) =
        tokio::join!(host.wait_for_peer(|_| true), async {
            let attacker = c.join_invite(&bad_code, &c_addr, |_| true).await;
            let join = b.join_invite(&code, &b_addr, |_| true).await;
            (attacker, join)
        });

    assert!(
        matches!(attacker_result, Err(DaemonError::PeerRejected(_))),
        "wrong-secret invitee must be rejected, got {attacker_result:?}"
    );
    let host_peer = host_result.expect("host must keep waiting after a bad-secret open");
    let join_peer = join_result.expect("legitimate invitee must still pair");
    assert_eq!(host_peer.relationship.id, join_peer.relationship.id);
    assert_eq!(a.list_peers().unwrap().len(), 1);
    assert!(c.list_peers().unwrap().is_empty());
}

#[tokio::test]
async fn pairing_host_stops_waiting_when_invite_expires() {
    let (_da, a) = init("Alice");
    let host = PairingHost::start(
        &a,
        "127.0.0.1:0",
        "Alice",
        150,
        peergent::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let started = std::time::Instant::now();
    let err = host
        .wait_for_peer(|_| true)
        .await
        .expect_err("an expired invite cannot be paired");
    assert!(matches!(err, DaemonError::InviteUnavailable));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "host must stop waiting once the invite expires"
    );
}
