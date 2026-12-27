use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use tempfile::TempDir;
use tensord::{
    Daemon, DaemonError, PairingHost, ResolveOutcome, StoredRelationship, SubmitOutcome,
    verify_inbound_envelope,
};
use tensord_core::{
    ApprovalStatus, Capability, MessageEnvelope, MessageKind, Part, Relationship,
    RelationshipState, RuleEffect, TrustPreset,
};
use tensord_crypto::{Identity, b64url_encode};
use tensord_llm::{ChatModel, ChatRequest, LlmError};
use tensord_transport::SecureListener;

const PASS: &str = "correct horse battery staple";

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
) -> (PairingHost, SecureListener, TensordPair) {
    let host = PairingHost::start(
        a,
        "127.0.0.1:0",
        display_a,
        60_000,
        tensord::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    let rel_a = host_result.unwrap();
    let rel_b = join_result.unwrap();
    (host, b_listener, TensordPair { rel_a, rel_b })
}

struct TensordPair {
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
        a.resolve_approval(&approval_id, true, Some("approved by Alice"), 11_000),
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
        messages[0].envelope.parts,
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
        tensord::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap().to_string();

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
        tensord::util::now_ms(),
        false,
    )
    .await
    .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.local_addr().unwrap().to_string();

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
    let c_addr = c_listener.local_addr().unwrap().to_string();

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
            None,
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
    let last = pending.last().unwrap();
    assert!(last.draft.data_classes.contains(&"link".to_string()));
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
        a.resolve_approval(&approval_id, true, Some("ok"), 3_000),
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
        .resolve_approval(&approval_id, false, Some("not comfortable"), 2_500)
        .await
        .unwrap();
    assert_eq!(resolved, ResolveOutcome::Denied);
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(matches!(
        a.resolve_approval(&approval_id, true, None, 2_600).await,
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
        peer_listen_addr: Some("127.0.0.1:1".to_string()),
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
        "conv-test",
        sender.agent_id(),
        recipient.agent_id(),
        ts_ms,
        MessageKind::Message,
        vec![text("hello")],
    );
    let sig = sender.sign(&env.signing_bytes().unwrap());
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

    verify_inbound_envelope(bob.agent_id(), &stored, &alice.x25519_public(), &env, 2_100).unwrap();

    // Wrong static key on the channel.
    let err = verify_inbound_envelope(bob.agent_id(), &stored, &bob.x25519_public(), &env, 2_100)
        .unwrap_err();
    assert!(matches!(err, DaemonError::Protocol(_)));

    // Wrong recipient.
    let mut wrong_to = env.clone();
    wrong_to.to = "td_someone_else".to_string();
    let sig = alice.sign(&wrong_to.signing_bytes().unwrap());
    wrong_to.sig = sig;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            &alice.x25519_public(),
            &wrong_to,
            2_100
        )
        .is_err()
    );

    // Wrong sender.
    let mut wrong_from = env.clone();
    wrong_from.from = bob.agent_id().to_string();
    let sig = alice.sign(&wrong_from.signing_bytes().unwrap());
    wrong_from.sig = sig;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            &alice.x25519_public(),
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
            &alice.x25519_public(),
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
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            &alice.x25519_public(),
            &old_gen,
            2_100
        )
        .is_err()
    );

    // Expired envelope.
    let mut expired = env.clone();
    expired.expires_at_ms = Some(2_050);
    let sig = alice.sign(&expired.signing_bytes().unwrap());
    expired.sig = sig;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            &alice.x25519_public(),
            &expired,
            2_100
        )
        .is_err()
    );

    // Revoked relationship.
    let mut revoked = stored.clone();
    revoked.relationship.state = RelationshipState::Revoked;
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &revoked,
            &alice.x25519_public(),
            &env,
            2_100
        )
        .is_err()
    );

    // Unknown relationship id.
    let unknown = signed_envelope(&alice, &bob, "rel-other", 1, 2_000);
    assert!(
        verify_inbound_envelope(
            bob.agent_id(),
            &stored,
            &alice.x25519_public(),
            &unknown,
            2_100
        )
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
        a.resolve_approval(&approval_id, true, Some("first"), 2_100),
        a.resolve_approval(&approval_id, true, Some("second"), 2_101),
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
        let mut store = tensord_store::Store::open(&dir.path().join("tensord.sqlite")).unwrap();
        assert!(store.claim_approval(&approval_id, 2_100).unwrap());
        assert_eq!(
            store.get_approval(&approval_id).unwrap().unwrap().status,
            ApprovalStatus::Sending
        );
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
