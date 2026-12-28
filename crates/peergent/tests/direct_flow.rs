use std::{
    collections::VecDeque,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

use peergent::{
    BrokerDraftOutcome, BrokerOptions, Daemon, DaemonError, DaemonOptions, MessageDirection,
    PairingHost, ResolveOutcome, StoredMessage, SubmitOutcome, TransportListener, TransportOptions,
};
use peergent_core::{Part, RelationshipMode, TrustPreset};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use tempfile::TempDir;

const PASS: &str = "direct-flow-test-passphrase";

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
    requests: Mutex<Vec<ChatRequest>>,
}

impl QueueModel {
    fn push(&self, raw: &str) {
        self.responses
            .lock()
            .unwrap()
            .push_back(Ok(raw.to_string()));
    }

    fn requests(&self) -> Vec<ChatRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl ChatModel for QueueModel {
    fn complete(&self, request: &ChatRequest) -> Result<String, LlmError> {
        self.requests.lock().unwrap().push(request.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(LlmError::Model("no scripted response".to_string())))
    }
}

/// Blocks inside `complete` until released, recording that it started.
struct GatedModel {
    started: Arc<(Mutex<bool>, Condvar)>,
    release: Arc<(Mutex<bool>, Condvar)>,
    response: String,
}

impl ChatModel for GatedModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        {
            let (lock, cv) = &*self.started;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        {
            let (lock, cv) = &*self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
        }
        Ok(self.response.clone())
    }
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

fn now() -> u64 {
    peergent::util::now_ms()
}

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

fn init_with_broker(name: &str, broker: BrokerOptions) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_transport(TransportOptions::tcp_only())
            .with_broker(broker),
    )
    .unwrap();
    (dir, daemon)
}

fn init_with_reviewer(name: &str, reviewer: Arc<dyn ChatModel>) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(
        dir.path(),
        name,
        PASS,
        DaemonOptions::tcp_only()
            .with_reviewer(reviewer)
            .with_transport(TransportOptions::tcp_only()),
    )
    .unwrap();
    (dir, daemon)
}

async fn pair(a: &Daemon, b: &Daemon) -> (PairingHost, TransportListener) {
    pair_with_space_only(a, b, false).await
}

async fn pair_with_space_only(
    a: &Daemon,
    b: &Daemon,
    space_only: bool,
) -> (PairingHost, TransportListener) {
    let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now(), space_only)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let b_listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let b_addr = b_listener.tcp_local_addr().unwrap().to_string();
    let (host_result, join_result) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &b_addr, |_| true)
    );
    host_result.unwrap();
    join_result.unwrap();
    (host, b_listener)
}

fn outbound_messages(daemon: &Daemon, peer: &str) -> Vec<StoredMessage> {
    daemon
        .messages(peer)
        .unwrap()
        .into_iter()
        .filter(|message| message.direction == MessageDirection::Outbound)
        .collect()
}

fn audit_details(daemon: &Daemon, event: &str) -> Vec<serde_json::Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

fn propose(body: &str) -> String {
    format!(
        r#"{{"action":"propose_reply","parts":[{{"type":"text","text":{}}}]}}"#,
        serde_json::to_string(body).unwrap()
    )
}

#[tokio::test]
async fn set_mode_audits_idempotent_and_rejects_unknown_or_revoked() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;

    let before = b.peer(a.agent_id()).unwrap();
    assert_eq!(before.relationship.mode, RelationshipMode::Mediated);

    let updated = b
        .set_mode(a.agent_id(), RelationshipMode::Direct, 20_000)
        .unwrap();
    assert_eq!(updated.relationship.mode, RelationshipMode::Direct);
    assert!(updated.relationship.revision > before.relationship.revision);
    assert_eq!(updated.relationship.updated_at_ms, 20_000);
    assert_eq!(updated.relationship.preset, before.relationship.preset);
    let events = audit_details(&b, "relationship_mode_changed");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["old_mode"], "mediated");
    assert_eq!(events[0]["new_mode"], "direct");
    assert_eq!(events[0]["rel_id"], updated.relationship.id);
    assert_eq!(events[0]["peer_agent_id"], a.agent_id());

    // Idempotent: same mode does not bump revision or add another audit row.
    let same = b
        .set_mode(a.agent_id(), RelationshipMode::Direct, 20_100)
        .unwrap();
    assert_eq!(same.relationship.revision, updated.relationship.revision);
    assert_eq!(audit_details(&b, "relationship_mode_changed").len(), 1);

    // Unknown peer.
    assert!(matches!(
        b.set_mode("prg_missing", RelationshipMode::Direct, 20_200)
            .unwrap_err(),
        DaemonError::RelationshipNotFound(_)
    ));

    // Revoked relationships cannot change mode.
    b.revoke(a.agent_id(), 21_000).unwrap();
    assert!(matches!(
        b.set_mode(a.agent_id(), RelationshipMode::Mediated, 21_100)
            .unwrap_err(),
        DaemonError::RelationshipNotActive
    ));
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.mode,
        RelationshipMode::Direct
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_send_bypasses_reviewer_and_hold_end_to_end() {
    let reviewer = Arc::new(QueueModel::default());
    let (_da, a) = init_with_reviewer("Alice", reviewer.clone());
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;

    // Mediated default: no scripted reviewer response -> reviewer error -> held.
    let held = a
        .submit_draft(b.agent_id(), vec![text("first")], "test", now())
        .await
        .unwrap();
    assert!(matches!(held, SubmitOutcome::Held { .. }));
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    let reviewer_calls_before = reviewer.requests().len();

    // Switch to Direct: reviewer is not called, draft is delivered immediately.
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(
            b.agent_id(),
            vec![text("Thursday works")],
            "direct test",
            now(),
        )
        .await
        .unwrap();
    let message_id = match sent {
        SubmitOutcome::Sent { message_id } => message_id,
        other => panic!("expected Sent, got {other:?}"),
    };
    let inbound = accept.await.unwrap().unwrap();
    assert_eq!(inbound.envelope.id, message_id);
    let peer_messages = b.messages(a.agent_id()).unwrap();
    assert_eq!(peer_messages.len(), 1);
    assert_eq!(
        peer_messages[0].envelope.parts(),
        vec![text("Thursday works")]
    );
    assert_eq!(
        reviewer.requests().len(),
        reviewer_calls_before,
        "direct send must not call the reviewer"
    );
    let direct_audits = audit_details(&a, "draft_sent");
    let last = direct_audits.last().unwrap();
    assert_eq!(last["trigger"], "direct");
    assert_eq!(last["mode"], "direct");
    assert_eq!(last["origin"], "human");
    assert_eq!(last["message_id"], message_id);

    // Switch back to Mediated: drafts are held again (reviewer error -> hold).
    a.set_mode(b.agent_id(), RelationshipMode::Mediated, now())
        .unwrap();
    let held_again = a
        .submit_draft(b.agent_id(), vec![text("later")], "test", now())
        .await
        .unwrap();
    assert!(matches!(held_again, SubmitOutcome::Held { .. }));
    assert_eq!(a.pending_approvals().unwrap().len(), 2);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
}

#[tokio::test]
async fn direct_precheck_blocks_secret_and_audits_mode() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let secret = "sk-abcdefghijklmnopqrstuvwxyz012345";
    let outcome = a
        .submit_draft(b.agent_id(), vec![text(secret)], "test", now())
        .await
        .unwrap();
    match outcome {
        SubmitOutcome::Denied { reason } => {
            assert!(reason.contains("secret"), "{reason}");
        }
        other => panic!("expected Denied, got {other:?}"),
    }
    let blocked = audit_details(&a, "draft_blocked");
    let last = blocked.last().unwrap();
    assert_eq!(last["mode"], "direct");
    assert!(last["reasons"].as_array().is_some_and(|r| !r.is_empty()));
    assert!(a.messages(b.agent_id()).unwrap().is_empty());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(
        !audit_details(&a, "draft_sent")
            .iter()
            .any(|d| d["trigger"] == "direct")
    );
}

#[tokio::test]
async fn direct_space_only_relationship_fails_closed() {
    let (dir_a, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    // Simulate a space-only link (the invite flag is not yet persisted by pairing).
    {
        let mut store = peergent_store::Store::open(&dir_a.path().join("peergent.sqlite")).unwrap();
        let mut stored = store
            .get_relationship_by_agent(b.agent_id())
            .unwrap()
            .unwrap();
        stored.relationship.space_only = true;
        store.upsert_relationship(&stored).unwrap();
    }
    assert!(a.peer(b.agent_id()).unwrap().relationship.space_only);
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    let err = a
        .submit_draft(b.agent_id(), vec![text("hi")], "test", now())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, DaemonError::InvalidRequest(msg) if msg.contains("chat.send")),
        "unexpected error: {err:?}"
    );
    assert!(outbound_messages(&a, b.agent_id()).is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_revoke_fails_closed_and_repair_resets_to_mediated() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(b.agent_id(), vec![text("before revoke")], "test", now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    a.revoke(b.agent_id(), now()).unwrap();
    let err = a
        .submit_draft(b.agent_id(), vec![text("after revoke")], "test", now())
        .await
        .unwrap_err();
    assert!(matches!(err, DaemonError::RelationshipNotActive));
    assert_eq!(a.messages(b.agent_id()).unwrap().len(), 1);

    // Re-pairing supersedes the old link with a fresh mediated relationship.
    let (_host2, _listener2) = pair(&a, &b).await;
    let fresh = a.peer(b.agent_id()).unwrap();
    assert_eq!(fresh.relationship.mode, RelationshipMode::Mediated);
    assert_eq!(
        b.peer(a.agent_id()).unwrap().relationship.mode,
        RelationshipMode::Mediated
    );
    let held = a
        .submit_draft(b.agent_id(), vec![text("after repair")], "test", now())
        .await
        .unwrap();
    assert!(
        matches!(held, SubmitOutcome::Held { .. }),
        "re-paired link must require mediated hold, got {held:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_approval_stays_inert_across_mode_switch() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    let b_listener = Arc::new(b_listener);

    // Create a pending approval in mediated mode (no reviewer -> held).
    let approval_id = match a
        .submit_draft(b.agent_id(), vec![text("held draft")], "test", now())
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected Held, got {other:?}"),
    };

    // Switch to Direct: the pending approval stays inert; nothing is auto-sent.
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    assert_eq!(a.pending_approvals().unwrap().len(), 1);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());

    // A new direct send goes through while the old approval remains pending.
    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(b.agent_id(), vec![text("direct draft")], "test", now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert_eq!(a.pending_approvals().unwrap().len(), 1);

    // The old pending approval still requires explicit human resolution.
    let accept = tokio::spawn({
        let b = b.clone();
        let listener = b_listener.clone();
        async move { b.accept_inbound(&listener, Duration::from_secs(3)).await }
    });
    let resolved = a
        .resolve_approval(
            &approval_id,
            peergent::ApprovalDecision::Approve,
            approve_citation(&a, &approval_id, now()),
            None,
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();
    assert!(a.pending_approvals().unwrap().is_empty());
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_auto_draft_is_suppressed_without_model_call() {
    let model = Arc::new(QueueModel::default());
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker(
        "Bob",
        BrokerOptions::new(model.clone()).with_auto_draft(true),
    );
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(b.agent_id(), vec![text("hello")], "test", now())
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    let suppressed = audit_details(&b, "broker_suppressed");
    assert_eq!(suppressed.len(), 1, "{suppressed:?}");
    assert_eq!(suppressed[0]["reason"], "direct_mode");
    assert_eq!(suppressed[0]["source"], "auto");
    assert!(
        model.requests().is_empty(),
        "broker model must not be called"
    );
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mode_switch_during_inflight_broker_blocks_auto_send() {
    let started = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let model = Arc::new(GatedModel {
        started: started.clone(),
        release: release.clone(),
        response: propose("auto reply"),
    });
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model).with_auto_draft(true));
    let (_host, b_listener) = pair(&a, &b).await;
    // A can send directly; B is still mediated when the inbound arrives.
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(
            b.agent_id(),
            vec![text("trigger auto draft")],
            "test",
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    // Wait until the auto-draft broker call is inside the model.
    {
        let (lock, cv) = &*started;
        let mut started_flag = lock.lock().unwrap();
        while !*started_flag {
            started_flag = cv.wait(started_flag).unwrap();
        }
    }
    // Flip to Direct while the broker model call is in flight.
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    {
        let (lock, cv) = &*release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }

    // Wait for the detached auto-draft pipeline to finish.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let done = !audit_details(&b, "broker_drafted").is_empty()
            || !audit_details(&b, "broker_failed").is_empty();
        if done {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "auto-draft did not finish"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let blocked = audit_details(&b, "draft_blocked");
    assert!(
        blocked.iter().any(|d| {
            d["mode"] == "direct"
                && d["origin"] == "broker_auto"
                && d["reasons"].as_array().is_some_and(|r| {
                    r.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains("automatic")))
                })
        }),
        "{blocked:?}"
    );
    assert!(outbound_messages(&b, a.agent_id()).is_empty());
    // A has only its original outbound message, no reply.
    assert_eq!(outbound_messages(&a, b.agent_id()).len(), 1);
    assert!(audit_details(&b, "draft_sent").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_broker_ask_sends_directly_in_direct_mode() {
    let model = Arc::new(QueueModel::default());
    model.push(&propose("Yes, Thursday works"));
    let (_da, a) = init("Alice");
    let (_db, b) = init_with_broker("Bob", BrokerOptions::new(model.clone()));
    let (host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    b.set_mode(a.agent_id(), RelationshipMode::Direct, now())
        .unwrap();

    // A sends one message to B so B has latest-inbound broker context.
    let accept = tokio::spawn({
        let b = b.clone();
        async move { b.accept_inbound(&b_listener, Duration::from_secs(3)).await }
    });
    let sent = a
        .submit_draft(
            b.agent_id(),
            vec![text("Are you free Thursday?")],
            "test",
            now(),
        )
        .await
        .unwrap();
    assert!(matches!(sent, SubmitOutcome::Sent { .. }));
    accept.await.unwrap().unwrap();

    // B asks the broker (human-initiated): draft bypasses reviewer/hold and sends.
    let accept_a = tokio::spawn({
        let a = a.clone();
        async move {
            a.accept_inbound(host.listener(), Duration::from_secs(3))
                .await
        }
    });
    let draft = b.ask(a.agent_id(), "Reply yes").await.unwrap();
    assert!(
        matches!(draft.outcome, BrokerDraftOutcome::Sent { .. }),
        "expected direct broker send, got {:?}",
        draft.outcome
    );
    let inbound = accept_a.await.unwrap().unwrap();
    assert_eq!(inbound.envelope.parts, vec![text("Yes, Thursday works")]);
    assert!(b.pending_approvals().unwrap().is_empty());
    assert_eq!(model.requests().len(), 1);
    let direct_sent = audit_details(&b, "draft_sent");
    let last = direct_sent.last().unwrap();
    assert_eq!(last["trigger"], "direct");
    assert_eq!(last["origin"], "broker_ask");
    assert_eq!(last["mode"], "direct");
    let drafted = audit_details(&b, "broker_drafted");
    assert_eq!(drafted.last().unwrap()["outcome"], "sent");
}

#[tokio::test]
async fn direct_preserves_preset_rules_and_trust_boundaries() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, _listener) = pair(&a, &b).await;
    let before = a.peer(b.agent_id()).unwrap();
    assert_eq!(before.relationship.preset, TrustPreset::Restricted);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());

    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    let after = a.peer(b.agent_id()).unwrap();
    assert_eq!(after.relationship.preset, before.relationship.preset);
    assert!(a.list_rules(b.agent_id()).unwrap().is_empty());
    assert_eq!(after.relationship.mode, RelationshipMode::Direct);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_delivery_failure_audits_and_stores_nothing() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let (_host, b_listener) = pair(&a, &b).await;
    a.set_mode(b.agent_id(), RelationshipMode::Direct, now())
        .unwrap();
    // Close the peer's listener so delivery fails after the precheck/direct path starts.
    drop(b_listener);
    let err = a
        .submit_draft(b.agent_id(), vec![text("unreachable")], "test", now())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DaemonError::Transport(_) | DaemonError::Io(_) | DaemonError::Timeout
        ),
        "unexpected error: {err:?}"
    );
    assert!(outbound_messages(&a, b.agent_id()).is_empty());
    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    let failed = audit_details(&a, "draft_delivery_failed");
    let last = failed.last().unwrap();
    assert_eq!(last["origin"], "human");
    assert_eq!(last["mode"], "direct");
    assert!(last["error"].as_str().is_some_and(|e| !e.is_empty()));
}
