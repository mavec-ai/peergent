//! Phase 0 approval tests (kept at the historical filename).
//!
//! Approvals are one local human gesture on an exact stored draft hash. They no
//! longer require or accept citations: legacy `ApprovalReply` citations are not
//! consulted, `resolve_approval` has no citations parameter, and approval audit
//! records never carry citations.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use peergent::{
    ApprovalDecision, Daemon, DaemonError, DaemonOptions, DepositResult, InboundMessage,
    PairingHost, PostboxApi, PostboxError, PostboxRecord, ResolveOutcome, SubmitOutcome,
    TransportListener, util::now_ms,
};
use peergent_core::{ApprovalStatus, Part, UserMessageKind, draft_hash};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use serde_json::Value;
use tempfile::TempDir;

const PASS: &str = "approval-citation-flow-passphrase";

fn init(name: &str) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init(dir.path(), name, PASS).unwrap();
    (dir, daemon)
}

fn init_with_options(name: &str, options: DaemonOptions) -> (TempDir, Daemon) {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::init_with_options(dir.path(), name, PASS, options).unwrap();
    (dir, daemon)
}

#[derive(Default)]
struct QueueModel {
    responses: Mutex<VecDeque<String>>,
}

impl QueueModel {
    fn push(&self, raw: &str) {
        self.responses.lock().unwrap().push_back(raw.to_string());
    }
}

impl ChatModel for QueueModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| LlmError::Model("no scripted response".to_string()))
    }
}

struct PairGuard {
    _host: PairingHost,
    listener: TransportListener,
}

async fn pair(a: &Daemon, b: &Daemon) -> PairGuard {
    let host = PairingHost::start(a, "127.0.0.1:0", "Alice", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = b.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (h, j) = tokio::join!(
        host.wait_for_peer(|_| true),
        b.join_invite(&code, &addr, |_| true)
    );
    h.unwrap();
    j.unwrap();
    PairGuard {
        _host: host,
        listener,
    }
}

fn base_time() -> u64 {
    now_ms().saturating_sub(30_000)
}

fn text(body: &str) -> Part {
    Part::Text {
        text: body.to_string(),
    }
}

async fn hold(a: &Daemon, b: &Daemon, body: &str, now: u64) -> String {
    match a
        .submit_host_agent_draft(b.agent_id(), vec![text(body)], None, now)
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    }
}

async fn approve_and_accept(
    a: &Daemon,
    b: &Daemon,
    guard: &PairGuard,
    approval_id: &str,
    reason: Option<&str>,
    now: u64,
) -> (ResolveOutcome, InboundMessage) {
    let (resolved, inbound) = tokio::join!(
        a.resolve_approval(approval_id, ApprovalDecision::Approve, reason, now),
        async {
            tokio::time::timeout(
                Duration::from_secs(5),
                b.accept_inbound(&guard.listener, Duration::from_secs(5)),
            )
            .await
            .expect("timed out waiting for approved inbound")
            .unwrap()
        }
    );
    (resolved.unwrap(), inbound)
}

fn audit_details(daemon: &Daemon, event: &str) -> Vec<Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

#[tokio::test]
async fn approval_succeeds_without_citation_via_single_local_gesture() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();

    let approval_id = hold(&a, &b, "Draft one", base).await;
    let stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Pending);
    assert_eq!(stored.trigger, "human_approval_required");
    assert_eq!(
        stored.reason.as_deref(),
        Some("Human approval required before sending.")
    );
    assert_eq!(
        stored.draft_hash,
        draft_hash(&stored.relationship_id, &stored.draft)
    );
    stored.verify_integrity().unwrap();
    assert!(a.pending_approvals().unwrap().iter().any(|ap| {
        ap.id == approval_id
            && ap.status == ApprovalStatus::Pending
            && ap.draft.parts == vec![text("Draft one")]
    }));

    let (resolved, inbound) =
        approve_and_accept(&a, &b, &guard, &approval_id, Some("ok"), base + 20).await;
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound.envelope.parts, vec![text("Draft one")]);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    assert!(a.pending_approvals().unwrap().is_empty());

    let resolved_stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(resolved_stored.status, ApprovalStatus::Approved);
    assert_eq!(resolved_stored.reason.as_deref(), Some("ok"));
    assert_eq!(resolved_stored.resolved_at_ms, Some(base + 20));

    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0]["approval_id"], approval_id);
    assert_eq!(approved[0]["draft_hash"], stored.draft_hash);
    assert!(approved[0].get("citations").is_none());
    assert!(approved[0].get("recorded_message").is_none());
    let sent = audit_details(&a, "draft_sent");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["trigger"], "human_approval");
    assert_eq!(sent[0]["approval_id"], approval_id);
    assert!(sent[0].get("citations").is_none());
    assert!(sent[0].get("mode").is_none());
    assert!(a.audit_verify().unwrap() > 0);
}

#[tokio::test]
async fn human_resolution_reason_is_optional() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base + 1).await;

    let (resolved1, inbound1) =
        approve_and_accept(&a, &b, &guard, &approval1, None, base + 20).await;
    assert!(matches!(resolved1, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound1.envelope.parts, vec![text("Draft one")]);
    let stored1 = a.approval(&approval1).unwrap().unwrap();
    assert_eq!(stored1.status, ApprovalStatus::Approved);
    assert_eq!(stored1.reason, None);
    assert_eq!(stored1.resolved_at_ms, Some(base + 20));

    let (resolved2, inbound2) =
        approve_and_accept(&a, &b, &guard, &approval2, Some("human note"), base + 30).await;
    assert!(matches!(resolved2, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound2.envelope.parts, vec![text("Draft two")]);
    let stored2 = a.approval(&approval2).unwrap().unwrap();
    assert_eq!(stored2.status, ApprovalStatus::Approved);
    assert_eq!(stored2.reason.as_deref(), Some("human note"));
    assert_eq!(stored2.resolved_at_ms, Some(base + 30));

    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 2);
    assert!(a.pending_approvals().unwrap().is_empty());
    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 2);
    assert!(
        approved
            .iter()
            .all(|detail| detail.get("citations").is_none())
    );
    let sent = audit_details(&a, "draft_sent");
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .all(|detail| detail["trigger"] == "human_approval")
    );
}

#[tokio::test]
async fn approval_hash_mismatch_fails_closed() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();
    let approval_id = hold(&a, &b, "Original", base).await;

    // Tamper with the stored draft payload while leaving the stored hash alone.
    let db_path = a.data_dir().join("peergent.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let payload_json: String = conn
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1",
                [&approval_id],
                |row| row.get(0),
            )
            .unwrap();
        let mut payload: Value = serde_json::from_str(&payload_json).unwrap();
        payload["draft"]["parts"][0]["text"] = Value::String("Tampered".to_string());
        conn.execute(
            "UPDATE approvals SET payload_json = ?1 WHERE id = ?2",
            rusqlite::params![serde_json::to_string(&payload).unwrap(), approval_id],
        )
        .unwrap();
    }

    let err = a
        .resolve_approval(
            &approval_id,
            ApprovalDecision::Approve,
            Some("ok"),
            base + 10,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DaemonError::DraftIntegrity(_)),
        "expected DraftIntegrity, got {err:?}"
    );
    let deny_err = a
        .resolve_approval(&approval_id, ApprovalDecision::Deny, None, base + 11)
        .await
        .unwrap_err();
    assert!(
        matches!(deny_err, DaemonError::DraftIntegrity(_)),
        "expected DraftIntegrity on deny, got {deny_err:?}"
    );

    let stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Pending);
    assert!(stored.resolved_at_ms.is_none());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "approval_approved").is_empty());
    assert!(audit_details(&a, "approval_denied").is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
}

#[tokio::test]
async fn approval_for_stale_superseded_relationship_fails_closed() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard1 = pair(&a, &b).await;
    let base = base_time();
    let approval_id = hold(&a, &b, "Stale draft", base).await;

    // Re-pairing supersedes the old relationship (revoking it and changing rel id).
    let _guard2 = pair(&a, &b).await;
    let err = a
        .resolve_approval(
            &approval_id,
            ApprovalDecision::Approve,
            Some("ok"),
            base + 20,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, DaemonError::RelationshipNotActive),
        "expected RelationshipNotActive, got {err:?}"
    );
    let stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Pending);
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
    assert!(audit_details(&a, "approval_approved").is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
}

#[tokio::test]
async fn deny_and_drop_are_terminal_citation_free_and_audited() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let _guard = pair(&a, &b).await;
    let base = base_time();
    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base + 1).await;
    let approval3 = hold(&a, &b, "Draft three", base + 2).await;

    let denied = a
        .resolve_approval(
            &approval1,
            ApprovalDecision::Deny,
            Some("not comfortable"),
            base + 30,
        )
        .await
        .unwrap();
    assert_eq!(denied, ResolveOutcome::Denied);
    let stored = a.approval(&approval1).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Denied);
    assert_eq!(stored.reason.as_deref(), Some("not comfortable"));
    assert_eq!(stored.resolved_at_ms, Some(base + 30));
    let denied_audit = audit_details(&a, "approval_denied");
    assert_eq!(denied_audit.len(), 1);
    assert_eq!(denied_audit[0]["approval_id"], approval1);
    assert_eq!(denied_audit[0]["reason"], "not comfortable");
    assert!(denied_audit[0].get("citations").is_none());
    assert!(audit_details(&a, "approval_dropped").is_empty());
    assert!(matches!(
        a.resolve_approval(&approval1, ApprovalDecision::Deny, None, base + 31)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));
    assert!(matches!(
        a.resolve_approval(&approval1, ApprovalDecision::Approve, None, base + 32)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));

    let dropped = a
        .resolve_approval(&approval2, ApprovalDecision::Drop, Some("stale"), base + 40)
        .await
        .unwrap();
    assert_eq!(dropped, ResolveOutcome::Dropped);
    let stored = a.approval(&approval2).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Dropped);
    assert_eq!(stored.reason.as_deref(), Some("stale"));
    let drop_audit = audit_details(&a, "approval_dropped");
    assert_eq!(drop_audit.len(), 1);
    assert_eq!(drop_audit[0]["approval_id"], approval2);
    assert_eq!(drop_audit[0]["reason"], "stale");
    assert!(drop_audit[0].get("citations").is_none());
    assert!(matches!(
        a.resolve_approval(&approval2, ApprovalDecision::Drop, None, base + 41)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));
    assert!(matches!(
        a.resolve_approval(&approval2, ApprovalDecision::Approve, None, base + 42)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));

    // Denying without a human reason is allowed and clears the hold reason.
    let denied3 = a
        .resolve_approval(&approval3, ApprovalDecision::Deny, None, base + 50)
        .await
        .unwrap();
    assert_eq!(denied3, ResolveOutcome::Denied);
    let stored3 = a.approval(&approval3).unwrap().unwrap();
    assert_eq!(stored3.status, ApprovalStatus::Denied);
    assert_eq!(stored3.reason, None);
    assert_eq!(stored3.resolved_at_ms, Some(base + 50));
    assert_eq!(audit_details(&a, "approval_denied").len(), 2);

    assert!(a.pending_approvals().unwrap().is_empty());
    assert!(audit_details(&a, "draft_sent").is_empty());
    assert!(audit_details(&a, "approval_approved").is_empty());
    assert!(b.messages(a.agent_id()).unwrap().is_empty());
}

#[tokio::test]
async fn legacy_approval_reply_messages_are_not_used_by_approvals() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval1 = hold(&a, &b, "Draft one", base).await;
    let approval2 = hold(&a, &b, "Draft two", base + 1).await;

    // Legacy ApprovalReply rows exist and are even negative/stale-looking, but
    // approvals are one explicit local gesture and do not consult citations.
    let positive = a
        .record_user_message(
            b.agent_id(),
            "Yes, approve and send it.",
            UserMessageKind::ApprovalReply,
            Some(&approval1),
            None,
            base + 5,
        )
        .unwrap();
    let negative = a
        .record_user_message(
            b.agent_id(),
            "No, do not send it.",
            UserMessageKind::ApprovalReply,
            Some(&approval2),
            None,
            base + 6,
        )
        .unwrap();
    assert_eq!(
        positive.reply_to_approval_id.as_deref(),
        Some(approval1.as_str())
    );
    assert_eq!(
        negative.reply_to_approval_id.as_deref(),
        Some(approval2.as_str())
    );

    let (resolved1, inbound1) =
        approve_and_accept(&a, &b, &guard, &approval1, Some("ok"), base + 20).await;
    assert!(matches!(resolved1, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound1.envelope.parts, vec![text("Draft one")]);
    let (resolved2, inbound2) =
        approve_and_accept(&a, &b, &guard, &approval2, None, base + 30).await;
    assert!(matches!(resolved2, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound2.envelope.parts, vec![text("Draft two")]);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 2);

    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 2);
    assert!(
        approved
            .iter()
            .all(|detail| detail.get("citations").is_none())
    );
    let sent = audit_details(&a, "draft_sent");
    assert_eq!(sent.len(), 2);
    assert!(
        sent.iter()
            .all(|detail| detail["trigger"] == "human_approval")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_and_double_resolution_delivers_exactly_once() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval_id = hold(&a, &b, "Concurrent approval", base).await;

    let (r1, r2, inbound) = tokio::join!(
        a.resolve_approval(
            &approval_id,
            ApprovalDecision::Approve,
            Some("first"),
            base + 20
        ),
        a.resolve_approval(
            &approval_id,
            ApprovalDecision::Approve,
            Some("second"),
            base + 21
        ),
        b.accept_inbound(&guard.listener, Duration::from_secs(3))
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
    let inbound = inbound.unwrap();
    assert_eq!(inbound.envelope.parts, vec![text("Concurrent approval")]);
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    assert!(a.pending_approvals().unwrap().is_empty());
    assert_eq!(audit_details(&a, "approval_approved").len(), 1);
    assert_eq!(audit_details(&a, "draft_sent").len(), 1);

    assert!(matches!(
        a.resolve_approval(&approval_id, ApprovalDecision::Approve, None, base + 30)
            .await,
        Err(DaemonError::ApprovalAlreadyResolved(_))
    ));
    assert_eq!(b.messages(a.agent_id()).unwrap().len(), 1);
    let sent = audit_details(&a, "draft_sent");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["trigger"], "human_approval");
    assert_eq!(sent[0]["approval_id"], approval_id);
}

struct AcceptingPostbox;

#[async_trait]
impl PostboxApi for AcceptingPostbox {
    async fn deposit(&self, _record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        Ok(DepositResult { duplicate: false })
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        Ok(Vec::new())
    }

    async fn ack(&self, _routing_id: &str, _deposit_ids: &[String]) -> Result<u64, PostboxError> {
        Ok(0)
    }
}

#[tokio::test]
async fn queued_postbox_approval_audits_human_approval_without_citations() {
    let (_da, a) = init_with_options(
        "Alice",
        DaemonOptions::tcp_only().with_postbox(Arc::new(AcceptingPostbox)),
    );
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval = hold(&a, &b, "Queued draft", base).await;
    // Make the peer unreachable so approval delivery queues through Postbox.
    drop(guard);
    let resolved = a
        .resolve_approval(&approval, ApprovalDecision::Approve, Some("ok"), base + 20)
        .await
        .unwrap();
    let message_id = match resolved {
        ResolveOutcome::Queued { message_id, .. } => message_id,
        other => panic!("expected Queued, got {other:?}"),
    };
    let finished = a.approval(&approval).unwrap().unwrap();
    assert_eq!(finished.status, ApprovalStatus::Approved);
    assert_eq!(finished.reason.as_deref(), Some("ok"));
    assert!(a.pending_approvals().unwrap().is_empty());
    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0]["approval_id"], approval);
    assert!(approved[0].get("citations").is_none());
    let queued = audit_details(&a, "draft_queued");
    assert_eq!(queued.len(), 1);
    assert_eq!(queued[0]["trigger"], "human_approval");
    assert_eq!(queued[0]["approval_id"], approval);
    assert_eq!(queued[0]["message_id"], message_id);
    assert!(queued[0].get("citations").is_none());
    assert!(audit_details(&a, "draft_sent").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovered_in_flight_approval_can_be_approved_without_citations() {
    let dir = tempfile::tempdir().unwrap();
    let a = Daemon::init(dir.path(), "Alice", PASS).unwrap();
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    let approval_id = hold(&a, &b, "Recovered draft", base).await;
    drop(a);
    {
        let mut store = peergent_store::Store::open(&dir.path().join("peergent.sqlite")).unwrap();
        let claim = store
            .claim_approval(&approval_id, now_ms())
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
        // Dropping the claim guard simulates a crashed resolver.
    }
    let reopened = Daemon::open(dir.path(), PASS).unwrap();
    let pending = reopened.pending_approvals().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, approval_id);
    assert_eq!(pending[0].status, ApprovalStatus::Pending);
    assert!(
        reopened
            .audit_events()
            .unwrap()
            .iter()
            .any(|entry| entry.event == "approvals_recovered")
    );

    let (resolved, inbound) = tokio::join!(
        reopened.resolve_approval(
            &approval_id,
            ApprovalDecision::Approve,
            Some("ok"),
            base + 20
        ),
        tokio::time::timeout(
            Duration::from_secs(5),
            b.accept_inbound(&guard.listener, Duration::from_secs(5)),
        )
    );
    assert!(matches!(resolved.unwrap(), ResolveOutcome::Sent { .. }));
    assert_eq!(
        inbound.unwrap().unwrap().envelope.parts,
        vec![text("Recovered draft")]
    );
    assert!(reopened.pending_approvals().unwrap().is_empty());
    let approved = audit_details(&reopened, "approval_approved");
    assert_eq!(approved.len(), 1);
    assert!(approved[0].get("citations").is_none());
    let sent = audit_details(&reopened, "draft_sent");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["trigger"], "human_approval");
}

#[tokio::test]
async fn reviewer_prose_is_not_stored_in_approval_or_audit() {
    const REVIEWER_PROSE: &str = "REVIEWER_MODEL_PROSE_MUST_NOT_LEAK";
    let reviewer = Arc::new(QueueModel::default());
    let (_da, a) = init_with_options(
        "Alice",
        DaemonOptions::tcp_only()
            .with_reviewer(reviewer.clone())
            .with_transport(peergent::TransportOptions::tcp_only()),
    );
    let (_db, b) = init("Bob");
    let guard = pair(&a, &b).await;
    let base = base_time();
    reviewer.push(&format!(
        r#"{{"decision":"ask","reason":"{REVIEWER_PROSE}"}}"#
    ));
    let outcome = a
        .submit_host_agent_draft(b.agent_id(), vec![text("Draft with review")], None, base)
        .await
        .unwrap();
    let approval_id = match outcome {
        SubmitOutcome::Held {
            approval_id,
            code,
            reason,
        } => {
            assert_eq!(code, "reviewer_ask");
            assert_eq!(reason, "Reviewer triage requires human approval.");
            approval_id
        }
        other => panic!("expected Held, got {other:?}"),
    };
    let stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(stored.trigger, "reviewer_ask");
    assert_eq!(
        stored.reason.as_deref(),
        Some("Reviewer triage requires human approval.")
    );
    assert!(
        !serde_json::to_string(&stored)
            .unwrap()
            .contains(REVIEWER_PROSE)
    );
    assert!(a.audit_events().unwrap().iter().all(|entry| {
        !entry.detail_json.contains(REVIEWER_PROSE) && entry.event != "draft_sent"
    }));

    let (resolved, inbound) =
        approve_and_accept(&a, &b, &guard, &approval_id, None, base + 20).await;
    assert!(matches!(resolved, ResolveOutcome::Sent { .. }));
    assert_eq!(inbound.envelope.parts, vec![text("Draft with review")]);
    let stored = a.approval(&approval_id).unwrap().unwrap();
    assert_eq!(stored.status, ApprovalStatus::Approved);
    assert_eq!(stored.reason, None);
    let approved = audit_details(&a, "approval_approved");
    assert_eq!(approved.len(), 1);
    assert!(approved[0].get("citations").is_none());
    assert!(
        a.audit_events()
            .unwrap()
            .iter()
            .all(|entry| !entry.detail_json.contains(REVIEWER_PROSE))
    );
    let sent = audit_details(&a, "draft_sent");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["trigger"], "human_approval");
}
