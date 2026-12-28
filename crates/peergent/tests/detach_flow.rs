use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::Duration,
};

use peergent::{
    ApprovalDecision, BrokerOptions, Daemon, DaemonError, DaemonOptions, DepositResult,
    PairingHost, PostboxApi, PostboxError, PostboxRecord, ResolveOutcome, RuleExpiry,
    SubmitOutcome, TransportListener, util::now_ms,
};
use peergent_core::{
    ApprovalStatus, Capability, OngoingJobKind, OngoingJobStatus, Part, RelationshipMode,
    RuleEffect, TrustPreset, UserMessageKind,
};
use peergent_llm::{ChatModel, ChatRequest, LlmError};
use serde_json::Value;
use tempfile::TempDir;

const PASS: &str = "detach-flow-test-passphrase";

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

fn audit_details(daemon: &Daemon, event: &str) -> Vec<Value> {
    daemon
        .audit_events()
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event == event)
        .map(|entry| serde_json::from_str(&entry.detail_json).unwrap())
        .collect()
}

fn base_time() -> u64 {
    now_ms().saturating_sub(30_000)
}

/// Pair `receiver` as invitee and keep its advertised listener alive for inbound
/// delivery. Returns the (idle) host and the receiver's listener.
async fn pair_with_listener(
    receiver: &Daemon,
    sender: &Daemon,
) -> (PairingHost, TransportListener) {
    let host = PairingHost::start(sender, "127.0.0.1:0", "Sender", 60_000, now_ms(), false)
        .await
        .unwrap();
    let code = host.invite_code().to_string();
    let listener = receiver.secure_listener("127.0.0.1:0").await.unwrap();
    let addr = listener.tcp_local_addr().unwrap().to_string();
    let (h, j) = tokio::join!(
        host.wait_for_peer(|_| true),
        receiver.join_invite(&code, &addr, |_| true)
    );
    h.unwrap();
    j.unwrap();
    (host, listener)
}

async fn pair_simple(a: &Daemon, b: &Daemon) -> TransportListener {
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
    // Exercise the web handoff helper; the listener stays usable for accept loops.
    host.into_listener()
}

async fn wait_until<F: FnMut() -> bool>(what: &str, mut check: F) {
    for _ in 0..500 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

struct NoopModel;

impl ChatModel for NoopModel {
    fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
        Ok(r#"{"action":"no_reply"}"#.to_string())
    }
}

#[tokio::test]
async fn pause_blocks_delivery_and_authority_actions_but_allows_safe_terminal_actions() {
    let (_da, a) = init("Alice");
    let (_db, b) = init("Bob");
    let guard = pair_simple(&a, &b).await;
    let base = base_time();

    // Prepare one held approval, its citation, one rule, one proposal, and a job.
    let approval = match a
        .submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: "hello".to_string(),
            }],
            "test",
            base,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let citation = a
        .record_user_message(
            b.agent_id(),
            "Yes, approve and send it.",
            UserMessageKind::ApprovalReply,
            Some(&approval),
            None,
            base + 1,
        )
        .unwrap();
    let denial = match a
        .submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: "second".to_string(),
            }],
            "test",
            base + 2,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let drop_id = match a
        .submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: "third".to_string(),
            }],
            "test",
            base + 3,
        )
        .await
        .unwrap()
    {
        SubmitOutcome::Held { approval_id, .. } => approval_id,
        other => panic!("expected held, got {other:?}"),
    };
    let rule = a
        .set_rule(
            b.agent_id(),
            RuleEffect::Allow,
            vec![Capability::ChatSend],
            vec!["message".to_string()],
            "Allow chat.send for data classes: message on this connection.",
            None,
            RuleExpiry::Temporary(base + 3_600_000),
            base + 4,
        )
        .unwrap();
    let request = a
        .record_user_message(
            b.agent_id(),
            "Allow messages for 1 day",
            UserMessageKind::RuleRequest,
            None,
            None,
            base + 5,
        )
        .unwrap();
    let proposal = a
        .propose_rule_from_message(b.agent_id(), &request.id, base + 6)
        .unwrap();

    let paused = a.pause_relationship(b.agent_id(), base + 10).unwrap();
    assert_eq!(
        paused.relationship.state,
        peergent_core::RelationshipState::Paused
    );
    let pause_audit = audit_details(&a, "relationship_paused");
    assert_eq!(pause_audit.len(), 1);
    assert_eq!(pause_audit[0]["rel_id"], paused.relationship.id);
    // Idempotent pause adds no second audit.
    a.pause_relationship(b.agent_id(), base + 11).unwrap();
    assert_eq!(audit_details(&a, "relationship_paused").len(), 1);

    // Blocked while paused: new drafts, approve (even with a valid citation), new messages.
    assert!(matches!(
        a.submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: "blocked".to_string(),
            }],
            "test",
            base + 12,
        )
        .await,
        Err(DaemonError::RelationshipNotActive)
    ));
    assert!(matches!(
        a.resolve_approval(
            &approval,
            ApprovalDecision::Approve,
            std::slice::from_ref(&citation.id),
            None,
            base + 13,
        )
        .await,
        Err(DaemonError::RelationshipNotActive)
    ));
    assert_eq!(
        a.approval(&approval).unwrap().unwrap().status,
        ApprovalStatus::Pending
    );
    assert!(matches!(
        a.record_user_message(
            b.agent_id(),
            "new message",
            UserMessageKind::ChatMessage,
            None,
            None,
            base + 14,
        ),
        Err(DaemonError::RelationshipNotActive)
    ));

    // Safe terminal/settings actions remain allowed while paused.
    assert_eq!(
        a.resolve_approval(&denial, ApprovalDecision::Deny, &[], Some("no"), base + 15)
            .await
            .unwrap(),
        ResolveOutcome::Denied
    );
    assert_eq!(
        a.resolve_approval(&drop_id, ApprovalDecision::Drop, &[], None, base + 16)
            .await
            .unwrap(),
        ResolveOutcome::Dropped
    );
    assert_eq!(
        a.reject_rule_proposal(&proposal.id, base + 17)
            .unwrap()
            .status,
        peergent_core::RuleProposalStatus::Rejected
    );
    assert!(a.delete_rule(&rule.id).unwrap());
    let updated = a
        .set_preset(b.agent_id(), TrustPreset::Trusted, base + 18)
        .unwrap();
    assert_eq!(updated.relationship.preset, TrustPreset::Trusted);
    let updated = a
        .set_mode(b.agent_id(), RelationshipMode::Direct, base + 19)
        .unwrap();
    assert_eq!(updated.relationship.mode, RelationshipMode::Direct);

    // Resume restores active operations and audits once.
    let resumed = a.resume_relationship(b.agent_id(), base + 20).unwrap();
    assert_eq!(
        resumed.relationship.state,
        peergent_core::RelationshipState::Active
    );
    let resume_audit = audit_details(&a, "relationship_resumed");
    assert_eq!(resume_audit.len(), 1);
    assert_eq!(resume_audit[0]["rel_id"], resumed.relationship.id);
    a.resume_relationship(b.agent_id(), base + 21).unwrap();
    assert_eq!(audit_details(&a, "relationship_resumed").len(), 1);
    // Switched back to mediated so a new human draft is held again.
    a.set_mode(b.agent_id(), RelationshipMode::Mediated, base + 22)
        .unwrap();
    let after = a
        .submit_draft(
            b.agent_id(),
            vec![Part::Text {
                text: "after resume".to_string(),
            }],
            "test",
            base + 23,
        )
        .await
        .unwrap();
    assert!(matches!(after, SubmitOutcome::Held { .. }));

    // Pause/re-attach while Direct mode end-to-end over the listener blocks inbound.
    drop(guard);
    let (_da2, receiver) = init("Receiver");
    let (_db2, sender) = init("Sender");
    let (_host, listener) = pair_with_listener(&receiver, &sender).await;
    sender
        .set_mode(receiver.agent_id(), RelationshipMode::Direct, now_ms())
        .unwrap();
    let first = sender.submit_draft(
        receiver.agent_id(),
        vec![Part::Text {
            text: "direct-1".to_string(),
        }],
        "test",
        now_ms(),
    );
    let accept = receiver.accept_inbound(&listener, Duration::from_secs(5));
    let (sent, accepted) = tokio::join!(first, accept);
    assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
    accepted.unwrap();

    receiver
        .pause_relationship(sender.agent_id(), now_ms())
        .unwrap();
    let blocked = sender.submit_draft(
        receiver.agent_id(),
        vec![Part::Text {
            text: "direct-2".to_string(),
        }],
        "test",
        now_ms(),
    );
    let reject = receiver.accept_inbound(&listener, Duration::from_secs(5));
    let (blocked_outcome, reject_outcome) = tokio::join!(blocked, reject);
    assert!(blocked_outcome.is_err());
    assert!(reject_outcome.is_err());

    receiver
        .resume_relationship(sender.agent_id(), now_ms())
        .unwrap();
    let resumed_send = sender.submit_draft(
        receiver.agent_id(),
        vec![Part::Text {
            text: "direct-3".to_string(),
        }],
        "test",
        now_ms(),
    );
    let accept_again = receiver.accept_inbound(&listener, Duration::from_secs(5));
    let (sent, accepted) = tokio::join!(resumed_send, accept_again);
    assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
    accepted.unwrap();
}

#[tokio::test]
async fn pause_cancels_job_and_readonly_helpers_do_not_mutate() {
    let broker = BrokerOptions::new(Arc::new(NoopModel));
    let (_da, a) = init_with_options("Alice", DaemonOptions::tcp_only().with_broker(broker));
    let (_db, b) = init("Bob");
    let _listener = pair_simple(&a, &b).await;
    let base = base_time();

    // Create an already-due job using a caller timestamp in the past.
    let past = now_ms().saturating_sub(3_600_000);
    a.create_ongoing_job(b.agent_id(), OngoingJobKind::ReplyWatch, 2, 60_000, past)
        .unwrap();
    let audit_before = a.audit_events().unwrap().len();
    let readonly = a.list_ongoing_jobs_readonly(b.agent_id()).unwrap();
    assert_eq!(readonly.len(), 1);
    assert_eq!(readonly[0].status, OngoingJobStatus::Active);
    assert_eq!(
        readonly[0].effective_status(now_ms()),
        OngoingJobStatus::Expired
    );
    assert_eq!(
        a.audit_events().unwrap().len(),
        audit_before,
        "readonly list must not append expiry audits"
    );

    // The mutating API expires + audits as before.
    let listed = a.list_ongoing_jobs(b.agent_id()).unwrap();
    assert_eq!(listed[0].status, OngoingJobStatus::Expired);
    assert_eq!(audit_details(&a, "ongoing_job_expired").len(), 1);

    // Fresh active job is cancelled atomically by pause and audited with reason.
    let job = a
        .create_ongoing_job(b.agent_id(), OngoingJobKind::ReplyWatch, 3, 3_600_000, base)
        .unwrap();
    a.pause_relationship(b.agent_id(), base + 10).unwrap();
    let cancelled = audit_details(&a, "ongoing_job_cancelled");
    let job_audit = cancelled
        .iter()
        .find(|detail| detail["job_id"] == job.id)
        .expect("cancelled job audited");
    assert_eq!(job_audit["reason"], "relationship_paused");
    assert_eq!(
        a.ongoing_job(&job.id).unwrap().unwrap().status,
        OngoingJobStatus::Cancelled
    );

    // Audit read-only helpers.
    assert!(a.latest_audit_seq().unwrap() >= 2);
    let events = a.audit_event_names().unwrap();
    assert!(events.contains(&"relationship_paused".to_string()));
    let peer_ids = a.peer_relationship_ids(b.agent_id()).unwrap();
    let (entries, total) = a
        .audit_page(None, Some(&job.id), Some((b.agent_id(), &peer_ids)), 10)
        .unwrap();
    assert_eq!(total, entries.len());
    assert!(!entries.is_empty());
    let (entries, total) = a
        .audit_page(Some("relationship_paused"), None, None, 10)
        .unwrap();
    assert_eq!(total, 1);
    assert_eq!(entries[0].event, "relationship_paused");
    drop(_listener);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_auto_draft_fails_closed_when_paused() {
    #[derive(Clone)]
    struct BlockingModel {
        entered: mpsc::Sender<()>,
        release: Arc<Mutex<mpsc::Receiver<()>>>,
    }
    impl ChatModel for BlockingModel {
        fn complete(&self, _request: &ChatRequest) -> Result<String, LlmError> {
            let _ = self.entered.send(());
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            Ok(r#"{"action":"propose_reply","parts":[{"type":"text","text":"auto"}]}"#.to_string())
        }
    }

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let model = Arc::new(BlockingModel {
        entered: entered_tx,
        release: Arc::new(Mutex::new(release_rx)),
    });
    let broker = BrokerOptions::new(model).with_auto_draft(true);
    let (_da, receiver) =
        init_with_options("Receiver", DaemonOptions::tcp_only().with_broker(broker));
    let (_db, sender) = init("Sender");
    let (_host, listener) = pair_with_listener(&receiver, &sender).await;
    sender
        .set_mode(receiver.agent_id(), RelationshipMode::Direct, now_ms())
        .unwrap();
    assert_eq!(
        receiver
            .set_preset(sender.agent_id(), TrustPreset::Collaborator, now_ms())
            .unwrap()
            .relationship
            .preset,
        TrustPreset::Collaborator
    );

    let send = sender.submit_draft(
        receiver.agent_id(),
        vec![Part::Text {
            text: "trigger auto draft".to_string(),
        }],
        "test",
        now_ms(),
    );
    let accept = receiver.accept_inbound(&listener, Duration::from_secs(5));
    let (sent, accepted) = tokio::join!(send, accept);
    assert!(matches!(sent.unwrap(), SubmitOutcome::Sent { .. }));
    accepted.unwrap();

    // Wait until the broker model call is in flight; then pause, then release.
    let entered = tokio::task::spawn_blocking(move || {
        entered_rx.recv_timeout(Duration::from_secs(5)).is_ok()
    })
    .await
    .unwrap();
    assert!(entered, "broker model was not invoked");
    receiver
        .pause_relationship(sender.agent_id(), now_ms())
        .unwrap();
    release_tx.send(()).unwrap();
    wait_until("auto draft to fail closed", || {
        receiver
            .audit_events()
            .unwrap()
            .iter()
            .any(|entry| entry.event == "broker_failed")
    })
    .await;
    assert!(receiver.pending_approvals().unwrap().is_empty());
    // Only the inbound peer message exists; no outbound draft/approval was created.
    let messages = receiver.messages(sender.agent_id()).unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].direction, peergent::MessageDirection::Inbound);
}

#[derive(Default)]
struct CapturePostbox {
    records: Mutex<Vec<PostboxRecord>>,
}

#[async_trait::async_trait]
impl PostboxApi for CapturePostbox {
    async fn deposit(&self, record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        self.records.lock().unwrap().push(record.clone());
        Ok(DepositResult { duplicate: false })
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        Ok(Vec::new())
    }

    async fn ack(&self, _routing_id: &str, _deposit_ids: &[String]) -> Result<u64, PostboxError> {
        Ok(0)
    }
}

struct PauseFetchPostbox {
    record: Mutex<Option<PostboxRecord>>,
    target: Mutex<Option<(Daemon, String)>>,
    pause_once: AtomicBool,
    acked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl PostboxApi for PauseFetchPostbox {
    async fn deposit(&self, _record: &PostboxRecord) -> Result<DepositResult, PostboxError> {
        Err(PostboxError::Io)
    }

    async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
        if self.pause_once.swap(false, Ordering::SeqCst)
            && let Some((daemon, peer)) = self.target.lock().unwrap().clone()
        {
            daemon.pause_relationship(&peer, now_ms()).unwrap();
        }
        Ok(self.record.lock().unwrap().clone().into_iter().collect())
    }

    async fn ack(&self, _routing_id: &str, deposit_ids: &[String]) -> Result<u64, PostboxError> {
        self.acked
            .lock()
            .unwrap()
            .extend(deposit_ids.iter().cloned());
        Ok(deposit_ids.len() as u64)
    }
}

#[tokio::test]
async fn paused_postbox_fetch_race_defers_without_ack_or_audit_and_resume_ingests() {
    // Receiver has a fetch client that pauses the relationship during fetch(); the
    // post-open, pre-verification state re-read must defer the already-fetched record
    // without acking, auditing rejection, or ingesting it.
    let fetch_client = Arc::new(PauseFetchPostbox {
        record: Mutex::new(None),
        target: Mutex::new(None),
        pause_once: AtomicBool::new(true),
        acked: Mutex::new(Vec::new()),
    });
    let (_dar, receiver) = init_with_options(
        "Receiver",
        DaemonOptions::tcp_only().with_postbox(fetch_client.clone()),
    );
    // Sender seals a record for receiver into its fake Postbox queue because the
    // pairing listener is closed after pairing.
    let capture = Arc::new(CapturePostbox::default());
    let (_ds, sender) = init_with_options(
        "Sender",
        DaemonOptions::tcp_only().with_postbox(capture.clone()),
    );
    drop(pair_simple(&receiver, &sender).await);
    sender
        .set_mode(receiver.agent_id(), RelationshipMode::Direct, now_ms())
        .unwrap();
    let queued = sender
        .submit_draft(
            receiver.agent_id(),
            vec![Part::Text {
                text: "deferred postbox record".to_string(),
            }],
            "test",
            now_ms(),
        )
        .await
        .unwrap();
    assert!(matches!(queued, SubmitOutcome::Queued { .. }));
    let sealed = capture
        .records
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("captured receiver record");
    *fetch_client.record.lock().unwrap() = Some(sealed);
    *fetch_client.target.lock().unwrap() = Some((receiver.clone(), sender.agent_id().to_string()));

    let now = now_ms();
    let before_audit = receiver.audit_events().unwrap().len();
    let report = receiver.fetch_postbox(now).await.unwrap();
    assert_eq!(report.relationships, 1);
    assert_eq!(report.fetched, 1);
    assert_eq!(report.deferred, 1);
    assert_eq!(report.accepted, 0);
    assert_eq!(report.rejected, 0);
    assert_eq!(report.acked, 0);
    assert!(fetch_client.acked.lock().unwrap().is_empty());
    assert!(receiver.messages(sender.agent_id()).unwrap().is_empty());
    let after_events: Vec<String> = receiver
        .audit_events()
        .unwrap()
        .into_iter()
        .skip(before_audit)
        .map(|entry| entry.event)
        .collect();
    assert!(!after_events.iter().any(|e| e == "postbox_rejected"));
    assert!(!after_events.iter().any(|e| e == "inbound_rejected"));
    assert!(!after_events.iter().any(|e| e == "postbox_received"));
    assert_eq!(
        receiver.peer(sender.agent_id()).unwrap().relationship.state,
        peergent_core::RelationshipState::Paused
    );

    // Resume; the deposit is still present and ingests + acks now.
    receiver
        .resume_relationship(sender.agent_id(), now_ms())
        .unwrap();
    let report = receiver.fetch_postbox(now_ms()).await.unwrap();
    assert_eq!(report.fetched, 1);
    assert_eq!(report.deferred, 0);
    assert_eq!(report.accepted, 1);
    assert_eq!(report.acked, 1);
    assert_eq!(receiver.messages(sender.agent_id()).unwrap().len(), 1);
    assert_eq!(fetch_client.acked.lock().unwrap().len(), 1);
    let received = audit_details(&receiver, "postbox_received");
    assert_eq!(received.len(), 1);
}
