//! Daemon-side Postbox integration: offline queue fallback, durable outbox
//! drain, recipient polling/fetching, and status reports.
//!
//! Security invariants:
//! - Direct delivery always runs first; only unreachable-class direct errors
//!   (`is_postbox_queueable_delivery_error`) fall back to Postbox when configured.
//! - Queued commits are atomic (message + outbox, plus approval finish when
//!   resolving an approval) and serialized with outbox drains by an in-process
//!   mutex plus a non-blocking OS file lock.
//! - The relay/client never sees plaintext, keys, agent IDs, relationship IDs,
//!   or routing/deposit IDs in audit details.
//! - Fetched records are opened with the derived routing window, then verified
//!   with the same envelope/pin/state/generation/expiry/signature checks as
//!   direct inbound before shared ingest and auto-draft handling.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::sync::Arc;

use peergent_core::DenyKind;
use peergent_crypto::{PeerKeyState, classify_peer_pins};
use peergent_postbox::{
    PostboxApi, PostboxError, PostboxErrorCode, PostboxRecord, open_record, routing_window,
    seal_envelope,
};
use peergent_store::{
    NewPostboxOutbox, PostboxCommitOutcome, PostboxCommitRejection, PostboxOutboxCounts,
    PostboxOutboxState, QuickReplyBlock, QuickReplyDispatchStatus, RelationshipFlagLatch,
    StoredRelationship,
};
use peergent_transport::TransportError;
use serde::Serialize;
use serde_json::json;

use crate::daemon::{
    Daemon, DeliveryOutcome, InboundVerifyError, peer_keys_for_v3, verify_inbound_postbox_envelope,
};
use crate::error::DaemonError;
use crate::util::now_ms;
use crate::wire::decode_b64_32;

const POSTBOX_DRAIN_LOCK_FILE: &str = "postbox-drain.lock";
const POSTBOX_DRAIN_BATCH_LIMIT: usize = 16;

/// Result of one sender outbox drain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PostboxDrainReport {
    pub expired: usize,
    pub cancelled: usize,
    pub withdrawn: usize,
    pub deposited: usize,
    pub deposit_failed: usize,
    pub withdraw_failed: usize,
    pub drain_skipped: bool,
}

/// Result of one recipient fetch pass.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PostboxFetchReport {
    pub relationships: usize,
    pub fetched: usize,
    /// Newly inserted verified messages
    /// (`fetched = accepted + duplicates + rejected + deferred`).
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    /// Records left unacked/unprocessed because the relationship is paused.
    #[serde(default)]
    pub deferred: usize,
    pub acked: usize,
    pub ack_failed: usize,
    pub fetch_failed: usize,
    /// Active legacy-v2 relationships skipped before any network fetch.
    pub legacy_skipped: usize,
}

/// Combined one-shot poll report (`peergent postbox poll`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PostboxPollReport {
    pub drain: PostboxDrainReport,
    pub fetch: PostboxFetchReport,
}

/// Saturating exponential backoff after `attempts` failed tries:
/// `min(5s * 2^(attempts-1), 1h)`, with attempts clamped/saturating.
pub fn postbox_backoff_ms(attempts: u32) -> u64 {
    const BASE_MS: u64 = 5_000;
    const MAX_MS: u64 = 3_600_000;
    let exponent = attempts.saturating_sub(1).min(31);
    BASE_MS.saturating_mul(1u64 << exponent).min(MAX_MS)
}

/// Whether a direct-delivery error belongs to the unreachable/transient class
/// that may fall back to Postbox. Identity, protocol/peer rejection, crypto,
/// JSON, size, core, store, Noise, invalid-address, and other invalid-request
/// errors never queue.
pub fn is_postbox_queueable_delivery_error(err: &DaemonError) -> bool {
    match err {
        DaemonError::MissingPeerAddress | DaemonError::Timeout | DaemonError::TransportDisabled => {
            true
        }
        DaemonError::Transport(transport) => matches!(
            transport,
            TransportError::Io(_)
                | TransportError::Timeout
                | TransportError::Closed
                | TransportError::Iroh(_)
        ),
        _ => false,
    }
}

fn is_transport_postbox_failure(err: &PostboxError) -> bool {
    matches!(
        err,
        PostboxError::Io | PostboxError::Timeout | PostboxError::ConnectionClosed
    )
}

fn is_expired_postbox_error(err: &PostboxError) -> bool {
    matches!(err, PostboxError::Server(PostboxErrorCode::Expired))
}

/// Stable storage/audit code for a Postbox client failure (never raw text).
fn postbox_error_storage_code(err: &PostboxError) -> &'static str {
    match err {
        PostboxError::Endpoint => "endpoint",
        PostboxError::Io => "io",
        PostboxError::Timeout => "timeout",
        PostboxError::FrameTooLarge => "frame_too_large",
        PostboxError::Protocol => "protocol",
        PostboxError::ConnectionClosed => "connection_closed",
        PostboxError::Server(code) => code.as_str(),
    }
}

fn postbox_rejection_code(rejection: PostboxCommitRejection) -> &'static str {
    match rejection {
        PostboxCommitRejection::RelationshipInactive => "relationship_inactive",
        PostboxCommitRejection::RelationshipMismatch => "relationship_mismatch",
        PostboxCommitRejection::GenerationMismatch => "generation_mismatch",
        PostboxCommitRejection::CapabilityMissing => "capability_missing",
        PostboxCommitRejection::MessageConflict => "message_conflict",
        PostboxCommitRejection::QuotaExceeded => "quota_exceeded",
        PostboxCommitRejection::ApprovalClaimLost => "approval_claim_lost",
        PostboxCommitRejection::ApprovalNotSending => "approval_not_sending",
        PostboxCommitRejection::QuickReplyUnavailable(block) => block.code(),
    }
}

fn postbox_rejection_error(
    rejection: PostboxCommitRejection,
    approval_id: Option<&str>,
) -> DaemonError {
    match rejection {
        PostboxCommitRejection::RelationshipInactive
        | PostboxCommitRejection::GenerationMismatch => DaemonError::RelationshipNotActive,
        PostboxCommitRejection::RelationshipMismatch => {
            DaemonError::Postbox(PostboxError::Server(PostboxErrorCode::InvalidRecord))
        }
        PostboxCommitRejection::CapabilityMissing => {
            DaemonError::InvalidRequest("relationship does not allow chat.send".to_string())
        }
        PostboxCommitRejection::MessageConflict => {
            DaemonError::Postbox(PostboxError::Server(PostboxErrorCode::Conflict))
        }
        PostboxCommitRejection::QuotaExceeded => {
            DaemonError::Postbox(PostboxError::Server(PostboxErrorCode::QuotaExceeded))
        }
        PostboxCommitRejection::ApprovalClaimLost => {
            DaemonError::ApprovalClaimLost(approval_id.unwrap_or_default().to_string())
        }
        PostboxCommitRejection::ApprovalNotSending => {
            DaemonError::ApprovalAlreadyResolved(approval_id.unwrap_or_default().to_string())
        }
        PostboxCommitRejection::QuickReplyUnavailable(block) => {
            DaemonError::QuickReplyBlocked(block)
        }
    }
}

fn try_os_postbox_drain_lock(data_dir: &Path) -> Result<Option<File>, DaemonError> {
    let path = data_dir.join(POSTBOX_DRAIN_LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(err)) => Err(err.into()),
    }
}

/// Which authoritative send fence accompanies a Postbox delivery/commit.
pub(crate) enum PostboxFence<'a> {
    Local {
        expected_latch: Option<&'a RelationshipFlagLatch>,
    },
    Approval {
        approval_id: &'a str,
        claim_id: &'a str,
        reason: Option<&'a str>,
        expected_latch: Option<&'a RelationshipFlagLatch>,
    },
    Template,
}

impl Daemon {
    /// Whether a Postbox relay client is configured.
    pub fn postbox_enabled(&self) -> bool {
        self.inner.postbox.is_some()
    }

    /// Durable outbox row counts for status displays.
    pub fn postbox_outbox_counts(&self) -> Result<PostboxOutboxCounts, DaemonError> {
        Ok(self.lock_store()?.postbox_outbox_counts()?)
    }

    fn rollback_postbox_queue(
        &self,
        fence: &PostboxFence<'_>,
        message_id: &str,
        delete_message: bool,
        latch_cleared: Option<&RelationshipFlagLatch>,
        now: u64,
    ) -> Result<bool, DaemonError> {
        let mut store = self.lock_store()?;
        match fence {
            PostboxFence::Approval { approval_id, .. } => Ok(store
                .rollback_queued_postbox_approval_with_latch(
                    approval_id,
                    message_id,
                    delete_message,
                    latch_cleared,
                )?),
            PostboxFence::Local { .. } => Ok(store.rollback_queued_postbox_with_latch(
                message_id,
                delete_message,
                latch_cleared,
            )?),
            PostboxFence::Template => {
                Ok(store.rollback_queued_postbox_quick_reply(message_id, delete_message, now)?)
            }
        }
    }

    /// Direct-first delivery with durable Postbox fallback.
    ///
    /// On `Queued`, the outbound message row, outbox row, and the fence's
    /// atomic companion state (approval finish, quick-reply use queued, or
    /// conditional human latch clear) were committed in one transaction.
    /// Template quick-reply commits are additionally re-checked against the
    /// stored reservation inside the commit transaction; revocation/CAS races
    /// leave the row in `withdraw_pending` and are never silently orphaned.
    pub(crate) async fn deliver_with_postbox(
        &self,
        peer: &StoredRelationship,
        envelope: &peergent_core::MessageEnvelope,
        now: u64,
        fence: PostboxFence<'_>,
    ) -> Result<DeliveryOutcome, DaemonError> {
        // Legacy/corrupt pins fail closed before direct delivery or queueing.
        let _ = peer_keys_for_v3(peer)?;
        match self.deliver_envelope(peer, envelope).await {
            Ok(ack) => {
                return Ok(DeliveryOutcome::Direct {
                    duplicate: ack.duplicate,
                });
            }
            Err(err) => {
                if self.inner.postbox.is_none() || !is_postbox_queueable_delivery_error(&err) {
                    return Err(err);
                }
            }
        }
        let client = self
            .inner
            .postbox
            .clone()
            .expect("postbox presence checked above");

        let inner = Arc::clone(&self.inner);
        let _in_process = inner.postbox_drain_lock.lock().await;
        let os_lock = try_os_postbox_drain_lock(&self.inner.data_dir)?;

        let expired_rows = { self.lock_store()?.expire_postbox_outbox(now)? };
        for expired in expired_rows {
            self.audit(
                "postbox_outbox_expired",
                json!({
                    "rel_id": expired.relationship_id,
                    "message_id": expired.message_id,
                }),
                now,
            )?;
        }

        let rel_id = peer.relationship.id.clone();
        let message_id = envelope.id.clone();
        let existing_row = { self.lock_store()?.get_postbox_outbox(&message_id)? };
        let (item, record_to_deposit) = if let Some(row) = existing_row {
            let record_to_deposit = if row.record_json.is_empty() {
                None
            } else {
                serde_json::from_str(&row.record_json).ok()
            };
            (
                NewPostboxOutbox {
                    message_id: message_id.clone(),
                    relationship_id: rel_id.clone(),
                    generation: peer.relationship.generation,
                    routing_id: row.routing_id,
                    deposit_id: row.deposit_id,
                    expires_at_ms: row.expires_at_ms,
                    record_json: row.record_json,
                    envelope: envelope.clone(),
                    next_attempt_at_ms: row.next_attempt_at_ms,
                    created_at_ms: row.created_at_ms,
                },
                record_to_deposit,
            )
        } else {
            let peer_x25519 = decode_b64_32(&peer.peer_x25519_pub, "peer x25519 key")?;
            let record = match seal_envelope(
                &self.inner.identity,
                &peer.relationship.peer_agent_id,
                &peer_x25519,
                &rel_id,
                peer.relationship.generation,
                envelope,
                now,
            ) {
                Ok(record) => record,
                Err(err) => {
                    self.audit(
                        "postbox_queue_failed",
                        json!({
                            "rel_id": rel_id,
                            "message_id": message_id,
                            "reason": postbox_error_storage_code(&err),
                        }),
                        now,
                    )?;
                    return Err(DaemonError::Postbox(err));
                }
            };
            let record_json = serde_json::to_string(&record)?;
            let expires_at_ms = record.expires_at_ms;
            let routing_id = record.routing_id.clone();
            let deposit_id = record.deposit_id.clone();
            (
                NewPostboxOutbox {
                    message_id: message_id.clone(),
                    relationship_id: rel_id.clone(),
                    generation: peer.relationship.generation,
                    routing_id,
                    deposit_id,
                    expires_at_ms,
                    record_json,
                    envelope: envelope.clone(),
                    next_attempt_at_ms: now,
                    created_at_ms: now,
                },
                Some(record),
            )
        };

        let outcome = {
            let mut store = self.lock_store()?;
            match &fence {
                PostboxFence::Approval {
                    approval_id,
                    claim_id,
                    reason,
                    expected_latch,
                } => store.commit_queued_postbox_approval_with_reason_and_latch(
                    &item,
                    approval_id,
                    claim_id,
                    *reason,
                    *expected_latch,
                    now,
                )?,
                PostboxFence::Local { expected_latch } => {
                    store.commit_queued_postbox_with_latch(&item, *expected_latch, now)?
                }
                PostboxFence::Template => store.commit_queued_postbox(&item, now)?,
            }
        };
        let (row, message_inserted, latch_cleared) = match outcome {
            PostboxCommitOutcome::Committed {
                row,
                message_inserted,
                latch_cleared,
            } => (row, message_inserted, latch_cleared),
            PostboxCommitOutcome::Rejected(rejection) => {
                self.audit(
                    "postbox_queue_failed",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "reason": postbox_rejection_code(rejection),
                    }),
                    now,
                )?;
                let approval_id = match &fence {
                    PostboxFence::Approval { approval_id, .. } => Some(*approval_id),
                    _ => None,
                };
                return Err(postbox_rejection_error(rejection, approval_id));
            }
        };

        if matches!(fence, PostboxFence::Template) && row.state != PostboxOutboxState::Pending {
            self.audit(
                "postbox_outbox_cancelled",
                json!({
                    "rel_id": rel_id,
                    "message_id": message_id,
                    "reason": "quick_reply_unavailable",
                }),
                now,
            )?;
            return Err(DaemonError::QuickReplyBlocked(QuickReplyBlock::Denied(
                peergent_core::DenyKind::DeliveryUnknown,
            )));
        }

        if row.state != PostboxOutboxState::Pending {
            self.audit(
                "postbox_queued",
                json!({
                    "rel_id": rel_id,
                    "message_id": message_id,
                    "expires_at_ms": row.expires_at_ms,
                }),
                now,
            )?;
            return Ok(DeliveryOutcome::Queued {
                message_id,
                expires_at_ms: row.expires_at_ms,
                latch_cleared,
            });
        }

        let Some(record) = record_to_deposit else {
            let _ = self.rollback_postbox_queue(
                &fence,
                &message_id,
                message_inserted,
                latch_cleared.as_ref(),
                now,
            )?;
            self.audit(
                "postbox_queue_failed",
                json!({
                    "rel_id": rel_id,
                    "message_id": message_id,
                    "reason": "invalid_record",
                }),
                now,
            )?;
            return Err(DaemonError::Postbox(PostboxError::Server(
                PostboxErrorCode::InvalidRecord,
            )));
        };

        if os_lock.is_none() {
            self.audit(
                "postbox_queued",
                json!({
                    "rel_id": rel_id,
                    "message_id": message_id,
                    "expires_at_ms": row.expires_at_ms,
                }),
                now,
            )?;
            return Ok(DeliveryOutcome::Queued {
                message_id,
                expires_at_ms: row.expires_at_ms,
                latch_cleared,
            });
        }

        match client.deposit(&record).await {
            Ok(_) => {
                let marked = self.lock_store()?.mark_postbox_deposited(
                    &row.message_id,
                    &row.deposit_id,
                    now,
                )?;
                if matches!(fence, PostboxFence::Template) && !marked {
                    let current = { self.lock_store()?.get_postbox_outbox(&message_id)? };
                    if let Some(current) = current
                        && current.state == PostboxOutboxState::WithdrawPending
                    {
                        self.audit(
                            "postbox_outbox_cancelled",
                            json!({
                                "rel_id": rel_id,
                                "message_id": message_id,
                                "reason": "quick_reply_unavailable",
                            }),
                            now,
                        )?;
                    }
                    return Err(DaemonError::QuickReplyBlocked(QuickReplyBlock::Denied(
                        DenyKind::DeliveryUnknown,
                    )));
                }
                let attempts = row.attempts.saturating_add(1);
                self.audit(
                    "postbox_queued",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "expires_at_ms": row.expires_at_ms,
                    }),
                    now,
                )?;
                self.audit(
                    "postbox_deposited",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "attempts": attempts,
                    }),
                    now,
                )?;
                Ok(DeliveryOutcome::Queued {
                    message_id,
                    expires_at_ms: row.expires_at_ms,
                    latch_cleared,
                })
            }
            Err(err) if err.is_retryable() => {
                let attempts = row.attempts.saturating_add(1);
                let next = now.saturating_add(postbox_backoff_ms(attempts));
                let marked = self.lock_store()?.mark_postbox_deposit_failed(
                    &row.message_id,
                    &row.deposit_id,
                    now,
                    attempts,
                    next,
                    postbox_error_storage_code(&err),
                )?;
                if matches!(fence, PostboxFence::Template) && !marked {
                    self.audit(
                        "postbox_outbox_cancelled",
                        json!({
                            "rel_id": rel_id,
                            "message_id": message_id,
                            "reason": "quick_reply_unavailable",
                        }),
                        now,
                    )?;
                    return Err(DaemonError::QuickReplyBlocked(QuickReplyBlock::Denied(
                        DenyKind::DeliveryUnknown,
                    )));
                }
                self.audit(
                    "postbox_queued",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "expires_at_ms": row.expires_at_ms,
                    }),
                    now,
                )?;
                self.audit(
                    "postbox_deposit_failed",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "attempt": attempts,
                    }),
                    now,
                )?;
                Ok(DeliveryOutcome::Queued {
                    message_id,
                    expires_at_ms: row.expires_at_ms,
                    latch_cleared,
                })
            }
            Err(err) => {
                let rolled_back = self.rollback_postbox_queue(
                    &fence,
                    &message_id,
                    message_inserted,
                    latch_cleared.as_ref(),
                    now,
                )?;
                if !rolled_back {
                    if matches!(fence, PostboxFence::Template) {
                        self.audit(
                            "postbox_outbox_cancelled",
                            json!({
                                "rel_id": rel_id,
                                "message_id": message_id,
                                "reason": "quick_reply_unavailable",
                            }),
                            now,
                        )?;
                        return Err(DaemonError::QuickReplyBlocked(QuickReplyBlock::Denied(
                            DenyKind::DeliveryUnknown,
                        )));
                    }
                    let current = { self.lock_store()?.get_postbox_outbox(&message_id)? };
                    if let Some(current) = current
                        && current.state != PostboxOutboxState::Pending
                    {
                        self.audit(
                            "postbox_queued",
                            json!({
                                "rel_id": rel_id,
                                "message_id": message_id,
                                "expires_at_ms": current.expires_at_ms,
                            }),
                            now,
                        )?;
                        return Ok(DeliveryOutcome::Queued {
                            message_id,
                            expires_at_ms: current.expires_at_ms,
                            latch_cleared,
                        });
                    }
                }
                self.audit(
                    "postbox_queue_failed",
                    json!({
                        "rel_id": rel_id,
                        "message_id": message_id,
                        "reason": postbox_error_storage_code(&err),
                    }),
                    now,
                )?;
                Err(DaemonError::Postbox(err))
            }
        }
    }

    /// Drain the durable sender outbox: expire, reconcile against current
    /// relationships, withdraw cancelled records, then deposit due pending rows.
    /// Serialized by an in-process mutex and a non-blocking OS lock file; if
    /// either is busy returns `drain_skipped: true`.
    pub async fn drain_postbox_outbox(&self, now: u64) -> Result<PostboxDrainReport, DaemonError> {
        let Some(client) = self.inner.postbox.clone() else {
            return Err(DaemonError::PostboxNotConfigured);
        };
        let Ok(_in_process) = self.inner.postbox_drain_lock.try_lock() else {
            return Ok(PostboxDrainReport {
                drain_skipped: true,
                ..Default::default()
            });
        };
        let Some(_os_lock) = try_os_postbox_drain_lock(&self.inner.data_dir)? else {
            return Ok(PostboxDrainReport {
                drain_skipped: true,
                ..Default::default()
            });
        };
        self.drain_postbox_outbox_locked(&client, now).await
    }

    async fn drain_postbox_outbox_locked(
        &self,
        client: &Arc<dyn PostboxApi>,
        now: u64,
    ) -> Result<PostboxDrainReport, DaemonError> {
        let mut report = PostboxDrainReport::default();

        let expired = { self.lock_store()?.expire_postbox_outbox(now)? };
        for row in expired {
            self.audit(
                "postbox_outbox_expired",
                json!({"rel_id": row.relationship_id, "message_id": row.message_id}),
                now,
            )?;
            report.expired += 1;
        }

        let cancels = { self.lock_store()?.reconcile_postbox_outbox(now)? };
        for cancel in cancels {
            self.audit(
                "postbox_outbox_cancelled",
                json!({
                    "rel_id": cancel.relationship_id,
                    "message_id": cancel.message_id,
                    "reason": cancel.reason.as_str(),
                }),
                now,
            )?;
            report.cancelled += 1;
        }

        let mut network_stopped = false;

        let withdraw_rows = {
            self.lock_store()?
                .list_withdraw_postbox_outbox(now, POSTBOX_DRAIN_BATCH_LIMIT)?
        };
        for row in withdraw_rows {
            if network_stopped {
                break;
            }
            match client
                .ack(&row.routing_id, std::slice::from_ref(&row.deposit_id))
                .await
            {
                Ok(_) => {
                    let deleted = {
                        self.lock_store()?.delete_postbox_outbox(
                            &row.message_id,
                            PostboxOutboxState::WithdrawPending,
                        )?
                    };
                    if deleted {
                        self.audit(
                            "postbox_withdrawn",
                            json!({"rel_id": row.relationship_id, "message_id": row.message_id}),
                            now,
                        )?;
                        report.withdrawn += 1;
                    }
                }
                Err(err) if err.is_retryable() => {
                    let attempts = row.attempts.saturating_add(1);
                    let next = now.saturating_add(postbox_backoff_ms(attempts));
                    let _ = self.lock_store()?.mark_postbox_withdraw_failed(
                        &row.message_id,
                        &row.deposit_id,
                        now,
                        attempts,
                        next,
                        postbox_error_storage_code(&err),
                    )?;
                    self.audit(
                        "postbox_withdraw_failed",
                        json!({
                            "rel_id": row.relationship_id,
                            "message_id": row.message_id,
                            "attempt": attempts,
                        }),
                        now,
                    )?;
                    report.withdraw_failed += 1;
                    if is_transport_postbox_failure(&err) {
                        network_stopped = true;
                    }
                }
                Err(err) if is_expired_postbox_error(&err) => {
                    let deleted = {
                        self.lock_store()?.delete_postbox_outbox(
                            &row.message_id,
                            PostboxOutboxState::WithdrawPending,
                        )?
                    };
                    if deleted {
                        self.audit(
                            "postbox_outbox_expired",
                            json!({"rel_id": row.relationship_id, "message_id": row.message_id}),
                            now,
                        )?;
                        report.expired += 1;
                    }
                }
                Err(_) => {
                    let deleted = {
                        self.lock_store()?.delete_postbox_outbox(
                            &row.message_id,
                            PostboxOutboxState::WithdrawPending,
                        )?
                    };
                    if deleted {
                        self.audit(
                            "postbox_outbox_cancelled",
                            json!({
                                "rel_id": row.relationship_id,
                                "message_id": row.message_id,
                                "reason": "permanent_rejection",
                            }),
                            now,
                        )?;
                        report.cancelled += 1;
                    }
                }
            }
        }

        if !network_stopped {
            let due_rows = {
                self.lock_store()?
                    .list_due_postbox_outbox(now, POSTBOX_DRAIN_BATCH_LIMIT)?
            };
            for row in due_rows {
                if network_stopped {
                    break;
                }
                // Re-sample the wall clock per row so template/outbox expiry and
                // latch checks are fresh even if an earlier deposit awaited.
                let fresh_now = now_ms().max(now);
                // Quick-reply queued rows re-evaluate fresh policy facts before
                // every deposit attempt; disallowed rows move to withdraw_pending
                // (never deleted) and mark the use failed.
                let quick_reply_status = {
                    self.lock_store()?.quick_reply_queued_dispatch_status(
                        &row.message_id,
                        row.generation,
                        fresh_now,
                    )?
                };
                if !matches!(quick_reply_status, QuickReplyDispatchStatus::Allowed) {
                    let cancelled = {
                        self.lock_store()?.cancel_queued_quick_reply_outbox(
                            &row.message_id,
                            fresh_now,
                            fresh_now,
                        )?
                    };
                    if cancelled {
                        self.audit(
                            "postbox_outbox_cancelled",
                            json!({
                                "rel_id": row.relationship_id,
                                "message_id": row.message_id,
                                "reason": "quick_reply_unavailable",
                            }),
                            fresh_now,
                        )?;
                        report.cancelled += 1;
                    }
                    continue;
                }
                let step_now = if self.lock_store()?.has_quick_reply_use(&row.message_id)? {
                    fresh_now
                } else {
                    now
                };
                // Re-classify stored pins before depositing: a corrupt (or
                // leftover legacy) pending row is cancelled locally; template
                // quick replies move to withdraw_pending instead of deletion.
                let peer = { self.lock_store()?.get_relationship(&row.relationship_id)? };
                let pin_state = peer.as_ref().map(|peer| {
                    classify_peer_pins(
                        &peer.peer_ed25519_pub,
                        &peer.peer_x25519_pub,
                        &peer.peer_ml_dsa_pub,
                        &peer.peer_ml_kem_pub,
                    )
                });
                if !matches!(pin_state, Some(PeerKeyState::Complete(_))) {
                    let reason = if matches!(pin_state, Some(PeerKeyState::LegacyV2)) {
                        "legacy_relationship"
                    } else {
                        "corrupt_peer_keys"
                    };
                    let template_linked =
                        { self.lock_store()?.has_quick_reply_use(&row.message_id)? };
                    let removed = if template_linked {
                        self.lock_store()?.cancel_queued_quick_reply_outbox(
                            &row.message_id,
                            step_now,
                            step_now,
                        )?
                    } else {
                        self.lock_store()?
                            .cancel_pending_postbox_outbox(&row.message_id)?
                    };
                    if removed {
                        self.audit(
                            "postbox_outbox_cancelled",
                            json!({
                                "rel_id": row.relationship_id,
                                "message_id": row.message_id,
                                "reason": if template_linked { "quick_reply_unavailable" } else { reason },
                            }),
                            step_now,
                        )?;
                        report.cancelled += 1;
                    }
                    continue;
                }
                let record: PostboxRecord = match serde_json::from_str(&row.record_json) {
                    Ok(record) => record,
                    Err(_) => {
                        let template_linked =
                            { self.lock_store()?.has_quick_reply_use(&row.message_id)? };
                        let removed = if template_linked {
                            self.lock_store()?.cancel_queued_quick_reply_outbox(
                                &row.message_id,
                                step_now,
                                step_now,
                            )?
                        } else {
                            self.lock_store()?.delete_postbox_outbox(
                                &row.message_id,
                                PostboxOutboxState::Pending,
                            )?
                        };
                        if removed {
                            self.audit(
                                "postbox_outbox_cancelled",
                                json!({
                                    "rel_id": row.relationship_id,
                                    "message_id": row.message_id,
                                    "reason": if template_linked { "quick_reply_unavailable" } else { "permanent_rejection" },
                                }),
                                step_now,
                            )?;
                            report.cancelled += 1;
                        }
                        continue;
                    }
                };
                match client.deposit(&record).await {
                    Ok(_) => {
                        let marked = self.lock_store()?.mark_postbox_deposited(
                            &row.message_id,
                            &row.deposit_id,
                            step_now,
                        )?;
                        if marked {
                            self.audit(
                                "postbox_deposited",
                                json!({
                                    "rel_id": row.relationship_id,
                                    "message_id": row.message_id,
                                    "attempts": row.attempts.saturating_add(1),
                                }),
                                step_now,
                            )?;
                            report.deposited += 1;
                        } else {
                            let template_linked =
                                { self.lock_store()?.has_quick_reply_use(&row.message_id)? };
                            if template_linked {
                                // A concurrent revoke cancelled the row while the
                                // deposit was in flight; leave it for withdrawal.
                                self.audit(
                                    "postbox_outbox_cancelled",
                                    json!({
                                        "rel_id": row.relationship_id,
                                        "message_id": row.message_id,
                                        "reason": "quick_reply_unavailable",
                                    }),
                                    step_now,
                                )?;
                                report.cancelled += 1;
                            } else {
                                self.audit(
                                    "postbox_deposited",
                                    json!({
                                        "rel_id": row.relationship_id,
                                        "message_id": row.message_id,
                                        "attempts": row.attempts.saturating_add(1),
                                    }),
                                    step_now,
                                )?;
                                report.deposited += 1;
                            }
                        }
                    }
                    Err(err) if err.is_retryable() => {
                        let attempts = row.attempts.saturating_add(1);
                        let next = step_now.saturating_add(postbox_backoff_ms(attempts));
                        let _ = self.lock_store()?.mark_postbox_deposit_failed(
                            &row.message_id,
                            &row.deposit_id,
                            step_now,
                            attempts,
                            next,
                            postbox_error_storage_code(&err),
                        )?;
                        self.audit(
                            "postbox_deposit_failed",
                            json!({
                                "rel_id": row.relationship_id,
                                "message_id": row.message_id,
                                "attempt": attempts,
                            }),
                            step_now,
                        )?;
                        report.deposit_failed += 1;
                        if is_transport_postbox_failure(&err) {
                            network_stopped = true;
                        }
                    }
                    Err(err) if is_expired_postbox_error(&err) => {
                        let template_linked =
                            { self.lock_store()?.has_quick_reply_use(&row.message_id)? };
                        let removed = if template_linked {
                            self.lock_store()?.cancel_queued_quick_reply_outbox(
                                &row.message_id,
                                step_now,
                                step_now,
                            )?
                        } else {
                            self.lock_store()?.delete_postbox_outbox(
                                &row.message_id,
                                PostboxOutboxState::Pending,
                            )?
                        };
                        if removed {
                            self.audit(
                                "postbox_outbox_expired",
                                json!({"rel_id": row.relationship_id, "message_id": row.message_id}),
                                step_now,
                            )?;
                            report.expired += 1;
                        }
                    }
                    Err(_) => {
                        let template_linked =
                            { self.lock_store()?.has_quick_reply_use(&row.message_id)? };
                        let removed = if template_linked {
                            self.lock_store()?.cancel_queued_quick_reply_outbox(
                                &row.message_id,
                                step_now,
                                step_now,
                            )?
                        } else {
                            self.lock_store()?.delete_postbox_outbox(
                                &row.message_id,
                                PostboxOutboxState::Pending,
                            )?
                        };
                        if removed {
                            self.audit(
                                "postbox_outbox_cancelled",
                                json!({
                                    "rel_id": row.relationship_id,
                                    "message_id": row.message_id,
                                    "reason": if template_linked { "quick_reply_unavailable" } else { "permanent_rejection" },
                                }),
                                step_now,
                            )?;
                            report.cancelled += 1;
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    async fn postbox_ack_record(
        &self,
        client: &Arc<dyn PostboxApi>,
        record: &PostboxRecord,
        rel_id: &str,
        message_id: Option<&str>,
        now: u64,
        report: &mut PostboxFetchReport,
        network_stopped: &mut bool,
    ) -> Result<(), DaemonError> {
        if *network_stopped {
            return Ok(());
        }
        match client
            .ack(&record.routing_id, std::slice::from_ref(&record.deposit_id))
            .await
        {
            Ok(_) => {
                report.acked += 1;
            }
            Err(err) => {
                report.ack_failed += 1;
                self.audit(
                    "postbox_ack_failed",
                    json!({"rel_id": rel_id, "message_id": message_id}),
                    now,
                )?;
                if is_transport_postbox_failure(&err) {
                    *network_stopped = true;
                }
            }
        }
        Ok(())
    }

    /// Fetch and verify offline messages for all active relationships.
    ///
    /// One Fetch per relationship (≤6 routing IDs); response validation is done
    /// by the client. Records outside the requested window are rejected and not
    /// acked; terminal local rejections are acked to free the mailbox. Accepted
    /// records share direct inbound ingest/audit/auto-draft handling; auto-draft
    /// spawning is independent of ack success, and duplicate redeliveries after
    /// a lost ack never trigger a second auto-draft.
    pub async fn fetch_postbox(&self, now: u64) -> Result<PostboxFetchReport, DaemonError> {
        let Some(client) = self.inner.postbox.clone() else {
            return Err(DaemonError::PostboxNotConfigured);
        };
        let mut report = PostboxFetchReport::default();
        let peers = { self.lock_store()?.list_relationships()? };
        let mut network_stopped = false;

        for peer in peers {
            if network_stopped {
                break;
            }
            if peer.relationship.state != peergent_core::RelationshipState::Active {
                continue;
            }
            let rel_id = peer.relationship.id.clone();
            let peer_x25519 = match classify_peer_pins(
                &peer.peer_ed25519_pub,
                &peer.peer_x25519_pub,
                &peer.peer_ml_dsa_pub,
                &peer.peer_ml_kem_pub,
            ) {
                PeerKeyState::Complete(keys) => keys.x25519,
                PeerKeyState::LegacyV2 => {
                    report.legacy_skipped += 1;
                    continue;
                }
                PeerKeyState::Corrupt(_) => {
                    self.audit(
                        "postbox_fetch_failed",
                        json!({"rel_id": rel_id, "reason": "corrupt_peer_keys"}),
                        now,
                    )?;
                    report.fetch_failed += 1;
                    continue;
                }
            };
            report.relationships += 1;
            let routing_ids = match routing_window(
                &self.inner.identity,
                &peer_x25519,
                &rel_id,
                peer.relationship.generation,
                now,
            ) {
                Ok(ids) => ids,
                Err(_) => {
                    self.audit("postbox_fetch_failed", json!({"rel_id": rel_id}), now)?;
                    report.fetch_failed += 1;
                    continue;
                }
            };
            let records = match client.fetch(&routing_ids).await {
                Ok(records) => records,
                Err(err) => {
                    self.audit("postbox_fetch_failed", json!({"rel_id": rel_id}), now)?;
                    report.fetch_failed += 1;
                    if is_transport_postbox_failure(&err) {
                        network_stopped = true;
                    }
                    continue;
                }
            };

            for record in records {
                report.fetched += 1;
                if !routing_ids.iter().any(|id| id == &record.routing_id) {
                    self.audit(
                        "postbox_rejected",
                        json!({"rel_id": rel_id, "reason": "routing_mismatch"}),
                        now,
                    )?;
                    report.rejected += 1;
                    // routing_mismatch records are not acked (availability-only residual).
                    continue;
                }
                let envelope = match open_record(
                    &self.inner.identity,
                    &peer.relationship.peer_agent_id,
                    &peer_x25519,
                    &rel_id,
                    peer.relationship.generation,
                    &record,
                    &routing_ids,
                    now,
                ) {
                    Ok(envelope) => envelope,
                    Err(err) => {
                        self.audit(
                            "postbox_rejected",
                            json!({"rel_id": rel_id, "reason": err.code()}),
                            now,
                        )?;
                        report.rejected += 1;
                        self.postbox_ack_record(
                            &client,
                            &record,
                            &rel_id,
                            None,
                            now,
                            &mut report,
                            &mut network_stopped,
                        )
                        .await?;
                        continue;
                    }
                };

                // Pause racing with fetch()/open_record(): re-read state after opening and
                // before verification. A paused relationship must defer without acking,
                // auditing rejection, or ingesting; leave the deposit for resume/expiry.
                let fresh = { self.lock_store()?.get_relationship(&rel_id)? };
                if fresh.as_ref().is_some_and(|fresh| {
                    fresh.relationship.state == peergent_core::RelationshipState::Paused
                }) {
                    report.deferred += 1;
                    continue;
                }
                let verified = match fresh.as_ref() {
                    Some(fresh) => match verify_inbound_postbox_envelope(
                        self.agent_id(),
                        fresh,
                        &envelope,
                        now,
                    ) {
                        Ok(()) => Ok(fresh.clone()),
                        Err(err) => Err(err),
                    },
                    None => Err(InboundVerifyError::RelationshipInactive),
                };
                let fresh = match verified {
                    Ok(fresh) => fresh,
                    Err(err) => {
                        let reason = err.code();
                        self.audit(
                            "postbox_rejected",
                            json!({"rel_id": rel_id, "reason": reason}),
                            now,
                        )?;
                        self.audit(
                            "inbound_rejected",
                            json!({"rel_id": rel_id, "reason": reason}),
                            now,
                        )?;
                        report.rejected += 1;
                        self.postbox_ack_record(
                            &client,
                            &record,
                            &rel_id,
                            None,
                            now,
                            &mut report,
                            &mut network_stopped,
                        )
                        .await?;
                        continue;
                    }
                };

                let (ingest, assessment) = self.ingest_verified_inbound(&fresh, &envelope, now)?;
                if ingest == peergent_store::InboundInsertOutcome::IdCollision {
                    self.audit(
                        "postbox_rejected",
                        json!({"rel_id": rel_id, "reason": "message_id_collision"}),
                        now,
                    )?;
                    report.rejected += 1;
                    self.postbox_ack_record(
                        &client,
                        &record,
                        &rel_id,
                        None,
                        now,
                        &mut report,
                        &mut network_stopped,
                    )
                    .await?;
                    continue;
                }
                let inserted = ingest == peergent_store::InboundInsertOutcome::Inserted;
                self.audit(
                    "postbox_received",
                    json!({
                        "rel_id": rel_id,
                        "message_id": envelope.id,
                        "duplicate": !inserted,
                    }),
                    now,
                )?;
                if inserted {
                    report.accepted += 1;
                } else {
                    report.duplicates += 1;
                }
                // Auto-draft spawn is independent of ack success and happens
                // before the (possibly slow/failing) network ack.
                self.maybe_spawn_auto_draft(&fresh, &envelope, &assessment, inserted, now);
                self.postbox_ack_record(
                    &client,
                    &record,
                    &rel_id,
                    Some(&envelope.id),
                    now,
                    &mut report,
                    &mut network_stopped,
                )
                .await?;
            }
        }
        Ok(report)
    }

    /// One-shot Postbox poll: drain sender outbox then fetch recipient mail.
    pub async fn poll_postbox(&self, now: u64) -> Result<PostboxPollReport, DaemonError> {
        if self.inner.postbox.is_none() {
            return Err(DaemonError::PostboxNotConfigured);
        }
        let drain = self.drain_postbox_outbox(now).await?;
        let fetch = self.fetch_postbox(now).await?;
        Ok(PostboxPollReport { drain, fetch })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_saturates_and_caps() {
        assert_eq!(postbox_backoff_ms(0), 5_000);
        assert_eq!(postbox_backoff_ms(1), 5_000);
        assert_eq!(postbox_backoff_ms(2), 10_000);
        assert_eq!(postbox_backoff_ms(3), 20_000);
        assert_eq!(postbox_backoff_ms(10), 2_560_000);
        assert_eq!(postbox_backoff_ms(11), 3_600_000);
        assert_eq!(postbox_backoff_ms(u32::MAX), 3_600_000);
    }

    #[test]
    fn queueable_delivery_error_classification_is_exact() {
        for err in [
            DaemonError::MissingPeerAddress,
            DaemonError::Timeout,
            DaemonError::TransportDisabled,
            DaemonError::Transport(TransportError::Io(std::io::Error::other("down"))),
            DaemonError::Transport(TransportError::Timeout),
            DaemonError::Transport(TransportError::Closed),
            DaemonError::Transport(TransportError::Iroh("relay down".to_string())),
        ] {
            assert!(
                is_postbox_queueable_delivery_error(&err),
                "{err:?} should queue"
            );
        }
        for err in [
            DaemonError::Transport(TransportError::RemoteKeyMismatch),
            DaemonError::Transport(TransportError::Protocol("peer rejected".to_string())),
            DaemonError::Transport(TransportError::Noise("noise".to_string())),
            DaemonError::Transport(TransportError::Json(
                serde_json::from_str::<u8>("x").unwrap_err(),
            )),
            DaemonError::Transport(TransportError::MessageTooLarge { len: 2, max: 1 }),
            DaemonError::Transport(TransportError::InvalidAddress("bad".to_string())),
            DaemonError::Protocol("peer rejected envelope: no".to_string()),
            DaemonError::PeerRejected("no".to_string()),
            DaemonError::Crypto(peergent_crypto::CryptoError::InvalidSignature),
            DaemonError::Json(serde_json::from_str::<u8>("x").unwrap_err()),
            DaemonError::InvalidRequest("bad".to_string()),
            DaemonError::RelationshipNotActive,
            DaemonError::LegacyRelationship,
            DaemonError::Postbox(PostboxError::Server(PostboxErrorCode::Conflict)),
            DaemonError::Io(std::io::Error::other("direct io")),
        ] {
            assert!(
                !is_postbox_queueable_delivery_error(&err),
                "{err:?} must not queue"
            );
        }
    }

    struct UnusedClient;

    #[async_trait::async_trait]
    impl PostboxApi for UnusedClient {
        async fn deposit(
            &self,
            _record: &PostboxRecord,
        ) -> Result<peergent_postbox::DepositResult, PostboxError> {
            Err(PostboxError::Io)
        }

        async fn fetch(&self, _routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError> {
            Ok(Vec::new())
        }

        async fn ack(
            &self,
            _routing_id: &str,
            _deposit_ids: &[String],
        ) -> Result<u64, PostboxError> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn oversized_envelope_after_direct_failure_audits_queue_failed_without_storing() {
        use peergent_core::{
            MessageEnvelope, MessageKind, Part, Relationship, RelationshipState, TrustPreset,
        };
        use peergent_crypto::Identity;
        use peergent_store::StoredRelationship;

        use crate::daemon::DaemonOptions;

        let dir = tempfile::tempdir().unwrap();
        let daemon = Daemon::init_with_options(
            dir.path(),
            "Alice",
            "postbox-unit-passphrase",
            DaemonOptions::tcp_only().with_postbox(Arc::new(UnusedClient)),
        )
        .unwrap();
        let bob = Identity::generate();
        let mut rel = Relationship::new(
            "rel-big",
            bob.agent_id(),
            "Bob",
            TrustPreset::Collaborator,
            500,
        );
        rel.transition(RelationshipState::Accepted, 500).unwrap();
        rel.transition(RelationshipState::Connecting, 500).unwrap();
        rel.transition(RelationshipState::Active, 500).unwrap();
        let stored = StoredRelationship {
            relationship: rel,
            peer_ed25519_pub: peergent_crypto::b64url_encode(bob.ed25519_public()),
            peer_x25519_pub: peergent_crypto::b64url_encode(bob.x25519_public()),
            peer_ml_dsa_pub: peergent_crypto::b64url_encode(bob.ml_dsa_public()),
            peer_ml_kem_pub: peergent_crypto::b64url_encode(bob.ml_kem_public()),
            peer_endpoints: Vec::new(),
            peer_key_generation: 0,
            peer_root_ed25519_pub: peergent_crypto::b64url_encode(bob.ed25519_public()),
            peer_root_x25519_pub: peergent_crypto::b64url_encode(bob.x25519_public()),
            peer_root_ml_dsa_pub: peergent_crypto::b64url_encode(bob.ml_dsa_public()),
        };
        daemon
            .lock_store()
            .unwrap()
            .upsert_relationship(&stored)
            .unwrap();
        let mut envelope = MessageEnvelope::new(
            "rel-big",
            1,
            "rel-big",
            daemon.agent_id(),
            bob.agent_id(),
            1_000,
            MessageKind::Message,
            vec![Part::Text {
                text: "a".repeat(70_000),
            }],
        );
        envelope.sig = daemon.inner.identity.sign(
            peergent_crypto::SignatureDomain::Envelope,
            &envelope.signing_bytes().unwrap(),
        );

        let err = daemon
            .deliver_with_postbox(
                &stored,
                &envelope,
                1_000,
                PostboxFence::Local {
                    expected_latch: None,
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                DaemonError::Postbox(PostboxError::Server(PostboxErrorCode::RecordTooLarge))
            ),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            daemon.postbox_outbox_counts().unwrap(),
            PostboxOutboxCounts::default()
        );
        assert!(
            daemon
                .lock_store()
                .unwrap()
                .get_message(&envelope.id)
                .unwrap()
                .is_none()
        );
        let failed: Vec<_> = daemon
            .audit_events()
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event == "postbox_queue_failed")
            .collect();
        assert_eq!(failed.len(), 1);
        let detail: serde_json::Value = serde_json::from_str(&failed[0].detail_json).unwrap();
        assert_eq!(detail["reason"], "record_too_large");
        assert_eq!(detail["message_id"], envelope.id);
    }

    #[test]
    fn storage_codes_and_rejection_codes_are_stable() {
        assert_eq!(postbox_error_storage_code(&PostboxError::Io), "io");
        assert_eq!(
            postbox_error_storage_code(&PostboxError::Timeout),
            "timeout"
        );
        assert_eq!(
            postbox_error_storage_code(&PostboxError::ConnectionClosed),
            "connection_closed"
        );
        assert_eq!(
            postbox_error_storage_code(&PostboxError::Protocol),
            "protocol"
        );
        assert_eq!(
            postbox_error_storage_code(&PostboxError::FrameTooLarge),
            "frame_too_large"
        );
        assert_eq!(
            postbox_error_storage_code(&PostboxError::Endpoint),
            "endpoint"
        );
        assert_eq!(
            postbox_error_storage_code(&PostboxError::Server(PostboxErrorCode::QuotaExceeded)),
            "quota_exceeded"
        );
        assert!(is_transport_postbox_failure(&PostboxError::Io));
        assert!(is_transport_postbox_failure(&PostboxError::Timeout));
        assert!(is_transport_postbox_failure(
            &PostboxError::ConnectionClosed
        ));
        assert!(!is_transport_postbox_failure(&PostboxError::Protocol));
        assert!(!is_transport_postbox_failure(&PostboxError::Server(
            PostboxErrorCode::InternalError
        )));
        assert!(is_expired_postbox_error(&PostboxError::Server(
            PostboxErrorCode::Expired
        )));
        assert!(!is_expired_postbox_error(&PostboxError::Timeout));

        for (rejection, code) in [
            (
                PostboxCommitRejection::RelationshipInactive,
                "relationship_inactive",
            ),
            (
                PostboxCommitRejection::RelationshipMismatch,
                "relationship_mismatch",
            ),
            (
                PostboxCommitRejection::GenerationMismatch,
                "generation_mismatch",
            ),
            (
                PostboxCommitRejection::CapabilityMissing,
                "capability_missing",
            ),
            (PostboxCommitRejection::MessageConflict, "message_conflict"),
            (PostboxCommitRejection::QuotaExceeded, "quota_exceeded"),
            (
                PostboxCommitRejection::ApprovalClaimLost,
                "approval_claim_lost",
            ),
            (
                PostboxCommitRejection::ApprovalNotSending,
                "approval_not_sending",
            ),
        ] {
            assert_eq!(postbox_rejection_code(rejection), code);
        }
    }
}
