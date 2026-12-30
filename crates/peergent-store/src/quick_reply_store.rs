//! Phase 2 store operations: quick-reply templates, inbound flag persistence/
//! latch, attempt/use ledgers, approval provenance, and Postbox template fences.

use std::{
    fs::{File, OpenOptions},
    path::PathBuf,
};

use peergent_core::{
    Approval, ApprovalStatus, CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ, Capability, DenyKind,
    InboundFlag, MAX_QUICK_REPLIES_GLOBAL, MAX_QUICK_REPLIES_PER_RELATIONSHIP,
    MAX_STORED_QUICK_REPLIES_PER_RELATIONSHIP, MessageEnvelope, QUICK_REPLY_MAX_PER_WINDOW,
    QUICK_REPLY_TERMINAL_RETENTION_MS, QUICK_REPLY_USE_LEASE_MS, QUICK_REPLY_WINDOW_MS,
    QuickReplyRevokeReason, QuickReplyTemplate, QuickReplyValidationError, RelationshipState,
    TemplateAvailability, is_valid_choice_id, normalize_template_label, preview_quick_reply,
    validate_create_expiry, validate_max_uses, validate_template_text,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{
    ApprovalApprovedCommit, ApprovalQuickReplyProvenance, ClearLatchOutcome,
    CommitQuickReplyUseOutcome, CreateQuickReplyOutcome, IdempotencyUseLookup,
    InboundInsertOutcome, LatestInboundState, NewPostboxOutbox, QuickReplyBlock,
    QuickReplyDispatchStatus, QuickReplyIdempotencyContext, QuickReplyPolicyFacts,
    QuickReplyRevokeResult, QuickReplyUseOutcome, QuickReplyUseReservation, RelationshipFlagLatch,
    ReserveQuickReplyOutcome, RevokeQuickReplyOutcome, Store, StoreError, i64_to_u64, u64_to_i64,
};

const TEMPLATE_COLUMNS: &str = "choice_id, relationship_id, peer_agent_id, label, text, \
    template_hash, draft_hash, max_uses, uses_count, created_at_ms, expires_at_ms, \
    revoked_at_ms, revoke_reason";

const USE_COLUMNS: &str = "use_id, choice_id, relationship_id, template_hash, draft_hash, \
    message_id, outcome, claim_id, generation, reserved_at_ms, created_at_ms, resolved_at_ms, \
    idempotency_key_hash, request_fingerprint, turn_message_id";

struct RawQuickReplyTemplate {
    choice_id: String,
    relationship_id: String,
    peer_agent_id: String,
    label: String,
    text: String,
    template_hash: String,
    draft_hash: String,
    max_uses: i64,
    uses_count: i64,
    created_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
    revoke_reason: Option<String>,
}

fn map_raw_template_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawQuickReplyTemplate> {
    Ok(RawQuickReplyTemplate {
        choice_id: row.get(0)?,
        relationship_id: row.get(1)?,
        peer_agent_id: row.get(2)?,
        label: row.get(3)?,
        text: row.get(4)?,
        template_hash: row.get(5)?,
        draft_hash: row.get(6)?,
        max_uses: row.get(7)?,
        uses_count: row.get(8)?,
        created_at_ms: row.get(9)?,
        expires_at_ms: row.get(10)?,
        revoked_at_ms: row.get(11)?,
        revoke_reason: row.get(12)?,
    })
}

fn raw_template_into(raw: RawQuickReplyTemplate) -> Result<QuickReplyTemplate, StoreError> {
    let revoke_reason = match raw.revoke_reason.as_deref() {
        None => None,
        Some("human_revoked") => Some(QuickReplyRevokeReason::HumanRevoked),
        Some(other) => {
            return Err(StoreError::Corrupt(format!(
                "unknown quick-reply revoke reason '{other}'"
            )));
        }
    };
    let max_uses = u32::try_from(raw.max_uses)
        .map_err(|_| StoreError::Corrupt("negative quick-reply max_uses".into()))?;
    let uses_count = u32::try_from(raw.uses_count)
        .map_err(|_| StoreError::Corrupt("negative quick-reply uses_count".into()))?;
    Ok(QuickReplyTemplate {
        choice_id: raw.choice_id,
        relationship_id: raw.relationship_id,
        peer_agent_id: raw.peer_agent_id,
        label: raw.label,
        text: raw.text,
        template_hash: raw.template_hash,
        draft_hash: raw.draft_hash,
        max_uses,
        uses_count,
        created_at_ms: i64_to_u64(raw.created_at_ms)?,
        expires_at_ms: i64_to_u64(raw.expires_at_ms)?,
        revoked_at_ms: raw.revoked_at_ms.map(i64_to_u64).transpose()?,
        revoke_reason,
    })
}

fn template_row_conn(
    conn: &Connection,
    choice_id: &str,
) -> Result<Option<QuickReplyTemplate>, StoreError> {
    let sql = format!("SELECT {TEMPLATE_COLUMNS} FROM quick_reply_templates WHERE choice_id = ?1");
    let raw = conn
        .query_row(&sql, params![choice_id], map_raw_template_row)
        .optional()?;
    raw.map(raw_template_into).transpose()
}

struct StoredQuickReplyUse {
    use_id: String,
    choice_id: String,
    relationship_id: String,
    template_hash: String,
    draft_hash: String,
    message_id: String,
    outcome: QuickReplyUseOutcome,
    claim_id: String,
    generation: i64,
    reserved_at_ms: i64,
    request_fingerprint: Option<String>,
    turn_message_id: Option<String>,
}

type RawQuickReplyUseRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn map_use_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawQuickReplyUseRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
    ))
}

fn raw_use_into(raw: RawQuickReplyUseRow) -> Result<StoredQuickReplyUse, StoreError> {
    let (
        use_id,
        choice_id,
        relationship_id,
        template_hash,
        draft_hash,
        message_id,
        outcome,
        claim_id,
        generation,
        reserved_at_ms,
        _created_at_ms,
        _resolved_at_ms,
        _idempotency_key_hash,
        request_fingerprint,
        turn_message_id,
    ) = raw;
    Ok(StoredQuickReplyUse {
        use_id,
        choice_id,
        relationship_id,
        template_hash,
        draft_hash,
        message_id,
        outcome: QuickReplyUseOutcome::parse(&outcome)?,
        claim_id,
        generation,
        reserved_at_ms,
        request_fingerprint,
        turn_message_id,
    })
}

fn use_by_id_conn(
    conn: &Connection,
    use_id: &str,
) -> Result<Option<StoredQuickReplyUse>, StoreError> {
    let sql = format!("SELECT {USE_COLUMNS} FROM quick_reply_uses WHERE use_id = ?1");
    let raw = conn
        .query_row(&sql, params![use_id], map_use_row)
        .optional()?;
    raw.map(raw_use_into).transpose()
}

fn use_by_message_conn(
    conn: &Connection,
    message_id: &str,
) -> Result<Option<StoredQuickReplyUse>, StoreError> {
    let sql = format!("SELECT {USE_COLUMNS} FROM quick_reply_uses WHERE message_id = ?1");
    let raw = conn
        .query_row(&sql, params![message_id], map_use_row)
        .optional()?;
    raw.map(raw_use_into).transpose()
}

pub(super) fn latch_exists_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<bool, StoreError> {
    Ok(latch_conn(conn, relationship_id)?.is_some())
}

pub(super) fn latch_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<Option<RelationshipFlagLatch>, StoreError> {
    let row: Option<(String, i64)> = conn
        .query_row(
            "SELECT flagged_message_id, set_at_ms FROM relationship_flag_latches
             WHERE relationship_id = ?1",
            params![relationship_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((flagged_message_id, set_at_ms)) => Ok(Some(RelationshipFlagLatch {
            relationship_id: relationship_id.to_string(),
            flagged_message_id,
            set_at_ms: i64_to_u64(set_at_ms)?,
        })),
    }
}

/// Single source of truth for “latest inbound”: insertion order, never wall time.
pub(super) fn latest_inbound_message_id_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<Option<String>, StoreError> {
    let id = conn
        .query_row(
            "SELECT id FROM messages
             WHERE relationship_id = ?1 AND direction = 'inbound'
             ORDER BY rowid DESC LIMIT 1",
            params![relationship_id],
            |row| row.get(0),
        )
        .optional()?;
    Ok(id)
}

pub(super) fn latest_inbound_state_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<Option<LatestInboundState>, StoreError> {
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT m.id, f.flags_json
             FROM messages m
             LEFT JOIN inbound_message_flags f ON f.message_id = m.id
             WHERE m.relationship_id = ?1 AND m.direction = 'inbound'
             ORDER BY m.rowid DESC LIMIT 1",
            params![relationship_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((message_id, flags_json)) = row else {
        return Ok(None);
    };
    let Some(flags_json) = flags_json else {
        return Err(StoreError::Corrupt(format!(
            "inbound message {message_id} has no persisted flags"
        )));
    };
    let flags: Vec<InboundFlag> = serde_json::from_str(&flags_json).map_err(|e| {
        StoreError::Corrupt(format!(
            "stored inbound flags for {message_id} are invalid JSON: {e}"
        ))
    })?;
    Ok(Some(LatestInboundState { message_id, flags }))
}

pub(super) fn latest_inbound_flags_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<Vec<InboundFlag>, StoreError> {
    Ok(latest_inbound_state_conn(conn, relationship_id)?
        .map(|state| state.flags)
        .unwrap_or_default())
}

pub(super) fn turn_is_current_conn(
    conn: &Connection,
    relationship_id: &str,
    turn_message_id: Option<&str>,
) -> Result<bool, StoreError> {
    let latest = latest_inbound_message_id_conn(conn, relationship_id)?;
    Ok(latest.as_deref() == turn_message_id)
}

pub(super) fn sensitive_read_in_turn_conn(
    conn: &Connection,
    relationship_id: &str,
    turn_message_id: Option<&str>,
) -> Result<bool, StoreError> {
    let turn_id = match turn_message_id {
        Some(id) => Some(id.to_string()),
        None => latest_inbound_message_id_conn(conn, relationship_id)?,
    };
    let Some(turn_id) = turn_id else {
        return Ok(false);
    };
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM connector_action_uses
            WHERE relationship_id = ?1
              AND action_id = ?2
              AND outcome = 'completed'
              AND turn_message_id = ?3
        )",
        params![
            relationship_id,
            CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ,
            turn_id
        ],
        |row| row.get(0),
    )?;
    Ok(exists == 1)
}

fn has_inbound_turn_conn(conn: &Connection, relationship_id: &str) -> Result<bool, StoreError> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM messages m
            WHERE m.relationship_id = ?1 AND m.direction = 'inbound'
              AND m.rowid > COALESCE((
                  SELECT MAX(rowid) FROM messages
                  WHERE relationship_id = ?1 AND direction = 'outbound'
              ), 0)
        )",
        params![relationship_id],
        |row| row.get(0),
    )?;
    Ok(exists == 1)
}

fn pending_approval_conn(conn: &Connection, relationship_id: &str) -> Result<bool, StoreError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM approvals
         WHERE relationship_id = ?1 AND status IN ('pending', 'sending')",
        params![relationship_id],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

fn last_outbound_automatic_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<bool, StoreError> {
    let last_outbound: Option<String> = conn
        .query_row(
            "SELECT id FROM messages
             WHERE relationship_id = ?1 AND direction = 'outbound'
             ORDER BY rowid DESC LIMIT 1",
            params![relationship_id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(message_id) = last_outbound else {
        return Ok(false);
    };
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM quick_reply_uses WHERE message_id = ?1)",
        params![message_id],
        |row| row.get(0),
    )?;
    Ok(exists == 1)
}

fn reserved_use_conn(
    conn: &Connection,
    relationship_id: &str,
) -> Result<Option<(String, i64)>, StoreError> {
    let row = conn
        .query_row(
            "SELECT use_id, reserved_at_ms FROM quick_reply_uses
             WHERE relationship_id = ?1 AND outcome = 'reserved' LIMIT 1",
            params![relationship_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(row)
}

enum UseLock {
    Acquired(Option<File>),
    Busy,
}

impl Store {
    fn quick_reply_lock_path(&self, use_id: &str) -> Option<PathBuf> {
        self.lock_dir.as_ref().map(|dir| {
            let safe: String = use_id
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            dir.join(format!("qr_use_{safe}.lock"))
        })
    }

    fn acquire_quick_reply_use_lock(&self, use_id: &str) -> Result<UseLock, StoreError> {
        let Some(path) = self.quick_reply_lock_path(use_id) else {
            return Ok(UseLock::Acquired(None));
        };
        if let Some(dir) = &self.lock_dir {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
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
            Ok(()) => Ok(UseLock::Acquired(Some(file))),
            Err(std::fs::TryLockError::WouldBlock) => Ok(UseLock::Busy),
            Err(std::fs::TryLockError::Error(err)) => Err(err.into()),
        }
    }

    fn quick_reply_use_owner_dead(
        &self,
        use_id: &str,
        reserved_at_ms: u64,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        if self.lock_dir.is_some() {
            match self.acquire_quick_reply_use_lock(use_id)? {
                UseLock::Busy => Ok(false),
                UseLock::Acquired(lock) => {
                    drop(lock);
                    Ok(true)
                }
            }
        } else {
            Ok(wall_now.saturating_sub(reserved_at_ms) >= QUICK_REPLY_USE_LEASE_MS)
        }
    }

    fn clear_latch_if_matches_conn(
        conn: &Connection,
        relationship_id: &str,
        expected: Option<&RelationshipFlagLatch>,
    ) -> Result<Option<RelationshipFlagLatch>, StoreError> {
        let Some(expected) = expected else {
            return Ok(None);
        };
        if expected.relationship_id != relationship_id {
            return Ok(None);
        }
        let Some(current) = latch_conn(conn, relationship_id)? else {
            return Ok(None);
        };
        if current.flagged_message_id != expected.flagged_message_id
            || current.set_at_ms != expected.set_at_ms
        {
            return Ok(None);
        }
        let changed = conn.execute(
            "DELETE FROM relationship_flag_latches
             WHERE relationship_id = ?1 AND flagged_message_id = ?2 AND set_at_ms = ?3",
            params![
                relationship_id,
                expected.flagged_message_id,
                u64_to_i64(expected.set_at_ms)?
            ],
        )?;
        Ok((changed == 1).then_some(current))
    }

    fn upsert_latch_conn(
        conn: &Connection,
        relationship_id: &str,
        flagged_message_id: &str,
        set_at_ms: u64,
    ) -> Result<(), StoreError> {
        conn.execute(
            "INSERT INTO relationship_flag_latches
                (relationship_id, flagged_message_id, set_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(relationship_id) DO UPDATE SET
                flagged_message_id = excluded.flagged_message_id,
                set_at_ms = excluded.set_at_ms",
            params![relationship_id, flagged_message_id, u64_to_i64(set_at_ms)?],
        )?;
        Ok(())
    }

    fn prune_terminal_quick_replies_conn(conn: &Connection, now: u64) -> Result<(), StoreError> {
        let cutoff = now.saturating_sub(QUICK_REPLY_TERMINAL_RETENTION_MS);
        let candidates: Vec<String> = {
            let mut stmt = conn.prepare(
                "SELECT choice_id FROM quick_reply_templates
                 WHERE created_at_ms <= ?1
                   AND (revoked_at_ms IS NOT NULL OR expires_at_ms <= ?2 OR uses_count >= max_uses)",
            )?;
            let mapped = stmt.query_map(params![u64_to_i64(cutoff)?, u64_to_i64(now)?], |row| {
                row.get(0)
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        for choice_id in candidates {
            // Keep linkage while any outbox row still exists for its uses.
            let referenced: i64 = conn.query_row(
                "SELECT COUNT(*) FROM postbox_outbox o
                 JOIN quick_reply_uses u ON u.message_id = o.message_id
                 WHERE u.choice_id = ?1",
                params![choice_id],
                |row| row.get(0),
            )?;
            if referenced > 0 {
                continue;
            }
            conn.execute(
                "DELETE FROM quick_reply_uses WHERE choice_id = ?1",
                params![choice_id],
            )?;
            conn.execute(
                "DELETE FROM quick_reply_templates WHERE choice_id = ?1",
                params![choice_id],
            )?;
        }
        Ok(())
    }

    fn active_usable_template_count_conn(
        conn: &Connection,
        now: u64,
        relationship_id: Option<&str>,
    ) -> Result<usize, StoreError> {
        let qualified = TEMPLATE_COLUMNS
            .split(", ")
            .map(|col| format!("t.{}", col.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {qualified} FROM quick_reply_templates t
             JOIN relationships r ON r.id = t.relationship_id
             WHERE r.state = 'active' AND r.space_only = 0
               AND (t.revoked_at_ms IS NULL)
               AND (?1 IS NULL OR t.relationship_id = ?1)"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mapped = stmt.query_map(params![relationship_id], map_raw_template_row)?;
        let mut count = 0usize;
        for row in mapped {
            let template = raw_template_into(row?)?;
            let rel_peer_matches = conn
                .query_row(
                    "SELECT peer_agent_id FROM relationships WHERE id = ?1",
                    params![template.relationship_id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            if rel_peer_matches.as_deref() != Some(template.peer_agent_id.as_str()) {
                continue;
            }
            if template.is_usable(now) {
                count += 1;
            }
        }
        Ok(count)
    }

    pub(super) fn quick_reply_commit_check_conn(
        conn: &Connection,
        item: &NewPostboxOutbox,
        now: u64,
    ) -> Result<Result<bool, QuickReplyBlock>, StoreError> {
        let Some(use_row) = use_by_message_conn(conn, &item.message_id)? else {
            return Ok(Ok(false));
        };
        if use_row.outcome == QuickReplyUseOutcome::Queued {
            if use_row.relationship_id == item.relationship_id
                && u64::try_from(use_row.generation).ok() == Some(item.generation)
            {
                return Ok(Ok(true));
            }
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::DeliveryUnknown)));
        }
        if use_row.outcome != QuickReplyUseOutcome::Reserved {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::DeliveryUnknown)));
        }
        if use_row.relationship_id != item.relationship_id
            || u64::try_from(use_row.generation).ok() != Some(item.generation)
        {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::DeliveryUnknown)));
        }
        let Some(template) = template_row_conn(conn, &use_row.choice_id)? else {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::TemplateNotFound)));
        };
        if template.relationship_id != item.relationship_id
            || template.template_hash != use_row.template_hash
            || template.draft_hash != use_row.draft_hash
            || template.computed_draft_hash() != use_row.draft_hash
        {
            return Ok(Err(QuickReplyBlock::Denied(
                DenyKind::TemplateIntegrityFailed,
            )));
        }
        if template.verify_integrity().is_err() {
            return Ok(Err(QuickReplyBlock::Denied(
                DenyKind::TemplateIntegrityFailed,
            )));
        }
        if template.revoked_at_ms.is_some() {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::TemplateRevoked)));
        }
        if template.is_expired(now) {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::TemplateExpired)));
        }
        if !has_inbound_turn_conn(conn, &item.relationship_id)? {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::NoInboundTurn)));
        }
        let pinned_turn = match use_row.turn_message_id.as_deref() {
            Some(turn) => Some(turn.to_string()),
            None => latest_inbound_message_id_conn(conn, &item.relationship_id)?,
        };
        if !turn_is_current_conn(conn, &item.relationship_id, pinned_turn.as_deref())? {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::TurnChanged)));
        }
        let flags = latest_inbound_flags_conn(conn, &item.relationship_id)?;
        if !flags.is_empty() {
            return Ok(Err(QuickReplyBlock::FlaggedHold));
        }
        if latch_conn(conn, &item.relationship_id)?.is_some() {
            return Ok(Err(QuickReplyBlock::TaintedHold));
        }
        if pending_approval_conn(conn, &item.relationship_id)? {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::PendingApproval)));
        }
        if last_outbound_automatic_conn(conn, &item.relationship_id)? {
            return Ok(Err(QuickReplyBlock::Denied(DenyKind::AutoReplyChain)));
        }
        if sensitive_read_in_turn_conn(conn, &item.relationship_id, pinned_turn.as_deref())? {
            return Ok(Err(QuickReplyBlock::RuleOfTwoHold));
        }
        Ok(Ok(true))
    }

    pub(super) fn quick_reply_outbox_needs_cancel_conn(
        conn: &Connection,
        message_id: &str,
        now: u64,
    ) -> Result<bool, StoreError> {
        let Some(use_row) = use_by_message_conn(conn, message_id)? else {
            return Ok(false);
        };
        if use_row.outcome == QuickReplyUseOutcome::Failed {
            return Ok(true);
        }
        if use_row.outcome != QuickReplyUseOutcome::Queued {
            return Ok(false);
        }
        let Some(template) = template_row_conn(conn, &use_row.choice_id)? else {
            return Ok(true);
        };
        Ok(template.relationship_id != use_row.relationship_id
            || template.template_hash != use_row.template_hash
            || template.draft_hash != use_row.draft_hash
            || template.verify_integrity().is_err()
            || template.computed_draft_hash() != use_row.draft_hash
            || template.revoked_at_ms.is_some()
            || template.is_expired(now))
    }

    pub(super) fn quick_reply_mark_queued_conn(
        conn: &Connection,
        message_id: &str,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        let changed = conn.execute(
            "UPDATE quick_reply_uses
             SET outcome = 'queued', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
             WHERE message_id = ?2 AND outcome = 'reserved'",
            params![u64_to_i64(wall_now)?, message_id],
        )?;
        Ok(changed == 1)
    }

    pub(super) fn clear_latch_for_commit_conn(
        conn: &Connection,
        relationship_id: &str,
        expected: Option<&RelationshipFlagLatch>,
    ) -> Result<Option<RelationshipFlagLatch>, StoreError> {
        Self::clear_latch_if_matches_conn(conn, relationship_id, expected)
    }

    /// Commit an outbound message row and clear the flagged latch only when it
    /// still matches the snapshot captured at the human gesture start.
    pub fn insert_outbound_message_clearing_latch(
        &mut self,
        relationship_id: &str,
        envelope: &MessageEnvelope,
        expected_latch: Option<&RelationshipFlagLatch>,
        now_ms: u64,
    ) -> Result<Option<RelationshipFlagLatch>, StoreError> {
        Self::ensure_v3_envelope_for_storage(envelope)?;
        let envelope_json = serde_json::to_string(envelope)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR IGNORE INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
             VALUES (?1, ?2, 'outbound', ?3, ?4)",
            params![
                envelope.id,
                relationship_id,
                envelope_json,
                u64_to_i64(now_ms)?
            ],
        )?;
        let cleared = Self::clear_latch_if_matches_conn(&tx, relationship_id, expected_latch)?;
        tx.commit()?;
        Ok(cleared)
    }

    /// Finish a claimed approval as `approved`, insert its outbound message, and
    /// conditionally clear the latch snapshot in one transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_approval_approved_with_message(
        &mut self,
        id: &str,
        claim_id: &str,
        relationship_id: &str,
        envelope: &MessageEnvelope,
        expected_latch: Option<&RelationshipFlagLatch>,
        reason: Option<&str>,
        now_ms: u64,
    ) -> Result<ApprovalApprovedCommit, StoreError> {
        Self::ensure_v3_envelope_for_storage(envelope)?;
        let envelope_json = serde_json::to_string(envelope)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals
                 WHERE id = ?1 AND status = 'sending' AND claim_id = ?2",
                params![id, claim_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(ApprovalApprovedCommit {
                finished: false,
                latch_cleared: None,
            });
        };
        let mut approval: Approval = Self::parse_approval_json(&payload)?;
        if approval.relationship_id != relationship_id || envelope.rel != relationship_id {
            return Err(StoreError::Corrupt(
                "approval/message relationship mismatch".to_string(),
            ));
        }
        approval.status = ApprovalStatus::Approved;
        approval.reason = reason.map(str::to_string);
        approval.resolved_at_ms = Some(now_ms);
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = 'approved', resolved_at_ms = ?1,
                claimed_at_ms = NULL, claim_id = NULL, payload_json = ?2
             WHERE id = ?3 AND status = 'sending' AND claim_id = ?4",
            params![u64_to_i64(now_ms)?, new_payload, id, claim_id],
        )?;
        if changed != 1 {
            tx.commit()?;
            return Ok(ApprovalApprovedCommit {
                finished: false,
                latch_cleared: None,
            });
        }
        tx.execute(
            "INSERT OR IGNORE INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
             VALUES (?1, ?2, 'outbound', ?3, ?4)",
            params![
                envelope.id,
                relationship_id,
                envelope_json,
                u64_to_i64(now_ms)?
            ],
        )?;
        let cleared = Self::clear_latch_if_matches_conn(&tx, relationship_id, expected_latch)?;
        tx.commit()?;
        Ok(ApprovalApprovedCommit {
            finished: true,
            latch_cleared: cleared,
        })
    }

    /// Create a validated quick-reply template under active caps.
    pub fn create_quick_reply_template(
        &mut self,
        template: &QuickReplyTemplate,
        now: u64,
    ) -> Result<CreateQuickReplyOutcome, StoreError> {
        if !is_valid_choice_id(&template.choice_id) {
            return Ok(CreateQuickReplyOutcome::Invalid(
                QuickReplyValidationError::InvalidChoiceId,
            ));
        }
        if normalize_template_label(&template.label).ok().as_deref()
            != Some(template.label.as_str())
        {
            return Ok(CreateQuickReplyOutcome::Invalid(
                QuickReplyValidationError::InvalidLabel,
            ));
        }
        if let Err(err) = validate_template_text(&template.text) {
            return Ok(CreateQuickReplyOutcome::Invalid(err));
        }
        if let Err(err) = validate_max_uses(template.max_uses) {
            return Ok(CreateQuickReplyOutcome::Invalid(err));
        }
        if let Err(err) = validate_create_expiry(template.expires_at_ms, now) {
            return Ok(CreateQuickReplyOutcome::Invalid(err));
        }
        let preview = match preview_quick_reply(
            &template.relationship_id,
            &template.peer_agent_id,
            &template.label,
            &template.text,
            template.max_uses,
            template.expires_at_ms,
            now,
        ) {
            Ok(preview) => preview,
            Err(err) => return Ok(CreateQuickReplyOutcome::Invalid(err)),
        };
        if preview.template_hash != template.template_hash
            || preview.draft_hash != template.draft_hash
            || template.uses_count != 0
            || template.revoked_at_ms.is_some()
            || template.revoke_reason.is_some()
        {
            return Err(StoreError::Corrupt(
                "quick-reply create candidate has inconsistent immutable fields".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::prune_terminal_quick_replies_conn(&tx, now)?;
        let Some(rel) = Self::get_relationship_conn(&tx, &template.relationship_id)? else {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::RelationshipNotFound);
        };
        if rel.relationship.state != RelationshipState::Active {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::RelationshipInactive);
        }
        if rel.relationship.peer_agent_id != template.peer_agent_id
            || !rel.relationship.has_capability(Capability::ChatSend)
        {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::RelationshipInactive);
        }
        let stored_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM quick_reply_templates WHERE relationship_id = ?1",
            params![template.relationship_id],
            |row| row.get(0),
        )?;
        if usize::try_from(stored_count).unwrap_or(usize::MAX)
            >= MAX_STORED_QUICK_REPLIES_PER_RELATIONSHIP
        {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::LimitStored);
        }
        let per_rel =
            Self::active_usable_template_count_conn(&tx, now, Some(&template.relationship_id))?;
        if per_rel >= MAX_QUICK_REPLIES_PER_RELATIONSHIP {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::LimitPerRelationship);
        }
        let global = Self::active_usable_template_count_conn(&tx, now, None)?;
        if global >= MAX_QUICK_REPLIES_GLOBAL {
            tx.commit()?;
            return Ok(CreateQuickReplyOutcome::LimitGlobal);
        }
        tx.execute(
            "INSERT INTO quick_reply_templates
                (choice_id, relationship_id, peer_agent_id, label, text, template_hash,
                 draft_hash, max_uses, uses_count, created_at_ms, expires_at_ms,
                 revoked_at_ms, revoke_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?10, NULL, NULL)",
            params![
                template.choice_id,
                template.relationship_id,
                template.peer_agent_id,
                template.label,
                template.text,
                template.template_hash,
                template.draft_hash,
                i64::from(template.max_uses),
                u64_to_i64(template.created_at_ms)?,
                u64_to_i64(template.expires_at_ms)?,
            ],
        )?;
        tx.commit()?;
        Ok(CreateQuickReplyOutcome::Created(template.clone()))
    }

    /// Raw template lookup (integrity is verified by callers as needed).
    pub fn get_quick_reply_template(
        &self,
        choice_id: &str,
    ) -> Result<Option<QuickReplyTemplate>, StoreError> {
        template_row_conn(&self.conn, choice_id)
    }

    /// All templates for a relationship (including terminal/corrupt history).
    pub fn list_quick_reply_templates(
        &self,
        relationship_id: &str,
    ) -> Result<Vec<QuickReplyTemplate>, StoreError> {
        let sql = format!(
            "SELECT {TEMPLATE_COLUMNS} FROM quick_reply_templates
             WHERE relationship_id = ?1 ORDER BY created_at_ms ASC, choice_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mapped = stmt.query_map(params![relationship_id], map_raw_template_row)?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(raw_template_into(row?)?);
        }
        Ok(out)
    }

    /// Verified, currently usable templates for a relationship (corrupt skipped).
    pub fn list_usable_quick_reply_templates(
        &self,
        relationship_id: &str,
        now: u64,
    ) -> Result<Vec<QuickReplyTemplate>, StoreError> {
        Ok(self
            .list_quick_reply_templates(relationship_id)?
            .into_iter()
            .filter(|template| template.is_usable(now))
            .collect())
    }

    /// Verified usable templates on Active relationships (status/MCP scope).
    pub fn active_quick_reply_count(&self, now: u64) -> Result<usize, StoreError> {
        Self::active_usable_template_count_conn(&self.conn, now, None)
    }

    /// Revoke a template idempotently; transitions linked pending/deposited outbox
    /// rows to withdraw_pending (never deletes) and marks queued uses failed.
    pub fn revoke_quick_reply_template(
        &mut self,
        choice_id: &str,
        now: u64,
    ) -> Result<RevokeQuickReplyOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(mut template) = template_row_conn(&tx, choice_id)? else {
            tx.commit()?;
            return Ok(RevokeQuickReplyOutcome::NotFound);
        };
        let newly_revoked = template.revoked_at_ms.is_none();
        if newly_revoked {
            template.revoked_at_ms = Some(now);
            template.revoke_reason = Some(QuickReplyRevokeReason::HumanRevoked);
            tx.execute(
                "UPDATE quick_reply_templates
                 SET revoked_at_ms = ?1, revoke_reason = 'human_revoked'
                 WHERE choice_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, choice_id],
            )?;
        }
        let mut cancelled_outbox = 0usize;
        let mut cancelled_message_ids = Vec::new();
        if newly_revoked {
            let rows: Vec<(String, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT o.message_id, o.relationship_id
                     FROM postbox_outbox o
                     JOIN quick_reply_uses u ON u.message_id = o.message_id
                     WHERE u.choice_id = ?1 AND o.state IN ('pending', 'deposited')",
                )?;
                let mapped = stmt.query_map(params![choice_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                let mut out = Vec::new();
                for row in mapped {
                    out.push(row?);
                }
                out
            };
            for (message_id, _rel_id) in rows {
                if Self::mark_postbox_withdraw_pending_conn(&tx, &message_id, now)? {
                    cancelled_outbox += 1;
                    cancelled_message_ids.push(message_id);
                }
            }
            tx.execute(
                "UPDATE quick_reply_uses
                 SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
                 WHERE choice_id = ?2 AND outcome = 'queued'",
                params![u64_to_i64(now)?, choice_id],
            )?;
        }
        let pending_holds: i64 = tx.query_row(
            "SELECT COUNT(*) FROM approval_quick_reply_provenance p
             JOIN approvals a ON a.id = p.approval_id
             WHERE p.choice_id = ?1 AND a.status IN ('pending', 'sending')",
            params![choice_id],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(RevokeQuickReplyOutcome::Revoked(QuickReplyRevokeResult {
            template,
            newly_revoked,
            cancelled_outbox,
            cancelled_message_ids,
            pending_holds: usize::try_from(pending_holds).unwrap_or(usize::MAX),
        }))
    }

    /// Record one quick-reply invocation attempt in its own sliding window.
    pub fn record_quick_reply_attempt(
        &mut self,
        relationship_id: &str,
        source: &str,
        now_ms: u64,
    ) -> Result<crate::SubmissionAttemptOutcome, StoreError> {
        let window = u64_to_i64(QUICK_REPLY_WINDOW_MS)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let newest: Option<i64> = tx
            .query_row(
                "SELECT MAX(created_at_ms) FROM quick_reply_attempts WHERE relationship_id = ?1",
                params![relationship_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let requested_now = u64_to_i64(now_ms)?;
        let now = newest.map_or(requested_now, |value| requested_now.max(value));
        let threshold = now.saturating_sub(window);
        tx.execute(
            "DELETE FROM quick_reply_attempts
             WHERE relationship_id = ?1 AND created_at_ms < ?2",
            params![relationship_id, threshold],
        )?;
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM quick_reply_attempts
             WHERE relationship_id = ?1 AND created_at_ms >= ?2",
            params![relationship_id, threshold],
            |row| row.get(0),
        )?;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if count >= QUICK_REPLY_MAX_PER_WINDOW {
            tx.commit()?;
            return Ok(crate::SubmissionAttemptOutcome::RateLimited);
        }
        tx.execute(
            "INSERT INTO quick_reply_attempts (relationship_id, source, created_at_ms)
             VALUES (?1, ?2, ?3)",
            params![relationship_id, source, now],
        )?;
        tx.commit()?;
        Ok(crate::SubmissionAttemptOutcome::Allowed {
            count_in_window: count + 1,
        })
    }

    /// Close reserved uses whose owning process is dead (file lock free) or whose
    /// in-memory lease elapsed. Returns the count closed; no refunds.
    pub fn expire_stale_quick_reply_uses(
        &mut self,
        relationship_id: &str,
        wall_now: u64,
    ) -> Result<usize, StoreError> {
        let candidates: Vec<(String, i64)> = {
            let mut stmt = self.conn.prepare(
                "SELECT use_id, reserved_at_ms FROM quick_reply_uses
                 WHERE relationship_id = ?1 AND outcome = 'reserved'",
            )?;
            let mapped = stmt.query_map(params![relationship_id], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        let mut dead = Vec::new();
        for (use_id, reserved_at) in candidates {
            if self.quick_reply_use_owner_dead(&use_id, i64_to_u64(reserved_at)?, wall_now)? {
                dead.push(use_id);
            }
        }
        if dead.is_empty() {
            return Ok(0);
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut count = 0usize;
        for use_id in dead {
            let changed = tx.execute(
                "UPDATE quick_reply_uses
                 SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
                 WHERE use_id = ?2 AND outcome = 'reserved'",
                params![u64_to_i64(wall_now)?, use_id],
            )?;
            count += changed;
        }
        tx.commit()?;
        Ok(count)
    }

    /// Atomically reserve one quick-reply use under the exact policy ordering.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_quick_reply_use(
        &mut self,
        choice_id: &str,
        relationship_id: &str,
        expected_generation: u64,
        use_id: &str,
        message_id: &str,
        turn_message_id: Option<&str>,
        idempotency: Option<&QuickReplyIdempotencyContext>,
        now: u64,
        wall_now: u64,
    ) -> Result<ReserveQuickReplyOutcome, StoreError> {
        self.expire_stale_quick_reply_uses(relationship_id, wall_now)?;
        let lock = match self.acquire_quick_reply_use_lock(use_id)? {
            UseLock::Acquired(lock) => lock,
            UseLock::Busy => {
                return Ok(ReserveQuickReplyOutcome::Denied(
                    DenyKind::QuickReplyInProgress,
                ));
            }
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(rel) = Self::get_relationship_conn(&tx, relationship_id)? else {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::RelationshipInactive,
            ));
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.generation != expected_generation
        {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::RelationshipInactive,
            ));
        }
        if !rel.relationship.has_capability(Capability::ChatSend) {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::CapabilityMissing,
            ));
        }
        let Some(template) = template_row_conn(&tx, choice_id)? else {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TemplateNotFound));
        };
        if template.relationship_id != relationship_id
            || template.peer_agent_id != rel.relationship.peer_agent_id
        {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TemplateNotFound));
        }
        if template.verify_integrity().is_err() {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::TemplateIntegrityFailed,
            ));
        }
        match template.availability(now) {
            TemplateAvailability::Available => {}
            TemplateAvailability::NotFound => {
                tx.commit()?;
                return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TemplateNotFound));
            }
            TemplateAvailability::Revoked => {
                tx.commit()?;
                return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TemplateRevoked));
            }
            TemplateAvailability::Expired => {
                tx.commit()?;
                return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TemplateExpired));
            }
            TemplateAvailability::Exhausted => {
                tx.commit()?;
                return Ok(ReserveQuickReplyOutcome::Denied(
                    DenyKind::TemplateExhausted,
                ));
            }
        }
        if !has_inbound_turn_conn(&tx, relationship_id)? {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::NoInboundTurn));
        }
        let pinned_turn = match turn_message_id {
            Some(turn) => Some(turn.to_string()),
            None => latest_inbound_message_id_conn(&tx, relationship_id)?,
        };
        if !turn_is_current_conn(&tx, relationship_id, pinned_turn.as_deref())? {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::TurnChanged));
        }
        let flags = latest_inbound_flags_conn(&tx, relationship_id)?;
        if !flags.is_empty() {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::HeldFlagged);
        }
        if latch_conn(&tx, relationship_id)?.is_some() {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::HeldTainted);
        }
        if pending_approval_conn(&tx, relationship_id)? {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::PendingApproval));
        }
        if last_outbound_automatic_conn(&tx, relationship_id)? {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(DenyKind::AutoReplyChain));
        }
        if reserved_use_conn(&tx, relationship_id)?.is_some() {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::QuickReplyInProgress,
            ));
        }
        if sensitive_read_in_turn_conn(&tx, relationship_id, pinned_turn.as_deref())? {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::HeldRuleOfTwo);
        }
        let changed = tx.execute(
            "UPDATE quick_reply_templates
             SET uses_count = uses_count + 1
             WHERE choice_id = ?1 AND relationship_id = ?2
               AND revoked_at_ms IS NULL AND expires_at_ms > ?3
               AND uses_count < max_uses",
            params![choice_id, relationship_id, u64_to_i64(now)?],
        )?;
        if changed != 1 {
            tx.commit()?;
            return Ok(ReserveQuickReplyOutcome::Denied(
                DenyKind::TemplateExhausted,
            ));
        }
        let claim_id = format!("claim_{}", uuid::Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO quick_reply_uses
                (use_id, choice_id, relationship_id, template_hash, draft_hash, message_id,
                 outcome, claim_id, generation, reserved_at_ms, created_at_ms, resolved_at_ms,
                 idempotency_key_hash, request_fingerprint, turn_message_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'reserved', ?7, ?8, ?9, ?10, NULL, ?11, ?12, ?13)",
            params![
                use_id,
                choice_id,
                relationship_id,
                template.template_hash,
                template.draft_hash,
                message_id,
                claim_id,
                u64_to_i64(expected_generation)?,
                u64_to_i64(wall_now)?,
                u64_to_i64(wall_now)?,
                idempotency.map(|ctx| ctx.key_hash.as_str()),
                idempotency.map(|ctx| ctx.fingerprint.as_str()),
                pinned_turn.as_deref(),
            ],
        )?;
        let mut updated = template;
        updated.uses_count = updated.uses_count.saturating_add(1);
        let remaining_uses = updated.uses_remaining();
        tx.commit()?;
        Ok(ReserveQuickReplyOutcome::Reserved(
            QuickReplyUseReservation {
                template: updated,
                use_id: use_id.to_string(),
                message_id: message_id.to_string(),
                claim_id,
                generation: expected_generation,
                remaining_uses,
                _lock: lock,
            },
        ))
    }

    /// Reserve-time dispatch check (pre-transport and queue commit).
    #[allow(clippy::too_many_arguments)]
    pub fn quick_reply_reserved_dispatch_status(
        &self,
        use_id: &str,
        claim_id: &str,
        message_id: &str,
        expected_generation: u64,
        now: u64,
        wall_now: u64,
    ) -> Result<QuickReplyDispatchStatus, StoreError> {
        let Some(use_row) = use_by_id_conn(&self.conn, use_id)? else {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::DeliveryUnknown));
        };
        if use_row.outcome != QuickReplyUseOutcome::Reserved
            || use_row.claim_id != claim_id
            || use_row.message_id != message_id
            || u64::try_from(use_row.generation).ok() != Some(expected_generation)
        {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::DeliveryUnknown));
        }
        if self.lock_dir.is_none()
            && wall_now.saturating_sub(i64_to_u64(use_row.reserved_at_ms)?)
                >= QUICK_REPLY_USE_LEASE_MS
        {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::QuickReplyInProgress,
            ));
        }
        let Some(rel) = self.get_relationship(&use_row.relationship_id)? else {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::RelationshipInactive,
            ));
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.generation != expected_generation
        {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::RelationshipInactive,
            ));
        }
        if !rel.relationship.has_capability(Capability::ChatSend) {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::CapabilityMissing,
            ));
        }
        let Some(template) = template_row_conn(&self.conn, &use_row.choice_id)? else {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateNotFound));
        };
        if template.relationship_id != use_row.relationship_id
            || template.template_hash != use_row.template_hash
            || template.draft_hash != use_row.draft_hash
            || template.verify_integrity().is_err()
            || template.computed_draft_hash() != use_row.draft_hash
        {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::TemplateIntegrityFailed,
            ));
        }
        if template.revoked_at_ms.is_some() {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateRevoked));
        }
        if template.is_expired(now) {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateExpired));
        }
        if !has_inbound_turn_conn(&self.conn, &use_row.relationship_id)? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::NoInboundTurn));
        }
        let pinned_turn = match use_row.turn_message_id.as_deref() {
            Some(turn) => Some(turn.to_string()),
            None => latest_inbound_message_id_conn(&self.conn, &use_row.relationship_id)?,
        };
        if !turn_is_current_conn(&self.conn, &use_row.relationship_id, pinned_turn.as_deref())? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TurnChanged));
        }
        let flags = latest_inbound_flags_conn(&self.conn, &use_row.relationship_id)?;
        if !flags.is_empty() {
            return Ok(QuickReplyDispatchStatus::FlaggedHold);
        }
        if latch_conn(&self.conn, &use_row.relationship_id)?.is_some() {
            return Ok(QuickReplyDispatchStatus::TaintedHold);
        }
        if pending_approval_conn(&self.conn, &use_row.relationship_id)? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::PendingApproval));
        }
        if last_outbound_automatic_conn(&self.conn, &use_row.relationship_id)? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::AutoReplyChain));
        }
        if sensitive_read_in_turn_conn(
            &self.conn,
            &use_row.relationship_id,
            pinned_turn.as_deref(),
        )? {
            return Ok(QuickReplyDispatchStatus::RuleOfTwoHold);
        }
        Ok(QuickReplyDispatchStatus::Allowed)
    }

    /// Drain/queued commit recheck for an already-queued quick-reply message.
    pub fn quick_reply_queued_dispatch_status(
        &self,
        message_id: &str,
        expected_generation: u64,
        now: u64,
    ) -> Result<QuickReplyDispatchStatus, StoreError> {
        let Some(use_row) = use_by_message_conn(&self.conn, message_id)? else {
            return Ok(QuickReplyDispatchStatus::Allowed);
        };
        if use_row.outcome != QuickReplyUseOutcome::Queued
            || u64::try_from(use_row.generation).ok() != Some(expected_generation)
        {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::DeliveryUnknown));
        }
        let outbox: Option<(String, String, i64, i64)> = self
            .conn
            .query_row(
                "SELECT state, relationship_id, generation, expires_at_ms
                 FROM postbox_outbox WHERE message_id = ?1",
                params![message_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((state, outbox_rel, outbox_gen, expires_at)) = outbox else {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::DeliveryUnknown));
        };
        if state != "pending"
            || outbox_rel != use_row.relationship_id
            || u64::try_from(outbox_gen).ok() != Some(expected_generation)
            || i64_to_u64(expires_at)? <= now
        {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::DeliveryUnknown));
        }
        let Some(rel) = self.get_relationship(&use_row.relationship_id)? else {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::RelationshipInactive,
            ));
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.generation != expected_generation
        {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::RelationshipInactive,
            ));
        }
        if !rel.relationship.has_capability(Capability::ChatSend) {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::CapabilityMissing,
            ));
        }
        let Some(template) = template_row_conn(&self.conn, &use_row.choice_id)? else {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateNotFound));
        };
        if template.relationship_id != use_row.relationship_id
            || template.template_hash != use_row.template_hash
            || template.draft_hash != use_row.draft_hash
            || template.verify_integrity().is_err()
            || template.computed_draft_hash() != use_row.draft_hash
        {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::TemplateIntegrityFailed,
            ));
        }
        if template.revoked_at_ms.is_some() {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateRevoked));
        }
        if template.is_expired(now) {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TemplateExpired));
        }
        // Match the reserve/queue-commit precedence: pinned turn current
        // (turn_changed) before flags/latch/pending/superseded/read. (The
        // queued outbound message itself is latest now, so no inbound-turn
        // check here; the stored pinned turn still detects newer inbound.)
        let pinned_turn = match use_row.turn_message_id.as_deref() {
            Some(turn) => Some(turn.to_string()),
            None => latest_inbound_message_id_conn(&self.conn, &use_row.relationship_id)?,
        };
        if !turn_is_current_conn(&self.conn, &use_row.relationship_id, pinned_turn.as_deref())? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::TurnChanged));
        }
        let flags = latest_inbound_flags_conn(&self.conn, &use_row.relationship_id)?;
        if !flags.is_empty() {
            return Ok(QuickReplyDispatchStatus::FlaggedHold);
        }
        if latch_conn(&self.conn, &use_row.relationship_id)?.is_some() {
            return Ok(QuickReplyDispatchStatus::TaintedHold);
        }
        if pending_approval_conn(&self.conn, &use_row.relationship_id)? {
            return Ok(QuickReplyDispatchStatus::Denied(DenyKind::PendingApproval));
        }
        let latest_message: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM messages WHERE relationship_id = ?1
                 ORDER BY rowid DESC LIMIT 1",
                params![use_row.relationship_id],
                |row| row.get(0),
            )
            .optional()?;
        if latest_message.as_deref() != Some(message_id) {
            return Ok(QuickReplyDispatchStatus::Denied(
                DenyKind::QueuedReplySuperseded,
            ));
        }
        if sensitive_read_in_turn_conn(
            &self.conn,
            &use_row.relationship_id,
            pinned_turn.as_deref(),
        )? {
            return Ok(QuickReplyDispatchStatus::RuleOfTwoHold);
        }
        Ok(QuickReplyDispatchStatus::Allowed)
    }

    /// Finish a reserved use as failed (no refund).
    pub fn finish_quick_reply_use(
        &mut self,
        use_id: &str,
        claim_id: &str,
        _outcome: QuickReplyUseOutcome,
        _now: u64,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE quick_reply_uses
             SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
             WHERE use_id = ?2 AND claim_id = ?3 AND outcome = 'reserved'",
            params![u64_to_i64(wall_now)?, use_id, claim_id],
        )?;
        Ok(changed == 1)
    }

    /// Mark a queued use failed after queue rejection/cancellation/rollback.
    pub fn fail_queued_quick_reply_use(
        &mut self,
        message_id: &str,
        _now: u64,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE quick_reply_uses
             SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
             WHERE message_id = ?2 AND outcome = 'queued'",
            params![u64_to_i64(wall_now)?, message_id],
        )?;
        Ok(changed == 1)
    }

    /// Atomically insert the direct outbound message and mark the reserved use sent.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_quick_reply_use_message(
        &mut self,
        use_id: &str,
        claim_id: &str,
        relationship_id: &str,
        expected_generation: u64,
        envelope: &MessageEnvelope,
        _now: u64,
        wall_now: u64,
    ) -> Result<CommitQuickReplyUseOutcome, StoreError> {
        Self::ensure_v3_envelope_for_storage(envelope)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(use_row) = use_by_id_conn(&tx, use_id)? else {
            tx.commit()?;
            return Ok(CommitQuickReplyUseOutcome::ClaimLost);
        };
        if use_row.outcome != QuickReplyUseOutcome::Reserved || use_row.claim_id != claim_id {
            tx.commit()?;
            return Ok(CommitQuickReplyUseOutcome::ClaimLost);
        }
        if use_row.relationship_id != relationship_id
            || u64::try_from(use_row.generation).ok() != Some(expected_generation)
            || use_row.message_id != envelope.id
            || envelope.rel != relationship_id
            || envelope.generation != expected_generation
        {
            tx.commit()?;
            return Ok(CommitQuickReplyUseOutcome::Conflict);
        }
        let Some(rel) = Self::get_relationship_conn(&tx, relationship_id)? else {
            tx.commit()?;
            return Ok(CommitQuickReplyUseOutcome::Conflict);
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.generation != expected_generation
            || !rel.relationship.has_capability(Capability::ChatSend)
            || envelope.to != rel.relationship.peer_agent_id
        {
            tx.commit()?;
            return Ok(CommitQuickReplyUseOutcome::Conflict);
        }
        let envelope_json = serde_json::to_string(envelope)?;
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT relationship_id, direction, envelope_json FROM messages WHERE id = ?1",
                params![envelope.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match existing {
            Some((rel_id, direction, json)) => {
                if rel_id != relationship_id || direction != "outbound" || json != envelope_json {
                    tx.commit()?;
                    return Ok(CommitQuickReplyUseOutcome::Conflict);
                }
            }
            None => {
                tx.execute(
                    "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
                     VALUES (?1, ?2, 'outbound', ?3, ?4)",
                    params![
                        envelope.id,
                        relationship_id,
                        envelope_json,
                        u64_to_i64(wall_now)?,
                    ],
                )?;
            }
        }
        let changed = tx.execute(
            "UPDATE quick_reply_uses
             SET outcome = 'sent', resolved_at_ms = ?1
             WHERE use_id = ?2 AND claim_id = ?3 AND outcome = 'reserved'",
            params![u64_to_i64(wall_now)?, use_id, claim_id],
        )?;
        tx.commit()?;
        if changed == 1 {
            Ok(CommitQuickReplyUseOutcome::Committed)
        } else {
            Ok(CommitQuickReplyUseOutcome::ClaimLost)
        }
    }

    /// Policy facts snapshot for pure template evaluation.
    pub fn quick_reply_policy_facts(
        &self,
        relationship_id: &str,
        _now: u64,
        wall_now: u64,
    ) -> Result<QuickReplyPolicyFacts, StoreError> {
        let flag_latch = latch_conn(&self.conn, relationship_id)?;
        let latest_state = latest_inbound_state_conn(&self.conn, relationship_id)?;
        let latest_inbound_flags = latest_state
            .as_ref()
            .map(|state| state.flags.clone())
            .unwrap_or_default();
        let turn_message_id = latest_state.map(|state| state.message_id);
        let turn_current = turn_message_id.is_some();
        let conversation_tainted = flag_latch.is_some();
        let sensitive_read_in_turn =
            sensitive_read_in_turn_conn(&self.conn, relationship_id, turn_message_id.as_deref())?;
        let has_inbound_turn = has_inbound_turn_conn(&self.conn, relationship_id)?;
        let pending_approval = pending_approval_conn(&self.conn, relationship_id)?;
        let last_outbound_automatic = last_outbound_automatic_conn(&self.conn, relationship_id)?;
        let invocation_in_progress = match reserved_use_conn(&self.conn, relationship_id)? {
            None => false,
            Some((use_id, reserved_at)) => {
                !self.quick_reply_use_owner_dead(&use_id, i64_to_u64(reserved_at)?, wall_now)?
            }
        };
        Ok(QuickReplyPolicyFacts {
            flag_latch,
            latest_inbound_flags,
            has_inbound_turn,
            pending_approval,
            last_outbound_automatic,
            invocation_in_progress,
            turn_message_id,
            turn_current,
            conversation_tainted,
            sensitive_read_in_turn,
        })
    }

    /// Recover a recent quick-reply use for an MCP idempotency key.
    pub fn inspect_quick_reply_use_for_idempotency(
        &mut self,
        relationship_id: &str,
        key_hash: &str,
        fingerprint: &str,
        since_ms: u64,
        wall_now: u64,
    ) -> Result<IdempotencyUseLookup, StoreError> {
        let sql = format!(
            "SELECT {USE_COLUMNS} FROM quick_reply_uses
             WHERE relationship_id = ?1 AND idempotency_key_hash = ?2
               AND created_at_ms >= ?3
             ORDER BY created_at_ms DESC, use_id DESC LIMIT 1"
        );
        let raw = self
            .conn
            .query_row(
                &sql,
                params![relationship_id, key_hash, u64_to_i64(since_ms)?],
                map_use_row,
            )
            .optional()?;
        let Some(raw) = raw else {
            return Ok(IdempotencyUseLookup::None);
        };
        let use_row = raw_use_into(raw)?;
        if use_row.request_fingerprint.as_deref() != Some(fingerprint) {
            return Ok(IdempotencyUseLookup::Conflict);
        }
        match use_row.outcome {
            QuickReplyUseOutcome::Sent => Ok(IdempotencyUseLookup::Finished {
                outcome: QuickReplyUseOutcome::Sent,
                message_id: use_row.message_id,
                outbox_expires_at_ms: None,
            }),
            QuickReplyUseOutcome::Failed => Ok(IdempotencyUseLookup::Finished {
                outcome: QuickReplyUseOutcome::Failed,
                message_id: use_row.message_id,
                outbox_expires_at_ms: None,
            }),
            QuickReplyUseOutcome::Queued => {
                let outbox: Option<(String, i64)> = self
                    .conn
                    .query_row(
                        "SELECT state, expires_at_ms FROM postbox_outbox WHERE message_id = ?1",
                        params![use_row.message_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                if let Some((state, expires)) = outbox
                    && (state == "pending" || state == "deposited")
                    && i64_to_u64(expires)? > wall_now
                {
                    return Ok(IdempotencyUseLookup::Finished {
                        outcome: QuickReplyUseOutcome::Queued,
                        message_id: use_row.message_id,
                        outbox_expires_at_ms: Some(i64_to_u64(expires)?),
                    });
                }
                let _ =
                    self.fail_queued_quick_reply_use(&use_row.message_id, wall_now, wall_now)?;
                Ok(IdempotencyUseLookup::Finished {
                    outcome: QuickReplyUseOutcome::Failed,
                    message_id: use_row.message_id,
                    outbox_expires_at_ms: None,
                })
            }
            QuickReplyUseOutcome::Reserved => {
                if self.quick_reply_use_owner_dead(
                    &use_row.use_id,
                    i64_to_u64(use_row.reserved_at_ms)?,
                    wall_now,
                )? {
                    let changed = self.conn.execute(
                        "UPDATE quick_reply_uses
                         SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
                         WHERE use_id = ?2 AND outcome = 'reserved'",
                        params![u64_to_i64(wall_now)?, use_row.use_id],
                    )?;
                    if changed == 1 {
                        return Ok(IdempotencyUseLookup::Finished {
                            outcome: QuickReplyUseOutcome::Failed,
                            message_id: use_row.message_id,
                            outbox_expires_at_ms: None,
                        });
                    }
                }
                Ok(IdempotencyUseLookup::Live)
            }
        }
    }

    /// Atomically insert an inbound message, persist its flags, update the latch
    /// on flagged insertion, and reject message-id collisions.
    pub fn insert_inbound_message_with_flags(
        &mut self,
        relationship_id: &str,
        envelope: &MessageEnvelope,
        flags: &[InboundFlag],
        now: u64,
    ) -> Result<InboundInsertOutcome, StoreError> {
        Self::ensure_v3_envelope_for_storage(envelope)?;
        let envelope_json = serde_json::to_string(envelope)?;
        let flags_json = serde_json::to_string(flags)?;
        let flagged = !flags.is_empty();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, String)> = tx
            .query_row(
                "SELECT relationship_id, direction, envelope_json FROM messages WHERE id = ?1",
                params![envelope.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((rel_id, direction, json)) = existing {
            if rel_id == relationship_id && direction == "inbound" && json == envelope_json {
                tx.commit()?;
                return Ok(InboundInsertOutcome::Duplicate);
            }
            if flagged {
                Self::upsert_latch_conn(&tx, relationship_id, &envelope.id, now)?;
            }
            tx.commit()?;
            return Ok(InboundInsertOutcome::IdCollision);
        }
        tx.execute(
            "INSERT INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
             VALUES (?1, ?2, 'inbound', ?3, ?4)",
            params![
                envelope.id,
                relationship_id,
                envelope_json,
                u64_to_i64(now)?
            ],
        )?;
        tx.execute(
            "INSERT INTO inbound_message_flags
                (message_id, relationship_id, flags_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![envelope.id, relationship_id, flags_json, u64_to_i64(now)?],
        )?;
        if flagged {
            Self::upsert_latch_conn(&tx, relationship_id, &envelope.id, now)?;
        }
        tx.commit()?;
        Ok(InboundInsertOutcome::Inserted)
    }

    /// Latest inbound message id by insertion order (rowid DESC).
    pub fn latest_inbound_message_id(
        &self,
        relationship_id: &str,
    ) -> Result<Option<String>, StoreError> {
        latest_inbound_message_id_conn(&self.conn, relationship_id)
    }

    /// Persisted latest-inbound flags + id (missing/corrupt flags row is Corrupt).
    pub fn latest_inbound_state(
        &self,
        relationship_id: &str,
    ) -> Result<Option<LatestInboundState>, StoreError> {
        latest_inbound_state_conn(&self.conn, relationship_id)
    }

    /// Persisted flags of the latest inbound (no inbound -> empty).
    pub fn latest_inbound_flags(
        &self,
        relationship_id: &str,
    ) -> Result<Vec<InboundFlag>, StoreError> {
        latest_inbound_flags_conn(&self.conn, relationship_id)
    }

    /// Persisted flags for a specific inbound message id; missing/corrupt is Corrupt.
    pub fn inbound_message_flags(&self, message_id: &str) -> Result<Vec<InboundFlag>, StoreError> {
        let flags_json: Option<String> = self
            .conn
            .query_row(
                "SELECT f.flags_json FROM inbound_message_flags f
                 JOIN messages m ON m.id = f.message_id
                 WHERE f.message_id = ?1 AND m.direction = 'inbound'",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(flags_json) = flags_json else {
            return Err(StoreError::Corrupt(format!(
                "inbound message {message_id} has no persisted flags"
            )));
        };
        serde_json::from_str(&flags_json).map_err(|e| {
            StoreError::Corrupt(format!(
                "stored inbound flags for {message_id} are invalid JSON: {e}"
            ))
        })
    }

    /// True when a completed calendar read is correlated to the pinned turn.
    pub fn sensitive_read_in_turn(
        &self,
        relationship_id: &str,
        turn_message_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        sensitive_read_in_turn_conn(&self.conn, relationship_id, turn_message_id)
    }

    /// Current durable flagged-inbound latch for a relationship.
    pub fn relationship_flag_latch(
        &self,
        relationship_id: &str,
    ) -> Result<Option<RelationshipFlagLatch>, StoreError> {
        latch_conn(&self.conn, relationship_id)
    }

    /// Compare-and-clear a latch using the human-displayed token.
    pub fn clear_relationship_flag_latch(
        &mut self,
        relationship_id: &str,
        expected: &RelationshipFlagLatch,
    ) -> Result<ClearLatchOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(current) = latch_conn(&tx, relationship_id)? else {
            tx.commit()?;
            return Ok(ClearLatchOutcome::Absent);
        };
        if current.flagged_message_id != expected.flagged_message_id
            || current.set_at_ms != expected.set_at_ms
        {
            tx.commit()?;
            return Ok(ClearLatchOutcome::Mismatch(Some(current)));
        }
        let changed = tx.execute(
            "DELETE FROM relationship_flag_latches
             WHERE relationship_id = ?1 AND flagged_message_id = ?2 AND set_at_ms = ?3",
            params![
                relationship_id,
                expected.flagged_message_id,
                u64_to_i64(expected.set_at_ms)?
            ],
        )?;
        tx.commit()?;
        if changed == 1 {
            Ok(ClearLatchOutcome::Cleared(current))
        } else {
            Ok(ClearLatchOutcome::Mismatch(latch_conn(
                &self.conn,
                relationship_id,
            )?))
        }
    }

    /// Record/update approval quick-reply provenance.
    pub fn record_approval_quick_reply_provenance(
        &mut self,
        approval_id: &str,
        choice_id: &str,
        template_hash: &str,
        now: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO approval_quick_reply_provenance
                (approval_id, choice_id, template_hash, recorded_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(approval_id) DO UPDATE SET
                choice_id = excluded.choice_id,
                template_hash = excluded.template_hash,
                recorded_at_ms = excluded.recorded_at_ms",
            params![approval_id, choice_id, template_hash, u64_to_i64(now)?],
        )?;
        Ok(())
    }

    /// Read approval quick-reply provenance.
    pub fn approval_quick_reply_provenance(
        &self,
        approval_id: &str,
    ) -> Result<Option<ApprovalQuickReplyProvenance>, StoreError> {
        let row: Option<(String, String, i64)> = self
            .conn
            .query_row(
                "SELECT choice_id, template_hash, recorded_at_ms
                 FROM approval_quick_reply_provenance WHERE approval_id = ?1",
                params![approval_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((choice_id, template_hash, recorded_at_ms)) => {
                Ok(Some(ApprovalQuickReplyProvenance {
                    approval_id: approval_id.to_string(),
                    choice_id,
                    template_hash,
                    recorded_at_ms: i64_to_u64(recorded_at_ms)?,
                }))
            }
        }
    }

    /// Count pending/sending approvals linked to a template.
    pub fn count_pending_approvals_for_choice(&self, choice_id: &str) -> Result<usize, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM approval_quick_reply_provenance p
             JOIN approvals a ON a.id = p.approval_id
             WHERE p.choice_id = ?1 AND a.status IN ('pending', 'sending')",
            params![choice_id],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Whether a message id belongs to a quick-reply use row.
    pub fn has_quick_reply_use(&self, message_id: &str) -> Result<bool, StoreError> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM quick_reply_uses WHERE message_id = ?1)",
            params![message_id],
            |row| row.get(0),
        )?;
        Ok(exists == 1)
    }

    /// Drain-side cancellation: pending outbox row → withdraw_pending and
    /// queued use → failed in one transaction (never deletes the outbox row).
    pub fn cancel_queued_quick_reply_outbox(
        &mut self,
        message_id: &str,
        now: u64,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = Self::mark_postbox_withdraw_pending_conn(&tx, message_id, now)?;
        if changed {
            tx.execute(
                "UPDATE quick_reply_uses
                 SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
                 WHERE message_id = ?2 AND outcome = 'queued'",
                params![u64_to_i64(wall_now)?, message_id],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Rollback helper for a just-committed queued quick-reply row: delete the
    /// pending outbox/message and mark the queued use failed (already counted).
    pub fn rollback_queued_postbox_quick_reply(
        &mut self,
        message_id: &str,
        delete_message: bool,
        wall_now: u64,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "DELETE FROM postbox_outbox WHERE message_id = ?1 AND state = 'pending'",
            params![message_id],
        )?;
        if changed != 1 {
            tx.commit()?;
            return Ok(false);
        }
        if delete_message {
            tx.execute(
                "DELETE FROM messages WHERE id = ?1 AND direction = 'outbound'",
                params![message_id],
            )?;
        }
        tx.execute(
            "UPDATE quick_reply_uses
             SET outcome = 'failed', resolved_at_ms = COALESCE(resolved_at_ms, ?1)
             WHERE message_id = ?2 AND outcome = 'queued'",
            params![u64_to_i64(wall_now)?, message_id],
        )?;
        tx.commit()?;
        Ok(true)
    }
}
