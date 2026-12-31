//! Phase 3 store operations: connector action grants and the append-only use
//! ledger. Uses are consumed atomically before worker execution and never
//! refunded.

use peergent_core::{
    CONNECTOR_GRANT_RETENTION_MS, Capability, ConnectorActionGrant, ConnectorDenyKind,
    ConnectorGrantRevokeReason, ConnectorValidationError, MAX_CONNECTOR_GRANTS_GLOBAL,
    MAX_CONNECTOR_GRANTS_PER_RELATIONSHIP, RelationshipState, validate_connector_grant_expiry,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::{
    ConnectorActionUse, ConnectorUseOutcome, ConsumeConnectorUseOutcome,
    CreateConnectorGrantOutcome, Store, StoreError, i64_to_u64, u64_to_i64,
};

const GRANT_COLUMNS: &str = "grant_id, relationship_id, peer_agent_id, account_handle, \
    action_id, max_window_ms, max_uses, uses_count, created_at_ms, expires_at_ms, \
    revoked_at_ms, revoke_reason, grant_hash";

const USE_COLUMNS: &str = "use_id, grant_id, relationship_id, peer_agent_id, account_handle, \
    action_id, worker_action_id, planned_hash, outcome, created_at_ms, resolved_at_ms, \
    turn_message_id";

struct RawGrant {
    grant_id: String,
    relationship_id: String,
    peer_agent_id: String,
    account_handle: String,
    action_id: String,
    max_window_ms: i64,
    max_uses: i64,
    uses_count: i64,
    created_at_ms: i64,
    expires_at_ms: i64,
    revoked_at_ms: Option<i64>,
    revoke_reason: Option<String>,
    grant_hash: String,
}

fn map_raw_grant(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawGrant> {
    Ok(RawGrant {
        grant_id: row.get(0)?,
        relationship_id: row.get(1)?,
        peer_agent_id: row.get(2)?,
        account_handle: row.get(3)?,
        action_id: row.get(4)?,
        max_window_ms: row.get(5)?,
        max_uses: row.get(6)?,
        uses_count: row.get(7)?,
        created_at_ms: row.get(8)?,
        expires_at_ms: row.get(9)?,
        revoked_at_ms: row.get(10)?,
        revoke_reason: row.get(11)?,
        grant_hash: row.get(12)?,
    })
}

fn raw_grant_into(raw: RawGrant) -> Result<ConnectorActionGrant, StoreError> {
    let revoke_reason = match raw.revoke_reason.as_deref() {
        None => None,
        Some(other) => Some(ConnectorGrantRevokeReason::parse(other).ok_or_else(|| {
            StoreError::Corrupt(format!("unknown connector grant revoke reason '{other}'"))
        })?),
    };
    let max_window_ms = u64::try_from(raw.max_window_ms)
        .map_err(|_| StoreError::Corrupt("negative max_window_ms".into()))?;
    let max_uses =
        u32::try_from(raw.max_uses).map_err(|_| StoreError::Corrupt("negative max_uses".into()))?;
    let uses_count = u32::try_from(raw.uses_count)
        .map_err(|_| StoreError::Corrupt("negative uses_count".into()))?;
    Ok(ConnectorActionGrant {
        grant_id: raw.grant_id,
        relationship_id: raw.relationship_id,
        peer_agent_id: raw.peer_agent_id,
        account_handle: raw.account_handle,
        action_id: raw.action_id,
        max_window_ms,
        max_uses,
        uses_count,
        created_at_ms: i64_to_u64(raw.created_at_ms)?,
        expires_at_ms: i64_to_u64(raw.expires_at_ms)?,
        revoked_at_ms: raw.revoked_at_ms.map(i64_to_u64).transpose()?,
        revoke_reason,
        grant_hash: raw.grant_hash,
    })
}

fn grant_row_conn(
    conn: &Connection,
    grant_id: &str,
) -> Result<Option<ConnectorActionGrant>, StoreError> {
    let sql = format!("SELECT {GRANT_COLUMNS} FROM connector_action_grants WHERE grant_id = ?1");
    let raw = conn
        .query_row(&sql, params![grant_id], map_raw_grant)
        .optional()?;
    raw.map(raw_grant_into).transpose()
}

type RawUseRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    Option<String>,
);

fn map_raw_use(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawUseRow> {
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
    ))
}

fn raw_use_into(raw: RawUseRow) -> Result<ConnectorActionUse, StoreError> {
    let outcome = match raw.8.as_str() {
        "consumed" => ConnectorUseOutcome::Consumed,
        "completed" => ConnectorUseOutcome::Completed,
        "failed" => ConnectorUseOutcome::Failed,
        other => {
            return Err(StoreError::Corrupt(format!(
                "unknown connector use outcome '{other}'"
            )));
        }
    };
    Ok(ConnectorActionUse {
        use_id: raw.0,
        grant_id: raw.1,
        relationship_id: raw.2,
        peer_agent_id: raw.3,
        account_handle: raw.4,
        action_id: raw.5,
        worker_action_id: raw.6,
        planned_hash: raw.7,
        outcome,
        created_at_ms: i64_to_u64(raw.9)?,
        resolved_at_ms: raw.10.map(i64_to_u64).transpose()?,
        turn_message_id: raw.11,
    })
}

fn prune_terminal_connector_grants_conn(conn: &Connection, now: u64) -> Result<(), StoreError> {
    let cutoff = now.saturating_sub(CONNECTOR_GRANT_RETENTION_MS);
    conn.execute(
        "DELETE FROM connector_action_grants
         WHERE (revoked_at_ms IS NOT NULL AND revoked_at_ms <= ?1)
            OR (revoked_at_ms IS NULL AND expires_at_ms <= ?1)",
        params![u64_to_i64(cutoff)?],
    )?;
    conn.execute(
        "DELETE FROM connector_action_uses WHERE created_at_ms <= ?1",
        params![u64_to_i64(cutoff)?],
    )?;
    Ok(())
}

fn usable_active_grant_count_conn(
    conn: &Connection,
    now: u64,
    relationship_id: Option<&str>,
) -> Result<usize, StoreError> {
    let count: i64 = match relationship_id {
        Some(rel_id) => conn.query_row(
            "SELECT COUNT(*) FROM connector_action_grants g
             JOIN relationships r ON r.id = g.relationship_id
             WHERE g.relationship_id = ?1 AND r.state = 'active'
               AND g.revoked_at_ms IS NULL AND g.expires_at_ms > ?2
               AND g.uses_count < g.max_uses",
            params![rel_id, u64_to_i64(now)?],
            |row| row.get(0),
        )?,
        None => conn.query_row(
            "SELECT COUNT(*) FROM connector_action_grants g
             JOIN relationships r ON r.id = g.relationship_id
             WHERE r.state = 'active' AND g.revoked_at_ms IS NULL
               AND g.expires_at_ms > ?1 AND g.uses_count < g.max_uses",
            params![u64_to_i64(now)?],
            |row| row.get(0),
        )?,
    };
    Ok(usize::try_from(count).unwrap_or(usize::MAX))
}

impl Store {
    /// Create a validated connector grant, superseding any existing active grant
    /// for the same relationship+action atomically.
    pub fn create_connector_grant(
        &mut self,
        grant: &ConnectorActionGrant,
        expected_active_grant_id: Option<&str>,
        now: u64,
    ) -> Result<CreateConnectorGrantOutcome, StoreError> {
        self.create_connector_grant_inner(grant, expected_active_grant_id, now, None)
    }

    /// Audited create/supersede: when an active prior grant is superseded its
    /// `connector_grant_superseded` audit is appended inside the same immediate
    /// transaction; audit failure rolls back create + supersede. `connector_grant_created`
    /// is emitted later by `finalize_connector_grant_created_audited`.
    pub fn create_connector_grant_audited(
        &mut self,
        actor: &str,
        grant: &ConnectorActionGrant,
        expected_active_grant_id: Option<&str>,
        now: u64,
        audit_now: u64,
    ) -> Result<CreateConnectorGrantOutcome, StoreError> {
        self.create_connector_grant_inner(
            grant,
            expected_active_grant_id,
            now,
            Some((actor, audit_now)),
        )
    }

    fn create_connector_grant_inner(
        &mut self,
        grant: &ConnectorActionGrant,
        expected_active_grant_id: Option<&str>,
        now: u64,
        audit: Option<(&str, u64)>,
    ) -> Result<CreateConnectorGrantOutcome, StoreError> {
        if let Err(err) = grant.verify_integrity() {
            return Ok(CreateConnectorGrantOutcome::Invalid(err));
        }
        if grant.uses_count != 0 || grant.revoked_at_ms.is_some() || grant.revoke_reason.is_some() {
            return Err(StoreError::Corrupt(
                "connector grant create candidate has non-initial mutable fields".to_string(),
            ));
        }
        if let Err(err) =
            validate_connector_grant_expiry(grant.expires_at_ms, grant.created_at_ms, now)
        {
            return Ok(CreateConnectorGrantOutcome::Invalid(err));
        }
        if grant.action_id != peergent_core::CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ {
            return Ok(CreateConnectorGrantOutcome::Invalid(
                ConnectorValidationError::InvalidAction,
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune_terminal_connector_grants_conn(&tx, now)?;
        let Some(rel) = Self::get_relationship_conn(&tx, &grant.relationship_id)? else {
            tx.commit()?;
            return Ok(CreateConnectorGrantOutcome::RelationshipNotFound);
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.peer_agent_id != grant.peer_agent_id
            || !rel
                .relationship
                .has_capability(Capability::CalendarFreebusyRead)
        {
            tx.commit()?;
            return Ok(CreateConnectorGrantOutcome::RelationshipInactive);
        }
        let existing: Option<String> = tx
            .query_row(
                "SELECT grant_id FROM connector_action_grants
                 WHERE relationship_id = ?1 AND action_id = ?2 AND revoked_at_ms IS NULL
                 ORDER BY created_at_ms DESC, grant_id DESC LIMIT 1",
                params![grant.relationship_id, grant.action_id],
                |row| row.get(0),
            )
            .optional()?;
        if existing.as_deref() != expected_active_grant_id {
            // Dropping the uncommitted transaction rolls back prune/supersede.
            return Ok(CreateConnectorGrantOutcome::StaleActiveGrant);
        }
        let mut superseded = None;
        if let Some(existing_id) = existing {
            let changed = tx.execute(
                "UPDATE connector_action_grants
                 SET revoked_at_ms = ?1, revoke_reason = 'superseded'
                 WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, existing_id],
            )?;
            if changed == 1 {
                superseded = Some(existing_id);
            }
        }
        if usable_active_grant_count_conn(&tx, now, Some(&grant.relationship_id))?
            >= MAX_CONNECTOR_GRANTS_PER_RELATIONSHIP
        {
            // Roll back the supersede/prune update if the cap rejects creation.
            return Ok(CreateConnectorGrantOutcome::LimitPerRelationship);
        }
        if usable_active_grant_count_conn(&tx, now, None)? >= MAX_CONNECTOR_GRANTS_GLOBAL {
            return Ok(CreateConnectorGrantOutcome::LimitGlobal);
        }
        tx.execute(
            "INSERT INTO connector_action_grants
                (grant_id, relationship_id, peer_agent_id, account_handle, action_id,
                 max_window_ms, max_uses, uses_count, created_at_ms, expires_at_ms,
                 revoked_at_ms, revoke_reason, grant_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, NULL, NULL, ?10)",
            params![
                grant.grant_id,
                grant.relationship_id,
                grant.peer_agent_id,
                grant.account_handle,
                grant.action_id,
                u64_to_i64(grant.max_window_ms)?,
                i64::from(grant.max_uses),
                u64_to_i64(grant.created_at_ms)?,
                u64_to_i64(grant.expires_at_ms)?,
                grant.grant_hash,
            ],
        )?;
        if let Some(replaced) = superseded.as_deref()
            && let Some((actor, audit_now)) = audit
        {
            let detail = serde_json::json!({
                "grant_id": replaced,
                "rel_id": grant.relationship_id,
                "action_id": grant.action_id,
                "replaced_by": grant.grant_id,
            });
            Self::append_audit_conn(
                &tx,
                actor,
                "connector_grant_superseded",
                &detail.to_string(),
                audit_now,
            )?;
        }
        tx.commit()?;
        Ok(CreateConnectorGrantOutcome::Created {
            grant: grant.clone(),
            superseded,
        })
    }

    /// Finalize a created grant atomically: check the committed row is still
    /// active (`revoked_at_ms IS NULL`) and append `connector_grant_created`
    /// built from the queried DB row inside one immediate tx. Returns false with
    /// no audit when missing/revoked; audit failure rolls back only that tx.
    pub fn finalize_connector_grant_created_audited(
        &mut self,
        actor: &str,
        grant: &ConnectorActionGrant,
        _now: u64,
        audit_now: u64,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(row) = grant_row_conn(&tx, &grant.grant_id)? else {
            tx.commit()?;
            return Ok(false);
        };
        if row.revoked_at_ms.is_some() {
            tx.commit()?;
            return Ok(false);
        }
        let detail = serde_json::json!({
            "grant_id": row.grant_id,
            "rel_id": row.relationship_id,
            "peer_agent_id": row.peer_agent_id,
            "account_handle": row.account_handle,
            "action_id": row.action_id,
            "max_window_ms": row.max_window_ms,
            "max_uses": row.max_uses,
            "expires_at_ms": row.expires_at_ms,
            "grant_hash": row.grant_hash,
        });
        Self::append_audit_conn(
            &tx,
            actor,
            "connector_grant_created",
            &detail.to_string(),
            audit_now,
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn get_connector_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<ConnectorActionGrant>, StoreError> {
        grant_row_conn(&self.conn, grant_id)
    }

    pub fn list_connector_grants(
        &self,
        relationship_id: &str,
    ) -> Result<Vec<ConnectorActionGrant>, StoreError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM connector_action_grants
             WHERE relationship_id = ?1 ORDER BY created_at_ms DESC, grant_id DESC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mapped = stmt.query_map(params![relationship_id], map_raw_grant)?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(raw_grant_into(row?)?);
        }
        Ok(out)
    }

    /// All grants (terminal + old relationships included), deterministic order.
    pub fn list_all_connector_grants(&self) -> Result<Vec<ConnectorActionGrant>, StoreError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM connector_action_grants
             ORDER BY peer_agent_id ASC, created_at_ms ASC, grant_id ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let mapped = stmt.query_map([], map_raw_grant)?;
        let mut out = Vec::new();
        for row in mapped {
            out.push(raw_grant_into(row?)?);
        }
        Ok(out)
    }

    /// Current non-revoked grant for one relationship/action (may be expired or
    /// exhausted; callers evaluate status/integrity via policy).
    pub fn active_connector_grant(
        &self,
        relationship_id: &str,
        action_id: &str,
    ) -> Result<Option<ConnectorActionGrant>, StoreError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM connector_action_grants
             WHERE relationship_id = ?1 AND action_id = ?2 AND revoked_at_ms IS NULL
             ORDER BY created_at_ms DESC, grant_id DESC LIMIT 1"
        );
        let raw = self
            .conn
            .query_row(&sql, params![relationship_id, action_id], map_raw_grant)
            .optional()?;
        raw.map(raw_grant_into).transpose()
    }

    pub fn active_connector_grant_count(&self, now: u64) -> Result<usize, StoreError> {
        usable_active_grant_count_conn(&self.conn, now, None)
    }

    /// Idempotent human revoke. Returns the row and whether it transitioned now.
    pub fn revoke_connector_grant(
        &mut self,
        grant_id: &str,
        now: u64,
    ) -> Result<Option<(ConnectorActionGrant, bool)>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(grant) = grant_row_conn(&tx, grant_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        if grant.revoked_at_ms.is_some() {
            tx.commit()?;
            return Ok(Some((grant, false)));
        }
        let changed = tx.execute(
            "UPDATE connector_action_grants
             SET revoked_at_ms = ?1, revoke_reason = 'human_revoked'
             WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
            params![u64_to_i64(now)?, grant_id],
        )?;
        let updated = grant_row_conn(&tx, grant_id)?.ok_or_else(|| {
            StoreError::Corrupt("connector grant disappeared during revoke".to_string())
        })?;
        tx.commit()?;
        Ok(Some((updated, changed == 1)))
    }

    /// Revoke all non-revoked grants for an account handle; returns ids.
    pub fn revoke_connector_grants_for_account(
        &mut self,
        account_handle: &str,
        now: u64,
    ) -> Result<Vec<String>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT grant_id FROM connector_action_grants
                 WHERE account_handle = ?1 AND revoked_at_ms IS NULL
                 ORDER BY created_at_ms ASC, grant_id ASC",
            )?;
            let mapped = stmt.query_map(params![account_handle], |row| row.get(0))?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        for id in &ids {
            tx.execute(
                "UPDATE connector_action_grants
                 SET revoked_at_ms = ?1, revoke_reason = 'account_revoked'
                 WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, id],
            )?;
        }
        tx.commit()?;
        Ok(ids)
    }

    /// Atomically revoke every row with `revoked_at_ms IS NULL`, appending one
    /// `connector_grant_revoked` audit per row inside the same immediate tx.
    pub fn revoke_all_connector_grants_audited(
        &mut self,
        actor: &str,
        now: u64,
        audit_now: u64,
    ) -> Result<Vec<ConnectorActionGrant>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT grant_id FROM connector_action_grants
                 WHERE revoked_at_ms IS NULL
                 ORDER BY created_at_ms ASC, grant_id ASC",
            )?;
            let mapped = stmt.query_map([], |row| row.get(0))?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        let mut revoked = Vec::with_capacity(ids.len());
        for id in ids {
            let changed = tx.execute(
                "UPDATE connector_action_grants
                 SET revoked_at_ms = ?1, revoke_reason = 'human_revoked'
                 WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, id],
            )?;
            if changed != 1 {
                return Err(StoreError::Corrupt(
                    "connector grant disappeared during revoke".to_string(),
                ));
            }
            let grant = grant_row_conn(&tx, &id)?.ok_or_else(|| {
                StoreError::Corrupt("connector grant disappeared during revoke".to_string())
            })?;
            let detail = serde_json::json!({
                "grant_id": grant.grant_id,
                "rel_id": grant.relationship_id,
                "action_id": grant.action_id,
                "newly_revoked": true,
                "reason": "human_revoked",
            });
            Self::append_audit_conn(
                &tx,
                actor,
                "connector_grant_revoked",
                &detail.to_string(),
                audit_now,
            )?;
            revoked.push(grant);
        }
        tx.commit()?;
        Ok(revoked)
    }

    /// Atomically revoke all active grants for one account (`account_revoked`),
    /// appending per-grant audits inside the same immediate tx.
    pub fn revoke_connector_grants_for_account_audited(
        &mut self,
        actor: &str,
        account_handle: &str,
        now: u64,
        audit_now: u64,
    ) -> Result<Vec<ConnectorActionGrant>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT grant_id FROM connector_action_grants
                 WHERE account_handle = ?1 AND revoked_at_ms IS NULL
                 ORDER BY created_at_ms ASC, grant_id ASC",
            )?;
            let mapped = stmt.query_map(params![account_handle], |row| row.get(0))?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        let mut revoked = Vec::with_capacity(ids.len());
        for id in ids {
            let changed = tx.execute(
                "UPDATE connector_action_grants
                 SET revoked_at_ms = ?1, revoke_reason = 'account_revoked'
                 WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, id],
            )?;
            if changed != 1 {
                return Err(StoreError::Corrupt(
                    "connector grant disappeared during revoke".to_string(),
                ));
            }
            let grant = grant_row_conn(&tx, &id)?.ok_or_else(|| {
                StoreError::Corrupt("connector grant disappeared during revoke".to_string())
            })?;
            let detail = serde_json::json!({
                "grant_id": grant.grant_id,
                "rel_id": grant.relationship_id,
                "action_id": grant.action_id,
                "newly_revoked": true,
                "reason": "account_revoked",
            });
            Self::append_audit_conn(
                &tx,
                actor,
                "connector_grant_revoked",
                &detail.to_string(),
                audit_now,
            )?;
            revoked.push(grant);
        }
        tx.commit()?;
        Ok(revoked)
    }

    /// Audited single-grant revoke. Existing revoked rows still append the
    /// idempotent `newly_revoked:false, reason:null` audit inside the tx; missing
    /// grants return None with no audit. Audit failure rolls back any update.
    pub fn revoke_connector_grant_audited(
        &mut self,
        actor: &str,
        grant_id: &str,
        now: u64,
        audit_now: u64,
    ) -> Result<Option<(ConnectorActionGrant, bool)>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(existing) = grant_row_conn(&tx, grant_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        let (grant, newly) = if existing.revoked_at_ms.is_some() {
            (existing, false)
        } else {
            tx.execute(
                "UPDATE connector_action_grants
                 SET revoked_at_ms = ?1, revoke_reason = 'human_revoked'
                 WHERE grant_id = ?2 AND revoked_at_ms IS NULL",
                params![u64_to_i64(now)?, grant_id],
            )?;
            let updated = grant_row_conn(&tx, grant_id)?.ok_or_else(|| {
                StoreError::Corrupt("connector grant disappeared during revoke".to_string())
            })?;
            (updated, true)
        };
        let detail = serde_json::json!({
            "grant_id": grant.grant_id,
            "rel_id": grant.relationship_id,
            "action_id": grant.action_id,
            "newly_revoked": newly,
            "reason": if newly { Some("human_revoked") } else { None },
        });
        Self::append_audit_conn(
            &tx,
            actor,
            "connector_grant_revoked",
            &detail.to_string(),
            audit_now,
        )?;
        tx.commit()?;
        Ok(Some((grant, newly)))
    }

    pub fn prune_connector_grants(&mut self, now: u64) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        prune_terminal_connector_grants_conn(&tx, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically consume one grant use and insert the append-only use row.
    #[allow(clippy::too_many_arguments)]
    pub fn consume_connector_action_use(
        &mut self,
        grant_id: &str,
        relationship_id: &str,
        account_handle: &str,
        action_id: &str,
        turn_message_id: Option<&str>,
        worker_action_id: &str,
        planned_hash: &str,
        now: u64,
    ) -> Result<ConsumeConnectorUseOutcome, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(grant) = grant_row_conn(&tx, grant_id)? else {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantRequired,
            ));
        };
        if grant.verify_integrity().is_err() {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantIntegrityFailed,
            ));
        }
        let Some(rel) = Self::get_relationship_conn(&tx, relationship_id)? else {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::RelationshipInactive,
            ));
        };
        if rel.relationship.state != RelationshipState::Active
            || rel.relationship.peer_agent_id != grant.peer_agent_id
        {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::RelationshipInactive,
            ));
        }
        if !rel
            .relationship
            .has_capability(Capability::CalendarFreebusyRead)
        {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::CapabilityNotGranted,
            ));
        }
        if action_id != peergent_core::CONNECTOR_ACTION_CALENDAR_FREEBUSY_READ {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::ActionNotAllowed,
            ));
        }
        // Taint/turn checks happen inside the same immediate transaction before
        // any grant use increment or use-row insert (never burn a use on deny).
        if !crate::quick_reply_store::latest_inbound_flags_conn(&tx, relationship_id)?.is_empty() {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::FlaggedInbound,
            ));
        }
        if crate::quick_reply_store::latch_exists_conn(&tx, relationship_id)? {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::TaintedContext,
            ));
        }
        if !crate::quick_reply_store::turn_is_current_conn(&tx, relationship_id, turn_message_id)? {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::TurnChanged,
            ));
        }
        if grant.relationship_id != relationship_id
            || grant.account_handle != account_handle
            || grant.action_id != action_id
        {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantRequired,
            ));
        }
        if grant.revoked_at_ms.is_some() {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantRevoked,
            ));
        }
        if grant.is_expired(now) {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantExpired,
            ));
        }
        if grant.is_exhausted() {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantExhausted,
            ));
        }
        let changed = tx.execute(
            "UPDATE connector_action_grants
             SET uses_count = uses_count + 1
             WHERE grant_id = ?1 AND revoked_at_ms IS NULL
               AND expires_at_ms > ?2 AND uses_count < max_uses",
            params![grant_id, u64_to_i64(now)?],
        )?;
        if changed != 1 {
            tx.commit()?;
            return Ok(ConsumeConnectorUseOutcome::Denied(
                ConnectorDenyKind::GrantExhausted,
            ));
        }
        let use_id = format!("cus_{}", uuid::Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO connector_action_uses
                (use_id, grant_id, relationship_id, peer_agent_id, account_handle,
                 action_id, worker_action_id, planned_hash, outcome, created_at_ms,
                 resolved_at_ms, turn_message_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'consumed', ?9, NULL, ?10)",
            params![
                use_id,
                grant_id,
                relationship_id,
                grant.peer_agent_id,
                account_handle,
                action_id,
                worker_action_id,
                planned_hash,
                u64_to_i64(now)?,
                turn_message_id,
            ],
        )?;
        tx.commit()?;
        Ok(ConsumeConnectorUseOutcome::Consumed(ConnectorActionUse {
            use_id,
            grant_id: grant_id.to_string(),
            relationship_id: relationship_id.to_string(),
            peer_agent_id: grant.peer_agent_id,
            account_handle: account_handle.to_string(),
            action_id: action_id.to_string(),
            worker_action_id: worker_action_id.to_string(),
            planned_hash: planned_hash.to_string(),
            outcome: ConnectorUseOutcome::Consumed,
            created_at_ms: now,
            resolved_at_ms: None,
            turn_message_id: turn_message_id.map(str::to_string),
        }))
    }

    pub fn finish_connector_action_use(
        &mut self,
        use_id: &str,
        outcome: ConnectorUseOutcome,
        now: u64,
    ) -> Result<bool, StoreError> {
        if matches!(outcome, ConnectorUseOutcome::Consumed) {
            return Err(StoreError::Corrupt(
                "finish_connector_action_use requires completed or failed".to_string(),
            ));
        }
        let changed = self.conn.execute(
            "UPDATE connector_action_uses
             SET outcome = ?1, resolved_at_ms = ?2
             WHERE use_id = ?3 AND outcome = 'consumed'",
            params![outcome.as_str(), u64_to_i64(now)?, use_id],
        )?;
        Ok(changed == 1)
    }

    pub fn get_connector_action_use(
        &self,
        use_id: &str,
    ) -> Result<Option<ConnectorActionUse>, StoreError> {
        let sql = format!("SELECT {USE_COLUMNS} FROM connector_action_uses WHERE use_id = ?1");
        let raw = self
            .conn
            .query_row(&sql, params![use_id], map_raw_use)
            .optional()?;
        raw.map(raw_use_into).transpose()
    }
}
