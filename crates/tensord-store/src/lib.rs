#![forbid(unsafe_code)]
//! SQLite persistence for tensord.
//!
//! One connection guarded by the caller (the daemon wraps `Store` in a mutex).
//! WAL mode, foreign keys, and a five second busy timeout are enabled on open.
//! All multi-step mutations use explicit transactions.

use std::{path::Path, str::FromStr, time::Duration};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tensord_core::{
    Approval, ApprovalStatus, CoreError, MessageEnvelope, Relationship, RelationshipState, Rule,
    TrustPreset,
};
use thiserror::Error;

const SCHEMA_VERSION: i64 = 1;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Errors produced by tensord-store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("corrupt data: {0}")]
    Corrupt(String),
    #[error("audit chain error: {0}")]
    AuditChain(String),
}

/// Identity row persisted locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredIdentity {
    pub agent_id: String,
    pub display_name: String,
    pub ed25519_pub: String,
    pub x25519_pub: String,
    pub created_at_ms: u64,
}

/// A relationship plus the pinned public keys and dial address of the peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRelationship {
    pub relationship: Relationship,
    pub peer_ed25519_pub: String,
    pub peer_x25519_pub: String,
    pub peer_listen_addr: Option<String>,
}

/// A stored invite record. `secret_hash` is the SHA-256 hex of the bearer secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredInvite {
    pub id: String,
    pub secret_hash: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub consumed_at_ms: Option<u64>,
}

/// Direction of a stored message relative to the local agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageDirection {
    Inbound,
    Outbound,
}

impl MessageDirection {
    fn as_str(self) -> &'static str {
        match self {
            MessageDirection::Inbound => "inbound",
            MessageDirection::Outbound => "outbound",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        match value {
            "inbound" => Ok(MessageDirection::Inbound),
            "outbound" => Ok(MessageDirection::Outbound),
            other => Err(StoreError::Corrupt(format!(
                "unknown message direction '{other}'"
            ))),
        }
    }
}

/// A stored, verified envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub relationship_id: String,
    pub direction: MessageDirection,
    pub envelope: MessageEnvelope,
    pub created_at_ms: u64,
}

/// One entry in the append-only, hash-chained audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: i64,
    pub ts_ms: u64,
    pub actor: String,
    pub event: String,
    pub detail_json: String,
    pub prev_hash: String,
    pub hash: String,
}

fn approval_status_str(status: ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Sending => "sending",
        ApprovalStatus::Approved => "approved",
        ApprovalStatus::Denied => "denied",
    }
}

const SCHEMA: &str = r#"
CREATE TABLE identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    agent_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    ed25519_pub TEXT NOT NULL,
    x25519_pub TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE relationships (
    id TEXT PRIMARY KEY,
    peer_agent_id TEXT NOT NULL,
    peer_display_name TEXT NOT NULL,
    peer_ed25519_pub TEXT NOT NULL,
    peer_x25519_pub TEXT NOT NULL,
    peer_listen_addr TEXT,
    preset TEXT NOT NULL,
    state TEXT NOT NULL,
    space_only INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    started_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_relationships_peer ON relationships(peer_agent_id);

CREATE TABLE invites (
    id TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    consumed_at_ms INTEGER
);

CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    envelope_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_messages_rel ON messages(relationship_id, created_at_ms);

CREATE TABLE rules (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    rule_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_rules_rel ON rules(relationship_id, created_at_ms);

CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    status TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    resolved_at_ms INTEGER,
    payload_json TEXT NOT NULL
);
CREATE INDEX idx_approvals_status ON approvals(status, created_at_ms);

CREATE TABLE audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);
"#;

/// SQLite-backed state store.
pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open (or create) a store at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        let store = Self { conn };
        store.configure(true)?;
        store.migrate()?;
        Ok(store)
    }

    /// Open an ephemeral in-memory store (used by tests and `doctor`).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.configure(false)?;
        store.migrate()?;
        Ok(store)
    }

    fn configure(&self, file_backed: bool) -> Result<(), StoreError> {
        self.conn.busy_timeout(Duration::from_secs(5))?;
        self.conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if file_backed {
            self.conn
                .execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        }
        Ok(())
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        match version {
            0 => {
                self.conn.execute_batch(SCHEMA)?;
                self.conn
                    .pragma_update(None, "user_version", SCHEMA_VERSION)?;
                Ok(())
            }
            SCHEMA_VERSION => Ok(()),
            other => Err(StoreError::Corrupt(format!(
                "unsupported schema version {other}"
            ))),
        }
    }

    // ----- identity -----

    /// Insert or replace the single local identity row.
    pub fn set_identity(&mut self, identity: &StoredIdentity) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO identity (id, agent_id, display_name, ed25519_pub, x25519_pub, created_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                agent_id = excluded.agent_id,
                display_name = excluded.display_name,
                ed25519_pub = excluded.ed25519_pub,
                x25519_pub = excluded.x25519_pub,
                created_at_ms = excluded.created_at_ms",
            params![
                identity.agent_id,
                identity.display_name,
                identity.ed25519_pub,
                identity.x25519_pub,
                u64_to_i64(identity.created_at_ms)?,
            ],
        )?;
        Ok(())
    }

    /// Fetch the local identity, if initialized.
    pub fn get_identity(&self) -> Result<Option<StoredIdentity>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT agent_id, display_name, ed25519_pub, x25519_pub, created_at_ms FROM identity WHERE id = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((agent_id, display_name, ed25519_pub, x25519_pub, created_at_ms)) => {
                Ok(Some(StoredIdentity {
                    agent_id,
                    display_name,
                    ed25519_pub,
                    x25519_pub,
                    created_at_ms: i64_to_u64(created_at_ms)?,
                }))
            }
        }
    }

    // ----- relationships -----

    /// Insert or update a relationship and its pinned peer data.
    pub fn upsert_relationship(&mut self, stored: &StoredRelationship) -> Result<(), StoreError> {
        let rel = &stored.relationship;
        self.conn.execute(
            "INSERT INTO relationships (
                id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub,
                peer_listen_addr, preset, state, space_only, generation, revision,
                started_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                peer_agent_id = excluded.peer_agent_id,
                peer_display_name = excluded.peer_display_name,
                peer_ed25519_pub = excluded.peer_ed25519_pub,
                peer_x25519_pub = excluded.peer_x25519_pub,
                peer_listen_addr = excluded.peer_listen_addr,
                preset = excluded.preset,
                state = excluded.state,
                space_only = excluded.space_only,
                generation = excluded.generation,
                revision = excluded.revision,
                started_at_ms = excluded.started_at_ms,
                created_at_ms = excluded.created_at_ms,
                updated_at_ms = excluded.updated_at_ms",
            params![
                rel.id,
                rel.peer_agent_id,
                rel.peer_display_name,
                stored.peer_ed25519_pub,
                stored.peer_x25519_pub,
                stored.peer_listen_addr,
                rel.preset.as_str(),
                rel.state.as_str(),
                i64::from(rel.space_only),
                u64_to_i64(rel.generation)?,
                u64_to_i64(rel.revision)?,
                u64_to_i64(rel.started_at_ms)?,
                u64_to_i64(rel.created_at_ms)?,
                u64_to_i64(rel.updated_at_ms)?,
            ],
        )?;
        Ok(())
    }

    fn map_relationship_row(row: &rusqlite::Row<'_>) -> Result<RelationshipRow, rusqlite::Error> {
        Ok(RelationshipRow {
            id: row.get(0)?,
            peer_agent_id: row.get(1)?,
            peer_display_name: row.get(2)?,
            peer_ed25519_pub: row.get(3)?,
            peer_x25519_pub: row.get(4)?,
            peer_listen_addr: row.get(5)?,
            preset: row.get(6)?,
            state: row.get(7)?,
            space_only: row.get::<_, i64>(8)?,
            generation: row.get::<_, i64>(9)?,
            revision: row.get::<_, i64>(10)?,
            started_at_ms: row.get::<_, i64>(11)?,
            created_at_ms: row.get::<_, i64>(12)?,
            updated_at_ms: row.get::<_, i64>(13)?,
        })
    }

    const RELATIONSHIP_COLUMNS: &'static str = "id, peer_agent_id, peer_display_name, peer_ed25519_pub, peer_x25519_pub, peer_listen_addr, preset, state, space_only, generation, revision, started_at_ms, created_at_ms, updated_at_ms";

    /// Get a relationship by its id.
    pub fn get_relationship(&self, id: &str) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE id = ?1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    /// Get the most recently updated relationship for a peer agent id.
    pub fn get_relationship_by_agent(
        &self,
        peer_agent_id: &str,
    ) -> Result<Option<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships WHERE peer_agent_id = ?1 ORDER BY updated_at_ms DESC, rowid DESC LIMIT 1",
            Self::RELATIONSHIP_COLUMNS
        );
        let row = self
            .conn
            .query_row(&sql, params![peer_agent_id], Self::map_relationship_row)
            .optional()?;
        row.map(RelationshipRow::into_stored).transpose()
    }

    /// List all relationships ordered by creation time.
    pub fn list_relationships(&self) -> Result<Vec<StoredRelationship>, StoreError> {
        let sql = format!(
            "SELECT {} FROM relationships ORDER BY created_at_ms ASC, id ASC",
            Self::RELATIONSHIP_COLUMNS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], Self::map_relationship_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_stored()?);
        }
        Ok(out)
    }

    // ----- invites -----

    /// Persist a new invite record. Fails if the invite id already exists.
    pub fn create_invite_record(
        &mut self,
        id: &str,
        secret_hash: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO invites (id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![
                id,
                secret_hash,
                u64_to_i64(created_at_ms)?,
                u64_to_i64(expires_at_ms)?,
            ],
        )?;
        Ok(())
    }

    /// Fetch an invite record by id.
    pub fn get_invite(&self, id: &str) -> Result<Option<StoredInvite>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms FROM invites WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((id, secret_hash, created_at_ms, expires_at_ms, consumed_at_ms)) => {
                Ok(Some(StoredInvite {
                    id,
                    secret_hash,
                    created_at_ms: i64_to_u64(created_at_ms)?,
                    expires_at_ms: i64_to_u64(expires_at_ms)?,
                    consumed_at_ms: consumed_at_ms.map(i64_to_u64).transpose()?,
                }))
            }
        }
    }

    /// Atomically consume an invite if it matches the secret hash and is unexpired.
    ///
    /// Returns `true` only for the single caller that wins the conditional update.
    pub fn consume_invite(
        &mut self,
        id: &str,
        secret_hash: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let changed = self.conn.execute(
            "UPDATE invites SET consumed_at_ms = ?1
             WHERE id = ?2 AND secret_hash = ?3 AND consumed_at_ms IS NULL AND expires_at_ms > ?1",
            params![u64_to_i64(now_ms)?, id, secret_hash],
        )?;
        Ok(changed == 1)
    }

    // ----- messages -----

    /// Insert a verified envelope. Returns `false` for a duplicate message id.
    pub fn insert_message(
        &mut self,
        relationship_id: &str,
        direction: MessageDirection,
        envelope: &MessageEnvelope,
        created_at_ms: u64,
    ) -> Result<bool, StoreError> {
        let envelope_json = serde_json::to_string(envelope)?;
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO messages (id, relationship_id, direction, envelope_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                envelope.id,
                relationship_id,
                direction.as_str(),
                envelope_json,
                u64_to_i64(created_at_ms)?,
            ],
        )?;
        Ok(changed == 1)
    }

    fn map_message_row(
        row: &rusqlite::Row<'_>,
    ) -> Result<(String, String, String, i64), rusqlite::Error> {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    }

    fn message_from_raw(
        relationship_id: String,
        direction: String,
        envelope_json: String,
        created_at_ms: i64,
    ) -> Result<StoredMessage, StoreError> {
        let direction = MessageDirection::parse(&direction)?;
        let envelope: MessageEnvelope = serde_json::from_str(&envelope_json)
            .map_err(|e| StoreError::Corrupt(format!("stored envelope is invalid JSON: {e}")))?;
        Ok(StoredMessage {
            relationship_id,
            direction,
            envelope,
            created_at_ms: i64_to_u64(created_at_ms)?,
        })
    }

    /// Fetch a stored message by envelope id.
    pub fn get_message(&self, id: &str) -> Result<Option<StoredMessage>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT relationship_id, direction, envelope_json, created_at_ms FROM messages WHERE id = ?1",
                params![id],
                Self::map_message_row,
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((rel, dir, json, created)) => {
                Ok(Some(Self::message_from_raw(rel, dir, json, created)?))
            }
        }
    }

    /// List messages for a relationship in chronological order.
    pub fn list_messages(&self, relationship_id: &str) -> Result<Vec<StoredMessage>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT relationship_id, direction, envelope_json, created_at_ms
             FROM messages WHERE relationship_id = ?1 ORDER BY created_at_ms ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![relationship_id], Self::map_message_row)?;
        let mut out = Vec::new();
        for row in rows {
            let (rel, dir, json, created) = row?;
            out.push(Self::message_from_raw(rel, dir, json, created)?);
        }
        Ok(out)
    }

    // ----- rules -----

    /// Insert or replace a rule.
    pub fn upsert_rule(&mut self, rule: &Rule) -> Result<(), StoreError> {
        let rule_json = serde_json::to_string(rule)?;
        self.conn.execute(
            "INSERT INTO rules (id, relationship_id, rule_json, created_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                relationship_id = excluded.relationship_id,
                rule_json = excluded.rule_json,
                created_at_ms = excluded.created_at_ms",
            params![
                rule.id,
                rule.relationship_id,
                rule_json,
                u64_to_i64(rule.created_at_ms)?,
            ],
        )?;
        Ok(())
    }

    /// List rules for a relationship.
    pub fn list_rules(&self, relationship_id: &str) -> Result<Vec<Rule>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT rule_json FROM rules WHERE relationship_id = ?1 ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![relationship_id], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row?;
            let rule: Rule = serde_json::from_str(&json)
                .map_err(|e| StoreError::Corrupt(format!("stored rule is invalid JSON: {e}")))?;
            out.push(rule);
        }
        Ok(out)
    }

    /// Delete a rule by id. Returns true when a row was removed.
    pub fn delete_rule(&mut self, rule_id: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .execute("DELETE FROM rules WHERE id = ?1", params![rule_id])?;
        Ok(changed == 1)
    }

    // ----- approvals -----

    /// Persist a pending approval.
    pub fn create_approval(&mut self, approval: &Approval) -> Result<(), StoreError> {
        let payload_json = serde_json::to_string(approval)?;
        self.conn.execute(
            "INSERT INTO approvals (id, relationship_id, status, created_at_ms, resolved_at_ms, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                approval.id,
                approval.relationship_id,
                approval_status_str(approval.status),
                u64_to_i64(approval.created_at_ms)?,
                approval.resolved_at_ms.map(u64_to_i64).transpose()?,
                payload_json,
            ],
        )?;
        Ok(())
    }

    /// Fetch an approval by id.
    pub fn get_approval(&self, id: &str) -> Result<Option<Approval>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1",
                params![id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(&json).map_err(|e| {
                StoreError::Corrupt(format!("stored approval is invalid JSON: {e}"))
            })?)),
        }
    }

    /// List approvals, optionally filtered by status.
    pub fn list_approvals(
        &self,
        status: Option<ApprovalStatus>,
    ) -> Result<Vec<Approval>, StoreError> {
        let mut out = Vec::new();
        let mut push_row = |json: String| -> Result<(), StoreError> {
            let approval: Approval = serde_json::from_str(&json).map_err(|e| {
                StoreError::Corrupt(format!("stored approval is invalid JSON: {e}"))
            })?;
            out.push(approval);
            Ok(())
        };
        match status {
            Some(status) => {
                let mut stmt = self.conn.prepare(
                    "SELECT payload_json FROM approvals WHERE status = ?1 ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![approval_status_str(status)], |row| {
                    row.get::<_, String>(0)
                })?;
                for row in rows {
                    push_row(row?)?;
                }
            }
            None => {
                let mut stmt = self.conn.prepare(
                    "SELECT payload_json FROM approvals ORDER BY created_at_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                for row in rows {
                    push_row(row?)?;
                }
            }
        }
        Ok(out)
    }

    fn parse_approval_json(payload: &str) -> Result<Approval, StoreError> {
        serde_json::from_str(payload)
            .map_err(|e| StoreError::Corrupt(format!("stored approval is invalid JSON: {e}")))
    }

    /// Atomically claim a pending approval for resolution (`pending -> sending`).
    ///
    /// Exactly one concurrent caller can win this compare-and-swap. The claim is
    /// released back to `pending` on delivery failure and recovered to `pending`
    /// on daemon restart, so a crash never strands an approval in `sending`.
    pub fn claim_approval(&mut self, id: &str, _now_ms: u64) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'pending'",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = ApprovalStatus::Sending;
        approval.resolved_at_ms = None;
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = 'sending', resolved_at_ms = NULL, payload_json = ?1
             WHERE id = ?2 AND status = 'pending'",
            params![new_payload, id],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Finish a claimed approval (`sending -> approved|denied`) exactly once.
    pub fn finish_approval(
        &mut self,
        id: &str,
        status: ApprovalStatus,
        reason: Option<&str>,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if !matches!(status, ApprovalStatus::Approved | ApprovalStatus::Denied) {
            return Err(StoreError::Corrupt(
                "finish_approval requires approved or denied".to_string(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'sending'",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = status;
        approval.reason = reason.map(str::to_string);
        approval.resolved_at_ms = Some(now_ms);
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = ?1, resolved_at_ms = ?2, payload_json = ?3
             WHERE id = ?4 AND status = 'sending'",
            params![
                approval_status_str(status),
                u64_to_i64(now_ms)?,
                new_payload,
                id
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Release a claimed approval back to `pending` (`sending -> pending`).
    pub fn release_approval(&mut self, id: &str) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM approvals WHERE id = ?1 AND status = 'sending'",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(payload) = payload else {
            tx.commit()?;
            return Ok(false);
        };
        let mut approval = Self::parse_approval_json(&payload)?;
        approval.status = ApprovalStatus::Pending;
        approval.resolved_at_ms = None;
        let new_payload = serde_json::to_string(&approval)?;
        let changed = tx.execute(
            "UPDATE approvals SET status = 'pending', resolved_at_ms = NULL, payload_json = ?1
             WHERE id = ?2 AND status = 'sending'",
            params![new_payload, id],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Reset every in-flight (`sending`) approval back to `pending`.
    ///
    /// Called when the daemon opens the store so a crash or kill during delivery
    /// never strands an approval. Returns the number of recovered approvals.
    pub fn recover_in_flight_approvals(&mut self) -> Result<u64, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, payload_json FROM approvals WHERE status = 'sending' ORDER BY id ASC",
            )?;
            let mapped = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in mapped {
                out.push(row?);
            }
            out
        };
        let mut recovered = 0u64;
        for (id, payload) in rows {
            let mut approval = Self::parse_approval_json(&payload)?;
            approval.status = ApprovalStatus::Pending;
            approval.resolved_at_ms = None;
            let new_payload = serde_json::to_string(&approval)?;
            recovered += u64::from(
                tx.execute(
                    "UPDATE approvals SET status = 'pending', resolved_at_ms = NULL, payload_json = ?1
                     WHERE id = ?2 AND status = 'sending'",
                    params![new_payload, id],
                )? == 1,
            );
        }
        tx.commit()?;
        Ok(recovered)
    }

    // ----- audit log -----

    fn audit_hash(prev_hash: &str, entry: &AuditEntry) -> String {
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.ts_ms.to_string().as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.actor.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.event.as_bytes());
        hasher.update(b"\n");
        hasher.update(entry.detail_json.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Append an audit event in an immediate transaction, chaining its hash.
    pub fn append_audit(
        &mut self,
        actor: &str,
        event: &str,
        detail_json: &str,
        now_ms: u64,
    ) -> Result<AuditEntry, StoreError> {
        let _: Value = serde_json::from_str(detail_json).map_err(|e| {
            StoreError::Corrupt(format!("audit detail_json must be valid JSON: {e}"))
        })?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev_hash: Option<String> = tx
            .query_row(
                "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let prev_hash = prev_hash.unwrap_or_else(|| GENESIS_HASH.to_string());
        let mut entry = AuditEntry {
            seq: 0,
            ts_ms: now_ms,
            actor: actor.to_string(),
            event: event.to_string(),
            detail_json: detail_json.to_string(),
            prev_hash: prev_hash.clone(),
            hash: String::new(),
        };
        entry.hash = Self::audit_hash(&prev_hash, &entry);
        tx.execute(
            "INSERT INTO audit_log (ts_ms, actor, event, detail_json, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                u64_to_i64(now_ms)?,
                actor,
                event,
                detail_json,
                prev_hash,
                entry.hash,
            ],
        )?;
        entry.seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(entry)
    }

    fn map_audit_row(row: &rusqlite::Row<'_>) -> Result<AuditRow, rusqlite::Error> {
        Ok(AuditRow {
            seq: row.get(0)?,
            ts_ms: row.get::<_, i64>(1)?,
            actor: row.get(2)?,
            event: row.get(3)?,
            detail_json: row.get(4)?,
            prev_hash: row.get(5)?,
            hash: row.get(6)?,
        })
    }

    /// List all audit entries in sequence order.
    pub fn list_audit(&self) -> Result<Vec<AuditEntry>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, ts_ms, actor, event, detail_json, prev_hash, hash FROM audit_log ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], Self::map_audit_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.into_entry()?);
        }
        Ok(out)
    }

    /// Recompute and verify the entire audit hash chain. Returns the entry count.
    pub fn verify_audit_chain(&self) -> Result<u64, StoreError> {
        let entries = self.list_audit()?;
        let mut prev = GENESIS_HASH.to_string();
        let mut count = 0u64;
        for entry in &entries {
            if entry.prev_hash != prev {
                return Err(StoreError::AuditChain(format!(
                    "prev_hash mismatch at seq {}",
                    entry.seq
                )));
            }
            let expected = Self::audit_hash(&prev, entry);
            if expected != entry.hash {
                return Err(StoreError::AuditChain(format!(
                    "hash mismatch at seq {}",
                    entry.seq
                )));
            }
            prev = entry.hash.clone();
            count += 1;
        }
        Ok(count)
    }
}

struct RelationshipRow {
    id: String,
    peer_agent_id: String,
    peer_display_name: String,
    peer_ed25519_pub: String,
    peer_x25519_pub: String,
    peer_listen_addr: Option<String>,
    preset: String,
    state: String,
    space_only: i64,
    generation: i64,
    revision: i64,
    started_at_ms: i64,
    created_at_ms: i64,
    updated_at_ms: i64,
}

impl RelationshipRow {
    fn into_stored(self) -> Result<StoredRelationship, StoreError> {
        let preset = TrustPreset::from_str(&self.preset)?;
        let state = RelationshipState::from_str(&self.state)?;
        Ok(StoredRelationship {
            relationship: Relationship {
                id: self.id,
                peer_agent_id: self.peer_agent_id,
                peer_display_name: self.peer_display_name,
                preset,
                state,
                space_only: self.space_only != 0,
                generation: i64_to_u64(self.generation)?,
                revision: i64_to_u64(self.revision)?,
                started_at_ms: i64_to_u64(self.started_at_ms)?,
                created_at_ms: i64_to_u64(self.created_at_ms)?,
                updated_at_ms: i64_to_u64(self.updated_at_ms)?,
            },
            peer_ed25519_pub: self.peer_ed25519_pub,
            peer_x25519_pub: self.peer_x25519_pub,
            peer_listen_addr: self.peer_listen_addr,
        })
    }
}

struct AuditRow {
    seq: i64,
    ts_ms: i64,
    actor: String,
    event: String,
    detail_json: String,
    prev_hash: String,
    hash: String,
}

impl AuditRow {
    fn into_entry(self) -> Result<AuditEntry, StoreError> {
        Ok(AuditEntry {
            seq: self.seq,
            ts_ms: i64_to_u64(self.ts_ms)?,
            actor: self.actor,
            event: self.event,
            detail_json: self.detail_json,
            prev_hash: self.prev_hash,
            hash: self.hash,
        })
    }
}

fn u64_to_i64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::Corrupt(format!("integer overflow storing {value}")))
}

fn i64_to_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::Corrupt(format!("negative integer {value}")))
}
