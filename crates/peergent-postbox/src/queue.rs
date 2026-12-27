//! In-memory blind relay queue with quotas, tombstones, and lazy expiry.
//!
//! The queue stores only opaque [`PostboxRecord`] values. It never parses
//! ciphertext, holds no keys, and cannot link a record to a real identity.
//! All bounds are checked before insertion so a malicious client cannot turn
//! the reference relay into an unbounded memory sink.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::error::{PostboxErrorCode as Code, PostboxErrorCode};
use crate::protocol::{
    DepositResult, POSTBOX_CLOCK_SKEW_MS, POSTBOX_MAX_ACK_DEPOSIT_IDS, POSTBOX_MAX_FETCH_RECORDS,
    POSTBOX_MAX_FETCH_ROUTING_IDS, POSTBOX_MAX_TTL_MS, POSTBOX_PROTOCOL_VERSION, PostboxRecord,
    PostboxRequest, PostboxResponse, decode_ciphertext, decode_deposit_id, decode_routing_id,
    record_hash, validate_record_for_deposit, validate_request,
};

/// Reference relay configuration. Defaults are safe for local/private testing;
/// the M6 Concierge owns durable, authenticated, TLS/QUIC deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostboxServerConfig {
    /// Maximum stored records per routing-ID mailbox (default 16).
    pub max_records_per_mailbox: usize,
    /// Maximum sum of decoded ciphertext bytes per mailbox (default 512 KiB).
    pub max_bytes_per_mailbox: usize,
    /// Maximum stored records across all mailboxes (default 1024).
    pub max_total_records: usize,
    /// Maximum sum of decoded ciphertext bytes across all mailboxes (default 16 MiB).
    pub max_total_bytes: usize,
    /// Maximum number of distinct non-empty routing-ID mailboxes (default 1024).
    pub max_routing_ids: usize,
    /// Maximum retained tombstones (default 4096; bounded, earliest-expiring evicted).
    pub max_tombstones: usize,
    /// Maximum concurrent connections (default 64; excess connections are dropped).
    pub max_connections: usize,
    /// Per-connection frame IO timeout in milliseconds (default 10 s).
    pub io_timeout_ms: u64,
}

impl Default for PostboxServerConfig {
    fn default() -> Self {
        Self {
            max_records_per_mailbox: 16,
            max_bytes_per_mailbox: 512 * 1024,
            max_total_records: 1024,
            max_total_bytes: 16 * 1024 * 1024,
            max_routing_ids: 1024,
            max_tombstones: 4096,
            max_connections: 64,
            io_timeout_ms: 10_000,
        }
    }
}

/// Observable queue counters (after lazy purge).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostboxQueueStats {
    pub records: usize,
    pub bytes: usize,
    pub mailboxes: usize,
    pub tombstones: usize,
}

#[derive(Debug, Clone)]
struct StoredRecord {
    record: PostboxRecord,
    hash: [u8; 32],
    weight: usize,
}

#[derive(Debug, Clone)]
struct Tombstone {
    /// `Some(hash)` for a known record; `None` for a negative ack-before-deposit
    /// tombstone (which swallows any late deposit as a duplicate no-op).
    hash: Option<[u8; 32]>,
    expires_at_ms: u64,
}

struct QueueState {
    config: PostboxServerConfig,
    mailboxes: HashMap<String, Vec<StoredRecord>>,
    tombstones: HashMap<(String, String), Tombstone>,
    total_records: usize,
    total_bytes: usize,
}

impl QueueState {
    fn purge_expired(&mut self, now_ms: u64) {
        let mut removed_records = 0usize;
        let mut removed_bytes = 0usize;
        self.mailboxes.retain(|_, records| {
            records.retain(|stored| {
                if stored.record.expires_at_ms <= now_ms {
                    removed_records += 1;
                    removed_bytes += stored.weight;
                    false
                } else {
                    true
                }
            });
            !records.is_empty()
        });
        self.total_records = self.total_records.saturating_sub(removed_records);
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        self.tombstones
            .retain(|_, tombstone| tombstone.expires_at_ms > now_ms);
    }

    fn insert_tombstone(&mut self, key: (String, String), tombstone: Tombstone) {
        self.tombstones.insert(key, tombstone);
        while self.tombstones.len() > self.config.max_tombstones {
            let evict = self
                .tombstones
                .iter()
                .min_by(|a, b| (a.1.expires_at_ms, a.0).cmp(&(b.1.expires_at_ms, b.0)))
                .map(|(key, _)| key.clone());
            match evict {
                Some(key) => {
                    self.tombstones.remove(&key);
                }
                None => break,
            }
        }
    }
}

/// In-memory blind relay queue. Methods take `now_ms` so tests and the server
/// clock are fully deterministic.
pub struct PostboxQueue {
    state: Mutex<QueueState>,
}

impl PostboxQueue {
    pub fn new(config: PostboxServerConfig) -> Self {
        Self {
            state: Mutex::new(QueueState {
                config,
                mailboxes: HashMap::new(),
                tombstones: HashMap::new(),
                total_records: 0,
                total_bytes: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Deposit one opaque record. Idempotent on `(routing_id, deposit_id)`:
    /// identical payloads return `duplicate: true`; differing payloads return
    /// `Conflict`; negative tombstones from an ack-before-deposit swallow the
    /// late deposit as a duplicate no-op without storing it.
    pub fn deposit(
        &self,
        record: &PostboxRecord,
        now_ms: u64,
    ) -> Result<DepositResult, PostboxErrorCode> {
        validate_record_for_deposit(record, now_ms)?;
        let mut state = self.lock();
        state.purge_expired(now_ms);

        let key = (record.routing_id.clone(), record.deposit_id.clone());
        let hash = record_hash(record);
        if let Some(tombstone) = state.tombstones.get(&key) {
            return match tombstone.hash {
                Some(existing) if existing != hash => Err(Code::Conflict),
                _ => Ok(DepositResult { duplicate: true }),
            };
        }

        let weight = decode_ciphertext(&record.ciphertext)?.len();
        let existing_mailbox = state.mailboxes.get(&record.routing_id);
        if let Some(existing) = existing_mailbox.and_then(|records| {
            records
                .iter()
                .find(|stored| stored.record.deposit_id == record.deposit_id)
        }) {
            return if existing.hash == hash {
                Ok(DepositResult { duplicate: true })
            } else {
                Err(Code::Conflict)
            };
        }
        let mailbox_records = existing_mailbox.map_or(0, Vec::len);
        let mailbox_bytes: usize =
            existing_mailbox.map_or(0, |records| records.iter().map(|r| r.weight).sum());
        let new_mailbox = existing_mailbox.is_none();
        if mailbox_records + 1 > state.config.max_records_per_mailbox
            || mailbox_bytes.saturating_add(weight) > state.config.max_bytes_per_mailbox
            || state.total_records + 1 > state.config.max_total_records
            || state.total_bytes.saturating_add(weight) > state.config.max_total_bytes
            || (new_mailbox && state.mailboxes.len() + 1 > state.config.max_routing_ids)
        {
            return Err(Code::QuotaExceeded);
        }

        state
            .mailboxes
            .entry(record.routing_id.clone())
            .or_default()
            .push(StoredRecord {
                record: record.clone(),
                hash,
                weight,
            });
        state.total_records += 1;
        state.total_bytes += weight;
        Ok(DepositResult { duplicate: false })
    }

    /// Fetch non-expired records for the requested routing IDs (deduped,
    /// request order then insertion order, capped at 8 records). Does not
    /// delete records; unknown/empty IDs return no oracle.
    pub fn fetch(
        &self,
        routing_ids: &[String],
        now_ms: u64,
    ) -> Result<Vec<PostboxRecord>, PostboxErrorCode> {
        if routing_ids.len() > POSTBOX_MAX_FETCH_ROUTING_IDS {
            return Err(Code::TooManyRoutingIds);
        }
        for routing_id in routing_ids {
            decode_routing_id(routing_id).ok_or(Code::InvalidRequest)?;
        }
        let mut state = self.lock();
        state.purge_expired(now_ms);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        'outer: for routing_id in routing_ids {
            if !seen.insert(routing_id.as_str()) {
                continue;
            }
            if let Some(records) = state.mailboxes.get(routing_id) {
                for stored in records {
                    if out.len() >= POSTBOX_MAX_FETCH_RECORDS {
                        break 'outer;
                    }
                    out.push(stored.record.clone());
                }
            }
        }
        Ok(out)
    }

    /// Acknowledge (delete) records and retain bounded tombstones for every
    /// requested `(routing_id, deposit_id)`, including unknown late/duplicate
    /// IDs. Returns the number of records actually deleted.
    pub fn ack(
        &self,
        routing_id: &str,
        deposit_ids: &[String],
        now_ms: u64,
    ) -> Result<usize, PostboxErrorCode> {
        decode_routing_id(routing_id).ok_or(Code::InvalidRequest)?;
        if deposit_ids.len() > POSTBOX_MAX_ACK_DEPOSIT_IDS {
            return Err(Code::InvalidRequest);
        }
        for deposit_id in deposit_ids {
            decode_deposit_id(deposit_id).ok_or(Code::InvalidRequest)?;
        }
        let mut state = self.lock();
        state.purge_expired(now_ms);
        let mut deleted = 0usize;
        let mut seen = HashSet::new();
        for deposit_id in deposit_ids {
            if !seen.insert(deposit_id.as_str()) {
                continue;
            }
            let mut removed: Option<StoredRecord> = None;
            if let Some(records) = state.mailboxes.get_mut(routing_id)
                && let Some(pos) = records
                    .iter()
                    .position(|stored| stored.record.deposit_id == *deposit_id)
            {
                removed = Some(records.remove(pos));
            }
            let key = (routing_id.to_string(), deposit_id.clone());
            if let Some(stored) = removed {
                if state.mailboxes.get(routing_id).is_some_and(Vec::is_empty) {
                    state.mailboxes.remove(routing_id);
                }
                state.total_records = state.total_records.saturating_sub(1);
                state.total_bytes = state.total_bytes.saturating_sub(stored.weight);
                deleted += 1;
                state.insert_tombstone(
                    key,
                    Tombstone {
                        hash: Some(stored.hash),
                        expires_at_ms: stored.record.expires_at_ms,
                    },
                );
            } else if !state.tombstones.contains_key(&key) {
                state.insert_tombstone(
                    key,
                    Tombstone {
                        hash: None,
                        expires_at_ms: now_ms
                            .saturating_add(POSTBOX_MAX_TTL_MS)
                            .saturating_add(POSTBOX_CLOCK_SKEW_MS),
                    },
                );
            }
        }
        Ok(deleted)
    }

    /// Validate a request and produce the matching response with version 1.
    /// Never panics; all errors map to typed `Error { code }` responses.
    pub fn handle_request(&self, request: &PostboxRequest, now_ms: u64) -> PostboxResponse {
        if let Err(code) = validate_request(request) {
            return PostboxResponse::Error {
                v: POSTBOX_PROTOCOL_VERSION,
                code,
            };
        }
        match request {
            PostboxRequest::Deposit { record, .. } => match self.deposit(record, now_ms) {
                Ok(result) => PostboxResponse::Deposited {
                    v: POSTBOX_PROTOCOL_VERSION,
                    duplicate: result.duplicate,
                },
                Err(code) => PostboxResponse::Error {
                    v: POSTBOX_PROTOCOL_VERSION,
                    code,
                },
            },
            PostboxRequest::Fetch { routing_ids, .. } => match self.fetch(routing_ids, now_ms) {
                Ok(records) => PostboxResponse::Fetched {
                    v: POSTBOX_PROTOCOL_VERSION,
                    records,
                },
                Err(code) => PostboxResponse::Error {
                    v: POSTBOX_PROTOCOL_VERSION,
                    code,
                },
            },
            PostboxRequest::Ack {
                routing_id,
                deposit_ids,
                ..
            } => match self.ack(routing_id, deposit_ids, now_ms) {
                Ok(deleted) => PostboxResponse::Acked {
                    v: POSTBOX_PROTOCOL_VERSION,
                    deleted,
                },
                Err(code) => PostboxResponse::Error {
                    v: POSTBOX_PROTOCOL_VERSION,
                    code,
                },
            },
        }
    }

    /// Queue counters. Does not purge lazily; callers inspect after an op.
    pub fn stats(&self) -> PostboxQueueStats {
        let state = self.lock();
        PostboxQueueStats {
            records: state.total_records,
            bytes: state.total_bytes,
            mailboxes: state.mailboxes.len(),
            tombstones: state.tombstones.len(),
        }
    }
}
