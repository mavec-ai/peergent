# Peergent M2 Task 6 — Postbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver signed message envelopes to offline peers through a blind store-and-forward Postbox relay, with end-to-end sealing, durable sender outbox, idempotent delivery/dedupe, bounded expiry/quotas, revocation/generation pinning, daemon/CLI/status integration, and full tests/docs.

**Architecture:** New `peergent-postbox` crate (protocol, sealing wrapper, TCP client trait/client, in-memory blind relay queue/server) + `peergent-crypto::postbox` primitives (static-DH rotating routing IDs, per-message ephemeral X25519 seal/open, XChaCha20Poly1305). Daemon adds SQLite schema v5 durable outbox with atomic commit/rollback/approval transactions, direct-first delivery with explicit `Queued` outcomes, serialized CAS drain/withdraw, and recipient poll/decrypt/verify/ingest/ack sharing the existing inbound verification/auto-draft path. CLI/MCP expose config/status/poll without new MCP tools.

**Tech Stack:** Rust 1.96 (edition 2024), workspace lints + `#![forbid(unsafe_code)]`, tokio TCP, serde/serde_json strict structs, base64url, x25519-dalek, chacha20poly1305, rusqlite migrations, clap, existing daemon/store/crypto crates.

**Spec:** `docs/superpowers/specs/2026-12-28-peergent-m2-postbox-design.md` (including binding §9 design-review resolutions).

## Global Constraints

- Apache-2.0; `#![forbid(unsafe_code)]`; every crate passes `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` debug + release, release build.
- No existing wire protocol v2/pairing/envelope v1 changes; no new MCP tools (six-tool cap); no iroh relay changes.
- No relay keys/plaintext/agent IDs/relationship IDs/message parts/titles; relay stores opaque record fields only; audit details never contain plaintext, ciphertext, routing IDs, deposit IDs, or keys.
- Postbox never bypasses precheck/reviewer/hold/Direct guards/inbound flags/auto-draft suppression/revocation/generation pinning; `Queued` ≠ recipient-received; idempotent deposit/ack + local message-id dedupe + terminal rejection ack = effective exactly-once.
- Exact constants from spec §4.1/§9 (TTL 72 h, epoch 24 h, skew 5 min, plaintext 64 KiB, ciphertext 65,552 B, request 128 KiB, response 1 MiB, fetch IDs/records 8, ack IDs 64, window past 4/future 1 ≤6 IDs, outbox quota 32/rel & 256 total, retry base 5 s max 1 h, relay defaults 16 records/512 KiB mailbox, 1024/16 MiB global, 1024 routing IDs, 4096 tombstones).
- Store schema v5 migration from v0–v4; all existing tests remain green except explicit `Queued` outcome/status field updates documented in CHANGELOG.
- Update docs + tests counts everywhere; independent review + focused re-reviews until clean; commit/push/CI green; no new tag before milestone gate.

## Review Focus

- **AEAD-valid but forged envelope:** an attacker with recipient public key/context constructs a decryptable record carrying an unsigned/wrong-signature envelope; recipient must reject via pinned Ed25519 signature, audit `postbox_rejected`+`inbound_rejected`, ack, store nothing, auto-draft nothing.
- **Routing window/clock boundaries:** tiny logical `now` (0/1_000), epoch/TTL/skew boundaries, and skewed relay/daemon clocks must never underflow, panic, drop a valid window ID, or accept expired records; per-request ID count ≤8.
- **Tombstones and races:** ack-before-deposit/duplicate ack/withdraw of an in-flight deposit must not allow late enqueue; concurrent drain vs revoke must leave no orphaned record and never deliver to a revoked relationship; paused relationships are suspended not cancelled.
- **Atomic commit/rollback across crash/failure:** queued approval resolves once with one outbound message/outbox row; permanent relay rejection rolls back cleanly (including approval back to pending) and no failure audit accompanies successful queued fallback.
- **Response/relay DoS and client trusting relay:** oversize/malformed/mismatched frames, >8 records, bad base64/lengths, duplicate deposit IDs, unauthenticated fetch/ack, quota exhaustion, and hanging relay must be bounded and fail fast without blocking inbound accept or auto-draft.

---

### Task 1: Crypto primitives (`peergent-crypto::postbox`)

**Files:**
- Create: `crates/peergent-crypto/src/postbox.rs`
- Modify: `crates/peergent-crypto/src/lib.rs`, `crates/peergent-crypto/src/error.rs` if needed for low-order key error text
- Test: unit tests in `crates/peergent-crypto/src/postbox.rs` (or `crates/peergent-crypto/tests/postbox_crypto.rs`)

**Interfaces:**
- Consumes: `Identity` X25519 getters, existing `chacha20poly1305::XChaCha20Poly1305`, `x25519_dalek`, `sha2`, `base64url`.
- Produces:
  - `pub struct PostboxKeyContext<'a> { pub sender_agent_id: &'a str, pub recipient_agent_id: &'a str, pub relationship_id: &'a str, pub generation: u64 }`
  - `pub fn postbox_routing_secret(local_x25519_secret: &[u8;32], peer_x25519_pub: &[u8;32]) -> Result<Zeroizing<[u8;32]>, CryptoError>`
  - `pub fn postbox_routing_id(routing_secret: &[u8;32], relationship_id: &str, generation: u64, epoch: u64) -> String`
  - `pub fn postbox_derive_message_key(ephemeral_shared: &[u8;32], context: &PostboxKeyContext<'_>, ephemeral_pub: &[u8;32], recipient_x25519_pub: &[u8;32]) -> Zeroizing<[u8;32]>`
  - `pub struct PostboxSealedBytes { pub ephemeral_pub: [u8;32], pub nonce: [u8;24], pub ciphertext: Vec<u8> }`
  - `pub fn postbox_seal(recipient_x25519_pub: &[u8;32], context: &PostboxKeyContext<'_>, aad: &[u8], plaintext: &[u8]) -> Result<PostboxSealedBytes, CryptoError>`
  - `pub fn postbox_open(recipient_x25519_secret: &[u8;32], ephemeral_pub: &[u8;32], context: &PostboxKeyContext<'_>, aad: &[u8], nonce: &[u8;24], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError>`
  - `pub(crate)/pub fn postbox_aad(routing_id_raw: &[u8;16], deposit_id_raw: &[u8;16], expires_at_ms: u64, ephemeral_pub: &[u8;32], version: u8) -> Vec<u8>` (exact binary AAD layout from spec §4.2; may live in postbox crate; whichever, both tasks share one implementation — put here as `postbox_aad_bytes` to pin vectors).

- [x] **Step 1: Write failing tests** in `postbox_crypto.rs`: routing secret determinism/symmetry; low-order/zero peer key rejects; routing ID exact pinned vector + differs by epoch/rel/gen; key derivation exact pinned hex vector (using fixed shared/context/pub); seal/open roundtrip; decrypt fails for wrong recipient secret, wrong sender/recipient/rel/generation context, altered AAD/nonce/ciphertext/ephemeral pub; low-order ephemeral pub rejects; AAD exact byte hex vector; fixed-nonce deterministic seal test vector (test helper via `postbox_seal_with_nonce` `#[cfg(test)]` or direct XChaCha call) pinned; plaintext empty/oversize behavior is caller-level (no panic).
- [x] **Step 2: Run** `cargo test -p peergent-crypto postbox` -> RED (missing module/functions).
- [x] **Step 3: Implement** `postbox.rs` with exact byte encodings (`lp(s)=u32be||bytes`, generation/epoch/expiry `u64be`, raw decoded IDs in AAD, domains `peergent/postbox/{route,key,aad}/v1\0`), zeroize shared/key/ephemeral, reject all-zero DH outputs, expose in lib.rs. Document hex vectors in rustdoc.
- [x] **Step 4: Run** `cargo test -p peergent-crypto` -> PASS; `cargo clippy -p peergent-crypto --all-targets -- -D warnings` -> clean.
- [x] **Step 5: Commit** `feat(crypto): add postbox routing and sealed-box primitives`.

### Task 2: `peergent-postbox` protocol, sealing wrapper, endpoint, TCP client

**Files:**
- Create: `crates/peergent-postbox/{Cargo.toml,src/lib.rs,src/error.rs,src/protocol.rs,src/seal.rs,src/client.rs}`
- Modify: workspace `Cargo.toml` members/dependencies (`peergent-postbox`, `async-trait` already workspace), `Cargo.lock`
- Test: unit tests in modules + `crates/peergent-postbox/tests/protocol_seal.rs`

**Interfaces:**
- Consumes: Task 1 crypto fns; `peergent_core::{MessageEnvelope, ...}`, `peergent_crypto::Identity`; tokio.
- Produces:
  - Constants in `protocol.rs` exactly from spec §4.1: `POSTBOX_PROTOCOL_VERSION`, epoch/TTL/skew, byte/frame/fetch/ack/window constants.
  - `PostboxRecord`, `PostboxPlaintext`, `PostboxRequest`, `PostboxResponse`, `PostboxErrorCode`, `DepositResult { duplicate: bool }` strict serde; `PostboxError` enum; validation helpers `validate_routing_id`, `validate_deposit_id`, `validate_record_shape(record) -> Result<(), PostboxErrorCode>` (version/fields/canonical base64/lengths; no time), `validate_record_for_deposit(record, now_ms) -> Result<(), PostboxErrorCode>`.
  - Frame helpers (4-byte BE + JSON, bounded): `async fn write_frame<T: Serialize>(..., max)` / `async fn read_frame<R>(..., max)` used by client/server; typed `FrameTooLarge`.
  - `PostboxEndpoint::parse(&str) -> Result<Self, PostboxError>` (`tcp://host:port`, IPv4/DNS/`[IPv6]:port`, no userinfo/path/query/fragment/control; accessor `addr() -> (String,u16)` / display).
  - `#[async_trait] pub trait PostboxApi: Send + Sync { async fn deposit(&self, record:&PostboxRecord)->Result<DepositResult,PostboxError>; async fn fetch(&self, routing_ids:&[String])->Result<Vec<PostboxRecord>,PostboxError>; async fn ack(&self, routing_id:&str, deposit_ids:&[String])->Result<u64,PostboxError>; }`
  - `PostboxClientConfig { pub io_timeout_ms: u64 }` default 10_000; `TcpPostboxClient::new(endpoint: PostboxEndpoint, config: PostboxClientConfig) -> Self`; impl `PostboxApi` (one total timeout wrapping connect+write+read; validates response v/count/record shapes/duplicate deposit IDs; maps Error codes to `PostboxError::Server`).
  - `seal.rs`: `pub enum PostboxOpenError { RoutingMismatch, InvalidRecord(PostboxErrorCode), DecryptFailed, Expired, InvalidPlaintext }` with `code() -> &'static str`; `routing_ids_for_epochs(...)`, `routing_window(identity:&Identity, peer_x25519_pub:&[u8;32], rel_id:&str, generation:u64, now_ms:u64) -> Result<Vec<String>, PostboxError>` (base saturating window past4..=future1, assert <=8, no truncation); `seal_envelope(sender_identity, sender_agent_id, recipient_agent_id, recipient_x25519_pub, rel_id, generation, envelope, now_ms) -> Result<PostboxRecord, PostboxError>` (expires min(env expiry, now+TTL), bounds, random 16B deposit ID, AAD); `open_record(recipient_identity, recipient_agent_id, sender_agent_id, sender_x25519_pub, rel_id, generation, record, expected_routing_ids:&[String], now_ms) -> Result<MessageEnvelope, PostboxOpenError>` exact context/predicates from spec §4.2/§9.
- [x] **Step 1: Write failing tests:** endpoint parse valid (IPv4/DNS/`[::1]`)/invalid schemes/userinfo/path/port; record validation (canonical base64, wrong versions, oversize/cipher lengths, nonce/ephemeral lengths); frame roundtrip/oversize; routing window sweep every minute across 0..(4 days + skew) asserting no panic/underflow, ≤8 IDs, expected epoch inclusion for TTL boundary/skew; seal/open roundtrip all fields; forged AEAD-valid record with wrong/unsigned envelope still returns envelope from `open_record` (signature check is daemon task) then will be rejected by verify; tamper/wrong context/routing mismatch/expired/plaintext outer-expiry mismatch/envelope expiry inconsistency/open expiry TTL bound; `PostboxErrorCode` serde names.
- [x] **Step 2: Run** `cargo test -p peergent-postbox` -> RED.
- [x] **Step 3: Implement** protocol/seal/client modules + crate Cargo.toml (`peergent-core`, `peergent-crypto`, `async-trait`, `base64`, `rand`, `serde`, `serde_json`, `sha2`, `thiserror`, `tokio`, `zeroize`; `#![forbid(unsafe_code)]`; lib exports). Keep client/server frame tests later using Task 3.
- [x] **Step 4: Run** `cargo test -p peergent-postbox` + clippy -> PASS/clean.
- [x] **Step 5: Commit** `feat(postbox): add blind relay protocol, sealing, and TCP client`.

### Task 3: Blind in-memory relay queue + server

**Files:**
- Create: `crates/peergent-postbox/src/queue.rs`, `src/server.rs`
- Modify: `src/lib.rs`
- Test: `crates/peergent-postbox/tests/relay_server.rs` (+ queue unit tests)

**Interfaces:**
- Consumes: Task 2 protocol/framing/errors/client.
- Produces:
  - `PostboxServerConfig { pub max_records_per_mailbox, max_bytes_per_mailbox, max_total_records, max_total_bytes, max_routing_ids, max_tombstones, max_connections: usize/usize, pub io_timeout_ms: u64 }` with `Default` exact spec values.
  - `PostboxQueue::new(config)`, `deposit(&self, record, now_ms) -> Result<DepositResult, PostboxErrorCode>`, `fetch(&self, routing_ids, now_ms) -> Result<Vec<PostboxRecord>, PostboxErrorCode>`, `ack(&self, routing_id, deposit_ids, now_ms) -> Result<u64, PostboxErrorCode>`.
  - `PostboxServer::start(bind_addr:&str, config) -> Result<Self, PostboxError>` and `start_with_clock(bind_addr, config, clock: Arc<dyn Fn()->u64 + Send + Sync>)`; `local_addr() -> SocketAddr`; `shutdown(self)`/Drop abort. Dispatches Deposit/Fetch/Ack, responds typed errors, records count cap 8 + frame cap 1 MiB, request frame cap 128 KiB, semaphore connections, timeouts.
- [x] **Step 1: Write failing queue tests** (synthetic now): idempotent duplicate identical record/conflict differing record; fetch doesn't delete; ack deletes + tombstone; ack-before-deposit negative tombstone (deposit returns duplicate no-op); duplicate ack; tombstone eviction at cap then re-deposit; expiry purge on all ops; per-mailbox record/byte quotas, global quotas, routing-ID cap; malformed routing/deposit IDs/lengths; fetch dedupes/limits/order; ack ≤64; no plaintext ever retained? inspect records are opaque strings only.
- [x] **Step 2: Write failing server tests:** start server on `127.0.0.1:0` with manual clock and small quotas; `TcpPostboxClient` deposit/fetch/ack roundtrip; duplicate deposit; typed `Server` errors for quota/conflict/expired/too many IDs/unsupported version; malformed JSON/oversize frame/wrong op handled + server continues; fetch record cap/response validation; client rejects oversize/malformed/unknown fields/>8 records/dup deposit IDs (craft raw TCP or test a mock counterpart server in test); concurrent clients bounded; server has no plaintext/crypto (probe record fields).
- [x] **Step 3: Run** `cargo test -p peergent-postbox` -> RED.
- [x] **Step 4: Implement** queue/server with Mutex state, lazy purge, record canonical hash (`serde_json::to_vec` of strict struct + sha256), tombstone logic, per-connection handler; ensure no await under std Mutex.
- [x] **Step 5: Run** tests + clippy -> PASS; commit `feat(postbox): add blind in-memory relay with quotas and DoS bounds`.

### Task 4: Store schema v5 + transactional outbox

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Test: `crates/peergent-store/tests/store_contract.rs`

**Interfaces:**
- Produces:
  - `SCHEMA_VERSION = 5`; `postbox_outbox` table/indexes per spec §4.4; migrations v4→v5 + chained v0–v3→v5.
  - Constants `MAX_POSTBOX_OUTBOX_PER_RELATIONSHIP=32`, `MAX_POSTBOX_OUTBOX_TOTAL=256`.
  - `PostboxOutboxState::{Pending,Deposited,WithdrawPending}` (`as_str`/parse); `StoredPostboxOutbox { message_id, relationship_id, generation, routing_id, deposit_id, expires_at_ms, record_json, state, attempts:u32, next_attempt_at_ms, last_error:Option<String>, created_at_ms, updated_at_ms }`; `NewPostboxOutbox` (message_id, relationship_id, generation, routing_id, deposit_id, expires_at_ms, record_json, next_attempt_at_ms, created_at_ms); `PostboxOutboxCounts { pending, deposited, withdraw_pending }`; `PostboxOutboxRef { message_id, relationship_id }`; `PostboxCommitRejection::{RelationshipInactive, RelationshipMismatch, GenerationMismatch, CapabilityMissing, MessageConflict, QuotaExceeded, ApprovalClaimLost, ApprovalNotSending}`; `PostboxCommitOutcome::{Committed { row: StoredPostboxOutbox, message_inserted: bool }, Rejected(PostboxCommitRejection)}`; `PostboxCancelReason::{RelationshipInactive, GenerationMismatch, CapabilityMissing}`; `PostboxOutboxCancel { message_id, relationship_id, reason }`.
  - `commit_queued_postbox(&mut self, item:&NewPostboxOutbox, now_ms:u64) -> Result<PostboxCommitOutcome, StoreError>`: immediate transaction: re-read relationship by item.relationship_id (check exists, state active, id match, generation match, has_capability(ChatSend)); purge expired rows; if existing outbox message_id: same rel/gen -> return Committed existing (message_inserted=false? message row may exist; do not insert/charge; state any); differing -> MessageConflict; else quota check (counts); insert outbound message row via shared helper (return message_inserted false if identical already exists, error conflict if existing message row differs) + insert outbox row.
  - `commit_queued_postbox_approval(&mut self, item:&NewPostboxOutbox, approval_id:&str, claim_id:&str, now_ms:u64) -> Result<PostboxCommitOutcome, StoreError>`: same checks + approval exists status sending + claim_id matches (else ApprovalClaimLost/ApprovalNotSending); existing outbox same rel/gen returns committed only if approval already finished? If retry idempotent: if outbox exists and approval status approved? allow; else; implement majority path fresh; finish approval approved (`resolved_at_ms=now`) in transaction.
  - `rollback_queued_postbox(&mut self, message_id:&str, delete_message:bool, now_ms:u64) -> Result<bool, StoreError>` delete outbox row + optionally outbound message row in tx.
  - `rollback_queued_postbox_approval(&mut self, approval_id:&str, message_id:&str, now_ms:u64) -> Result<bool, StoreError>` delete outbox + outbound message + reset approval to pending (`status='pending', resolved_at_ms=NULL, claimed_at_ms=NULL, claim_id=NULL, reason unchanged`), tx; false if any mismatch.
  - `get_postbox_outbox(message_id) -> Result<Option<StoredPostboxOutbox>, StoreError>`, `postbox_outbox_counts`, `list_due_postbox_outbox(now, limit)` (pending, next_attempt<=now, expires>now order next_attempt,created,id), `list_withdraw_postbox_outbox(now, limit)` (withdraw_pending, next_attempt<=now, expires>now).
  - CAS transitions returning bool: `mark_postbox_deposited(message_id, deposit_id, now)` (pending→deposited clear record_record), `mark_postbox_deposit_failed(message_id, deposit_id, now, attempts, next_attempt, error)` (pending), `mark_postbox_withdraw_pending(message_id, now)` (pending|deposited→withdraw_pending clear record), `mark_postbox_withdraw_failed(message_id, deposit_id, now, attempts, next_attempt, error)` (withdraw_pending), `delete_postbox_outbox(message_id, expected_state) -> bool`.
  - `expire_postbox_outbox(now) -> Result<Vec<PostboxOutboxRef>, StoreError>` deletes all states expires<=now, returns refs; `reconcile_postbox_outbox(now) -> Result<Vec<PostboxOutboxCancel>, StoreError>` joins rows/relationships: paused rows untouched; inactive/revoked/expired/missing/mismatched generation/capability missing → mark withdraw_pending (pending/deposited; withdraw_pending unchanged no duplicate audit) and return cancel refs+reason; already withdraw_pending not returned again; expired handled separately.
- [x] **Step 1: Write failing store tests:** fresh schema v5 has table/index; v1/v2/v3/v4→v5 migrations preserve rows (add explicit v4→v5 fixture; update existing test names/assertions); commit_queued_postbox active checks each rejection; idempotent same message_id returns existing row/no duplicate message/outbox; conflict; quota purge expired first and per-rel/total limits; approval atomic finish/claim lost/not sending/rollback resets pending and removes message/outbox; CAS deposit/failure/withdraw/delete (wrong state false); expire returns/deletes; reconcile paused skip, revoked withdraw_pending once, generation mismatch/capability; counts; audit chain/corrupt tests still pass.
- [x] **Step 2: Run** `cargo test -p peergent-store` -> RED.
- [x] **Step 3: Implement** schema/migration/structs/methods with transactions and shared `insert_message_conn`/approval finish helpers; no crypto/HTTP deps in store (record_json opaque string).
- [x] **Step 4: Run** tests + clippy -> PASS; commit `feat(store): add schema v5 durable postbox outbox and atomic queue commits`.

### Task 5: Daemon delivery outcomes, atomic queue path, outbox drain, revoke/paused/audit

**Files:**
- Create: `crates/peergent/src/postbox.rs`
- Modify: `crates/peergent/src/{daemon.rs,error.rs,lib.rs,broker.rs,acp.rs,pairing.rs}`, `crates/peergent/Cargo.toml`, existing tests with `DaemonOptions`/outcome matches (`broker_flow.rs`, others)
- Test: `crates/peergent/tests/postbox_delivery.rs` (+ daemon unit tests)

**Interfaces:**
- Consumes: Tasks 1–4; `PostboxApi`, `PostboxError`, `seal_envelope`, `open_record`, store methods.
- Produces:
  - `DaemonError::{TransportDisabled, PostboxNotConfigured, Postbox(String)}` (TransportDisabled replaces iroh-disabled `InvalidRequest`); `pub fn is_postbox_queueable_delivery_error(err:&DaemonError)->bool` (exact spec §9.8).
  - `DaemonOptions.postbox: Option<Arc<dyn PostboxApi>>`, `with_postbox(client)`; update all literals (`DaemonOptions` in CLI, pairing tests, etc.).
  - `SubmitOutcome::Queued { message_id:String, expires_at_ms:u64 }`; `ResolveOutcome::Queued { message_id:String, expires_at_ms:u64 }`; `BrokerDraftOutcome::Queued { message_id:String, expires_at_ms:u64 }` (`status() == "queued"`); update `From<SubmitOutcome>` for BrokerDraftOutcome; broker/ACP `drafted` audits outcome; auto-draft chain suppression treats `broker_drafted` outcome `"sent"|"queued"`.
  - `Daemon::postbox_enabled() -> bool`, `postbox_outbox_counts() -> Result<PostboxOutboxCounts, DaemonError>`; report structs Serialize: `PostboxDrainReport { expired, cancelled, withdrawn, deposited, deposit_failed, withdraw_failed: usize, drain_skipped: bool }`, `PostboxFetchReport { relationships, fetched, accepted, duplicates, rejected, acked, ack_failed, fetch_failed: usize }`, `PostboxPollReport { drain: PostboxDrainReport, fetch: PostboxFetchReport }`.
  - Private `DeliveryOutcome::{Direct{duplicate_ack}, Queued{expires_at_ms}}`; `deliver_with_postbox(peer, envelope, now, approval: Option<(&str,&str)>) -> Result<DeliveryOutcome, DaemonError>`:
    - try direct; if Ok Direct; queue only if Postbox configured + queueable error + commit checks.
    - existing outbox row for message_id reused (no re-seal); else seal (RecordTooLarge -> audit `postbox_queue_failed`, Err Postbox); atomic commit (normal/approval); commit rejection -> audit queue_failed + Err (inactive/gen/cap/full/conflict/claim lost mapping).
    - immediate deposit via `client.deposit`: duplicate/success -> CAS mark deposited, audit `postbox_deposited`; retryable -> CAS failure/backoff, audit `postbox_deposit_failed`; permanent/Expired -> rollback (approval rollback reopens pending), audit `postbox_queue_failed`, return Err.
    - retryable/Queued audits `postbox_queued` by helper; caller audits `draft_queued` (and skips `draft_sent`/`approval_delivery_failed`); direct failure audit only when final Err.
    - Outcomes in send_direct_draft, reviewer-allow, resolve_approval: Queued path does not re-insert outbound message/finish approval (commit transaction did); direct path unchanged; approval error branch checks whether rollback already reset approval pending before release to avoid false claim_lost.
  - `pub async fn drain_postbox_outbox(&self, now:u64) -> Result<PostboxDrainReport, DaemonError>`: acquire in-process `tokio::sync::Mutex` `try_lock` + nonblocking OS file lock `{data_dir}/postbox-drain.lock`; if busy return report `drain_skipped=true`; steps expire→audit `postbox_outbox_expired`; reconcile→audit `postbox_outbox_cancelled {rel_id,message_id,reason}`; withdraw loop (client.ack; Ok delete CAS state withdraw_pending + audit `postbox_withdrawn`; retryable backoff + audit `postbox_withdraw_failed`; permanent delete + audit cancelled reason permanent_rejection; Expired delete + expired audit); pending due loop limit 16 (deposit classification same; CAS; fail-fast after first transport-class error; quota/internal backoff continue; audit events); report counts. No per-row errors returned.
  - Backoff helper `postbox_backoff_ms(attempt:u32) -> u64` saturating `min(5_000 * 2^min(attempt-1,31), 3_600_000)`.
- [x] **Step 1: Write failing unit/integration tests:** error classifier table (queueable/not); `postbox_backoff_ms` saturation; `SubmitOutcome::Queued` propagation to broker/ACP status/JSON and auto-draft queued chain guard (unit tests in broker/acp/daemon); fake `PostboxApi` clients: failing deposit (retryable -> Queued + pending row + audits; permanent/Expired -> error + rollback no message/outbox + audit queue_failed; approval permanent -> approval pending again); approval healthy -> Queued, approval approved, outbox deposited, one outbound message; idempotent re-queue same message_id after simulated crash/store call reuses row; direct online peer with Postbox configured -> Sent, no queued audits; mixed TCP/iroh endpoints + iroh disabled/offline -> Queued; peer Error reply (Protocol) -> Err no queue; drain expiry/backoff/withdraw/permanent error/paused skip/reconcile inactive/gen/cap/cancel+withdraw audits; concurrent drain vs revoke with blocking fake client (revoke during deposit await -> CAS leaves withdraw_pending, next drain acks/tombstones, no orphan); cross-process/in-process drain skip on busy lock; audit details contain no plaintext/ciphertext/routing/deposit IDs; outbox quota error.
- [x] **Step 2: Run** `cargo test -p peergent --test postbox_delivery` (and relevant units) -> RED.
- [x] **Step 3: Implement** postbox module + daemon/store outcome refactor; update all exhaustive matches; keep existing tests green (update only expected `Queued` additions/status fields where needed).
- [x] **Step 4: Run** `cargo test -p peergent` -> PASS; clippy clean.
- [x] **Step 5: Commit** `feat(daemon): queue offline deliveries in durable postbox outbox`.

### Task 6: Daemon recipient fetch, typed verification, ingest parity, auto-draft, status

**Files:**
- Modify: `crates/peergent/src/{postbox.rs,daemon.rs}`, `crates/peergent/tests/{inbound_defense_flow.rs,broker_flow.rs,m1_flow.rs}` as needed
- Test: `crates/peergent/tests/postbox_flow.rs`

**Interfaces:**
- Consumes: Task 5 daemon + Tasks 1–4.
- Produces:
  - Typed `pub(crate) enum InboundVerifyError` with variants/codes per spec §9.12; `verify_inbound_envelope` direct behavior/messages preserved; `pub(crate) fn verify_inbound_postbox_envelope(local_agent_id, stored, envelope, now) -> Result<(), InboundVerifyError>`.
  - Shared ingest helper in daemon: `fn ingest_verified_inbound(&self, stored:&StoredRelationship, envelope:&MessageEnvelope, now:u64) -> Result<(bool, InboundAssessment), DaemonError>` (assess/insert/audit message_received/duplicate/inbound_flagged); shared auto-draft trigger helper using suppression helper unchanged; direct `accept_inbound` refactored to use them without behavior/order changes (ack before auto-draft spawn).
  - `pub async fn fetch_postbox(&self, now:u64) -> Result<PostboxFetchReport, DaemonError>`: require configured; list active relationships; per relationship derive routing window (≤6), one `client.fetch` (fail-fast transport error stops further relationships/audits `postbox_fetch_failed`); validate response handled by client; for each record:
    - routing_id not in window -> reject count + audit `postbox_rejected {rel_id, reason:"routing_mismatch"}`, no ack.
    - `open_record` errors -> audit `postbox_rejected` reason code; ack delete; count rejected; ack failure audit `postbox_ack_failed`.
    - re-read relationship active/id/gen; `verify_inbound_postbox_envelope`: failure -> audit `postbox_rejected` + `inbound_rejected` reason code; ack; count rejected; no store/auto-draft.
    - valid -> ingest helper; audit `postbox_received {rel_id,message_id,duplicate}`; spawn auto-draft if inserted && auto_draft_enabled() && suppression allows (independent of ack; suppressed audit `broker_suppressed`); ack (`postbox_ack_failed` on error); counts accepted/duplicates/acked/ack_failed.
  - `pub async fn poll_postbox(&self, now:u64) -> Result<PostboxPollReport, DaemonError>`: require configured; drain (skips if lock busy) then fetch.
- [x] **Step 1: Write failing e2e tests** with real `PostboxServer` (manual clock) + two paired daemons:
  - offline→online: drop B listener/direct; A Direct submit -> `Queued` + outbox deposited + `draft_queued`; B poll -> message stored/one, ack removes relay record, duplicate poll no duplicate; A outbox counts (deposited) and B inbox flags; audit chain verify; direct failure audit absent on queued.
  - direct preferred when online: Postbox configured but B listening; A submit -> Sent; no postbox_queued/deposited.
  - ciphertext-only recording TCP proxy between `TcpPostboxClient`/daemon and PostboxServer with plaintext canary in message; assert captured client→server bytes/frames and server-stored records contain no canary nor message part; relay fetch returns only ciphertext; message content only in decrypted B store.
  - forged AEAD-valid record: attacker seals envelope with wrong/unsigned signature using public data (or tamper envelope) and deposits to routing ID derived with peer X25519 pub + context? Attacker can derive routing secret only with static DH private; but test has sender identity keys; simulate attacker knowing recipient pub/context but not sender static? Encryption seal needs only recipient pub; routing ID requires static DH; attacker can deposit using observed routing ID from another record or test computes routing secret; use sender identity to compute routing? For test create record via `seal_envelope` with a random attacker identity/from wrong, then deposit; recipient decrypts because encryption uses recipient pub; envelope verification rejects invalid_signature/from mismatch; audit postbox_rejected+inbound_rejected, ack, no store/auto-draft.
  - expiry: pending outbox (retryable failing client) expiry with logical now -> audit expired no deposit; server TTL with manual clock advance -> fetch empty; record outer expired open rejects/audits+acks if server returns.
  - duplicate retry/dedupe: flaky client wrapper fails ack once on fetch; B poll accepts + ack_failed audit; second poll refetches, `message_duplicate`, postbox_received duplicate, no second auto-draft, ack succeeds, one stored message; deposit duplicate same deposit_id returns duplicate; queue count.
  - revocation/one-live-link: (a) pending outbox failing deposit + A revoke -> poll withdraw_pending/ack tombstone, no deposit; (b) A deposited then A revoke -> A poll withdraws (relay deleted), B poll gets none; (c) B revoke before poll -> B poll ignores old rel, no accept; (d) B re-pair new generation -> old queued record not accepted; old sender outbox reconcile cancel; generation mismatch forged rejected.
  - paused relationship: pause B/A relation (store/relationship transition? use direct store API? Daemon has no pause CLI; test construct via store/open? Could add test helper using Store::set_relationship_state? Existing store may not expose pause method; inspect; if none, test store-level reconcile only or add daemon test using raw store? Plan allow store-level test for paused reconcile; daemon fetch only active; maybe no daemon pause method exists. Note in task: if no public pause transition, test store unit paused + document).
  - flagged Postbox inbound suppresses auto-draft (broker model not called, broker_suppressed inbound_flags, inbound_flagged audit) and message stored.
  - approval held draft resolution queues: A Mediated no reviewer -> hold; approve with B offline + Postbox -> `ResolveOutcome::Queued`, approval approved, outbox deposited, outbound stored; B poll receives; audit approval_approved+draft_queued no draft_sent.
  - queue failure rollback non-approval and approval using permanent-error fake client; approval pending again/message removed.
  - hanging/slow client fail-fast: wrapper delays exceeds timeout? use fake PostboxApi returning Timeout on deposit; drain multiple rows: only first called (fail-fast) report; hanging TCP client config with tiny io_timeout against server that accepts and never responds -> Timeout bounded (client config timeout e.g., 100ms).
- [x] **Step 2: Run** `cargo test -p peergent --test postbox_flow` -> RED.
- [x] **Step 3: Implement** verification refactor/ingest/fetch/poll; update direct accept call sites; ensure direct tests unchanged.
- [x] **Step 4: Run** `cargo test -p peergent` debug; clippy clean.
- [x] **Step 5: Commit** `feat(daemon): fetch and verify postbox messages with inbound parity`.

### Task 7: CLI/MCP/config/status/adapter integration

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`, `crates/peergent-mcp/src/lib.rs`, `crates/peergent/src/{lib.rs,error.rs}` exports, `crates/peergent/tests/*` CLI/MCP tests
- Test: CLI unit/integration tests, MCP tests

**Interfaces:**
- `TcpPostboxClient`/`PostboxEndpoint` exported via peergent (or peergent CLI depends peergent-postbox? use peergent re-export).
- CLI env: `PEERGENT_POSTBOX_URL` optional validated `tcp://` endpoint; invalid fails `open_daemon` (all commands); `PEERGENT_POSTBOX_POLL_SECS` optional 1..=3600 default 30, rejected if set without `PEERGENT_POSTBOX_URL` (existing ACP env pattern). `open_daemon` builds client (io_timeout 10s) and `DaemonOptions::with_postbox`.
- CLI `Commands::Postbox { command: PostboxCommands::Poll }`: calls `daemon.poll_postbox(now_ms())`, prints pretty JSON report; error if not configured.
- `serve`: when Postbox enabled, spawn background task polling `poll_postbox(now_ms())` immediately then interval; never blocks inbound accept loop; log errors to stderr; stop with process. Test helper function for loop maybe; CLI status startup output include `postbox` mode.
- `status_json`/doctor JSON add `"postbox_mode": "on"|"off"`, `"postbox_outbox": {"pending":n,"deposited":n,"withdraw_pending":n}`; update CLI integration tests.
- Output handlers: `Commands::Send` `SubmitOutcome::Queued` prints `{"status":"queued","message_id":...,"expires_at_ms":...}`; `broker_ask_json`/`acp_ask_json` handle `BrokerDraftOutcome::Queued` (`status:"queued"`, `message_id`, `expires_at_ms`, steps/agent fields); approve resolves `ResolveOutcome::Queued` prints queued message_id/expires.
- MCP: `peergent_status` adds `"postbox_mode"` and `"postbox_outbox_pending"`; `tool_send_draft` handles `Queued` -> `{"status":"queued","message_id":...,"expires_at_ms":...}`; no new tools/descriptions update? update status description/instructions briefly; keep six-tool cap tests.
- [x] **Step 1: Write failing CLI/MCP tests:** parse/validate env URL/poll secs incl poll-without-url error; status_json postbox fields/outbox counts; MCP status fields + six tools unchanged; queued send/broker/acp/approve JSON outputs; `postbox poll` command with real server or stub? CLI integration can use library/init? Maybe unit test command parse + env validation + status with Postbox enabled via DaemonOptions? CLI open_daemon uses env; CLI integration test with real PostboxServer on local port and Postbox env set? CLI binary env `PEERGENT_POSTBOX_URL`; test setup pair complex; at least unit test URL/poll env parsing + status fields + queued JSON handling (call helper with fake outcome). Also `serve` background poll not blocking: library test or CLI test? Add unit helper `spawn_postbox_poll_task(daemon, Duration) -> JoinHandle` maybe; test library? Could test in daemon/postbox_flow via spawned task? Plan task 7 test CLI serve maybe manual smoke. Ensure poll loop function handles errors.
- [x] **Step 2: Run** relevant tests -> RED.
- [x] **Step 3: Implement** CLI/MCP/exports; update existing exhaustive matches/tests; add `Peergent` re-exports as needed.
- [x] **Step 4: Run** workspace debug tests + clippy -> PASS.
- [x] **Step 5: Commit** `feat(cli,mcp): expose postbox config, status, poll, and queued outcomes`.

### Task 8: Docs, changelog, roadmap, full verification, independent review, commit/CI

**Files:** new/modified specs/plans (`docs/superpowers/specs/2026-12-28-peergent-m2-postbox-design.md` §8, this plan As-built/checkboxes), `docs/PROTOCOL.md` (Postbox protocol section, exact bytes/vectors, wire frames, delivery semantics/audit events, CLI/MCP), `docs/THREAT_MODEL.md` (Postbox blind relay/who-can-see table, tamper/forgery/AEAD-vs-signature, replay/revocation/TTL/DoS/quota/unauth relay/clock skew/FS/TCP metadata/deeper residuals, M6 Concierge), `README.md` (feature/CLI/status/MCP/config/tests), `docs/ROADMAP.md` (Task 6 delivered + M2 exit gate met + current state + iroh-compatible wording + M6), `docs/superpowers/specs/2026-12-27-peergent-design.md` (status/overview/protocol limits/store v5/Postbox paragraph), `docs/ADAPTERS.md` (MCP status fields note/no new tools), `CHANGELOG.md` `[Unreleased] — M2 Task 6: Postbox`, test counts everywhere.

- [x] **Step 1: Update docs** with all facts/constants/audit events/residuals/current state; remove stale "M2 Task 6 pending"/M2 exit gate pending; keep v0.1.0-alpha.1 tag policy note (no new tag unless milestone gate separately chosen).
- [x] **Step 2: Update test counts** after `cargo test --workspace -- --list` (all crates including new postbox tests), update README/ROADMAP/CHANGELOG/spec/plan counts.
- [x] **Step 3: Full verification:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, debug + release workspace tests, release build, CLI/MCP smoke (status fields, six tools, postbox poll without URL error), local markdown link check 0 broken, old-token grep 0 (legacy daemon-name tokens absent from tracked files), `git diff --check`.
- [x] **Step 4: Independent review** subagent over full diff/spec/security/crypto/protocol/concurrency/docs; fix findings with tests; focused re-reviews until no Critical/Important (Minor fixed or justified), update spec §8/plan As-built with honest review history and verification counts.
- [x] **Step 5: Commit Task 6**, push `main`, watch ubuntu CI green, update ledger; no new tag per versioning policy (next milestone tag decision); next gated work M3 or roadmap.

## As-built notes (post-review)

- All 8 task steps implemented in TDD order (317 workspace tests debug + release; fmt/
  clippy clean; release build, CLI/MCP smoke, 30 local doc links 0 broken, tracked
  old-token grep 0, `git diff --check` clean). Retrospective: each task was implemented
  and verified in sequence without per-task commits; one Task 6 commit follows independent
  review, matching the M2 Task 4/5 workflow (no per-task tag).
- Deviations/clarifications are recorded in the design spec §8 (atomic `NewPostboxOutbox`
  carries the envelope; `PostboxAadFields` binds ephemeral pub into AAD; purge-before-
  reuse; paused withdraw exclusion; `deliver_with_postbox` naming; `Queued` includes
  `expires_at_ms`; oversize-frame `invalid_request` vs `record_too_large`; version
  precedence; `postbox_ack_failed` nullable message id; fetched/accepted/duplicates
  counting + ack fail-fast; `postbox_queue_failed` event; feedback rounds).
- Independent review #1 (`ses_d4680ae00ffejvaCjoh0KL1yac`): no Critical/Important; 8
  Minor — (1) stale main-spec current-state paragraph; (2) review-log claims vs pending
  docs; (3) rollback deleting pre-existing outbound message rows; (4) silent enqueue
  purge of expired outbox rows; (5) inaccurate `verify_inbound_postbox_envelope` crypto
  rationale comment; (6) `DaemonError::Postbox(String)` losing structured codes; (7) no
  runnable local relay example; (8) missing drain permanent/corrupt-record + ack-skip
  batch tests. All fixed: daemon passes `message_inserted` to rollback (`delete_message`
  flag on approval rollback + store tests for pre-existing rows); daemon queueing expires
  + audits `postbox_outbox_expired` before reuse/commit with flow test; typed
  `DaemonError::Postbox(#[from] PostboxError)` with typed assertions; comment corrected;
  `examples/relay.rs` added and documented; 4 new `postbox_flow` tests (27 total) incl.
  corrupt-record (rusqlite dev-dep) and ack-skip continued ingest; docs updated to 317
  tests. Focused re-review (`ses_d4680ae00ffejvaCjoh0KL1yac`) confirmed all 8 prior Minor
  findings resolved with no Critical/Important and no new Minor; reviewer re-ran debug
  workspace (317), clippy all-targets + example, fmt, links (27, 0 broken), and the
  example relay runtime. Docs status finalized to clean; CI watched after push (see
  spec §8 and the ignored M2 SDD ledger for the run).
