# Peergent M2 Task 6 — Postbox (blind store-and-forward) design

Status: **implemented and shipped in `v0.1.0-alpha.2`** (builder-check/design review and
independent implementation/security review rounds tracked in §8). This is the binding
design for M2 Task 6 and builds on `2026-12-27-peergent-design.md`,
`2026-12-27-peergent-m2-iroh-design.md`, `2026-12-27-peergent-m2-broker-design.md`,
`2026-12-27-peergent-m2-acp-design.md`, `2026-12-27-peergent-m2-direct-design.md`,
`2026-12-27-peergent-m2-inbound-defense-design.md` and `docs/ROADMAP.md` M2 item 6.
Scope: deliver signed message envelopes when a peer daemon is offline, through a blind
store-and-forward service that cannot decrypt or forge content.

> **Protocol v3 (M3 Task 1) update:** the Postbox wire protocol and X25519/
> XChaCha20Poly1305 record sealing remain `v = 1`, but sealed plaintext must now carry a
> v3 envelope; non-v3/legacy plaintext is rejected as `InvalidPlaintext` with stable audit
> code `invalid_plaintext` (in addition to `invalid_record`/`decrypt_failed`/`expired`),
> and the inner envelope requires a valid hybrid Ed25519 + ML-DSA-65 signature against
> complete v3 pins. Legacy active relationships are skipped (withdrawn from fetch and
> counted in `legacy_skipped`), legacy pending outbox rows are cancelled locally
> (`legacy_relationship`), corrupt-pin pending rows are cancelled locally
> (`corrupt_peer_keys`), and deposited legacy/corrupt rows still withdraw normally. See
> `2026-12-28-peergent-m3-crypto-v3-design.md` §9–§10 and `docs/PROTOCOL.md` §10.

## 1. Intent

Today `deliver_envelope` requires a live Noise/TCP or iroh connection to the peer. Offline
recipients mean an approved/direct draft fails and the user must retry later. M2 Task 6
adds a **Postbox** path: when direct delivery fails because the peer is unreachable and a
Postbox endpoint is configured, the daemon seals the same signed envelope end-to-end to
the recipient relationship, stores it in a durable local outbox, deposits the ciphertext
in a blind relay, and a recipient daemon later polls, decrypts, verifies, stores, and
deduplicates it through the **same** inbound pipeline (inbound defenses, audit,
auto-draft rules, revocation/generation checks).

Muse Network keeps a cloud outbox and wakes sleeping VMs; Peergent keeps its local-first,
self-sovereign model: no vendor service holds keys or plaintext, direct transport stays
primary (Noise/TCP and iroh), and the optional production self-hosted Postbox/Concierge
service layer remains M6. Task 6 ships the protocol, crypto, a reference blind relay
server for tests/local use, the client, durable sender outbox, recipient polling, status,
audit, and docs.

## 2. Goals, non-goals, anti-goals

**Goals**

- **Blind store-and-forward protocol** in a new reusable crate `peergent-postbox`
  (protocol types, framing, validation, QC-less blind in-memory relay server, TCP client,
  sealing helpers). Relay sees ciphertext + minimal metadata only.
- **End-to-end sealing** using existing pinned identities: routing IDs derived from
  static X25519 DH + relationship/generation/epoch; per-message ephemeral X25519 +
  XChaCha20Poly1305 encryption with AAD binding protocol version, routing ID, deposit ID,
  expiry, and key context. Relay cannot decrypt or forge; recipient still verifies the
  original Ed25519-signed `MessageEnvelope` and relationship pins.
- **Rotating routing IDs**: 24-hour epochs, 16-byte opaque IDs derived via domain-separated
  SHA-256 over static DH + relationship ID + generation + epoch; Postbox URLs/hostnames
  never contain relationship or message titles. Deposit IDs are random 16-byte
  idempotency keys; no subject/title metadata exists.
- **Explicit bounded semantics**:
  - `POSTBOX_MAX_TTL_MS = 72 h`, `POSTBOX_DEFAULT_TTL_MS = 72 h`,
    `POSTBOX_CLOCK_SKEW_MS = 5 min`, epoch `24 h`.
  - `POSTBOX_MAX_PLAINTEXT_BYTES = 64 KiB`, `POSTBOX_MAX_CIPHERTEXT_BYTES = 65_552`
    (plaintext + 16-byte tag), request frame ≤ 128 KiB, response frame ≤ 1 MiB.
  - Durable sender outbox in SQLite (schema **v5**), retry with exponential backoff,
    idempotent deposit, bounded quotas.
  - Recipient fetch is idempotent; local `messages.id` primary key dedupe + terminal
    rejection prevents duplicate processing (effective exactly-once handling; no claim of
    impossible network exactly-once). Ack deletes the relay item after durable local
    processing or terminal rejection; lost acks simply redeliver and dedupe.
  - Relationship generation pinning and active/one-live-link checks both before sender
    deposit/retry and before recipient acceptance; revocation/re-pair/cancel blocks delivery
    or withdraws sender-side records best-effort.
  - Best-effort wake = recipient daemon polls on `serve` startup/periodically and via
    `peergent postbox poll`; no push/guaranteed wakeup.
- **Daemon integration**: `DaemonOptions::with_postbox(Arc<dyn PostboxApi>)`, direct
  delivery remains first; fallback queues on queueable unreachable errors only; explicit
  `SubmitOutcome::Queued` / `ResolveOutcome::Queued`; `drain_postbox_outbox`,
  `fetch_postbox`, `poll_postbox`, `postbox_enabled`, `postbox_outbox_counts`; status
  fields; audit events (codes/counts only, never plaintext/ciphertext/routing IDs).
- **Reference relay + quotas/DoS bounds**: in-memory blind `PostboxQueue`/`PostboxServer`
  with per-mailbox/global item+byte quotas, routing-ID cap, tombstone cap, frame limits,
  request validation, timeouts, bounded concurrent connections, lazy expiry purge.
- **CLI**: env `PEERGENT_POSTBOX_URL` (`tcp://host:port`, loopback/private/local for now;
  M6 Concierge fronts TLS/QUIC), `PEERGENT_POSTBOX_POLL_SECS` (default 30, bounded),
  `peergent postbox poll` JSON report, `serve` background poll loop, status/doctor fields,
  queued outcomes printed by send/approve; **no new MCP tools** (status fields only;
  six-tool cap unchanged).
- **Docs + tests**: PROTOCOL v2 addendum (no existing wire frame/pairing/envelope version
  change), THREAT_MODEL Postbox section + who-can-see/metadata/residual table, README,
  ROADMAP Task 6 delivered + M2 exit gate met, main design/spec links, CHANGELOG, spec +
  plan.

**Non-goals**

- No production/deployable Concierge/TLS service, persistence for the relay, accounts,
  admission tickets, push/wake notification, billing, or operator UI (M6).
- No new MCP tools and no new host-agent authority; status fields only.
- No change to existing wire protocol v2, pairing, envelope v1 format, or iroh relay
  implementation; Postbox is an independent blind relay endpoint and works regardless of
  whether the direct peer path uses Noise/TCP or iroh.
- No group Postbox, no multi-recipient fan-out, no file bytes (existing file parts remain
  metadata only).
- No forward secrecy against recipient X25519 long-term key compromise within the ≤72 h
  retention window (ephemeral sender keys avoid sender static-key content decryption;
  recipient static-key compromise still decrypts stored records until expiry). Hybrid PQ /
  ratchets are M3/M4.
- No server-authenticated transport encryption in Task 6 (`tcp://`; metadata like routing
  IDs/sizes/timing is visible to the network path). Loopback/private tunnels now; TLS/QUIC
  and deployable Concierge are M6. Content stays end-to-end encrypted.
- No delivery receipt from recipient to sender; `Queued` means durably accepted by local
  outbox / relay, not recipient-acknowledged. Expiry and withdrawal are bounded local
  semantics.

**Anti-goals**

- The relay must never receive keys, plaintext, agent IDs, relationship IDs, message
  parts, or a title/subject; it must not be able to forge or silently alter a record
  (AEAD AAD + Ed25519 envelope verification detect tampering).
- Postbox must never bypass precheck, reviewer/rule/hold pipeline, Direct-mode guards,
  inbound flag tightening/auto-draft suppression, revocation, or generation pinning.
- A queued/retried/duplicate record must never produce a second stored message or a
  second auto-draft run; a rejected/expired/revoked record must never be stored.
- Unreachable Postbox/network must never block inbound ack, lose a locally accepted
  queued message, or panic the daemon; retries are bounded by TTL and quotas.
- Relay must not be an unbounded memory sink: enforce frame, item, byte, routing-ID,
  tombstone, and concurrency bounds and test them.

## 3. Approaches considered

1. **Dedicated `peergent-postbox` crate: framed blind relay protocol + sealing helpers +
   in-memory reference server + TCP client; daemon durable outbox + polling (chosen).**
   - Reusable by M6 Concierge (persistent/TLS/QUIC service implements the same wire
     protocol); blind server has no crypto dependencies on daemon internals; e2e tests can
     run a real local TCP relay and recording proxy; explicit `Queued` semantics and
     SQLite outbox keep local-first durability. Reference server in-memory is honest about
     M6 deployment scope while proving quotas/DoS/ciphertext-only behavior.
2. **Piggyback on iroh relays or add a hosted store in the daemon path.**
   - iroh relays forward QUIC packets only and cannot store offline messages; a hosted
     store adds a vendor service/key/metadata dependency and contradicts local-first;
     M6 explicitly owns the deployable Concierge layer. Rejected.
3. **Reuse Noise XX sessions with a mailbox service.**
   - Requires the peer online to complete the handshake, so it cannot serve offline
     recipients; also adds session state/keys at the relay boundary. Static-X25519
     routing + per-message ephemeral sealing works offline with pinned keys and keeps the
     relay blind. Rejected.

## 4. Design

### 4.1 Constants and record shapes (`peergent-postbox`)

```rust
pub const POSTBOX_PROTOCOL_VERSION: u8 = 1;
pub const POSTBOX_ROUTING_EPOCH_MS: u64 = 24 * 60 * 60 * 1000;      // 24 h
pub const POSTBOX_MAX_TTL_MS: u64 = 72 * 60 * 60 * 1000;           // 72 h
pub const POSTBOX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;              // 5 min
pub const POSTBOX_MAX_PLAINTEXT_BYTES: usize = 64 * 1024;          // 64 KiB
pub const POSTBOX_MAX_CIPHERTEXT_BYTES: usize = 64 * 1024 + 16;    // + Poly1305 tag
pub const POSTBOX_MAX_REQUEST_FRAME_BYTES: usize = 128 * 1024;
pub const POSTBOX_MAX_RESPONSE_FRAME_BYTES: usize = 1024 * 1024;
pub const POSTBOX_MAX_FETCH_ROUTING_IDS: usize = 8;
pub const POSTBOX_MAX_FETCH_RECORDS: usize = 8;
pub const POSTBOX_MAX_ACK_DEPOSIT_IDS: usize = 64;
pub const POSTBOX_ROUTING_WINDOW_PAST_EPOCHS: u64 = 4;
pub const POSTBOX_ROUTING_WINDOW_FUTURE_EPOCHS: u64 = 1;
```

Wire record (all binary values base64url no-pad; strict serde `deny_unknown_fields`):

```rust
pub struct PostboxRecord {
    pub v: u8,                    // 1
    pub routing_id: String,       // b64url(16 bytes), 22 chars
    pub deposit_id: String,       // b64url(16 bytes random), 22 chars (idempotency key)
    pub expires_at_ms: u64,       // absolute expiry, sender-chosen <= now+TTL(+skew on relay)
    pub ephemeral_pub: String,    // b64url(32 bytes X25519 ephemeral public key)
    pub nonce: String,            // b64url(24 bytes XChaCha20Poly1305 nonce)
    pub ciphertext: String,       // b64url(plaintext JSON + 16-byte tag), <= 65,552 bytes
}
```

Plaintext (inside ciphertext, never visible to relay):

```rust
pub struct PostboxPlaintext {
    pub v: u8,                    // 1
    pub expires_at_ms: u64,       // must equal outer record expires_at_ms
    pub envelope: MessageEnvelope // unchanged signed envelope v1
}
```

AAD = `b"peergent/postbox/aad/v1\0"` + canonical JSON of
`{v, routing_id, deposit_id, expires_at_ms, ephemeral_pub}`.

Wire framing: 4-byte big-endian length prefix + JSON UTF-8 frame, one request per
connection, bounded by request/response frame caps, 10 s IO timeout each side.

```rust
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PostboxRequest {
    Deposit { v: u8, record: PostboxRecord },
    Fetch { v: u8, routing_ids: Vec<String> },
    Ack { v: u8, routing_id: String, deposit_ids: Vec<String> },
}
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum PostboxResponse {
    Deposited { v: u8, duplicate: bool },
    Fetched { v: u8, records: Vec<PostboxRecord> },
    Acked { v: u8, deleted: usize },
    Error { v: u8, code: PostboxErrorCode },
}
// Error codes: InvalidRequest, UnsupportedVersion, InvalidRecord, RecordTooLarge,
// Expired, Conflict, QuotaExceeded, TooManyRoutingIds, InternalError.
```

Client trait (injectable for fault tests; real TCP implementation in crate):

```rust
#[async_trait]
pub trait PostboxApi: Send + Sync {
    async fn deposit(&self, record: &PostboxRecord) -> Result<DepositResult, PostboxError>;
    async fn fetch(&self, routing_ids: &[String]) -> Result<Vec<PostboxRecord>, PostboxError>;
    async fn ack(&self, routing_id: &str, deposit_ids: &[String]) -> Result<u64, PostboxError>;
}
```

`PostboxEndpoint::parse("tcp://host:port")`: only `tcp`, no userinfo/path/query/fragment,
host ≤253 chars/no controls, port 1..=65535; M6 fronts TLS/QUIC/Concierge.

### 4.2 Crypto (`peergent-crypto::postbox` + `peergent-postbox::seal`)

- **Exact byte encodings (binding, interoperable):** `lp(s)` = `u32` big-endian byte
  length followed by UTF-8 bytes; integers are unsigned big-endian of the stated width;
  `b64url` is RFC 4648 URL-safe without padding (canonical re-encode must match).
  - **Routing secret** = X25519 static DH(local identity X25519 secret, peer pinned
    X25519 public key); reject all-zero shared secrets. `routing_id(route_secret, rel_id,
    generation, epoch) = b64url(SHA-256(b"peergent/postbox/route/v1\0" ||
    route_secret[32] || lp(rel_id) || generation_be[8] || epoch_be[8])[..16])`.
  - **Recipient routing window**: `base = now / EPOCH`; `start =
    base.saturating_sub(PAST_EPOCHS)`; `end = base.saturating_add(FUTURE_EPOCHS)`; IDs for
    `start..=end` (saturating at epoch 0, no underflow). With the constants above this is
    at most **6** IDs (≤ 8); never silently truncate, assert `len <=
    POSTBOX_MAX_FETCH_ROUTING_IDS` and test a minute-by-minute sweep across epoch/TTL/skew
    boundaries including tiny logical `now`. Relay returns records only for requested IDs;
    one request per relationship (batch reveals window grouping to the relay; residual).
  - **Sealing (per message)**: generate ephemeral X25519 secret; ephemeral DH with
    recipient pinned X25519 public key; reject all-zero. `key = SHA-256(b"peergent/postbox/
    key/v1\0" || eph_shared[32] || lp(sender_agent_id) || lp(recipient_agent_id) ||
    lp(rel_id) || generation_be[8] || ephemeral_pub_raw[32] || recipient_x25519_pub[32])`.
    Nonce = 24 random bytes. AAD bytes = `b"peergent/postbox/aad/v1\0" || v_u8 ||
    routing_id_raw[16] || deposit_id_raw[16] || expires_at_ms_be[8] ||
    ephemeral_pub_raw[32]` (raw decoded IDs, not ASCII). Encrypt `serde_json::to_vec` of
    strict `PostboxPlaintext` with XChaCha20Poly1305. Check plaintext ≤64 KiB, ciphertext
    ≤65,552 bytes, record limits; `expires_at_ms = min(envelope.expires_at_ms.unwrap_or(now
    + TTL), now + TTL)` with `expires > now`. Publish hex test vectors for route ID, key,
    AAD and sealed bytes in PROTOCOL/crypto tests.
  - **Opening**: validate record shape/base64 canonical lengths/limits/version; require
    `routing_id` in the derived window; context sources are fixed:
    `sender_agent_id = stored.relationship.peer_agent_id`, `recipient_agent_id = local
    agent_id`, `rel_id = stored.relationship.id`, `generation =
    stored.relationship.generation`, `recipient_x25519_pub = local identity X25519 public
    key`. Derive key from recipient static X25519 secret + `record.ephemeral_pub` +
    context, decrypt AAD, parse strict plaintext, require `plaintext.v == 1`,
    `plaintext.expires_at_ms == record.expires_at_ms`, `expires_at_ms > now`,
    `expires_at_ms <= envelope.ts_ms.saturating_add(MAX_TTL).saturating_add(2*SKEW)`, and
    envelope expiry consistency `envelope.expires_at_ms.is_none_or(|e| e >= expires_at_ms)`.
    Typed rejection; never accept based on unverified plaintext fields.
  - **Authentication rationale (corrected):** AEAD proves only that the record was sealed
    for this recipient/relationship/generation using the recipient's public key; anyone
    with public keys/context can construct an AEAD-valid ciphertext. **Sender
    authentication rests solely on verifying the inner `MessageEnvelope` Ed25519 signature
    against the pinned `peer_ed25519_pub` plus relationship identity/generation/state
    checks.** The relay cannot forge that signature; tests must cover an AEAD-valid record
    with unsigned/wrong-signature envelope (decrypt succeeds, verification rejects, audit
    `postbox_rejected` + `inbound_rejected`, ack, no store/auto-draft).
- Crypto tests: routing determinism/epoch/relationship/generation separation, seal/open
  roundtrip, tamper (ciphertext/nonce/AAD/ephemeral pub/outer expiry) rejection, wrong
  recipient/wrong role/relationship failure, low-order keys rejected, oversize rejected.

### 4.3 Blind reference relay (`PostboxQueue` + `PostboxServer`)

- In-memory queue behind a mutex; no crypto/keys. Defaults
  `PostboxServerConfig { max_records_per_mailbox: 16, max_bytes_per_mailbox: 512 KiB,
  max_total_records: 1024, max_total_bytes: 16 MiB, max_routing_ids: 1024,
  max_tombstones: 4096, max_connections: 64, io_timeout_ms: 10_000 }`; tests override.
- **Deposit**: validates v/record fields/base64/canonical lengths/TTL
  (`now < expires_at_ms <= now + MAX_TTL + CLOCK_SKEW_MS`), per-mailbox/global quotas and
  routing-ID cap. Idempotent on `(routing_id, deposit_id)` while active or tombstoned:
  identical record (hash of canonical record) returns `Deposited { duplicate: true }`;
  differing payload returns `Conflict`. New deposit enforces quotas and adds. Expired
  records/tombstones purged lazily on every operation.
- **Fetch**: dedupes requested routing IDs (≤8), validates format, returns non-expired
  records for those mailboxes in request order then insertion order, capped at 8 records
  and 1 MiB frame; does not delete (fetch is idempotent until ack/TTL). Empty/unknown
  routing IDs return empty (no oracle).
- **Ack**: validates routing ID and ≤64 deposit IDs, removes matching records, records
  bounded tombstones (canonical record hash + expiry) so retried deposits after lost ack
  return duplicate instead of re-enqueueing; returns deleted count; idempotent. Tombstone
  cap evicts earliest-expiring tombstones (bounded memory; idempotency best-effort under
  pressure).
- **Server loop**: bind TCP, spawn accept loop; per connection semaphore `max_connections`
  (drop excess), read one length-prefixed frame bounded by request cap with timeout (if
  length > cap or non-JSON/unknown request send typed `Error` when possible then close),
  dispatch, write response frame bounded by response cap, close. Accept errors back off.
  Malformed/oversize requests never panic or allocate beyond cap.
- **Quota/DoS tests**: per-mailbox/global record/byte quotas, routing-ID cap, tombstone
  eviction, expired purge, oversize frame/malformed/unsupported version, fetch/ack limits,
  duplicate/conflict, server continues after bad clients.
- **M6**: Concierge replaces in-memory queue with durable/TLS/QUIC deployable service
  speaking this protocol; Task 6 does not claim production readiness for the reference
  server.

### 4.4 Sender durable outbox + delivery outcomes

- **Store schema v5** adds `postbox_outbox`:
  ```sql
  CREATE TABLE postbox_outbox (
    message_id TEXT PRIMARY KEY,
    relationship_id TEXT NOT NULL REFERENCES relationships(id),
    generation INTEGER NOT NULL,
    routing_id TEXT NOT NULL,
    deposit_id TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    record_json TEXT NOT NULL,           -- full sealed record while pending; '' after deposit
    state TEXT NOT NULL CHECK (state IN ('pending','deposited','withdraw_pending')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at_ms INTEGER NOT NULL,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(routing_id, deposit_id)
  );
  CREATE INDEX idx_postbox_outbox_state_next ON postbox_outbox(state, next_attempt_at_ms);
  CREATE INDEX idx_postbox_outbox_rel ON postbox_outbox(relationship_id, state);
  ```
  Migration v4→v5 creates the table/indexes; v0–v3 paths chain through v4→v5; migrations
  tests for fresh schema and preserved rows. Store methods: enqueue (quota: max 32 rows
  per relationship, 256 total across pending/deposited/withdraw_pending; error
  `StoreError::PostboxOutboxFull`), list pending due, mark deposited (clear `record_json`),
  record failure (attempts+1, next_attempt, last_error), mark/withdraw, expire/delete
  returning summaries, cancel inactive/generation-mismatch pending rows, counts.
  No ciphertext in audit/logs; SQLite is local at-rest storage like messages.
- **Daemon options**: `DaemonOptions::with_postbox(Arc<dyn PostboxApi>)` (stored in
  `DaemonInner`); `Daemon::postbox_enabled() -> bool`, `postbox_outbox_counts()`.
- **Delivery attempt**: existing direct `deliver_envelope` stays first. New helper
  `deliver_or_queue(peer, envelope, now) -> DeliveryOutcome::{Direct{duplicate_ack},
  Queued{expires_at_ms}}`:
  1. Try direct; on success return Direct.
  2. Queue only if Postbox configured, relationship still active/same id/generation, and
     direct error is unreachable-class: `MissingPeerAddress`, `Timeout`, or
     `Transport(Io|Timeout|Closed|Iroh)` (never queue invalid/identity/signature/
     unsupported errors or `PeerRejected`).
  3. Seal record (using passed `now`), enqueue outbox row, audit
     `postbox_queued {rel_id, message_id, expires_at_ms, origin}`? Actually
     `draft_queued {rel_id, message_id, trigger, origin, mode?, expires_at_ms}` is the
     pipeline outcome audit; plus immediate deposit attempt:
     - deposit success (or duplicate) → mark deposited/clear ciphertext, audit
       `postbox_deposited {rel_id, message_id, attempts}`.
     - deposit error → record attempt/backoff (`POSTBOX_RETRY_BASE_MS = 5_000`,
       `POSTBOX_RETRY_MAX_MS = 3_600_000`: `next = now + min(BASE * 2^(attempts-1), MAX)`),
       audit `postbox_deposit_failed {rel_id, message_id, attempt}`; row stays pending.
     Return `Queued { expires_at_ms }` once the local outbox row is durable; even if relay
     is currently unreachable.
  4. On enqueue failure (quota/seal) return the failure (and audit
     `postbox_queue_failed`); no silent drop.
- **Pipeline outcomes**:
  - `SubmitOutcome` gains `Queued { message_id }`; `ResolveOutcome` gains `Queued
    { message_id }`.
  - Direct send (`send_direct_draft`), Mediated reviewer allow, and approval resolution
    all call `deliver_or_queue`. On Queued: store outbound message locally, audit
    `draft_queued` (plus `cited_rule_ids`/`approval_id` context as appropriate), return
    Queued; do **not** audit `draft_sent` (that remains direct peer-ack only). Approval
    resolution finishes the claim/approval as approved when durably queued; failures
    still release the claim.
  - Human/MCP drafts unaffected unless configured Postbox + unreachable peer. Existing
    no-Postbox behavior/tests unchanged.
- **Drain (`Daemon::drain_postbox_outbox(now)`)**:
  1. Expire rows with `expires_at_ms <= now` (any state): delete, audit
     `postbox_outbox_expired {rel_id, message_id}` (for pending/deposited/withdraw).
  2. Reconcile pending/deposited/withdraw rows against current relationship: require
     active relationship, same id, matching `generation`, `chat.send` capability still
     present? (generation/active/id; capability re-checked too). Inactive/mismatched:
     pending → delete + audit `postbox_outbox_cancelled {rel_id, message_id,
     reason:"relationship_inactive"}`; deposited → mark `withdraw_pending`.
  3. For `withdraw_pending`: call `client.ack(routing_id, [deposit_id])`; success (any
     deleted count) → delete row, audit `postbox_withdrawn {rel_id, message_id}`; failure
     → increment attempt/backoff (audit `postbox_withdraw_failed`), retry until expiry.
  4. For pending due rows (`next_attempt_at_ms <= now`, limit 16): retry deposit. Success
     → deposited (clear record), audit `postbox_deposited`; duplicate from relay treated
     success; failure → attempts+1/backoff/audit `postbox_deposit_failed`.
  5. Report `PostboxDrainReport { expired, cancelled, withdrawn, deposited, deposit_failed,
     withdraw_failed }`; no error for individual relay failures (audited); error only
     configuration/store/API misuse.
- **Revocation/one-live-link**: recipient acceptance always re-reads active relationship
  and generation; sender drain reconciles inactive/superseded relationships and withdraws
  deposited records best-effort. `revoke()`/re-pair is synchronous/local; queued records
  are not instantaneously erased from a remote blind relay, so the spec documents that
  recipient-side verification is the hard block and sender withdrawal happens on the next
  drain/poll (existing local-revocation semantics, analogous to messages already in
  flight). Tests cover: pending outbox cancelled before deposit; deposited record
  withdrawn on sender poll; recipient revoked before poll never accepts; re-pair/generation
  mismatch rejected.

### 4.5 Recipient polling, ingest, auto-draft, ack

- `Daemon::fetch_postbox(now)` (requires Postbox configured):
  1. List active relationships (revoked/expired skipped). For each relationship derive
     routing window from local X25519 secret + pinned peer X25519 pub + rel_id +
     generation + `now` (≤6 IDs).
  2. `client.fetch(&routing_ids)`; on error audit `postbox_fetch_failed {rel_id}` and
     count; continue other relationships.
  3. For each returned record:
     - routing_id not in requested set → audit `postbox_rejected {rel_id,
       reason:"routing_mismatch"}`, count rejected, do not ack.
     - open/decrypt/validate (`open_record` with window + `now`); failure → audit
       `postbox_rejected {rel_id, reason: "decrypt_failed"|"expired"|"invalid_record"|"invalid_plaintext"}`
       (`invalid_plaintext` added by protocol v3),
       count rejected, ack delete (terminal rejection frees mailbox; lost ack retries).
     - verify envelope against freshly loaded relationship via new
       `verify_inbound_postbox_envelope(local_agent_id, stored, envelope, now)` (same
       field/pin/generation/active/signature/basic/expiry checks as direct
       `verify_inbound_envelope`, no transport channel check because AEAD key context
       authenticates peer X25519 possession; envelope Ed25519 signature authenticates
       author). Failure → audit `postbox_rejected` + `inbound_rejected` with code reason
       (`relationship_inactive`, `generation_mismatch`, `invalid_signature`,
       `invalid_envelope`, `expired`), count rejected, ack delete.
     - accepted: shared ingest helper (extracted from `accept_inbound`):
       assess inbound flags → `insert_message` (dedupe) → audit `message_received` /
       `message_duplicate` → `inbound_flagged` when inserted+flagged → audit
       `postbox_received {rel_id, message_id, duplicate}`. Then `client.ack(routing_id,
       [deposit_id])`; success increments acked; failure audits `postbox_ack_failed` and
       increments ack_failed (record redelivered next fetch; dedupe + re-ack). Duplicate
       inserts audit `message_duplicate`, no re-audit `inbound_flagged`, no second
       auto-draft.
     - Auto-draft: if inserted && `auto_draft_enabled()`, reuse
       `auto_draft_suppression_for_turn` (Direct first then `inbound_flags`); suppressed
       audits `broker_suppressed`; otherwise spawn detached `auto_draft_inbound` with the
       same guards as direct accept. Flagged Postbox inbound therefore cannot auto-draft,
       and Postbox inbound gets identical force-hold/tool-denial behavior via latest
       inbound context.
  4. Report `PostboxFetchReport { relationships, fetched, accepted, duplicates, rejected,
     acked, ack_failed, fetch_failed }`.
- `Daemon::poll_postbox(now)`: requires configured; runs drain then fetch; returns
  `PostboxPollReport { drain, fetch }` (Serialize). `serve` background loop calls it on
  start and every `PEERGENT_POSTBOX_POLL_SECS` (default 30 s, validated 1..=3600);
  `peergent postbox poll` runs once and prints JSON report; `status`/`doctor` expose
  `postbox_mode: "on"|"off"` and outbox counts (`pending`, `deposited`,
  `withdraw_pending`). MCP `peergent_status` adds `postbox_mode` and
  `postbox_outbox_pending` (no new tools). `revoke`/supersede keeps local semantics and
  drain reconciles/withdraws.
- **Direct vs Postbox verification refactor**: factor
  `verify_inbound_envelope` into channel identity check + shared field/pin/generation/
  state/signature/expiry verification; add
  `verify_inbound_postbox_envelope(local_agent_id, stored, envelope, now)` reusing the
  shared portion (pub(crate) or pub for tests). Factor store/audit ingest from
  `accept_inbound` to share with Postbox fetch; direct `accept_inbound` ack/order/dedupe
  behavior and all existing tests unchanged.

### 4.6 Audit events (codes/counts only; never plaintext/ciphertext/routing IDs)

Sender/pipeline:
- `draft_queued {rel_id, message_id, trigger?, mode?, origin?, expires_at_ms}` (parallel
  to `draft_sent`; trigger `direct` / `reviewer_allow` / `approval`).
- `postbox_queued {rel_id, message_id, expires_at_ms}` (outbox row durable).
- `postbox_deposited {rel_id, message_id, attempts}`.
- `postbox_deposit_failed {rel_id, message_id, attempt}`.
- `postbox_outbox_expired {rel_id, message_id}`.
- `postbox_outbox_cancelled {rel_id, message_id, reason}`.
- `postbox_withdrawn {rel_id, message_id}` / `postbox_withdraw_failed {rel_id,
  message_id, attempt}`.

Recipient:
- `postbox_received {rel_id, message_id, duplicate}`.
- `postbox_rejected {rel_id, reason}` (stable codes; no envelope/ciphertext/raw text).
- `postbox_fetch_failed {rel_id}` / `postbox_ack_failed {rel_id, message_id}`.
- Existing `message_received`/`message_duplicate`/`inbound_flagged`/`inbound_rejected`/
  `broker_suppressed` apply identically.

### 4.7 CLI/MCP/status/config

- CLI env: `PEERGENT_POSTBOX_URL` (optional; `tcp://host:port`, validated before daemon
  operations; no credentials/path/query), `PEERGENT_POSTBOX_POLL_SECS` (optional, default
  30, 1..=3600; error if set without URL? allow only with URL or ignore? reject invalid).
- `open_daemon` builds `TcpPostboxClient` + `PostboxOptions` when URL set;
  `DaemonOptions::with_postbox`.
- `peergent postbox poll` (human/agent CLI; no TTY needed? It fetches messages into local
  store but prints only counts; safe local operation; no raw content) prints
  `PostboxPollReport` JSON; errors if Postbox not configured.
- `peergent serve`: when enabled, spawns background poll loop (initial poll then interval;
  Ctrl-C exits) alongside existing inbound loop; startup print mentions postbox polling;
  no raw message print duplication? Message arrives audited; CLI serve currently prints
  direct inbound JSON; Postbox background poll doesn't print raw messages (keeps output
  simple; `inbox` shows messages). Document.
- `status`/`doctor` JSON: `postbox_mode`, `postbox_outbox` counts (pending/deposited/
  withdraw_pending). MCP `peergent_status`: `postbox_mode`, `postbox_outbox_pending`;
  instructions/descriptions mention Postbox status is informational; no new tools (six
  unchanged). `peergent_send_draft` handles `Queued` status (`status: "queued"`).
- CLI send/approve/deny printing: Send Queued JSON/status; Approve Queued message;
  existing Held/Denied/Sent unchanged.

## 5. Tests and exit evidence

- `peergent-crypto`: postbox routing/sealing tests (§4.2).
- `peergent-postbox` unit/integration: record/request validation, framing limits,
  queue idempotent deposit/duplicate/conflict, fetch/ack/tombstone/expiry/quota/DoS
  bounds, client/server roundtrip and malformed clients, endpoint parsing, proxy/relay
  inspection (relay sees no plaintext).
- `peergent-store`: v4→v5 migration + fresh schema, outbox enqueue/quota/list due/mark
  deposited/failure/backoff/expire/cancel/reconcile/counts; existing migrations/audit
  chain preserved.
- `peergent`: PostboxOptions/status; two-daemon offline→online delivery (A offline send
  → Queued/deposited, B poll accepts and acks, message content verified, A outbound
  stored, audit chain valid, duplicate poll no duplicate); direct delivery still preferred
  when B online (no Postbox queue); ciphertext-only recording TCP proxy between A/client
  and real PostboxServer asserting plaintext canary never appears in frames/records;
  expiry (outbox pending expiry + server TTL expiry via injected clock); duplicate
  retry/dedupe with flaky ack client (stored once, duplicate audit, no second auto-draft,
  ack eventually succeeds); revocation (pending outbox cancelled, deposited withdrawn,
  recipient revoked before poll never accepts, re-pair/generation mismatch rejected);
  flagged Postbox inbound suppresses auto-draft and audits `inbound_flagged`; approval
  held draft resolution queues via Postbox; quota full error no silent drop; audit events
  contain no plaintext/ciphertext/routing IDs; status counts.
- CLI: env validation/URL parse, `postbox poll` JSON/report, status/doctor fields,
  MCP status fields + six-tool cap unchanged, send queued output; CLI serve compile smoke.
- Docs: PROTOCOL (Postbox section, constants, wire JSON, crypto/AAD, retry/TTL/audit
  events), THREAT_MODEL (Postbox blind relay who-can-see/metadata table, tamper/replay/
  revocation/expiry/DoS/bypass residuals, static key/forward secrecy + TCP metadata
  residual, M6 Concierge), README, ROADMAP (M2 Task 6 delivered, M2 exit gate met,
  current state), main design spec, ADAPTERS (MCP field note), CHANGELOG, this spec +
  plan, test counts everywhere.
- Verification: fmt/clippy `-D warnings`/workspace tests debug + release/release build/
  CLI + MCP smoke/link check/old-token grep/diff check; independent implementation/
  security review + focused re-reviews until clean; CI ubuntu green; shipped in
  `v0.1.0-alpha.2` at the M2 milestone gate (`v0.1.0-alpha.1` remains at `8372284`).

## 6. Known limitations / residuals

- Relay sees routing IDs (rotating 24 h, batch queries reveal grouping), deposit IDs,
  ciphertext lengths, expiry timestamps, and client IP/timing; there is no title/subject
  metadata. Plain TCP exposes these to the network path until M6 TLS/QUIC Concierge.
- No forward secrecy against recipient X25519 static key compromise for records still
  queued (≤72 h TTL); sender static key compromise does not decrypt record contents
  (ephemeral sender key) but can reveal routing IDs/metadata. Hybrid PQ/ratchet M3.
- No cryptographic delivery receipt; `Queued` means durable local outbox/relay
  acceptance, not recipient receipt. Relay can drop/withhold records (availability
  attack) or replay until expiry; recipient dedupe/expiry checks bound effect. "Effective
  exactly-once" = idempotent deposit/ack + local message-id dedupe + terminal rejection
  ack, not network exactly-once.
- Reference relay is in-memory and not production/TLS; deployable durable Concierge is
  M6. Relay tombstones/idempotency are best-effort under cap pressure.
- Revocation is local (existing model): recipient verification is the hard block; sender
  withdrawal of already-deposited records is best-effort on next drain/poll; there is no
  remote revocation push. Expired queued messages are not delivered and sender audits
  expiry.
- Polling-based best-effort wake only; no push, background daemon service, or mobile
  wake. Record size reveals approximate envelope size; file parts remain metadata only.
- Multi-device synchronization/key recovery remains M3; only one live relationship per
  peer (existing invariant) is pinned for Postbox.

## 7. Builder check / open decisions resolved

- Transport choice: raw TCP framed JSON (no new server HTTP dependency); M6 Concierge
  adds TLS/QUIC/durable service. No new crates beyond workspace (`async-trait`,
  `peergent-crypto`, tokio already present).
- Encryption choice: static-DH routing IDs + per-message ephemeral X25519 +
  XChaCha20Poly1305; avoids sender static key decrypting stored ciphertext and keeps
  relay blind; documented recipient-key FS residual.
- Outcomes: explicit `Queued` variants rather than overloading `Sent`.
- Scope: reference relay in-memory for Task 6; production deployable service explicitly
  M6 per roadmap.

## 8. As-built notes (post-review)

### Design/plan builder-check

- Writing the implementation plan surfaced and fixed a cryptographic binding bug before
  coding: the AAD includes the per-message ephemeral public key, so `postbox_seal/open`
  take structured `PostboxAadFields` and derive AAD internally rather than accepting raw
  caller AAD (which could omit/misbind the ephemeral pub). Pinned vectors cover routing ID,
  message key, AAD, and deterministic ciphertext.
- The design review (`ses_d46bf764effen1CRIBItrgUozj`) found no Critical/architectural
  blocker; its 17 Important + Minor findings were folded into binding §9 resolutions
  (routing-window saturation/≤6 IDs; exact byte layouts/vectors/AAD and recipient context
  sources; AEAD-vs-Ed25519 authentication boundary + forged-envelope test; atomic
  commit/approval/rollback; serialized CAS drain/withdraw/tombstone semantics; paused
  suspension; exact queueable/Postbox error classification; `Queued` propagation/broker/
  ACP/auto-draft chain; audit success/failure contract; typed verification + ingest parity
  + ack-independent auto-draft; clocks/deadlines/fail-fast/background poll; one Fetch per
  relationship + client response validation; enqueue purge/idempotency; docs/M6
  reconciliation; expanded test matrix; CLI/MCP/config minor decisions).

### Implementation as-built (TDD)

- Implemented in TDD order: `peergent-crypto::postbox` → new `peergent-postbox` crate
  (protocol/frame/error/endpoint/client/seal → queue/server + mock-server validation) →
  store schema v5 + outbox transactions/CAS/reconcile → daemon delivery/outbox +
  drain/fetch/poll + typed verification/ingest parity + `Queued` propagation → CLI/MCP
  env/command/background poll/status/queued JSON. The workspace test count grew from 237
  to **317** (all debug + release green); every new suite ran RED before implementation
  and GREEN after, with clippy `-D warnings` and fmt clean at each layer.
- Deviations/clarifications from the plan:
  - `NewPostboxOutbox` carries the signed `MessageEnvelope` so the atomic commit can
    insert the outbound `messages` row in the same SQLite transaction (the plan's field
    list omitted it). Envelope context (`id`, `rel`, `generation`, `to == peer_agent_id`)
    is verified against the relationship in the transaction (`RelationshipMismatch`).
  - `commit_queued_postbox` purges expired outbox rows at transaction start (before
    existing-row reuse/quota) so an expired row is never reused or counted; rollback
    methods require a still-`pending` row and take no `now_ms` argument.
  - `list_due_postbox_outbox` excludes paused/inactive/generation-mismatched/space-only
    relationships in SQL; `list_withdraw_postbox_outbox` also excludes paused links so
    `Paused` truly suspends all network actions; expiry still deletes rows in any state.
  - The delivery helper is named `deliver_with_postbox` (returns internal
    `DeliveryOutcome::{Direct{duplicate},Queued{message_id,expires_at_ms}}`); immediate
    commit + deposit share the drain locks. If another process holds the OS lock, the row
    is still committed and immediate deposit is skipped (stays pending); if the in-process
    lock is held, delivery awaits it and drains skip instead.
  - `SubmitOutcome::Queued` and `ResolveOutcome::Queued` include `expires_at_ms` in
    addition to `message_id` (matching `BrokerDraftOutcome::Queued` and CLI/MCP output).
  - Server/client error splits: an oversize request frame whose length prefix is readable
    returns `error/invalid_request` then closes; oversize decoded ciphertext returns
    `record_too_large`. Top-level request `v != 1` returns `unsupported_version` before
    strict shape parsing (future-version clients with unknown fields); record `v != 1`
    returns `unsupported_version`; missing/non-numeric `v` is `invalid_request`. Client
    local request validation maps invalid local requests/records to `Server(code)`.
  - `postbox_ack_failed` emits `message_id: null` when the ack concerns an unopened/
    unverified record (message id unknown); verified records carry the envelope id.
  - `fetched` counts records processed from client responses; `accepted` counts newly
    inserted messages, `duplicates` counts valid duplicates (`fetched = accepted +
    duplicates + rejected` for processed records). On a transport ack failure, remaining
    records in the current batch are still ingested/verified locally but acks are skipped
    and later relationships are not fetched (fail-fast, redelivered/acked next poll).
  - `postbox_queue_failed` (immediate seal/commit/permanent-deposit failure) is an
    additional audit event beyond §4.6; drain permanent/Expired deletes only the outbox
    row and keeps the local outbound message as history.
  - `verify_inbound_envelope` keeps the existing `DaemonError` variants/messages via
    `InboundVerifyError::into_daemon_error`; `verify_inbound_postbox_envelope` returns the
    typed codes. `CoreError` is not `Clone`, so `InboundVerifyError` is `Debug + PartialEq
    + Eq` without `Clone`.
- Verification (before independent review): `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean; 313 workspace tests
  debug + release green; release build OK; CLI/MCP smoke; 30 local markdown links checked,
  0 broken; tracked-tree old-token grep 0; `git diff --check` clean.

Release: shipped in `v0.1.0-alpha.2` (M2 milestone tag; M2 exit gate met).

### Independent review rounds

- **Independent implementation/security review #1** (`ses_d4680ae00ffejvaCjoh0KL1yac`,
  read-only over full diff/spec/tests; independently recomputed routing-ID/message-key/AAD
  vectors in Python): **no Critical, no Important, 8 Minor**. All 8 fixed:
  1. *Stale main design spec “current state” paragraph* (still said Task 6 next) → updated
     to Tasks 4–6 delivered / M2 exit gate met / no per-task tag.
  2. *Review-log consistency* (ROADMAP/CHANGELOG said review closed while spec/plan said
     pending) → actual round logs recorded here and in plan As-built; final wording
     reconciled after the focused re-review.
  3. *Rollback deleted a pre-existing outbound message row* (violating “delete only if
     newly inserted”) → `rollback_queued_postbox_approval` gained `delete_message`;
     daemon passes `message_inserted` for both approval/non-approval rollback; store tests
     cover pre-existing message preservation for both paths; docs synced.
  4. *Queue-enqueue purge of expired outbox rows was silent* (store commit deleted expired
     rows with no audit) → daemon queueing path now calls `expire_postbox_outbox(now)`
     and audits each `postbox_outbox_expired` under the drain locks before reuse/commit
     (store commit still purges for direct store API contract); new flow test asserts
     old row purged+audited and new row deposited.
  5. *Incorrect crypto rationale comment* on `verify_inbound_postbox_envelope` (claimed
     key context authenticates possession) → reworded: no channel binding; AEAD context
     binds peer static pub/agent/rel/gen; authorship is solely the pinned Ed25519
     signature + relationship/generation/state/expiry checks.
  6. *`DaemonError::Postbox(String)` discarded structured codes* → now
     `DaemonError::Postbox(#[from] PostboxError)`; rejection/transport/seal errors carry
     typed `PostboxError`/`PostboxErrorCode`; tests assert typed variants (oversize
     `RecordTooLarge`, `Expired`, `Conflict`, `InvalidRecord`, `QuotaExceeded`).
  7. *No runnable reference relay for local use* → added
     `crates/peergent-postbox/examples/relay.rs`
     (`cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000`) and documented
     it in README/PROTOCOL/CHANGELOG as local/private/testing scope (M6 Concierge remains
     deployable).
  8. *Missing drain permanent/corrupt and ack-skip batch tests* → added 4 `postbox_flow`
     tests: queue-enqueue expiry audit, drain permanent deposit + permanent withdraw
     cancellation, corrupt `record_json` cancellation without deposit, and transport ack
     failure skipping remaining acks while ingesting the whole two-record batch (plus
     redelivery dedupe/ack next poll). `rusqlite` added as a peergent dev-dependency for
     the corrupt-record test.
- Post-fix verification: 317 workspace tests debug + release; `cargo fmt --all --
  --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean (including
  the new example target); release build, CLI/MCP smoke, links, old-token grep,
  `git diff --check` clean.
- **Focused re-review** (`ses_d4680ae00ffejvaCjoh0KL1yac`, read-only over the 8 fixes and
  regressions): **no Critical, no Important, no new Minor; all 8 prior Minor findings
  verified resolved.** Reviewer independently re-ran the debug workspace suite (317
  tests), `clippy --workspace --all-targets -D warnings`, example clippy/build/runtime
  (`examples/relay.rs` bound `127.0.0.1:0`, printed the local-scope banner, exited 0 on
  SIGINT), `fmt --check`, `git diff --check`, 27 local links (0 broken), old-token grep,
  and inspected the four new tests for non-tautological assertions. Non-blocking note:
  daemon-level propagation of `message_inserted=false` to rollback is covered at the
  store-contract level rather than by an additional daemon test (not a defect). Docs
  review statuses were updated to final clean after this round; final CI is watched on
  the pushed `main` commit (recorded in the ignored M2 SDD ledger).

## 9. Design review resolutions (binding amendments)

The builder-check review found no architectural blocker and 17 important ambiguities/defects;
these resolutions are binding over earlier prose where they differ.

1. **Routing window arithmetic (§4.2 corrected above):** `epoch = now / EPOCH`; window
   `[base.saturating_sub(PAST_EPOCHS) ..= base.saturating_add(FUTURE_EPOCHS)]`, at most 6
   IDs, assert `<= POSTBOX_MAX_FETCH_ROUTING_IDS=8`, never truncate; minute-by-minute sweep
   test across boundaries including `now=0/1_000`.
2. **Exact byte encodings (§4.2 corrected above):** u32 BE length-prefix, BE fixed-width
   integers, raw decoded IDs in AAD, explicit recipient context sources, exact expiry
   predicates, strict JSON plaintext (field order irrelevant because AAD does not cover raw
   plaintext JSON), published hex test vectors.
3. **Sender authentication (§4.2 corrected above):** AEAD authenticates recipient/context,
   not sender; Ed25519 envelope signature + pinned relationship is the only authorship
   proof; add forged-envelope test expecting rejection/ack/no store/no auto-draft.
4. **Atomic queue commit + idempotent retry:** one immediate SQLite transaction is the
   durable commit point:
   - New store transaction methods:
     `commit_queued_postbox(item, now)` checks relationship active + same id/generation +
     `chat.send`, purges expired outbox rows, returns existing row if `message_id` already
     exists with identical relationship/generation (idempotent retry; never re-seals a new
     record), rejects conflicting reuse, checks outbox quota, inserts outbound `messages`
     row + `postbox_outbox` row atomically.
     `commit_queued_postbox_approval(item, approval_id, claim_id, now)` does the same plus
     verifies claim fence/status `sending` and finishes the approval `approved` in the same
     transaction; lost claim/inactive rolls back everything.
   - Order in delivery code: direct attempt → seal → atomic commit → immediate deposit
     attempt → audits. If immediate deposit returns retryable error: row stays pending,
     audits `postbox_queued` + `draft_queued` + `postbox_deposit_failed`, return Queued. If
     success/duplicate: mark deposited/clear record, audits `postbox_queued` +
     `postbox_deposited` + `draft_queued`, return Queued. If permanent/Expired rejection:
     rollback transaction (`rollback_queued_postbox` deletes message row if newly inserted
     and deletes outbox row; `rollback_queued_postbox_approval` additionally resets the
     approval to `pending`, clears claim/resolved fields), audit `postbox_queue_failed`,
     return error; nothing is delivered/queued. "Durably queued" = atomic commit
     succeeded; a post-commit audit write failure is handled like existing audit failures
     and retries reuse the existing row/message.
   - Outbox rows created by approval resolution use deterministic `approval_message_id`;
     simulated crash/re-resolution finds the existing row/message idempotently.
5. **Drain serialization + CAS safety:** `DaemonInner` has an in-process
   `tokio::sync::Mutex<()>` drain lock plus a non-blocking cross-process OS lock file
   (`{data_dir}/postbox-drain.lock`, same pattern as approval lock); if either is busy, skip
   drain this poll (`drain_skipped: true`) and still fetch. All row transitions use CAS
   (`UPDATE ... WHERE message_id=? AND state=?`, re-read on 0 rows). Pending rows are
   **never deleted directly** on cancel/revoke: transition `pending|deposited ->
   withdraw_pending`; the ack path creates a tombstone and then deletes the row. Deposits
   are serialized per drain; a revoke during an in-flight deposit marks withdraw_pending so
   the late landing is withdrawn/tombstoned on the same/next drain (no orphan).
6. **Paused relationships:** `Active` deposits/fetches; `Paused` suspends rows (no deposit,
   no withdraw/cancel; expiry still deletes at TTL because records expire at the relay
   too); `Revoked`/`Expired`/superseded id/generation mismatch or missing `chat.send`
   cancels/withdraws. Recipient fetch only polls `Active` relationships.
7. **Ack/tombstone semantics:** `Ack` creates a tombstone for **every** `(routing_id,
   deposit_id)` in the request (deleted record or not): known record keeps canonical
   record hash + its expiry; unmatched ID gets a negative tombstone (hash `None`) with
   expiry `min(now + MAX_TTL + SKEW, ...)` = `now + MAX_TTL + SKEW`. Deposit checks
   tombstones first: matching hash → `Deposited{duplicate:true}`; negative tombstone →
   `Deposited{duplicate:true}` (no-op, late deposit not enqueued); differing hash →
   `Conflict`. Tombstones capped (4096 default), earliest-expiring evicted; idempotency is
   best-effort under cap pressure. Tests: ack-before-deposit, duplicate ack, ack/deposit
   race, tombstone eviction then re-deposit. **Unauthenticated-relay residual:** any client
   reaching the port can fetch/ack/delete known 128-bit routing/deposit IDs (visible on
   plain TCP) and anonymous clients can exhaust global quotas; M6 admission tickets/TLS
   mitigate; reference relay is local/private/testing scope.
8. **Queueable direct errors:** add `DaemonError::TransportDisabled` for the iroh-disabled
   case (replacing the `InvalidRequest` string) and a pure
   `is_postbox_queueable_delivery_error(&DaemonError) -> bool`: true only for
   `MissingPeerAddress`, `Timeout`, `TransportDisabled`, and
   `Transport(Io|Timeout|Closed|Iroh)`. Never queue `RemoteKeyMismatch`, `Protocol` (peer
   `Error` replies), `Crypto`, `Json`, `Core`, `Store`, `Noise`, `MessageTooLarge`,
   `InvalidAddress`, other `InvalidRequest`, or `PeerRejected`. Tests: mixed TCP+iroh
   endpoints with iroh disabled + offline fallback queues; peer Error reply does not queue.
9. **Deposit/withdraw error policy + `PostboxError`:** define
   `PostboxError::{Endpoint, Io, Timeout, FrameTooLarge, Protocol, ConnectionClosed,
   Server(PostboxErrorCode)}`. Retryable only: Io, Timeout, ConnectionClosed, Protocol
   (malformed relay response), Server(QuotaExceeded|InternalError); `Expired` deletes row
   + audits `postbox_outbox_expired`; permanent (`InvalidRecord`, `RecordTooLarge`,
   `UnsupportedVersion`, `Conflict`, `InvalidRequest`, `TooManyRoutingIds`) deletes row +
   audits `postbox_outbox_cancelled {reason:"permanent_rejection"}`; withdraw permanent
   failure drops row + audit `postbox_outbox_cancelled`; backoff
   `BASE * 2^min(attempts-1,31)` saturating capped at MAX; attempt counter u32 saturating.
10. **`Queued` propagation + auto-draft chain guard:** add
    `BrokerDraftOutcome::Queued { message_id, expires_at_ms }` (`status: "queued"`), map
    from `SubmitOutcome::Queued`; update `AcpAsk`/broker/ACP prompt outputs, CLI
    `broker_ask_json`/`acp_ask_json`, MCP send_draft output, audits `broker_drafted`/
    `acp_drafted` outcome `"queued"`. `auto_draft_suppressed_reason` treats last outbound
    `broker_drafted` audit `outcome == "sent" || outcome == "queued"` as a chain-starter.
    Add tests for queued broker/ACP ask JSON/status and suppression.
11. **Audit contract:** emit `draft_delivery_failed`/`approval_delivery_failed` only when
    the overall delivery outcome is an error (no queue fallback, non-queueable error, or
    enqueue/permanent failure before durable queue). Queued success emits
    `postbox_queued` + `draft_queued` (+ `postbox_deposited` or `postbox_deposit_failed`)
    and never `draft_sent`/`approval_delivery_failed`. Updated event list in §4.6 applies.
12. **Typed verification + ingest parity + ack independence:** internal
    `InboundVerifyError` enum (`RelationshipInactive`, `RelationshipMismatch`,
    `SenderMismatch`, `RecipientMismatch`, `GenerationMismatch`, `ChannelMismatch`,
    `InvalidEnvelope`, `Expired`, `InvalidSignature`) with stable `code()` reasons
    (`relationship_inactive`, `relationship_mismatch`, `sender_mismatch`,
    `recipient_mismatch`, `generation_mismatch`, `channel_mismatch`, `invalid_envelope`,
    `expired`, `invalid_signature`). Direct `verify_inbound_envelope` keeps existing
    `DaemonError` messages via Display; Postbox maps codes into `postbox_rejected` +
    `inbound_rejected` audits (no raw text). Shared ingest helper returns `(inserted,
    assessment, stored)`; both direct and Postbox run inbound assessment/insert/audit
    identically. Auto-draft spawn depends only on `inserted && auto_draft_enabled()` and
    suppression helper, **not** ack success; Postbox spawns after local ingest before the
    (possibly slow/failing) ack; lost ack redelivery is duplicate and never re-spawns.
13. **Clock + bounded network attempts:** `PostboxQueue`/`PostboxServer` accept an
    injectable clock (`start_with_clock(bind, config, Arc<dyn Fn() -> u64 + Send + Sync>)`);
    default uses system time. Document clocks within ±SKEW; larger skew makes records
    Expired/rejected (residual). `TcpPostboxClient` wraps connect+write+read in one total
    IO deadline (configurable `PostboxClientConfig { io_timeout_ms }`, default 10s; tests
    use short timeout). Drain/fetch fail fast: after first transport error in a drain or
    fetch, stop remaining network attempts for that call, report/audit count, retry next
    poll. Serve Postbox poll loop runs in a separate task so inbound accept/acks are never
    delayed.
14. **Fetch batching + client response validation:** exactly one `Fetch` per relationship
    per poll (≤6 IDs); never merge windows across relationships. Client validates response
    frame ≤1 MiB, `v==1`, records count ≤8, strict record fields/canonical base64/lengths,
    unique `deposit_id`s; invalid response is `PostboxError::Protocol` before crypto/ack.
15. **Enqueue quota purge/idempotency:** enqueue transaction first deletes expired rows
    (`expires_at_ms <= now`), then checks quota (32/relationship, 256 total across pending/
    deposited/withdraw); existing `message_id` row with identical rel/generation is
    returned idempotently (no conflict/quota charge); conflicting row is rejected.
    Deposited rows occupy sender quota until expiry; relay per-mailbox quota 16 means
    further deposits retry with QuotaExceeded until recipient ack/expiry (documented).
16. **ROADMAP/docs reconciliation:** "compatible with iroh relay" means Postbox is
    transport-independent and works for iroh-only/offline peers (including when local iroh
    is disabled via TransportDisabled fallback); the reference relay is a new in-memory
    blind TCP service, not an iroh-hosted service; M6 Concierge extends the same protocol
    with durable/TLS/QUIC/admission control. Docs/THREAT_MODEL residuals add:
    unauthenticated relay API/global quota exhaustion; overlapping poll windows let the
    relay link a relationship's epochs over time; >5min clock skew; poll requires relay
    reachability; no push; `routing_mismatch` records not acked can consume fetch slots
    (availability only).
17. **Expanded tests:** all prior §5 tests plus routing-window sweep; ack-before-deposit/
    tombstone/eviction; AEAD-valid forged-signature record; low-order ephemeral/pinned
    keys; client response validation; atomic commit/rollback + idempotent re-approval;
    concurrent drain vs revoke (CAS/withdraw_pending); paused relationship; terminal/
    transient deposit errors; lost ack after terminal rejection; mixed-endpoint/iroh-
    disabled fallback; queued auto-draft chain guard and JSON/status; bounded timeout/
    fail-fast against hanging relay; serve poll not delaying inbound; CLI env errors
    (`PEERGENT_POSTBOX_POLL_SECS` without URL rejected, invalid URL fails open_daemon),
    `PostboxEndpoint` host syntax (IPv4/DNS/bracketed IPv6; public hosts allowed but
    plain TCP metadata documented), oversize plaintext after direct failure returns
    `postbox_queue_failed`/too-large with nothing stored, request/record `v` mismatch →
    `UnsupportedVersion`, MCP status field docs, routing_mismatch residual note.

**Minor config decisions:** `postbox` option is `DaemonOptions.postbox: Option<Arc<dyn
PostboxApi>>` with `with_postbox(client)` (no separate PostboxOptions struct; client
holds endpoint/timeout config). `postbox_mode` CLI exposes `"off"|"on"` + three outbox
counts; MCP exposes `postbox_mode` + `postbox_outbox_pending`. `routing_id`/`deposit_id`
canonical base64url validation; `Ack` request deposits list max 64; oversize envelope after
direct failure error is `DaemonError::Postbox` with `RecordTooLarge` code and no message/
outbox row. Builder-check verified no other blocker.
