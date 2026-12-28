# Peergent M3 Task 1 — Crypto v3 (hybrid post-quantum) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Ship protocol v3 with hybrid post-quantum key exchange (X25519 + ML-KEM-768) and hybrid signatures (Ed25519 + ML-DSA-65, both required) across TCP PQNoise, iroh TLS + mandatory responder channel auth, invites, pairing, envelopes, SAS, keystore v2, SQLite schema v6, legacy fail-closed/re-pair semantics, test vectors/FIPS KATs, fuzz/property tests, and measured performance.

**Architecture:** `peergent-core` gets `PROTOCOL_VERSION`, strict `HybridSignature`, v3 `MessageEnvelope` and read-only `LegacyMessageEnvelope`. `peergent-crypto` gets four-key `Identity`, purpose/algorithm domain-separated hybrid sign/verify, strict `PublicIdentity` v3, tri-state peer pin classification, invite v3 (`prg3`, size cap), SAS v3, keystore v2 (v1 read + migration-only KDF). `peergent-transport` replaces `snow` with `clatter` PQNoise `hybridXX` + a RustCrypto `ml-kem 0.3.8` adapter, enforces iroh `X25519MLKEM768` immediately after handshake via `noq` handshake data, bumps ALPN/exporter labels. Daemon adds `WireFrame { v:3, message }`, `ChannelHello`/`ChannelAuth` responder hybrid auth before any secret/envelope on both transports, v3 pairing transcripts, pin-state/legacy guards, transactional identity PQ migration, legacy display-only message history, legacy Postbox skip/local-cancel semantics. CLI/MCP expose `protocol_version: 3`, `key_state`/`legacy_v2`, `legacy_skipped`. Fuzz targets and OpenSSL/KAT vectors provide independent evidence.

**Tech Stack:** Rust 1.96 (edition 2024), `#![forbid(unsafe_code)]`, Tokio, serde/serde_json strict structs, base64url, ed25519-dalek, x25519-dalek, ml-kem 0.3.8, ml-dsa 0.1.3, clatter 2.3.0 (`default-features = false`), iroh/noq 1.7.0, rusqlite migrations, clap, existing crates.

**Spec:** `docs/superpowers/specs/2026-12-28-peergent-m3-crypto-v3-design.md` (including binding design-review resolutions §16).

## Global Constraints

- Apache-2.0; `#![forbid(unsafe_code)]`; `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` debug + release, release build, CLI/MCP smoke, local doc link check 0 broken, tracked legacy-token grep 0, `git diff --check`.
- Active v3 paths must never accept Ed25519-only or X25519-only authentication/fallback; both signatures/keys required. No dual-stack v2 compatibility.
- Pre-1.0 breaking changes allowed and documented; persisted data migration never silently loses data (keystore v1 readable, store v1–v5 migrate, v2 message history display-only, legacy relationships fail closed with clear re-pair error).
- No custom lattice/handshake crypto; use clatter PQNoise, RustCrypto ml-kem/ml-dsa, rustls/iroh. No new MCP tools (six-tool cap).
- Keep secrets out of Debug/audit/logs; zeroize secret seeds/temporaries; deterministic RNG seam is `cfg(test)` only.
- Exact constants/domain strings/error codes from spec §4/§6–§14; do not drift names (`prg3`, `peergent://pair#`, `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256`, prologue `peergent/transport/v3\0`, ALPN `peergent/transport/3`, exporter labels `/v3`, `SignatureDomain` prefixes, `legacy_relationship`, `key_state`, `legacy_skipped`, `pq_keys_changed`).
- Independent review + focused re-reviews until no Critical/Important; full verification; commit/push/CI green; no new tag before M3 gate (`v0.1.0-alpha.3`).

## Review Focus

- **Iroh Ed25519-only impersonation (C1):** an attacker who can forge the TLS Ed25519 EndpointId but not ML-DSA must fail `ChannelAuth` before receiving `InviteOpen`'s secret or the dialer's `Envelope`; a responder must never accept an envelope/invite before the dialer's hybrid-signed first application frame verifies. Test both Ed25519-valid/ML-DSA-invalid and ML-DSA-valid/Ed25519-invalid, wrong keys, reflected/replayed auth from other connections/roles, missing `channel_hello`, and classical TLS group.
- **Partial/corrupt pins:** every crypto/transport/Postbox entry classifies pins tri-state; one-empty/malformed rows must fail as `corrupt`/`Protocol`, never legacy or valid, on outbound, inbound, queue, fetch, drain and CLI/MCP status.
- **Legacy history + v2 ingress:** v5 message rows stay displayable after migration; active wire/Postbox ingress rejects v1/v2 envelopes with clear version/`invalid_plaintext` errors before verify/store; legacy pending outbox rows cancel locally offline; deposited rows withdraw normally.
- **Migration atomicity:** identity PQ update + audit are one transaction and idempotent on reopen; keystore v1 read derives deterministic migration-only PQ keys; fresh identities use independent OS-random seeds; no alpha.2 downgrade.
- **Transport/crypto invariants:** clatter caps/panic boundary, wrong pinned X25519 or ML-KEM rejected before msg3, prologue/protocol mismatch, iroh group check before `accept_bi`/`open_bi`, deterministic handshake transcript vector, strict base64/serde/length checks, no hidden Ed25519-only helpers.

---

### Task 1: Core v3 types (`peergent-core`)

**Files:**
- Modify: `crates/peergent-core/src/lib.rs`, `src/envelope.rs`, `src/error.rs` if needed
- Test: `crates/peergent-core/tests/core_contract.rs`

**Interfaces:**
- `pub const PROTOCOL_VERSION: u32 = 3;` (re-export).
- `pub struct HybridSignature { #[serde(default)] pub ed25519: String, #[serde(default)] pub ml_dsa: String }` with `#[serde(deny_unknown_fields)]`, `Default`, `is_empty()`; shared serialized type (no crypto dep).
- `MessageEnvelope` v3: `v: 3` from `new`; `sig: HybridSignature`; `with_signature(HybridSignature)`; `signing_bytes()` clears both sig strings; `validate_basic` rejects `self.v != 3` with `"unsupported envelope version {v}; protocol v3 requires v=3"` before other checks (keep structural limits unchanged).
- `LegacyMessageEnvelope`: strict serde read-only v1 DTO (`v`, `id`, `rel`, `generation`, `conv`, `from`, `to`, `ts_ms`, `kind`, `parts`, `in_reply_to`, `expires_at_ms`, `sig: String`) with `deny_unknown_fields`; `Display`-friendly accessors/`is_legacy_v2()` not required beyond fields.
- Version precheck helper `peergent_core::envelope_version(value: &serde_json::Value) -> Option<u64>`? No — keep wire/Postbox prechecks local to avoid unused API; core only types.

- [x] **Step 1: Write failing tests** in `core_contract.rs`: `PROTOCOL_VERSION == 3`; `MessageEnvelope::new` has v=3 and empty `HybridSignature`; `signing_bytes` round-trips both sig fields empty; `with_signature` sets both; `validate_basic` rejects v=1/v=2 with exact version message (construct via serde JSON or mutate `v`) and accepts v=3; `HybridSignature` strict serde (missing fields default empty; unknown field rejected; object expected); `LegacyMessageEnvelope` parses old v1 envelope JSON with string sig and rejects unknown fields/wrong types; core contract tests updated.
- [x] **Step 2: Run** `cargo test -p peergent-core` → RED.
- [x] **Step 3: Implement** core types/exports; update existing core tests for v3.
- [x] **Step 4: Run** `cargo test -p peergent-core` + clippy → PASS/clean.
- [x] **Step 5: Commit** `feat(core): add protocol v3 hybrid signature and envelope types`.

### Task 2: Crypto v3 (`peergent-crypto`)

**Files:**
- Modify: `Cargo.toml`, `crates/peergent-crypto/Cargo.toml` (add `ml-kem = { version = "0.3.8", features = ["zeroize"] }`, `ml-dsa = { version = "0.1.3", default-features = false, features = ["alloc", "getrandom", "zeroize"] }`), `src/identity.rs`, `src/invite.rs`, `src/keystore.rs`, `src/sas.rs`, `src/error.rs`, `src/lib.rs`
- Create: `crates/peergent-crypto/tests/v3_vectors.rs` (KAT/vectors), `scripts/verify-v3-interop.sh`
- Test: `crates/peergent-crypto/tests/crypto_contract.rs` updated + `v3_vectors.rs`

**Interfaces:**
- `SignatureDomain { Invite, PairOpen, PairConfirm, Envelope, ChannelAuth }` (with `as_str`/prefix helpers); `Identity::sign(domain, message) -> HybridSignature`; `verify_hybrid_signature(ed25519_pub: &[u8;32], ml_dsa_pub: &[u8;1952], domain, message, sig: &HybridSignature) -> Result<(), CryptoError>` (canonical b64url re-encode, lengths, Ed25519 verify_strict over purpose/alg prefix, ML-DSA strict `Signature::try_from` + verify over prefix; InvalidSignature on any failure; no Ed25519-only sign/verify exported).
- `Identity`: Ed25519 + X25519 + ML-DSA seed/signing + ML-KEM seed (cached ML-KEM encap key); `generate()` four independent OS-random seeds; `from_secret_material(ed_seed, x_secret, ml_dsa_seed, ml_kem_seed)`; `from_legacy_secret_bytes(ed, x)` migration-only KDF (domains `peergent/pq/v3/{mldsa,mlkem}-seed\0`); secret/public getters incl. `ml_dsa_seed_bytes`, `ml_kem_seed_bytes`, `ml_dsa_public`, `ml_kem_public`; zeroizing secrets, `Debug` redacts, drop zeroizes.
- `PublicIdentity` v3 (`deny_unknown_fields`) adds `ml_dsa_pub`, `ml_kem_pub`; strict decode helpers validate canonical base64/lengths, Ed25519 point (`VerifyingKey::from_bytes`), X25519 contributory check (fixed nonzero secret `was_contributory`), ML-KEM `EncapsulationKey::new_from_slice`, ML-DSA key decode; `validate()` checks display name, keys, `agent_id_for(ed,x)`.
- `PeerKeyState { Complete(PeerPublicKeys), LegacyV2, Corrupt(String) }`; `PeerPublicKeys { ed25519: [u8;32], x25519: [u8;32], ml_dsa: Box<[u8;1952]>, ml_kem: Box<[u8;1184]> }`; `classify_peer_pins(ed_b64, x_b64, ml_dsa_b64, ml_kem_b64) -> PeerKeyState` (both PQ empty + valid classical → LegacyV2; all valid → Complete; anything else → Corrupt(reason)).
- `INVITE_PREFIX="prg3"`, `INVITE_VERSION=3`, `MAX_INVITE_CODE_BYTES=32*1024`; `InvitePayload.sig: HybridSignature`; `signing_bytes` clears both; `verify` v==3/endpoints/identity/hybrid signature `SignatureDomain::Invite`; `create_invite` uses `identity.sign(Invite, ...)`, checks output len ≤ cap; `decode_invite` length cap before decode, prefix `prg1` special rejection, JSON Value version precheck (missing/v!=3 clear messages), strict typed parse, `verify`.
- `derive_sas` uses `peergent/sas/v3\0`.
- Keystore v2: `encrypt_keystore` writes version 2 payload with four secret hex fields; `decrypt_keystore` accepts v2 (v2 AAD, four-field payload) and v1 (v1 AAD/payload, `from_legacy_secret_bytes`); unknown versions/KDF/bounds/fields fail closed; keep Argon2 params/bounds.
- `channel_auth_responder_bytes(binding: &[u8;32]) -> Vec<u8>` (or in crypto? put in crypto so vectors/sign/verify share; exported) = `b"peergent/channel-auth/v3/responder\0" || binding`.
- `verify_signature` old API removed from exports/protocol paths; bump crate docs/tests.

- [x] **Step 1: Write failing tests:**
  - `identity/sign/verify` per domain: valid both; Ed25519 valid+ML-DSA mutated; ML-DSA valid+Ed25519 mutated; missing/malformed/wrong length/wrong key/non-canonical base64/swapped fields/cross-domain/cross-purpose all `InvalidSignature`; `signing_bytes`/prefix vectors; deterministic signatures repeated equal.
  - `PublicIdentity`: valid roundtrip; each field corrupted/missing/unknown; invalid Ed25519 point; all-zero/low-order X25519 pubkey; invalid ML-KEM encap key; wrong agent_id; non-canonical b64.
  - `classify_peer_pins`: complete, both-empty legacy, one-empty partial, malformed b64/length/key → Corrupt.
  - Invite v3 create/decode/verify, prefix/scheme forms; prg1 rejection exact message; payload v1/v2/missing/v3 errors; old string sig/unknown fields; tampered signature; oversize >32KiB rejected before decode; encoded invite size measured/pinned bound; signing bytes vector.
  - SAS vector `derive_sas([0x42;32])` expected digits/words + != v2 derivation.
  - Keystore v2 roundtrip preserves all four public keys; tamper/wrong passphrase/unknown fields/bad version/KDF/bounds; v1 fixture (legacy AAD/payload) decrypts to expected identity/agent_id/PQ pubs; legacy constructor vector; fresh `generate()` independent PQ keys.
  - **Mandatory FIPS 203 ML-KEM-768 + FIPS 204 ML-DSA-65 ACVP vectors** (fetch small official/RustCrypto-pinned subsets; record provenance comments; exercise keygen/encap/decap + deterministic sign/verify through exact APIs/adapter).
  - Seeded malformed-input loops for PublicIdentity/InvitePayload/HybridSignature/Invite decode (bounded lengths; no panic/unbounded allocation).
- [x] **Step 2: Run** `cargo test -p peergent-crypto` → RED.
- [x] **Step 3: Implement** identity/domain sign-verify/PublicIdentity/classify/invite/sas/keystore; remove old verify_signature; update exports/tests; write `scripts/verify-v3-interop.sh` verifying pinned Ed25519 + ML-DSA-65 signatures with `openssl pkeyutl -verify -rawin`/SPKI pubkeys over exact domain-prefixed messages; run it and record output/version.
- [x] **Step 4: Run** `cargo test -p peergent-crypto` + fmt/clippy → PASS/clean; commit `feat(crypto): add hybrid post-quantum identity, signatures, invites, and keystore v2`.
- [x] **Step 5: Publish vectors** (identity keys, hybrid sig per domain, SAS, transcript bytes, invite size) for PROTOCOL §11 during docs task.

### Task 3: Transport v3 (`peergent-transport`)

**Files:**
- Modify: root `Cargo.toml` (workspace deps: remove `snow`, add `clatter = { version = "2.3.0", default-features = false, features = ["std", "use-chacha20poly1305", "use-sha", "use-25519"] }`, `ml-kem`, `noq = { version = "1.7.0", default-features = false, features = ["rustls"] }` as needed), `crates/peergent-transport/Cargo.toml` (clatter, ml-kem, noq; drop snow), `src/lib.rs`, `src/noise.rs`, `src/iroh_transport.rs`, tests in `tests/transport_contract.rs`, `tests/iroh_contract.rs`, `tests/common/*`

**Interfaces:**
- `NOISE_PARAMS = "Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256"`; `NOISE_PROLOGUE = b"peergent/transport/v3\0"`; `MAX_NOISE_HANDSHAKE_FRAME_BYTES = 65_535`; const/test `MAX_FRAME_LEN + 16 == clatter::constants::MAX_MESSAGE_LEN`.
- Internal/exported `MlKem768` clatter `Kem` adapter (name `"MLKEM768"`, seed 64B secret, pub 1184B, ct 1088B, ss 32B; `genkey_rng` fills 64B seed; `encapsulate` validates key and uses 32B RNG m deterministic; `decapsulate` rebuilds from seed; zeroize temporaries; `cfg(test)` `DetRng` + `HybridHandshakeCore` seam).
- `NoiseStaticKeys { x25519_secret: Zeroizing<[u8;32]>, ml_kem_seed: Zeroizing<[u8;64]> }` (Debug redacted; constructor from raw secrets); `ExpectedTcpPeer { x25519: [u8;32], ml_kem: Box<[u8;1184]> }`; `NoiseListener::bind(addr, &NoiseStaticKeys)`; `connect_tcp(addr, &NoiseStaticKeys, &ExpectedTcpPeer, max_wait)`.
- `NoiseConnection`: `remote_static_x25519()`, `remote_static_ml_kem()`, `handshake_hash()`, `authenticated_peer() -> AuthenticatedPeer::NoiseHybrid { x25519, ml_kem: Box<[u8;1184]> }`; app frames 4-byte length+ChaChaPoly, 16-byte tag; clatter calls wrapped in `catch_unwind` → `TransportError::Noise(String)`; handshake payload read into empty out slice; frame cap 65,535 handshake / 65,519 app.
- 4-message handshake: dialer write msg1/read msg2 → `get_remote_static()` check both expected keys (abort `RemoteKeyMismatch` before msg3) → write msg3/read msg4 → finished/finalize → hash; responder read msg1/write msg2/read msg3/write msg4 → finished/finalize → capture remote static before finalize.
- `AuthenticatedPeer` v3 enum (`NoiseHybrid { .. }`, `IrohEd25519`) non-Copy; `TransportError::Snow` removed/renamed `Noise(String)`; `TransportListener::bind_tcp(listen, advertise, &NoiseStaticKeys)`.
- iroh: `IROH_ALPN=b"peergent/transport/3"`, exporter label/context/domain `/v3`; `ensure_hybrid_tls_group(&conn)` downcasts `noq::crypto::rustls::HandshakeData`, requires `Some(NamedGroup::X25519MLKEM768)` else closes + Protocol downgrade error; called immediately after `endpoint.connect().await` (before `open_bi`) and after acceptor handshake completion (before `accept_bi`), and required before `IrohConnection` construction; missing handshake data/None fails closed.
- Keep `TransportListener` API shape otherwise; tests update.

- [x] **Step 1: Write failing transport tests:**
  - Roundtrip hybrid handshake (client/server) with channel binding equality, both-direction app frames, empty/max frame (payload 0 and MAX_FRAME_LEN), oversize send/recv errors.
  - Pinned deterministic `hybridXX` transcript vector (fixed static keys/seeds + `DetRng`, pinned 4 messages + 32B handshake hash), locking protocol name/prologue/adapter name/layout; ephemeral freshness across sequential handshakes.
  - Wrong expected X25519 only / wrong expected ML-KEM only → `RemoteKeyMismatch` and dialer does not send msg3; responder learns initiator static keys; upper-layer mismatch detection pattern.
  - Truncated/oversize/zero handshake frames rejected before allocation; v2-like first frame (`Noise_XX_25519` bytes/prefix) rejected; malformed clatter message panics caught as typed error/no process crash; non-empty handshake payload rejected.
  - iroh: group helper accepts `Some(X25519MLKEM768)` and rejects `Some(X25519)`/`None`; existing local relay tests pass with ALPN `/3` + channel binding v3; old `/1` dial rejected; raw classical-only iroh endpoint (ring provider kx_groups=[X25519]) with ALPN `/3` rejected promptly on peergent dial and accept paths before stream/data; missing group fails closed.
  - Transport seeded malformed handshake-frame loops (and fuzz helper input functions for cargo-fuzz in Task 8).
- [x] **Step 2: Run** `cargo test -p peergent-transport` → RED.
- [x] **Step 3: Implement** adapter/noise/iroh/lib updates; remove `snow`; update transport tests/common and any compile ripples in peergent crates (minimal until Tasks 5–6).
- [x] **Step 4: Run** `cargo test -p peergent-transport` + clippy → PASS/clean; commit `feat(transport): add hybrid PQNoise TCP and iroh PQ-group channel enforcement`.

### Task 4: Store schema v6 + legacy envelope read model (`peergent-store`)

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`, `crates/peergent-store/tests/store_contract.rs`

**Interfaces:**
- `SCHEMA_VERSION = 6`; `identity` columns `ml_dsa_pub TEXT NOT NULL DEFAULT ''`, `ml_kem_pub TEXT NOT NULL DEFAULT ''`; `relationships` columns `peer_ml_dsa_pub TEXT NOT NULL DEFAULT ''`, `peer_ml_kem_pub TEXT NOT NULL DEFAULT ''`; `migrate_v5_to_v6` + chain from v1–v4; fresh schema includes columns.
- `StoredIdentity { ..., ml_dsa_pub, ml_kem_pub }`; `StoredRelationship { ..., peer_ml_dsa_pub, peer_ml_kem_pub }` (+ `is_legacy_v2()` both-empty helper); `set_identity`/`get_identity`/`upsert_relationship*`/row mapper/`RELATIONSHIP_COLUMNS` include columns.
- `StoredEnvelope { V3(MessageEnvelope), LegacyV1(LegacyMessageEnvelope) }` with `Debug/Clone/PartialEq/Eq` + accessors (`id`, `rel`, `conv`, `from`, `to`, `ts_ms`, `parts`, `kind`, `in_reply_to`, `expires_at_ms`, `generation`, `is_legacy_v2`); `StoredMessage.envelope: StoredEnvelope`; `message_from_raw` dispatches JSON `v` (3→strict v3, 1→strict legacy, else `Corrupt`); message inserts accept v3 only (`insert_message`/insert paths reject non-v3).
- `Store::migrate_identity_pq(&mut self, agent_id, ml_dsa_pub, ml_kem_pub, now_ms) -> Result<bool, StoreError>`: immediate transaction; verify identity row exists/agent matches; if both PQ cols empty update them + append audit `identity_pq_migrated` (detail e.g. `{"agent_id":..., "count":1}` no key material) atomically; if both already equal → Ok(false) no audit; if mismatched/partial → Corrupt error; commit.
- `PostboxCancelReason::LegacyRelationship` (`"legacy_relationship"`); `reconcile_postbox_outbox` uses raw `is_legacy_v2()` on relationship row (store stays crypto-free): Pending legacy row → delete row + return cancel record (never mark withdraw_pending); Deposited legacy row → mark withdraw_pending + return cancel record (existing behavior for others preserved). Add `Store::cancel_pending_postbox_outbox(&mut self, message_id: &str) -> Result<bool, StoreError>` (deletes only a `Pending` row, returns whether deleted) for daemon corrupt-pin pre-deposit cancellation; `PostboxOutboxState`/audit reasons updated.
- Identity PQ column shape rules: both empty = needs migration; both present and equal = ok; both present and different OR exactly one empty = `IdentityMismatch` error from daemon open (store `migrate_identity_pq` rejects partial/mismatched too).

- [x] **Step 1: Write failing store tests:** fresh v6 schema columns; v1/v2/v3/v4/v5 fixture migrations preserve rows and add default empty columns; v5 fixture with legacy identity row, legacy relationship row, v1 message rows (string sig) lists messages as `StoredEnvelope::LegacyV1` with intact content, new v3 message roundtrips, corrupt envelope version/JSON errors; identity/relationship PQ roundtrip/upsert; `migrate_identity_pq` fills empty + writes audit once, reopen/second call no-op/no duplicate audit, wrong agent/mismatched/partial columns error, atomicity (simulate audit failure? at least transaction rollback test via failing condition/trigger or mismatched row); v3-only insert guard; reconcile postbox legacy pending deleted locally + Deposited marked withdraw_pending + cancel reason string `legacy_relationship`; non-legacy reconcile reasons still work.
- [x] **Step 2: Run** `cargo test -p peergent-store` → RED (compile migration fixture updates included).
- [x] **Step 3: Implement** schema/migration/structs/StoredEnvelope/migrate_identity_pq/reconcile changes; update all store tests/constructors.
- [x] **Step 4: Run** `cargo test -p peergent-store` + clippy → PASS/clean; commit `feat(store): migrate schema v6 with PQ pins and legacy envelope history`.

### Task 5: Wire v3 + channel auth helpers (`peergent/src/wire.rs`, `error.rs`)

**Files:**
- Modify: `crates/peergent/src/wire.rs`, `src/error.rs`, `src/lib.rs` (exports)
- Test: unit tests in `wire.rs`, plus small helper tests in `pairing.rs` where they live

**Interfaces:**
- `WIRE_PROTOCOL_VERSION = 3`; `WireFrame { v: u32, message: WireMessage }` strict (`deny_unknown_fields`); `WireMessage` variants unchanged field names except signature fields `HybridSignature`, plus `ChannelHello {}`, `ChannelAuth { signature: HybridSignature }`.
- `send_wire`: serialize `WireFrame`, send via `conn.send_json` (or bytes) with IO timeout.
- `recv_wire`/`recv_wire_timeout`: read one framed JSON; parse `Value`; validate object + `v` (`missing wire protocol version; protocol v3 required` / `unsupported wire protocol version; protocol v3 required` / `invalid wire frame: ...`); check envelope version precheck when message `type == "envelope"` (`missing envelope version; protocol v3 requires v=3` / `unsupported envelope version {v}; protocol v3 requires v=3`); strict `WireFrame` parse (unknown fields rejected); map all to `DaemonError::Protocol`.
- `pair_open_signing_bytes(binding, secret_hash_hex)` / `pair_confirm_signing_bytes(binding, rel_id)` v3 prefixes as spec; `channel_auth_responder_bytes(binding)` (or import from crypto) returns domain + binding; `SignatureDomain` use.
- `responder_channel_auth(conn, identity, timeout) -> Result<(), DaemonError>`: read first frame (must `ChannelHello`; else protocol error/close) within timeout; send `ChannelAuth` hybrid-signed with `SignatureDomain::ChannelAuth` over `channel_auth_responder_bytes(&conn.channel_binding())`; on send/read error close + error.
- `initiator_channel_auth(conn, expected_ed25519: &[u8;32], expected_ml_dsa: &[u8;1952]) -> Result<(), DaemonError>`: send `ChannelHello`; read `ChannelAuth`; verify hybrid signature with expected keys/domain/transcript over `conn.channel_binding()`; any failure closes conn + returns `DaemonError::Protocol("channel authentication failed: ...")` (non-queueable); success only then caller may send InviteOpen/Envelope.
- `dial_authenticated_endpoints` (in daemon): same endpoint race as `dial_endpoints`, but `initiator_channel_auth` runs inside each spawned endpoint attempt before the connection is returned; a failed attempt closes that connection and the race continues with remaining endpoints (impostor cannot block fallback); all-fail returns preferred non-queueable error (`RemoteKeyMismatch` first, then channel-auth/protocol).
- `DaemonError`: add `LegacyRelationship` (exact display text), update `TransportError::Noise` mapping; keep `InvalidRequest` mapping; ensure Postbox queueable classifier treats `LegacyRelationship`/channel-auth Protocol errors non-queueable.
- `wire_kind` includes channel_hello/channel_auth; `DaemonError` tests.

- [x] **Step 1: Write failing tests:** WireFrame serde strict/missing/wrong/unknown field/version errors; bare v2 frame rejected; envelope precheck messages for missing/v1/v2/v3; malformed JSON → Protocol; pair signing bytes exact vectors; channel-auth transcript bytes; ChannelHello/ChannelAuth serde strict; `initiator_channel_auth`/`responder_channel_auth` over mock TCP connection/pipe? (use real hybrid transport via test helper or in-memory framed Connection? `Connection` wraps Tcp/Iroh; easiest integration tests in Task 6; unit-test signature helpers + wire framing here).
- [x] **Step 2: Run** `cargo test -p peergent wire` → RED.
- [x] **Step 3: Implement** wire/error changes; update existing wire tests; export constants/helpers as needed.
- [x] **Step 4: Run** `cargo test -p peergent wire` + clippy (crate may not fully compile until Task 6 mechanical updates; use targeted tests after downstream fixes) — commit `feat(daemon): add strict wire v3 framing and channel-auth messages`.

### Task 6: Daemon/pairing/CLI-facing integration v3 (`peergent`)

**Files:**
- Modify: `crates/peergent/src/daemon.rs`, `src/pairing.rs`, `src/postbox.rs`, `src/broker.rs` (if envelope/accessors), `src/lib.rs`; tests `crates/peergent/tests/*.rs`
- Test: `m1_flow.rs`, `iroh_flow.rs`, `direct_flow.rs`, `inbound_defense_flow.rs`, `postbox_flow.rs`, `broker_flow.rs` updated + new cases; pairing unit tests.

**Interfaces / behavior:**
- Daemon `init`: `StoredIdentity` includes `ml_dsa_pub`, `ml_kem_pub` from identity; `public_identity` includes PQ; store identity matches.
- Daemon `open`: decrypt keystore (v1/v2) → Identity; open store v6; compare classical keys; if identity PQ columns empty call `migrate_identity_pq` (fields from identity); if present compare exactly else IdentityMismatch; recover approvals as before.
- `relationship_key_state`/`require_v3_peer_keys` public helper using `classify_peer_pins`; expose `key_state_str(&StoredRelationship) -> &'static str` (or enum) for CLI/MCP; apply at:
  - `submit_draft_with_context`/direct draft/send path before signing/delivery, `resolve_approval` before sending, `deliver_with_postbox`/`deliver_envelope`, `dial_endpoints` inputs, Postbox fetch/drain/verify, inbound `verify_inbound_fields`, `maybe_spawn_auto_draft` guard where relevant. Legacy → `LegacyRelationship`; Corrupt → `Protocol("stored relationship peer keys are corrupt: ...")`.
- `build_signed_envelope_with_id`: v3, sign `SignatureDomain::Envelope` with `HybridSignature`.
- `verify_inbound_fields`: classify pins tri-state; LegacyV2 → `InboundVerifyError::LegacyRelationship` code `legacy_relationship` → `DaemonError::LegacyRelationship`; Corrupt → `PeerKey`; complete keys + channel check (`NoiseHybrid` both keys or `IrohEd25519` ed) + `validate_basic` + `verify_hybrid_signature(..., Envelope, ...)`.
- `dial_endpoints`/dial race: take expected TCP peer (`ExpectedTcpPeer`: x25519 + ml_kem) and expected iroh/peer Ed25519 + ML-DSA (for channel auth); build `NoiseStaticKeys` from identity for local TCP secret; use new `connect_tcp`; **run `initiator_channel_auth` inside each endpoint attempt** before that attempt can win (channel-auth failure closes and the race continues with remaining endpoints; all-fail preference: `RemoteKeyMismatch` first, then channel-auth/protocol non-queueable errors). Update all callers (pairing join with inviter keys; `deliver_envelope` with pinned keys). Tests: impostor endpoint with bad ChannelAuth + valid second endpoint succeeds; all-bad returns channel-auth error.
- `deliver_envelope`: require complete pins first; dial authenticated endpoint; send `Envelope`; then existing reply handling. Postbox queue fallback must not trigger for LegacyRelationship/Corrupt/channel-auth Protocol errors (verified classifier).
- `accept_inbound`: after `listener.accept_timeout`, run `responder_channel_auth(&mut conn, &identity, IO_TIMEOUT)` before `recv_wire`; failure closes + returns Protocol error (maybe send Error? helper closes). Then existing envelope flow; pin classification errors audited `inbound_rejected` with code (`legacy_relationship`/`invalid_envelope`); channel mismatch as before.
- `secure_listener`/`transport_listener`/PairingHost::start*: build `NoiseStaticKeys` from identity; update `TransportListener::bind_tcp` calls; `PairingHost::wait_for_peer` accept loop after accept runs `responder_channel_auth` with `PAIRING_ACCEPT_TIMEOUT` (on failure close + continue waiting without consuming invite); then first frame InviteOpen etc. Apply v3 identity validation incl. `ml_dsa_pub_bytes`/`ml_kem_pub_bytes`, channel check `NoiseHybrid{x25519,ml_kem}` both match claimed identity or `IrohEd25519`; verify `InviteOpen` `HybridSignature` with `PairOpen` domain; `PairingConfirm` with `PairConfirm`; `pair_open_signing_bytes` etc. v3; stored relationship pins include peer PQ keys.
- `join_invite_inner`: decode v3 invite; validate inviter; build inviter ml_dsa/ml_kem bytes; dial with expected TCP peer (x25519+ml_kem) + iroh ed using per-endpoint channel-authenticated race before constructing/sending InviteOpen; sign transcript with `SignatureDomain::PairOpen`; verify host PairingConfirm signature with `PairConfirm` using inviter Ed25519 + ML-DSA; store pins all four; audit pairing_completed. **Structured re-pair prompt:** define `RelationshipReplacement`/`PairingPrompt { sas: Sas, replacement: Option<RelationshipReplacement> }` (old/new rel id, `pq_keys_changed`, short ML-DSA fingerprints); both `PairingHost::wait_for_peer` and `join_invite*` confirm callbacks take `&PairingPrompt`; daemon computes replacement info from existing live relationship for peer agent_id before invoking callback (host after verified InviteOpen identity, invitee from verified invite inviter), so both sides warn before SAS confirmation; `persist_paired_relationship` audits `relationship_superseded` with `pq_keys_changed: bool` (compare ML-DSA/ML-KEM pins before upsert).
- Postbox (`postbox.rs`): `verify_inbound_postbox_envelope` via shared verify; fetch loop classify pins before network (`LegacyV2`→`legacy_skipped += 1; continue`, `Corrupt`→audit `postbox_fetch_failed` reason corrupt_peer_keys + fetch_failed, no network); `PostboxFetchReport` add `legacy_skipped: usize`; drain uses store legacy reconcile + **pre-deposit per-due-row pin classification**: `Corrupt` (or leftover legacy) pending row → `Store::cancel_pending_postbox_outbox(message_id)` delete locally + audit `postbox_outbox_cancelled` reason `corrupt_peer_keys` + cancelled++, skip deposit, continue other rows; deposited corrupt rows still withdraw via existing path. `seal_envelope`/`open_record` in `peergent-postbox/src/{protocol.rs,seal.rs}` updated for v3 `MessageEnvelope` and sealed-envelope version precheck (non-v3 → `InvalidPlaintext`); tests in `crates/peergent-postbox/tests/protocol_seal.rs` (v3 envelopes, forged hybrid sigs, legacy plaintext v=1 rejected `InvalidPlaintext`).
- Wire/pairing tests: update all existing tests/helpers to v3 identities/signatures/frames/channel auth; add tests:
  - Channel auth over TCP + iroh: pairing join/host verifies host ChannelAuth before InviteOpen; fake host with mutated ML-DSA fails before invite secret is sent; direct delivery fake recipient with mutated ML-DSA fails before Envelope sent and sender surfaces Protocol error; responder rejects missing/wrong ChannelHello; host retry loop survives failed channel auth without burning invite; cross-session reflected ChannelAuth rejected.
  - v2 invite rejection end-to-end; v2 wire frame/envelope rejection messages; sealed Postbox v2 envelope rejection.
  - Legacy relationship: active legacy row fails send/approve/direct/dial/queue/fetch/inbound with `LegacyRelationship` + audit; new v3 pairing supersedes legacy row + stores PQ pins; `pq_keys_changed` audit and warning helper.
  - Corrupt/partial pins: fail outbound/inbound/Postbox as Protocol/PeerKey; key_state corrupt.
  - Identity v1 keystore migration creates PQ identity row/audit once, reopen no duplicate; v2 keystore mismatch fails.
  - Postbox legacy pending row cancelled locally offline; deposited row withdraws (online + offline retry); `legacy_skipped`.
  - Existing direct/inbound/postbox/broker/ACP flows updated to v3 + channel auth; iroh flows with ALPN /3/group/channel auth.
- [x] Steps: write failing tests first per sub-area (wire/pairing/direct/postbox), implement, run `cargo test -p peergent` + `-p peergent-postbox` + clippy; commit `feat(daemon): deliver protocol v3 pairing, channel auth, and legacy migration`.

### Task 7: CLI/MCP surfacing (`peergent-cli`, `peergent-mcp`)

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`, `crates/peergent-mcp/src/lib.rs`, tests `crates/peergent-cli/tests/cli.rs`, `crates/peergent-mcp/tests/mcp_contract.rs`
- Test additions in those suites

**Interfaces / behavior:**
- CLI `status_json`/`doctor`/MCP status: `"protocol_version": 3` (use `peergent_core`/`peergent::PROTOCOL_VERSION`); MCP status `protocol_version` updated from literal 2.
- `peer_json` (CLI) and MCP `list_peers`: `"key_state": "v3"|"legacy_v2"|"corrupt"`, `"legacy_v2": bool`; direct_peers counting unchanged (active Direct).
- `inbox_message_json`/MCP inbox: use `StoredEnvelope` accessors; add `"legacy_v2": bool` for stored legacy messages; outbound/inbound flags behavior unchanged.
- `postbox poll` JSON (CLI/MCP?) includes `fetch.legacy_skipped` (serialization automatic via report); tests.
- CLI `prompt_sas(prompt: &PairingPrompt) -> bool`: print `SAS: ...`; if `prompt.replacement` is `Some`, print explicit supersede warning + `pq_keys_changed` + old/new short ML-DSA fingerprints **before** asking `yes` (applies to both `pair host` and `pair join`, since daemon built the prompt before callback); tests for warning formatting/helper; daemon host/join tests assert callback receives replacement info before confirmation when existing live peer has changed PQ pins.
- CLI `pair host` message + `peers list` display key_state (legacy_v2/corrupt).
- MCP six-tool cap unchanged; smoke tests status/list_peers/inbox updated.
- [x] Steps: write failing CLI/MCP tests (protocol_version 3, key_state v3/legacy/corrupt via seeded store, legacy_v2 message field, legacy_skipped, join warning helper), implement, run tests + clippy; commit `feat(cli,mcp): surface protocol v3, key state, and legacy history`.

### Task 8: Fuzz targets, performance measurements, independent interop artifacts

**Files:**
- Create: `fuzz/` (excluded cargo-fuzz workspace: `Cargo.toml`, `fuzz_targets/{decode_invite.rs, wire_frame.rs, postbox_plaintext.rs, noise_handshake_frames.rs}`), helper parsing entry points in crates if needed (must be safe/fast)
- Create/modify: `scripts/verify-v3-interop.sh` (from Task 2), `docs/PROTOCOL.md` vector/perf sections later; optional perf test/example (release measurement script/test)
- Test additions: property/seed loops in crypto/wire/transport/postbox tests already planned; cargo-fuzz runs documented in spec §15/PROTOCOL.

**Steps:**
- [x] Add cargo-fuzz targets (nightly toolchain installed; exclude `fuzz/` from workspace `exclude = ["fuzz"]`), ensure `cargo fuzz build` works; run bounded sessions (e.g. 60s each `decode_invite`, `wire_frame`, `postbox_plaintext`, `noise_handshake_frames`) and fix any panics/overflows/OOMs. Record commands/durations/results.
- [x] Measure release-mode timings: hybrid sign/verify, ML-KEM keygen/encap/decap, 20 loopback hybrid Noise handshakes, local iroh relay pairing/handshake (include channel auth); record numbers and generous bounds in spec §15/PROTOCOL §11/§12; decide/record dev-profile opt-level overrides if debug test suite is too slow (add `[profile.dev.package.ml-dsa] opt-level = 2` etc. only if needed, measure before/after).
- [x] Run OpenSSL script and record output/version provenance.
- [x] Commit `test(crypto): add v3 fuzz targets and performance measurements` (or fold into docs commit if preferred; keep verification artifacts).

### Task 9: Docs sync, full verification, independent review, commit/CI

**Files:** `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `docs/ADAPTERS.md`, `docs/superpowers/specs/2026-12-27-peergent-design.md`, `docs/superpowers/specs/2026-12-28-peergent-m3-crypto-v3-design.md` (§15 as-built), this plan (checkboxes/as-built), `CHANGELOG.md`, all test counts/examples.

**Steps:**
- [x] Update PROTOCOL to v3 (title/status, version table, identity/key sizes/domain prefixes/channel auth wire flow/pairing sequence/transcripts/invite format prg3/size cap, transport sections PQNoise protocol name/pattern/prologue/frame caps/channel auth, iroh ALPN/group/exporter, envelope v3 + legacy stored history/rejection layers, Postbox legacy/V2 notes, keystore v2/v1 migration residual, schema v6, vectors §11 incl. KAT provenance/OpenSSL script/PQNoise transcript/herrie note/SAS/channel-auth, performance numbers, CLI/MCP fields, audit events, migration/downgrade SemVer).
- [x] Update THREAT_MODEL (iroh channel-auth outcome, Ed25519-only active attacker mitigation, migration KDF residual, no-downgrade, legacy history/fail-closed, unaudited clatter/ml-kem/ml-dsa + SEEC + panic boundary, classical Postbox sealing/routing metadata, invite size/QR, residuals).
- [x] Update README/SECURITY/ROADMAP/ADAPTERS/main spec/CHANGELOG `[Unreleased]` with breaking changes, new tests count, M3 Task 1 delivered (no tag until milestone gate `v0.1.0-alpha.3`), CLI/MCP examples.
- [x] Update test counts from actual `cargo test --workspace`; fill spec §15 as-built with implementation notes, KAT/interop/fuzz/perf results, review history.
- [x] Full verification: `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace` debug + release; `cargo build --release --workspace`; release CLI/MCP smoke (`--version` stays 0.1.0-alpha.2 until gate; status protocol_version 3/six tools); local doc links 0 broken; tracked legacy-token grep 0; `git diff --check`; OpenSSL script; fuzz sessions recorded.
- [x] Independent implementation/security review subagent (diff/spec/crypto/protocol/migration/tests/docs); fix Critical/Important + Minors; focused re-reviews until clean; record in spec §15/plan As-built/ledger.
- [x] Commit `feat(crypto): ship protocol v3 hybrid post-quantum cryptography (M3 Task 1)`, push `main`, watch CI green (ubuntu-latest), update ledger `.superpowers/sdd/2026-12-27-peergent-m1/progress.md`; no per-task tag.

## As-built notes

- **Delivered:** all nine tasks implemented in a single M3 Task 1 commit
  `feat(crypto): ship protocol v3 hybrid post-quantum cryptography (M3 Task 1)` (per-task
  commit steps folded into the approved Task 1 delivery; no per-task tag, no milestone tag
  yet).
- **Tests/verification:** 368 passed, 0 failed, 4 ignored release-only perf tests in
  `cargo test --workspace` debug and release; fmt/clippy `-D warnings` clean; release
  build + CLI/MCP smoke; OpenSSL 4.1.0 interop script 12/12; local doc links 0 broken;
  tracked old-token grep 0; `git diff --check` clean.
- **KAT/interop/fuzz/perf:** FIPS 203/204 ACVP KATs with RustCrypto upstream provenance
  (`tests/vectors/fips_acvp.rs`, PROTOCOL §11.2); pinned identity/signature/transcript/
  SAS/invite-size vectors; deterministic PQNoise transcript vector (msg lengths
  1216/3568/2368/1120, hash `f5f78863…a46c`); cargo-fuzz 60 s/target, 0 crashes
  (`decode_invite` 1,162,184 runs; `wire_frame` 115,379; `postbox_plaintext` 1,013,365;
  `noise_handshake_frames` 151,412); release perf ~1.57 ms sign / ~0.63 ms verify /
  ~0.65 ms TCP hybrid handshake / ~0.98 ms iroh connection / ~5.21 ms full iroh local
  pairing, bounds in PROTOCOL §12.
- **Review:** design/crypto review #1 `ses_d4646c078ffeDAupPnJVlL9Fny` (1 Critical + 4
  Important + 10 Minor, all resolved) + focused re-review #2 CLEAN. Independent
  implementation/security review #1 `ses_d45e21284ffeOtDRg4Y70TyGxb` (0 Critical, 2
  Important, 10 Minor — all fixed: full Iroh/TCP/wrong-key/missing/short/non-hello/
  host-retry channel-auth negative tests, always-on seeded malformed-input loops, and
  the doc/API Minors listed in spec §15); focused implementation re-review same session:
  **CLEAN** (no remaining/new Critical or Important; 2 doc-precision Minors fixed).
- **CI/push:** pushed to `main`; ubuntu-latest CI (fmt, clippy `-D warnings`, workspace
  tests) result and release/verification evidence recorded in the ignored SDD ledger
  (`.superpowers/sdd/2026-12-27-peergent-m1/progress.md`) after the run; no tag
  (`v0.1.0-alpha.3` waits for the M3 exit gate).
