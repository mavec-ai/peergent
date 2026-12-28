# Peergent M3 Task 2 Identity & Trust Lifecycle Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement M3 Task 2: root-anchored identity generations and rotation, device enrollment, encrypted backup/recovery, local device revocation, and full peer-side rollback/root-pinning protection with CLI/status/docs/evidence.

**Architecture:** Extend the existing v3 cryptography without changing `PROTOCOL_VERSION=3` or generation-0 encodings. New crypto modules own identity secrets/rotation proofs, backup/recovery, and enrollment codes; SQLite schema v7 pins peer roots/generations and tracks local devices; daemon persistence uses one per-data-dir `identity.lock` and `.next` → DB commit → rename ordering; pairing and enrollment wire protocols layer on existing hybrid Noise/TCP and channel auth. All identity lifecycle actions remain human-only CLI; the six MCP tools stay read/draft only.

**Tech Stack:** Rust 2024, `serde`/`serde_json`, Argon2id (`argon2`), XChaCha20-Poly1305 (`chacha20poly1305`), Ed25519+ML-DSA-65, X25519+ML-KEM-768, SQLite (`rusqlite`), Tokio, `std::fs::File` advisory locks, clap, cargo-fuzz.

**Spec:** `docs/superpowers/specs/2026-12-28-peergent-m3-identity-lifecycle-design.md` (APPROVED; read it before each task; the spec is authoritative for formats, copy, residuals, and exhaustive test matrix).

## Global Constraints

- Protocol version stays `3`; generation-0 `PublicIdentity` JSON/signature/transcript/invite vectors stay byte-identical.
- No new cryptographic libraries; reuse existing workspace crates. No custom crypto beyond standard domain separation/combiner usage.
- No legacy pre-rename token names in tracked files (enforced by the repository old-token grep). No `unsafe` (`#![forbid(unsafe_code)]`).
- Six MCP tools only; no MCP identity lifecycle tool. No cloud/server escrow or sync/fan-out.
- Keystore write version `3` (read `1`/`2`/`3`); SQLite `SCHEMA_VERSION = 7`; backup format `peergent-backup` v1; enrollment code `dev1` v1.
- Crypto sizes: `MAX_SECRET_BUNDLE_BYTES = 16 * 1024`, `MAX_BACKUP_FILE_BYTES = 64 * 1024`, `MAX_BACKUP_CIPHERTEXT_BYTES = 32 * 1024`, `MAX_DEVICE_ENROLL_CODE_BYTES = 32 * 1024`, `DEVICE_ENROLL_TTL_MS = 600_000`, `IDENTITY_LOCK_WAIT = 5 s`.
- Backup KDF write defaults `64 MiB / t=3 / p=1`; read bounds `m 19_456..=262_144`, `t 2..=6`, `p 1..=2`; passphrase `12..=1024` UTF-8 bytes.
- Device names: trimmed, non-empty, `<= 64` Unicode scalar values, no `char::is_control`; device ids: 32 lowercase ASCII hex from UUIDv4 simple. One validation helper in `peergent-core`.
- Device enrollment is hybrid Noise/TCP only; pairing/invite behavior outside generation/root rules is unchanged.
- Every task ends with `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` green before committing.
- Cargo version stays `0.1.0-alpha.2`; no tag until the M3 exit gate.

## Review Focus

1. **Malformed/oversized backup, recovery, enrollment, and bundle inputs** — must be rejected before KDF/AEAD or disk mutation with bounded work; owned by Tasks 2–3 and 9 fuzz/loops.
2. **Concurrent/crashed identity persistence** — two processes opening/rotating/restoring, `.next` without/with row, empty vs user-row identity-less stores; owned by Tasks 4–5.
3. **Stale/rollback/root-substituted peers during pairing** — both host and invitee reject before dial/consume/SAS; skipped generations require explicit revoke + fresh pair; owned by Task 6.
4. **Delayed/expired human confirmation and ack loss in enrollment** — TTL expiry during an accepted prompt must not abort, post-persist ack loss must not roll back committed identity; owned by Task 7.
5. **Legacy v1 provenance and root residual across every lifecycle** — `pq_key_origin`/`root_pq_origin` survive v3 backup/restore/enrollment and rotation flips only operational origin; owned by Tasks 1–3, 5, 8.

---

### Task 1: Core device validation + generation-1 rotation cryptography

**Files:**
- Create: `crates/peergent-core/src/device.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Modify: `crates/peergent-crypto/src/identity.rs`
- Modify: `crates/peergent-crypto/src/transcripts.rs`
- Modify: `crates/peergent-crypto/src/error.rs`, `crates/peergent-crypto/src/lib.rs`
- Test: `crates/peergent-crypto/tests/crypto_contract.rs`, new `crates/peergent-crypto/tests/lifecycle_vectors.rs`

**Interfaces:**
- Core: `pub const MAX_DEVICE_NAME_CHARS: usize = 64; pub fn validate_device_name(name: &str) -> Result<String, String>; pub fn validate_device_id(device_id: &str) -> Result<(), String>; pub fn new_device_id() -> String`.
- Crypto: `pub enum PqKeyOrigin { Fresh, LegacyV1Derived }` (`as_str`, `Display`, `Default=Fresh`, serde snake_case); `pub struct RootPublicKeys { ed25519: [u8;32], x25519: [u8;32], ml_dsa: Box<[u8;1952]> }`; `SignatureDomain::{IdentityRotate, DeviceEnroll}` with purposes `identity-rotate`, `device-enroll`; `ALL` length 7.
- `Identity::{generation, pq_key_origin, root_pq_origin, root_public_keys, previous_cert, rotate}`; `Identity::from_legacy_secret_bytes` sets both origins legacy; fresh constructors set fresh.
- `#[doc(hidden)] pub fn Identity::from_rotated_material(ed_seed, x_secret, dsa_seed, kem_seed, generation, root_ed_seed, root_dsa_seed, root_x_pub, previous_cert: HybridSignature, root_pq_origin: PqKeyOrigin) -> Result<Identity, CryptoError>` for keystore/bundle parsing and deterministic negative vectors (pq origin always `Fresh`; validates root cert/gen1 equality).
- `PublicIdentity` fields appended before `endpoints`: `#[serde(default, skip_serializing_if="is_zero")] pub key_generation: u32`, `#[serde(default, skip_serializing_if="Option::is_none")] pub root_ed25519_pub: Option<String>`, `root_x25519_pub`, `root_ml_dsa_pub`, `rotation_cert: Option<HybridSignature>`, `previous_cert: Option<HybridSignature>`.
- `PublicIdentity::{root_public_keys, rotation_signing_bytes, verify_previous_rotation, verify_pinned_rotation}`:
  - `verify_previous_rotation(&self, previous_ed25519: &[u8;32], previous_ml_dsa: &[u8;1952]) -> Result<(), CryptoError>`
  - `verify_pinned_rotation(&self, pinned_root: &RootPublicKeys, previous_ed25519: &[u8;32], previous_ml_dsa: &[u8;1952]) -> Result<(), CryptoError>`
- `transcripts::identity_rotation_signing_bytes(agent_id, generation, root_ed, root_x, root_ml_dsa, ed, x, ml_dsa, ml_kem) -> Vec<u8>`: `b"peergent/identity/rotate/v3\0" || u32_be(agent_id.len()) || agent_id || u32_be(generation) || root_ed[32] || root_x[32] || root_ml_dsa[1952] || ed[32] || x[32] || ml_dsa[1952] || ml_kem[1184]`.
- `pub fn ml_dsa_fingerprint(encoded_b64: &str) -> String` in crypto (`sha256:` + first 8 bytes hex; `none` empty; raw string fallback if undecodable); daemon delegates to it.
- `decode_root_public_keys(ed_b64, x_b64, dsa_b64) -> Result<RootPublicKeys, CryptoError>` exported for pinned-root validation.

- [ ] **Step 1: Write failing crypto tests** in `lifecycle_vectors.rs` (deterministic seeds via existing test helper pattern):
  - generation-0 serialized `PublicIdentity` and invite bytes unchanged vs an existing pinned vector; explicit `key_generation:0` deserializes and re-serializes omitted; `null`/negative/unknown rejected.
  - gen0→gen1: `agent_id` stable, root keys equal gen0 current Ed/X/ML-DSA, operational four keys fresh/different, `rotation_cert == previous_cert`, certs verify with root keys, `verify_previous_rotation` passes with gen0 Ed/ML-DSA and fails with wrong keys.
  - gen1→gen2: root same, cert message changes, gen2 `previous_cert` verifies with gen1 operational keys and fails with gen0 keys; repeated rotation reaches gen3 with constant `PublicIdentity` size; `u32::MAX` rotate returns error.
  - `PublicIdentity::validate` rejects tampered root cert, wrong root→agent_id, gen1 `previous_cert != rotation_cert`, missing/mixed root fields at gen0/gen>0, operational Ed/X/ML-DSA equal to root, invalid root X low-order; accepts valid gen2.
  - `verify_pinned_rotation` rejects root mismatch even with a valid self-signed/root-signed identity; `decode_root_public_keys` rejects non-canonical/empty/invalid keys.
  - pinned `ml_dsa_fingerprint` vector (compute once from fixed generated identity, assert exact `sha256:` string and `none`).
  - core device validation: trim/length 64 scalar/control rejection (ASCII + C1), UUIDv4 simple 32 lowercase hex accepted/uppercase rejected.

- [ ] **Step 2: Run failing tests**  
  Run: `cargo test -p peergent-crypto --test lifecycle_vectors`  
  Expected: compile/test failure for missing types/methods.

- [ ] **Step 3: Implement**
  - Add `device.rs` validation helpers; export from core.
  - Extend `SignatureDomain` and prefixes; add transcript builder/domain constant.
  - Extend `Identity` with root signing keys/seeds, root X public, generation, origins, rotation cert and `previous_cert`; keep gen0 default/legacy construction exact. `from_rotated_material` validates generation>0, `pq_key_origin=Fresh`, root keys, root cert, gen1 previous equality/canonical signature; builds `rotation_cert` deterministically.
  - `Identity::rotate` uses `checked_add(1)`, fresh OS random operational seeds, root keys retained, signs root cert and previous cert over identical bytes, returns new identity with `pq_key_origin=Fresh`, `root_pq_origin` preserved.
  - Extend `PublicIdentity` serde/order/validation/helpers as spec §5.2; keep gen0 serialization byte-identical.
  - Implement fingerprint helper and export.

- [ ] **Step 4: Run green**
  Run: `cargo test -p peergent-core -p peergent-crypto && cargo test -p peergent-crypto --test crypto_contract`  
  Expected: all pass; fix existing literal `PublicIdentity` constructors only for new fields (`key_generation: 0`, `None`s).

- [ ] **Step 5: Commit**  
  `git add crates/peergent-core crates/peergent-crypto && git commit -m "feat(crypto): add root-anchored identity rotation generations (M3 Task 2)"`

---

### Task 2: Keystore v3, identity secrets, and secret bundle

**Files:**
- Create: `crates/peergent-crypto/src/kdf.rs`, `crates/peergent-crypto/src/secrets.rs`
- Modify: `crates/peergent-crypto/src/keystore.rs`, `identity.rs`, `error.rs`, `lib.rs`
- Test: `crates/peergent-crypto/tests/crypto_contract.rs`, new `crates/peergent-crypto/tests/secrets_contract.rs`

**Interfaces:**
- `kdf.rs` shared `pub(crate) fn derive_key(passphrase: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8;32]>, CryptoError>` (Argon2id v0x13).
- `secrets.rs`: `pub const MAX_SECRET_BUNDLE_BYTES: usize = 16 * 1024;` strict zeroizing `IdentitySecretsV3` (fields/order per spec §6.1; origin defaults Fresh; optional root/cert fields skipped when absent; all root fields required together for gen>0 and rejected at gen0); `SecretBundleV1 { v, agent_id, display_name, identity }`.
- `Identity::{export_secret_bundle(&self, display_name: &str) -> Result<Zeroizing<String>, CryptoError>, import_secret_bundle(json: &str) -> Result<(Identity, String), CryptoError>}`.
- `encrypt_keystore` writes v3 with AAD `peergent-keystore-v3|argon2id|{m}|{t}|{p}` and defaults 19 MiB/t=2/p=1; `decrypt_keystore` reads v1/v2/v3 unchanged KDF bounds; `keystore_version(json: &str) -> Result<u8, CryptoError>`.
- New `CryptoError::{InvalidEnrollment(String), InvalidRecoveryCode(String), InvalidBackup(String), InvalidSecretBundle(String)}`.

- [ ] **Step 1: Write failing tests** in `secrets_contract.rs`:
  - keystore v3 roundtrip fresh gen0, gen1, gen2, legacy-origin gen0 (`pq=root=legacy`), legacy-origin gen1 (`pq=fresh`, `root=legacy`); output version 3; wrong passphrase/tamper/AAD fail.
  - v1 and v2 fixtures still decrypt (v1 sets both origins legacy; v2 fresh) and `decrypt_keystore` does not modify input; `keystore_version` 1/2/3; unknown version/fields/KDF/out-of-bounds fail.
  - v3 payload strictness: gen0 rejects any root/previous field; gen>0 requires root Ed/ML-DSA seeds, root X public, previous cert; gen>0 rejects `pq_key_origin=legacy`; gen1 rejects previous!=rotation; gen2 accepts any canonical previous cert.
  - bundle export/import roundtrip fresh gen0, rotated gen2, v1 legacy origin; returned string zeroizes (type check + Debug/secret not in serialization logs not applicable); >16 KiB, tamper, unknown field, version!=1, agent mismatch rejected with no identity; import validates public identity.
  - v1→decrypt→export bundle→import keeps both legacy origins; rotated-v1 drops only `pq_key_origin`.

- [ ] **Step 2: Run failing**  
  Run: `cargo test -p peergent-crypto --test secrets_contract`  
  Expected: compile failure missing modules/methods.

- [ ] **Step 3: Implement**
  - Extract shared KDF.
  - Implement `IdentitySecretsV3` build/parse/zeroize + `into_identity`/`from_identity` in `secrets.rs`; wire origins, optional roots, previous cert, generation validation. Use `Identity` crate-private seed/root accessors.
  - Rewrite keystore v3 encrypt/decrypt; preserve v1/v2 AAD payload code paths; add version parser.
  - Implement bundle export/import strict caps/validation and zeroization.
  - Export types/consts.

- [ ] **Step 4: Run green**  
  Run: `cargo test -p peergent-crypto`  
  Expected: all pass; update existing keystore tests expecting v2 file version to v3 where appropriate (document intended change), keep v2 fixtures.

- [ ] **Step 5: Commit**  
  `git add crates/peergent-crypto && git commit -m "feat(crypto): add v3 keystore, PQ provenance, and secret bundle (M3 Task 2)"`

---

### Task 3: Backup/recovery codes and device enrollment codes/transcripts

**Files:**
- Create: `crates/peergent-crypto/src/backup.rs`, `crates/peergent-crypto/src/recovery.rs`, `crates/peergent-crypto/src/enrollment.rs`
- Modify: `crates/peergent-crypto/src/transcripts.rs`, `invite.rs` (secret hash alias), `error.rs`, `lib.rs`
- Test: new `crates/peergent-crypto/tests/backup_contract.rs`, `enrollment_contract.rs`

**Interfaces:**
- `RecoveryCode`: `generate() -> Self`, `parse(&str) -> Result<Self, CryptoError>`, `#[doc(hidden)] from_data_indices([u8;23]) -> Result<Self, CryptoError>`, `to_words() -> String`, `Display`, redacted `Debug`; 24 words from `crate::sas::WORDLIST`; checksum `SHA-256("peergent/recovery-code/v1\0" || 23 lowercase words joined by single spaces)` first byte `>> 2`.
- `BackupUnlockMode { Passphrase, RecoveryCode }` (`as_str`); `BackupHeader { unlock, m_cost_kib, t_cost, p_cost, salt:[u8;16], nonce:[u8;24], ciphertext: Vec<u8> }`; `RestoredBackup { identity, display_name, unlock_mode }`.
- `parse_backup_header(file_json) -> Result<BackupHeader, CryptoError>`; `encrypt_backup_with_passphrase(identity, display_name, passphrase) -> Result<String, CryptoError>`; `encrypt_backup_with_recovery_code(identity, display_name) -> Result<(String, RecoveryCode), CryptoError>`; `decrypt_backup(file_json, secret) -> Result<RestoredBackup, CryptoError>`.
- `enrollment.rs`: `DEVICE_ENROLL_SCHEME_PREFIX = "peergent://device#"`, `DEVICE_ENROLL_PREFIX = "dev1"`, `DEVICE_ENROLL_VERSION: u8 = 1`, `MAX_DEVICE_ENROLL_CODE_BYTES`, `DEVICE_ENROLL_TTL_MS`; `DeviceEnrollmentPayload` (`v, device_id, device_name, device, endpoints, expires_at_ms, nonce, sig`, strict), `DecodedDeviceEnrollment { payload, secret:[u8;32] }`, `create_device_enrollment_code(temp_identity, device_id, device_name, endpoints, ttl_ms, now_ms) -> Result<(String,[u8;32]),CryptoError>` (returns bare `dev1...`), `decode_device_enrollment_code(&str) -> Result<DecodedDeviceEnrollment, CryptoError>`; payload `signing_bytes` retains `sig` as `HybridSignature::default()`.
- `transcripts::{device_enroll_open_signing_bytes(binding, secret_hash_hex, device_id, device_name, identity:&PublicIdentity)->Result<Vec<u8>,CryptoError>, device_enroll_confirm_signing_bytes(binding, secret_hash_hex)->Vec<u8>, device_enroll_complete_signing_bytes(binding, secret_hash_hex, new_device_id)->Vec<u8>}` with exact domain prefixes/newlines from spec §8.3.
- `secret_hash_hex(&[u8;32]) -> String`; keep `invite_secret_hash_hex` delegating.

- [ ] **Step 1: Write failing tests** in `backup_contract.rs`:
  - recovery vector: `from_data_indices([0;23])` yields 23 `"abandon"`? (use actual WORDLIST[0]) + pinned checksum word; digest first byte `>>2` matches; canonical string; case/whitespace parse normalization; wrong checksum/unknown word/count/index64/encoded >cap errors; `Display` equals words; Debug redacts.
  - passphrase backup roundtrip preserves identity gen0/gen1/gen2, display, both origins, `unlock_mode`; wrong passphrase; passphrase <12/>1024 rejected before KDF on encrypt and decrypt; recovery backup roundtrip + wrong code error; mode/secret mismatch; header tamper/salt/nonce/ciphertext/tag tamper; format/version/unknown/duplicate fields; KDF bounds edges; raw >64 KiB/ciphertext >32 KiB; non-canonical b64; `parse_backup_header` returns metadata without KDF (can call on header even with bad ciphertext contents? header validates caps); cleartext JSON contains none of display/agent/secret seeds; AAD vector locked by encrypting deterministic helper or verifying AAD string via header values/tamper.
  - p1/p2 mutation? test version unknown.
  - Seeded xorshift loops over mutated backup JSON/recovery strings asserting no panic.
- [ ] **Step 2: Write failing tests** in `enrollment_contract.rs`:
  - deterministic payload signed bytes vector: construct with fixed identity seeds, verify exact signing bytes contain `"sig":{"ed25519":"","ml_dsa":""}` and signature verifies; code prefix/format; secret 32 bytes; pin code length/bare cap; option prefix and whitespace decode to same payload.
  - payload validation rejects v!=1, uppercase/nonhex/wrong-length device_id, empty/control/>64 name, device gen>0, mismatched device display/endpoints, non-TCP or zero/multiple endpoints, wildcard endpoint, bad nonce hex, expired is caller-side, bad signature, tampered device, extra fields.
  - decode caps bare code before JSON parse; prefix `dev0`/extra segments clear `InvalidEnrollment`; create refuses oversize (use long name? name cap 64; code max > typical; test a payload crafted >cap through decode instead).
  - pinned transcript builders exact bytes for fixed binding/hash/ids/identity; open builder changes with identity/device/name/secret hash; confirm/complete domains distinct.
  - seeded xorshift loops over mutated enrollment code strings no panic.
- [ ] **Step 3: Run failing**  
  `cargo test -p peergent-crypto --test backup_contract --test enrollment_contract` (expect compile failure).
- [ ] **Step 4: Implement** modules per spec §7.1/7.2/8.2/8.3/8.4; export in `lib.rs`; make KDF helper used by backup; enforce caps/canonical checks/zeroization/redacted Debug.
- [ ] **Step 5: Run green**  
  `cargo test -p peergent-crypto` (all pass).
- [ ] **Step 6: Commit**  
  `git add crates/peergent-crypto && git commit -m "feat(crypto): add encrypted backup, recovery codes, and enrollment codes (M3 Task 2)"`

---

### Task 4: Store schema v7, generations, root pins, devices, atomic transactions

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Test: `crates/peergent-store/tests/store_contract.rs`
- Compile-sweep literals across `crates/peergent/src`, `crates/peergent/tests`, `crates/peergent-cli/src` for new `StoredIdentity`/`StoredRelationship` fields (`key_generation: 0`, `peer_key_generation: 0`, root pins = gen0 current keys for v3 fixtures or empty for legacy/corrupt fixtures).

**Interfaces:**
- `SCHEMA_VERSION = 7`; fresh schema adds identity `key_generation`, relationship `peer_key_generation` + `peer_root_ed25519_pub`/`peer_root_x25519_pub`/`peer_root_ml_dsa_pub`, `devices` table + unique current index + status index; `migrate_v6_to_v7` runs in v1..v6 chains and backfills root pins only where both PQ current pins nonempty.
- `StoredIdentity { ..., pub key_generation: u32 }`.
- `StoredRelationship { ..., pub peer_key_generation: u32, pub peer_root_ed25519_pub: String, pub peer_root_x25519_pub: String, pub peer_root_ml_dsa_pub: String }`.
- `DeviceStatus { Active, Revoked }` (`as_str`, parse); `StoredDevice { device_id, display_name, status, is_current, enrolled_at_ms, revoked_at_ms: Option<u64> }`.
- Store methods:
  - `insert_device(&mut self, device: &StoredDevice) -> Result<(), StoreError>` (validates via core; rejects second current).
  - `ensure_current_device(&mut self, now_ms: u64) -> Result<StoredDevice, StoreError>` (returns existing current, else inserts UUIDv4 simple `"Primary device"` only if no device rows; if device rows exist without current -> `Corrupt`).
  - `get_device(&self, device_id: &str) -> Result<Option<StoredDevice>, StoreError>`, `get_current_device(&self) -> Result<Option<StoredDevice>, StoreError>`, `list_devices(&self) -> Result<Vec<StoredDevice>, StoreError>`, `active_device_count(&self) -> Result<usize, StoreError>`.
  - `record_enrolled_device(&mut self, device: &StoredDevice, actor: &str, audit_detail_json: &str, now_ms: u64) -> Result<StoredDevice, StoreError>` (immediate tx; rejects current id; upserts active non-current; appends audit atomically).
  - `initialize_identity_with_devices(&mut self, identity: &StoredIdentity, current_device: &StoredDevice, parent_device: Option<&StoredDevice>, actor: &str, audit_event: &str, audit_detail_json: &str, now_ms: u64) -> Result<(), StoreError>` (immediate tx; requires identity/device tables empty, current device is active+current, optional parent active+non-current; inserts all + audit atomically).
  - `rotate_identity_and_revoke(&mut self, new_identity_row: &StoredIdentity, current_device_id: &str, target_device_id: Option<&str>, old_ml_dsa_fingerprint: &str, new_ml_dsa_fingerprint: &str, old_pq_key_origin: &str, new_pq_key_origin: &str, root_pq_origin: &str, now_ms: u64) -> Result<IdentityRotationStoreOutcome, StoreError>`; outcome `{ revoked_relationships: usize, revoked_devices: Vec<StoredDevice>, target_device_id: Option<String> }`; validates generation=old+1/agent/row, current active/current, target active non-current when given; updates row; revokes live relationships + audits `relationship_revoked` per peer; revokes active non-current devices + audits `device_revoked` each (`reason` target? `"device_revoked":"identity_rotated"`, `target` bool); appends `identity_rotated` detail with all spec fields; commits atomically.
  - `has_any_state(&self) -> Result<bool, StoreError>` checks every table incl. identity/devices/invites.
- Add `StoreError::AlreadyInitialized(String)` if needed for transaction duplicate errors (or Corrupt with documented text; prefer explicit variant).

- [ ] **Step 1: Write failing store tests** in `store_contract.rs`:
  - fresh v7 tables/indexes; v1–v6 migration fixtures preserve rows, generations default 0; v6→v7 root backfill only both PQ pins nonempty; legacy/corrupt rows empty roots; devices current unique constraint rejects duplicate; name/id validation.
  - identity/relationship generation/root roundtrip; update relationship pins.
  - `ensure_current_device` adds when empty, idempotent, corrupt when noncurrent rows exist without current.
  - `initialize_identity_with_devices` success inserts identity/current/parent/audit and `has_any_state`; duplicate identity or device rows roll back; wrong current flags fail.
  - `record_enrolled_device` success/re-activation/audit chain; rejects current device id; rollback on audit failure (invalid detail JSON).
  - `rotate_identity_and_revoke` success: identity updated to gen+1, all live relationships revoked (history kept), all active noncurrent devices revoked/current stays, outcome counts/target, audits exact fields incl origins/fingerprints, audit chain verifies; rollback cases: wrong generation/agent, current device missing/inactive, target missing/current/revoked, no partial writes/audits.
  - `has_any_state` false for fresh, true after identity or any single row (test message/audit/device as representative).
- [ ] **Step 2: Run failing** `cargo test -p peergent-store --test store_contract` (compile failure).
- [ ] **Step 3: Implement schema/migrations/types/methods; refactor helper row mapping/columns; use internal `append_audit_conn` inside transactions; keep store crypto-free.**
- [ ] **Step 4: Compile-sweep literals** in other crates to new struct fields with expected gen0/root values; run `cargo check --workspace --all-targets` until green.
- [ ] **Step 5: Run green** `cargo test -p peergent-store && cargo test --workspace --no-run`.
- [ ] **Step 6: Commit** `git add crates/peergent-store crates/peergent crates/peergent-cli && git commit -m "feat(store): schema v7 identity generations, root pins, and devices (M3 Task 2)"`

---

### Task 5: Daemon identity lock, reconciliation, backup/restore, rotation, device records

**Files:**
- Create: `crates/peergent/src/identity_lock.rs`, `crates/peergent/src/identity.rs`
- Modify: `crates/peergent/src/daemon.rs`, `error.rs`, `lib.rs`, `util.rs`
- Test: new `crates/peergent/tests/identity_lifecycle_flow.rs`; update `m1_flow.rs`/others only if fixtures need generations/devices.

**Interfaces:**
- `identity_lock.rs`: `IDENTITY_LOCK_FILE = "identity.lock"`, `IDENTITY_LOCK_WAIT = Duration::from_secs(5)`; `pub(crate) struct IdentityLock`; `pub(crate) fn wait_lock_identity(data_dir:&Path)->Result<IdentityLock,DaemonError>` (poll 25 ms, `IdentityBusy`); `pub(crate) fn try_lock_identity(data_dir:&Path)->Result<IdentityLock,DaemonError>` (nonblocking, `IdentityBusy`).
- `util.rs`: `write_private_file` fsyncs parent dir after rename; `write_private_file_atomic(path, bytes)` same; `write_backup_file_new(path:&Path, backup_json:&str) -> Result<(), DaemonError>` (public via peergent): refuse existing, sibling random temp 0600 + write + fsync, `hard_link(temp, path)` no-clobber, remove temp, fsync parent; cleanup temp on failure.
- `DaemonError` add: `IdentityBusy`, `DeviceEnrollmentUnavailable`, `DeviceEnrollmentExpired`, `DeviceEnrollmentRejected(String)`, `DeviceNotFound(String)`, `DeviceNotRevocable(String)` (exact Display text per spec §8.4).
- `DaemonInner` adds `keystore_version: u8`; helpers in `identity.rs` access pub(crate) fields.
- New APIs:
  - `Daemon::init_with_device_name(data_dir, display_name, device_name, passphrase) -> Result<Self, DaemonError>`; `Daemon::init_with_options_and_device_name(data_dir, display_name, device_name, passphrase, options: DaemonOptions) -> Result<Self, DaemonError>`; existing init uses `"Primary device"`.
  - `Daemon::key_generation(&self) -> u32`, `keystore_version(&self) -> u8`, `pq_key_origin(&self) -> &'static str`, `root_pq_origin(&self) -> &'static str`, `current_device(&self) -> Result<StoredDevice, DaemonError>`, `list_devices(&self) -> Result<Vec<StoredDevice>, DaemonError>`, `active_device_count(&self) -> Result<usize, DaemonError>`.
  - `Daemon::create_backup_with_passphrase(&self, backup_passphrase:&str, now_ms:u64) -> Result<String, DaemonError>`; `create_backup_with_recovery_code(&self, now_ms:u64) -> Result<(String, RecoveryCode), DaemonError>`.
  - `Daemon::restore_from_backup(data_dir:&Path, local_passphrase:&str, backup_json:&str, backup_secret:&str, device_name:&str, options: DaemonOptions) -> Result<Daemon, DaemonError>`.
  - `Daemon::rotate_identity(mut self, passphrase:&str, now_ms:u64) -> Result<(Self, IdentityRotationOutcome), DaemonError>`; `Daemon::revoke_device(mut self, passphrase:&str, device_id:&str, now_ms:u64) -> Result<(Self, IdentityRotationOutcome), DaemonError>`.
  - `IdentityRotationOutcome { agent_id, old_generation, new_generation, old_ml_dsa_fingerprint, new_ml_dsa_fingerprint, old_pq_key_origin, new_pq_key_origin, root_pq_origin, revoked_relationships: usize, revoked_devices: Vec<StoredDevice>, target_device_id: Option<String> }`.
- Internal helpers in `identity.rs`:
  - `pub(crate) fn initialize_fresh_identity_locked(... ) -> Result<(Store, u8), DaemonError>` assumes lock held: validate fresh target (clean orphan `.next`/empty identity-less store only; existing identity row/current keystore or user rows without identity => error without deleting), write v3 keystore to `identity.json.next`, store tx, rename, fsync parent; failure before tx removes own `.next`; failure after commit leaves `.next`.
  - `pub(crate) fn reconcile_open_locked(...)` per spec §6.3 algorithm; `pub(crate) fn open_with_options` acquires wait lock around reconciliation; `init`/`restore`/enrollment persistence use try lock; adopt `.next` matching row (rename) sets keystore version; current-matches-row discards stale `.next`; orphan `.next` with empty identity-less store removed and returns `NotInitialized`, store with any state + no row fails closed; ensure current device + recover approvals after reconciliation.
- `rotate_identity` steps: `Arc::get_mut` refusal; try lock; verify passphrase decrypts current and matches in-memory ident/store row; load current device; `Identity::rotate`; build row/fingerprints; encrypt v3 → `.next`; store transaction with origins; on tx error remove `.next`; rename `.next`; on rename error leave `.next` + return Io (handle consumed); on success update inner identity/row/keystore_version and return outcome. `revoke_device` validates target exists/active/non-current (same locked path) then calls shared rotation with target.

- [ ] **Step 1: Write failing lifecycle e2e tests** in `identity_lifecycle_flow.rs`:
  - backup passphrase/recovery create audits `backup_created` (origins/mode), restore fresh dir → same identity keys/gen/root/prev cert/display/origins, new UUID device id/name, keystore v3, audit `identity_recovered`, reopen works; wrong secret/tampered file fails before creating files; restore into initialized dir refused; restore into identity-less store with a user row refused/not deleted; orphan `.next`/empty store cleaned and init succeeds; file writer helper refuses existing/0600 readable/reopen roundtrip (if in daemon tests use `write_backup_file_new`).
  - legacy v1 fixture: open doesn't rewrite keystore file; backup→restore keeps both legacy origins; rotate → fresh operational keys, root keys/gen/agent stable, `pq_key_origin` fresh, `root_pq_origin` legacy; v1 file itself remains readable.
  - rotate gen0→gen1→gen2: keystore v3, `.next` absent, row gen updated, all live relationships revoked with history kept, active noncurrent devices revoked/current stays, audits (`identity_rotated`, `relationship_revoked`, `device_revoked`), reopen works, rotated backup restore, wrong passphrase no writes, clone-in-use error, `IdentityBusy` with externally held lock, `revoke_device` not found/current/revoked errors + target audit/count.
  - lock/crash tests: `open` returns `IdentityBusy` while lock held >5 s budget (shrink wait only if test seam exists? use thread holding lock and assert busy after ~5s acceptable), second rotation while lock held `IdentityBusy`; open reconciliation case matrix by writing filesystem states directly (forged `.next` only with no row and empty DB → cleaned/NotInitialized; committed row + `.next` matching → adopted; current matches row + stale `.next` → stale removed; `.next` mismatch → fail closed untouched; no `.next` + row but missing keystore → error; `.next` with row but wrong keystore → error). Simulate crash after `.next` before DB and after DB before rename via test helper seams (or construct states directly using output of `encrypt_keystore` + store transaction methods).
  - Need supports manually creating test states: tests may call `Store::open` + store methods + `encrypt_keystore` directly; use real temp dirs.
- [ ] **Step 2: Run failing** `cargo test -p peergent --test identity_lifecycle_flow` (compile failure).
- [ ] **Step 3: Implement** lock/util helpers, `identity.rs`, error variants, rewrite `Daemon::init*`/`open_with_options` to locked helper ordering, export APIs/types in `lib.rs`. Preserve `Daemon::public_identity` now includes generation/root/certs via `Identity::public_identity`.
- [ ] **Step 4: Run green** `cargo test -p peergent --test identity_lifecycle_flow && cargo test -p peergent --lib` plus existing m1/direct tests if impacted; update test fixtures for `keystore_version`/device row expectations.
- [ ] **Step 5: Commit** `git add crates/peergent && git commit -m "feat(identity): add locked persistence, backup/restore, rotation, and devices (M3 Task 2)"`

---

### Task 6: Pairing root pinning, generation transition rules, and prompt summaries

**Files:**
- Modify: `crates/peergent/src/daemon.rs` (transition validation/replacement preview/persist)
- Modify: `crates/peergent/src/pairing.rs`
- Modify: `crates/peergent/src/lib.rs`
- Modify: `crates/peergent-cli/src/main.rs` (only existing `prompt_sas`/`replacement_warning_lines`/test literals to compile and print peer summary per spec §9.2)
- Test: new `crates/peergent/tests/pairing_transition_flow.rs`; update pairing unit tests and existing flow fixtures for `PairingPrompt.peer`, `StoredRelationship` pins.

**Interfaces:**
- `PairingPeerSummary { agent_id: String, display_name: String, key_generation: u32, ml_dsa_fingerprint: String }`; `PairingPrompt { sas: Sas, peer: PairingPeerSummary, replacement: Option<RelationshipReplacement> }`.
- `RelationshipReplacement` adds `old_key_generation: u32`, `new_key_generation: u32`, `keys_rotated: bool`.
- Daemon internals:
  - `pub(crate) struct TrustedPeerBaseline { generation: u32, root: RootPublicKeys, current: PeerPublicKeys }`.
  - `pub(crate) fn validate_transition_against_baseline(incoming: &PublicIdentity, baseline: &TrustedPeerBaseline) -> Result<(), DaemonError>` (pure): exact pinned-root equality; generation rollback, same-gen key swap, skipped generation (>pinned+1) rejection; pinned+1 requires `incoming.verify_pinned_rotation(&baseline.root, &baseline.current.ed25519, &baseline.current.ml_dsa)` and all four incoming current keys differ from baseline current keys; errors `DaemonError::Protocol` clear.
  - `pub(crate) fn validate_pairing_transition(&self, incoming: &PublicIdentity) -> Result<(), DaemonError>`: idle/no relationship -> Ok; live relationship trusted baseline only when current pins `Complete` and stored root pins decode with `decode_root_public_keys` and `agent_id_for(root.ed, root.x) == peer_agent_id`; no trusted baseline -> Ok; otherwise call pure helper.
  - `pub(crate) fn pairing_replacement_preview(&self, incoming: &PublicIdentity, new_rel_id: &str) -> Result<Option<RelationshipReplacement>, DaemonError>`: computes `keys_rotated = any current key differs` (false only all four identical), old/new generations, fingerprints via crypto helper.
  - `persist_paired_relationship` stores incoming current pins + `root_public_keys()` b64 + `peer_key_generation`; `relationship_superseded` audit adds `old_key_generation`, `new_key_generation`, `keys_rotated`.
- Host `wait_for_peer`: call `validate_pairing_transition(&identity)` inside accept loop after signature verification and before break/consume; on `Err` send generic `pairing_reject` + close + continue. After invite accepted/confirm, build `PairingPeerSummary`, preview from incoming identity, prompt includes peer summary. Stored relationship gets root pins/generation from verified `identity.root_public_keys()`.
- Invitee `join_invite_inner`: call `validate_pairing_transition(&payload.inviter)?` after `payload.inviter.validate()` and self check, before dial; prompt includes inviter summary + replacement; stored relationship sets root pins/generation.
- CLI `replacement_warning_lines`: keep `Vec<String>` with first line including `(key generation X -> Y; identity keys rotated|unchanged)` and fingerprint/PQ line; add `pairing_peer_lines(prompt) -> Vec<String>` printed by `prompt_sas` for every pairing (`Peer: name (agent_id)`, key generation, ML-DSA fingerprint). Unit tests updated for new line shape/count and fresh-pairing summary.

- [ ] **Step 1: Write failing tests** in `pairing_transition_flow.rs`, `pairing.rs`/`daemon.rs` unit modules:
  - gen0 pair A↔B: stored `peer_key_generation=0`, root pins equal current Ed/X/ML-DSA; both `PairingPrompt.peer` summaries populated with agent_id/display/generation/fingerprint matching crypto helper, including fresh pairing.
  - A rotates to gen1; B hosts and A joins: both prompts show replacement 0→1, `keys_rotated=true`, `pq_keys_changed=true`, old/new fingerprints; pairing succeeds; B stores gen1 and unchanged root pins; audit `relationship_superseded` includes old/new generation and `keys_rotated`. SAS rejection leaves old B relationship live and unchanged.
  - same-generation re-pair with identical keys/endpoint change is allowed.
  - stale identity matrix, using restored gen0 backup and rotations: `join_invite` rejects pre-dial (stale host listener `accept_timeout(300ms)` times out; no connection) for rollback (gen0 vs B pinned gen1), same-gen key swap (competing gen1' from old backup rotate once vs B pinned legit gen1), and skipped generation (old backup rotated twice gen2' vs B pinned gen1). Error is non-queueable `Protocol`.
  - host-side `pairing.rs` raw-client unit tests (existing private wire helpers) against a host pinned at gen1: stale gen0/competing gen1'/gen2' `InviteOpen` frames receive `pairing_reject`, close, invite remains unconsumed, and a subsequent legitimate gen1 invitee succeeds; root mismatch/partial reuse pure tests below cover those rules.
  - pure `validate_transition_against_baseline` unit tests: root mismatch (incoming root differs from pinned baseline root with otherwise valid certs) rejected; partial operational key reuse at gen1→gen2 rejected (craft gen2 via hidden `from_rotated_material` reusing one gen1 secret, valid root cert + gen1-signed previous cert, baseline pinned at gen1); missing/invalid root pins or LegacyV2/Corrupt current pins classify as no trusted baseline (fresh SAS allowed); pinned+1 with valid certs and all four keys differ accepted.
  - old-backup root-equivalence test: restore gen0 backup into fresh dir C; against B pinned legit gen1, C as-is is rollback-rejected, C rotated once (gen1') is same-gen swap rejected, C rotated twice (gen2') is skipped-gen/previous-cert rejected; new peer D pairs with C via normal SAS (warning path documented).
  - `keys_rotated` any-diff unit test (three same one changed => true; all identical => false; missing/empty legacy pin vs non-empty incoming => true); `peer_key_generation` exposure to CLI/MCP covered Task 8.
- [ ] **Step 2: Run failing** `cargo test -p peergent --test pairing_transition_flow` (compile fail).
- [ ] **Step 3: Implement transition helpers/preview/prompt/summary/store pins/audits and pairing enforcement on both sides; update all pairing tests + CLI existing prompt functions/tests to compile with new prompt fields.**
- [ ] **Step 4: Run green** `cargo test -p peergent --test pairing_transition_flow && cargo test -p peergent && cargo test -p peergent-cli` (update expected prompt tests).
- [ ] **Step 5: Commit** `git add crates/peergent crates/peergent-cli && git commit -m "feat(pairing): pin peer root keys and enforce rotation transitions (M3 Task 2)"`

---

### Task 7: Device enrollment wire protocol, joining host, and existing-device flow

**Files:**
- Create: `crates/peergent/src/enrollment.rs`
- Modify: `crates/peergent/src/wire.rs`, `daemon.rs` (reuse helpers; expose pub(crate) seed/pub identity helpers as needed), `error.rs`, `lib.rs`
- Test: unit tests inside `enrollment.rs`; new `crates/peergent/tests/enrollment_flow.rs`; wire tests in `wire.rs`.

**Interfaces:**
- Wire: `SecretBundleWire` (`#[serde(transparent)]` over `Zeroizing<String>`, redacted `Debug`, Serialize/Deserialize, `from_zeroizing`, `as_str`); `WireMessage::{DeviceEnrollOpen { secret_b64, identity, device_id, device_name, transcript_sig }, DeviceEnrollConfirm { signature }, DeviceEnrollBundle { bundle: SecretBundleWire }, DeviceEnrollComplete { signature }, DeviceEnrollAck {}}`; update `wire_kind`; `send_wire`/`recv_wire_timeout` wrap frame buffers in `Zeroizing<Vec<u8>>` best-effort.
- Constants: `DEVICE_ENROLL_DIAL_TIMEOUT = 60 s`; internal `EnrollmentTimeouts { human, io, accept, dial, lock_poll? }` production default (300s/15s/10s/60s) with `#[cfg(test)]`/pub(crate) constructor.
- Public types:
  - `DeviceJoinOptions { data_dir: PathBuf, passphrase: String, device_name: String, device_id: Option<String>, listen_addr: String, advertise: Option<String>, ttl_ms: u64, now_ms: u64, expected_agent_id: Option<String> }` manual Debug redacts passphrase.
  - `DeviceJoinPrompt { sas: Sas, agent_id: String, display_name: String, key_generation: u32, ml_dsa_fingerprint: String, existing_device_id: String, existing_device_name: String }`.
  - `DeviceJoinOutcome { sas: Sas, agent_id: String, display_name: String, key_generation: u32, device_id: String, device_name: String, parent_device_id: String, parent_device_name: String, pq_key_origin: String, root_pq_origin: String }`.
  - `DeviceEnrollPrompt { sas: Sas, agent_id: String, key_generation: u32, ml_dsa_fingerprint: String, new_device_id: String, new_device_name: String }`.
  - `DeviceEnrollmentOutcome { sas: Sas, agent_id: String, key_generation: u32, new_device_id: String, new_device_name: String, pq_key_origin: String, root_pq_origin: String }`.
  - `DeviceJoinHost::start(options: DeviceJoinOptions) -> Result<Self, DaemonError>`; `enrollment_code(&self) -> &str` (bare `dev1...`; CLI adds prefix), `expires_at_ms(&self) -> u64`, `wait_for_existing_device<F>(self, confirm: F) -> Result<DeviceJoinOutcome, DaemonError> where F: FnOnce(&DeviceJoinPrompt)->bool`.
  - `Daemon::enroll_device<F>(&self, code:&str, confirm:F) -> Result<DeviceEnrollmentOutcome, DaemonError> where F: FnOnce(&DeviceEnrollPrompt)->bool`.
- `DeviceJoinHost::start`: validate device name/id (generate UUIDv4 if None), ensure private data dir, try `identity_lock` fresh-target check (must reject initialized/non-empty without identity; may clean eligible orphan `.next`/empty DB), temp `Identity::generate()`, bind TCP listener with temp keys (`TransportListener::bind_tcp(listen, advertise, NoiseStaticKeys::new(...))`), ensure exactly one TCP endpoint, create code/secret hash/secret; keep secret in `Zeroizing`.
- Host `wait_for_existing_device`: loop until `expires_at_ms` (expired → `DeviceEnrollmentExpired`); accept connection + responder channel auth temp + read open within accept/io budgets; verify secret hash, identity.validate, expected agent, existing device id/name via core, id != own, channel peer matches identity current X/ML-KEM, transcript sig DeviceEnroll over open bytes; invalid attempts close + continue without burning code (check TTL before accepting/after reading open, not after prompt starts). Valid open: derive SAS, build `DeviceJoinPrompt` with `ml_dsa_fingerprint(&identity.ml_dsa_pub)` from crypto; call confirm synchronously; false → best-effort `WireMessage::Error`, close, return `SasRejected`. True → send confirm signature signed by temp identity over confirm bytes; wait `human` timeout for `DeviceEnrollBundle`; `Error`/wrong frame → `DeviceEnrollmentRejected`/Protocol; import bundle and verify imported `public_identity(display, vec![]) == identity` and display/agent/gen/root/certs/keys match (origins from imported identity validated by import); under try identity lock re-verify fresh target, write v3 keystore encrypted with local passphrase + store init transaction (identity row, current code device, parent open device, audit `device_enrolled` invitee fields incl both origins) via Task 5 helper `initialize_fresh_identity_locked`; on failure send Error/close return error; on success sign complete with imported operational identity, send, wait `io` timeout for `DeviceEnrollAck {}`; return outcome. No state rollback after committed persist.
- `Daemon::enroll_device`: decode code + reject expired before dial; load current device/name; reject self device id before dial; build public identity (endpoints empty) + open bytes/signature; dial temp endpoint with `dial_endpoints` expected temp keys + `DEVICE_ENROLL_DIAL_TIMEOUT`; send open; wait `human` for confirm, verify confirm sig with temp keys; SAS + prompt with fingerprint/current gen/new device info; reject → Error + close + `SasRejected`; confirm → export bundle (Zeroizing) send `DeviceEnrollBundle`; wait `io` for complete, verify complete sig with own operational Ed/ML-DSA over complete bytes using payload.device_id; record device via `record_enrolled_device` (active noncurrent, audit `device_enrolled` host role, origins from own identity); on record error best-effort Error + return error (new device may be committed); send ack; return outcome.
- Wire tests: new variants strict serialization `{"type":"device_enroll_..."}`, unknown field/version rejected, `DeviceEnrollBundle` Debug does not contain bundle secret, frame roundtrip; seeded malformed frame loop.

- [ ] **Step 1: Write failing wire + enrollment tests**
  - `enrollment_flow.rs`: new `DeviceJoinHost` + existing daemon enroll both confirm → same SAS; new dir opens with same agent_id/display/keys/gen/root/prev cert/origins, current device id/name = code id/name, parent = existing current active noncurrent, empty relationships; existing dir new device active noncurrent; audit `device_enrolled` both roles; rotated gen2 identity enrollment preserves certs/gen/origins; `expected_agent_id` mismatch leaves host waiting then legitimate succeeds (same host accepts wrong open? wrong open closes + continues, legitimate enrollment succeeds) and match works; wrong-secret/bad-signature/replayed-open/cross-binding fake existing attempts do not burn code, legitimate succeeds; host SAS reject returns SasRejected and nothing persisted; existing SAS reject returns error/no bundle sent; expired code rejected before dial and host expiry; initialized dir `start` refused; enrollment into existing initialized dir refused; device name/id validation/self device id; `revoke_device` after enrollment revokes new device.
  - Unit tests in `enrollment.rs` with `EnrollmentTimeouts` shrunk: delayed human confirmation within timeout succeeds; beyond human timeout fails; TTL expiry during in-progress prompt does not abort; ack loss after new persist returns error but new dir reopens and is valid; partial persist (simulate existing record failure by store state? maybe test via injected failure seam or duplicate current? simplest verify new dir persisted + existing roster lacks when complete sender errors? Could unit test outcome; cover documented via test that after successful new persist, if ack not sent new device reopen works; for existing failure hard to inject without seam. Add internal test seam parameter to `record` helper? Could accept closure? Plan: unit test uses drop/fake connection for ack loss; existing failure via test-only wrapper not needed but add helper test of `record_enrolled_device` failing if new device id equals current (already rejected before).)
  - Wire unit tests.
- [ ] **Step 2: Run failing** `cargo test -p peergent --test enrollment_flow` / `cargo test -p peergent --lib enrollment` (compile failure).
- [ ] **Step 3: Implement** wire wrapper/variants/zeroization, enrollment module, export types, error use.
- [ ] **Step 4: Run green** `cargo test -p peergent --test enrollment_flow && cargo test -p peergent --lib` plus wire tests; existing flows unaffected except `wire_kind` updates.
- [ ] **Step 5: Commit** `git add crates/peergent && git commit -m "feat(enrollment): add authenticated multi-device enrollment protocol (M3 Task 2)"`

---

### Task 8: CLI identity/devices/backup commands, status/doctor, and MCP fields

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`
- Create: `crates/peergent-cli/tests/lifecycle_cli.rs`
- Modify: `crates/peergent-mcp/src/lib.rs` (+ its tests if present)
- Test: CLI unit tests in `main.rs`, new integration test.

**Interfaces:**
- Clap subcommands exactly per spec §11.1:
  - `Commands::Init { name, #[arg(long)] device_name: Option<String> }`
  - `Commands::Identity { #[command(subcommand)] command: IdentityCommands }` with `Rotate`, `Backup { command: BackupCommands }`; `BackupCommands::Create { #[arg(long)] out: PathBuf, #[arg(long, value_enum, default_value="passphrase")] mode: BackupMode }`, `BackupCommands::Restore { #[arg(long="in")] input: PathBuf, #[arg(long)] device_name: Option<String> }`.
  - `Commands::Devices { command: DevicesCommands }` with `List`, `Join { #[arg(long)] name: Option<String>, #[arg(long, default_value="127.0.0.1:7777")] listen: String, #[arg(long)] advertise: Option<String>, #[arg(long)] expect_agent: Option<String> }`, `Enroll { code: Option<String>, #[arg(long)] code_file: Option<PathBuf> }`, `Revoke { device_id: String }`.
- CLI helpers testable: `backup_secret() -> CliResult<Zeroizing<String>>` (reads `PEERGENT_BACKUP_SECRET`, error if unset/empty), `ensure_backup_passphrase_distinct(local, backup) -> CliResult<()>`, `read_enrollment_code(code: Option<String>, file: Option<PathBuf>) -> CliResult<String>` (exactly one; file bounded by `MAX_DEVICE_ENROLL_CODE_BYTES + scheme len + 2`, reject oversize/empty), `read_backup_file(path) -> CliResult<String>` (cap 64 KiB), `pairing_peer_lines(&PairingPrompt) -> Vec<String>`, `device_join_prompt_lines(&DeviceJoinPrompt) -> Vec<String>`, `device_enroll_prompt_lines(&DeviceEnrollPrompt) -> Vec<String>`, `doctor_warnings(&Value) -> Vec<String>`, `device_json(&StoredDevice)`.
- CLI behavior:
  - TTY gates before opening/creating files: `identity rotate`, `identity backup create`, `identity backup restore`, `devices join`, `devices enroll`, `devices revoke` (`require_tty` and `confirm_human` as applicable). `devices list`/`status`/`doctor` no TTY.
  - `init`: pass optional device name via `Daemon::init_with_device_name`.
  - rotate/revoke warnings use spec §9.1 copy (includes stop/restart serve/MCP, backups root-equivalent, other devices not erased); confirm before open; print outcome JSON including revoked device ids/summary.
  - backup create: confirm before open; mode passphrase reads backup secret, refuses equal to local passphrase; recovery ignores env; create via daemon then `write_backup_file_new`; print `{created:true,path,mode,agent_id,key_generation,recovery_code?}`; never print passphrase.
  - backup restore: confirm before open/touch (warning backup+secret equivalent to identity snapshot, restore creates fresh device); read bounded backup; local passphrase + backup secret env; default device name `"Recovered device"`; call `restore_from_backup` with `build_daemon_options(no_iroh)` (refactor open_daemon option construction to share); print `{restored:true,agent_id,display_name,key_generation,device_id,device_name}`.
  - devices join: require tty; passphrase() for new local keystore; default name `"Linked device"`; options listen/advertise/ttl default `DEVICE_ENROLL_TTL_MS`/now; expected agent; `DeviceJoinHost::start`; print `Enrollment code (single use): peergent://device#<code>` + advertised endpoint line, wait with prompt callback printing join warning lines and asking yes; print outcome JSON fields (`agent_id, display_name, key_generation, device_id, device_name, parent_device_id, parent_device_name, sas` string). Use `sas.display()` for JSON string.
  - devices enroll: require tty; read code (positional or file); open daemon; prompt callback prints enroll warning lines and asks yes; print outcome JSON (`agent_id,key_generation,new_device_id,new_device_name,sas`).
  - devices list: print `{current_device_id, devices:[device_json...]}`; `device_json` fields exact.
  - status_json adds generation/device/active count/keystore_version/legacy flags/origins; `peer_json` adds `peer_key_generation`; MCP status adds `key_generation`; MCP list_peers adds `peer_key_generation`; tool count still six.
  - doctor: adds warnings array from `doctor_warnings` (legacy pq keys → rotate; legacy root keys → fresh identity explanation), `audit_ok`, keystore exist.
  - Prompt warnings: join: only confirm if agent_id/fingerprint match existing device, otherwise may install impostor, show all fields; enroll: only approve if you generated code on your own new device, approving transfers full identity/root/recovery authority to that device, any SAS can be computed by code generator, show agent_id/display/gen/fingerprint/new device id/name; rotate/revoke copy exact.
- Tests:
  - unit: backup distinct helper, bounded code file reader (exact cap passes, cap+1 fails, both/neither), backup file cap, doctor warnings both legacy flags, device_json, pairing peer lines fresh + replacement, join/enroll warning copy contains required phrases and all fields.
  - integration `lifecycle_cli.rs` using `env!("CARGO_BIN_EXE_peergent")` + `Command` (stdin null, env data dir temp, passphrase set): every TTY-gated command fails nonzero before creating identity files (e.g., rotate/backup create/join/enroll/revoke/backup restore on uninitialized temp dir and initialized dir; assert no `identity.json`/`.next`/backup file created). Headless status/doctor after init JSON contains new fields; devices list JSON. CLI non-TTY tests cannot exercise interactive SAS; library e2e covers.
  - MCP tests: start McpServer with rotated daemon (rotate? daemon handle consumed; reopen rotated dir) and assert status includes `key_generation:1`, list_peers includes `peer_key_generation`; tools/list length 6 and no identity tool.
- [ ] **Step 1: Write failing tests** (unit + integration + MCP).
- [ ] **Step 2: Run failing** `cargo test -p peergent-cli -p peergent-mcp`.
- [ ] **Step 3: Implement commands/helpers/status/MCP fields; factor `build_daemon_options(no_iroh)` used by open/restore.**
- [ ] **Step 4: Run green** `cargo test -p peergent-cli -p peergent-mcp`.
- [ ] **Step 5: Commit** `git add crates/peergent-cli crates/peergent-mcp && git commit -m "feat(cli): add human-only identity and device lifecycle commands (M3 Task 2)"`

---

### Task 9: Fuzz/perf evidence, documentation sync, and full verification

**Files:**
- Modify: `fuzz/Cargo.toml`, create `fuzz/fuzz_targets/{decode_enrollment_code,parse_recovery_code,parse_backup_header,import_secret_bundle}.rs`
- Create: `crates/peergent-crypto/tests/perf_lifecycle.rs`, `crates/peergent/tests/perf_lifecycle.rs` (ignored)
- Modify docs: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY.md`, `docs/README.md`, `docs/ROADMAP.md`, `docs/ADAPTERS.md`, main spec `docs/superpowers/specs/2026-12-27-peergent-design.md`, `CHANGELOG.md`, Task 2 spec §15 as-built, this plan As-built appendix if needed.
- Evidence: `.superpowers/sdd/2026-12-27-peergent-m1/progress.md` (ignored ledger; append after CI).

**Interfaces:** none new; fuzz crates call public crypto APIs.

- [ ] **Step 1: Add fuzz targets** (each calls the corresponding parser with arbitrary bytes as UTF-8 lossy/str; `import_secret_bundle` calls `Identity::import_secret_bundle`; `parse_backup_header`; `parse_recovery_code`; `decode_enrollment_code`). Add `[[bin]]` sections in `fuzz/Cargo.toml`. Run each for 60 s:
  `cd fuzz && cargo +nightly fuzz run <target> -- -max_total_time=60` (if nightly/cargo-fuzz unavailable, investigate; Task 1 used it). Record iteration counts; no crashes. Run seeded always-on loops are already in crypto tests (Tasks 2–3).
- [ ] **Step 2: Add ignored perf tests** measuring release: rotation `Identity::rotate` + validate/pinned-verify timings; backup Argon2id 64MiB/t3/p1 encrypt/decrypt; recovery code generate/parse; local enrollment host+existing daemon handshake (loop enough iterations), assert only sane sanity bounds not timing thresholds; run `cargo test --release -p peergent-crypto --test perf_lifecycle -- --ignored --nocapture` and `cargo test --release -p peergent --test perf_lifecycle -- --ignored --nocapture`; record numbers.
- [ ] **Step 3: Docs sync** (all exact features/formats/rules/residuals per spec §13):
  - PROTOCOL: identity generations/root anchor/dual certs/signing bytes/fingerprints, keystore v3, secret bundle, backup/recovery, enrollment code/wire/transcripts/timeouts, schema v7/audit events, pairing root pins/transition matrix, vectors/measured sizes/perf/fuzz/migration matrix, CLI/MCP/admin.
  - THREAT_MODEL/SECURITY: root pinning/dual-cert bounds, old backups root-equivalent/stale rotation limits, enrollment code phishing/stolen code, device revocation semantics (local rotate + manual re-pair, other device not erased), no sync/fan-out/server escrow/remote wipe, v1 provenance/root residual, lock/concurrency/running daemon restart, TTY/automation residual.
  - README/ADAPTERS/ROADMAP/CHANGELOG/main spec: user-facing commands, backup warnings/recovery drills, M3 Task 2 delivered + gate pending, version unchanged `0.1.0-alpha.2`; update test counts with actual.
  - Spec §15: mark focused review APPROVED, fill as-built deviations (if any), measured sizes/perf/fuzz, test counts, links.
- [ ] **Step 4: Full verification** run and capture output:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace` (debug) and `cargo test --release --workspace` — expect 0 failed; record passed/ignored counts (note ignored perf tests).
  - `cargo build --release -p peergent-cli` and CLI smoke (`--version` stays `0.1.0-alpha.2`, init/status/doctor/devices list help text, MCP initialize/tools/list still 6 tools using shell JSON-RPC smoke).
  - `scripts/verify-v3-interop.sh` (expect OpenSSL interop 12/12 as Task 1 unless changed; investigate any difference).
  - local markdown link checker over README/docs (0 broken), tracked old-token grep (expect none), `git diff --check`.
  - fuzz results + perf numbers recorded in spec/PROTOCOL.
- [ ] **Step 5: Commit docs/evidence**  
  `git add fuzz crates docs CHANGELOG.md README.md && git commit -m "docs: document identity lifecycle and record Task 2 evidence (M3 Task 2)"` (adjust paths to actual repo root layout; README at root if present).
- [ ] **Step 6: Final independent implementation/security review** (separate reviewer; not in this plan's task steps): dispatch after local checks, fix findings, re-run full verification, push `main`, verify CI green, append ignored ledger; do not tag.

---

## Self-review notes

- Spec coverage mapped: Tasks 1–2 cover §5–§6.1–6.2; Task 3 covers §6.2 backup/recovery/enrollment crypto + §7–§8.4 transcript/code; Task 4 §10; Task 5 §6.3/§7.3/§9.1/§11.2 audit; Task 6 §9.2; Task 7 §8.3–8.4; Task 8 §11.1 + MCP; Task 9 §13/§14 docs/evidence. §12 threat model in docs Task 9 and enforced by tests.
- Exact interfaces are defined in each task's Interfaces block; later tasks reference them rather than restating bodies.
- Review Focus items each map to tests in Tasks 2/3/5/6/7/9.

## As-built notes

- **Delivered:** all nine tasks implemented as eight per-task commits on `main`
  (Tasks 1–8) plus the Task 9 docs/fuzz/perf commit; no per-task tag, no milestone tag.
  Realized layout: `crypto::{identity,secrets,keystore,backup,recovery,enrollment,
  transcripts}`, `core::device`, `store` schema v7 + devices/transactions, daemon
  `identity.rs` + `identity_lock.rs` + `enrollment.rs`, pairing transition helpers,
  CLI lifecycle commands/helpers, MCP generation fields (six tools unchanged).
- **Deviations/rulings (see ledger):** Task 1 test corrected for gen2 previous-cert
  signer (gen1 verifies, gen0 fails); `IdentitySecretsV3::to_identity` borrows `&self`
  instead of `into_identity`; `DeviceJoinHost::start` is async; enrollment timeout tests
  use crate-internal timeout seams; `initialize_identity_with_devices` requires the
  entire store empty; keystore v3 decrypt additionally validates the reconstructed
  public identity (rejects operational-root key reuse); existing pairing repair test
  fixture clears root pins to model corrupt/no-trusted-baseline replacement.
- **Verification:** cargo fmt/clippy `-D warnings` clean; debug and release workspace
  tests **448 passed / 0 failed / 6 ignored**; release CLI build + CLI/MCP smoke OK;
  OpenSSL v3 interop 12/12; new fuzz targets 60 s each with 0 crashes/hangs (runs
  1,315,509 / 1,388,815 / 1,386,949 / 1,375,762); release perf numbers in PROTOCOL
  §13.6 / spec §15; 45 local doc links 0 broken; old-token grep 0; diff check clean.
  Independent implementation/security review #1 (0 Critical, 2 Important, 4 Minor) fixes
  (live-only baseline lookup, centralized keystore/bundle root-reuse validation, v1-origin
  enrollment + CLI doctor e2e, zeroization/Debug redaction, docs/TTL/test counts) verified
  by focused re-review **APPROVED/CLEAN**. No tag (`v0.1.0-alpha.3` waits for the M3 exit
  gate after Tasks 3–5).
