# Peergent M3 Task 2 — Identity & Trust Lifecycle (design)

Status: **APPROVED after independent security/crypto review #1 and focused re-reviews
#2–#4** (findings C1–C2, I1–I8, M1–M10, NEW-I1, M-A–M-I resolved in §15–§16; re-review #4
verdict **APPROVED**)
This is the binding design for M3 Task 2 (self-sovereign multi-device enrollment,
encrypted backup/recovery, key rotation/device revocation, re-pair handling, keystore
versioning/migration). It builds on
`2026-12-27-peergent-design.md`, `2026-12-28-peergent-m3-crypto-v3-design.md`
(protocol v3), `docs/PROTOCOL.md`, and `docs/ROADMAP.md` M3 item 2.
Review history and binding resolutions are tracked in §15–§16.

## 1. Intent, goals, non-goals, anti-goals

**Intent.** Give a Peergent user a self-sovereign way to keep their agent identity across
device loss/replacement and safely retire a lost or stolen device, without a Peergent
account server, cloud escrow, or silent weakening of the pinned-key/SAS trust model.
Muse Network achieves account recovery through Meta account identity/vouching and a cloud
VM; Peergent deliberately has neither, so the local identity lifecycle must be explicit,
human-verified, recoverable by the user, and honest about what revocation cannot do.

**Goals.**

1. **Multi-device enrollment (identity continuity without a server).** A new installation
   can be enrolled into an existing agent identity after explicit human approval on the
   existing device, verified by a SAS/fingerprint on both sides, over an authenticated
   hybrid-PQ TCP channel. Both devices then hold the same agent identity (`agent_id`) and
   each has its own keystore passphrase and local data store. Enrollment has no central
   service and no cloud copy.
2. **Encrypted backup & recovery (no escrow).** Export a portable, versioned, authenticated
   encrypted identity backup using either a user passphrase or a generated high-entropy
   recovery code; restore it on a fresh installation. Only the user holds the file and
   secret; losing both means the identity is unrecoverable, and old copies remain
   decryptable by whoever has them (documented residual).
3. **Key rotation & device revocation with a stable `agent_id`.** Rotate all four
   operational keys to a fresh generation using a root-anchored rotation certificate that
   keeps the existing `agent_id`; invalidate the old operational keys for protocol
   traffic/Postbox, revoke local peer relationships, and require explicit re-pairing with
   each peer. Peers verify the rotated identity, display a pre-SAS replacement warning with
   key generation/fingerprints, supersede the old live relationship on SAS confirmation,
   and reject generation rollback or same-generation key swaps while a live relationship is
   pinned.
4. **Keystore/schema evolution without silent data loss.** Keystore v3 (with v1/v2 read and
   migration), SQLite schema v7 (device roster + key generations + pinned peer root keys),
   transactional rotation, cross-process-locked pending-keystore commit, and
   re-randomization of v1-migrated **operational** PQ keys on rotation. Backup/restore/
   enrollment preserve persistent provenance markers (`pq_key_origin=root_pq_origin=
   legacy_v1_derived`) so the legacy warning survives keystore v3; only rotation (fresh
   operational keys) changes `pq_key_origin` to `fresh`; `root_pq_origin` stays legacy
   until a fresh identity. The v1 root-anchor ML-DSA seed remains derived from the legacy
   Ed25519 seed (root residual; old v1 backups stay root-equivalent).
5. **Reusable, testable architecture.** Identity/rotation/certificate/enrollment-code/
   backup/recovery-code primitives live in `peergent-crypto`; schema and transactions in
   `peergent-store`; protocol/daemon/pairing/device-enrollment orchestration in
   `peergent`; human-only commands in `peergent-cli`; six-tool MCP boundary unchanged.

**Non-goals (explicitly deferred, not silently approximated).**

- **No multi-device message/state synchronization or fan-out.** Enrolled devices share the
  identity but keep independent local SQLite stores (relationships, messages, rules,
  approvals, Postbox outbox, device roster). No message history, rules, or message mailbox
  is synced; peers still store one live relationship with one endpoint set per agent. A
  new device must pair/re-pair with peers to communicate; only one endpoint set per live
  relationship is pinned at a time. True multi-device fan-out/per-device messaging keys
  would require protocol-level device certs/rosters and is a separate future milestone.
- **No per-device messaging keys, device certificates for peer traffic, or device-key
  protocol v4.** All operational protocol messages of a device use the identity's current
  four operational keys, as in v3.
- **No server/cloud escrow, social recovery, or backend account vouching.** Backup files
  are user-held; recovery is by file + secret, previous device enrollment, or old device
  approval.
- **No remote wipe/erase of a lost device.** Revocation is cryptographic for future peer
  sessions after peers re-pair; local data and any root-anchor keys already copied to the
  lost device remain on it (root-anchor residual in §12).
- **No automatic recovery if every device, backup file, recovery code, and passphrase is
  lost.** The identity is then unrecoverable; create a fresh identity and re-pair.
- **No new CLI backup for the SQLite message database.** Only identity secrets, identity
  metadata (agent_id, display name, key generation, root anchor, rotation/previous
  certificates, PQ-key provenance) are in the identity backup. No device identifier is in
  a backup; restore always creates a fresh local device row/device_id.
- **No iroh/NAT-transversal enrollment in this task.** Device enrollment uses hybrid PQNoise
  TCP (local/LAN/Tailscale/port-forward). Remote onboarding uses backup/recovery or a
  future iroh/QR UX task.
- **No automatic keystore rewrite on daemon open.** v1/v2 keystores remain readable; v1
  identities carry the deterministic-PQ migration residual until the user rotates
  (`peergent identity rotate`), which writes keystore v3 with fresh random keys.

**Anti-goals.**

- Never store an unencrypted secret backup or recovery code on disk or in logs/audit.
- Never let recovery/enrollment/rotation bypass SAS/human confirmation or silently replace
  a pinned peer key; never auto-trust a new device or a rotated generation.
- Never accept a lower key generation over an existing live relationship, or different
  keys at the same generation, as a silent “repair”.
- Never claim a stolen-device root key can be erased cryptographically while the same
  `agent_id` root is retained; document the root-anchor residual honestly.
- Never add new crypto primitives/libraries when existing reviewed primitives
  (Argon2id, XChaCha20Poly1305, Ed25519/ML-DSA-65 hybrid signatures, Noise hybridXX) fit.
- Never expose identity lifecycle operations (backup, recovery, enrollment, rotation,
  device revocation) to MCP/host agents; keep them human CLI/TTY-gated.

**Constraints.** Rust 1.96/edition 2024; `#![forbid(unsafe_code)]`; Apache-2.0; no new MCP
tools; no new crypto dependencies (reuse `argon2`, `chacha20poly1305`, `sha2`, existing
hybrid signatures); protocol `PROTOCOL_VERSION = 3` remains (v3 was unreleased at Task 1
delivery; additive optional identity-generation fields keep generation-0 v3 JSON/vectors
byte-identical); pre-1.0 breaking changes allowed and documented; persisted data migrated.

## 2. Current state (after M3 Task 1)

- Identity: four-key `Identity` (Ed25519, X25519, ML-DSA-65, ML-KEM-768);
  `agent_id = agent_id_for(ed25519_pub, x25519_pub)`; keystore v2 written / v1 read with
  deterministic PQ KDF; SQLite schema v6 (`identity` PQ pubs, `relationships` peer PQ
  pins); `Identity::generate()` draws four OS-random seeds; v1-migrated PQ keys are
  deterministic from the legacy Ed25519 seed until rotation.
- Pairing: `prg3` invite v3, mandatory hybrid responder `ChannelAuth` before
  `InviteOpen`, SAS v3 over channel binding, hybrid-signed transcripts, re-pair
  replacement preview (`PairingPrompt.replacement`: `old_rel_id`, `new_rel_id`,
  `pq_keys_changed`, old/new ML-DSA fingerprints), `relationship_superseded` audit with
  `pq_keys_changed`. No key-generation concept: re-pairing with a different key set
  requires a different `agent_id` (derived from keys), so full key rotation would look
  like a new peer and leave stale links pinned to the old identity on peers.
- Local storage: one data dir with `identity.json` (encrypted keystore), `peergent.sqlite`
  (plaintext SQLite), no device roster, no backup/recovery command, no rotation/revocation
  command, no enrollment protocol; `Daemon::open` validates keystore vs store identity row
  and migrates legacy PQ columns; keystore/DB multi-file updates are not crash-journaled.
- External context: Task 1 left a contractual debt: Task 2 must re-randomize PQ seeds
  when re-encrypting/rotating a v1-migrated identity. Postbox record sealing remains
  classical (unchanged here); hybrid PQ Postbox sealing stays a future residual.

## 3. Research, prior art, and Muse comparison

We compared four reference points; they shape the chosen model but none is copied
wholesale.

- **Muse Network (Meta; public materials):** relies on Meta account identity, backend
  vouching/admission tickets/revocation, and a cloud VM with continuous backups; Meta can
  prevent/delay a connection and account recovery is account-provider recovery. This is
  strong UX but the opposite of Peergent's local-first/self-sovereign model. Peergent
  cannot outsource recovery to an account server and must not copy central account
  identity; it needs explicit user-held backup/recovery and cryptographic revocation for
  peers.
- **Signal (linked devices & secure backups):** all linked devices share identity keys
  while each has its own per-device encryption keys; a new device shows a provisioning QR
  with an ephemeral key, an existing device scans and approves, and keys are provisioned
  over an encrypted channel (no server-readable copy; Signal servers hold encrypted
  bundles only). Signal's on-device backup is protected by a 64-character recovery key
  that Signal never sees; losing the key is unrecoverable; a new key protects future
  archives while old archives stay decryptable with the old key. We adopt the
  provisioning-QR/code + primary-device-approval shape, recovery-key-only-user-holds
  principle, and honest “old backups stay decryptable” residual. We do not implement
  per-device messaging keys/fan-out (server-assisted; out of scope).
- **Matrix (cross-signing, key backup, recovery):** a stable cross-signing identity
  (master key with self/user-signing keys) signs device keys so peers verify once; new
  devices are verified from an existing device or recovery key; losing every device and
  the recovery key forces an identity reset and re-verification, while keeping
  unencrypted account data. We adopt the idea of a stable identity anchor above rotating
  device keys and explicit warning on identity changes; our root-anchored rotation
  certificate achieves the stable identifier without a homeserver or key-directory
  propagation. We reject server-side device lists/roster sync as out of scope.
- **NIST SP 800-57 Pt 1 Rev 5 / OWASP Key Management:** separate cryptoperiods for
  keys; compromise invalidates a cryptoperiod; revocation requires notifying relying
  parties; backups are for availability/recovery and are an additional attack surface;
  backup/escrow must remain under the owner's control; rotation should be planned with
  re-encryption/notifications. This supports explicit generation numbers, peer-side
  rollback rejection, and honest limits on remote notification (peers must re-pair).
- **Recovery/backup engineering patterns (e.g., SEMP recovery bundle, OWASP/industry
  practices):** Argon2id KDF with header bound as AEAD associated data, XChaCha20-Poly1305,
  strict versioned header, random salt/nonce, bounded KDF parameters, recovery code
  generated locally and never stored; passphrase minimum length. We follow these existing
  Peergent keystore conventions with a distinct backup format/domain and a new
  24-word recovery code built from Peergent's existing 64-word SAS list.

**Comparison summary for the gap (Task 2 vs Muse):** Muse solves recovery with account
infrastructure and solves multi-device with cloud state/backups. Peergent cannot and must
not do either; it wins by openness/local ownership: user-held portable encrypted backup
and recovery code, device enrollment over direct hybrid PQ channel with dual human SAS,
stable-agent-id rotation that peers can verify and that rejects rollbacks, and no
account/escrow dependency. The cost is explicit non-goals: no sync/fan-out, no remote
wipe, re-pairing required after rotation/revocation.

**Sources consulted (2026-12-28):**
- Signal — “A Synchronized Start for Linked Devices” (signal.org/blog/a-synchronized-start-for-linked-devices, 2025-01-27), “Introducing Signal Secure Backups” (signal.org/blog/introducing-secure-backups, 2025-09-08), “Backup and Restore Messages” support article (64-character recovery key, unrecoverable if lost).
- Matrix — Client-Server E2EE spec cross-signing section (github.com/matrix-org/matrix-spec), MSC4153 invisible crypto, Matrix Docs “Account Security”/recovery scenarios, matrix-sdk `Recovery` API (`reset_key`, `reset_identity`).
- NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management: cryptoperiods, compromise invalidating the cryptoperiod, revocation notification, backup/archive storage under owner control.
- OWASP Key Management Cheat Sheet — backup vs escrow, rotation, backup/secret storage as attack surface.
- SEMP recovery-bundle spec (github.com/semp-dev/semp-spec/blob/main/recovery.md) — versioned backup header, Argon2id + XChaCha20Poly1305, KDF parameters bound in header, local-only recovery secret.
- Peergent research doc `docs/research/2026-12-27-muse-network-deep-dive.md` and Meta public Muse Network/help pages (account-backed recovery, VM backups, backend vouching/revocation, no relay message keys) — comparison only, no code/assets copied.

## 4. Approaches considered

### A. Shared identity bundle + root-anchored rotation generations + authenticated device enrollment + portable encrypted backup (chosen)

- Identity keeps a stable `agent_id` derived from **root anchor** keys (initial Ed25519 +
  X25519 public keys, with root Ed25519 + ML-DSA-65 signing seeds retained). Generation 0
  uses current keys as root (existing v3 identities unchanged). Rotation generates fresh
  operational four-key material and a deterministic hybrid **root-signed rotation
  certificate** plus a **previous-generation operational co-signature**; `PublicIdentity`
  carries optional `key_generation` + root public keys + both certificates when generation
  > 0 (gen-0 JSON unchanged). Live peers pin root keys and current keys, so automatic
  replacement requires pinned roots, the previous-generation co-signature verified with
  pinned previous keys, and generation exactly pinned+1.
- Enrolled devices receive the full secret bundle over a hybrid-PQ TCP enrollment
  channel after dual human SAS confirmation (new device displays one-time `dev1` code;
  existing device dials, proves identity, both approve SAS, existing sends bundle, new
  device persists and proves completion). Each device has its own keystore passphrase and
  local DB/device roster; no sync.
- Backup is a versioned passphrase- or recovery-code-encrypted file wrapping the same
  strict secret bundle; restore initializes a fresh data dir only.
- Rotation/revocation rotates operational keys, revokes local peer links and other active
  device records, and peers re-pair (same `agent_id`, higher generation) through the
  existing pairing SAS with an expanded replacement warning. Peers reject root mismatch,
  rollback/lower generation, same-generation key swaps, partial key reuse, and skipped
  generations (>pinned+1; explicit revoke + fresh pair required) while a live relationship
  is pinned.
- Trade-offs: protocols remain v3-compatible (no per-message changes, no new device
  identity protocol); implementable and testable now. Limits: shared identity keys across
  devices; root anchor seeds live in keystore/backups (a stolen snapshot can mint the
  immediate next generation from that snapshot, but existing live peers pin root keys and
  require the pinned previous-generation co-signature plus human SAS for replacement; they
  cannot be silently replaced and peers already pinned at a later generation reject the
  snapshot); no sync/fan-out; peers must re-pair after rotation; old backups stay
  decryptable and remain root-equivalent for new peers/peers still at that snapshot.

### B. Per-device keys + identity root + device roster propagation (full Signal/Matrix-like model)

- Each device gets its own signing/transport/Postbox keys certified by a root identity;
  peers verify device certificates and accept multiple devices; revocation updates a
  signed roster; peer fan-out/Postbox routing needs per-device keys and/or roster sync.
- Pros: stronger device isolation, possible true multi-device fan-out, root could be kept
  offline. Cons: requires protocol v4 envelopes/transports/Postbox, peer-side roster
  distribution and rollback protection, significant new protocol/state and tests; not
  achievable with high quality as one bounded task, and conflicts with the roadmap's
  “identity lifecycle + re-pair handling” emphasis. Deferred as the future multi-device
  messaging design; our generation model leaves room for it.

### C. Backup-only recovery + fresh identity per device (no enrollment/rotation cert)

- Skip device enrollment protocol/roster; treat a new device as restore-from-backup or a
  fresh identity; rotation creates a brand-new `agent_id` (new identity) and peers must
  manually revoke the old peer and pair the new one.
- Pros: smallest implementation. Cons: fails the roadmap's multi-device enrollment
  requirement and leaves stale old-identity links active on peers after rotation until
  each peer manually revokes; weaker revocation/UX. Rejected.

**Choice: A.** It satisfies the roadmap's explicit exit evidence (enroll/verify/rotate/
revoke/recover, wrong-code/replay, backup corruption), preserves v3 protocol stability
and the existing SAS/replacement security model, and records the real limits instead of
pretending to deliver server-assisted fan-out.

## 5. Identity generations, root anchor, rotation certificate

### 5.1 Versions and versions table additions

| Item | Task 2 value |
| --- | --- |
| Protocol version | stays `3` (identity-generation extension; gen-0 JSON/vectors byte-identical) |
| `PublicIdentity` | optional generation fields for generation > 0 (`rotation_cert` root-signed + `previous_cert` previous-generation co-signature); gen-0 JSON unchanged |
| Keystore version written | `3` (reads v1, v2, v3; v1/v2 map to generation 0) |
| SQLite schema version | `7` (devices table, identity/relationship key-generation columns) |
| Device enrollment code | `peergent://device#dev1.<b64url(payload_json)>.<b64url(secret)>`, max 32 KiB |
| Backup file format | `peergent-backup` version `1`, unlock `passphrase` or `recovery_code` |
| Recovery code | 24 words (23 data + 1 checksum) from `WORDLIST` (64 words), 138 bits entropy |
| New signature purposes | `identity-rotate` (root + previous-gen co-signatures), `device-enroll` (`peergent/sig/v3/{purpose}/{alg}\0`) |
| New wire frames | `device_enroll_open`, `device_enroll_confirm`, `device_enroll_bundle`, `device_enroll_complete`, `device_enroll_ack` |

### 5.2 Root anchor, rotation proofs, and pinned root keys

- **Generation 0 (v3 identity):** root anchor is implicit: `root_ed25519_pub =
  ed25519_pub`, `root_x25519_pub = x25519_pub`, `root_ml_dsa_pub = ml_dsa_pub`; no root
  fields/certificates in `PublicIdentity` or keystore v3 payload; `agent_id =
  agent_id_for(ed25519_pub, x25519_pub)` as before. Existing v3 vectors unchanged.
- **Divergence at rotation (generation g > 0):** root anchor persists as:
  - root Ed25519 public key + retained root Ed25519 32-byte signing seed;
  - root X25519 **public** key only (its secret is discarded after generation 0; it is an
    immutable component of `agent_id`, no longer used for DH/Postbox);
  - root ML-DSA-65 public key + retained root ML-DSA-65 32-byte signing seed.
  - root ML-KEM-768 keys are not retained or referenced (root anchor provides stable id
    components and rotation signing authority only).
- **Operational keys:** current Ed25519, X25519, ML-DSA-65, ML-KEM-768 used for all
  protocol operations (Noise static keys, iroh endpoint id, channel auth, pairing,
  signatures, envelopes, Postbox static X25519). `agent_id =
  agent_id_for(root_ed25519_pub, root_x25519_pub)` for every generation. Endpoint binding
  (iroh `endpoint_id == ed25519_pub`) uses the **current operational** Ed25519 key.
- **Rotation proof:** every generation > 0 carries **two** `HybridSignature`s over the
  same `rotation_signing_bytes`:
  1. `rotation_cert` — signed by the **root** Ed25519 + root ML-DSA-65 keys. This makes
     `agent_id` self-certifying against the root anchor and lets a peer with no prior
     history validate a rotated identity (human SAS remains the trust bootstrap for new
     peers).
  2. `previous_cert` — signed by the **immediately previous generation's operational**
     Ed25519 + ML-DSA-65 keys (from `Identity::rotate` before those keys are discarded).
     At generation 1 the previous operational keys are the generation-0 keys, which equal
     the root Ed25519/ML-DSA keys, so both deterministic signatures are identical
     (`previous_cert == rotation_cert` is required by validation at generation 1).
  ```text
  rotation_signing_bytes =
    "peergent/identity/rotate/v3\0"
    || lp_u32(agent_id)                    (u32 BE length + UTF-8 agent_id)
    || generation_be_u32
    || root_ed25519_pub[32] || root_x25519_pub[32] || root_ml_dsa_pub[1952]
    || ed25519_pub[32] || x25519_pub[32] || ml_dsa_pub[1952] || ml_kem_pub[1184]
  ```
  Each hybrid signature applies its own purpose/algorithm prefix
  (`peergent/sig/v3/identity-rotate/{ed25519|ml-dsa-65}\0`) before these bytes, using
  `SignatureDomain::IdentityRotate`. Both signatures are deterministic (fixed seeds/pinned
  vector).
  - A peer holding a live relationship at generation N verifies an automatic replacement
    at generation N+1 with **its pinned** root keys (`rotation_cert`) and **its pinned**
    previous operational Ed25519/ML-DSA keys (`previous_cert`), not merely with root keys
    carried inside the incoming identity. This bounds what a stale root-bearing backup or
    device pinned at generation N can mint: it can derive at most the next generation N+1;
    once a peer has accepted legitimate generation N+1, the stale snapshot cannot produce
    an accepted N+2 (its `previous_cert` is not signed by the pinned N+1 operational keys).
  - New peers with no live relationship validate `rotation_cert` against the root fields
    in the identity (and `agent_id` = hash(root Ed25519, root X25519)); `previous_cert` is
    checked for canonical HybridSignature encoding only at generation > 1 (it cannot be
    verified without the previous keys). Fresh pairing always requires human SAS and shows
    display name/agent_id/fingerprint.
- **`Identity::rotate(&self)`:** generation `g.checked_add(1)` (error at `u32::MAX`); keeps
  root seeds/public values (for g = 0 takes current Ed25519/ML-DSA seeds and current X25519
  public key as root; for g > 0 reuses stored root seeds/public values); draws four fresh
  independent OS-random operational seeds; computes `rotation_signing_bytes` for the new
  keys; signs `rotation_cert` with the root keys and `previous_cert` with the current
  (previous-generation) operational keys; builds the new `Identity`; discards all old
  operational secrets. Sets `pq_key_origin = Fresh`. For a v1-migrated identity this
  re-randomizes all four operational keys; the root ML-DSA seed remains the legacy-derived
  root seed (documented root residual, §12), and old v1 keystores remain root-equivalent
  credentials for peers still pinned at/below generation 0.
- **`PublicIdentity` extension** (existing fields first, then optional fields before
  `endpoints`; optional fields `#[serde(default, skip_serializing_if = ...)]` so
  generation-0 serialization is byte-identical to Task 1):
  ```json
  {
    "agent_id": "prg_...",
    "display_name": "Alice",
    "ed25519_pub": "<b64url 32B current>",
    "x25519_pub": "<b64url 32B current>",
    "ml_dsa_pub": "<b64url 1952B current>",
    "ml_kem_pub": "<b64url 1184B current>",
    "key_generation": 2,
    "root_ed25519_pub": "<b64url 32B>",
    "root_x25519_pub": "<b64url 32B>",
    "root_ml_dsa_pub": "<b64url 1952B>",
    "rotation_cert": { "ed25519": "<b64url>", "ml_dsa": "<b64url>" },
    "previous_cert": { "ed25519": "<b64url>", "ml_dsa": "<b64url>" },
    "endpoints": [ /* EndpointDescriptor */ ]
  }
  ```
  - **Canonical generation encoding:** `key_generation` is `u32` with
    `#[serde(default, skip_serializing_if = "is_zero")]`. JSON omitted or explicit `0` both
    deserialize to 0 and serialize omitted; JSON `null`/negative/non-integer/unknown field
    is rejected by strict serde. At generation 0 all five root/rotation fields MUST be
    absent (`None`); any present—including empty strings/objects—fails validation.
  - **Generation > 0 validation:** all five fields required; canonical base64url/exact
    lengths for root keys; root keys pass Ed25519 point, X25519 contributory, and ML-DSA
    verifying-key checks; `agent_id_for(root_ed25519_pub, root_x25519_pub) == agent_id`;
    `rotation_cert` verifies with the root Ed25519 + ML-DSA keys over the bytes above
    (`SignatureDomain::IdentityRotate`); `previous_cert` has canonical HybridSignature
    encoding/lengths; when `key_generation == 1`, `previous_cert == rotation_cert`; current
    operational Ed25519, X25519, and ML-DSA public keys each differ from the root
    counterparts (rotation cannot reuse a root key operationally). Any failure is
    `CryptoError::InvalidKey`/`InvalidSignature` (fail closed; never downgraded to gen 0).
  - **Pinned root keys / peer transition helper:** `PublicIdentity` exposes
    `root_public_keys()` (for gen0 returns current Ed25519/X25519/ML-DSA; for gen>0 the
    declared root keys) and
    `verify_previous_rotation(&self, previous_ed25519: &[u8;32], previous_ml_dsa:
    &[u8;1952]) -> Result<(), CryptoError>` (verifies `previous_cert` over the identity's
    rotation bytes with the supplied pinned previous operational keys).
    `StoredRelationship` pins `peer_root_ed25519_pub`, `peer_root_x25519_pub`,
    `peer_root_ml_dsa_pub` alongside the current four pins (schema v7, §10). A replacement
    of a live Complete-pinned relationship requires incoming root keys to equal the pinned
    root keys **and** verifies certificates with the pinned root/previous keys before
    consider/consume/SAS (§9.2); root mismatch is rejected outright.
  - **Size budget:** with two certificates a rotated `PublicIdentity` adds ~11.9 KB JSON
    to the generation-0 shape; a rotated `prg3` invite with one TCP endpoint and short
    display name measures under the 32 KiB cap (exact measured length pinned by test;
    creation fails clearly if a long display/relay URL exceeds the cap—never truncate or
    downgrade).
- **Fingerprints:** human-facing ML-DSA fingerprint continues to use the existing
  replacement-preview helper `ml_dsa_fingerprint`: `sha256:` + lowercase hex of the first
  8 bytes of plain `SHA-256(decoded ml_dsa_pub)` (16 hex chars; empty renders `none`;
  undecodable non-empty pins hash raw string bytes as today). A pinned vector locks this
  definition. SAS is the cryptographic authenticator; the short fingerprint is human UX.
  Generation is shown separately; signature prefixes are never reused for fingerprints.

## 6. Keystore v3, secret bundle, and migrations

### 6.1 Keystore v3

- `encrypt_keystore` always writes version 3:
  ```json
  {"version":3,"kdf":"argon2id","m_cost_kib":19456,"t_cost":2,"p_cost":1,
   "salt":"<b64url 16B>","nonce":"<b64url 24B>","ciphertext":"<b64url>"}
  ```
  AAD: `peergent-keystore-v3|argon2id|{m_cost_kib}|{t_cost}|{p_cost}`. Argon2id parameters
  and read bounds unchanged from v2 (`8 MiB..=1 GiB`, `t 1..=10`, `p 1..=4`; write defaults
  19 MiB/t=2/p=1 for consistency with existing keystore).
- Plaintext payload is the strict, zeroized `IdentitySecretsV3` (`deny_unknown_fields`):
  ```json
  {"key_generation":0,"pq_key_origin":"fresh","root_pq_origin":"fresh",
   "ed25519_secret_hex":"...","x25519_secret_hex":"...",
   "ml_dsa_seed_hex":"...","ml_kem_seed_hex":"..."}
  ```
  - `pq_key_origin` describes the **operational** ML-DSA/ML-KEM seeds; `root_pq_origin`
    describes the **root-anchor** ML-DSA seed. Both are `"fresh"` or
    `"legacy_v1_derived"` (`PqKeyOrigin`, default `fresh` for v3 payloads;
    `pq_key_origin=legacy_v1_derived` is valid only at generation 0). A v1-decrypted
    identity sets both to `legacy_v1_derived`; backup/restore/enrollment preserve both in
    v3 payloads/bundles so warnings survive keystore v3. `Identity::rotate` sets
    `pq_key_origin=fresh` (fresh operational PQ seeds), preserves `root_pq_origin`
    unchanged (the root anchor never rotates under the same `agent_id`); `key_generation >
    0` requires `pq_key_origin=fresh` (`root_pq_origin` may be `legacy_v1_derived`).
    Origin fields live **only in keystore/IdentitySecretsV3/SecretBundle**, never in a
    SQLite identity column or `PublicIdentity`; daemon status/doctor/audits read them from
    the decrypted `Identity` (and pass strings into store audit methods).
  - For generation > 0 the payload additionally has (all required together):
    `root_ed25519_seed_hex` (32 B), `root_ml_dsa_seed_hex` (32 B), `root_x25519_pub_hex`
    (32 B), and `previous_cert` (`HybridSignature`). Generation 0 must NOT contain any of
    these fields (reject mixed/inconsistent payloads).
  - `rotation_cert` is deterministic from root seeds + current keys and is recomputed on
    load (not stored); `previous_cert` is stored because it was signed by discarded
    previous operational keys; both are part of `PublicIdentity` for gen > 0. The builder
    validates generation 1 `previous_cert == rotation_cert`; for gen > 1 it validates
    canonical signature encoding (root cert fully verified).
- `decrypt_keystore` reads:
  - v3 → v3 AAD/payload → `IdentitySecretsV3::into_identity` (gen 0 =
    `from_secret_material`; gen > 0 = `from_rotated_material` and validation);
  - v2 → existing v2 AAD/payload → generation-0 identity (no automatic file rewrite);
  - v1 → existing v1 AAD/payload → generation-0 identity via
    `from_legacy_secret_bytes` (deterministic PQ KDF; documented residual; **not rewritten
    automatically**);
  - other versions / KDF / out-of-bounds / malformed payloads fail closed. Payload build
    errors after successful AEAD map to `CryptoError::DecryptionFailed`/`Keystore` without
    returning partial secrets.
- `keystore_version(json) -> Result<u8, CryptoError>` helper returns the file version
  (1/2/3) without decrypting; daemon tracks `keystore_version` for status/doctor
  (`keystore_version`, `legacy_keystore: true` for v1) and warns users to rotate v1 keys.

### 6.2 Secret bundle (reused by backup and enrollment)

- `Identity::export_secret_bundle(display_name: &str) -> Result<Zeroizing<String>,
  CryptoError>`: strict JSON `SecretBundleV1`:
  ```json
  {"v":1,"agent_id":"prg_...","display_name":"Alice",
   "identity": { /* IdentitySecretsV3 incl. generation, pq_key_origin, root_pq_origin,
                    root fields, previous_cert when generation > 0 */ }}
  ```
  Validates non-empty display name; caps serialized length `MAX_SECRET_BUNDLE_BYTES = 16
  KiB`; contains current + root secret material + provenance; zeroize intermediates; never
  logged/Debug-printed. The return buffer zeroizes on drop.
- `Identity::import_secret_bundle(json: &str) -> Result<(Identity, String), CryptoError>`
  (returns identity + display name): rejects >16 KiB before parsing, strict
  `deny_unknown_fields`, `v == 1`, validates agent_id matches derived identity, builds
  identity (gen0 or rotated with recomputed root cert + stored previous_cert), validates
  its `PublicIdentity` with display name and empty endpoints; any error is
  `CryptoError::InvalidSecretBundle(...)` (or key/signature error) and yields no identity.
  A valid bundle (any generation or provenance) is equivalent to the full identity
  secrets; it must only be stored/transmitted encrypted or over an authenticated encrypted
  channel.
- Backups wrap `export_secret_bundle`; device enrollment transmits it inside the
  authenticated channel frame `device_enroll_bundle` using a secret wrapper whose `Debug`
  is redacted (`<redacted>`), which zeroizes on drop; serialized frame buffers are zeroized
  best-effort after send. `WireMessage::Debug` never prints the bundle string.

### 6.3 Cross-process identity lock, pending keystore commit, and init ordering

- **Per-data-dir OS lock:** `{data_dir}/identity.lock` (0600; create/read/write; `try_lock`
  via std file locking, released on drop). It serializes:
  - the entire `Daemon::open_with_options` keystore/store reconciliation (read store row,
    inspect `identity.json.next`, decrypt/compare/adopt/discard, release before normal
    operation);
  - rotation steps (write `.next` → DB transaction → rename);
  - fresh init / restore / enrollment persistence (write `.next` → DB transaction →
    rename) and stale partial-state cleanup.
  `open` waits up to `IDENTITY_LOCK_WAIT = 5 s` (25 ms polling) for the lock then returns
  `DaemonError::IdentityBusy`; rotation/transactional writers use a non-blocking try and
  return `IdentityBusy` immediately if another process holds it. No file may create,
  rename, or delete `identity.json.next` without holding the lock; a writer only removes
  `.next` it just wrote (while still holding the lock). Same-process `Daemon::rotate_identity`
  additionally refuses if `Daemon` clones exist (`Arc::get_mut`).
- **Rotation commit order:** under the lock: verify current keystore with the supplied
  passphrase and matching store row; encrypt the new keystore v3 into
  `identity.json.next` (0600, atomic private write + fsync + parent-dir fsync); execute one
  immediate SQLite transaction updating identity row/generation, revoking relationships,
  revoking active non-current devices, and appending audit entries; rename `.next` →
  `identity.json` (parent-dir fsync). DB failure removes `.next` (still under lock) and
  leaves old state; rename failure leaves `.next` matching the committed row so the next
  `open` adopts it. No concurrent open can delete a live rotator's `.next`.
- **Fresh install/restore/enrollment commit order:** under the lock: validate/clean the
  target directory (an existing identity row or current keystore is `AlreadyInitialized`;
  an orphan `.next` with **no store identity row** may be removed; an identity-less store
  from an interrupted fresh install may be removed **only if it contains no user rows**
  across all tables—relationships/messages/rules/approvals/audit_log/devices/invites/
  postbox_outbox all empty. A store with any user rows but no identity row fails closed as
  corrupt/`AlreadyInitialized` and is never deleted); write `identity.json.next` with the
  new encrypted keystore
  v3 **before** creating the store state; run one immediate SQLite transaction inserting
  identity row + device row(s) + initial audit event; rename `.next` → `identity.json`
  (parent-dir fsync). `init` checks the store identity row as well as `identity.json` under
  the lock, so it can never overwrite a committed identity row. Crash/failure cases:
  1. crash after `.next` write, before DB commit → store has no identity row; next `open`
     under lock removes the orphan `.next` and returns `NotInitialized`; init/restore/join
     can retry on the cleaned dir;
  2. crash after DB commit, before rename → `open` sees `.next` matching the committed
     row and adopts it (redo);
  3. failure/rename error after DB commit → `.next` remains for adoption; callers report
     the error; never leaves a silent partial identity.
- **`open` reconciliation algorithm (holding lock):**
  1. Open store (migrations run); read identity row.
  2. If `identity.json.next` exists and there is **no** store identity row → if the store
     has no user rows (genuinely partial fresh-install store), remove orphan `.next` and
     return `NotInitialized` (data dir may be retried by init/restore/join); if any user
     rows exist without an identity row, fail closed as corrupt and delete nothing.
  3. If `.next` exists and the current `identity.json` decrypts and matches the store row →
     discard `.next` and use current. This is the normal stale crash-before-DB-commit case
     for a rotation (and any crash after `.next` but before commit): the row still describes
     the old/current keystore, so the uncommitted `.next` is not adopted.
  4. If `.next` exists and current is missing, corrupt, or does not match the store row →
     decrypt `.next`; if it matches the store row (agent_id, generation, four current
     public keys), atomically rename it over `identity.json` and use it; otherwise fail
     closed with keystore/identity mismatch and leave files untouched.
  5. If no `.next`: current keystore must exist and match the store row as today.
  Keystore-version detection and `.next` adoption set `keystore_version` accordingly.

## 7. Encrypted backup and recovery code

### 7.1 Backup file format

```json
{"format":"peergent-backup","version":1,"unlock":"passphrase",
 "kdf":"argon2id","m_cost_kib":65536,"t_cost":3,"p_cost":1,
 "salt":"<b64url 16B>","nonce":"<b64url 24B>","ciphertext":"<b64url>"}
```

- `unlock` is `"passphrase"` or `"recovery_code"`. Strict `deny_unknown_fields`; exact
  `format`/`version`/`kdf` strings; version != 1 or format mismatch fails closed.
- KDF: Argon2id v0x13; written defaults **64 MiB, t=3, p=1**. To bound crafted-file
  resource DoS before AEAD, backup read bounds are tighter than keystore bounds:
  `m_cost_kib 19_456..=262_144` (≤256 MiB), `t_cost 2..=6`, `p_cost 1..=2`. Header KDF
  params bound in AAD:
  `peergent-backup-v1|{unlock}|argon2id|{m_cost_kib}|{t_cost}|{p_cost}`.
- `parse_backup_header(file_json) -> Result<BackupHeader, CryptoError>` validates raw size,
  strict header fields/format/version/unlock/KDF/bounds, canonical salt/nonce/ciphertext
  encoding and ciphertext length caps **before any KDF/AEAD**; `decrypt_backup` calls it.
  It returns header metadata without secrets/KDF execution (used by tests/fuzzer/CLI
  diagnostics); no plaintext metadata beyond header framing exists.
- AEAD: XChaCha20-Poly1305, fresh 16-byte salt and 24-byte nonce per export, 16-byte tag.
  Plaintext is UTF-8 `SecretBundleV1` JSON (≤16 KiB). Caps: raw backup JSON ≤64 KiB before
  parsing, ciphertext decoded ≤32 KiB, salt/nonce exact lengths, canonical base64url
  (re-encode equality). Unknown/extra fields rejected. No public key/metadata in the
  cleartext header beyond KDF/unlock framing (minimizes metadata leakage).
- **Passphrase mode:** caller supplies a backup passphrase of **12..=1024 UTF-8 bytes**
  on both export and restore (reject shorter/longer with a clear error before KDF).
  Passphrase bytes are used as-is (no Unicode normalization; documented exact-byte rule,
  same as existing keystore). Passphrase is never stored/logged/audited. The CLI refuses
  `identity backup create --mode passphrase` when the backup passphrase equals the local
  keystore passphrase (weaker-keystore substitution; clear error; library method documents
  caller responsibility for distinct secrets).
- **Recovery code mode:** `encrypt_backup_with_recovery_code(identity, display_name)`
  generates a fresh `RecoveryCode` and returns `(backup_json, RecoveryCode)`; caller must
  show the code to the user once and never stores it in the file/audit. Restore requires
  the code; KDF input is the canonical code string bytes.

### 7.2 Recovery code

- `RecoveryCode`: 24 words from `WORDLIST` (64 words): 23 data words (indices 0..=63, each
  6 bits, generated uniformly from OS bytes masked `& 0x3f` — no modulo bias) + 1 checksum
  word. `digest = SHA-256("peergent/recovery-code/v1\0" || canonical_23_words)` where
  `canonical_23_words` is the 23 lowercase data words joined by single ASCII spaces;
  `checksum_index = digest[0] >> 2` (top 6 bits, MSB-first), and the 24th word is
  `WORDLIST[checksum_index]`. Entropy = 138 bits; checksum catches 63/64 random word
  typos. Canonical display/KDF input: all 24 lowercase words joined by single ASCII spaces.
  Debug redacts; internal buffers zeroize on drop; deterministic vector (data indices
  0..=22) and canonical KDF string pinned by test.
- `RecoveryCode::parse(input)`: trims, lowercases ASCII, splits on Unicode whitespace,
  requires exactly 24 words all present in `WORDLIST`, recomputes/verifies the checksum
  above; any unknown word/count/checksum fails with `CryptoError::InvalidRecoveryCode`
  (no KDF run on invalid code). Case/whitespace variants normalize to the same canonical
  code. `to_words()`/`Display` emit the canonical string.
- APIs in `peergent_crypto::backup`:
  - `RecoveryCode::generate()`, `parse`, `Display`/`to_words()`, plus a `#[doc(hidden)]
    from_data_indices([u8;23]) -> Result<RecoveryCode, CryptoError>` for deterministic
    vectors/tests (indices 0..=63).
  - `BackupUnlockMode { Passphrase, RecoveryCode }` (`as_str`).
  - `encrypt_backup_with_passphrase(identity, display_name, passphrase) -> Result<String,
    CryptoError>`; `encrypt_backup_with_recovery_code(identity, display_name) ->
    Result<(String, RecoveryCode), CryptoError>`.
  - `decrypt_backup(file_json, secret) -> Result<RestoredBackup, CryptoError>` where
    `RestoredBackup { identity, display_name, unlock_mode }`; parses header/mode/caps
    before KDF; recovery-code files validate the code before KDF; header/format errors →
    `InvalidBackup`, bad code → `InvalidRecoveryCode`, wrong secret/tamper → `DecryptionFailed`,
    decrypted-but-invalid bundle → `InvalidSecretBundle`.
- **Replay/residual (accurate with previous-cert co-signing):** a backup file + its secret
  (any generation, including old v1 keystores and backups made before rotation) is a
  **root-equivalent bearer credential** for that identity snapshot. Restoring it into
  another fresh data dir creates an equivalent device with the same generation keys (not
  detectable cryptographically); for **new peers** (no pinned baseline) or peers still
  pinned at the snapshot generation, it can pair/rotate normally after human SAS. It cannot
  replace a peer already pinned at a later generation: an automatic replacement at pinned+1
  requires `previous_cert` signed by the pinned previous operational keys (which a stale
  snapshot lacks), same-generation key swaps are rejected, and skipping generations is
  rejected. Snapshot-as-is with older generation is rejected as rollback while a live
  relationship is pinned. Exporting a backup cannot revoke copies already made; old
  backups stay decryptable with their old secret forever; a restored old backup can be
  rotated locally, but its resulting next-generation identity is still bound by the
  pinned-key rules above. Unexpected pairing/rotation prompts must be treated as possible
  compromise. Documented in THREAT_MODEL and CLI output.

### 7.3 Daemon/CLI integration

- Daemon methods:
  - `Daemon::create_backup_with_passphrase(&self, backup_passphrase, now_ms) ->
    Result<String, DaemonError>` validates passphrase via crypto, audits `backup_created`
    (`agent_id`, `key_generation`, `mode:"passphrase"`), returns backup JSON.
  - `Daemon::create_backup_with_recovery_code(&self, now_ms) -> Result<(String,
    RecoveryCode), DaemonError>` generates code, audits `backup_created` (`mode:
    "recovery_code"`), returns JSON + code (caller prints code once; never audit it).
  - `Daemon::restore_from_backup(data_dir, local_passphrase, backup_json, backup_secret,
    device_name, options: DaemonOptions) -> Result<Daemon, DaemonError>`: decrypts/validates
    backup before touching disk; under the identity lock (after `ensure_private_dir`),
    rejects an existing identity row/current keystore (`.next`/identity-less partial store
    from an interrupted fresh install are cleaned as in §6.3); writes keystore v3 (encrypted
    with the new local passphrase, independent from backup secret) to
    `identity.json.next` before store state; runs one store transaction (schema v7,
    identity row with generation, current device row random `device_id`/`device_name`,
    audit `identity_recovered` `{agent_id, key_generation, pq_key_origin, root_pq_origin,
    mode, device_id, device_name}`); renames `.next` → `identity.json`; returns an open
    `Daemon`. Crash after `.next` before commit leaves an orphan `.next` + no identity row
    cleaned on retry/open; crash after commit before rename is adopted by `open`; failure
    removes only the `.next` just written under lock and cleans created DB files
    best-effort. Existing identity files are never overwritten.
  - `write_backup_file_new(path, backup_json) -> Result<(), DaemonError>` (library/CLI
    helper): refuses existing path, writes to sibling temp 0600 + fsync + atomic rename +
    parent-dir fsync (reusing/extended private-file writer); used by CLI so file
    permissions/overwrite/atomicity are testable without a TTY.
- CLI (human-only; all except `devices list` require TTY; see §11):
  - `peergent identity backup create --out <file> [--mode passphrase|recovery-code]`
    (requires `PEERGENT_PASSPHRASE` to open the daemon; passphrase mode reads backup
    passphrase from `PEERGENT_BACKUP_SECRET`; recovery-code mode ignores that env and
    prints the generated code once in JSON; refuses to overwrite an existing out file;
    writes file atomically 0600). Audit after encryption; no path/code/passphrase in audit.
  - `peergent identity backup restore --in <file> [--device-name <name>]` (data dir must
    be fresh; local keystore passphrase from `PEERGENT_PASSPHRASE`; backup unlock secret
    from `PEERGENT_BACKUP_SECRET` for either mode; TTY + explicit `yes`; prints restored
    agent_id/display_name/key_generation/device info, never secrets).
- Environment variables: `PEERGENT_BACKUP_SECRET` holds either the backup passphrase or the
  24-word recovery code for the file's mode; process-environment exposure is the same
  residual as `PEERGENT_PASSPHRASE`; docs warn to unset it after use.

## 8. Device enrollment (multi-device identity continuity)

### 8.1 Semantics and device records

- A **device record** is `{device_id, display_name, status: active|revoked, is_current,
  enrolled_at_ms, revoked_at_ms}` stored locally in `devices` (schema v7). `device_id` is
  exactly 32 lowercase ASCII hex chars from a random UUIDv4 (`Uuid::new_v4().simple()`;
  122 random bits, 128-bit encoding), unique; canonical validation rejects uppercase/other
  lengths/non-hex. `display_name` is trimmed non-empty ≤64 Unicode scalar values with no
  ASCII/Unicode control characters (same validation helper for init/restore/join/enroll).
  Each installation has exactly one current active device (partial unique index).
- Device records are **local metadata/UX**, not a distributed trust list: no roster is
  synced between devices; a list on device A shows devices A knows about. Security relies
  on identity keys, SAS, and rotation generations, never on roster claims. Enrollment adds
  the new device on the existing device and records the existing device on the new device
  (parent record).
- Enrolled device gets: full identity secret bundle (root + current operational secrets +
  generation + `pq_key_origin`/`root_pq_origin` + `previous_cert` for gen>0; same display name), new local
  keystore passphrase (chosen for the new data dir), own current device record (new
  `device_id`/name), parent device record (existing device's id/name from the signed open),
  empty local relationships/messages/rules/approvals (no state sync). Existing device
  keeps its local store and gains a non-current active device record for the new device.
- Enrollment is **hybrid PQ TCP only** (Noise `hybridXX` + mandatory channel auth), using
  a fresh one-time temporary identity generated on the new device. The enrollment code is
  a bearer secret displayed by the new device; the existing device dials the new device
  (no inbound listener needed on the existing device). The code contains only public data
  + secret and self-signs the temp identity. The new data dir must be uninitialized
  (fresh-install rules §6.3 under the identity lock); the new device's local passphrase is
  read from `PEERGENT_PASSPHRASE` (CLI) and is independent of the existing device's
  passphrase.

### 8.2 Enrollment code

```text
peergent://device#dev1.<b64url(payload_json)>.<b64url(secret[32])>
```

- Payload (strict `deny_unknown_fields`):
  ```json
  {"v":1,"device_id":"<32 hex>","device_name":"New Laptop",
   "device": { /* PublicIdentity of the new device's temporary identity, gen 0, endpoints=[tcp] */ },
   "endpoints":[{"transport":"tcp","addr":"<reachable host:port>"}],
   "expires_at_ms": 1767000000000, "nonce":"<32 hex chars = 16 random bytes>",
   "sig": { "ed25519": "<b64url>", "ml_dsa": "<b64url>" }}
  ```
  Payload struct field order is fixed as shown:
  `v, device_id, device_name, device, endpoints, expires_at_ms, nonce, sig`.
  **Signing bytes** = standard compact `serde_json::to_vec` of the payload with `sig` set
  to `HybridSignature::default()` (field retained as
  `{"ed25519":"","ml_dsa":""}`, matching `InvitePayload::signing_bytes`); `sig =
  temp_identity.sign(SignatureDomain::DeviceEnroll, &signing_bytes)`. Pinned signed
  bytes/code vector by test.
  - `device` is the temporary identity's `PublicIdentity` at generation 0 with
    `display_name == device_name` and `endpoints == endpoints`; `device.validate()`,
    `device.key_generation == 0`, all root/cert fields absent, `device.endpoints ==
    endpoints`.
  - `nonce` is exactly 32 lowercase hex chars (16 random bytes); `expires_at_ms` checked by
    callers (expired → unavailable/expired error). `endpoints` is exactly one TCP reachable
    descriptor (no iroh; wildcard binds need explicit `--advertise`).
  - `device_id` is 32 lowercase hex; `device_name` trimmed non-empty ≤64 Unicode scalar
    values with no control characters (`char::is_control`, ASCII + Unicode C1 as in
    `devices list`/join/init validation).
  - **Code format/cap:** trim leading/trailing whitespace; strip optional
    `peergent://device#`; the bare `dev1.<b64url(payload_json)>.<b64url(secret[32])>` code
    must be ≤ `MAX_DEVICE_ENROLL_CODE_BYTES = 32 * 1024` (scheme prefix not counted, same
    convention as invites). Prefix/version misuse rejected with clear errors
    (`InvalidEnrollment`). `decode_device_enrollment_code` caps before base64/JSON parse;
    strict `deny_unknown_fields`; signature verified before returning. `create_...` returns
    `(code, secret)` and refuses to emit an oversize code.
- Code secret: 32 random bytes; `secret_hash_hex = lowercase_hex(SHA-256(secret))` (same
  helper as invite secret hashing). New device keeps the secret in memory and compares the
  existing device's `secret_b64` by comparing SHA-256 hashes (never logs the secret).
  Wrong-secret attempts close that connection and the host keeps waiting (do not burn the
  code).
- Code TTL default **600 s** (`DEVICE_ENROLL_TTL_MS`); CLI `devices join` uses the default
  600 s (no TTL flag is exposed), while library callers supply `ttl_ms` (must be > 0 and
  non-overflowing).

### 8.3 Enrollment wire protocol

After Noise hybridXX and mandatory channel auth (`ChannelHello` → temp identity
`ChannelAuth`, verified by existing device via `dial_endpoints` temp expected TCP+Ed/ML-DSA
keys), over the `WireFrame {v:3}` JSON channel:

1. **Existing device → new device: `device_enroll_open`**
   ```json
   {"type":"device_enroll_open","secret_b64":"<b64url secret>",
    "identity": { /* existing device's current PublicIdentity (rotated fields if gen>0), endpoints=[] */ },
    "device_id":"<existing current device_id>","device_name":"Existing device",
    "transcript_sig": { "ed25519":"...", "ml_dsa":"..." }}
   ```
   The new-device host may be configured with an optional expected existing agent id
   (`--expect-agent <prg_...>` / `DeviceJoinOptions.expected_agent_id`); if set, an open
   whose `identity.agent_id` differs is rejected (close + continue waiting).
   `transcript_sig` = `identity.sign(DeviceEnroll, open_bytes)` where
   ```text
   open_bytes = "peergent/device-enroll/v1/open\0" || lowercase_hex(channel_binding) || "\n"
                || secret_hash_hex || "\n" || device_id || "\n" || device_name || "\n"
                || serde_json::to_vec(identity)
   ```
   New device verifies: secret hash; `identity.validate()`; channel peer matches the
   claimed identity's **current** keys (`NoiseHybrid{x25519,ml_kem}` equals identity's
   X25519 + ML-KEM public keys); `transcript_sig` hybrid signature with identity Ed25519 +
   ML-DSA keys over open bytes; existing device_id/name valid and not equal to the new
   device's own device_id. Any failure closes the connection and continues waiting.
2. New device derives `SAS = derive_sas(channel_binding)` (v3 domain), shows the existing
   agent's display name, `agent_id`, `key_generation`, ML-DSA fingerprint, existing device
   name/id, and SAS, with an explicit warning: only confirm if `agent_id`/fingerprint match
   your existing device; otherwise you may be installing an impostor identity. It asks its
   human to confirm. If rejected: send `wire Error`, close, host returns `SasRejected`
   (host command ends). If confirmed:
   **New device → existing device: `device_enroll_confirm { signature }`**
   `signature` = temp identity sign(DeviceEnroll, `confirm_bytes`) where
   ```text
   confirm_bytes = "peergent/device-enroll/v1/confirm\0" || hex(binding) || "\n" || secret_hash_hex
   ```
3. Existing device verifies confirm signature against the temp identity public keys from
   the code. It then shows the new device name/id (from the code), existing `agent_id`,
   existing `key_generation` + ML-DSA fingerprint, SAS, and an explicit warning: only
   approve if you just generated this code on a new device you control—approving transfers
   your full identity (including root recovery authority) to that device; any SAS is
   computable by whoever generated the code. It asks its human to confirm. Reject: close
   (new device gets `PeerRejected`/error; no bundle sent). Confirm:
   **Existing device → new device: `device_enroll_bundle { bundle }`** where `bundle` is
   `Identity::export_secret_bundle(self.display_name())` (plaintext JSON string; protected
   by the authenticated encrypted channel; ≤16 KiB).
4. New device imports the bundle (`import_secret_bundle`), verifies that the resulting
   `PublicIdentity` (display name, agent_id, key_generation, root fields, rotation_cert,
   previous_cert, current four keys) exactly matches the public `identity` from
   `device_enroll_open` (and expected agent id if configured). `pq_key_origin` and
   `root_pq_origin` are not `PublicIdentity` fields and are not part of
   `device_enroll_open`; they are read from the bundle's `IdentitySecretsV3`, validated
   (provenance constraints above), and persisted in the new device's keystore v3.
   Under the identity lock, it initializes its fresh data dir in §6.3 order: writes
   keystore v3 (encrypted with its local passphrase, containing both origins) to
   `identity.json.next` **before** store state; one store transaction inserts identity row
   (display name/keys/generation; no origin column), current device row (code
   device_id/name, active), parent device row (open device_id/name, active, non-current),
   and audit `device_enrolled` (`role:"invitee"`, own device_id/name, parent_device_id,
   agent_id, key_generation, pq_key_origin, root_pq_origin); then renames `.next` →
   `identity.json`. On failure it removes its own
   `.next`/created files under lock, sends Error/closes and returns error (host continues
   waiting/expires). Then **new device → existing device: `device_enroll_complete {
   signature }`** signed by the newly installed identity's operational keys over
   ```text
   complete_bytes = "peergent/device-enroll/v1/complete\0" || hex(binding) || "\n"
                    || secret_hash_hex || "\n" || new_device_id
   ```
5. Existing device verifies complete signature with its own identity operational keys
   (same keys as the new device), `new_device_id` equals the code's device_id, then
   transactionally records/updates the new device as an active non-current device (reject
   if `device_id` equals its own current device) and appends audit `device_enrolled`
   (`role:"host"`, device_id/name, agent_id, key_generation, pq_key_origin,
   root_pq_origin); sends
   **existing device → new device: `device_enroll_ack {}`**. New device waits for ack
   (IO timeout) before returning success. Existing device closes after ack. Ack-loss/
   partial-persist semantics: if the new device persisted + sent complete but ack is lost/
   existing crashes before recording, the new device returns an error yet its keystore/
   store are valid (reopen works) while the existing roster may omit it; re-enrolling with
   a fresh code on a wiped/retry new install repairs the roster. If existing recorded then
   ack is lost, both sides are consistent and only the new CLI reports a timeout. No
   automatic state rollback of a committed new-device identity occurs.

- **Timeouts/settlement:** host accept loop waits until `expires_at_ms` (select accept vs
  remaining); per-attempt handshake/channel auth + open read bounded by existing 10 s/15 s
  budgets. Existing device dial budget 60 s (`DEVICE_ENROLL_DIAL_TIMEOUT`), open send
  `IO_TIMEOUT=15s`. Because the peer's human confirmation happens across the wire, the
  existing device waits up to `HUMAN_CONFIRM_TIMEOUT` (300 s) for `device_enroll_confirm`
  after sending open, and the new device host waits up to `HUMAN_CONFIRM_TIMEOUT` (300 s)
  for `device_enroll_bundle` after sending confirm. After the bundle/complete the waits
  are `IO_TIMEOUT` (15 s) for `device_enroll_complete`/`device_enroll_ack`. SAS callbacks
  are synchronous like pairing; CLI requires TTY. Host code TTL default 600 s
  (`DEVICE_ENROLL_TTL_MS`); CLI `devices join` uses that fixed default (no TTL flag),
  while library callers supply `ttl_ms`. **Expiry rule:** the code TTL gates accepting/
  starting a new enrollment attempt; once a valid `device_enroll_open` (secret + identity
  + signature) has been accepted and a human prompt began, TTL expiry does not abort that
  in-progress session—human prompts are bounded only by the 300 s human-confirm waits and
  the final 15 s completion waits. Delayed confirmation and TTL-expiry-during-prompt are
  tested through an internal `EnrollmentTimeouts` test seam (production constants fixed;
  tests may shrink them).
- **Failure semantics:** wrong secret / invalid identity / bad signature / channel
  mismatch / replay from another binding on a host connection → close + continue waiting
  (not audited, no code burn). Valid-but-rejected SAS → host returns `SasRejected`;
  existing device reject returns `SasRejected`/closes; transport failures return
  transport/timeout errors. Existing device failure before bundle leaves nothing persisted;
  after bundle new device may persist while existing fails to record (crash window):
  new device has identity and is usable; existing roster may omit it; re-running enrollment
  with a new code is the repair path (documented residual, analogous to pairing's
  two-commit window). No silent identity overwrite on an initialized data dir.

### 8.4 Keys and transcript domains

- New `SignatureDomain::{IdentityRotate, DeviceEnroll}` with purpose strings
  `identity-rotate`, `device-enroll` (hybrid prefixes `peergent/sig/v3/{purpose}/{alg}\0`).
- Transcript builders in `peergent-crypto::transcripts`/enrollment module, pinned by
  tests:
  - `open_bytes`/`confirm_bytes`/`complete_bytes` domain strings above;
  - `identity_rotation_signing_bytes` in §5.2;
  - invite code payload signing uses existing `Invite` domain; enrollment payload signing
    uses `DeviceEnroll` domain over payload JSON (not wire transcript).
- `WireMessage` gains `DeviceEnrollOpen { secret_b64, identity, device_id, device_name,
  transcript_sig }`, `DeviceEnrollConfirm { signature }`, `DeviceEnrollBundle { bundle }`,
  `DeviceEnrollComplete { signature }`, `DeviceEnrollAck {}` (strict, internally tagged
  `type` snake_case; unknown fields rejected); `wire_kind`/tests updated; `recv_wire`
  envelope prechecks unchanged.
- Daemon errors: add `DeviceEnrollmentUnavailable` ("device enrollment is unavailable,
  expired, or already completed"), `DeviceEnrollmentExpired` ("device enrollment expired"),
  `DeviceEnrollmentRejected(String)` ("device enrollment rejected: {0}")
  (`SasRejected` reused for human rejection), `DeviceNotFound(String)`,
  `DeviceNotRevocable(String)` (current/revoked target), and `IdentityBusy` ("identity
  keystore is locked by another process"). Wire/protocol failures before human prompts use
  existing `Protocol`/`PeerRejected`/transport errors. Device enrollment host library
  errors map clearly.
- API surface (names finalized in plan):
  - `DeviceJoinHost::start(DeviceJoinOptions { data_dir, passphrase, device_name,
    device_id?, listen_addr, advertise, ttl_ms, now_ms, expected_agent_id? }) ->
    Result<Self>` (checks fresh data dir; binds TCP NoiseListener with a fresh temp
    identity; builds code; `enrollment_code()`, `expires_at_ms()`);
    `wait_for_existing_device<F>(self, confirm: F) -> Result<DeviceJoinOutcome,
    DaemonError>` where `F: FnOnce(&DeviceJoinPrompt) -> bool`.
  - `DeviceJoinPrompt { sas, agent_id, display_name, key_generation,
    ml_dsa_fingerprint, existing_device_id, existing_device_name }`; outcome includes sas,
    agent_id, display_name, device_id, device_name, parent device, key_generation,
    pq_key_origin.
  - `Daemon::enroll_device<F>(&self, code: &str, confirm: F) ->
    Result<DeviceEnrollmentOutcome, DaemonError>` with
    `DeviceEnrollPrompt { sas, agent_id, key_generation, ml_dsa_fingerprint,
    new_device_id, new_device_name }`.
  - CLI also supports `devices enroll --code-file <path>` to avoid argv/shell-history/
    process-list exposure of the bearer secret (helper reads bounded by
    `MAX_DEVICE_ENROLL_CODE_BYTES + scheme prefix`, trims, passes to library). Positional
    `<code>` remains for parity with pairing; docs warn about argv exposure.
  - `Daemon::list_devices()`, `Daemon::current_device()`, `Daemon::key_generation()`,
    `Daemon::keystore_version()`.
- Store helpers for enrollment persistence live in `peergent` (not store) using Store
  methods; new device initialization uses a shared internal helper that writes store v7 +
  keystore v3 and returns a `Daemon`.

## 9. Rotation, device revocation, peer re-pair handling

### 9.1 Daemon rotation API and local effects

- `Daemon::rotate_identity(mut self, passphrase: &str, now_ms: u64) ->
  Result<(Self, IdentityRotationOutcome), DaemonError>` (consumes the handle; all clones
  must be dropped first — `Arc::get_mut` failure returns a clear `InvalidRequest`). Steps
  (all under the non-blocking `identity.lock`; lock busy → `DaemonError::IdentityBusy`):
  1. Verify `passphrase` decrypts current `identity.json` (v1/v2/v3) and matches
     `inner.identity` (agent_id/current keys/generation) before any write (wrong passphrase
     can never lock out the identity).
  2. Obtain current device record (must exist; auto-created on open for migrated DB).
  3. `new_identity = inner.identity.rotate()?`: fresh operational four-key material,
     generation+1, `rotation_cert` signed by root keys, `previous_cert` signed by the
     **current (previous-generation) operational** Ed25519+ML-DSA keys, root anchor
     retained, `pq_key_origin = fresh`, previous operational secrets dropped. Build new
     `StoredIdentity` (same agent_id/display_name/created_at; new current pubs;
     `key_generation = new + 1`); compute old/new ML-DSA fingerprints.
  4. Encrypt new keystore v3 with `passphrase`; write `identity.json.next` (0600, fsync +
     parent-dir fsync).
  5. One immediate SQLite transaction (`Store::rotate_identity_and_revoke`) validates
     generation increment/agent_id, updates identity row, revokes every non-revoked/
     non-expired relationship (state `Revoked`, `updated_at_ms = now`) and every active
     non-current device (`revoked_at_ms = now`), appends audit entries atomically (§11.2).
     On error: remove `.next` (still holding lock), return error; in-memory/store unchanged.
  6. Rename `.next` → `identity.json` (parent-dir fsync). On rename error leave `.next`
     for next-open reconciliation (DB is new); return I/O error; the handle is consumed.
     On success update inner identity/row/keystore_version=3, release lock, return outcome.
- `IdentityRotationOutcome { agent_id, old_generation, new_generation,
  old_ml_dsa_fingerprint, new_ml_dsa_fingerprint, old_pq_key_origin,
  new_pq_key_origin, root_pq_origin, revoked_relationships: usize,
  revoked_devices: Vec<DeviceSummary>, target_device_id: Option<String> }`. Origin values
  come from the decrypted `Identity`; `rotate_identity_and_revoke` receives
  `old_pq_key_origin`, `new_pq_key_origin`, and `root_pq_origin` explicitly so the
  `identity_rotated` audit is written atomically in the DB transaction (store has no
  key/origin inference).
- `Daemon::revoke_device(mut self, passphrase, device_id, now_ms)` validates the target
  is an active non-current device (`DeviceNotFound` if absent, `DeviceNotRevocable` if
  current/revoked), then runs the same locked rotation with `target_device_id =
  Some(device_id)`. Because all devices share identity keys, **all** active non-current
  devices are revoked by the rotation; outcome/audit identify which was explicitly
  targeted. Current device cannot be revoked this way (`DeviceNotRevocable`).
- **Local effects (be explicit in CLI warnings/docs):** all local live peer relationships
  become `Revoked` (history/messages/rules/approvals remain; approvals for revoked links
  fail closed; Postbox outbox reconciliation withdraws/cancels under existing
  revoked-relationship rules on the next poll/drain); old endpoints/pins no longer work
  until re-pair. All non-current active device rows become revoked locally; **no other
  device is contacted, erased, or remotely disabled**—it keeps its own copy of the old
  identity bundle/root keys and past data, and can keep using peers that have not
  re-paired. Peers keep trusting the old pinned keys until each peer completes an explicit
  re-pair (SAS) to the new generation. Keystore becomes v3 with fresh operational keys
  (v1 `pq_key_origin` becomes `fresh`; old v1 keystores/backups remain root-equivalent for
  peers still pinned at generation 0, §12). CLI `identity rotate`/`devices revoke` require
  TTY + explicit `yes` after printing: “This rotates your operational keys and revokes
  local links/device records. Other devices keep old keys/data and are not erased; every
  peer must re-pair with you, any backup made before rotation still contains old/root
  keys, and any `serve`/MCP process already running on this data dir must be stopped and
  restarted after rotation (it keeps old keys in memory and is not hot-reloaded). Continue?”
- After rotation the local daemon has no live relationships; pairing host/join works as
  normal with the new generation identity/root/cert.

### 9.2 Peer-side transition rules (pairing)

- Store relationships pin, in addition to the four current peer public keys and
  `peer_key_generation`, the peer's **root anchor keys** `peer_root_ed25519_pub`,
  `peer_root_x25519_pub`, `peer_root_ml_dsa_pub` (schema v7). For generation 0 the root
  keys are the current Ed25519/X25519/ML-DSA keys and are stored explicitly on pairing;
  for generation > 0 they are the verified root fields. Legacy/corrupt rows have empty
  root pins.
- **Baseline classification:** get the live (non-revoked/non-expired) relationship for the
  peer `agent_id`. If it has `Complete` current v3 pins and valid pinned root keys
  (`Classify` root keys canonical/key-sane and `agent_id_for(root_ed25519, root_x25519) ==
  peer_agent_id`), it is a **trusted baseline**. If current pins are `LegacyV2`/`Corrupt`
  or root pins are missing/invalid, there is no trusted baseline: fresh v3 pairing with
  SAS is allowed as today (and replaces the row); docs note manual re-pair for corrupt
  rows. Migration v6→v7 backfills root pins from current Ed/X/ML-DSA for rows with both PQ
  pins non-empty (generation 0), so normal v3 rows gain a trusted baseline.
- **Transition checks against a trusted baseline** (run with pinned keys, not with keys
  carried in the incoming identity):
  - Let `incoming_root = incoming.root_public_keys()` (gen0: current Ed/X/ML-DSA; gen>0:
    declared root fields) and `pinned_root = stored root pins`. Require exact equality of
    all three root keys (`root_ed25519`, `root_x25519`, `root_ml_dsa`); **root mismatch is
    rejected outright** (`Protocol`/`IdentityRollback`-class non-queueable error) before
    SAS/consume. This closes the truncated-`agent_id` root-substitution attack: a
    hash-colliding root pair can never pass a pinned peer’s root-key comparison.
  - incoming `key_generation < pinned.peer_key_generation` → **rollback rejected**. Invitee
    aborts before dialing (no secret leaves the device); host rejects that invitee
    connection with generic `pairing_reject`, closes it, and keeps waiting without
    consuming the invite or invoking SAS.
  - incoming `key_generation == pinned` → allowed only if all four current public keys
    equal the pinned ones (normal re-pair/endpoint move). Any differing key → **same-
    generation key swap rejected** (same fail-closed paths).
  - incoming `key_generation == pinned + 1` → allowed only if: root pins equal; incoming
    `rotation_cert` verifies with the **pinned root** Ed25519+ML-DSA keys over the
    incoming rotation bytes; incoming `previous_cert` verifies with the **pinned previous
    operational** Ed25519+ML-DSA keys over the same bytes; and all four incoming current
    public keys differ from the four pinned previous keys (no partial reuse; a certificate
    that reuses any operational key is rejected on transition even though new-peer
    validation only forbids reusing root keys). On success replacement preview marks
    `keys_rotated = true` and generation increase; human SAS confirmation is required.
  - incoming `key_generation > pinned + 1` → **skipped-generation automatic replacement
    rejected** (no chain in v3; revoked old backups/devices cannot jump ahead). The user
    must explicitly revoke the old peer link locally and then pair fresh (new live
    relationship, human SAS + root-cert validation) if they intentionally missed multiple
    rotations.
- **Where enforced:** invitee `join_invite_inner` runs the trusted-baseline check on
  `payload.inviter` immediately after decode/validate (and identity-generation validation)
  **before dialing**; host `PairingHost::wait_for_peer` runs it on the verified
  `InviteOpen` identity after secret/identity/channel/hybrid-signature verification and
  **before consuming the invite or asking either human**. Both sides fail closed with
  clear non-queueable protocol errors; host continues waiting on that invite. Pairing of
  new peers with no live relationship is normal (root cert validated by `validate()`,
  human SAS/fingerprint).
- **PairingPrompt always identifies the peer:** in addition to `sas` and `replacement:
  Option<RelationshipReplacement>`, `PairingPrompt` carries
  `peer: PairingPeerSummary { agent_id, display_name, key_generation,
  ml_dsa_fingerprint }` (computed from the verified invite/invitee identity before either
  SAS callback, both host and join, for fresh pairing and replacement). CLI `prompt_sas`
  prints the peer summary + fingerprint/generation before `SAS:`/`yes` in every pairing
  (so skipped-generation repair via revoke + fresh pairing still shows the fingerprint);
  replacement adds the supersede/rotated lines. Existing `PairingPrompt` constructions/
  tests update; prompt-copy test asserts peer summary appears for a fresh pairing.
- `RelationshipReplacement` extends with `old_key_generation: u32`,
  `new_key_generation: u32`, `keys_rotated: bool` (computed as **any** of the four
  current peer keys differing from existing pins; `false` only when all four are
  identical; legacy/corrupt missing pins count as different when incoming non-empty),
  (no root fingerprint fields are needed for valid transitions—root keys must equal;
  prompts show generation transition, `keys_rotated`, ML-DSA fingerprint change,
  pq_keys_changed). Computed on both host and invitee from the verified
  incoming identity before SAS prompt. CLI `replacement_warning_lines` prints before
  `yes`:
  `warning: pairing will replace existing live relationship A with B (key generation X -> Y; identity keys rotated|unchanged)` + existing ML-DSA fingerprint/PQ line.
- `persist_paired_relationship` stores incoming current pins, root pins, and
  `peer_key_generation`; audits `relationship_superseded` with extra
  `old_key_generation`, `new_key_generation`, `keys_rotated` alongside `pq_keys_changed`.
- Inbound/outbound message verification still uses pinned current peer keys; after a peer
  rotation, old pinned keys fail signatures until re-pair; old queued Postbox records
  addressed to old X25519 keys cannot be opened by the rotated identity (old device/local
  history keeps them; remote records expire ≤72 h) — documented, not silently migrated.
- `peer_json`/MCP `peergent_list_peers` add `peer_key_generation`.

## 10. Store schema v7

```sql
-- existing tables plus:
ALTER TABLE identity ADD COLUMN key_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE relationships ADD COLUMN peer_key_generation INTEGER NOT NULL DEFAULT 0;
ALTER TABLE relationships ADD COLUMN peer_root_ed25519_pub TEXT NOT NULL DEFAULT '';
ALTER TABLE relationships ADD COLUMN peer_root_x25519_pub TEXT NOT NULL DEFAULT '';
ALTER TABLE relationships ADD COLUMN peer_root_ml_dsa_pub TEXT NOT NULL DEFAULT '';
-- Backfill generation-0 root pins for normal v3 rows (both PQ current pins present):
UPDATE relationships
   SET peer_root_ed25519_pub = peer_ed25519_pub,
       peer_root_x25519_pub = peer_x25519_pub,
       peer_root_ml_dsa_pub = peer_ml_dsa_pub
 WHERE peer_ml_dsa_pub <> '' AND peer_ml_kem_pub <> '';

CREATE TABLE devices (
    device_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','revoked')),
    is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
    enrolled_at_ms INTEGER NOT NULL,
    revoked_at_ms INTEGER
);
CREATE UNIQUE INDEX idx_devices_one_current ON devices(is_current) WHERE is_current = 1;
CREATE INDEX idx_devices_status ON devices(status);
```

- `SCHEMA_VERSION = 7`; fresh schema includes columns/table; `migrate_v6_to_v7` adds them
  and the backfill above; v1–v5 chain preserved and v6→v7 runs after v5→v6. Existing rows
  get generations 0 and no device rows; `Daemon::open` ensures a current device row exists
  (random UUIDv4 simple id, display name `"Primary device"`, `is_current=1`, active,
  enrolled_at=now) without an audit entry (schema migration itself is silent like earlier
  migrations). Init/restore/enrollment explicitly create current device rows with names
  from CLI/options.
- `StoredIdentity` adds only `key_generation: u32` (read/write in `set_identity`/
  `get_identity`); `pq_key_origin`/`root_pq_origin` are **not** SQLite columns—they live
  in the keystore/`IdentitySecretsV3`/`SecretBundle` and are passed as strings to audit
  methods when needed (avoids ambiguous v6→v7 backfill for v1-migrated identities whose
  origin is only knowable by decrypting the keystore);
  `StoredRelationship` adds `peer_key_generation: u32`, `peer_root_ed25519_pub`,
  `peer_root_x25519_pub`, `peer_root_ml_dsa_pub` (RELATIONSHIP_COLUMNS/row mapper/upsert/
  queries); legacy rows default 0/empty roots; no root pins are synthesized in code—only
  the SQL migration backfills generation-0 normal rows, and the daemon validates root
  pins via `peergent-crypto` before trusting a baseline. `StoredDevice`/`DeviceStatus`
  types; methods:
  `insert_device`, `upsert_known_device`/`record_enrolled_device` (transaction row+audit),
  `get_device`, `get_current_device`, `list_devices`, `ensure_current_device`, and
  `rotate_identity_and_revoke(new_identity_row, current_device_id, target_device_id,
  old_ml_dsa_fingerprint, new_ml_dsa_fingerprint, old_pq_key_origin, new_pq_key_origin,
  root_pq_origin, now_ms) -> IdentityRotationStoreOutcome`. The three origin arguments are
  plain `&str` values from the decrypted `Identity` used only to build the atomic
  `identity_rotated` audit JSON (not persisted in identity columns).
- `rotate_identity_and_revoke` is one immediate transaction: verify current identity row &
  generation + 1/agent_id match; verify current device row active/current; if target id
  given verify active non-current; update identity row (including `key_generation`);
  revoke all live relationships; revoke all active non-current devices; append audit
  entries; commit. Any validation failure rolls back everything.
- `initialize_identity_with_devices` (one immediate transaction): require no existing
  identity row/device rows; insert identity row + current device + optional parent device
  + one initial audit event (identity_created / identity_recovered / device_enrolled
  supplied by daemon); used by init/restore/enrollment after `.next` is written (write →
  DB commit → rename under identity lock).
- Store stays crypto-free (fingerprints/strings passed in by daemon; no key parsing).

## 11. CLI / MCP / status / configuration and audit events

### 11.1 CLI

```text
peergent identity rotate
peergent identity backup create --out <file> [--mode passphrase|recovery-code]
peergent identity backup restore --in <file> [--device-name <name>]
peergent devices list
peergent devices join [--name <name>] [--listen 127.0.0.1:7777] [--advertise <host:port>] [--expect-agent <prg_...>]
peergent devices enroll [<code>] [--code-file <path>]
peergent devices revoke <device_id>
```

- Human-only/TTY-gated: `identity rotate` (confirm `yes` + warning copy from §9.1
  explaining rotated local links/device records, other devices keep old keys/data and are
  not erased, every peer must re-pair, old backups stay root-equivalent, and running
  serve/MCP processes must be stopped and restarted), `devices revoke`
  (confirm `yes` + same warning naming target), `devices enroll` (SAS prompt + §8.3
  warning copy: only approve if you generated this code on your own new device; approving
  transfers full identity/root keys), `devices join` (SAS prompt + warning to verify
  agent_id/fingerprint matches existing device; prints enrollment code and advertised
  endpoint, waits; local passphrase from `PEERGENT_PASSPHRASE`; data dir must be fresh/
  uninitialized), `identity backup create` (confirm `yes`; passphrase mode refuses equal
  local passphrase; recovery-code printed once), `identity backup restore` (confirm
  `yes`, fresh data dir). Non-TTY invocations fail before touching keys/files (same
  pattern as pairing/approve/revoke); CLI tests assert refusal.
- `devices enroll` accepts the code positionally or via `--code-file <path>` (exactly one
  required; file read bounded and trimmed; avoids bearer secret in argv/shell history;
  positional form documented as exposing the code in process argv). `devices join
  --expect-agent <prg_...>` optionally pins the expected existing agent_id on the joining
  device (open identity mismatch rejected before prompt); optional, recommended when
  onboarding from a known identity.
- `devices list` and `status`/`doctor` require the local passphrase; no TTY needed. `init`
  gains optional `--device-name <name>` (default `"Primary device"`); `backup restore` and
  `devices join` accept `--device-name`/`--name` (defaults `"Recovered device"`/`"Linked
  device"`), validated (trim non-empty ≤64 Unicode scalar values, no `char::is_control`
  characters; same helper everywhere).
- Outputs are JSON where practical:
  - `identity rotate` / `devices revoke`: `IdentityRotationOutcome` (agent_id/generations/
    fingerprints/revoked counts/target device id).
  - `devices list`: `{current_device_id, devices:[{device_id, display_name, status,
    is_current, enrolled_at_ms, revoked_at_ms}]}`.
  - `devices enroll`: outcome `{agent_id, key_generation, new_device_id, new_device_name,
    sas}` (no secrets).
  - `devices join`: prints `Enrollment code (single use): peergent://device#dev1...` and
    advertised endpoint lines like pairing host, then outcome JSON (`agent_id`,
    `display_name`, `key_generation`, `device_id`, `device_name`, parent device info, sas).
  - `identity backup create`: `{created:true, path, mode, agent_id, key_generation,
    recovery_code?}`; recovery_code only for recovery-code mode (secret printed once; docs
    warn not to log/paste). Backup file written atomically 0600; existing out path refused.
  - `identity backup restore`: `{restored:true, agent_id, display_name, key_generation,
    device_id, device_name}`.
- Env: existing `PEERGENT_PASSPHRASE`; new `PEERGENT_BACKUP_SECRET` (backup passphrase for
  passphrase-mode create/restore, or 24-word recovery code for recovery-code restore; unset
  = error for those paths; ignored/cleared semantics documented). Never printed/logged.
- `status`/`doctor` JSON add `key_generation`, `device_id`, `device_name`,
  `devices_active`, `keystore_version` (1/2/3), `legacy_keystore` (true only when the
  keystore file is v1), `pq_key_origin` (`"fresh"|"legacy_v1_derived"`), `legacy_pq_keys`
  (`pq_key_origin == "legacy_v1_derived"`; persists across backup/restore/enrollment even
  when keystore_version is 3; doctor prints a warning to rotate until fresh),
  `root_pq_origin` (`"fresh"|"legacy_v1_derived"`; immutable across rotations) and
  `legacy_root_keys` (`root_pq_origin == "legacy_v1_derived"`; persists even after an
  operational rotation to `pq_key_origin=fresh`; doctor explains old v1 keystores/backups
  remain root-equivalent until a fresh identity is created). `peers
  list`/`status` peer JSON adds `peer_key_generation`; MCP `peergent_status` adds
  `key_generation`; MCP `peergent_list_peers` adds `peer_key_generation`. Six MCP tools
  unchanged; no MCP identity lifecycle tools.

### 11.2 Audit events (new/changed)

- `identity_rotated`: `{agent_id, old_generation, new_generation,
  old_ml_dsa_fingerprint, new_ml_dsa_fingerprint, old_pq_key_origin, new_pq_key_origin,
  root_pq_origin, revoked_relationships, revoked_devices, target_device_id}`
  (target_device_id null unless explicit revoke); appended atomically with the rotation
  transaction (old/new/root origin strings passed from decrypted `Identity`, store does not
  own origin columns).
- `device_enrolled`: `{role:"host"|"invitee", device_id, display_name, agent_id,
  key_generation, pq_key_origin, root_pq_origin, parent_device_id?}`; appended on existing
  device when recording the new device and on the new device during initialization.
- `device_revoked`: `{device_id, display_name, reason:"device_revoked"|"identity_rotated",
  target: bool}` per active non-current device revoked by rotation; appended atomically.
- `backup_created`: `{agent_id, key_generation, pq_key_origin, root_pq_origin,
  mode:"passphrase"|"recovery_code"}` (no backup secret/path).
- `identity_recovered`: `{agent_id, key_generation, pq_key_origin, root_pq_origin,
  mode:"passphrase"|"recovery_code", device_id, device_name}` on restore into a fresh data
  dir.
- `relationship_superseded`: gains `old_key_generation`, `new_key_generation`,
  `keys_rotated` (existing `pq_keys_changed` retained).
- `relationship_revoked`: rotation appends per-peer entries with
  `{peer_agent_id, count, reason:"identity_rotated"}` (normal `revoke` shape unchanged
  without reason).
- Details never include secret keys, seeds, passphrases, recovery codes, enrollment
  secrets, or backup plaintext; fingerprints are hashes only.

## 12. Threat model, misuse cases, residuals

- **Lost/stolen enrolled device (“revocation” semantics):** `devices revoke`/`identity
  rotate` is **local device-record revocation + operational key rotation + manual peer
  re-pair**. No other device is contacted or erased; a lost device keeps its local data,
  old operational keys, and root-anchor seeds. After the retained device rotates and a peer
  re-pairs, that peer pins generation+1 keys (and rejects rollback/same-gen swaps/skipped
  generations); the stale device cannot pass hybrid responder `ChannelAuth`, hybrid
  envelope signatures, or decrypt new Postbox records (X25519/ML-KEM rotated). Residuals:
  peers that have not re-paired still accept the old pinned keys until they do; the stale
  device retains past local data and root seeds (below); a stale device can still compete
  for a peer that is **not yet pinned past the stale generation** only via the normal
  replacement path (root cert; human SAS warning) and cannot silently replace an existing
  live peer pinned at its current/newer generation.
- **Root anchor and pinned root keys:** every enrolled device/backup carries root
  Ed25519+ML-DSA signing seeds (needed to sign future root certificates). Root compromise
  is identity compromise for new peers and for peers still pinned at/below the
  compromised snapshot's generation. Protection for existing live peers:
  1. relationships pin the peer's root Ed25519/X25519/ML-DSA keys (schema v7) as well as
     current keys; every automatic replacement must present identical root keys—root
     mismatch is rejected outright, so a hash-colliding root cannot substitute for the
     pinned root (C1 fix);
  2. adjacent generation transitions (pinned N → N+1) require `previous_cert` signed by
     the pinned previous operational Ed25519+ML-DSA keys; a stale snapshot/root holder
     pinned at an older generation cannot produce an accepted later replacement
     (generation skipping is rejected; same-generation key swaps/rollback rejected), and a
     peer already pinned at legitimate N+1 rejects a stale N-snapshot attempting to reach
     N+2 or same-generation N+1;
  3. any accepted higher-generation replacement still requires explicit human SAS
     confirmation and shows generation transition/`keys_rotated`/fingerprints.
  Residual: root seeds on a stolen device/old backup can mint valid `rotation_cert`s and
  `previous_cert`s for the immediate next generation from that snapshot; before a peer
  accepts the legitimate next generation, a competing replacement is possible only with
  human SAS confirmation (unexpected prompts must be treated as possible compromise). A
  fresh identity (new `agent_id`) is the fallback for total root compromise; old backups/
  v1 keystores stay root-equivalent for new peers or peers still at the snapshot
  generation and cannot be revoked.
- **Backup/recovery code:** offline brute-force cost = Argon2id 64 MiB t=3 (passphrase
  quality user-dependent; weak passphrases remain weak) or 138-bit recovery code + KDF;
  backup KDF read bounds 19,456–262,144 KiB / t 2–6 / p 1–2 bound crafted-file work. File +
  secret is a bearer credential equivalent to identity secrets at that generation (restore
  creates an equivalent device; no cryptographic clone detection). Old backup files stay
  decryptable with their old secret after rotation and cannot be revoked; restoring an old
  backup as-is is rejected by peers pinned at a newer generation, and rotating it locally
  cannot pass a peer pinned at legitimate generation N+1 (previous_cert needs the pinned
  N+1 operational keys). No server escrow: lost file or secret = unrecoverable. Backup
  passphrase/secret in `PEERGENT_BACKUP_SECRET` has the same process-env residual as
  `PEERGENT_PASSPHRASE`; passphrases/codes/plaintext are never written to audit or logs.
  CLI rejects a backup passphrase equal to the local keystore passphrase.
- **Enrollment MITM / code phishing / code theft:**
  - *Malicious code against an existing device:* if the user runs `devices enroll` on a
    code generated by an attacker, the attacker (Noise responder) derives the same SAS
    and controls `device_name`; SAS does not distinguish this. Only the existing-device
    human knowing they generated the code on their own new device prevents disclosure of
    the full identity/root bundle. Existing prompt copy warns explicitly; approving sends
    the full identity to that code's device. Code secrecy/authenticity is the human's
    responsibility (like pairing invite links).
  - *Stolen code against the new device:* an attacker holding the code who dials the new
    device can present an arbitrary identity that passes the secret/signature/channel
    checks; the new device sees attacker-controlled agent_id/display name/fingerprint and
    an attacker-computable SAS unless it has an expected value. New prompt copy warns to
    verify agent_id/fingerprint against the existing device; `devices join --expect-agent
    <agent_id>` lets the human pin the expected existing agent_id in advance (mismatch is
    rejected before prompt). If the human confirms without comparing, they install the
    attacker's identity.
  - *Replay/wrong secret:* enrollment code/temp-key signatures are single-session bound by
    fresh channel binding + secret hash; wrong-secret/invalid/replayed opens close and
    host continues waiting without burning the code; host stops after a successful
    enrollment and code TTL defaults 600 s. Unauthenticated connection spam can occupy
    accept slots until TTL/timeouts (bounded queues/handshakes; local/LAN scope residual).
  - *Local enrollment persistence:* new device temp identity/secret are memory-only,
    dropped/zeroized after success/failure; enrollment code is a bearer secret (keep short
    TTL, don't share); `--code-file` avoids argv exposure.
- **Device roster/local DB:** device rows are local metadata, not a distributed trust
  list; no roster sync. SQLite tampering is outside the local attacker boundary (hash
  chain detects audit edits, not truncation) as before. Rotation lock/`.next` machinery
  protects cross-process keystore/DB consistency; `identity.lock` is a local advisory lock
  (same-UID processes can still tamper with local files). Rotation does not hot-reload a
  running `serve` process from another process; stop other daemons before rotating and
  restart afterward (in-process rotation refuses if clones exist). Local SQLite/key files
  are not protected against a same-UID malicious writer; same-account concurrency is
  outside the adversarial model.
- **No sync/fan-out residual:** enrolled devices do not share history/rules/approvals/
  rosters; peers pin one live endpoint set per relationship, so simultaneous multi-device
  send/receive is not provided; new devices must pair/re-pair. Postbox multi-device
  delivery is not fan-out (identity current keys; old Postbox records addressed to old
  X25519 expire ≤72 h at relays / remain in old local data).
- **v1 keystore provenance/residual:** v1 keystores remain readable with deterministic PQ
  KDF; the in-memory/backed-up/enrolled/restored identity carries
  `pq_key_origin=legacy_v1_derived` until an explicit `identity rotate` produces fresh
  operational PQ keys (`fresh`). Status/doctor warn via `pq_key_origin`/`legacy_pq_keys`
  even when keystore_version becomes 3 via restore/enrollment (fix I2). Rotation
  re-randomizes operational ML-DSA/ML-KEM (and Ed/X) keys, but the root ML-DSA seed of a
  v1-derived identity remains derived from the legacy Ed25519 seed: `root_pq_origin` stays
  `legacy_v1_derived` across rotations and status/doctor expose `legacy_root_keys`
  warnings even after `pq_key_origin` becomes fresh (M-G). Old v1 keystores/backups remain
  root-equivalent credentials for peers still pinned at generation 0 (or new peers), so
  they must be treated as current identity material until a fresh identity is created.
  `legacy_keystore` is true only for a v1 file.
- **CLI/UX/concurrency residual:** TTY checks are automation guards, not proof of a
  human; a same-user host agent that can read env/data files can perform identity
  operations; MCP exposes none of these tools. Root/offline backups remain user
  responsibility; docs must explain recovery drills and secret storage. Unexpected pairing
  replacement/rotation or enrollment prompts should be treated as possible compromise;
  verify SAS/fingerprint/agent_id out-of-band on both screens.

## 13. Verification plan (tests, vectors, fuzz, performance)

- **Crypto (`peergent-crypto`):**
  - Generation-0 identity/keystore JSON/signature/transcript/SAS/invite-size vectors
    unchanged (existing pinned vectors pass byte-for-byte).
  - Rotation proofs with deterministic fixed seeds: gen0→gen1 `rotation_cert ==
    previous_cert`, root keys retained, fresh operational keys, `agent_id` stable, root
    cert verifies with root keys, previous cert verifies with previous operational keys;
    gen1→gen2 root cert same root but new message, previous cert signed by gen1 keys,
    gen1 keys verify gen2 `previous_cert` while gen0 keys cannot; repeated rotation
    constantly sized `PublicIdentity`/incrementing generation; generation `u32::MAX` error.
  - `PublicIdentity` strict serde/validate: gen0 explicit `key_generation:0` accepted and
    canonicalized/serialized omitted; `null`/negative/unknown/empty root fields rejected;
    gen>0 all fields required; invalid root Ed25519 point/X25519 contributory/ML-DSA key;
    wrong agent_id vs root; root cert tamper/wrong keys/wrong generation; previous_cert
    malformed/canonical checks; gen1 previous_cert != rotation_cert rejected; current
    Ed/X/DSA equal to root counterparts rejected; verify_previous_rotation positive/
    negative; root_public_keys() gen0/gen>0; repeated root cert/previous cert vectors.
  - Rotated invite size measured/pinned ≤32 KiB; rotated PublicIdentity JSON pinned vector;
    root fingerprint/ML-DSA fingerprint pinned vectors (existing short formula).
  - v1-derived identity rotation: operational Ed/X/ML-DSA/ML-KEM keys fresh/random vs
    derived, root Ed/X/DSA preserved, `pq_key_origin` changes legacy_v1_derived→fresh,
    `root_pq_origin` stays legacy_v1_derived; legacy `pq_key_origin` rejected at generation
    >0 while legacy `root_pq_origin` allowed; status/doctor `legacy_root_keys` persists.
  - Keystore v3 roundtrip fresh/gen1/gen2/legacy-origin gen0; AAD/tamper/wrong passphrase;
    v3 payload strict fields (root/prev cert required together at gen>0; absent at gen0;
    legacy origin only gen0); v1/v2 fixture reads still work and files are not rewritten by
    `open`/decrypt; unknown version/fields/KDF/bounds fail; `keystore_version()` helper.
  - Secret bundle export/import roundtrip gen0/gen2/legacy provenance/display name/agent
    mismatch/caps/tamper/unknown fields; returned buffer zeroizes/redacts Debug; v1→backup
    payload→import preserves `pq_key_origin=legacy_v1_derived` and
    `root_pq_origin=legacy_v1_derived`; fresh and rotated-v1 provenance combinations.
  - Recovery code: generate/parse canonicalization (case/whitespace), checksum
    `digest[0]>>2` vector for data indices 0..=22 + canonical KDF string, unknown
    word/count/checksum errors (`InvalidRecoveryCode` before KDF), from_data_indices bounds,
    Debug redaction/zeroize.
  - Backup passphrase/recovery-code roundtrip, wrong passphrase/code, wrong mode, wrong
    passphrase lengths (<12/>1024 rejected before KDF), header format/version/unknown fields/
    KDF bounds (m/t/p edges above caps rejected)/caps/oversize, salt/nonce/ciphertext
    tamper, AAD header tamper, `parse_backup_header` pre-KDF validation, ciphertext/raw
    caps, backup file contains no plaintext identity/display/name/agent_id, `mode` and
    bundle metadata only encrypted.
  - `write_backup_file_new` helper (if in crypto/daemon): refuses existing file, 0600
    mode on Unix, atomic temp+rename, contents roundtrip.
  - Seeded xorshift malformed loops for enrollment code, recovery code, backup header/file,
    secret bundle, rotated PublicIdentity/keystore-v3 payload parsing.
- **Transport/wire:** new `DeviceEnroll*` strict serde/version/unknown-field tests;
  transcript open/confirm/complete pinned bytes; wire kind; `DeviceEnrollBundle`
  Debug redaction; seeded malformed frames.
- **Store (`peergent-store`):** fresh schema v7 + v1–v6 migration fixtures (old rows
  preserved; identity/relationship generations default 0; v6→v7 backfills root pins only
  for rows with both PQ pins non-empty; legacy/corrupt rows leave root pins empty; devices
  table/index; duplicate current rejected); `StoredIdentity`/`StoredRelationship`
  generation/root pins roundtrip; device CRUD/current unique constraint/revoked rows/name
  validation helpers; `initialize_identity_with_devices` transaction (success/duplicate
  rollback/audits); `record_enrolled_device` transaction+audit; `rotate_identity_and_revoke`
  atomic success (identity row update, live relationships revoked, active non-current
  devices revoked, current stays, root pins/current pins preserved on old rows, audits
  chained including passed old/new/root `pq_key_origin` strings) and rollback on invalid
  generation/agent/target/current/inactive device; identity-less store partial state
  handling (empty store removable; store with user rows never deleted); initialization
  transaction inserts identity row without origin columns and audit detail built by
  daemon; root pin migration backfill tests.
- **Daemon/pairing/lifecycle (`peergent` integration + unit):**
  - **Locks/reconciliation/crash points:** multi-process/concurrent tests using separate
    lock file handles/threads: `open` waits/returns `IdentityBusy` while rotation/persist
    lock held; second rotation while lock held returns `IdentityBusy`; open reconciliation
    adopts `.next` only matching committed row; open during simulated lock cannot delete
    live `.next`; failed rotation removes only own `.next`; stale `.next` with old current
    matching row discarded (non-rotation crash-before-commit handled safely); orphan
    `.next` with no store identity row removed and open returns `NotInitialized`; fresh
    init/restore/enrollment crash-state tests: `.next` only (no row) → cleaned/retryable;
    `.next` + committed row → adopted; no `.next` + committed row → fail closed; init
    refuses when store identity row exists even if keystore missing; `.next` write/tx/
    rename failure injection through internal helper seams where practical.
  - **Backup/recovery e2e:** backup passphrase/recovery-code create → audit → restore
    into fresh dir → same agent_id/keys/generation/root/previous_cert/display_name,
    `pq_key_origin` and `root_pq_origin`, fresh device id, keystore v3, audit
    `identity_recovered`; rotated gen2 backup restore; legacy-origin v1 backup restore
    keeps `pq_key_origin=root_pq_origin=legacy_v1_derived` and status/doctor warnings;
    restoring that legacy-origin backup then rotating keeps `root_pq_origin=legacy` and
    flips `pq_key_origin=fresh`, with doctor `legacy_root_keys` still shown; wrong
    secret/corruption/unknown fields fails before files created; restore into initialized
    dir refused; restore cleans identity-less partial store/.next under lock only when no
    user rows exist (store with user rows and no identity row fails closed and is not
    deleted); created backup file permissions/refuse-overwrite helper tests; CLI backup
    passphrase equal local passphrase refused (helper/unit); old-backup test: peer B pinned
    at legitimate gen1, restore an old gen0 backup on another dir, rotate it once → gen1'
    same-generation key swap rejected; rotate again → gen2' with valid root cert but
    `previous_cert` signed by gen1' keys → rejected by B (pinned gen1 keys); backup-as-is
    gen0 is rollback-rejected; for peers pinned gen0 or new peers, old-backup replacement/
    rotation follows the normal SAS warning path (documented).
  - **Rotation/device revoke e2e:** rotate gen0 daemon → same agent_id, gen1 fresh keys,
    root cert/previous cert valid, keystore v3/.next absent, identity row updated, all live
    relationships revoked/history kept, other active devices revoked/current stays,
    audits (`identity_rotated`, per-peer `relationship_revoked`, `device_revoked`);
    reopen works; rotated identity enroll/backup/restore; v1 fixture rotate re-randomizes
    operational PQ, `pq_key_origin=fresh`, `root_pq_origin` stays legacy, root preserved; wrong passphrase fails before writes;
    clone-in-use error; `IdentityBusy`; `revoke_device` target validation
    (not found/current/revoked) + target audit/counts; rotate twice gen2.
  - **Peer re-pair/root-pin rules:** gen0→gen1 root pinning both sides; incoming root
    mismatch (even with valid self-signed cert/agent_id) rejected before SAS/consume;
    hash-collision-style forged root with same agent_id impossible with pin check; gen0
    legacy/open baseline replacement; rollback (lower gen) rejected invitee pre-dial (test
    asserts no TCP connection attempt) and host-side (invite not consumed, host continues
    waiting, legitimate invitee then succeeds); same-gen different keys rejected;
    same-gen same keys/endpoints re-pair allowed; gen+1 with valid root+previous cert →
    replacement preview before SAS on both sides (old/new gen, keys_rotated,
    pq_keys_changed, fingerprints) and `relationship_superseded` audit fields; gen+1 with
    stale/invalid previous cert rejected; gen+1 with partial operational key reuse
    rejected; gen > pinned+1 rejected (manual revoke + fresh pair then works); rotated
    old device cannot message/re-pair with peer pinned gen1; old Postbox behavior; update
    existing m1/direct/iroh/broker tests for root pins/generation defaults.
  - **Enrollment e2e:** new host + existing daemon enroll both confirm: same SAS/outcome,
    new data dir opens with same agent_id/keys/generation/display/origin/root/prev cert,
    own current device + parent active, existing device new active row, audits both,
    lock/.next order; rotated gen2 identity enrollment preserves certs/generation/origin;
    `--expect-agent` match succeeds/mismatch rejects (host continues waiting, legit then
    succeeds); wrong-secret/replayed-open/bad-signature/cross-binding fake existing
    attempt does not burn code and legitimate enrollment succeeds; host SAS rejection
    returns SasRejected and nothing persisted; existing SAS rejection returns error, no
    bundle sent/saved; expired code rejected + host expiry; delayed human confirmation
    within injected human timeout succeeds, beyond injected timeout fails; TTL expiry
    during prompt does not abort in-progress valid session; ack-loss/partial-persist
    semantics (new persisted returns error, reopens; existing roster omission documented/
    tested via fake existing); enrollment into initialized dir refused; device name/id
    validation/self-device-id rejected; `--code-file` bounded read helper tests; prompt
    copy unit tests for phishing/root warnings both sides.
  - **CLI/MCP:** non-TTY refusal for rotate/devices revoke/devices enroll/devices
    join/backup create/backup restore; `devices list` JSON current/revoked; status/doctor
    fields (`key_generation`, device fields, `keystore_version`, `legacy_keystore`,
    `pq_key_origin`, `legacy_pq_keys`), peers `peer_key_generation`; MCP status
    `key_generation`, list_peers `peer_key_generation`, six-tool cap unchanged; CLI
    replacement warning generation line/fingerprint tests; prompt copy tests.
- **Fuzz/perf:** cargo-fuzz targets added/exercised for `decode_device_enrollment_code`,
  `RecoveryCode::parse`, `parse_backup_header`, and `Identity::import_secret_bundle`
  (bounded 60 s sessions, record results in PROTOCOL/spec §15); seeded always-on loops
  above; ignored release perf test measuring rotation cert signing/verification, backup
  Argon2 encrypt/decrypt (64 MiB/t=3 default), recovery-code parse/generate, and local
  enrollment host/existing-device e2e handshake; record numbers/bounds in PROTOCOL/spec;
  dev-profile decision (reuse Task 1 no overrides unless measurement demands).
- **Docs sync:** this spec §15 as-built, plan As-built; PROTOCOL new identity-lifecycle
  section + edits (§1 identity generations/root/prev certs, §2 enroll code, §3 wire
  frames/transcripts/root pinning, §4 pairing generation/rollback/replacement rules,
  keystore v3/backup/recovery, §8 audit, §11–§12 vectors/perf/migration matrix, CLI/MCP/
  admin); THREAT_MODEL (root pinning/dual cert, backup root equivalence, enrollment
  phishing/code theft, no sync, v1 provenance, lock/concurrency); README, SECURITY,
  ROADMAP (Task 2 delivered/gate pending), ADAPTERS, main design spec, CHANGELOG
  `[Unreleased]`, CLI/MCP examples. Update test counts from actual results.

## 14. Migration/compatibility/downgrade matrix (Task 2)

| Input | Behavior |
| --- | --- |
| Keystore v1 (legacy) | Read as gen0 via deterministic PQ KDF, `pq_key_origin=root_pq_origin=legacy_v1_derived`; not rewritten on open; status/doctor `legacy_keystore:true`, `legacy_pq_keys:true`, `legacy_root_keys:true`; backup/restore/enrollment preserve origin warnings; rotation writes v3 with fresh operational keys (`pq_key_origin=fresh`, `root_pq_origin` stays `legacy_v1_derived`, `legacy_root_keys:true`) |
| Keystore v2 | Read as gen0 fresh; not rewritten on open; backup/rotation/enrollment write v3 |
| Keystore v3 gen0 | Read; four secrets + `pq_key_origin`/`root_pq_origin`; no root/previous fields allowed; `pq_key_origin=legacy_v1_derived` allowed only gen0; `root_pq_origin=legacy_v1_derived` always allowed |
| Keystore v3 gen >0 | Read root seeds/pub + current secrets + `previous_cert`; recompute/verify root cert; gen1 previous_cert==rotation_cert; fail closed on mismatch/partial; `pq_key_origin` must be fresh; `root_pq_origin` may be fresh/legacy_v1_derived |
| Store v1–v6 | In-place migrations to v7 preserve rows; generations default 0; v6→v7 backfills root pins from current Ed/X/ML-DSA for rows with both PQ pins non-empty; legacy/corrupt leave empty root pins; no devices → daemon open adds current device row |
| Existing Complete pins with missing/invalid root pins | Treated as no trusted baseline (corrupt); fresh v3 pairing with SAS allowed, root pins replaced; migration backfills normal v3 rows |
| Identity-less partial fresh install (`.next`/DB no row) | Cleaned under identity lock; init/restore/join may retry; `open` returns NotInitialized |
| Committed store row with `.next` matching (crash after commit) | `open` adopts `.next` under lock (redo); `open` waits/returns IdentityBusy if another process holds lock |
| Peer root keys mismatch | Rejected outright on live relationship replacement (before SAS/consume), even with valid self-signed cert/agent_id |
| Peer gen < pinned live gen | Rollback rejected before SAS/consume (invitee pre-dial; host continues waiting, invite not consumed) |
| Peer gen == pinned live gen, keys differ | Rejected (same-generation key swap) |
| Peer gen == pinned+1, root pins equal, root cert + previous_cert verify with pinned keys, all four keys differ | Valid rotation replacement → warning (generation/keys_rotated/fingerprints) → SAS → supersede old link/update pins+root pins+generation |
| Peer gen == pinned+1 with stale/invalid previous_cert or partial key reuse | Rejected (stale snapshot/root holder cannot pass pinned previous operational keys; no silent partial rotation) |
| Peer gen > pinned+1 | Automatic replacement rejected (no chain in v3); explicit revoke old peer then fresh pair + SAS works (validates root cert) |
| Peer legacy/corrupt pins | Fresh v3 pairing with SAS allowed as before (no trusted baseline); root pins stored from incoming |
| Old backup restored (any generation incl. v1) | Restores that snapshot as-is (fresh local device, no history); `pq_key_origin` preserved; peers pinned newer reject rollback/next-gen replacement (previous_cert needs pinned operational keys); for new peers or peers ≤ snapshot generation it is root-equivalent and requires SAS; old backups remain decryptable forever |
| Rotated old backup/device snapshot | Local rotation can advance only with its snapshot keys; cannot pass a peer pinned at legitimate snapshot+1 (previous_cert signed by snapshot-derived keys not pinned keys); root keys equal but root cert alone insufficient for automatic replacement |
| Enrolled device without re-pair | Shares identity but independent local store; peers still pinned to whatever endpoint set they have; must pair/re-pair |
| Device revocation | All active non-current device records revoked locally; local peer links revoked; no remote contact/erase; peers must re-pair; stale device cannot authenticate to peers pinned at new generation |
| Older Task 1 binaries vs Task 2 data | Fail closed: v3 keystore payload/version and schema v7 unknown, rotated PublicIdentity fields rejected by strict serde, backup/enrollment formats unknown; alpha.2 (protocol v2) already incompatible. Downgrading binaries is unsupported; restore backups into fresh dirs only. |

## 15. As-built notes / review log

- **Independent design security/crypto review #1** (`ses_d45a10f9fffeMGTfdjzXrBra8s`, fresh
  reviewer over design + roadmap/Task 1/PROTOCOL/codebase/research): **CHANGES REQUIRED** —
  2 Critical, 8 Important, 10 Minor, 10 test/evidence gaps, 5 questions. Architecture
  direction (shared identity + root anchor, explicit no-sync/non-goals, TCP-only
  enrollment) judged defensible and aligned with roadmap exit evidence **provided** root
  keys are actually pinned by peers and residuals stated accurately. Findings and binding
  resolutions are recorded in §16; this spec revision resolves all Critical/Important and
  accepted Minors before the implementation plan.
- **Focused design re-review #4** (same reviewer session): verified the §10 signature and
  §9.1 wording; **APPROVED** — no Critical/Important remains, no new contradictions.
- **Focused design re-review #3** (same reviewer session): NEW-I1 verified resolved except
  one stale `rotate_identity_and_revoke` signature in §10 (missing origin arguments),
  **CHANGES REQUIRED**; M-A–M-I and all security fixes verified consistent. Signature and
  §9.1 wording corrected; re-review #4 APPROVED.
- **Focused design re-review #2** (same reviewer session, revised spec): no bypass found in
  root-pin + dual-certificate transition logic, lock/ordering, provenance, phishing,
  timeout, fingerprint or binding fixes; **CHANGES REQUIRED** for one new Important
  inconsistency (**NEW-I1**: `pq_key_origin` was described as stored in the SQLite identity
  row / used by atomic rotation audits without a schema column/API) and nine Minors
  (M-A PairingPrompt fresh-pairing fingerprint, M-B origin not in PublicIdentity/open,
  M-C control-character wording, M-D placeholder root fingerprint line, M-E only clean
  identity-less stores with no user rows, M-F clarify stale `.next` wording, M-G root
  origin visibility after v1 rotation, M-H old-backup once/twice rotation tests,
  M-I warning copy to stop running daemons). All resolved in §16; re-review #3 pending.
- **Implementation (as-built, on `main` after Task 1 `e441006`, no tag):**
  - Crypto (`peergent-crypto`): `PqKeyOrigin`/`RootPublicKeys`, generation-aware `Identity`
    (`rotate`, root/prev cert, hidden `from_rotated_material`), `SignatureDomain::{IdentityRotate,
    DeviceEnroll}`, `PublicIdentity` optional gen/root/certs with strict validation/pinned
    verify/`ml_dsa_fingerprint`; strict `IdentitySecretsV3` + keystore v3 (v1/v2 read-only,
    v3 decrypt additionally validates the reconstructed public identity → root-key reuse
    rejected), zeroizing `SecretBundleV1`, `backup`/`recovery` modules (bounded pre-KDF
    header, passphrase 12..=1024, 24-word checksummed RecoveryCode), `enrollment`
    payload/code + transcript builders. Keystore AAD/params unchanged except version 3.
  - Store (`peergent-store`): schema v7 (identity `key_generation`; relationship
    `peer_key_generation` + three root pins with v6→v7 backfill only when both PQ pins
    non-empty; `devices` table/current unique index); crypto-free device/identity
    transactions (`initialize_identity_with_devices`, `record_enrolled_device`,
    `rotate_identity_and_revoke`, `has_any_state`), atomic audit/origin strings passed
    from daemon; `StoredIdentity.key_generation`/`StoredRelationship` pins/`StoredDevice`.
  - Daemon (`peergent`): `identity_lock` (`identity.lock` 0600; open waits 5 s, writers
    try-lock), `identity.rs` (`open_impl` reconciliation, `.next` before store then
    rename, fsync parent, orphan cleanup only empty store/no rows, adopt matching
    `.next`, fail closed untouched; init/restore/enroll/rotate transactions; backup/
    restore/rotation/device APIs; `write_backup_file_new`); pairing pins roots/generation,
    transition validation on both sides before consume/dial, `PairingPeerSummary` always,
    `RelationshipReplacement` generation/keys_rotated, audit fields; `enrollment.rs`
    `DeviceJoinHost`/`Daemon::enroll_device` with 5 new strict wire frames,
    `SecretBundleWire` redacted/zeroizing, temporary gen0 identity + hybrid Noise/TCP
    channel auth, dual SAS warnings/prompts, expected-agent pin, invalid opens not
    consuming code, signed open/confirm/complete/ack, fresh-dir lock commit, atomic host
    device record, TTL-valid-prompt rule, fixed production timeouts + crate-internal
    test seam.
  - CLI/MCP: TTY-gated `init --device-name`, `identity rotate`, `identity backup
    create|restore`, `devices list|join|enroll|revoke` (bounded file readers,
    `--expect-agent`, `--code-file`, no-overwrite 0600 backup output, distinct backup
    passphrase, warnings/copy helpers), `PEERGENT_BACKUP_SECRET`, status/doctor/peer/audit
    fields + doctor warnings; six MCP tools unchanged with `key_generation` /
    `peer_key_generation`.
  - Evidence: four new fuzz targets ×60 s with 0 crashes/hangs (runs 1,315,509 /
    1,388,815 / 1,386,949 / 1,375,762); pinned rotated invite **28,084 B** and enrollment
    code **12,331 B**; release perf rotate+validate **1.878 ms**, pinned verify
    **0.471 ms**, validate+root cert **0.711 ms**, backup encrypt/decrypt **76.698 /
    75.774 ms**, recovery generate/parse **0.0015 / 0.0020 ms**, local enrollment e2e
    **28.0 ms**; OpenSSL v3 interop remains 12/12; debug/release workspace test counts,
    local link/old-token/diff checks recorded in the ledger/final verification after
    review.
- **Independent implementation/security review #1**
  (`ses_d452c6805ffeEUplleTwgPd7Y2`, fresh reviewer over `e441006..HEAD`, working-tree
  docs/fuzz/perf, ran fmt/clippy/tests/perf): **CHANGES REQUIRED** — **0 Critical, 2
  Important, 4 Minor**, verdict noted dual-cert/pinned-transition, lock/`.next`/DB
  ordering, backup/recovery, enrollment, TTY/MCP boundaries otherwise sound.
  - **NEW-I1 (fixed):** `trusted_peer_baseline` and `pairing_replacement_preview` used
    `Store::get_relationship_by_agent`, which returns the newest row without filtering
    state; a newer revoked/expired row (e.g. revoke/rotate called with a future timestamp
    or clock stepped back) hid the live relationship and skipped all transition checks/
    replacement warning. Added `Store::get_live_relationship_by_agent` (live rows only,
    ordered updated_at DESC/rowid DESC) and used it in both; regression tests in
    `identity_store_v7.rs` and `pairing_transition_flow.rs`
    (`newer_revoked_row_does_not_bypass_baseline_checks_or_hide_replacement_warning`).
  - **NEW-I2 (fixed):** committed keystore v3 decryption accepted rotated identities
    whose operational Ed/X/ML-DSA key reused a root key (bundle import already rejected
    it). `IdentitySecretsV3::to_identity` now validates the reconstructed `PublicIdentity`
    (covers keystore + bundle), `Identity::from_rotated_material` rejects operational
    root-key reuse, and `v3_keystore_rejects_rotated_identity_reusing_root_key` pins it.
  - **Minors fixed:** (1) corrected §13 gen2 `previous_cert` wording (gen1 verifies,
    gen0 cannot); (2) refreshed README test counts/keystore text, removed the §15
    placeholder with this as-built log, corrected enrollment TTL wording (CLI fixed
    600 s default, no flag; library callers supply `ttl_ms`), and updated plan counts;
    (3) added end-to-end tests for v1-origin identity enrollment preserving both legacy
    origins (`enrollment_flow.rs`) and real v1 legacy daemon `status`/`doctor` warnings
    (`lifecycle_cli.rs`); (4) zeroized decoded secret arrays in `to_identity`, zeroize
    `DecodedDeviceEnrollment.secret` on drop, and added manual `WireMessage` `Debug`
    redacting bearer `secret_b64`/bundle fields with assertions (also stabilized a
    pre-existing daemon dial-race test that could flake on connection reset before hello).
  - **Focused implementation/security re-review** (same reviewer session): verified
    live-baseline lookup use/tests, centralized keystore/bundle root-reuse validation,
    constructor non-regression for legitimate gen2 partial-reuse vectors, all Minor/doc/
    test/zeroization/Debug fixes; two non-blocking nits (stale “CLI-bounded” §8.3 wording;
    direct JSON-level `PublicIdentity::validate` root-reuse branch assertion) were folded
    in immediately. Verdict **APPROVED/CLEAN** (no Critical/Important findings).
- **Final verification (reviewed tree):** `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace`
  debug and release **448 passed, 0 failed, 6 ignored** (57 test-result groups; ignored =
  4 Task 1 + 2 Task 2 release-only perf tests); `cargo build --release -p peergent-cli`
  OK (`peergent 0.1.0-alpha.2`); CLI/MCP smoke OK (v3, six MCP tools, status generation/
  device/keystore/provenance fields); OpenSSL v3 interop 12/12; fuzz targets 4×60 s
  0 crashes/hangs/OOM; release perf numbers above; 45 local doc links 0 broken; tracked
  old-token grep 0; `git diff --check` clean. No tag (`v0.1.0-alpha.3` waits for remaining
  M3 tasks/exit gate).

## 16. Design-review #1 resolutions (binding)

**C1 — pin peer root keys (Critical).** Accepted. Schema v7 adds
`peer_root_ed25519_pub`, `peer_root_x25519_pub`, `peer_root_ml_dsa_pub` to relationships,
backfilled in migration v6→v7 from current Ed/X/ML-DSA for rows with both PQ pins
non-empty; every pairing stores incoming root keys (gen0 implicit = current Ed/X/ML-DSA).
Every replacement of a live trusted baseline requires exact equality of pinned root keys
and verifies certificates with the **pinned** root/previous keys before SAS/consume on
both sides; root mismatch rejected outright; missing/invalid root pins mean no trusted
baseline (corrupt/legacy). Tests include root mismatch with valid self-signed cert,
gen0→gen1 pinning, migration backfill.

**C2 — cross-process identity lock (Critical).** Accepted. `{data_dir}/identity.lock`
(0600 OS advisory file lock) is held across the whole `open` reconciliation, rotation
`.next` write/DB commit/rename, and fresh init/restore/enrollment persistence; `open` waits
up to 5 s then `IdentityBusy`, writers use non-blocking try. `.next` is never created,
renamed, or deleted without the lock; writers remove only their own `.next` while locked.
Tests for concurrent open+rotate, two rotations, failed-rotation cleanup, and locked
reconciliation.

**I1 — fresh-install ordering/crash safety (Important).** Accepted. Fresh init/restore/
enrollment write `identity.json.next` **before** the store transaction, then commit store,
then rename; `open` with `.next` and no store identity row removes the orphan `.next` and
returns `NotInitialized` (retryable); init checks store identity row too; restore/join clean
identity-less partial store/`.next` under lock and retry; crash-point tests at each step.

**I2 — v1 provenance persistence (Important).** Accepted option (a). `PqKeyOrigin
{Fresh, LegacyV1Derived}` is stored in Identity/IdentitySecretsV3/SecretBundle and
preserved by backup/restore/enrollment even when keystore_version=3; status/doctor expose
`pq_key_origin` + `legacy_pq_keys` warning until rotation sets fresh. Goal 4 wording
corrected: backup/enrollment do not eliminate the residual; only rotation/new identity
does, and the v1 root ML-DSA seed remains legacy-derived root authority (documented).

**I3 — old backups root-equivalent / stronger rotation proof (Important).** Accepted with
previous-generation co-signing. Every rotation carries `rotation_cert` (root-signed) and
`previous_cert` (signed by the immediately previous operational Ed25519+ML-DSA keys over
the same rotation bytes; gen1 requires equality with rotation_cert). Live trusted-baseline
replacements accept only generation pinned+1 with root pins equal, root cert verified with
pinned root, `previous_cert` verified with pinned previous keys, and all four current keys
differing from pinned keys; skipped generations (>pinned+1) and same-gen swaps/rollback
rejected; after revoke, fresh pairing validates root cert + SAS. Threat model/§7.2/§12/CLI
state clearly that any backup/keystore (any generation incl. v1) is root-equivalent for
new peers and peers still at/below its generation, stays decryptable forever, and cannot
be revoked; registration of stale snapshot rotating forward fails against peers pinned at
later generation (test included). Measured rotated invite size pinned ≤32 KiB.

**I4 — enrollment phishing/code-theft threat model and prompt copy (Important).**
Accepted. Explicit threat-model cases for malicious code against existing device and
stolen code against new device; both CLI/daemon prompts include identity agent_id/
generation/ML-DSA fingerprint, device info, and explicit warnings (approving transfers
full identity/root keys only if you generated the code on your own new device; new device
must verify agent_id/fingerprint match existing device). Optional `--expect-agent
<agent_id>` / `DeviceJoinOptions.expected_agent_id` rejects mismatched open identity on
join before prompt; prompt-copy unit tests added.

**I5 — enrollment timeout budget (Important).** Accepted. Binding phase table: dial 60 s;
handshake/channel-auth/open read 10 s/15 s; waits spanning the peer's human prompt use
`HUMAN_CONFIRM_TIMEOUT` 300 s (`confirm` after open, `bundle` after confirm); post-persist
`complete`/`ack` waits 15 s; code TTL 600 s gates new attempts and, once valid open is
accepted and prompt begins, TTL expiry does not abort in-progress session; tests via
internal `EnrollmentTimeouts` test seam (delayed confirmation within/beyond timeout, TTL
expiry during prompt, ack-loss/partial persistence).

**I6 — `keys_rotated` definition (Important).** Accepted. `keys_rotated = any of the four
current peer keys differs` (false only when all four identical); valid gen+1 transitions
additionally require all four keys differ from pinned previous keys (partial reuse rejected
even though new-peer validation only forbids root reuse); tests for partial-reuse rejection
and warning.

**I7 — fingerprint definition (Important).** Accepted. Keep existing helper: `sha256:` +
first 8 bytes (16 hex) of plain SHA-256(decoded ML-DSA pub); spec now states exact formula;
pinned vector added; SAS remains the cryptographic authenticator and short fingerprint is
human UX.

**I8 — binding ambiguity fixes (Important).** Accepted: enrollment payload field order and
`sig` cleared via `HybridSignature::default()` retained empty-string object in signing
bytes, pinned bytes/code vector; recovery checksum `digest[0] >> 2` MSB-first with pinned
vector/canonical KDF string; generation encoding: omitted or explicit `0` accepted and
serialized omitted, `null`/negative/non-int rejected, root/cert fields absent at gen0;
enrollment code cap applied to bare `dev1...` after trim/strip optional scheme prefix.

**Minors/test gaps.** Accepted and folded in: M1 backup wording (no device id in backup;
restore creates fresh device); M2 device_id = UUIDv4 simple 32 lowercase hex and
`device.display_name == device_name`; M3 backup passphrase 12..=1024 on export+restore and
CLI refuses equal local passphrase; M4 backup KDF read bounds tightened to ≤256 MiB / t≤6
/ p≤2 + pre-KDF header parser; M5 secret bundle returns `Zeroizing<String>`, enrollment
wire bundle uses redacted-Debug zeroizing wrapper and frame-buffer zeroization; M6 fsync
file+parent dir for atomic `.next`/identity/backup writes; M7 `devices enroll --code-file`
(and argv-exposure warning); M8 concrete perf/fuzz list (rotation cert, backup Argon2,
enrollment e2e; code/AAD/size vectors; backup file writer 0600/refuse-overwrite/atomic
helper; backup-header + rotated-identity/keystore-v3 fuzz/seed coverage); M9 downgrade note
for older Task 1 binaries fail-closed; M10 join/restore fresh-dir + `PEERGENT_PASSPHRASE`
scope explicit. Test gaps 1–10 added to §13 (locks/crash points, host rollback not consuming
invite + invitee no-dial, root pin mismatch/backfill, old-backup rotate test, v1 provenance
through backup/enroll, human-delay/TTL tests, partial key reuse/keys_rotated, fingerprint
vector, backup header fuzz/no-secrets assertion/v1-v2 not rewritten, CLI prompt copy/non-TTY).

**Focused re-review #2 — NEW-I1 (Important) and remaining Minors (binding).**
- **NEW-I1:** Accepted recommended option: `pq_key_origin`/`root_pq_origin` live **only**
  in `IdentitySecretsV3`/keystore/`SecretBundle` and the decrypted `Identity`; no SQLite
  identity columns (avoids ambiguous v6→v7 backfill for v1-migrated identities). Restore/
  enrollment transaction text now says identity row without origin columns, while audit
  details (`identity_recovered`, `device_enrolled`) are built by daemon from the decrypted
  identity. `rotate_identity_and_revoke` receives old/new/root origin strings from the
  daemon so `identity_rotated` audits are written atomically inside the transaction; store
  tests cover those arguments/audits. Status/doctor read origins from `Identity`.
- **M-G:** Added `root_pq_origin` (immutable root-anchor provenance) alongside
  `pq_key_origin`; v1 sets both legacy; rotation sets `pq_key_origin=fresh` and preserves
  `root_pq_origin=legacy_v1_derived`; status/doctor expose `root_pq_origin`/
  `legacy_root_keys` with a warning even after operational rotation; SecretBundle/keystore
  v3 persist both; tests added.
- **M-A:** `PairingPrompt` gains `peer: PairingPeerSummary { agent_id, display_name,
  key_generation, ml_dsa_fingerprint }` computed from the verified identity for every
  pairing (fresh and replacement, host and join); CLI `prompt_sas` always prints peer
  summary/fingerprint/generation before SAS; skipped-generation revoke+fresh-pair shows it;
  tests/prompt copy updated.
- **M-B:** §8.3 clarifies `pq_key_origin`/`root_pq_origin` are read from the bundle secret
  payload and persisted in keystore v3, not fields of `PublicIdentity`/`device_enroll_open`.
- **M-C:** device-name validation unified to trimmed non-empty ≤64 Unicode scalar values
  with no `char::is_control` characters across init/restore/join/enroll/list docs.
- **M-D:** placeholder root fingerprint fields removed; root keys must equal for valid
  transitions, prompts show generation/keys_rotated/ML-DSA fingerprint.
- **M-E:** cleanup under lock removes only orphan `.next` or an identity-less store with
  **all tables empty**; identity-less store with any user rows fails closed and is never
  deleted (test added).
- **M-F:** §6.3 step 3 wording clarified (rotation crash-before-DB-commit is the normal
  stale `.next` case: current keystore matches row → discard `.next`).
- **M-H:** §13 specifies old-backup test rotates restored gen0 once (same-gen key swap
  rejected) and twice (`previous_cert` signed by stale gen1' keys rejected) against peer
  pinned legitimate gen1, in addition to as-is rollback rejection; origin audit/store tests
  added.
- **M-I:** Rotation/revoke CLI warning copy (§9.1/§11.1) now tells users to stop and
  restart running `serve`/MCP processes (lock protects file consistency, not old in-memory
  keys); §12 already documents the concurrency residual.

**Questions resolved.** (1) Multi-process data-dir access is normal; C2 lock required
(serve still requires restart after rotation; documented). (2) Allow backup/restore/
enrollment of v1-migrated identities with persistent `pq_key_origin` warning; rotation
required for fresh operational keys. (3) Old backups: previous-generation co-signing
adopted; accurate residuals in §7.2/§12/§14. (4) Restore passphrase minimum unified to
12 bytes. (5) Enrollment prompts show generation + ML-DSA fingerprint/agent_id; optional
`--expect-agent`; pairing replacement warning already shows generation/fingerprints.
