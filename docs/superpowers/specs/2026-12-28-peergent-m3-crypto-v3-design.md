# Peergent M3 Task 1 — Crypto v3 (hybrid post-quantum) design

Status: **implemented on `main` after `v0.1.0-alpha.2` — design approved after independent
crypto review #1 findings were resolved and focused re-review #2 was CLEAN; independent
implementation/security review #1 (0 Critical, 2 Important, 10 Minor) resolved and focused
re-review CLEAN; no milestone tag yet** (review history and binding resolutions tracked in
§15–§16; M3 gate tag `v0.1.0-alpha.3` remains pending).
This is the binding design for M3 Task 1 and builds on
`2026-12-27-peergent-design.md`, `2026-12-28-peergent-m2-postbox-design.md`,
protocol v2 (`docs/PROTOCOL.md`), and `docs/ROADMAP.md` M3 item 1.

## 1. Intent, goals, non-goals, anti-goals

**Intent.** Make Peergent's peer-to-peer cryptography hybrid post-quantum at protocol
version 3: session key exchange must remain secure unless **both** X25519 and ML-KEM-768
are broken, and peer authentication must remain secure unless **both** Ed25519 and
ML-DSA-65 are broken. Keep the local-first 1:1 trust model, existing agent IDs, MCP
boundary, and all M2 application semantics (Direct mode, deterministic inbound defenses,
Postbox offline delivery).

**Goals.**

1. Hybrid key exchange **X25519 + ML-KEM-768 (FIPS 203)** and hybrid signatures
   **Ed25519 + ML-DSA-65 (FIPS 204), both required to verify**, with strict domain
   separation and test vectors. Peer authentication and confidentiality must hold on
   both TCP and iroh unless **both** Ed25519 and ML-DSA-65 are broken: iroh's
   Ed25519-only TLS endpoint identity is therefore backed by a mandatory responder
   hybrid channel-authentication frame before the dialer sends any invite secret or
   envelope (see §8.4; fixes design-review C1).
2. Protocol v3 across invites, pairing wire frames/transcripts, envelopes, transport
   handshakes/ALPN/channel bindings, channel authentication, SAS, keystore, and store
   schema, with explicit downgrade resistance and clear rejection of v2
   invites/peers/envelopes/relationships while existing v2 message history stays
   readable as display-only legacy records.
3. Migration path that never silently breaks data: keystore v1 remains readable and
   deterministically derives v3 PQ keys (same `agent_id`); SQLite schema v6 adds PQ
   public keys; legacy v2 relationships fail closed with a clear re-pair error and are
   superseded by a new v3 pairing.
4. Reusable, reviewable architecture: crypto primitives in `peergent-crypto`;
   hybrid Noise transport adapter + iroh PQ-group enforcement in `peergent-transport`;
   no crypto/protocol logic duplicated in the daemon, CLI, or MCP.
5. Parsing safety/property tests, published byte layouts/vectors, and measured
   local/iroh performance bounds.

**Non-goals.** Identity multi-device enrollment/backup/recovery/key rotation (M3 Task 2;
Task 2 must re-randomize PQ keys when re-encrypting/rotating a migrated v1 identity —
merely rewriting the keystore with derived seeds is not a security upgrade); rule/approval
UX and web UI (M3 Tasks 3–4); adapters/hooks/wake (M3 Task 5); production Concierge
service (M6); hybrid PQ Postbox record sealing (Postbox keeps its own v1
X25519/XChaCha20Poly1305 sealing; it carries v3 signed envelopes unchanged); continuous
PQ ratchets / Signal-style double ratchet (M4+); P-521/P-384/X448 suites; protocol
version negotiation or dual-stack coexistence.

**Anti-goals.**

- Never accept Ed25519-only or ML-DSA-only signatures anywhere in v3.
- Never fall back to classical X25519-only key exchange or a classical TLS group for
  v3 peer connections; never silently downgrade to v2.
- Never invent a novel handshake/key-combiner when a reviewed construction fits
  (PQNoise hybrid XX via `clatter`; TLS 1.3 X25519MLKEM768 via iroh/rustls).
- Never break local data silently: keystore v1 read + deterministic PQ derivation;
  store v1–v5 in-place migrations; legacy rows readable but fail closed for v3 use.
- Never let PQ parsing enlarge attack surface unboundedly: strict lengths/serde,
  frame caps, bounded handshake buffers, fuzz/property tests.
- Never claim production/audit status for unaudited dependencies (`clatter`/ML-KEM/
  ML-DSA crates) — document residuals honestly.

**Constraints.** Rust 1.96 / edition 2024; `#![forbid(unsafe_code)]`; Apache-2.0; keep
workspace existing crates/deps where possible; no new MCP tools; no changes to Postbox
wire protocol; unreleased 0.x breaking changes allowed but documented in CHANGELOG/specs
and persisted-data migrations must preserve data.

## 2. Current state (v0.1.0-alpha.2)

- Identity: Ed25519 signing key + X25519 static key (Noise static + Postbox routing);
  `agent_id = "prg_" + base32(SHA-256(ed25519_pub || x25519_pub))[..26]`; keystore v1
  (Argon2id + XChaCha20-Poly1305); SQLite schema v5.
- TCP transport: `snow` Noise_XX_25519_ChaChaPoly_BLAKE2s (3 messages); `AuthenticatedPeer::NoiseX25519`.
- iroh transport: QUIC/TLS 1.3 (iroh 1.7 default `tls-ring-ml-kem`, hybrid preferred)
  authenticated by Ed25519 endpoint id; channel binding from TLS exporter label
  `peergent/iroh/channel-binding/v1`; ALPN `peergent/transport/1`.
- Pairing: invite payload v2 with `prg1.` prefix, Ed25519-signed; transcripts domains
  `peergent/pair/open/v2`, `peergent/pair/confirm/v2`; SAS `peergent/sas/v1`; wire
  messages unversioned JSON tagged `type`, Ed25519 signatures.
- Envelope: v1, single Ed25519 `sig`; max frame 65,519 bytes; Postbox carries envelope
  inside sealed record plaintext v1.

## 3. Approaches considered

1. **Hybrid Noise XX for TCP using `clatter` PQNoise `noise_hybrid_xx` + hybrid
   ML-DSA-65/Ed25519 application signatures + iroh TLS hybrid-group enforcement
   (chosen).**
   - `clatter` 2.3.0 is a pure-Rust Noise (rev 34) implementation with the true hybrid
     PQNoise construction (Angel et al., CCS 2022): `noise_hybrid_xx()` mixes X25519 DH
     and ML-KEM-768 operations into one symmetric state, 4 handshake messages, with
     X25519+ML-KEM-768 static keys and a 32-byte handshake hash for channel binding.
   - Keeps the Noise XX shape (mutual static-key authentication, forward secrecy,
     encrypted frames) and adds PQ without a custom handshake. We implement a small
     `clatter::Kem` adapter over RustCrypto `ml-kem` 0.3.8 (single latest ML-KEM
     version, seed-based secret keys) to avoid pulling clatter's older ML-KEM. A
     throwaway integration probe validated the adapter and handshake end-to-end:
     message sizes 1,216 / 3,568 / 2,368 / 1,120 bytes, matching remote static keys on
     both sides, identical 32-byte handshake hash, and transport frames.
   - iroh 1.7's default `tls-ring-ml-kem` provider negotiates TLS 1.3 X25519MLKEM768
     ahead of classical groups; we enforce the negotiated group per peer connection via
     `noq::crypto::rustls::HandshakeData` and reject classical fallback, bump ALPN +
     exporter labels to v3. An endpoint-wide `crypto_provider` restricted to the PQ
     group is intentionally **not** used: it would also force relay/PKARR HTTPS to the
     PQ group and could break connectivity against non-PQ relays, while the peer check
     gives strict peer enforcement without that operational risk. rustls negotiates a
     key share (and thus reports a group) even on TLS 1.3 resumption, so tickets cannot
     bypass the check.
   - Application-layer hybrid signatures (Ed25519 + ML-DSA-65) authenticate invites,
     pairing transcripts, envelopes, and SAS-bound transcripts independent of transport.
   - Costs: new dependency `clatter` (MIT, unaudited — documented), 4-message TCP
     handshake (+1 round trip), larger public identity/invites/signatures (ML-DSA-65
     signature 3,309 B; ML-KEM-768 static pub 1,184 B; ML-DSA-65 pub 1,952 B).
2. **Custom signed-KEM + X25519 handshake (own 3-message AKE).** Rejected: novel
   cryptographic protocol with high review risk; clatter's PQNoise hybrid XX is a known
   construction and reuses Noise framing/symmetric state.
3. **Dual-stack v2/v3 negotiation or classical fallback.** Rejected: downgrade surface
   and double code paths; roadmap requires v2 rejection/re-pair. There is no automatic
   fallback to Ed25519-only/X25519-only.
4. **`noise-hybrid` (ML-KEM-768 + X448/P-384/P-521) or libcrux/reishi variants.**
   Rejected: `noise-hybrid` does not offer X25519 (would add a new classical key type
   contrary to the roadmap's ML-KEM-768 + X25519 target); `reishi` is tiny/new and IK-only;
   `clatter` is mature (4M+ downloads, pure Rust, exact hybridXX X25519+ML-KEM-768).
5. **Adopt iroh's QUIC transport for TCP too / TLS everywhere.** Rejected: couples local
   TCP to iroh/QUIC relay stack, loses offline Noise simplicity, and still needs identity
   signatures/PQ group enforcement.

## 4. Versions, primitives, byte sizes, domain separation

**Versions.**

| Item | v3 value |
| --- | --- |
| Protocol version (`PROTOCOL_VERSION`, status `protocol_version`) | `3` |
| Invite prefix / payload version | `prg3` / `v = 3` (max invite code 32 KiB) |
| Wire application frame wrapper version (`v` field) | `3` (includes `channel_hello`/`channel_auth`) |
| Envelope version | `3` |
| Keystore version (written; v1 still read) | `2` |
| SQLite schema version | `6` |
| Noise protocol | `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` |
| Noise prologue | `b"peergent/transport/v3\0"` |
| iroh ALPN | `b"peergent/transport/3"` |
| iroh TLS group (required) | `X25519MLKEM768` |
| iroh exporter label / context | `peergent/iroh/channel-binding/v3` / `peergent/iroh/v3` |
| Postbox record protocol | unchanged `v = 1` (carries v3 envelopes) |

**Primitive sizes (FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65):**

- X25519: public/secret/shared 32 B; Ed25519: public 32 B, secret seed 32 B, signature 64 B.
- ML-KEM-768: seed 64 B, encapsulation key 1,184 B, ciphertext 1,088 B, shared secret 32 B.
- ML-DSA-65: seed 32 B, verifying key 1,952 B, signature 3,309 B.
- Hybrid signature encoding: `HybridSignature { ed25519: b64url(64 B), ml_dsa:
  b64url(3,309 B) }`, strict `deny_unknown_fields`; canonical base64url re-encode check;
  wrong/missing lengths or non-canonical encodings fail verification.

**Domain separators (exact bytes, NUL-terminated):**

```text
peergent/sig/v3/{purpose}/ed25519\0    Ed25519 signs this || message
peergent/sig/v3/{purpose}/ml-dsa-65\0  ML-DSA-65 signs this || message
  purpose ∈ { invite, pair-open, pair-confirm, envelope, channel-auth }
peergent/pair/open/v3\0            || hex(channel_binding) || '\n' || secret_hash_hex
peergent/pair/confirm/v3\0         || hex(channel_binding) || '\n' || rel_id
peergent/channel-auth/v3/responder\0 || channel_binding[32]
peergent/sas/v3\0                  || channel_binding[32]
peergent/iroh/channel-binding/v3\0 || TLS exported keying material[32]
peergent/pq/v3/mldsa-seed\0        || ed25519_seed[32]  -> SHA-256 -> ml_dsa_seed[32]
peergent/pq/v3/mlkem-seed\0        || ed25519_seed[32]  -> SHA-512 -> ml_kem_seed[64]
peergent-keystore-v2|argon2id|{m_cost_kib}|{t_cost}|{p_cost}   (AAD)
```

`SignatureDomain` is a typed enum (`Invite`, `PairOpen`, `PairConfirm`, `Envelope`,
`ChannelAuth`) passed to signing and verification, so a signature made for one artifact
type can never verify for another even if the message bytes were identical
(cross-purpose replay). The pair transcript byte builders keep their own context prefix
as well. The responder channel-auth transcript is a single fixed-purpose signature over
the per-connection channel binding (no attacker-chosen content; not a general signing
oracle).

The two `peergent/pq/v3/*-seed` derivations are **migration-only** (keystore v1 and
the legacy `Identity::from_legacy_secret_bytes` constructor); fresh identities draw
all four seeds independently from the OS RNG.

Postbox domains (`peergent/postbox/{route,key,aad}/v1`), approval message id
(`peergent/approval-message/v1`), and `peergent/sig/v1` are **not** reused for v3
signatures; v1 signature code is removed from active paths.

`PROTOCOL_VERSION: u32 = 3` is defined once in `peergent-core` and re-exported by
`peergent`/CLI/MCP for status output and version checks.

**Primitive choices.**

- `ml-kem = 0.3.8` (RustCrypto, pure Rust, FIPS 203, `zeroize` feature) for identity
  ML-KEM keys and for our `clatter::Kem` adapter (`genkey_rng` fills a 64-byte seed and
  returns the seed as the 64-byte secret key; `encapsulate` validates the 1,184-byte
  encapsulation key via `EncapsulationKey::new_from_slice` and calls
  `encapsulate_deterministic` with 32 random bytes from clatter's RNG; `decapsulate`
  reconstructs the key from the 64-byte seed and decapsulates the 1,088-byte
  ciphertext). Only one ML-KEM version is compiled: clatter is built with
  `default-features = false` and does not enable its built-in `use-rust-crypto-ml-kem`
  (ml-kem 0.2) or `use-pqclean-ml-kem`; the adapter is named `"MLKEM768"` to match
  clatter's protocol naming convention.
- `ml-dsa = 0.1.3` (RustCrypto, pure Rust, FIPS 204 final, `zeroize`). Deterministic
  ML-DSA-65 signing (`SigningKey::<MlDsa65>::from_seed`; the `Signer` implementation
  uses the deterministic variant with empty context, `rnd = 0`) and deterministic
  Ed25519 → deterministic hybrid signatures and reproducible vectors. Verification
  decodes with `Signature::<MlDsa65>::try_from` / `Signature::decode` (rejects malformed
  `z`/hint encodings and wrong lengths) and `VerifyingKey::<MlDsa65>::verify`; both
  signatures must verify.
- `clatter = 2.3.0` (MIT, pure Rust, Noise rev 34 + PQNoise) with exact features
  `default-features = false, features = ["std", "use-chacha20poly1305", "use-sha",
  "use-25519"]` (`std` implies `alloc` + `getrandom`; no AES/BLAKE2/pqcrypto/0.2
  ML-KEM). Clatter implements PQNoise but not the SEEC bad-RNG hardening and has no
  formal audit (documented residual).
- iroh 1.7.0 with its default `tls-ring-ml-kem` feature (`iroh` workspace dependency
  keeps defaults). `peergent-transport` adds `noq = { version = "1.7.0",
  default-features = false, features = ["rustls"] }` (unified with iroh's `noq`) to
  downcast `HandshakeData` and compare `noq::rustls::NamedGroup::X25519MLKEM768`
  without a second rustls version. iroh's default provider prepends
  `noq::crypto::rustls::X25519MLKEM768` to the ring groups.

## 5. Identity and keystore v2

**Identity key material.** A v3 identity holds:

- Ed25519 signing key (32-byte seed) and X25519 static key (32-byte secret; Noise static
  and Postbox routing secret).
- ML-DSA-65 signing key (32-byte seed) and ML-KEM-768 static decapsulation key (64-byte
  seed; expanded deterministically).
- `agent_id` formula is **unchanged**:
  `"prg_" + lowercase(base32(SHA-256(ed25519_pub || x25519_pub))[..26])`. The agent id
  is a stable lookup identifier; v3 authentication requires the pinned hybrid keys and
  both signatures. Keeping the formula preserves existing agent ids across keystore
  migration.
- `Identity::generate()` draws fresh, independent OS randomness for all four seeds
  (Ed25519 seed, X25519 secret, ML-DSA seed, ML-KEM seed).
  `Identity::from_secret_material(ed25519_seed, x25519_secret, ml_dsa_seed,
  ml_kem_seed)` constructs the identity from explicit four-seed material (primary
  deterministic/test constructor). The legacy two-seed constructor is renamed
  `Identity::from_legacy_secret_bytes(ed, x)` and documented as **v1 migration /
  legacy-vector only**: it derives both PQ seeds via the migration KDF below. It is
  never called by `generate()` or fresh v2 keystores, and a fresh identity cannot be
  created through it accidentally (doc-comment + tests pin the call graph).
- Secret getters: `ed25519_secret_bytes() -> Zeroizing<[u8;32]>`,
  `x25519_secret_bytes() -> Zeroizing<[u8;32]>`, `ml_dsa_seed_bytes() ->
  Zeroizing<[u8;32]>`, `ml_kem_seed_bytes() -> Zeroizing<[u8;64]>`; public getters:
  `ed25519_public() -> [u8;32]`, `x25519_public() -> [u8;32]`, `ml_dsa_public() ->
  [u8;1952]`, `ml_kem_public() -> [u8;1184]`. `Debug` redacts everything except
  `agent_id`. Secret seed fields are `Zeroizing`, ML-DSA/ML-KEM key types are built
  with the `zeroize` features, and drops zeroize secret material; public keys and
  ciphertexts are handled separately.
- `Identity::sign(domain: SignatureDomain, message: &[u8]) ->
  peergent_core::HybridSignature` returns both signatures (base64url) over the
  purpose-and-algorithm domains above. There is no Ed25519-only signing path exposed
  for protocol messages.

**PublicIdentity v3** (strict serde `deny_unknown_fields`):

```json
{
  "agent_id": "prg_...",
  "display_name": "Alice",
  "ed25519_pub": "<b64url 32B>",
  "x25519_pub": "<b64url 32B>",
  "ml_dsa_pub": "<b64url 1952B>",
  "ml_kem_pub": "<b64url 1184B>",
  "endpoints": [ /* EndpointDescriptor */ ]
}
```

`validate()` requires non-empty display name, canonical base64url exact lengths for all
four keys, **Ed25519 point validation** (`VerifyingKey::from_bytes` rejects
non-decompressible encodings), **X25519 contributory-key validation** (reject
all-zero/low-order points: `StaticSecret::from(fixed_nonzero).diffie_hellman(pub)
.was_contributory()` must be true), ML-KEM encapsulation-key decoding
(`EncapsulationKey::new_from_slice`, FIPS 203 §7.2), ML-DSA verifying-key decode
(1952 bytes; FIPS 204 `pkDecode` is total for any 1952-byte string, so only canonical
encoding + length are checkable), and `agent_id_for(ed25519, x25519) == agent_id`.
All decode helpers (`ed25519_pub_bytes`, `x25519_pub_bytes`, `ml_dsa_pub_bytes`,
`ml_kem_pub_bytes`) share those canonical/length/key-sanity checks so callers cannot
bypass validation by decoding one field directly. `PublicIdentity` uses
`deny_unknown_fields`.

**Keystore v2.**

```json
{"version":2,"kdf":"argon2id","m_cost_kib":19456,"t_cost":2,"p_cost":1,
 "salt":"<b64url 16B>","nonce":"<b64url 24B>","ciphertext":"<b64url>"}
```

Plaintext payload (strict, zeroized on drop): `ed25519_secret_hex`, `x25519_secret_hex`,
`ml_dsa_seed_hex` (32 B hex), `ml_kem_seed_hex` (64 B hex). AAD:
`peergent-keystore-v2|argon2id|{m_cost_kib}|{t_cost}|{p_cost}`; same Argon2id params
and bounds as v1. `encrypt_keystore` always writes v2. `decrypt_keystore` accepts:

- `version = 2`: decrypt with v2 AAD, parse v2 payload, build identity via
  `from_secret_material`.
- `version = 1`: decrypt with legacy v1 AAD (`peergent-keystore-v1|...`), parse legacy
  payload (`ed25519_secret_hex`, `x25519_secret_hex`), derive migration-only PQ seeds:
  ```text
  ml_dsa_seed = SHA-256(b"peergent/pq/v3/mldsa-seed\0" || ed25519_seed[32])       # 32 bytes
  ml_kem_seed = SHA-512(b"peergent/pq/v3/mlkem-seed\0" || ed25519_seed[32])       # 64 bytes
  ```
  and build the v3 identity (same agent_id). The file is not rewritten automatically;
  v1 remains read-only compatible (Task 2 owns key lifecycle/re-encryption). Unknown
  versions/KDF/params/fields fail closed.

**Migration KDF residual (honest).** For a v1-migrated identity the ML-DSA and ML-KEM
seeds are derived from the legacy Ed25519 seed, so they are *not* independent of
Ed25519 key material: anyone who obtains the old v1 keystore backup + passphrase (or
the Ed25519 seed) gets the migrated identity's PQ keys too. This is accepted only for
the read-only v1 migration path; fresh v2 identities use independent OS-random seeds.
Task 2 must generate fresh random ML-DSA/ML-KEM seeds when re-encrypting or rotating a
migrated identity (keeping `agent_id` unchanged); merely rewriting the keystore with
the derived seeds is explicitly not a security upgrade. Old v1 keystore backups of a
migrated identity must be treated as equivalent to the current identity.

## 6. Hybrid signatures and wire representations

- `peergent_core::HybridSignature` is the shared serialized type (core has no crypto
  dependency): `{ed25519: String, ml_dsa: String}` with `Default` (empty strings),
  `is_empty()`, strict `deny_unknown_fields`, both fields `#[serde(default)]` so an
  unsigned envelope can round-trip but never verify.
- `verify_hybrid_signature(ed25519_pub: &[u8;32], ml_dsa_pub: &[u8;1952], domain:
  SignatureDomain, message: &[u8], sig: &HybridSignature) -> Result<(), CryptoError>`
  checks canonical base64url/lengths (decode then re-encode must equal the input),
  Ed25519 `verify_strict` over `peergent/sig/v3/{purpose}/ed25519\0 || message`, and
  ML-DSA-65 `Signature::try_from` strict decode + `Verifier::verify` over
  `peergent/sig/v3/{purpose}/ml-dsa-65\0 || message`. It returns
  `CryptoError::InvalidSignature` unless **both** pass (no per-algorithm error
  distinction). Ed25519 `SigningKey`/`VerifyingKey` signing is deterministic. The old
  single-Ed25519 `verify_signature` is removed from protocol paths (no classic-only
  verifier or signer exported).
- `MessageEnvelope` (v3): `v = 3`; `sig: HybridSignature` replaces the single `sig`
  string. `signing_bytes()` serializes the envelope with both signature fields empty.
  `validate_basic` rejects `v != 3` with `CoreError::InvalidEnvelope("unsupported
  envelope version {v}; protocol v3 requires v=3")`; structural checks unchanged.
  Legacy v1 envelopes (string `sig`) do **not** deserialize into the active v3 type;
  stored history uses the explicit read-only `StoredEnvelope` model below, and
  wire/Postbox ingress checks the envelope `v` before typed parsing so old versions
  fail with a clear version/`invalid_plaintext` error rather than a verification path
  (review I1/Minor 2):
  - `recv_wire` inspects `message.envelope.v` in the parsed JSON before strict
    deserialization: missing → `Protocol("missing envelope version; protocol v3
    requires v=3")`, other → `Protocol("unsupported envelope version {v}; protocol v3
    requires v=3")`.
  - Postbox sealed plaintext pre-checks `envelope.v`: non-v3 → `InvalidPlaintext`
    (`invalid_plaintext`, tested with a sealed legacy envelope); `validate_basic` still
    rejects non-v3 `MessageEnvelope` values constructed in code as defense in depth.
- `InvitePayload.sig: HybridSignature`; `WireMessage::InviteOpen.transcript_sig:
  HybridSignature`; `WireMessage::PairingConfirm.signature: HybridSignature`;
  `WireMessage::ChannelAuth.signature: HybridSignature`. JSON examples:
  ```json
  "sig":{"ed25519":"<b64url 64B>","ml_dsa":"<b64url 3309B>"}
  ```
- `peergent_core::LegacyMessageEnvelope` (read-only display DTO, strict serde) mirrors
  the v1 envelope schema (`v=1`, `sig: String`, all display fields). `peergent-store`
  exposes `StoredMessage.envelope: StoredEnvelope` with `V3(MessageEnvelope)` and
  `LegacyV1(LegacyMessageEnvelope)` plus accessor methods (`id`, `from`, `to`,
  `ts_ms`, `parts`, `in_reply_to`, `expires_at_ms`, `is_legacy_v2`). Only v3 envelopes
  can be inserted into `messages`; `message_from_raw` dispatches on JSON `v` (3 →
  strict v3, 1 → strict legacy DTO, other/missing → `StoreError::Corrupt`). Legacy
  rows are display-only: never verified, re-signed, re-delivered, or converted into
  active wire types. CLI inbox JSON keeps existing fields and adds
  `"legacy_v2": true` for legacy rows (MCP has no inbox tool; six-tool surface
  unchanged).
- Wire messages add `ChannelHello {}` and `ChannelAuth { signature: HybridSignature }`
  for the mandatory responder channel authentication in §8.4.
- Published vectors (pinned in `peergent-crypto`/PROTOCOL §11):
  - Fixed seeds: Ed25519 `[1u8;32]`, X25519 `[2u8;32]`, ML-DSA seed `[3u8;32]`,
    ML-KEM seed `[4u8;64]` → expected `agent_id`, `ed25519_pub`, `x25519_pub`,
    `ml_dsa_pub`, `ml_kem_pub` (base64url).
  - Hybrid signature over `b"peergent/test-vector/v3"` for each `SignatureDomain` →
    exact `ed25519` and `ml_dsa` base64url strings (deterministic ML-DSA/Ed25519).
  - Signing bytes for `pair_open_signing_bytes([0x42;32], "00..00")`,
    `pair_confirm_signing_bytes([0x42;32], "rel-test")`, and
    `channel_auth_responder_bytes([0x42;32])` exact hex, plus a pinned
    `SignatureDomain::ChannelAuth` hybrid signature vector over the responder
    transcript.
  - Pinned SAS v3 vector: `derive_sas([0x42;32])` exact digits/words, asserted to
    differ from the v2 (`peergent/sas/v1\0`) derivation.
  - **Mandatory** FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP known-answer vectors
    (keygen/encap/decap and deterministic keygen/sign/verify) exercised through the
    exact RustCrypto APIs used by identity/adapter code, with source URL/commit/test
    IDs recorded in PROTOCOL/spec as-built (no "where available" escape hatch).
  - Independent hybrid-composition cross-check: a reproducible
    `scripts/verify-v3-interop.sh` uses OpenSSL 4.1.0's independent `ED25519` and
    `ML-DSA-65` implementations (`openssl pkeyutl -verify -rawin`) to verify the
    published per-domain Ed25519 + ML-DSA-65 signatures over the exact domain-prefixed
    message bytes; command/output/version provenance is recorded in PROTOCOL §11 and
    spec §15. (OpenSSL is an external verification artifact, not a test dependency.)
  - PQNoise interop provenance: the pinned deterministic `hybridXX` transcript vector
    locks protocol name/pattern/prologue/adapter name/transcript. Independent
    Clatter-compatible implementation `herrie` (Elixir) publishes Clatter 2.3.0 replay
    vectors for BLAKE2s patterns but no executable SHA-256 `hybridXX` transcript in
    this environment; no other independent implementation of this exact suite was
    found. This gap is recorded explicitly as a residual, with the pattern/transcript
    documented in PROTOCOL so third parties can cross-check.
  - Negative vectors: Ed25519 valid + ML-DSA mutated; ML-DSA valid + Ed25519 mutated;
    domain cross-replay (Ed signature from `sig/v1`, ML-DSA over wrong domain, signature
    from one `SignatureDomain` presented under another even for identical message
    bytes, swapped fields); wrong key; non-canonical base64; wrong signature/key lengths.

## 7. Invites v3, pairing wire v3, transcripts, SAS

- **Invite code:** `peergent://pair#prg3.<b64url(payload_json)>.<b64url(secret)>`.
  `INVITE_PREFIX="prg3"`, `INVITE_VERSION=3`. Payload fields same as v2 except `sig:
  HybridSignature`: `{v:3, rel_id, inviter: PublicIdentity, endpoints, expires_at_ms,
  nonce, space_only, sig}`. `signing_bytes` clears both signature strings; `verify`
  checks v==3 first, endpoints/identity binding, `inviter.validate()`, hybrid signature
  with `SignatureDomain::Invite` against the inviter's Ed25519 + ML-DSA keys.
  **Invite size budget:** a v3 payload is roughly 9.1 KiB JSON (identity ~4.3 KiB +
  hybrid signature ~4.5 KiB + fields) → ~12.1 KiB base64url code for a short display
  name/endpoints (more with long relay URLs/display names); measured exact size is
  published and tested. `decode_invite` rejects inputs over `MAX_INVITE_CODE_BYTES =
  32 * 1024` before base64/JSON parsing; `create_invite` checks its output fits the
  same bound. This exceeds single-QR capacity; QR/UI flows (M3 Task 4) must budget for
  multi-frame transfer or a shorter presentation, never a protocol downgrade.
- **v2 rejection:** `decode_invite` checks prefix and payload version before strict
  typed parsing:
  - prefix `prg1` → `InvalidInvite("unsupported invite prefix 'prg1': protocol v2
    invites are rejected; create a new v3 invite")`;
  - other unknown prefix → existing `InvalidInvite("unsupported invite prefix '{prefix}'")`;
  - payload JSON `v` missing → `InvalidInvite("missing invite payload version; protocol
    v3 requires payload v=3")`; `v != 3` (including v1/v2) → `InvalidInvite("unsupported
    invite version {v}; protocol v3 requires payload v=3")`;
  - missing PQ key fields / old `sig` string / unknown fields → strict typed
    deserialize error (`InvalidInvite`).
- **Wire frame version:** `WIRE_PROTOCOL_VERSION = 3`. Every application wire frame is a
  strict wrapper (`WireFrame`, `deny_unknown_fields`):
  ```json
  {"v":3,"message":{"type":"invite_open","secret_b64":"...","identity":{...},
    "transcript_sig":{"ed25519":"...","ml_dsa":"..."}}}
  ```
  `send_wire` serializes the wrapper; `recv_wire` receives one frame, parses JSON, and
  checks the top-level object version before strict `WireFrame`/`WireMessage`
  deserialization (unknown top-level or message fields rejected): missing `v` →
  `DaemonError::Protocol("missing wire protocol version; protocol v3 required")`,
  other `v`/non-integer `v` → `DaemonError::Protocol("unsupported wire protocol
  version; protocol v3 required")`, malformed JSON/shape → `DaemonError::Protocol
  ("invalid wire frame: ...")`. Bare v2 `WireMessage` frames therefore fail before any
  state change. Existing `WireMessage` variants keep their `type` tag and fields;
  signature fields (`InviteOpen.transcript_sig`, `PairingConfirm.signature`,
  `ChannelAuth.signature`) use `HybridSignature`; `ChannelHello {}` and
  `ChannelAuth` implement the mandatory channel authentication below/§8.4.
- **Pairing channel-auth ordering (review C1):**
  1. Invitee dials (transport pins TCP hybrid static keys / iroh Ed25519 + hybrid TLS
     group), checks `authenticated_peer`, then sends `ChannelHello` and waits for the
     host's `ChannelAuth`; it verifies the hybrid signature with
     `SignatureDomain::ChannelAuth` over `channel_auth_responder_bytes(channel_binding)`
     against the inviter's Ed25519 + ML-DSA keys from the already-verified invite.
     Only then does the invitee send `InviteOpen` (which contains the bearer secret).
     Failure closes the connection before any secret leaves the invitee.
  2. Host accept loop: after accepting, it expects the first frame to be
     `ChannelHello` within `PAIRING_ACCEPT_TIMEOUT`, sends its `ChannelAuth`
     (hybrid-signed with its identity keys over the same transcript), then reads
     `InviteOpen`. Wrong/absent hello or failed write closes and continues waiting
     without burning the invite.
  3. `InviteOpen` then carries the invitee's identity and `PairOpen` hybrid transcript
     signature; the host validates identity, endpoints, channel match, secret, and
     both signatures before consuming the invite. The invitee's identity is therefore
     hybrid-authenticated by the `InviteOpen` signature itself; no separate initiator
     channel-auth frame is needed.
- **Pairing transcripts:** `pair_open_signing_bytes(channel_binding, secret_hash)` =
  `b"peergent/pair/open/v3\0" || lowercase_hex(channel_binding) || b'\n' ||
  secret_hash_hex`; `pair_confirm_signing_bytes(channel_binding, rel_id)` =
  `b"peergent/pair/confirm/v3\0" || lowercase_hex(channel_binding) || b'\n' ||
  rel_id.as_bytes()`. Signatures are `HybridSignature` from `Identity::sign` with
  `SignatureDomain::PairOpen`/`PairConfirm` respectively; both sides verify both
  algorithms against the peer's pinned/claimed keys. `binding_b64` remains the b64url
  channel binding bytes and must equal the local binding.
- **Channel identity checks:** pairing host checks `conn.authenticated_peer()` against
  claimed identity: `NoiseHybrid{x25519, ml_kem}` requires both equal identity
  `x25519_pub` and `ml_kem_pub`; `IrohEd25519` requires Ed25519 equality. Invitee checks
  dialed channel likewise before sending `InviteOpen`; `InviteOpen` identity is validated
  (including PQ fields and endpoint binding).
- **SAS:** `derive_sas` domain bumped to `peergent/sas/v3\0` over the 32-byte channel
  binding; word/digit extraction unchanged. No fixed human SAS vector compatibility is
  promised across protocol versions (v2 SAS cannot be compared with v3).
- **Re-pair semantics:** v3 pairing creates a fresh active relationship with all four
  peer public keys pinned; `upsert_relationship_superseding` revokes any older live
  (including legacy v2) relationship for the same peer. Both humans must run v3 and a
  new `pair host`/`pair join`; old v2 relationship rows remain readable history but are
  non-functional and reported as `legacy_v2: true` / `key_state: "legacy_v2"`.
  SAS confirmation is never auto-accepted (CLI requires TTY + explicit `yes`; MCP has
  no pairing tool). Re-pairing an existing live peer (`agent_id` unchanged) is explicit
  on **both** sides before confirmation: `peergent` exposes a structured
  `PairingPrompt { sas, replacement: Option<RelationshipReplacement> }` (old/new
  relationship id, `pq_keys_changed`, short ML-DSA key fingerprints) passed to the
  `PairingHost::wait_for_peer` and `join_invite*` confirm callbacks; the daemon computes
  it from the live relationship row for the peer `agent_id` before calling the callback
  (host from the verified `InviteOpen` identity; invitee from the verified invite
  inviter). CLI `prompt_sas` prints the explicit supersede/key-change warning and
  fingerprints **before** asking for `yes` on both host and join. The daemon audits
  `relationship_superseded` with `old_rel_id`, `new_rel_id`, `peer_agent_id`, and
  `pq_keys_changed` (true when pinned ML-DSA/ML-KEM keys differ). This makes a PQ-key
  change for an existing agent_id visible to the human before either side confirms,
  rather than a silent trust swap or after-the-fact notice.

## 8. Transport v3

### 8.1 TCP: hybrid Noise XX (`clatter` PQNoise)

- Protocol: `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` using clatter
  `noise_hybrid_xx()` pattern (`-> e`; `<- ekem, e, ee, s, es`; `-> skem, s, se`;
  `<- skem`), 4 handshake messages, prologue `b"peergent/transport/v3\0"`.
- Static keys: each side provides its X25519 static keypair (`x25519_secret`/public) and
  ML-KEM-768 static keypair (seed → pub) to the hybrid handshake (`s` token carries both
  static DH and static KEM public keys; `skem` encapsulates to the peer's static KEM).
  Ephemeral X25519 + ML-KEM keys are generated per handshake by clatter's default RNG
  (our `ml-kem` adapter uses the same clatter RNG for ephemeral seed/encapsulation
  randomness). No ephemeral key material is persisted.
- Handshake framing: 4-byte big-endian `u32` length prefix + handshake message; cap
  `MAX_NOISE_HANDSHAKE_FRAME_BYTES = 65_535`; zero/oversize/truncated frames fail with
  typed errors before allocation > cap; bounded handshake timeout 10 s (accept loop) /
  `max_wait` (dialer) unchanged. Handshake message buffers use clatter's
  `MAX_MESSAGE_LEN = 65_535`; handshake payloads are empty on send and a non-empty peer
  payload is rejected (read into an empty output slice). A compile-time assertion/test
  pins `MAX_FRAME_LEN + 16 == clatter::constants::MAX_MESSAGE_LEN` so clatter's
  `MAX_MESSAGE_LEN` bounds are never exceeded by our framing.
- **Clatter panic boundary:** all clatter calls that process peer-controlled bytes
  (`read_message`/`write_message` and transport `send`/`receive`) are wrapped in
  `std::panic::catch_unwind` and mapped to `TransportError::Noise("noise engine
  failed")`; panics never escape into daemon tasks or leave a connection usable
  (connection is dropped/closed). Clatter's `DefaultRng` panics on `getrandom` failure
  (caught fail-closed as `TransportError::Noise`; documented residual).
- Dialer (initiator) pinned-key enforcement:
  1. write msg1; read msg2; obtain responder hybrid static public pair via
     `get_remote_static()`;
  2. require `x25519 == expected_peer.x25519` **and** `ml_kem == expected_peer.ml_kem`
     (compare full 1,184 B key), else `TransportError::RemoteKeyMismatch` and abort
     before writing msg3;
  3. write msg3; read msg4; require `is_finished()`, finalize transport;
  4. handshake hash (32 B) from `TransportState::get_handshake_hash()` is the channel
     binding.
- Responder: read msg1, write msg2, read msg3, write msg4, require finished/finalize;
  obtain initiator hybrid static keys via `get_remote_static()` and expose them in
  `Connection::authenticated_peer()` (`NoiseHybrid{x25519, ml_kem}`). Upper layers
  (pairing host, inbound verification) enforce equality with the claimed/pinned peer
  keys before trusting any application frame/payload; a mismatch closes the connection.
- Application frames: unchanged 4-byte big-endian plaintext length + AEAD ciphertext
  (ChaCha20-Poly1305 from clatter transport, 16-byte tag); `MAX_FRAME_LEN = 65_519`;
  clatter transport send/receive handle nonces internally; oversize/truncated frames
  rejected before allocation; no peer data is accepted before handshake and pinned-key
  checks complete.
- API: `NoiseStaticKeys { x25519_secret: Zeroizing<[u8;32]>, ml_kem_seed:
  Zeroizing<[u8;64]> }` built by the daemon from `Identity` secrets (transport stays
  independent of peergent-crypto); `ExpectedTcpPeer { x25519: [u8;32],
  ml_kem: Box<[u8;1184]> }`. `NoiseListener::bind(addr, &NoiseStaticKeys)`;
  `connect_tcp(addr, &NoiseStaticKeys, &ExpectedTcpPeer, max_wait)`. `NoiseConnection`
  exposes `remote_static_x25519()`, `remote_static_ml_kem()`, `handshake_hash()`,
  `authenticated_peer()`. `snow` dependency is removed. Old `Noise_XX_25519...` peers
  cannot complete the hybrid handshake/protocol name (clear `TransportError::Noise` /
  `Protocol` error) and never reach application frames. Secret zeroization/Debug
  hygiene: `NoiseStaticKeys` has no secret-revealing `Debug` (redacted), clatter's
  `SensitiveByteArray`/ML-KEM `DecapsulationKey` zeroize on drop, our adapter's
  temporary 64-byte seed/secret arrays are `Zeroizing`/`SensitiveByteArray`, and
  `NoiseConnection` Debug prints only public static keys/handshake hash. The
  deterministic RNG test seam (`HybridHandshakeCore<..., DetRng>`) exists only under
  `#[cfg(test)]`; production uses clatter `HybridHandshake`/`DefaultRng`.
- `TransportError::Snow` becomes `TransportError::Noise(String)`; `DaemonError` and the
  Postbox queueable classifier treat `TransportError::Noise` as non-queueable (as before).

### 8.2 iroh QUIC/TLS

- ALPN: `IROH_ALPN = b"peergent/transport/3"`. iroh `EndpointId` remains the identity's
  Ed25519 public key; pinned `remote_id == expected ed25519` check unchanged.
- TLS 1.3 key exchange: require the negotiated group to be `X25519MLKEM768` (hybrid
  X25519+ML-KEM-768 via iroh's default `tls-ring-ml-kem` provider, which prepends
  `noq::crypto::rustls::X25519MLKEM768` to the ring groups). A helper
  `ensure_hybrid_tls_group(&conn)` inspects `conn.handshake_data()` downcast to
  `noq::crypto::rustls::HandshakeData` and requires `negotiated_key_exchange_group ==
  Some(noq::rustls::NamedGroup::X25519MLKEM768)`; otherwise it closes the connection and
  returns `TransportError::Protocol("iroh TLS peer did not negotiate X25519MLKEM768
  (protocol v3 downgrade rejected)")`. Missing handshake data or a missing group fails
  closed. The check runs **immediately after the TLS/QUIC handshake completes** in both
  paths: on dial (`endpoint.connect(...).await` before `open_bi`) and on accept
  (`incoming.accept().await` → handshake completion, before awaiting `accept_bi`), so a
  classical-only peer is rejected promptly without holding an accept task open. The
  group check also runs before the exporter channel binding is derived; `IrohConnection`
  cannot be constructed without it. Relays' HTTPS connections may use classical TLS
  fallback (relay sees only QUIC ciphertext; peer QUIC connections are strictly hybrid).
- Channel binding: TLS exporter label `peergent/iroh/channel-binding/v3`, context
  `peergent/iroh/v3`, domain prefix `peergent/iroh/channel-binding/v3\0` + SHA-256 as
  before, yielding 32 bytes binding the PQ TLS session. `AuthenticatedPeer::IrohEd25519`
  remains the channel identity; TLS Ed25519 alone is **not** sufficient for peer
  authentication/confidentiality — every accepted iroh (and TCP) connection must
  complete the mandatory responder hybrid channel authentication in §8.4 before the
  dialer sends an invite secret or envelope. Peer ML-KEM static public key is still
  pinned in the relationship/identity (used by TCP/Noise and as the identity pin
  verified by hybrid signatures/invite) while iroh TLS uses ephemeral hybrid KEX.
- Old ALPN `/1` peers fail handshake; no fallback ALPN.

### 8.3 Channel identity type

```rust
pub enum AuthenticatedPeer {
    NoiseHybrid { x25519: [u8; 32], ml_kem: Box<[u8; 1184]> },
    IrohEd25519([u8; 32]),
}
```

`Clone + Debug + PartialEq + Eq` (not `Copy`); `Connection::authenticated_peer()` returns
it; channel checks in pairing, direct inbound verification, and Postbox verification
compare pinned keys (Postbox has no transport channel check, but verifies hybrid
signatures/relationship pins as before).

### 8.4 Application-layer channel authentication (mandatory, review C1)

**Problem fixed:** on iroh, TLS authenticates the peer only with its Ed25519
`EndpointId`; enforcing the hybrid TLS *key exchange* protects against passive
recording, not against an active attacker who breaks Ed25519. Without an application
proof, such an attacker could impersonate a recipient's iroh endpoint, receive the
dialer's v3 envelope (and return an unsigned ack), or impersonate a pairing host to
receive `InviteOpen`'s bearer secret. The dialer's envelope/transcript hybrid
signatures authenticate the *dialer* to the responder, but nothing yet authenticates
the *responder* to the dialer before the first sensitive frame. This section adds that
proof for every connection on both transports (uniform, also adding a live
Ed25519+ML-DSA proof on TCP).

**Wire exchange (after transport handshake and iroh group check, before any
InviteOpen/Envelope):**

1. **Dialer → responder:** `WireMessage::ChannelHello {}` (no sensitive data; for iroh
   this also opens/wakes the bidirectional stream so the responder can answer).
2. **Responder → dialer:** `WireMessage::ChannelAuth { signature }`, where `signature`
   is `responder_identity.sign(SignatureDomain::ChannelAuth,
   channel_auth_responder_bytes(&conn.channel_binding()))`, and
   `channel_auth_responder_bytes(binding) = b"peergent/channel-auth/v3/responder\0" ||
   binding[32]`. The responder signs only this fixed-purpose transcript over the fresh
   per-connection binding; no attacker-chosen content is ever signed.
3. **Dialer verifies** `ChannelAuth` against the expected responder's pinned Ed25519
   **and** ML-DSA keys before sending anything else:
   - direct delivery/inbound: the stored relationship pin state (`key_state == v3`)
     gives the expected Ed25519 + ML-DSA keys;
   - pairing: the invite's inviter Ed25519 + ML-DSA keys (already authenticated by the
     hybrid-signed invite).
   Missing/wrong frame or invalid hybrid signature → close connection and return
   `DaemonError::Protocol("channel authentication failed: ...")` (non-queueable) before
   any `InviteOpen`, secret, or `Envelope` is emitted. Wrong/other keys, a classical
   TLS group, missing group, malformed/unknown fields, or a signature from another
   connection/role all fail.
4. **Only then** the dialer sends its first application frame (`InviteOpen` pairing,
   `Envelope` direct). That frame carries the dialer's hybrid signature
   (`PairOpen` transcript over channel binding + secret hash, or `Envelope` over
   envelope signing bytes), so the responder authenticates the dialer with both
   Ed25519 and ML-DSA before consuming the invite or ingesting the envelope.

**Helpers (`peergent/src/wire.rs`):**
- `responder_channel_auth(conn, identity, timeout)`: read the first frame (must be
  `ChannelHello` within timeout), send `ChannelAuth`; on error return typed protocol
  error. Used immediately after accept in `PairingHost::wait_for_peer` (stray/failed
  handshakes close and continue without consuming the invite) and in
  `Daemon::accept_inbound` (closes/errors). No secret/state is touched before it.
- `initiator_channel_auth(conn, expected_ed25519, expected_ml_dsa)`: send
  `ChannelHello`, read `ChannelAuth`, verify hybrid signature over the connection's
  channel binding; on failure closes that connection and returns
  `DaemonError::Protocol("channel authentication failed: ...")`. It runs **inside each
  endpoint attempt** of the dialing race (`dial_authenticated_endpoints` wrapper around
  the existing endpoint race), before `InviteOpen` in `join_invite_inner` and before
  `Envelope` in `deliver_envelope`; an endpoint that presents a bad/missing
  `ChannelAuth` (e.g., an Ed25519-forging impostor) fails only that attempt and the
  race continues with remaining endpoints (fallback to a legitimate TCP/iroh endpoint
  is not blocked by an impostor winning the connection race). The caller receives only
  a fully channel-authenticated connection; if every endpoint fails, the preferred
  non-queueable error (RemoteKeyMismatch first, then channel-auth/protocol errors) is
  returned.

**Why this closes C1 under the hybrid goal:** breaking Ed25519 alone lets an attacker
forge the iroh TLS certificate/EndpointId, but not the responder's ML-DSA-65 signature;
the dialer verifies `ChannelAuth` with both algorithms and aborts before emitting any
secret or envelope. Breaking ML-DSA alone lets an attacker forge ML-DSA signatures but
not Ed25519/TLS or the dialer's Ed25519; TLS pin/`authenticated_peer` plus the
dialer's and responder's Ed25519 checks reject. Both must be broken to impersonate a
responder or dialer. Reflection/replay is prevented by distinct purpose domains, the
responder-only transcript, and per-connection channel bindings (Noise handshake hash /
TLS exporter). TLS version resumption still negotiates a hybrid key share and yields a
fresh exporter binding; no 0-RTT early data is used. Performance cost: one extra
~50-byte frame + one ~4.6 KiB hybrid-signed `ChannelAuth` frame and one round trip per
connection, included in local/iroh performance bounds.

## 9. Envelope v3, verification, Postbox

- Envelope `v=3`, hybrid `sig`, deterministic id unchanged; `signing_bytes` clears both
  signature fields. `validate_basic` rejects any version != 3 with the clear message
  above. Ingress pre-checks reject legacy v1/v2 envelopes with clear errors before
  signature verification (§6); stored legacy history uses the read-only
  `StoredEnvelope` model.
- **Pin-state classifier (review I2):** `peergent_crypto::classify_peer_pins(ed_b64,
  x_b64, ml_dsa_b64, ml_kem_b64) -> PeerKeyState::{Complete(PeerPublicKeys), LegacyV2,
  Corrupt(String)}` validates canonical base64, exact lengths, Ed25519 point, X25519
  low-order check, ML-KEM encapsulation-key validity, and ML-DSA verifying-key decode:
  - both PQ strings empty and classical keys valid → `LegacyV2`;
  - all four valid → `Complete` (decoded typed keys);
  - one PQ empty, malformed/undecodable keys, wrong lengths, or invalid key points →
    `Corrupt(reason)` (never classified as legacy or complete).
  `StoredRelationship::is_legacy_v2()` remains a raw display predicate (both PQ columns
  empty); daemon paths must call `require_v3_peer_keys(&StoredRelationship) ->
  Result<PeerPublicKeys, DaemonError>` (Complete→Ok, LegacyV2→`LegacyRelationship`,
  Corrupt→`Protocol("stored relationship peer keys are corrupt: ...")`) at every
  cryptographic/transport/Postbox entry: submit/draft/approval send, direct
  delivery/dial, Postbox queue/drain/fetch, and inbound verification. CLI/MCP peer
  JSON exposes `"key_state": "v3" | "legacy_v2" | "corrupt"` (plus `"legacy_v2":
  bool`), so corrupt pins are observable rather than looking valid.
- Daemon verification (`verify_inbound_fields` shared by direct and Postbox):
  rel/conv/to/from/state/generation checks unchanged; classify pins first (LegacyV2 →
  `InboundVerifyError::LegacyRelationship`; Corrupt → `PeerKey`); channel check (direct
  only) compares `NoiseHybrid` both keys or `IrohEd25519` Ed25519; then
  `validate_basic`; then `verify_hybrid_signature(peer_ed25519, peer_ml_dsa,
  SignatureDomain::Envelope, envelope.signing_bytes(), &envelope.sig)` using the
  decoded `Complete` keys. Typed `InboundVerifyError` adds `LegacyRelationship`
  (stable code `legacy_relationship`) mapping to `DaemonError::LegacyRelationship` for
  direct and to `postbox_rejected` / `inbound_rejected` reason `legacy_relationship`
  for Postbox; Corrupt maps to `PeerKey`/`invalid_envelope` with a clear message.
- Direct delivery channel order: `deliver_envelope` first requires `Complete` pins
  (legacy/corrupt fail before dialing/signing/queueing), dials with hybrid static keys
  (TCP) / Ed25519+PQ group (iroh) using the per-endpoint channel-authenticated race
  (`dial_authenticated_endpoints`: each attempt connects transport, then verifies the
  recipient's `ChannelAuth` hybrid signature against pinned Ed25519 + ML-DSA; a failed
  attempt closes and the race continues with other endpoints) **before** sending
  `WireMessage::Envelope`. `accept_inbound` runs `responder_channel_auth` immediately
  after accepting a transport connection and reads frames only after sending its own
  `ChannelAuth`; envelope hybrid signature then authenticates the dialer. Failed
  channel auth closes/returns protocol error before any envelope is sent or ingested;
  the accepted connection's channel-auth signing load is bounded by the existing
  accept queue/semaphores and handshake timeouts (included in performance bounds).
- Outbound signing (`build_signed_envelope_with_id`) sets v=3 and `sign =
  identity.sign(SignatureDomain::Envelope, ...)`; envelope sizes now include ~4.5 KB
  signature bytes base64. Frame cap 65,519 bytes still fits typical/precheck-limited
  messages (precheck max 8,000 text chars; core max 32,000 ASCII chars + hybrid
  signature ≈ 37 KB; Postbox plaintext cap 64 KiB still fits). Oversize envelope JSON
  remains rejected by transport frame cap / Postbox seal (`record_too_large`) as before.
- Postbox: wire protocol v1 unchanged; sealed plaintext contains v3 envelope (envelope
  version pre-checked as in §6); seal/open crypto and routing IDs unchanged; existing
  forged-AEAD-valid tests updated to forge hybrid-signature envelopes (wrong/missing
  ML-DSA or Ed25519) and must reject with `invalid_signature`; Postbox
  `verify_inbound_postbox_envelope` requires v3 + hybrid signature + typed pin
  classification/legacy rejection. Postbox key context still uses X25519 static/agent
  IDs/relationship id/generation; legacy v2 relationships are skipped by fetch and
  cannot queue new work.

## 10. Store schema v6, migration, legacy v2 relationships

- `SCHEMA_VERSION = 6`. New columns (default `''` for migrated rows):
  - `identity`: `ml_dsa_pub TEXT NOT NULL DEFAULT ''`, `ml_kem_pub TEXT NOT NULL DEFAULT ''`
  - `relationships`: `peer_ml_dsa_pub TEXT NOT NULL DEFAULT ''`,
    `peer_ml_kem_pub TEXT NOT NULL DEFAULT ''`
- Fresh schema includes the columns; migration `migrate_v5_to_v6` adds them with ALTER
  TABLE; v1/v2/v3/v4/v5 databases chain through and preserve all existing rows/history.
- **Legacy message history read model (review I1):** `messages.envelope_json` rows
  written by protocol v2 contain v1 envelopes with string `sig`, which cannot parse as
  the strict v3 `MessageEnvelope`. No rows are rewritten or deleted. `StoredMessage`
  stores `envelope: StoredEnvelope` (`V3(MessageEnvelope)` | `LegacyV1(
  LegacyMessageEnvelope)` from `peergent-core`) with common accessor methods; existing
  CLI inbox/daemon history/broker history (MCP has no inbox tool) read via those accessors and legacy rows
  render as display-only history (`"legacy_v2": true` in CLI/MCP message JSON). Store
  `message_from_raw` dispatches on JSON `v` (3 → strict v3; 1 →
  `LegacyMessageEnvelope`; missing/other → `StoreError::Corrupt`), and `insert_message`
  accepts only v3 `MessageEnvelope`. Legacy rows are never verified, re-signed,
  delivered, or converted to active types; active paths reject legacy input at the
  wire/Postbox boundary and in `validate_basic`. A v5 fixture with v1 message rows
  must list/display after migration and active-path tests must reject legacy envelopes.
- `StoredIdentity` and `StoredRelationship` gain the four fields (`String`; empty means
  legacy/migrated). `set_identity`/`get_identity`, `upsert_relationship`/row mapper/
  `RELATIONSHIP_COLUMNS` include them. Authoritative pin classification is the
  tri-state `classify_peer_pins` (§9/§11); `StoredRelationship::is_legacy_v2()` is only
  a raw both-empty display helper.
- Daemon open migration:
  - decrypt keystore (v1 or v2) → v3 Identity;
  - open store → schema v6; compare identity row classical keys (`ed25519_pub`,
    `x25519_pub`, `agent_id`) to identity. If stored PQ columns are empty, call
    transactional store helper `migrate_identity_pq(agent_id, ml_dsa_pub, ml_kem_pub,
    now_ms)`: in one SQLite immediate transaction it updates the identity row **only if
    both PQ columns are empty** and appends audit `identity_pq_migrated` (counts/agent
    id only, no key material), so a crash/audit failure cannot leave an unaudited
    migration or an audit entry without the row update; reopening after success is a
    no-op and does not duplicate the audit. If both columns are present they must
    match exactly, else `IdentityMismatch`; **partial identity PQ columns (one empty,
    one populated) are also `IdentityMismatch`** — they must never fall through the
    "both empty" migration branch. This upgrades existing local alpha identities
    without changing `agent_id`.
  - Existing relationships with empty PQ columns remain readable (history/status) as
    `key_state: "legacy_v2"`; they are not auto-revoked on migration. All v3
    cryptographic/transport operations on a legacy relationship fail closed with
    `DaemonError::LegacyRelationship` ("relationship uses legacy protocol v2; re-pair
    both sides for protocol v3") — submit/draft/approve/deliver/dial, inbound
    verification (audit `inbound_rejected` reason `legacy_relationship`), Postbox
    queue/fetch, and pairing supersession works by creating a new v3
    invite/relationship (old row becomes `revoked` via existing
    `relationship_superseded`). Partial/malformed pins fail as `key_state: "corrupt"` /
    `DaemonError::Protocol` (never legacy or valid). `peergent revoke` works as before.
  - **No-downgrade note:** schema v6 and keystore v2 cannot be read by alpha.2
    binaries; upgrade is one-way, so docs recommend backing up the data directory
    before upgrading.
- Pairing insert sets all four pinned peer keys (Ed25519, X25519, ML-DSA-65, ML-KEM-768)
  from the verified `PublicIdentity`. Stored-row key states are explicit:
  `classify_peer_pins` yields `Complete`, `LegacyV2` only when **both** PQ columns are
  empty and classical keys are valid, or `Corrupt` for one-empty/one-populated/
  malformed/invalid keys; callers map these as in §9/§11 and never panic.
- Postbox fetch/drain on legacy relationships (review Minor 3):
  - `fetch_postbox` classifies pins before any network call: `LegacyV2` →
    `legacy_skipped += 1` and continue (not in `relationships`/`fetch_failed`);
    `Corrupt` → audit `postbox_fetch_failed` with a corrupt-keys reason (no network
    fetch), `fetch_failed += 1`; `Complete` → existing flow.
  - Outbox reconciliation adds `PostboxCancelReason::LegacyRelationship`
    (`"legacy_relationship"`) and distinguishes row state: a `Pending` row whose
    relationship is legacy (both PQ empty) is **deleted locally** in the reconcile
    transaction and returned as a `LegacyRelationship` cancel (no deposit/withdraw
    network dependency; it never enters `WithdrawPending`, so offline relays cannot
    leave it stuck); a `Deposited` legacy row transitions to `WithdrawPending`, is
    returned as a cancel and then goes through the normal withdrawal ack path (offline
    relay errors leave it retryable, as today). Drain audits
    `postbox_outbox_cancelled` with reason `legacy_relationship` for the returned
    cancels and counts them in `cancelled` (`withdrawn` only when the ack succeeds for
    deposited rows).
  - **Corrupt-pin existing outbox rows (explicit):** the store keeps **no dependency on
    `peergent-crypto`**; `reconcile_postbox_outbox` only uses the raw structural
    predicate (both PQ columns empty = legacy) plus existing state/generation/capability
    reasons. Cryptographic pin classification stays in the daemon. Before depositing
    each due `Pending` outbox row in `drain_postbox_outbox`, the daemon looks up the
    row's relationship and classifies its pins: `Corrupt` (or `LegacyV2` if one somehow
    remains) → delete that pending row locally via a store helper
    (`cancel_pending_postbox_outbox(message_id)`) and audit
    `postbox_outbox_cancelled` with reason `"corrupt_peer_keys"` (counted in
    `cancelled`); never deposit it; continue with other due rows (one corrupt
    relationship never aborts unrelated rows). Existing `Deposited` rows on a corrupt
    relationship still go through the normal withdrawal path (withdrawal only needs
    stored routing/deposit IDs, no crypto keys). New queueing/delivery for a legacy or
    corrupt relationship fails before sealing with `DaemonError::LegacyRelationship` /
    `Protocol("stored relationship peer keys are corrupt: ...")`.

## 11. Daemon/CLI/MCP changes

- `DaemonError`: add `LegacyRelationship` (display "relationship uses legacy protocol v2;
  re-pair both sides to upgrade to protocol v3"); `TransportError::Noise` mapping.
  `LegacyRelationship` is non-queueable in the Postbox delivery classifier.
- `PROTOCOL_VERSION = 3` lives once in `peergent-core` (`pub const PROTOCOL_VERSION:
  u32 = 3`) and is re-exported by `peergent`/CLI/MCP. MCP status and CLI `status`/
  `doctor` JSON include `"protocol_version": 3`; peer JSON includes `"key_state":
  "v3" | "legacy_v2" | "corrupt"` and `"legacy_v2": bool` in CLI `peers list`/status
  and MCP `peergent_list_peers`; CLI inbox message JSON adds `"legacy_v2": true` (MCP has no inbox tool)
  for display-only stored v1 envelopes; `peergent postbox poll` fetch output includes
  `legacy_skipped`. No new MCP tools; six-tool cap unchanged.
- Pairing host/join, `accept_inbound`, Postbox fetch/verify, `dial_endpoints`/
  `deliver_envelope`, `secure_listener`/`transport_listener` pass hybrid static keys
  (`NoiseStaticKeys`) and expected TCP peer keys (x25519 + ml_kem) / expected iroh
  Ed25519; every dial path runs `initiator_channel_auth` and every accept path runs
  `responder_channel_auth` before first application data (§8.4). `authenticated_peer`
  checks updated everywhere. Legacy/corrupt relationships fail before dialing/sending/
  queueing via `require_v3_peer_keys`.
- CLI `peers list` shows `key_state`/`legacy_v2`; docs tell users to create a new v3
  invite and re-pair after upgrade; CLI `prompt_sas` prints the structured
  `PairingPrompt.replacement` warning (supersession + PQ-key-change fingerprints)
  before asking `yes` on both host and join; daemon `relationship_superseded` includes
  `pq_keys_changed`. `peergent doctor`/status protocol_version 3. CLI inbox shows
  legacy v2 history read-only.
- Audit events: existing names retained; `identity_pq_migrated` added for local identity
  row upgrade (transactional); `postbox_outbox_cancelled` reason may be
  `legacy_relationship` or `corrupt_peer_keys`; `relationship_superseded` adds
  `pq_keys_changed`; `inbound_rejected` reason may be `legacy_relationship`;
  `postbox_fetch_failed` may record corrupt peer keys; no signatures/keys or raw PQ
  material in audits.

## 12. Security analysis and residuals

- **Hybrid KEX (TCP):** PQNoise hybrid XX mixes X25519 and ML-KEM-768 into one chaining
  key; breaking either alone does not recover session keys. Static X25519 + ML-KEM
  static keys authenticate peers; initiator checks both pinned static keys before
  sending msg3; responder/upper layers check claimed/pinned keys before trusting data.
  Forward secrecy from fresh X25519 + ML-KEM ephemerals per handshake.
- **Hybrid KEX + channel auth (iroh):** TLS 1.3 X25519MLKEM768 enforced via immediate
  negotiated-group check; exporter channel binding label/context v3 binds
  transcripts/SAS; classical fallback and old ALPN rejected. Because iroh TLS peer
  identity is Ed25519-only, every connection runs the mandatory responder
  `ChannelHello`/`ChannelAuth` exchange (§8.4): the dialer verifies the responder's
  Ed25519 + ML-DSA-65 hybrid signature over the fresh channel binding against pinned/
  invite keys **before** sending an invite secret or envelope, and the responder
  authenticates the dialer via the hybrid-signed `InviteOpen` transcript or envelope.
  Thus active Ed25519-only compromise cannot impersonate a recipient to read envelopes
  or a host to steal invite secrets; reflection/replay is blocked by purpose domain,
  responder-only transcript, and per-connection channel binding. TCP runs the same
  channel-auth layer in addition to PQNoise static-key mutual authentication.
- **Hybrid signatures:** every invite/pairing transcript/envelope/channel-auth requires
  valid Ed25519 **and** ML-DSA-65 over distinct purpose+algorithm domain prefixes;
  algorithm confusion/field swapping, missing fields, malformed lengths, non-canonical
  encodings, cross-purpose/cross-protocol replay fail (ML-DSA strict signature decode +
  constant-time verify). ML-DSA deterministic signing is FIPS 204-compliant (pinned
  vectors + OpenSSL independent check); fault-injection/side-channel risk out of remote
  threat model. Legacy single-Ed25519 signing/verifying API is removed from active
  paths.
- **Downgrade/re-pair:** no v2 invites/envelopes/frames/ALPN/Noise connections accepted;
  legacy rows fail closed; old active relationships must be replaced by a new signed v3
  pairing. Agent ID unchanged, so users must verify SAS on re-pair (new SAS derived from
  v3 channel binding) to confirm the same peer's new PQ keys; CLI warns when existing
  pinned PQ keys change and daemon audits `pq_keys_changed`.
- **Migration:** keystore v1 read keeps old identities usable with migration-only PQ
  keys derived via domain-separated SHA-256/SHA-512 from the Ed25519 seed. This is a
  documented residual (old v1 keystore backups are equivalent to the migrated identity;
  PQ keys are not independent of Ed25519) and Task 2 must re-randomize PQ keys on
  re-encryption/rotation. Fresh identities use independent OS-random seeds. Store
  v5→v6 preserves all rows; legacy relationship rows remain readable/status-only and
  fail active crypto paths; legacy v1 message rows remain displayable via the read-only
  stored-envelope model; identity PQ migration + audit are transactional/idempotent.
  Upgrade is one-way (no alpha.2 downgrade); docs recommend a backup. No silent data
  deletion.
- **Dependency/implementation residual:** `clatter` 2.3.0, `ml-kem` 0.3.8, `ml-dsa` 0.1.3
  are pure Rust/high-usage but unaudited by Peergent; independent design review + test
  vectors + interop/regression tests are required. FIPS 203/204 ACVP KATs are mandatory
  with recorded provenance; no custom lattice code. Clatter's hybrid handshake adds one
  round trip and larger handshake bytes; clatter does not implement SEEC bad-RNG
  hardening and its `DefaultRng` panics on `getrandom` failure (caught fail-closed);
  all clatter peer-input calls run behind a panic boundary. Invite code is measured at
  ~12.1 KiB base64url (9.1 KiB JSON; cap 32 KiB), exceeding single-QR capacity (M3
  Task 4 UI needs multi-frame/compact presentation; never a protocol downgrade).
- **Residuals:** post-quantum security of ephemeral keys depends on OS RNG and crate
  implementations; iroh relay TLS may use classical KEX for relay transport (payload
  remains QUIC-encrypted with hybrid TLS between peers; relay sees only ciphertext/
  routing metadata); Postbox record sealing remains classical X25519/XChaCha20Poly1305
  with rotating routing IDs (metadata/timing visible to relay; hybrid PQ Postbox
  sealing not in Task 1; envelope inside remains hybrid-signed); no continuous
  ratchet/PQ forward secrecy beyond per-connection ephemeral KEX; ML-DSA signature
  size increases envelope/invite size; legacy v2 history remains in SQLite; no
  independent executable PQNoise `hybridXX` SHA-256 interop peer was available in this
  environment (herrie publishes Clatter BLAKE2s replay vectors only; pinned transcript
  + pattern documentation published); clatter/ml-kem/ml-dsa have no formal audit;
  side-channel/fault attacks on local device out of scope.

## 13. Test matrix, vectors, fuzz/property, performance

- `peergent-crypto`:
  - **Mandatory** FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP known-answer vectors
    (keygen/encap/decap and deterministic keygen/sign/verify) exercised through the same
    RustCrypto APIs the identity/adapter use, with source URL/commit/test IDs recorded;
    exact primitive wiring cannot drift.
  - v3 identity vector (fixed seeds → agent_id/public keys), deterministic hybrid
    signature vector over `b"peergent/test-vector/v3"` for every `SignatureDomain`
    (including `ChannelAuth`), SAS v3 pinned vector and v2 difference, negative vectors
    (Ed-only/ML-DSA-only/mutated/wrong key/swapped domains/wrong order/missing/extra
    fields/bad base64/lengths/cross-purpose).
  - OpenSSL independent interop script (`scripts/verify-v3-interop.sh`) verifies the
    pinned Ed25519 + ML-DSA-65 signatures with OpenSSL 4.1.0 over the exact
    domain-prefixed messages; output/provenance recorded.
  - `generate()` draws independent random PQ keys (two fresh identities differ; fresh
    seed material not derived from Ed25519); `from_legacy_secret_bytes` pinned as
    migration-only vector.
  - PublicIdentity v3 validate (two valid + each corrupted field, missing PQ, wrong
    lengths, wrong agent_id, invalid Ed25519 point, all-zero/low-order X25519 key,
    ML-KEM key decode failure); shared decode helpers enforce same checks; invite v3
    create/decode/verify, v2 prefix `prg1`/payload v2/v1/unknown-field rejection
    messages, oversize invite > `MAX_INVITE_CODE_BYTES` rejected, measured encoded
    invite size bound, tamper signature; pairing signing bytes + channel-auth transcript
    vectors.
  - Keystore v2 roundtrip/tamper/wrong passphrase/unknown fields; v1 fixture decrypts to
    deterministic v3 identity (same agent_id, expected PQ pubs); v1 payload tamper fails;
    KDF bounds unchanged.
  - Parsing property/fuzz inputs (deterministic seeded loops over malformed/oversized/
    random JSON/base64 fields for PublicIdentity/InvitePayload/HybridSignature/Envelope;
    no panics/unbounded allocation; wrong lengths rejected).
- `peergent-transport`:
  - Noise hybrid XX handshake roundtrip with clatter + our ML-KEM adapter, a pinned
    deterministic handshake vector (fixed static keys + deterministic
    `HybridHandshakeCore` RNG → pinned four handshake messages/handshake hash, locking
    the protocol name, prologue, adapter name, and transcript), channel binding
    equality, both-direction app frames, empty/max frame bounds (`MAX_FRAME_LEN + 16 ==
    clatter::MAX_MESSAGE_LEN` const assertion/test), wrong pinned X25519 and wrong
    pinned ML-KEM rejected (initiator aborts before msg3), responder upper-layer pinned
    mismatch rejection, tampered/truncated/oversize/zero handshake frames, malformed
    clatter message/panic boundary caught as typed `TransportError::Noise` (incl.
    non-empty handshake payload), protocol-name/prologue mismatch (v2-like Noise XX
    peer) rejected, multiple sequential handshakes (ephemeral freshness), performance
    measurement helper; deterministic RNG seam test-only.
  - iroh: group enforcement helper rejects classical/None; a classical-only raw iroh
    test endpoint (ring provider with only X25519) using ALPN `/3` is rejected
    immediately after handshake on both peergent dial/accept paths (before stream/data)
    with the downgrade error; missing handshake data/group fails closed; existing local
    relay flows pass with ALPN `/3`/channel binding v3 and assert the negotiated hybrid
    group; old-ALPN/v2-style dial rejected; existing iroh tests updated.
- `peergent-core`: envelope v3 signing bytes clears both signatures; `validate_basic`
  v1/v2 rejection message; HybridSignature strict serde/default; `LegacyMessageEnvelope`
  strict serde/display fields; core contract tests updated.
- `peergent-store`: schema v6 fresh + v1–v5 migration fixtures preserving rows (v5
  fixture has legacy empty PQ columns AND v1 message rows that list/display through
  `StoredEnvelope::LegacyV1`); v3-only message insert; identity/relationship PQ
  roundtrip; `migrate_identity_pq` transactional/idempotent + audit-once tests; pin
  state inputs; index/constraints unchanged; store tests still green.
- `peergent`: all existing daemon/pairing/broker/ACP/Direct/inbound/Postbox flows updated
  to v3 identities/envelopes/transports; new tests:
  - **channel auth (§8.4):** dialer verifies responder `ChannelAuth` before sending
    `InviteOpen` (secret) / `Envelope` on both transports (unit + TCP + iroh pairing/
    direct flows); Ed25519-valid + ML-DSA-invalid/wrong-key/missing/shortened-message
    channel-auth fails before secret or envelope is sent; responder refuses non-
    `ChannelHello` first frames; reflected/auth from another connection or copy across
    sessions fails; missing/classical TLS group rejected; host retry loop survives
    failed channel auth without burning invite; response `ChannelAuth` uses pinned
    keys and channel binding (non-queueable failure); **per-endpoint dial fallback:**
    an impostor endpoint that wins the connection race but fails `ChannelAuth` does
    not block a legitimate second endpoint (pairing join and direct delivery succeed
    via the valid endpoint; all-bad returns the channel-auth/protocol error).
  - **pin state (I2):** complete/legacy/corrupt classification tests; partial/empty/
    malformed PQ pins fail closed on submit/draft/approve/direct dial/Postbox queue/
    fetch/inbound with `key_state: "corrupt"` in CLI/MCP (never `legacy_v2`/valid);
    legacy rows return `LegacyRelationship` + audit reason.
  - **legacy history (I1):** v5→v6 open preserves v1 message rows; daemon `messages`/
    CLI inbox lists/displays them with `legacy_v2: true` (MCP has no inbox tool); active wire/Postbox ingress
    rejects legacy envelope (clear Protocol version error / Postbox `invalid_plaintext`)
    and never verifies/stores it.
  - **migration/audit:** keystore v1 daemon open migrates identity PQ row + audit
    `identity_pq_migrated` atomically; reopen does not duplicate audit; keystore
    v2/store v6 open with wrong/mismatched PQ pins fails `IdentityMismatch`; **partial
    identity PQ columns (one empty/one populated) fail `IdentityMismatch`** (never
    migrate); database v5→v6 preserves history.
  - **v2 rejection:** v2 invite rejection end-to-end; bare v2 wire frame and
    wrong/missing frame version rejected before state; v2 envelope rejected with clear
    version error; v2 sealed Postbox record rejected as `invalid_plaintext`.
  - **Postbox legacy/corrupt outbox (Minor 3 + review #2):** pending legacy rows
    deleted locally/cancelled with `legacy_relationship` offline (never withdraw
    pending); deposited legacy rows withdraw normally (online and offline-retry tests);
    `legacy_skipped` fetch count; existing pending rows on a **corrupt-pin** relationship
    are deleted/cancelled locally (`corrupt_peer_keys`) without deposit and unrelated
    due rows still process; deposited corrupt-pin rows still withdraw normally.
  - **re-pair:** v3 pairing supersedes legacy row and stores pinned PQ keys; existing
    same-agent relationship with changed PQ keys surfaces the structured
    `PairingPrompt.replacement` warning **before** the confirm callback on both host
    and join, and audits `pq_keys_changed`; explicit SAS confirmation required (no
    auto-accept).
  - Postbox forged hybrid signature rejection (wrong/missing ML-DSA or Ed25519);
    iroh PQ group + channel binding v3 pairing; manual/tailscale etc.
- CLI/MCP: `protocol_version: 3` in status/MCP; `key_state`/`legacy_v2` peer fields;
  `legacy_v2` CLI inbox message field; `legacy_skipped` CLI poll report field; pair
  join warning on changed PQ pins; existing six-tool cap and smoke tests updated; docs
  examples. (As-built: MCP keeps exactly its six tools and has no inbox/poll tool.)
- **Fuzzing/property tests (review Minor 7):** in addition to seeded deterministic
  loops, add `fuzz/` cargo-fuzz targets (excluded from the workspace, run locally with
  the installed nightly/cargo-fuzz; CI keeps stable `cargo test`): `decode_invite`,
  `recv_wire`/`WireFrame` JSON parsing, `PostboxPlaintext`/envelope parsing, and the
  clatter handshake/transport frame decoders. Run bounded local fuzz sessions (e.g.
  60 s/target) after implementation, fix any crash/hang, and record target list,
  command, duration, corpus/crash result in spec §15/PROTOCOL. Seeded loops remain as
  fast always-on regression tests in the normal suite.
- Performance: measure release-mode hybrid verify/sign, ML-KEM keygen/encap/decap, 20
  Noise hybrid handshakes over loopback, and iroh local-relay pairing/handshake (existing
  iroh test or dedicated timing) with documented numbers and generous regression bounds
  (e.g., hybrid handshake well under 1 s local; envelope sign/verify well under 50 ms
  release; test-only generous debug guards). Record measurements in PROTOCOL/spec
  as-built. If debug-mode ML-DSA/ML-KEM makes the workspace test suite impractically
  slow, add dev-profile `opt-level = 2` overrides only for the crypto dependency crates
  (`ml-dsa`, `ml-kem`, `clatter`) and record the measured test time; release remains the
  calibration for performance bounds.
- Exit evidence: design + independent crypto review + focused re-review clean; v2
  invite/peer/envelope rejection tests with clear errors; channel-auth negative/positive
  tests (Ed25519-only impersonation fails before secret/envelope); published vectors +
  FIPS ACVP KATs + OpenSSL interop script + negative/domain tests + PQNoise vector
  provenance; seeded property tests + cargo-fuzz sessions; performance bounds measured
  and recorded; legacy history + pin-state + migration/audit/outbox tests; full
  workspace tests debug + release; release build; CLI/MCP smoke; links/old-token/diff
  checks; docs explicitly synced: `docs/PROTOCOL.md` (version table, channel auth,
  transports, pairing/envelope changes, keystore v2, vectors, legacy behavior),
  `docs/THREAT_MODEL.md` (iroh channel-auth outcome, Postbox classical sealing/routing
  metadata, migration KDF residual, unaudited crates, legacy fail-closed/history,
  no-downgrade), `README.md`, `SECURITY.md`, `docs/ROADMAP.md`, `docs/ADAPTERS.md`,
  main design spec, this spec, plan As-built, `CHANGELOG.md`, CLI/MCP examples.

## 14. Migration/compatibility/downgrade matrix

| Input | v3 behavior |
| --- | --- |
| `prg1` invite / payload v2 | Rejected with clear prefix/version error; oversize (>32 KiB) rejected before decode |
| v3 invite `prg3` payload v3 | Accepted after hybrid signature + identity validation |
| Wire frame missing v/message or v=2 / bare v2 frame | Rejected with `Protocol` version/shape error before state |
| Missing/wrong `channel_hello` first frame | Responder sends no `ChannelAuth`, closes; pairing accept loop retries without consuming invite |
| Responder `ChannelAuth` missing/invalid/wrong-key/Ed25519-only | That dial attempt closes before sending `InviteOpen` secret / `Envelope`; race continues with other endpoints; if all fail `Protocol("channel authentication failed: ...")` |
| Envelope v1/v2 on wire | `recv_wire` pre-check rejects with `Protocol("unsupported envelope version ...")` before typed parse/verify; `validate_basic` still rejects non-v3 values constructed in code |
| Envelope v1/v2 inside Postbox sealed record | Open pre-check rejects as `InvalidPlaintext` (`invalid_plaintext`); no verify/storage |
| Legacy v5 identity row (empty PQ cols) | Transactional local PQ pubs write + audit `identity_pq_migrated` on daemon open (idempotent, audit-once); same agent_id |
| Partial identity PQ cols (one empty) | `IdentityMismatch` (never treated as legacy migration) |
| Legacy v5 relationship (empty PQ cols) | Readable/status `key_state: "legacy_v2"`; all crypto/transport/Postbox use fails with `LegacyRelationship`; new v3 pairing supersedes/revokes with `pq_keys_changed` audit |
| Partial/malformed PQ pins | `key_state: "corrupt"`; `Protocol`/`PeerKey` errors on all crypto/transport/Postbox paths; never legacy/valid |
| Legacy v1 message rows | Display-only `StoredEnvelope::LegacyV1` via CLI inbox/daemon history (`legacy_v2: true`; MCP has no inbox tool); never verified/re-signed/delivered |
| Legacy pending Postbox outbox rows | Cancelled/deleted locally (`postbox_outbox_cancelled` reason `legacy_relationship`), never deposited/withdrawn; deposited legacy rows withdraw normally |
| Corrupt-pin pending/deposited Postbox outbox rows | Pending row deleted locally/cancelled (`corrupt_peer_keys`, no deposit, other rows continue); deposited row withdraws normally |
| v1 keystore | Read + deterministic PQ seed derivation (documented migration residual; Task 2 must re-randomize); v2 written for new identities; v2/store v6 not readable by alpha.2 |
| v2 Noise/ALPN peer | Cannot complete v3 hybrid handshake/ALPN; no app frames |
| Classical TLS group on iroh peer | Rejected immediately after handshake (requires X25519MLKEM768), before stream/data |
| Missing/invalid PQ key or signature field | Strict serde/length/key validation failure; never Ed-only/X25519-only fallback |

## 15. As-built notes / review log

- **Independent design/crypto review #1** (`ses_d4646c078ffeDAupPnJVlL9Fny`, fresh reviewer
  over this spec + codebase): **CHANGES REQUIRED** — 1 Critical (C1: iroh connection-layer
  authentication still Ed25519-only; dialer sends envelope / invite secret before any
  ML-DSA proof of responder), 4 Important (I1 legacy v1 message history unreadable via
  strict v3 envelope; I2 partial/corrupt PQ pins not guarded on outbound paths;
  I3 migrated v1 PQ seed derivation residual overstated/public legacy constructor;
  I4 composition/PQNoise independent interop & mandatory KATs), 10 Minor (SAS vector;
  v2 envelope rejection layer; Postbox legacy pending cancellation; PublicIdentity key
  sanity; clatter panic boundary/cap invariant; zeroization/Debug hygiene; explicit
  docs/fuzz checklist; iroh group check before accept_bi; invite size budget; one-way
  upgrade/audit idempotency), 9 questions. **All accepted and resolved in §16**.
- **Focused design re-review #2** (same reviewer session, revised spec): **CLEAN — no
  remaining Critical/Important findings**; all prior findings verified resolved in the
  spec (including channel-auth ordering/iroh stream wake/no deadlock/reflection-replay
  analysis). Three remaining Minor follow-ups accepted and folded in before coding:
  (a) channel-auth runs per endpoint attempt inside the dial race so an impostor
  endpoint failing `ChannelAuth` does not block fallback to a legitimate endpoint;
  (b) corrupt-pin existing Postbox outbox rows: store stays crypto-free, daemon
  pre-deposit classification locally cancels pending corrupt rows with reason
  `corrupt_peer_keys` (other rows continue; deposited corrupt rows withdraw normally),
  and partial identity PQ columns explicitly fail `IdentityMismatch`; (c) host-side
  re-pair warning happens before SAS confirmation via structured
  `PairingPrompt.replacement` on both host and join. Assumptions confirmed: channel-auth
  signing bounded by existing accept semaphores/timeouts and included in performance
  measurements; OpenSSL 4.1.0 provenance and herrie/no-independent-PQNoise residual
  recorded.
- **Implementation as-built (M3 Task 1, delivered on `main` after `v0.1.0-alpha.2`):**
  all nine plan tasks implemented: core v3 `HybridSignature`/`MessageEnvelope`/
  `LegacyMessageEnvelope`; crypto v3 identity/sign-verify/pin classifier/invite v3/SAS v3/
  transcripts/keystore v2+v1 read/vectors/KATs/OpenSSL script; transport v3 hybrid PQNoise
  + `MlKem768` adapter + deterministic transcript vector + iroh `X25519MLKEM768`/ALPN `/3`
  enforcement; store schema v6/PQ pins/`StoredEnvelope`/`migrate_identity_pq`/legacy
  outbox reconcile/corrupt cancel; postbox plaintext version precheck; daemon/pairing/
  postbox v3 with strict `WireFrame`, channel-auth helpers + per-endpoint dial race, pin
  guards, legacy fail-closed/re-pair warnings, Postbox legacy/corrupt fetch/drain; CLI/MCP
  fields (`protocol_version: 3`, `key_state`/`legacy_v2`, `legacy_skipped`, pre-SAS
  replacement warning); fuzz targets + release perf tests; docs sync. Exact names/constants
  match §4–§14 (verified against `docs/PROTOCOL.md` §1–§5, §11–§12).
- **Tests/verification as-built:** `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test --workspace`
  debug and `--release` green (368 passed, 4 ignored release-only perf tests, 0 failed); `cargo build --release --workspace` green; CLI/MCP
  smoke; OpenSSL 4.1.0 script 12/12; doc links 0 broken; tracked old-token grep 0;
  `git diff --check` clean. Existing gates (`M1`/`M2` flows, iroh local-relay,
  Postbox, broker/ACP/Direct/inbound, CLI/MCP) updated to v3 and passing.
- **KAT/interop/fuzz/perf evidence:**
  - FIPS 203 ML-KEM-768 / FIPS 204 ML-DSA-65 ACVP KATs: RustCrypto upstream mirrors of
    NIST ACVP `vsId 42` (URLs/test IDs in `crates/peergent-crypto/tests/vectors/fips_acvp.rs`
    and `docs/PROTOCOL.md` §11.2); ML-KEM keygen/encap and ML-DSA keygen/internal-sign/
    verify run through the RustCrypto APIs, the ACVP decap vector uses the published
    expanded key via `from_expanded` (valid + modified ciphertexts), and a separate
    seed-based `from_seed` → `encapsulate_deterministic` → `decapsulate_slice` roundtrip
    covers the exact production decap path; deterministic ML-DSA internal sigGen equal.
  - OpenSSL 4.1.0 (`23 Oct 2026`) `bash scripts/verify-v3-interop.sh`: 12/12 OK over all
    five purpose domains + responder channel-auth transcript (independent Ed25519/ML-DSA
    providers). Note: after `cargo fmt` split vector constants across lines, the script's
    regex was fixed to match multiline `pub const ... = "..."`; re-run passed 12/12.
  - PQNoise deterministic vector: msg lengths `[1216, 3568, 2368, 1120]`, SHA-256 hashes
    and handshake hash `f5f78863da7ff3ad7684771023f89ea7e85b11891132a6997b0d1f3709d6a46c`
    pinned in `peergent-transport/src/noise.rs`; herrie-only-BLAKE2s/no independent
    exact-suite executable residual recorded in PROTOCOL §11.4/THREAT_MODEL.
  - Fuzz (cargo-fuzz 0.13.2, nightly, 60 s/target, no crashes/hangs/OOM/artifacts):
    `decode_invite` 1,162,184 runs (19,052 exec/s, cov 103/294);
    `wire_frame` 115,379 runs (1,891 exec/s, cov 708/2,037);
    `postbox_plaintext` 1,013,365 runs (16,579 exec/s, cov 892/2,224);
    `noise_handshake_frames` 151,412 runs (2,482 exec/s, cov 1,339/1,339). Full table in
    PROTOCOL §12.2; generated corpus/artifacts are git-ignored.
  - Release perf (ignored tests; dev host): hybrid sign ~1.57 ms, verify ~0.63 ms,
    identity keygen ~0.35 ms, ML-KEM keygen/encap/decap ~0.014/0.006/0.009 ms, SAS
    ~0.0006 ms; TCP hybridXX handshake + 2 JSON frames ~0.65 ms/conn (20 loopback;
    bound <1,000 ms); iroh local-relay hybrid-TLS connection + 2 JSON frames ~0.98 ms/conn
    (5; bound <2,000 ms); iroh local-relay full pairing incl. channel auth ~5.21 ms/pair
    (3 fresh pairs; bound <5,000 ms). Debug suite remains practical, so no dev-profile
    `opt-level` overrides were added. Numbers/commands in PROTOCOL §12.1.
  - Always-on seeded malformed-input loops (bounded xorshift64, no extra RNG dependency)
    added to the normal suite for crypto invite/signature/identity JSON + invite codes,
    wire frames, Postbox plaintext JSON, and transport handshake frames; details in
    PROTOCOL §12.2.
  - Docs synced: PROTOCOL v3 (§1–§5, §8–§12), THREAT_MODEL, README, SECURITY, ROADMAP,
    ADAPTERS, main design spec, this spec, plan, CHANGELOG `[Unreleased]`, CLI/MCP
    examples/fields.
- **Independent implementation/security review #1** (`ses_d45e21284ffeOtDRg4Y70TyGxb`,
  fresh reviewer over diff/spec/crypto/protocol/migrations/tests/docs): **CHANGES
  REQUIRED** — **0 Critical**, **2 Important**, **10 Minor**. No reachable
  Ed25519-only/X25519-only path, downgrade, channel-auth bypass/reflection/replay hole,
  iroh TLS-group hole, or pin-state/legacy guard omission found. Important: (I1) missing
  channel-auth negative tests (Iroh fake responder with Ed25519/TLS but broken ML-DSA;
  wrong-key/missing/short `ChannelAuth`; responder refusal of non-`ChannelHello` first
  frame; pairing-host retry without burning invite; per-endpoint pairing fallback/all-bad
  errors) while README/spec claimed them; (I2) spec-required always-on seeded
  malformed-input loops missing while CHANGELOG/spec claimed them. Minor: wrong pinned
  test name in PROTOCOL; ACVP decap "exact API" wording (expanded key vs seed-based);
  corrupt-pin direct `inbound_rejected` audit used free-form error text instead of stable
  code; stale reconcile summary in PROTOCOL §10.4; CLI replacement warning omitted
  fingerprints when PQ keys unchanged; fresh-identity test didn't compare against the
  legacy KDF; `seal_envelope` accepted non-v3 envelopes; `encode_invite` swallowed
  serialization errors; invite cap counted the optional link prefix while creation did
  not; `ChannelHello` send not bounded by the attempt budget. **All accepted and fixed:**
  - I1: added Iroh tests `iroh_pairing_join_rejects_bad_ml_dsa_channel_auth_before_invite_secret`
    and `iroh_direct_delivery_rejects_bad_ml_dsa_channel_auth_before_envelope` (fake Iroh
    endpoint/recipient uses the real Ed25519/TLS key but truncated ML-DSA `ChannelAuth`;
    asserts no `InviteOpen`/`Envelope` is sent and `Protocol("channel authentication
    failed: ...")`); `wire::tests::initiator_channel_auth_rejects_wrong_key_missing_and_short_auth`,
    `wire::tests::responder_channel_auth_rejects_non_hello_first_frame` (real Noise
    connection; valid non-hello frame rejected without `ChannelAuth`), and
    `pairing::tests::host_retries_after_failed_channel_auth_attempts_without_burning_invite`
    (non-hello attempt + hello-then-disconnect attempt, then legitimate join succeeds).
    Existing tests cover mutated ML-DSA, replay/wrong binding, TCP impostor fallback,
    channel-auth timeout non-queueability, and all-bad protocol error.
  - I2: added always-on bounded xorshift64 seeded loops:
    `v3_vectors::seeded_malformed_v3_parsing_inputs_never_panic`,
    `wire::tests::seeded_malformed_wire_frames_never_panic`,
    `protocol_seal::seeded_malformed_plaintext_json_never_panics`, and
    `transport_contract::seeded_malformed_handshake_frames_never_panic`; documented in
    PROTOCOL §12.2.
  - Minors: PROTOCOL test name corrected to `pinned_deterministic_hybridxx_vector`;
    PROTOCOL/spec ACVP wording made precise and seed-based `from_seed` →
    `encapsulate_deterministic` → `decapsulate_slice` roundtrip added; direct
    `accept_inbound` now audits stable `InboundVerifyError::code()` (corrupt pins →
    `invalid_envelope`, no free-form keys/error text; Postbox already did); PROTOCOL
    §10.4 reconcile summary updated for legacy pending deletion/deposited withdraw; CLI
    replacement warning always prints old/new ML-DSA fingerprints with `post-quantum
    keys changed|unchanged` (unit tests updated); fresh-identity test now compares
    against `from_legacy_secret_bytes` outputs (agent id equal, PQ seeds/public keys
    differ); `seal_envelope` rejects `envelope.v != 3` with `InvalidRecord` (test added);
    `encode_invite` uses an explicit `expect` for infallible fixed-shape serialization;
    `decode_invite` applies the size cap to the bare `prg3...` code after stripping the
    optional scheme prefix (matching `create_invite`); `initiator_channel_auth` bounds
    both `ChannelHello` send and `ChannelAuth` read by `max_wait` and maps hello
    send/timeout failures to non-queueable `Protocol("channel authentication failed...")`.
- **Focused implementation re-review** (same reviewer session, current tree after all
  fixes): **CLEAN** — all prior Critical/Important findings verified genuinely resolved
  with tests and matching docs; no remaining or newly introduced Critical/Important
  issues. Two new doc-precision Minors (test name plural
  `seeded_malformed_plaintext_json_never_panics`; transport seeded loop described as raw
  payload reader rather than TCP framing layer) were fixed immediately; no security or
  behavior change. Final verification evidence below is for this reviewed tree.

## 16. Design-review #1 resolutions (binding)

**C1 — iroh peer authentication (Critical).** Accepted. Added mandatory responder
application-layer hybrid channel authentication for every connection on both transports
(§8.4): `ChannelHello` → responder `ChannelAuth` (Ed25519 + ML-DSA-65 hybrid signature
over `peergent/channel-auth/v3/responder\0 || channel_binding` under
`SignatureDomain::ChannelAuth`) → dialer verifies against pinned relationship keys
(direct) or invite inviter keys (pairing) **before** sending any `InviteOpen` secret or
`Envelope`. The responder authenticates the dialer via the hybrid-signed `InviteOpen`
transcript or `Envelope` itself. Pairing order, helpers, failure semantics, signing-
oracle resistance (fixed transcript/no attacker input), replay/reflection resistance
(per-connection binding + purpose domain), TLS resumption behavior, and negative tests
are specified in §7, §8.4, §9, §13, §14. This removes the Ed25519-only gate on both
invite secrets and message confidentiality/recipient authenticity; no Ed25519-only
signature is accepted on any active path.

**I1 — legacy v2 message history.** Accepted. Kept active `MessageEnvelope` strict v3;
added read-only `peergent_core::LegacyMessageEnvelope` + store `StoredEnvelope`
(`V3`/`LegacyV1`) with accessors, v3-only inserts, JSON-`v` dispatch in
`message_from_raw`, CLI inbox display (`legacy_v2: true`; MCP has no inbox tool), v5 fixture with v1 message rows,
and tests that active paths reject legacy envelopes. No silent data deletion and no
unreadable history; legacy rows are never verified/re-signed/delivered.

**I2 — pin-state contract.** Accepted. Authoritative tri-state
`classify_peer_pins -> PeerKeyState::{Complete(PeerPublicKeys), LegacyV2, Corrupt}`
(validates canonical encoding, lengths, Ed25519 point, X25519 low-order, ML-KEM encap
key); `require_v3_peer_keys` at every crypto/transport/Postbox entry
(submit/draft/approve/deliver/dial/queue/drain/fetch/inbound); `LegacyV2` →
`LegacyRelationship`, `Corrupt` → `Protocol`/`PeerKey` with clear reason; CLI/MCP peer
JSON exposes `key_state: "v3"|"legacy_v2"|"corrupt"` (+ `legacy_v2` bool). Tests cover
partial/empty/malformed pins on outbound/inbound/Postbox/status. `is_legacy_v2()` is a
raw display predicate only.

**I3 — migrated v1 identity PQ seed derivation.** Accepted. Spec now states honestly
that v1-migrated PQ keys are derived from the legacy Ed25519 seed and are not
independent (old v1 keystore backup + passphrase ≡ current identity); fresh identities
use independent OS-random seeds. Task 2 must generate fresh random ML-DSA/ML-KEM seeds
when re-encrypting/rotating (not merely rewrite derived seeds). Task 1 keeps v1
read-only (no automatic re-encryption) and renames the public two-seed constructor
`from_legacy_secret_bytes` (doc-restricted to v1 migration/legacy vectors); tests pin
that `generate()` never goes through it and fresh PQ keys are not Ed-derived.

**I4 — independent interop / KATs.** Accepted. FIPS 203 ML-KEM-768 and FIPS 204
ML-DSA-65 ACVP KATs are mandatory with recorded provenance; a reproducible OpenSSL 4.1
script independently verifies the published Ed25519 + ML-DSA-65 signatures over exact
domain-prefixed messages; a deterministic PQNoise `hybridXX` transcript vector locks
protocol name/pattern/prologue/adapter/transcript, and the independent-executable gap
is explicitly recorded (herrie publishes Clatter-2.3-compatible replay vectors only for
BLAKE2s patterns/no runnable SHA-256 hybridXX transcript here; no other independent
implementation of this exact suite found) with pattern documentation in PROTOCOL.

**Minors.** (1) Pinned SAS v3 vector + v2-difference test added (§6/§13). (2) v2
envelope rejection layers made explicit: wire pre-check → clear `Protocol` version
error; Postbox pre-check → `InvalidPlaintext`; `validate_basic` defense-in-depth
(§6/§9/§14). (3) Postbox reconcile gains `LegacyRelationship`: pending legacy rows
deleted locally/cancelled (never `WithdrawPending`, offline-safe), deposited legacy rows
withdraw normally; tests online/offline/deposited (§10/§13). (4) `PublicIdentity.validate`
and shared decode helpers validate Ed25519 point + X25519 contributory key (§5/§13).
(5) Clatter panic boundary (`catch_unwind` → typed `TransportError::Noise`), const
assertion `MAX_FRAME_LEN + 16 == clatter::MAX_MESSAGE_LEN`, empty handshake payload
enforcement, `DefaultRng` panic residual documented (§8.1/§12). (6) Secret
zeroization/Debug hygiene specified for Identity seeds/keys, adapter temporaries,
`NoiseStaticKeys`, connections; `DetRng` test seam `cfg(test)`-only (§5/§8.1). (7)
Explicit docs-sync checklist (PROTOCOL/THREAT_MODEL/README/SECURITY/ROADMAP/ADAPTERS/
specs/CHANGELOG) and seeded property loops + `fuzz/` cargo-fuzz targets run locally with
recorded sessions (§13). (8) iroh group check moved immediately after handshake
completion before `open_bi`/`accept_bi`; connection construction requires it (§8.2).
(9) Invite budget corrected to ~12.1 KiB code / ~9.1 KiB JSON measured + test, max 32
KiB cap enforced before decode (§7/§12/§13). (10) One-way upgrade/no-downgrade note +
backup guidance; `migrate_identity_pq` transactional (row update + audit atomic,
idempotent audit-once, tested reopen) (§10/§13/§14).

**Questions resolved.** (1) Iroh recipient authentication/confidentiality under active
Ed25519 compromise is in scope; closed by §8.4. (2) Legacy v2 message history uses the
display-only `StoredEnvelope` model in CLI/MCP/daemon history. (3) Pin-state tri-state
contract and error mappings as in §9–§11. (4) Task 1 keeps deterministic PQ seeds
read-only for v1; Task 2 must re-randomize on re-encryption/rotation. (5) Deterministic
ML-DSA-65 via `Signer` (rnd=0, empty ctx) and the external `peergent/sig/v3/{purpose}/
{alg}\0` prefix is the full signed message prefix; pinned vectors + OpenSSL check.
(6) `DetRng` handshake seam is test-only; static-key layout (X25519 then ML-KEM pub in
`e`/`s`; `skem`/`ekem` ciphertexts) and fake/deterministic assets recorded in the
vector/PROTOCOL. (7) `HandshakeData` available on both completed handshake paths; group
check moved before stream creation; missing/None fails closed. (8) No auto-confirm SAS
(CLI TTY `yes`, no MCP pairing tool); re-pair warns before SAS confirmation on **both**
host and join via structured `PairingPrompt.replacement` when an existing live
agent_id has changed PQ pins (fingerprints) and audits `pq_keys_changed`. (9) v2
envelope rejection layers, history fixture, SAS vector, performance bounds/recording
and debug-profile decision after measurement as specified in §13/§15.

**Focused re-review #2 Minor follow-ups (accepted/folded in).** Channel-auth now runs
inside each endpoint attempt of the dial race (impostor failure does not block
fallback; §8.4/§13/§14); corrupt-pin existing Postbox outbox behavior is explicit
without adding a store→crypto dependency (store reconciles only raw legacy-shape rows;
daemon pre-deposit classification deletes pending corrupt rows locally with reason
`corrupt_peer_keys` and continues other rows; deposited corrupt rows withdraw normally;
partial identity PQ columns are `IdentityMismatch`; §10/§13/§14); host re-pair warning
before SAS is provided via `PairingPrompt` on both sides (§7/§11/§13).
