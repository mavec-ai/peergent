# Peergent M2 Task 1 — iroh transport backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an iroh 1.7 QUIC transport backend (relay fallback, hole punching, multi-endpoint invites) alongside the existing Noise_XX/TCP transport, with transport-agnostic daemon pairing, delivery and inbound verification.

**Architecture:** `peergent-core` owns pure `EndpointDescriptor` types and address validation. `peergent-transport` exposes unified `Connection`/`TransportListener` over `NoiseListener` and `IrohTransport` (iroh 1.7, Ed25519 endpoint identity from the existing Peergent identity, TLS-exporter channel binding). `peergent-store` migrates schema v2 -> v3 to store `peer_endpoints`. `peergent` races endpoint dials, lazily binds one iroh endpoint per daemon, and keeps M1 TCP APIs and flows intact. CLI enables iroh by default with a global `--no-iroh` opt-out.

**Tech Stack:** Rust 1.96 (edition 2024), tokio, iroh 1.7.0, snow 0.9 (Noise TCP), rusqlite, serde.

**Spec:** `docs/superpowers/specs/2026-12-27-peergent-m2-iroh-design.md`

## Global Constraints

- License Apache-2.0; `#![forbid(unsafe_code)]` in every crate; workspace clippy lints (`clippy::all` warn) and CI runs `-D warnings`.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (debug and release) must be clean at every commit.
- M1 TCP behaviour and tests remain green; no M2 tasks beyond Task 1 (no broker wiring, ACP, Direct mode, classifier, Postbox, MCP tool changes).
- iroh dependency fixed to `iroh = "1.7.0"` (default features); test-only feature `test-utils` only in dev-dependencies.
- Frame plaintext cap stays `MAX_FRAME_LEN = 65_519` on both transports.
- Invite payload version bumps to `v = 2`; v1 invites are rejected with a clear unsupported-version error.
- Wildcard listen addresses still require an explicit reachable `--advertise`; wildcard advertised addresses are rejected (including IPv4-mapped IPv6).
- No unauthenticated peer may trigger a pairing/delivery; iroh `NodeId`/`EndpointId` must equal `identity.ed25519_pub`.
- Keep docs/PROTOCOL.md, THREAT_MODEL.md, ROADMAP.md, README.md, CHANGELOG.md and the main spec in sync with as-built behavior.

## Review Focus

- iroh endpoint identity mismatch: an invite descriptor or invitee identity naming an `endpoint_id` other than `identity.ed25519_pub` must be rejected before any pairing state is consumed.
- QUIC reply loss on immediate drop: server replies (ack, pairing confirm/reject) must survive `IrohConnection` drop; client that reads the final reply calls `close()`; lingering connection is bounded.
- Race/cancel safety when both TCP and iroh listeners are active: a garbage TCP handshake must not cancel an in-progress iroh accept, and losing dial attempts must never send `invite_open` or burn the invite.
- Relay privacy: bytes observed on the relay path must not contain plaintext envelope content (TLS/QUIC + Ed25519 envelopes; verified with a recording TCP proxy in integration test).
- Backward compatibility: v1/v2 SQLite stores migrate to v3 with legacy `listen_addr` becoming a `tcp` endpoint; existing TCP-only CLI/library flows keep working and `--no-iroh` avoids all iroh traffic.

---

### Task 1: Core endpoint descriptors and address helpers

**Files:**
- Create: `crates/peergent-core/src/endpoint.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Modify: `crates/peergent/src/util.rs`
- Test: `crates/peergent-core/tests/core_contract.rs` (add endpoint tests), existing `crates/peergent/tests/m1_flow.rs` wildcard test stays green.

**Interfaces:**
- Produces:
  - `EndpointDescriptor` enum (`Tcp { addr: String }`, `Iroh { endpoint_id: String, relay_url: Option<String>, direct_addrs: Vec<String> }`) with serde tag `transport` snake_case, `deny_unknown_fields`, `PartialEq, Eq, PartialOrd, Ord, Clone, Debug`.
  - `impl EndpointDescriptor { pub fn tcp(addr: impl Into<String>) -> Self; pub fn iroh(endpoint_id: impl Into<String>, relay_url: Option<String>, direct_addrs: Vec<String>) -> Self; pub fn validate_basic(&self) -> Result<(), String>; pub fn is_tcp(&self) -> bool; pub fn is_iroh(&self) -> bool; }`
  - `pub fn validate_endpoint_set(endpoints: &[EndpointDescriptor]) -> Result<(), String>` (non-empty, max 8, at most one per transport, basic validation; no wildcard TCP via `is_wildcard_addr`).
  - `pub fn is_wildcard_addr(addr: &str) -> bool`, `pub fn validate_reachable_addr(addr: &str) -> Result<String, String>`, `pub fn resolve_advertised_addr(bound: &SocketAddr, advertise: Option<&str>) -> Result<String, String>` in core (same logic currently in `peergent/src/util.rs`; `peergent` wraps errors into `DaemonError::InvalidRequest`).
- Consumes: nothing new.

- [ ] **Step 1: Write failing core tests** in `crates/peergent-core/tests/core_contract.rs`:
  - JSON shape: `EndpointDescriptor::Tcp { addr: "127.0.0.1:7777" }` serializes to `{"transport":"tcp","addr":"127.0.0.1:7777"}`; iroh variant roundtrips with optional relay/direct fields and rejects unknown fields.
  - `validate_endpoint_set` accepts `[Tcp, Iroh]`, rejects empty, duplicate Tcp, duplicate Iroh, wildcard Tcp (`0.0.0.0:1`, `[::]:1`, `[::ffff:0.0.0.0]:1`), empty iroh endpoint id, whitespace/control addresses, relay URL not starting `http://`/`https://`.
  - `validate_reachable_addr` accepts trimmed `127.0.0.1:7777`, `relay.example.com:443`, `[::1]:443`; rejects missing port, port 0, port >65535, unbracketed IPv6, whitespace, wildcard; `is_wildcard_addr("0.0.0.0.example.com:80") == false`.
- [ ] **Step 2: Run `cargo test -p peergent-core endpoint`** and observe compile failure (`unresolved import peergent_core::EndpointDescriptor`).
- [ ] **Step 3: Implement `crates/peergent-core/src/endpoint.rs`**, export from `lib.rs`; move the three address helpers from `crates/peergent/src/util.rs` and re-export/wrap them in `peergent::util` (`pub use peergent_core::{is_wildcard_addr, resolve_advertised_addr, validate_reachable_addr}` is not possible for error type difference; keep wrapper fns mapping `Result<String, String>` to `DaemonError::InvalidRequest`).
- [ ] **Step 4: Run `cargo test -p peergent-core` and `cargo test -p peergent --test m1_flow wildcard`; expect pass.**
- [ ] **Step 5: Commit** `git add crates/peergent-core crates/peergent/src/util.rs && git commit -m "feat(core): endpoint descriptors and shared address validation"`.

---

### Task 2: Crypto identity/invite v2 with endpoint descriptors

**Files:**
- Modify: `crates/peergent-crypto/Cargo.toml` (add `peergent-core.workspace = true`)
- Modify: `crates/peergent-crypto/src/identity.rs`, `src/invite.rs`, `src/lib.rs`
- Test: `crates/peergent-crypto/tests/crypto_contract.rs`
- Modify callers: `crates/peergent/src/daemon.rs` (`public_identity`), `crates/peergent/src/pairing.rs` (constructors; wire changes land in Task 6), `crates/peergent-crypto` tests.

**Interfaces:**
- Produces:
  - `PublicIdentity { agent_id, display_name, ed25519_pub, x25519_pub, #[serde(default)] endpoints: Vec<EndpointDescriptor> }`.
  - `Identity::public_identity(&self, display_name: impl Into<String>, endpoints: Vec<EndpointDescriptor>) -> PublicIdentity`.
  - `INVITE_VERSION = 2`; `InvitePayload { v, rel_id, inviter, endpoints: Vec<EndpointDescriptor>, expires_at_ms, nonce, space_only, sig }`.
  - `create_invite(identity: &Identity, display_name: &str, endpoints: &[EndpointDescriptor], rel_id: &str, ttl_ms: u64, now_ms: u64, space_only: bool) -> Result<(String, String), CryptoError>`.
  - `InvitePayload::verify()`: v == 2, rel_id non-empty, `validate_endpoint_set(&self.endpoints)`, `inviter.validate()`, `inviter.endpoints == self.endpoints`, each Iroh descriptor `endpoint_id == inviter.ed25519_pub` (exact string equality; ed25519_pub is canonical base64url), signature valid.
- Consumes: `EndpointDescriptor`, `validate_endpoint_set` from Task 1.

- [ ] **Step 1: Update/extend tests first** in `crypto_contract.rs`:
  - invite roundtrip with endpoints `[Tcp("127.0.0.1:7777"), Iroh { endpoint_id: alice.ed25519_pub, relay_url: Some("https://relay.example.com".into()), direct_addrs: vec![] }]`; payload `v == 2`, `endpoints == inviter.endpoints`.
  - tamper test mutates `endpoints[0].addr` and a descriptor `endpoint_id` -> rejected; a signed payload with mismatched iroh endpoint_id (build via helper or serde edit + re-sign) rejected.
  - v1 payload (`v: 1`, `listen_addr`) rejected with `InvalidInvite` containing "unsupported invite version".
  - serialization shape keys: `v, rel_id, inviter, endpoints, expires_at_ms, nonce, space_only, sig`; `v == 2`.
- [ ] **Step 2: Run `cargo test -p peergent-crypto`** -> RED compile errors.
- [ ] **Step 3: Implement** identity/invite changes; update existing tests and M1 unit construction sites to pass `endpoints` (`Daemon::public_identity` may keep an empty-endpoints convenience or take endpoints; pairing passes actual endpoints in Task 6).
- [ ] **Step 4: Run `cargo test -p peergent-crypto`; expect 10+ tests pass.**
- [ ] **Step 5: Commit** `git add crates/peergent-crypto crates/peergent/src && git commit -m "feat(crypto): multi-endpoint invite payload v2 bound to Ed25519 identity"`.

---

### Task 3: Store schema v3 — `peer_endpoints` and migrations

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Test: `crates/peergent-store/tests/store_contract.rs`

**Interfaces:**
- Produces:
  - `SCHEMA_VERSION = 3`; relationships table column `peer_endpoints_json TEXT NOT NULL DEFAULT '[]'` (legacy `peer_listen_addr` removed from fresh schema).
  - `StoredRelationship { relationship, peer_ed25519_pub, peer_x25519_pub, peer_endpoints: Vec<EndpointDescriptor> }`; helper `StoredRelationship::primary_tcp_addr(&self) -> Option<&str>`.
  - `Store::open` migrates v1/v2 atomically (BEGIN IMMEDIATE): claim columns, dedupe live links + unique index, endpoint column + backfill `Tcp { addr }` from legacy non-empty `peer_listen_addr`; `user_version = 3`.
  - `upsert_relationship_conn` writes `peer_endpoints_json`; `map_relationship_row` parses it (corrupt JSON -> `StoreError::Corrupt`).
- Consumes: `EndpointDescriptor` from Task 1.

- [ ] **Step 1: Update tests**: helper `stored_relationship` uses `peer_endpoints: vec![EndpointDescriptor::tcp("127.0.0.1:7000")]`; roundtrip/replace asserts endpoints change; v1 migration test asserts backfilled `[Tcp]` and preserves all prior assertions; add `v2_database_migrates_to_v3_with_endpoint_backfill` creating a v2 schema (identity, relationships with `peer_listen_addr` + claim columns + unique index, approvals with `claim_id`, audit_log, `PRAGMA user_version = 2`), opening with `Store::open`, asserting endpoints backfilled and second open idempotent.
- [ ] **Step 2: Run `cargo test -p peergent-store`** -> RED compile/test failure.
- [ ] **Step 3: Implement schema/migration/mapping** with transactional migration; ensure `upsert_relationship_superseding` and `revoke_relationships_for_peer` unchanged in semantics.
- [ ] **Step 4: Run `cargo test -p peergent-store`; expect all store tests pass.**
- [ ] **Step 5: Commit** `git add crates/peergent-store && git commit -m "feat(store): schema v3 stores multi-transport peer endpoints"`.

---

### Task 4: Transport crate — Noise split, iroh backend, unified Connection/TransportListener

**Files:**
- Modify: `Cargo.toml` (workspace deps: add `iroh = "1.7.0"`, maybe `sha2` already, `base64` already)
- Modify: `crates/peergent-transport/Cargo.toml` (add `iroh.workspace = true`, `peergent-core`, `base64`, `sha2`; dev-deps `iroh = { version = "1.7.0", features = ["test-utils"] }`, `ed25519-dalek`, `tokio` full? tokio workspace has needed features)
- Create: `crates/peergent-transport/src/noise.rs`, `src/iroh_transport.rs`
- Modify: `crates/peergent-transport/src/lib.rs`
- Test: rewrite `crates/peergent-transport/tests/transport_contract.rs` against new Noise types; create `crates/peergent-transport/tests/iroh_contract.rs`.

**Interfaces:**
- Produces:
  - `pub const IROH_ALPN: &[u8] = b"peergent/transport/1";`
  - `pub enum AuthenticatedPeer { NoiseX25519([u8; 32]), IrohEd25519([u8; 32]) }`; `pub enum TransportKind { Tcp, Iroh }`.
  - `NoiseListener::{bind(addr, x25519_secret), local_addr(), accept(), accept_timeout(Duration)}`; `connect_tcp(addr, local_secret, expected_x25519, max_wait) -> NoiseConnection`.
  - `IrohConfig { relay: IrohRelayMode, online_timeout: Duration }`, `impl Default` = `{ relay: N0, online_timeout: 10s }`; `IrohRelayMode::{N0, Custom { urls: Vec<String>, insecure_tls: bool, relay_only: bool }}`; constructors `IrohConfig::n0()`, `IrohConfig::custom_relay(urls, insecure_tls, relay_only)`.
  - `IrohTransport::{bind(ed25519_secret: &[u8;32], config: IrohConfig), endpoint_id_bytes() -> [u8;32], descriptor() -> Result<EndpointDescriptor, TransportError>, connect(&self, desc: &EndpointDescriptor, expected_ed25519: &[u8;32], max_wait: Duration) -> Result<IrohConnection, TransportError>, accept() -> Result<IrohConnection, TransportError>, accept_timeout(Duration) -> Result<IrohConnection, TransportError>, close().await}`.
  - `IrohConnection::{remote_ed25519() -> [u8;32], channel_binding() -> [u8;32], close(), send_bytes/recv_bytes/send_json/recv_json}` with Drop linger task (`LINGER_TIMEOUT = 5s`, `ACCEPT_HANDSHAKE_TIMEOUT = 10s`).
  - `Connection::{Tcp(NoiseConnection), Iroh(IrohConnection)}` with async `send_bytes/recv_bytes/send_json/recv_json`, `channel_binding()`, `authenticated_peer()`, `transport()`, `close()`.
  - `TransportListener::{bind_tcp(listen_addr, advertise: Option<&str>, x25519_secret) -> Result<Self, TransportError>, with_iroh(Arc<IrohTransport>), descriptors() -> Vec<EndpointDescriptor>, tcp_local_addr() -> Option<SocketAddr>, accept(), accept_timeout(Duration)}`.
  - `TransportError::{InvalidAddress(String), Closed, ...existing}`.
- Consumes: `EndpointDescriptor`, `validate_reachable_addr`, `resolve_advertised_addr` (Task 1).

- [ ] **Step 1: Update Noise tests** for renamed types; add iroh contract tests:
  - `iroh_relay_only_roundtrip_matches_ed25519_identity_and_channel_binding`: local relay via `iroh::test_utils::run_relay_server()`; two `IrohTransport::bind` with distinct Ed25519 secrets (`ed25519_dalek::SigningKey::from_bytes` expected pub == `endpoint_id_bytes`); `IrohConfig::custom_relay(vec![url.to_string()], true, true)`; descriptors have relay URL and no direct addrs; connect, assert both sides see peer endpoint id and equal `channel_binding`; JSON ping/pong roundtrip; frame size cap enforced on send and oversized receive (raw 4-byte length > MAX_FRAME_LEN rejected); `close()` after reading reply.
  - `iroh_connect_rejects_wrong_expected_identity`: descriptor endpoint id mismatch -> `RemoteKeyMismatch` or connect failure; malformed descriptor -> `InvalidAddress`.
  - `relay_proxy_capture_contains_no_plaintext`: start local relay; start TCP recording proxy forwarding to relay HTTPS port; configure relay URL as `https://127.0.0.1:<proxy_port>` with insecure TLS, relay_only; exchange a JSON payload with unique marker `PEERGENT-RELAY-PLAINTEXT-MARKER-<random>`; after exchange assert captured bytes non-empty and marker bytes absent. (If relay URL hostname/cert prevents proxy, bind proxy on 127.0.0.1 and use insecure TLS; verify works in prototype.)
- [ ] **Step 2: Run `cargo test -p peergent-transport --test iroh_contract`** -> RED (types missing); for relay proxy verify feasibility.
- [ ] **Step 3: Implement** `noise.rs` (move code, rename), `iroh_transport.rs`, unified types. Specific decisions:
  - `IrohTransport::bind`: build endpoint per relay mode; `secret_key(iroh::SecretKey::from_bytes(ed25519_secret))`; `.alpns(vec![IROH_ALPN.to_vec()])`; for N0 use `Endpoint::builder(presets::N0)`, for Custom use `Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Custom(RelayMap))`, optional `.ca_tls_config(iroh::tls::CaTlsConfig::custom_roots(der_roots))`, optional `.clear_ip_transports()`; wait `timeout(online_timeout, endpoint.online())` when relays configured without treating timeout as fatal; verify id bytes. (As-built wire/config details are in the M2 design spec and execution notes below.)
  - Descriptor generation: relay URL from `endpoint.addr().relay_urls().next()`; direct addrs from `endpoint.addr().ip_addrs()` filtered non-unspecified and sorted, omitted when `relay_only`; require at least relay URL or direct addrs depending on mode; return error if unusable.
  - Channel binding: exporter 32 bytes with label `b"peergent/iroh/channel-binding/v1"` and context `b"peergent/iroh/v1"` (RFC 8446 labels must not start with `EXPORTER-`), then `sha256(b"peergent/iroh/channel-binding/v1\0" || export)`.
  - Framing helpers for streams: 4-byte BE length + payload; reject > MAX_FRAME_LEN before send and on receive; `send_json`/`recv_json` symmetric with Noise.
  - Persistent accept loop with concurrent per-connection tasks (10 s budget, semaphore 16) feeding a bounded queue (16); malformed/stalled handshakes are skipped; verify ALPN equals `IROH_ALPN`.
  - `Drop for IrohConnection`: spawn linger task via `tokio::runtime::Handle::try_current` (if none just close): `timeout(5s, conn.closed()).await; conn.close(0u8.into(), b"")`; explicit `close()` sets the closed flag and skips linger.
  - `TransportListener`: persistent TCP accept loop feeding a bounded queue; `accept()` selects between TCP queue and `iroh.accept()` (both cancel-safe; no lost connections). Details in M2 design §4.3 and §7.
- [ ] **Step 4: Run `cargo test -p peergent-transport`; expect all pass (including relay proxy) and `cargo clippy -p peergent-transport --all-targets -- -D warnings`.**
- [ ] **Step 5: Commit** `git add Cargo.toml crates/peergent-transport && git commit -m "feat(transport): iroh QUIC backend and unified transport listener"`.

---

### Task 5: Daemon transport runtime, listener binding, dialing, inbound verification, delivery

**Files:**
- Modify: `crates/peergent/src/error.rs` (manual `From<TransportError>` mapping InvalidAddress -> InvalidRequest), `crates/peergent/src/daemon.rs`, `crates/peergent/src/lib.rs`
- Modify: `crates/peergent/tests/m1_flow.rs` (listener `tcp_local_addr`, `verify_inbound_envelope` AuthenticatedPeer, StoredRelationship `peer_endpoints`)
- Test: new `crates/peergent/tests/iroh_flow.rs` initially transport-auth unit tests or keep full flow for Task 6.

**Interfaces:**
- Produces:
  - `pub struct TransportOptions { pub iroh: Option<IrohConfig> }` (Default = None; `with_iroh(IrohConfig)`); `pub struct DaemonOptions { pub reviewer: Option<Arc<dyn ChatModel>>, pub transport: TransportOptions }`; re-export `IrohConfig`, `IrohRelayMode`, `TransportListener`, `Connection`, `AuthenticatedPeer`, `TransportKind` from `peergent`.
  - `Daemon::{init_with_options(data_dir, display_name, passphrase, options), open_with_options(data_dir, passphrase, options)}`; existing constructors delegate with `DaemonOptions::default()`.
  - `Daemon::{secure_listener(addr) -> TransportListener (TCP-only), transport_listener(tcp: Option<(&str, Option<&str>)>, use_iroh: bool) -> TransportListener}`; lazy `iroh_transport().await -> Result<Option<Arc<IrohTransport>>, DaemonError>`.
  - `Daemon::dial_endpoints(endpoints, expected_ed25519, expected_x25519, max_wait) -> Result<Connection, DaemonError>` private helper racing descriptors (TCP + iroh; error if iroh-only and disabled).
  - `verify_inbound_envelope(local_agent_id, stored, channel: AuthenticatedPeer, envelope, now_ms) -> Result<(), DaemonError>`.
  - `deliver_envelope` uses `peer_endpoints`, `dial_endpoints(IO_TIMEOUT)`, closes connection after ack; `accept_inbound(&TransportListener, max_wait)` uses `conn.authenticated_peer()`.
- Consumes: Tasks 1–4.

- [ ] **Step 1: Update tests** in `m1_flow.rs`: use `listener.tcp_local_addr()`, `peer_endpoints`; `verify_inbound_envelope` calls with `AuthenticatedPeer::NoiseX25519(...)`; add pure test that `IrohEd25519(peer_ed25519)` accepts and wrong IrohEd25519 or NoiseX25519 of wrong key rejects. Run `cargo test -p peergent` -> RED.
- [ ] **Step 2: Implement runtime/listeners/dial/verify/deliver** in `daemon.rs` + error mapping + exports. Pairing signatures stay temporarily TCP-shaped until Task 6 (compile may require adapters; implement in same commit if needed).
- [ ] **Step 3: Run `cargo test -p peergent`; existing M1 flow tests pass over TCP.**
- [ ] **Step 4: Commit** `git add crates/peergent && git commit -m "feat(daemon): transport-agnostic listener, dialing and inbound channel auth"`.

---

### Task 6: Pairing v2 over multi-transport

**Files:**
- Modify: `crates/peergent/src/wire.rs`, `crates/peergent/src/pairing.rs`, `crates/peergent/src/daemon.rs` (`new_relationship_for_pairing`, `join_invite*`)
- Test: `crates/peergent/tests/m1_flow.rs` (update invite assertions), pairing unit test in `pairing.rs`.

**Interfaces:**
- Produces:
  - `WireMessage::InviteOpen { secret_b64, identity, transcript_sig }` (no `listen_addr` field); `wire_kind` unchanged otherwise.
  - `PairingHost::{start_with_listener(daemon, listener: TransportListener, display_name, ttl_ms, now_ms, space_only), start(...), start_with_advertise(...)}`; `listener() -> &TransportListener`.
  - `Daemon::join_invite_with_endpoints(code, my_endpoints: &[EndpointDescriptor], confirm_sas)`; `join_invite(code, my_listen_addr, confirm_sas)` wrapper.
  - `swap` semantics: `pair_open_signing_bytes` / `pair_confirm_signing_bytes` continue taking `channel_binding: &[u8;32]`; TCP uses Noise hash, iroh uses TLS exporter-derived binding.
- Consumes: Tasks 2, 4, 5.

- [ ] **Step 1: Update tests**: `host.invite_payload().endpoints` equals expected TCP descriptor; pairing unit test fake invitee builds `PublicIdentity` with `endpoints` and no `listen_addr`; add test host rejects invite_open whose iroh descriptor `endpoint_id` != claimed identity ed25519 pub or whose channel key mismatch without burning invite (TCP wrong X25519 key can be tested via manual Noise or unit; one case enough).
- [ ] **Step 2: Run `cargo test -p peergent` -> RED.**
- [ ] **Step 3: Implement**: host accept loop uses `listener.accept_timeout`; pre-consume checks endpoints + `conn.authenticated_peer()`; transcript bytes use `conn.channel_binding()`; join dials `payload.endpoints` via `dial_endpoints`; invitee identity endpoints = my_endpoints; persist `peer_endpoints`; host closes connection after `pairing_final`; invitee drops with linger after final.
- [ ] **Step 4: Run all workspace tests; M1 TCP pairing flows green.**
- [ ] **Step 5: Commit** `git add crates/peergent && git commit -m "feat(pairing): multi-endpoint invites and iroh pairing with channel binding"`.

---

### Task 7: iroh integration tests (local relay, simulated NAT, fallback, ciphertext)

**Files:**
- Create: `crates/peergent/tests/iroh_flow.rs`
- Modify: `crates/peergent/Cargo.toml` dev-deps: `iroh = { version = "1.7.0", features = ["test-utils"] }`, maybe `ed25519-dalek` not needed (Daemon exposes identity? use `IrohTransport::endpoint_id_bytes` via daemon? tests can use transport API + local relay; `iroh::test_utils::run_relay_server`).
- Test helper module inside test file.

**Interfaces:**
- Consumes: Tasks 4–6; `Daemon::init_with_options`, `Daemon::transport_listener`, `PairingHost::start_with_listener`, `join_invite_with_endpoints`, `IrohConfig::custom_relay`, `peergent_transport::IrohTransport` etc.

- [ ] **Step 1: Write integration tests**:
  1. `pair_and_deliver_over_iroh_relay_only_simulated_nat`: local relay; both daemons `IrohConfig::custom_relay([url], true, true)`; both use iroh-only listener (`transport_listener(None, true)`); host `PairingHost::start_with_listener`; join via `b.join_invite_with_endpoints(&code, &b_listener.descriptors(), |_| true)`; assert paired, invite endpoints only iroh; A holds draft → approve over iroh while B `accept_inbound`; assert message verified/stored, both `peer_endpoints` are iroh; then B holds/approves reply to A (reverse direction over iroh) assert delivered.
  2. `dual_transport_invite_falls_back_to_iroh_when_tcp_unreachable`: host listener with TCP advertise pointing to a closed loopback port (build `TransportListener` with manual advertise e.g. `127.0.0.1:1`? `bind_tcp` requires advertise reachable syntax, can pass advertise "127.0.0.1:1" — port 1 likely closed; avoid privileged? port 1 closed; or bind TCP then drop? Use advertise "127.0.0.1:65534" maybe could be in use; choose a just-closed ephemeral port by binding std TcpListener to 127.0.0.1:0, read port, drop, then use that as advertise; race minimal) + iroh attached; invite has [tcp(dead), iroh]; join races and succeeds via iroh; assert stored peer endpoints contains both descriptors on invitee side.
  3. `relay_proxy_sees_only_ciphertext_during_iroh_flow` (or transport-level test already covers proxy; integration optional: reuse proxy + local relay for full daemon flow, scan captured bytes for unique plaintext marker in draft text; ensure marker not present, captured bytes > 1024). Prefer implementing recording proxy helper in this test file and run daemon flow through proxied relay.
  4. `wrong_iroh_identity_in_invite_open_does_not_burn_invite`: use a third daemon/transport endpoint whose Ed25519 identity differs; connect to host iroh endpoint, send InviteOpen with claimed matching secret but identity of attacker and iroh descriptor endpoint_id attacker key (channel auth matches attacker's key, so host would accept?? Wait need identity mismatch case: attacker connects with own iroh key but claims victim identity including victim ed25519 pub; host checks channel auth (attacker endpoint id) vs claimed identity.ed25519_pub -> reject without consume. Doing manually requires wire internals not public; could test via constructing custom invite? Simpler: host rejects mismatched descriptor in InvitePayload::verify (crypto test already). For channel mismatch at invite_open need raw IrohTransport + serialize WireMessage? WireMessage is pub(crate) in peergent. Could add unit test inside pairing.rs using manual iroh connection? Maybe Task 7 integration test can skip raw wire; instead add in `pairing.rs` unit tests a TCP channel mismatch test using two Noise identities? Actually pairing unit test `host_persists_only_after_final_invitee_ack` already uses manual Noise connection; can add similar test using a fake invitee where `public_identity` x25519 key mismatches Noise static key? Noise static key is identity's x25519, so claiming another identity's keys while channel uses own X25519 triggers mismatch. Manual Noise fake invitee can connect with own Noise secret but send PublicIdentity of a different Identity -> host rejects pre-consume and keeps waiting; then legitimate invitee pairs. That tests channel mismatch; iroh mismatch analogous via `authenticated_peer`. Add iroh-specific channel auth unit test in transport or daemon; likely enough. We'll include a test `host_rejects_invite_open_claiming_other_identity_without_burning_invite` in pairing.rs with manual Noise fake (TCP) and rely on shared code path for auth. Better also test iroh wrong identity with manual `IrohTransport`? Wire types private; can make test in pairing.rs using IrohTransport directly (pairing.rs child tests can access super::wire). Could construct manual iroh invitee identity mismatch: connect with transport A identity; send InviteOpen with identity B's public fields + endpoints valid claiming B; host checks AuthenticatedPeer::IrohEd25519(A) != B.ed25519_pub → reject; then legit B pairs. This requires iroh config in unit test; possible with local relay; maybe put in integration via a `peergent` test-exposed helper? Keep unit in pairing.rs if manageable; else verify channel auth function directly in pure test.
- [ ] **Step 2: Run tests** -> fail until implementation complete; debug/fix.
- [ ] **Step 3: Verify `cargo test -p peergent --test iroh_flow` passes reliably (run 2-3 times), no flake; relay proxy capture assertion robust.**
- [ ] **Step 4: Commit** `git add crates/peergent && git commit -m "test(daemon): iroh NAT-simulated pairing, fallback and relay ciphertext tests"`.

---

### Task 8: CLI and output surfaces

**Files:**
- Modify: `crates/peergent-cli/src/main.rs`, `crates/peergent-mcp/src/lib.rs`
- Test: `crates/peergent-cli/tests/cli.rs`, `crates/peergent-mcp/tests/mcp_contract.rs`

**Interfaces:**
- Produces:
  - `Cli { #[arg(long, global = true)] no_iroh: bool, ... }` (or equivalent clap global flag); CLI daemon open uses `TransportOptions::with_iroh(IrohConfig::default())` unless `--no-iroh`; `pair host`/`pair join`/`serve` use `Daemon::transport_listener(Some((&listen, advertise.as_deref())), !no_iroh)`; `pair host` prints each advertised endpoint (`Tcp`/`Iroh`); invite link unchanged.
  - `peer_json` and MCP `peergent_list_peers`: include `"endpoints": [ ... ]` and legacy `"listen_addr": primary_tcp_addr` (null if none).
- Consumes: Tasks 5–7.

- [ ] **Step 1: Update/add CLI tests**: `pair host --no-iroh` non-TTY still fails with interactive terminal message; `status` unaffected; MCP contract list peers shape (empty list test unchanged; add endpoint fields if any test peers? existing test m1_flow covers; add unit/serde test for peer_json? CLI tests can inspect JSON after seeding? maybe skip heavy; ensure peer_json includes endpoints).
- [ ] **Step 2: Implement CLI/MCP changes.**
- [ ] **Step 3: Run `cargo test -p peergent-cli -p peergent-mcp`; verify CLI E2E TCP with `--no-iroh` manually (pair host/join via PTY? previous E2E scripts; at least run `peergent --no-iroh pair host` non-TTY check and doctor/status).**
- [ ] **Step 4: Commit** `git add crates/peergent-cli crates/peergent-mcp && git commit -m "feat(cli,mcp): advertise iroh endpoints, --no-iroh opt-out, endpoint-aware peer output"`.

---

### Task 9: Docs, sync, final verification and review

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `README.md`, `CHANGELOG.md`, `docs/superpowers/specs/2026-12-27-peergent-design.md`, `docs/superpowers/specs/2026-12-27-peergent-m2-iroh-design.md` (as-built notes), `integrations/` if needed, `.superpowers/sdd/.../progress.md` (gitignored), `docs/superpowers/plans/2026-12-27-peergent-m2-iroh.md` execution notes.

- [ ] **Step 1: Update protocol docs** for invite v2 (`endpoints`, iroh descriptor), `PublicIdentity.endpoints`, InviteOpen wire shape, channel binding definition per transport, iroh ALPN, pairing host pre-consume checks (endpoints + channel auth), dial racing, relay metadata, store schema v3, audit unchanged. Update THREAT_MODEL: new adversary notes (relay sees ciphertext/metadata only, iroh NodeId binding, exporter channel binding, discovery privacy, `--no-iroh`, DoS bounds), open residual (hole punching depends on UDP; relay availability). Update ROADMAP: M2 Task 1 marked delivered, tasks 2-6 remain; current state. README: feature bullets, requirements (UDP/QUIC), CLI `--no-iroh`, quickstart note, test count. CHANGELOG: Unreleased section for M2 task 1 + protocol v2 + schema v3 migration (v1 invites rejected). Main design spec: update transport section cross-reference or add M2 addendum pointer.
- [ ] **Step 2: Record final test count** in README/ROADMAP/CHANGELOG.
- [ ] **Step 3: Full verification**:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace` and `cargo test --workspace --release`
  - Manual CLI E2E TCP with `--no-iroh` if environment permits.
- [ ] **Step 4: Independent subagent code review of M2 Task 1 diff**; fix Critical/Important findings with tests; re-verify.
- [ ] **Step 5: Commit docs/fixes; push branch/main; wait CI green; update ledger; report rulings/deferred items.**

---

## Self-review checklist

- Spec coverage: descriptors/helpers (Task 1), identity/invite v2 (Task 2), store v3 (Task 3), iroh/noise/unified transport + proxy ciphertext (Task 4), daemon runtime/delivery/inbound auth (Task 5), pairing multi-transport (Task 6), NAT/fallback/identity integration tests (Task 7), CLI/MCP (Task 8), docs/verification/review (Task 9). No M2 task 2+ scope.
- Type consistency: `EndpointDescriptor` variants `Tcp/Iroh`; `AuthenticatedPeer::{NoiseX25519,IrohEd25519}`; `Connection::channel_binding/authenticated_peer/transport/close`; `TransportListener::{bind_tcp, with_iroh, descriptors, tcp_local_addr, accept, accept_timeout}`; `IrohTransport::{bind, endpoint_id_bytes, descriptor, connect, accept, accept_timeout, close}`; `StoredRelationship.peer_endpoints`; `Daemon::{init_with_options, open_with_options, transport_listener, join_invite_with_endpoints}`; `PairingHost::start_with_listener`.
- Review Focus tests assigned: identity mismatch (Tasks 2/6/7), QUIC lingering reply (Task 4 tests + Task 7 flows), race/cancel safety (Task 4 accept multiplexing + Task 7 fallback), relay privacy (Task 4/7 proxy capture), compatibility/migrations (Task 3 store tests, M1 flows, CLI `--no-iroh`).


---

## Execution notes (as-built, 2026-12-27)

Tasks 1–9 were executed in order with TDD; all commits were kept compile-clean by
implementing the coupled store/crypto/daemon/transport changes before committing.
As-built deviations from the plan (all reviewed against the design spec):

- iroh relay config uses `IrohRelayMode::Custom { urls, tls_roots_der, relay_only }` and
  `CaTlsConfig::custom_roots` (no insecure-skip-verify switch in production code); local
  test relays are started via `iroh_relay::server` with their cert DER passed as roots.
  The relay ciphertext test advertises the recording proxy URL as the relay's configured
  URL (required by relay protocol v3 URL authentication).
- `IrohTransport::bind` never fails on relay online timeout; it keeps the bound endpoint
  and descriptor generation fails only when no relay URL and no direct address exist.
  `Daemon::transport_listener` falls back to TCP-only if iroh attachment fails while TCP
  was requested; `dial_endpoints` runs iroh setup inside its task.
- Pairing completion is symmetric: `WireMessage::PairingComplete` is sent by the host
  after persisting; the invitee waits for it before persisting. `PairingConfirm` uses
  `binding_b64`; transcript domains are `/v2`; `WireMessage` has `deny_unknown_fields`.
- `IrohConnection` tracks `closed` (AtomicBool), holds endpoint+connection clones for a
  5 s drop-linger; server replies survive drop, clients close explicitly after reading.
  Framing helpers are generic over `AsyncRead`/`AsyncWrite` and unit-tested with duplex.
- Accept paths are non-lossy: persistent accept loops per transport run handshakes
  concurrently (10 s budget, semaphore 16) and push completed connections into bounded
  `mpsc` queues (16 queued + 16 pending per transport). `accept()` reads from those
  cancel-safe queues (TCP queue selected with `iroh.accept()`), so timeouts/select never
  drop accepted connections; pairing host uses `select!` with invite expiry instead of
  short repeated accept timeouts so in-progress handshakes are never chopped at an
  arbitrary boundary. `IrohTransport::descriptor()` is computed live, capped and
  validated; v1/v2→v3 migration backfills only valid legacy addresses (invalid ones
  become `[]`); first-use iroh bind is included in the dial timeout.
- API adjustments: `TransportListener::with_iroh(&mut self) -> Result<(), _>` plus
  `from_iroh`; `Daemon::transport_listener(tcp: Option<(&str, Option<&str>)>, use_iroh:
  bool)`; `Daemon::init_with_options` / `open_with_options` with `DaemonOptions`;
  `join_invite` remains a TCP-only-dial wrapper; `join_invite_with_endpoints` is general;
  `verify_inbound_envelope` takes `AuthenticatedPeer`; `TransportError::InvalidAddress`
  maps to `DaemonError::InvalidRequest`.
- CLI `serve` gained `--advertise`; `--no-iroh` is global and enables strict TCP-only.
  `peers list` / MCP list_peers include `endpoints` plus legacy `listen_addr`.
- Tests: 103 workspace tests (debug and release), clippy `-D warnings` clean, fmt clean.
