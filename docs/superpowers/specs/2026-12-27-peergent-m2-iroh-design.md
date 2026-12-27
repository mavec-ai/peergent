# Peergent M2 Task 1 — iroh transport backend (design)

Status: approved by the user's "gas, lakukan yang terbaik" mandate; this document is the
binding design for M2 Task 1 and builds on `2026-12-27-peergent-design.md`. It implements
only the first gated task of `docs/ROADMAP.md` M2: iroh QUIC transport with relay
fallback, hole punching, multi-endpoint invites and transport-agnostic daemon flows.
Broker wiring, ACP, Direct mode, classifier and Postbox remain out of scope until this
task's exit criteria are met.

## 1. Intent and why

M1 ships direct Noise_XX over TCP. That works on a LAN, Tailscale/VPN, or with port
forwarding, but fails for most real personal-AI deployments: both peers are behind NAT,
addresses change, and a human cannot reliably copy a reachable `host:port`. M2 Task 1
removes that blocker while keeping the M1 safety model intact.

Success: two daemons behind simulated NAT pair and exchange end-to-end verified envelopes
over iroh, with the relay carrying ciphertext only; TCP pairing/delivery remains available
and all existing tests stay green.

## 2. Goals, non-goals, anti-goals

**Goals**

- Add iroh 1.7 (`iroh = "1.7.0"`) QUIC transport to `peergent-transport`: Ed25519 endpoint
  identity derived from the existing Peergent identity, relay fallback, hole punching and
  optional N0 discovery.
- Keep Noise_XX/TCP as first-class transport for local/LAN/offline/tests.
- Multi-endpoint invites (`tcp` and `iroh` descriptors); one peer record can hold both.
- Transport-agnostic daemon pairing, outbound delivery and inbound acceptance. No daemon
  logic branches on transport except key authentication and descriptor conversion.
- Honest offline behaviour: no network is contacted until an iroh endpoint is actually
  needed (lazy creation); `--no-iroh` yields M1 TCP-only behaviour.
- Store migration v2 -> v3 preserving existing relationships (legacy `listen_addr`
  becomes a `tcp` endpoint descriptor).

**Non-goals**

- No transport pooling/connection reuse, no custom transports, no broker/ACP/Direct mode,
  no new MCP tools, no protocol changes to envelopes/verdicts/approvals/rules.
- No production relay operation or Concierge.

**Anti-goals (must not happen)**

- The relay, or any network observer, learns plaintext message content or long-term keys.
- A peer connects to the wrong endpoint identity and still pairs or delivers.
- Upgrading silently breaks existing v2 stores or burns invites on failed/stray dials.
- A missing iroh runtime or unreachable iroh descriptor blocks TCP-only users.

## 3. Approaches considered

1. **Replace Noise/TCP with iroh only.** Simple transport layer, but breaks offline/LAN
   deployments, forces relay dependency for local tests, and discards a reviewed M1 stack.
   Rejected.
2. **Transport abstraction with two native backends (chosen).** `peergent-transport`
   exposes a unified `Connection` and `TransportListener`; Noise/TCP and iroh/QUIC sit
   behind it. iroh's QUIC/TLS already encrypts and authenticates Ed25519 `EndpointId`s, so
   we bind the transport session into pairing via RFC 5705 TLS exporter keying material
   and keep existing Ed25519-signed envelopes and identity pinning. TCP keeps the Noise
   handshake hash. No double-encryption.
3. **Run Noise_XX inside iroh streams.** Reuses M1 crypto verbatim, but adds a second
   handshake/framing layer, doubles crypto work, and ignores iroh's native Ed25519
   authentication. Rejected; the only thing Noise gave us that iroh does not expose as a
   field is a handshake hash, which iroh does expose through `export_keying_material`.

## 4. Design

### 4.1 Endpoint descriptors (`peergent-core`)

`EndpointDescriptor` is a pure serde domain type in `peergent-core` (new `endpoint.rs`):

```rust
#[serde(tag = "transport", rename_all = "snake_case", deny_unknown_fields)]
pub enum EndpointDescriptor {
    Tcp { addr: String },
    Iroh {
        endpoint_id: String,                       // base64url(ed25519 public key)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_url: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        direct_addrs: Vec<String>,                 // host:port strings
    },
}
```

Core also owns the pure address helpers currently in `peergent::util`
(`is_wildcard_addr`, `validate_reachable_addr`, `resolve_advertised_addr`) plus
`validate_endpoint_set(&[EndpointDescriptor]) -> Result<(), String>` (non-empty, at most
one descriptor per transport, valid addresses/URL shapes, no wildcard TCP, non-empty
iroh endpoint id). `peergent::util` and public re-exports remain so existing callers do
not break.

Transport-specific parsing (base64url -> 32 bytes, `RelayUrl`, `IpAddr`) happens in
`peergent-transport`, which is the only crate that depends on `iroh`.

### 4.2 Identity, invite and wire protocol (v2)

- `PublicIdentity.listen_addr: Option<String>` becomes `endpoints:
  Vec<EndpointDescriptor>` (`#[serde(default)]`). `validate()` still validates
  display name, agent id and keys; `validate_endpoint_set` is applied where endpoints
  are semantically required (invite payload, invite_open).
- `InvitePayload` bumps to `v = 2` with fields
  `v, rel_id, inviter, endpoints, expires_at_ms, nonce, space_only, sig`.
  `create_invite(identity, display_name, endpoints, rel_id, ttl_ms, now_ms, space_only)`.
  `verify()` requires valid non-empty unique endpoints, `inviter.validate()`,
  `inviter.endpoints == endpoints`, and for every `Iroh` descriptor
  `endpoint_id == inviter.ed25519_pub`. v1 payloads are rejected with a clear
  "unsupported invite version" error (alpha protocol upgrade; documented in CHANGELOG).
- `WireMessage::InviteOpen { secret_b64, identity, transcript_sig }`; the redundant
  `listen_addr` field is removed because `identity.endpoints` is authoritative and must
  validate as a non-empty endpoint set. A v1 `listen_addr` field is rejected by strict
  wire deserialization.
- Pairing transcript signing bytes use protocol-v2 domains
  `peergent/pair/open/v2` and `peergent/pair/confirm/v2` and carry the **channel
  binding** (renamed from the Noise handshake hash):
  - TCP: Noise handshake hash (unchanged from M1).
  - iroh: `sha256("peergent/iroh/channel-binding/v1\0" || tls_exporter_32)` where
    `tls_exporter_32 = Connection::export_keying_material(32, label =
    "peergent/iroh/channel-binding/v1", context = "peergent/iroh/v1")` (RFC 8446 §7.5:
    labels must not start with `EXPORTER-`). Both peers call the exporter on the same
    QUIC/TLS connection, producing identical bytes bound to the TLS session;
    signatures and SAS therefore bind the actual transport session.
- Channel authentication (`AuthenticatedPeer`):
  - TCP: Noise `remote_static` must equal `identity.x25519_pub` (as M1).
  - iroh: QUIC `remote_id()` (Ed25519 TLS identity) must equal `identity.ed25519_pub`;
    additionally the dialer connects to the `EndpointId` named in the signed invite and
    asserts `remote_id == inviter.ed25519_pub`.
  - Invite payload validation ensures iroh descriptors name `inviter.ed25519_pub`;
    invite_open encodes the peer's own `endpoints` with `endpoint_id ==
    identity.ed25519_pub`, so a later inbound iroh connection is checked against the
    pinned Ed25519 key in `verify_inbound_envelope`.
- `verify_inbound_envelope` takes `AuthenticatedPeer` instead of a raw X25519 key:
  `NoiseX25519(key)` must match `peer_x25519_pub`; `IrohEd25519(key)` must match
  `peer_ed25519_pub`. Envelope Ed25519 signature verification is unchanged.

### 4.3 Transport crate (`peergent-transport`)

- Dependencies: `iroh = "1.7.0"` (default features: ring TLS with ML-KEM hybrid key
  exchange, metrics, portmapper, fast-apple-datapath), `peergent-core`,
  `base64`, `sha2`, `tokio` (`sync`, `rt`), existing Noise deps.
- `src/noise.rs`: existing implementation split out; types renamed
  `NoiseListener`/`NoiseConnection`, dial `connect_tcp`. `accept()` and
  `accept_timeout()` preserved; handshake timeouts unchanged; MAX_FRAME_LEN 65,519.
- `src/iroh_transport.rs`:
  - `IrohConfig` / `IrohRelayMode`:
    - `N0` (default for CLI): `Endpoint::builder(presets::N0)` (n0 production relays +
      DNS/PKARR discovery).
    - `Custom { urls: Vec<String>, tls_roots_der: Vec<Vec<u8>>, relay_only: bool }`:
      presets `Minimal`, `RelayMode::Custom`, optional `CaTlsConfig::custom_roots` with
      the supplied DER roots (test/local relays or private CAs; no insecure-skip-verify
      knob in production code), optional `clear_ip_transports()` to simulate NAT with no
      direct path.
    - Optional `online_timeout` (default 10 s) applied via `timeout(endpoint.online())`.
      A timeout is **not** fatal: the bound endpoint is kept (direct addresses may still
      work on a LAN), and `descriptor()` fails only when neither a relay URL nor a direct
      address is available (e.g. `relay_only` while the relay is offline).
  - Identity: `iroh::SecretKey::from_bytes(ed25519_secret)`; assert
    `endpoint.id().as_bytes() == ed25519_public` (from the same key seed).
  - ALPN: `pub const IROH_ALPN: &[u8] = b"peergent/transport/1";`
  - `descriptor()` (computed live from `endpoint.addr()`):
    `endpoint_id = b64url(endpoint.id().as_bytes())`, `relay_url = first home relay`
    (max 512 bytes), `direct_addrs = endpoint.addr().ip_addrs()` (excluded when
    `relay_only`, wildcard/port-0 filtered, sorted/deduped, capped at 16). The result
    must pass core `validate_basic()`, so it always round-trips through invite/store
    validation and reflects a relay that came online after bind.
  - `connect(descriptor, expected_ed25519, max_wait)`: convert descriptor to
    `EndpointAddr` (validate endpoint id/base64/relay URL/ip addrs, require at least one
    address), `timeout(max_wait, endpoint.connect(addr, ALPN))`, verify
    `remote_id == expected`, `open_bi()`; compute channel binding.
  - Incoming connections are handled by a persistent accept loop started at `bind`
    (`iroh_accept_loop`): `endpoint.accept()` feeds per-connection tasks (bounded
    semaphore of 16, `ACCEPT_HANDSHAKE_TIMEOUT` 10 s for handshake + `accept_bi`, ALPN
    check, channel binding) whose completed connections are pushed into a bounded
    `mpsc` queue (capacity 16). `accept()` reads the next queued connection
    (cancel-safe `mpsc::Receiver::recv`); `accept_timeout(max_wait)` wraps it. A closed
    endpoint closes the queue (`TransportError::Closed` after queued connections drain).
    Note: an iroh endpoint has a single shared queue, so within a daemon only one
    accepting listener should be active at a time (the CLI reuses the pairing host's
    listener for serving).
  - `IrohConnection` framing: one bidirectional QUIC stream; 4-byte BE length prefix +
    JSON/bytes payload; same `MAX_FRAME_LEN` send/receive cap as Noise. Tokio
    `AsyncReadExt::read_exact` / `AsyncWriteExt::write_all`; `send.finish()` is not
    required per message (connection/stream is one request-response session).
  - Framing helpers are shared generically (`write_frame`/`read_frame` over
    `AsyncRead`/`AsyncWrite`, unit-tested with `tokio::io::duplex`).
  - Graceful close: dropping an `IrohConnection` spawns a short background linger task
    (holding both a `Connection` and `Endpoint` clone) that keeps the QUIC connection
    alive until the peer closes or `LINGER_TIMEOUT` (5 s) elapses; `close()` sets a
    `closed` flag and closes immediately, so the drop does not spawn a linger task.
    Clients that are the last receiver call `close()` after reading the reply; servers
    drop after sending their reply so the reply is not discarded by an immediate
    CONNECTION_CLOSE. The linger task requires the endpoint/runtime to stay alive (true
    for daemons while serving).
- Unified API:
  - `pub enum Connection { Tcp(NoiseConnection), Iroh(IrohConnection) }` with async
    `send_bytes/recv_bytes/send_json/recv_json`, `channel_binding() -> [u8;32]`,
    `authenticated_peer() -> AuthenticatedPeer`, `transport() -> TransportKind`,
    `close()`.
  - `pub struct TransportListener { tcp, tcp_advertised, tcp_rx, tcp_accept_task,
    iroh }`: `bind_tcp(listen_addr, advertise, x25519_secret)` binds TCP and spawns a
    persistent `tcp_accept_loop` (concurrent Noise handshakes: semaphore 16, 10 s
    budget, completed connections pushed to a bounded `mpsc` queue of 16);
    `from_iroh(Arc<IrohTransport>)`, `with_iroh(&mut self, Arc<IrohTransport>) ->
    Result<(), TransportError>` (validates a live descriptor first; leaves the listener
    unchanged on error so callers can fall back to TCP), `descriptors()` (TCP first,
    then live iroh descriptor), `tcp_local_addr()`, `iroh()`, `accept()`,
    `accept_timeout(max_wait)`.
  - `TransportListener::accept` selects between the TCP queue (`AsyncMutex<mpsc::Receiver>`)
    and `iroh.accept()`; both are cancel-safe queues, so a timeout/select never discards
    an already accepted connection or aborts an in-progress handshake, and concurrent
    legitimate peers are served in order. `Drop` aborts the TCP accept task; dropping
    the last `Arc<IrohTransport>` aborts the iroh loop. Single-acceptor ownership applies
    per shared iroh endpoint.
- `TransportError` additions: `InvalidAddress(String)`, `Closed`, `RemoteKeyMismatch`
  reused for iroh NodeId mismatch, `Timeout`; manual `From<TransportError> for
  DaemonError` maps `InvalidAddress` -> `DaemonError::InvalidRequest` so existing
  wildcard-address error assertions keep their variant.

### 4.4 Daemon runtime and flows (`peergent`)

- `TransportOptions { iroh: Option<IrohConfig> }` (default TCP-only) and
  `DaemonOptions { reviewer, transport }`. New constructors
  `Daemon::init_with_options` / `Daemon::open_with_options`; existing `init`,
  `init_with_reviewer`, `open`, `open_with_reviewer` pass defaults and stay TCP-only for
  library callers/tests.
- `DaemonInner` holds `TransportOptions` plus a lazy
  `tokio::sync::Mutex<Option<Arc<IrohTransport>>>`. `iroh_transport().await` binds the
  iroh endpoint on first use (identity Ed25519 secret + config) and reuses it for
  listeners and outbound dialing; errors surface as `DaemonError::Timeout`/`Transport`.
- Listener helpers:
  - `Daemon::secure_listener(addr)` keeps TCP-only semantics, returns
    `TransportListener`.
  - `Daemon::transport_listener(tcp: Option<(&str, Option<&str>)>, use_iroh: bool)` binds
    TCP (with advertise validation) and/or attaches the daemon's iroh endpoint; errors
    if neither transport is available.
  - `Daemon::bind_tcp_listener` internal helper.
- Dialing helper `dial_endpoints(endpoints, expected_ed25519, expected_x25519, max_wait)`:
  races one connection attempt per descriptor in a `JoinSet` (TCP: `connect_tcp` pinned
  to expected X25519; iroh: `IrohTransport::connect` for descriptors whose
  `endpoint_id == expected_ed25519`); first `Ok` wins, remaining tasks are aborted;
  if all fail returns the last error (or `InvalidRequest` when the only endpoint(s)
  require iroh while iroh is disabled in this daemon). No invite_open is sent until a
  connection is established, so losing dials cannot consume the invite.
- Pairing host:
  - `PairingHost` owns `TransportListener`; new
    `PairingHost::start_with_listener(daemon, listener, display_name, ttl_ms, now_ms,
    space_only)` creates the v2 invite from `listener.descriptors()`.
    `PairingHost::start` / `start_with_advertise` build a TCP-only `TransportListener`
    and delegate (M1 callers unchanged).
  - `wait_for_peer` accept loop accepts any transport; pre-consume validation additionally
    checks `identity.endpoints` (valid non-empty set, canonical `ed25519_pub`, iroh
    endpoint ids match `identity.ed25519_pub`, no wildcard TCP) and authenticates the
    channel per transport (`x25519` for TCP, `ed25519` for iroh). Failure rejects that
    connection and keeps waiting; unauthenticated wrong-secret opens remain unaudited;
    waiting stops at invite expiry.
  - Stored peer endpoints come from `identity.endpoints`. After persisting, the host sends
    `pairing_complete { rel_id }` and drops (iroh linger keeps it alive until the invitee
    closes); if that send fails the host audits `pairing_complete_failed` and returns an
    error even though its local row was persisted (re-pairing supersedes it).
- Pairing invitee:
  - `join_invite(code, my_listen_addr, confirm_sas)` remains as TCP-only wrapper
    (validates reachable addr, wraps `[Tcp]`).
  - `join_invite_with_endpoints(code, my_endpoints, confirm_sas)` is the general API:
    validates invite v2 + endpoints + keys and its own `my_endpoints` (iroh ids match
    own `ed25519_pub`), dials `payload.endpoints` with `dial_endpoints(PAIRING_TIMEOUT)`,
    sends `InviteOpen` with its own `PublicIdentity` carrying `my_endpoints`, uses
    `conn.channel_binding()` for SAS and transcript signatures, sends `pairing_final`,
    **waits for the host's `pairing_complete`** (`IO_TIMEOUT`), and only then persists
    `peer_endpoints = payload.endpoints` and calls `conn.close()`. Invitees therefore
    never report success unless the host persisted first; a crash/loss between the two
    commits remains a documented residual recoverable by re-pairing.
- Outbound delivery `deliver_envelope(peer, envelope)`: requires non-empty
  `peer.peer_endpoints`; `dial_endpoints(IO_TIMEOUT)` (all descriptors race; iroh setup
  happens inside its task so it cannot gate TCP; all-fail returns a deterministic
  preferred error: `InvalidRequest`/`RemoteKeyMismatch` before timeout/IO); send
  envelope; read ack; call `conn.close()` on every path after the reply read; verify ack
  message id.
- Inbound `accept_inbound(listener: &TransportListener, max_wait)`: accepts any
  transport; `verify_inbound_envelope(..., conn.authenticated_peer(), ...)`;
  replies ack/error and drops (iroh linger keeps reply alive until client closes).
- CLI: `Cli` gets global `--no-iroh`; CLI opens daemons with
  `TransportOptions::with_iroh(IrohConfig::default())` unless `--no-iroh`; `pair host`,
  `pair join` and `serve` (which gains `--advertise`) bind via
  `Daemon::transport_listener(Some((&listen, advertise.as_deref())), !no_iroh)` and print
  all advertised endpoints; if iroh was requested but unavailable (TCP fallback) a
  warning is printed to stderr. `join_invite` (legacy wrapper) dials only TCP descriptors
  in the invite; `join_invite_with_endpoints` dials all. `peergent setup`/MCP tools are
  unchanged. `pair` still requires a TTY up front.
- `peer_json` / MCP `peergent_list_peers` output adds `endpoints` array and keeps
  `listen_addr` as the first TCP endpoint (legacy field, null if none).

### 4.5 Store schema v3

- `SCHEMA_VERSION = 3`. `relationships` drops the legacy `peer_listen_addr` column in
  fresh schema and adds `peer_endpoints_json TEXT NOT NULL DEFAULT '[]'`.
- `StoredRelationship.peer_listen_addr: Option<String>` becomes `peer_endpoints:
  Vec<EndpointDescriptor>`. Helper `primary_tcp_addr() -> Option<&str>` for legacy
  display. Migrated v1/v2 tables keep the dead legacy `peer_listen_addr` column (ignored
  by v3 queries); fresh v3 tables omit it.
- Migrations (one `BEGIN IMMEDIATE` transaction):
  - v2 -> v3: `ALTER TABLE relationships ADD COLUMN peer_endpoints_json TEXT NOT NULL
    DEFAULT '[]'`; for every row with non-empty legacy `peer_listen_addr`, write
    `[{"transport":"tcp","addr": <addr>}]`; set `user_version = 3`.
  - v1 -> v3: existing v1 -> v2 steps (claim columns, dedupe live links, unique index)
    then v2 -> v3 in the same transaction.
- `upsert_relationship_conn` writes `peer_endpoints_json`; row mapping parses it and
  rejects corrupt JSON. `upsert_relationship_superseding` / `revoke_relationships_for_peer`
  keep transactions; unique live-peer index unchanged.

### 4.6 Security analysis

- **Relay observer**: QUIC packets are TLS 1.3 protected (iroh default `tls-ring-ml-kem`);
  Peergent payloads are additionally Ed25519-signed envelopes. The relay sees source/
  destination metadata and ciphertext only. Tested by proxying relay traffic and
  scanning captured bytes for a plaintext marker.
- **MITM / wrong endpoint**: TCP pins Noise X25519 and signs the invite transcript with
  Ed25519; iroh connects to the Ed25519 `EndpointId` named in the signed invite,
  verifies `remote_id`, and binds the SAS/signatures to TLS exporter material. Pairing
  still requires SAS confirmation by both humans and final invitee ack.
- **Cross-transport downgrade**: invite endpoints are signed; a MITM cannot add/remove
  descriptors. The dialer authenticates whichever descriptor it uses. An attacker cannot
  make an iroh handshake authenticate as a different Ed25519 key.
- **Invite burning / race**: all endpoint dials race only connection establishment;
  `invite_open` is sent on the single winner. Pre-consume failures still never burn the
  invite; losing aborted dials close before sending any frame.
- **DoS bounds**: iroh handshake + stream accept per connection bounded at 10 s; frame
  size capped at 65,519 bytes; malformed incoming ignored; pair wait bounded by invite
  TTL; chosen transport tasks aborted on first success.
- **Privacy/discovery**: N0 preset contacts n0 relay and DNS/PKARR; `--no-iroh` disables
  iroh entirely and avoids any such traffic. Custom relay mode performs no discovery.
  Docs disclose relay metadata.
- **Stale endpoints**: stored endpoints are tried on every delivery; relay URL remains
  reachable when NAT mappings change. If all fail, delivery fails closed and the
  approval stays pending.

### 4.7 Compatibility

- Existing M1 TCP tests keep their public `PairingHost::start`,
  `join_invite`, `Daemon::secure_listener`, `verify_inbound_envelope` (signature change
  only where transport auth matters) and CLI TCP behavior.
- v1/v2 SQLite stores migrate to v3 on open.
- Old v1 invite codes are rejected (alpha protocol bump, documented in CHANGELOG).

## 5. Test and verification plan

- `peergent-transport`: Noise tests adapted; iroh direct/relay-only roundtrip via local
  relay server with Ed25519 NodeId == identity key, matching channel binding, frame cap,
  wrong expected NodeId rejected, proxy-captured relay bytes contain no plaintext marker.
- `peergent-core`: endpoint descriptor validation and address helper tests (wildcard IPv4/
  IPv6/IPv4-mapped, hostname edge cases, malformed advertise).
- `peergent-crypto`: v2 invite roundtrip/tamper/serialization tests, endpoints equality
  and iroh endpoint_id == inviter.ed25519_pub checks, v1 rejection.
- `peergent-store`: v1 and v2 -> v3 migrations with legacy listen_addr backfill; existing
  store contract tests updated to `peer_endpoints`.
- `peergent`: M1 flow tests updated for new transport types; new `iroh_flow.rs`:
  1. iroh-only pairing + hold/approve/deliver + inbound verification over local relay
     with `relay_only` + `clear_ip_transports` (simulated NAT).
  2. Relay proxy captures traffic while plaintext marker is exchanged; marker absent.
  3. Dual-endpoint invite with unreachable TCP + reachable iroh falls back and pairs.
  4. Wrong iroh identity in `invite_open` rejected by host without burning invite.
  5. `verify_inbound_envelope` accepts matching `IrohEd25519`, rejects wrong key and
     transport/key mismatch.
- CLI: `--no-iroh` smoke test (pair host non-TTY still fails on TTY after validation)
  and existing CLI/MCP tests green.
- Verification gates: `cargo fmt --all -- --check`, `cargo clippy --workspace
  --all-targets -- -D warnings`, `cargo test --workspace` (debug + release), real CLI
  E2E TCP with `--no-iroh`, independent subagent code review, CI green.

## 6. As-built adjustments after independent design review

The pre-implementation review (subagent `ses_d49ea1800ffe12IUUMzsqnffO3`) found no
cryptographic flaws and the following lifecycle/robustness issues, all adopted:

- TCP-only availability is never gated by iroh: `IrohTransport::bind` keeps the endpoint
  when the relay online wait times out; `Daemon::transport_listener` falls back to
  TCP-only if iroh attachment fails while TCP was requested; `dial_endpoints` runs iroh
  setup inside its task and aborts losing dials on first success.
- Local test relays use `CaTlsConfig::custom_roots` with DER roots instead of an
  insecure-skip-verify switch; the relay ciphertext test runs a recording TCP proxy whose
  URL is the relay's configured advertised URL (matching relay protocol v3 URL
  authentication).
- Pairing completion is symmetric: `pairing_final` (invitee) + `pairing_complete`
  (host, after persist); invitee persists only after `pairing_complete`.
- `IrohConnection` tracks an explicit closed flag; linger is 5 s and holds a connection
  and endpoint clone; delivery closes explicitly on every path.
- Accept paths are concurrency-safe and non-lossy: persistent accept loops per transport
  run handshakes concurrently (10 s budget, semaphore of 16) and push completed
  connections into bounded `mpsc` queues (16 queued + 16 pending per transport).
  `IrohTransport::accept` and `TransportListener::accept` read from those cancel-safe
  queues, so a timeout/select never discards an accepted connection and concurrent
  legitimate peers are served in order.
- TLS exporter label follows RFC 8446 (no `EXPORTER-` prefix); transcript domains bumped
  to `/v2`; wire variants use `deny_unknown_fields` and `PairingConfirm.binding_b64`.
- Descriptor validation caps lengths, requires normalized addresses, 43-char base64url
  endpoint ids, and IP:port iroh direct addresses (no hostnames/wildcards).
- Tests cover: relay-only simulated NAT pairing + delivery both ways, dead-TCP fallback
  to iroh, dead-iroh/TCP-wins without waiting, relay proxy ciphertext-only in both the
  transport and full daemon flows, channel-binding freshness, SAS agreement, stalled
  TCP/iroh accept concurrency, concurrent accepted connections served in order (TCP and
  iroh), oversize frame rejection, strict wire parsing, wrong TCP and iroh channel
  identity not burning the invite, and v1/v2 -> v3 store migrations including invalid
  legacy listen addresses.

## 7. Post-implementation code-review adjustments

The independent review of the implementation (subagent `ses_d49b9d74fffeMiHq5ar3wYgyS6`)
found no Critical issues; its Important/Minor findings were adopted:

- **Non-lossy accepts**: replaced per-call abort-on-first-success `JoinSet` accepts with
  the persistent per-transport accept loops + bounded queues described above; added
  concurrent-connection tests for TCP and iroh transport listeners (and daemon-level
  concurrent inbound deliveries).
- **v2/v1 -> v3 migration**: legacy `peer_listen_addr` values are backfilled only when
  they pass v3 validation; invalid legacy values (wildcard, port 0, over-length) leave
  `peer_endpoints = []` so rows remain readable instead of making the peer list corrupt.
- **Dial budget**: lazy first-use iroh endpoint bind is included in the caller's dial
  timeout (120 s pairing / 15 s message delivery).
- **Live descriptors**: `descriptors()` computes the iroh descriptor from the endpoint's
  current addresses; `descriptor()` caps/normalizes and validates via core
  `validate_basic`. Direct addresses reject IPv4-mapped wildcards and port 0.
- **CLI**: `serve` prints the same iroh-fallback warning as pair host/join.
- **Strictness**: `InvitePayload` also rejects unknown JSON fields; relay URL host shape
  is validated in core; MCP status `protocol_version` reports 2; THREAT_MODEL wording
  notes the accepting side reads (and does not trust) one frame before channel checks;
  main spec pairing section updated inline to protocol v2.
