# Peergent Transparency & Metadata-Leak Audit (M4 Phase 4)

**Status:** shipped in `v0.1.0-alpha.4` (M4 engineering preview; **not independently
audited**, external audit/bug bounty remain open pre-public-launch; M4 Phase 4 baseline).
M5A1 `calendar_caldav` additions below are on branch `m5a1-caldav-connector`
(unreleased/in review) and are not part of the tagged baseline.
**Scope:** every surface in the current codebase that can see message content,
credentials, prompts, or metadata. This page is an evidence map, not a marketing claim:
same-UID host/terminal attackers, keyloggers, a compromised OS, and external security
audit coverage remain explicit residuals (see `THREAT_MODEL.md`). No Spaces/share-link/
artifact-hosting features exist yet; when M5 adds them this page must be extended before
release.

Legend for closed approval hold/deny codes used below and in approval cards/JSON:
`flagged_inbound` (current-turn deterministic flags), `tainted_context` (durable sticky
latch after a flagged message, including benign follow-up), `rule_of_two` (human-authored
template selected after a completed sensitive calendar read in the same turn),
`human_approval_required` (ordinary untrusted free-text hold), `reviewer_ask` /
`reviewer_error` (tightening-only triage). Cards and JSON display the raw closed code;
there is no hidden prose.

## 1. Who can see what — consolidated matrix

| Surface / observer | Can see content | Can see metadata | Controls | Evidence |
|---|---|---|---|---|
| **Direct TCP / hybrid PQNoise peer** | The paired peer receives message envelopes (parts, template text, approvals that were explicitly sent). | IP/port, timing, frame sizes, relationship/generation IDs inside authenticated encrypted channel; peer endpoints known to counterpart. | Protocol v3 hybrid PQNoise (`X25519MLKEM768` + ML-KEM-768, hybrid ML-DSA-65+Ed25519 signatures/channel auth); free text only after human approval/local TTY; template auto-send only via deterministic policy; no plaintext on wire. | `transport_contract`, `m1_flow`, `pairing_transition_flow`, `legacy_v3_flow`, `template_flow`, `taint_flow`. |
| **iroh QUIC/TLS peer + n0 relay/discovery** | Paired peer only (QUIC/TLS `X25519MLKEM768` required); relay forwards encrypted QUIC/TLS packets and control frames, no plaintext envelope. | n0 DNS/PKARR publishes endpoint id + direct/relay addresses; relay sees endpoint IDs, IP addresses, timing, packet sizes, connection graph; `--no-iroh` disables iroh incl. discovery; custom relay performs no discovery. | Hybrid TLS group enforcement; ALPN `/3`; DNS/TLS relay roots; no message content in relay logs/audit. | `transport_contract::iroh_*`, `iroh_contract`, `THREAT_MODEL` transport section. |
| **Postbox blind store-and-forward relay / plain-TCP observer** | No plaintext, keys, agent IDs, relationship IDs, message parts or template text. | Routing ID (16 B, rotates daily, reveals window grouping by polling), deposit ID (random idempotency key), ciphertext length/expiry/record count, client IP/timing/polling cadence; plain TCP in reference relay (TLS/QUIC postponed to M6 Concierge). | X25519/XChaCha20-Poly1305 sealed record (classical residual; v3 hybrid envelope inside), low-order key rejection, quota/tombstone/TTL caps, no content in audit/logs; template queue commit/drain and connector consume fences re-check taint/turn/read at their transactional checkpoints (human-approved queued drafts are not revoked by later taint; approval only fences claim/latch snapshot). | `postbox_flow`, `postbox` crate tests, `quick_reply_store` fences, `THREAT_MODEL` Postbox table. |
| **ACP harness (`opencode acp`) + provider** | Linux sandboxed harness sees the human task + latest peer message + draft prompt (by design sent to configured model provider); harness stdout becomes a held/denied draft only. Harness never sees vault/connector grants, raw rules, MCP tokens, or send authority. | Sandboxed process gets scoped proxy URL containing per-run egress proxy token; `/proc/self/mountinfo` shows host paths for runtime/CA/proxy mounts; network allowlist/proxy observes provider hostnames, timing, bytes; local proxy/relay audits closed event codes only. | Linux bubblewrap + seccomp + strict CONNECT allowlist (public CA/host:443), OpenCode v2 SQLite read-only credential staging (no OAuth/metadata), per-run systemd user scope + tmpfs workspace/RLIMIT_FSIZE, deny-all ACP permissions, fixed env; macOS fails closed (Phase 1b parked). | `acp_daemon`, `acp_runtime`, `sandbox_escape`, `acp` crate tests, `acp_egress*` audits. |
| **Broker / reviewer model provider** | Configured provider receives broker prompt: up to 16,000 chars of latest peer text, task, listed rules, listed quick-reply text/label, and calendar free/busy slots from the connector path after a granted read (legacy `connector_mode=off` synthetic stub/embedder slots are capability/taint/turn/span-gated without a grant; PROTOCOL §20); reviewer receives peer text, draft, origin, deterministic flag codes (tightening only). | Provider endpoint sees API key headers (from process env only, never audit/log/status), request timing/size, model name, optional validated extra headers (values redacted); no connector vault secret/catalog path/status JSON. | API keys only from env; extra headers validated/redacted; reviewer never authorizes; free text always held; broker tool denied under hostile/sticky taint and after turn changes; sensitive read in an unflagged turn forces template egress to `rule_of_two` human approval; audit never includes peer/draft/template text or slots. | `broker_flow`, `taint_flow`, `connector_flow`, `template_flow`, `submission_policy`, `connector_action_contract`. |
| **Connector vault / worker / `calendar_http` and (M5A1 branch `m5a1-caldav-connector`, unreleased/in review) `calendar_caldav` providers** | Only `connector-worker` and human CLI `sync/link/revoke-account` decrypt vault secrets. `calendar_http` provider receives `Authorization: Bearer <secret>`; `calendar_caldav` provider receives `Authorization: Basic <base64(username:password)>` (a reusable app password, possibly broader than free-busy) plus only the XML free-busy time-range request; both see requests from worker IP and never see daemon/grant state. The daemon never gets the secret/username. | Provider sees IP/UA/timing/requested window and, for CalDAV, the Basic credential (use a dedicated app password); daemon sees catalog metadata (`account_handle`, kind, label, endpoint host, scopes, created time — no username/path), grants/uses (counts, hashes, turn id), free/busy slots returned to broker; status/doctor/CLI diagnostics expose counts/flags only (no paths/secrets/raw errors/accounts list). | Argon2id v0x13 + XChaCha20-Poly1305 vault (0600/0700, lock/atomic), separate 0600 passphrase file worker/human only, worker Unix socket 0600/token constant-time/peercred, public-DNS/HTTPS/443/SSRF-safe resolver/no redirect/no env proxy, strict bounded JSON or strict bounded UTF-8 VFREEBUSY parsing per kind, grant caps/TTL/uses/no-refund, one-use plan/consume/execute, atomic turn/taint checks, zeroized in-memory Basic header construction. | `connector_contract`, `connector_flow`, `connectors` CLI tests, `sealed_contract`, connector backend unit tests, `THREAT_MODEL` Phase 3 + M5A1 addition. |
| **Connector emergency stop (M5A1b branch `m5a1b-connector-emergency-stop`, unreleased)** | State/lock files beside vault (`connectors/state.v1`, `stop.lock`) contain enabled flag, generation, nonce (redacted from Debug/status/audit/logs), timestamp; human-only disable/enable TTY cards; new audits `connector_switch_disabled`/`connector_switch_enabled` closed keys (generation, grants_revoked, already flags, repaired_corrupt_state); grant create/finalize/revoke/superseded audits atomic in SQLite. | Same-UID can read/edit state/lock and vault/passphrase (existing same-UID residual); old binaries ignore state.v1 (DB revocation/partial fallback copy); local stop does not revoke provider creds; in-flight egress may reach provider; rollback failure residual may remain usable when Enabled+account+lock valid (retry copy). | Occupies shared/exclusive stop gates, verifies lock inode at final decisions, epoch `(generation,nonce)` revalidation, no KDF/network under stop lock, host-only daemon for stop/revoke, worker nonce/tombstone/slot checks, broker checkpoints, atomic audited store tx, CLI fail-closed/no-spawn check/link/grant, additive read-only status/doctor/MCP/web fields, web "Stopped" badge and switch labels. | `stop`/vault/worker unit, `connector_contract`/`chaos`/`malformed`, `m4_phase3_store`, daemon/broker hooks, `connectors_stop` CLI, `read_api`/`mcp_contract`, frontend tests. |
| **Local CLI / web UI / MCP host agent** | Human CLI/web session sees full local transcript, held draft content, rules, templates, connector accounts (label/host/scopes), pending approvals. MCP host agent sees: peers (incl. endpoints/IDs), pending approval metadata (content-free: ids/hash/trigger/status/capability/data classes), and `peergent_list_templates` exact text/label/limits (templates deliberately not secrets). MCP never sees peer raw messages, held draft content, rules, reviewer prose, connector accounts/grants/worker. | Local CLI `status`/`doctor` include data dir, device id, peer ids/endpoints, modes, counts, connector diagnostics counts, audit entries. Web API paths include peer/approval/template/pairing IDs; a user-configured reverse proxy (`--public-url`) may log paths (see §2). MCP status includes `agent_id`/`display_name`/`key_generation`/`protocol_version` plus counts/modes (never peer text, drafts, rules, or secrets); hooks emit counts-only messages. | Human-only mutations require TTY + exact confirmation or loopback web session (cookie/Host/Origin/CSRF); MCP `AgentHandle` restricted facade, exactly six tools, no approve/send-local/rule/connector mutation methods; hooks read-only query_only DB + counts only; wrappers/hooks/plugins unset `PEERGENT_CONNECTOR_PASSPHRASE_FILE`; bootstrapped web auth one-time token/HttpOnly/SameSite=Strict. | `cli` tests, `connectors` CLI tests, `web` security/read_api/templates/authority tests, `mcp_contract`, `static_bundle`, `adapters` hook tests, `transparency_flow`. |
| **OS / local filesystem / SQLite / audit** | Local OS user can read local SQLite (messages, drafts, templates, rules), connector metadata/catalog, identity keystore ciphertext, config, and (same UID) 0600 vault/passphrase/worker runtime dirs; plaintext is not encrypted at rest in SQLite (existing residual). | Local DB/audit contain closed event details (IDs, counts, hashes, closed codes, turn id, grant/use ids); no secrets/passphrases/peer text/template text/slots in audit; local files have 0600/0700 where private; audit append-only hash chain; SQLite WAL/shm sidecars possible. | Keystore/vault encryption, owner-only perms, audit hash chain, no secrets in argv/env/logs/errors; hooks read-only; same-UID/DB tamper remains documented residual. | `identity_lifecycle_flow`, `sealed_contract`, `m4_phase*_store`, `transparency_flow`, `connector_contract`. |

## 2. Metadata-leak audit notes and residuals

- **Web API path IDs (proxy logs):** `/api/peers/{peer}`, `/api/approvals/{id}`,
  `/api/templates/{choice_id}`, `/api/pairing/sessions/{id}` contain IDs in URL paths.
  The local server has no access log, but `--public-url https://...` explicitly trusts a
  user reverse proxy, which may log request paths. Peer/approval/template IDs are not
  message content or secrets, but operators who consider local identifiers sensitive must
  protect/redact proxy logs or keep the default loopback-only deployment.
- **Invite payload:** `peergent://pair#...` carries the invite code (relationship id,
  inviter public identity, endpoints) inside the URL fragment (not sent in HTTP requests
  by browsers, but visible to whoever sees the pasted link). Treat invites like one-time
  credentials until consumed; no share-link hosting exists in this phase.
- **Local status/doctor/CLI output:** `peergent status/doctor` and connector account
  listing intentionally expose local data dir, device id, peer endpoints/IDs, labels/hosts
  for local operators. Connector diagnostics (`connectors` object) never include paths,
  secrets, raw errors, or account list; audit JSON returned locally never contains peer
  text, draft/template text, calendar slot contents (window bounds and slot count only),
  vault secrets/passphrases, provider bodies, or local paths.
- **MCP exposure:** peers/endpoints, pending metadata, template exact text/label are
  visible to the host agent by design (templates are not secrets; selection steering is a
  documented residual). MCP never receives raw peer messages, held draft parts, rules,
  reviewer prose, connector accounts/grants/worker state, or mutations beyond draft
  submission/typed-template selection.
- **ACP proxy token/mountinfo:** the per-run egress proxy URL containing the scoped token
  is visible to the sandboxed harness via proxy environment variables; `/proc/self/mountinfo`
  shows host paths used for runtime/CA/proxy mounts (not file contents). Mounts are
  narrow/read-only or `--perms 0600` seed files; host TLS private directories are not
  mounted. macOS ACP remains fail-closed.
- **Relay/discovery metadata:** n0 iroh discovery publishes endpoint IDs/addresses; iroh
  relays see QUIC/TLS traffic metadata; Postbox relay sees routing/deposit IDs, sizes,
  timing, IPs (see matrix). `--no-iroh` avoids iroh; default n0 relay dependence is a known
  M6 item. Traffic analysis is not hidden by hybrid PQ crypto.
- **Connector emergency stop (M5A1b branch `m5a1b-connector-emergency-stop`, unreleased):** disable permanently revokes local grant rows and blocks new-binary daemon/broker/worker/CLI check/link/grant paths plus direct worker sockets; enable never restores grants and revokes residual rows. Local-only: provider-side credentials are not revoked (remote revocation deferred to Google OAuth slice, local-first contract); old binaries ignore state.v1 (durable stop depends on DB grant revocation; if host daemon/DB open fails disable still writes Disabled state and returns a partial error with passphrase-removal/process-kill fallback); in-flight egress already on the wire may reach provider and is discarded without refund/used audit; rollback-failure residual may remain usable only if switch Enabled, account exists and lock valid (operator retries disable/revoke-account). External audit/live bug bounty remain open.
- **Connector provider credential residual (M5A1 `calendar_caldav`, branch
  `m5a1-caldav-connector`, unreleased/in review):** CalDAV uses a reusable HTTP Basic
  app password, not a scoped OAuth token; the provider sees that credential on every
  request and it may be broader than free-busy. Use a dedicated app password where
  supported, and revoke/rotate it manually at the provider. Local `revoke-account`/
  `revoke-grant`/vault removal is local-only and does not revoke provider-side access.
  No live provider was tested (local fake loopback servers only); ICS/OAuth, discovery,
  redirects, and a new global connector toggle are out of M5A1 scope; mixed vaults with
  CalDAV accounts are rejected wholesale by older binaries. External audit/live bug
  bounty remain open pre-public-launch.
- **Fuzz/supply-chain scope note:** `cargo deny` covers the workspace `Cargo.lock`
  (rusqlite 0.44/libsqlite3-sys 0.41/SQLite 3.55.0 patched RUSTSEC-2026-0459); the
  workspace-excluded local-only `fuzz/Cargo.lock` and `web/bun.lock` are separate
  dependency inputs and are not claimed as covered by that gate.

## 3. Automated evidence (exact coverage; do not overread)

- `crates/peergent/tests/transparency_flow.rs`: synthetic canary sweep over allowed
  human surfaces (pending approval draft text, peer transcript, intentionally visible
  MCP template text) versus forbidden surfaces: content-free MCP `AgentHandle` pending
  metadata, every read-only `AgentHandle` accessor (`list_peers`, quick-reply policy,
  Postbox counts, connector status, audit verify, identity metadata),
  `connector_diagnostics`, and `audit_events`, plus peer/draft/template/secret/vault
  passphrase/account-handle/local-path canaries. It does **not** spawn the CLI binary or
  HTTP web server itself; those surfaces are covered by their own suites below.
- `crates/peergent-mcp/tests/mcp_contract.rs`: JSON-RPC `peergent_pending` metadata never
  contains held draft text; `peergent_list_templates` returns exact template text by
  design; tainted-conversation template invocation holds `tainted_context` without
  leaking template text into pending metadata.
- `crates/peergent-cli/tests/connectors.rs` and `cli.rs`: PTY/CLI connector
  link/sync/revoke/check/status/doctor outputs and audit details never contain the
  synthetic vault secret, vault passphrase, or (for `doctor.connectors`) the data-dir
  path; ACP doctor/credential-store tests assert no secrets leak.
- `crates/peergent/tests/taint_flow.rs`: audit events contain no template text or
  connector secret (only closed codes, ids, counts, request window bounds, and
  `turn_message_id`); no outbound message on `rule_of_two` hold; persisted flags/latch
  survive reopen; mid-call taint/turn discard.
- `crates/peergent/tests/connector_flow.rs`: mock connector returns a distinct slot
  (`start_ms: 1501`, `end_ms: 2502`, `busy: true`) inside request bounds 1000..7000;
  audit text is asserted free of `"start_ms":1501`, `"end_ms":2502`, and `"busy":`
  (only request window bounds and slot count are recorded).
- `crates/peergent/tests/transparency_flow.rs` plus `static_bundle`/adapter hook tests,
  `postbox_flow` plaintext-marker tests, `acp` env/mount tests, and `web` security/
  read_api/templates/authority tests cover the remaining adapter/hook/Postbox/ACP/web
  surfaces.
- **Display-only residual:** CLI `serve` inbound JSON and web message views recompute
  `inbound_flags` from the message parts for advisory display, while daemon/store policy
  uses persisted flags + latch + turn fences; an operator comparing UI flags after a
  detector change should treat server policy decisions/audit as authoritative.
- `docs/security/2026-12-30-m4-chaos-evidence.md` records supply-chain/fuzz/chaos scope
  and honest limits.
