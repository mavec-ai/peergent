# Peergent

**Connect your AI. Get things done together.**

**Peergent** (Peer + Agent) is an open-source, local-first **trust daemon** that lets your
personal AI agent collaborate with the agents of people you trust — for work and life.
Every relationship is 1:1, end-to-end encrypted, and **human-approval-only free-text
outbound**: only an exact human-typed local message or a human approval on the exact
stored draft hash can send free text; human-authored typed templates can auto-send only
through deterministic template policy (flags/taint/turn/read holds). No model, reviewer,
rule, mode, MCP caller, or harness can authorize a free-text send.

> **Status: `v0.1.0-alpha.4` — M4 engineering hardening preview (M1–M4 delivered;
> schema v12/epoch 5; protocol v3 wire and six MCP tools).** **Not independently audited;
> no live bug-bounty program is running.** External independent audit + live bug bounty
> remain open pre-public-launch items
> ([audit binder](docs/security/2026-12-30-m4-audit-readiness.md),
> [bug-bounty prep draft](docs/security/2026-12-30-m4-bug-bounty-prep.md)). M4 includes
> structural free-text send authorization, Linux ACP sandbox/egress/containment, typed
> quick replies, connector vault/privilege-separated worker/typed calendar grants,
> taint-aware Rule of Two, transparency/metadata-leak audit, fuzz/chaos/supply-chain
> evidence, offline deterministic eval/adaptive harness, prompt-boundary hardening,
> internal binary red-team rounds, and independent Linux ACP sandbox verification.
> Phase 1b macOS ACP microVM parked (macOS fail-closed); ML classifier deferred; Windows
> unsupported. Historical per-phase notes below may still say "on branch/unreleased";
> those features are shipped in `v0.1.0-alpha.4`.
> Core pairing, encrypted messaging, human-approval-only free-text outbound policy (Phase 2 typed templates follow deterministic policy), inbound
> verification, MCP server, CLI, the iroh QUIC transport backend (NAT traversal, relay
> fallback, multi-endpoint invites), broker wiring (`peergent ask`, optional auto-draft,
> consent-aware calendar free/busy stub, trust-preset consent), an optional **ACP runtime
> adapter** (`peergent ask --runtime acp` with process-isolated external harnesses),
> **deterministic inbound prompt-injection defenses** (flagged inbound messages suppress
> auto-draft, disable broker calendar tools, and force human review for untrusted drafts),
> **Postbox offline store-and-forward** (optional blind relay; direct-first with explicit
> `Queued` outcomes, end-to-end sealed records with rotating routing IDs, durable SQLite
> outbox, retry/backoff, idempotent deposit/ack/dedupe, bounded TTL/quotas,
> revocation/generation-pinning, recipient poll/auto-draft parity, and CLI/MCP status),
> and **protocol v3 hybrid post-quantum cryptography (M3 Task 1)** — hybrid PQNoise TCP
> (`X25519+ML-KEM-768`), iroh `X25519MLKEM768` enforcement, mandatory hybrid responder
> channel authentication, hybrid Ed25519+ML-DSA-65 signatures on invites/pairing/envelopes,
> legacy fail-closed/re-pair and display-only history), **M3 Task 2 identity/trust
> lifecycle** — root-anchored key generations with dual rotation certificates, peer root
> pinning and rollback/same-gen/skip/partial-reuse rejection, keystore v3 with persistent
> v1 provenance, passphrase/recovery-code encrypted backups, authenticated multi-device
> enrollment with required `--expect-agent` pinning, local device revocation/rotation),
> **M3 Task 3 rule & approval UX with deterministic core** — NL rule previews with exact
> confirmation cards, tailored 2–3 option per-connection setup (at most one confirmed),
> chat-native exact-hash approvals with deny/drop paths, read-only standing-rule
> suggestions requiring explicit 7-day preview+confirmation, and explicit bounded
> Reply-watch jobs with human-visible `audit list` — **M3 Task 4 local web human control
> plane** — loopback-only authenticated `peergent web` (one-time link in URL fragment, TTY
> `link` reissue, strict Host/Origin/CSRF/CSP, embedded React UI) with Connections +
> Conversation transcript, copy-only "Ask your agent about this" prompt handoff, Approval
> center (full draft/hash, exact-hash approve with optional note, deny/drop), per-connection
> Settings (detach/re-attach, revoke, preset, rule preview/confirm/edit/reject/setup/
> suggestions/history/delete, bounded Reply-watch jobs), pairing host/join with multi-frame
> QR + both-sides SAS confirmation, Activity audit/verify, and System doctor — and **M3
> Task 5 harness adapters, best-effort wake, and onboarding** — backed-up/idempotent
> `peergent setup <agent>` (OpenCode plugin v2, Claude Code merged hooks/MCP + static
> plugin bundle, Codex merged hooks/config, Gemini CLI legacy extension, Antigravity
> native plugin), read-only counts-only `peergent hook`, and total read-only adapter
> diagnostics in `peergent doctor` — are implemented and tested; adapters add no
> MCP/protocol/schema authority and TCP remains available via `--no-iroh`. M3 exit gate
> met and released as `v0.1.0-alpha.3`.
>
> **M4 Phase 0 on branch (unreleased):** structural free-text send authorization
> (`LocalInteractive` exact TTY send or `HumanApproval` on the exact draft hash only;
> Phase 2 adds deterministic `TypedTemplate` policy);
> reviewer is tightening-only triage (`deny`/`ask`, prompt v2, never authorizes); Direct/
> Mediated outbound semantics are removed (stored mode is storage-only and hidden);
> MCP is exactly five tools with content-free pending metadata and a restricted
> `AgentHandle`; rules remain for other consent/tool surfaces but never authorize sends;
> untrusted submissions are limited to 10 per 60 s per relationship, pending approvals
> capped at 20/peer and 100 global, identical pending drafts coalesce, and MCP supports
> optional `idempotency_key`; schema **v9** is a downgrade guard with legacy pending
> approvals/outbox authority normalised or cancelled; `devices join --expect-agent` is
> required with typed rejection/unavailable errors; provider `max_tokens` overrides and
> validated `PEERGENT_LLM_EXTRA_HEADERS`; F-06 Indonesian token-flag precision; bounded
> drop-on-full `serve`/`pair` display output (N-01); audit/error hygiene stores closed
> codes instead of provider bodies/stderr/reviewer prose. Redacted red-team baseline:
> [`docs/security/2026-12-29-redteam-alpha3.md`](docs/security/2026-12-29-redteam-alpha3.md).
>
> **M4 Phase 1.5 (delivered on `m4-security-hardening`):** strict Linux-only
> bubblewrap sandbox + seccomp + per-run authenticated egress proxy/relay for
> OpenCode ACP, OpenCode v2 SQLite credential staging, narrowed AppArmor
> profile/installer for Ubuntu 24.04, per-run systemd user-scope CPU/memory/PID
> containment, size-capped tmpfs workspace + RLIMIT_FSIZE, fail-closed macOS
> (`opencode_loopback_incompatible`) and unsupported harnesses, `doctor`
> `acp_sandbox`/containment/AppArmor-profile diagnostics. **Deferred (not shipped in
> Phase 0/1/1.5):** macOS microVM backend (Apple Containerization, parked as Phase 1b
> with entry criteria); **ML classifier explicitly deferred/out of current M4 scope after
> the 2026-12-30 non-classifier defense research/decision** (see
> [`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`](docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md)
> and audit binder [`docs/security/2026-12-30-m4-audit-readiness.md`](docs/security/2026-12-30-m4-audit-readiness.md)).
> Phase 2
> typed quick replies/templates (schema v10, `peergent_list_templates`, returning MCP to
> six tools), Phase 3 connector credential vault/privilege separation (schema v11), and
> Phase 4 taint-aware Rule of Two + M4 exit hardening (schema v12/epoch 5) are delivered
> on the branch as summarized below. M5A1 (branch `m5a1-caldav-connector`, unreleased,
> in review) adds real CalDAV free-busy (`calendar_caldav`); ICS subscription and Google
> Calendar OAuth remain planned M5 follow-ups. The reference Postbox relay is an
> in-memory plain-TCP service for local/private testing; the deployable durable/TLS/QUIC/
> admission-controlled **Concierge** service is M6 (same protocol). Also not included:
> ICS/Google Calendar OAuth connectors, shared Spaces, ML classifier model (explicitly deferred/not planned in current scope), hybrid PQ Postbox record sealing,
> multi-device message/roster sync or cloud escrow/remote wipe, web identity/key/device
> management, SSO/SCIM/DLP/SIEM/MDM, or audited crypto dependencies. See
> [docs/ROADMAP.md](docs/ROADMAP.md).
> **M4 Phase 2 (delivered on `m4-security-hardening`, unreleased):** typed quick replies
> with schema **v10** (`SCHEMA_VERSION=10`, `POLICY_EPOCH=3`,
> `description=quick_replies_only`) and six MCP tools. Humans create immutable exact-text
> per-relationship templates only through local CLI (`peergent templates create/list/revoke`)
> or the local web UI; host agents/broker may only select a `choice_id` via
> `peergent_list_templates`/`peergent_send_draft`. Deterministic policy auto-sends only an
> unflagged inbound reply within use/expiry limits (max uses 1–10 default 1, TTL 1–168 h
> default 24 h, caps 10 active/relationship + 50 global) and no pending approval/automatic
> chain/in-flight use; flagged inbound turns hold as ordinary approvals with provenance; a
> durable compare-and-clear latch plus persisted inbound flags gate quick replies; ACP is
> excluded; reviewer triage never runs on the template path; revoke is immediate/idempotent
> and Postbox copies move to `withdraw_pending`. `peergent_status` reports
> `outbound_policy: "quick_replies_only"` with closed `outbound_policy_detail`. Free-text
> drafts remain held for human approval exactly as in Phase 0. Residuals are explicit in
> `docs/THREAT_MODEL.md` and PROTOCOL §18 (selection steering, template text visible to
> the host agent/provider, conservative no-refund uses, best-effort Postbox withdrawal).
> Phase 0 historical notes below that say schema v9, five MCP tools, or
> `outbound_policy: "human_approval_only"` are superseded by the Phase 2/3/4 summaries
> above (current schema v12/epoch 5, six MCP tools with sticky taint + Rule-of-Two holds).
>
> **M4 Phase 3 (delivered on `m4-security-hardening`, unreleased):** connector credential
> vault + privilege-separated worker + typed `calendar.freebusy.read` action with schema
> **v11** (`SCHEMA_VERSION=11`, `POLICY_EPOCH=4`, `description=quick_replies_and_connectors`).
> Connector secrets live only in `<data_dir>/connectors/vault.v1` (0600, 0700 dir) sealed
> with Argon2id v0x13 pinned params + XChaCha20-Poly1305 under domain
> `peergent-connector-vault-v1`; an independent 0600 passphrase file
> (`PEERGENT_CONNECTOR_PASSPHRASE_FILE`, default `<data_dir>/connectors/passphrase`) is
> read only by the hidden `peergent connector-worker` and human CLI `connectors
> link/sync/revoke-account`. The worker owns vault decryption, account handles, and the
> SSRF-safe reference `calendar_http` free/busy egress over an authenticated Unix socket
> (protocol v1 frames, constant-time 64-hex token, one-use hashed actions, bounded
> pending/tombstones/threads, stdin-lifeline cleanup, idle timeout, Linux peer-UID check).
> Humans link/revoke accounts and preview/create/revoke bounded per-relationship grants
> only via TTY CLI (`peergent connectors accounts|sync|link|revoke-account|grant|grants|
> revoke-grant|check`); one active grant per `(relationship, action)`, TTL 1–168 h
> (remaining ≥60 s), max uses 1–100, max window 1–744 h, atomic consume-before-execute
> with no refunds and fresh post-execute re-check. The broker uses the connector path
> per query whenever connector mode is active (long-lived daemons flip from off to
> `vault_worker` when vault/passphrase files appear; no stub fallback; worker failures
> fail closed). `status`/doctor/MCP/web expose closed connector metadata only (no paths/
> secrets/raw errors); MCP remains exactly six tools with read-only
> `AgentHandle::connector_status()`. Residuals: process separation is not a same-UID
> boundary; Google Calendar OAuth, ICS subscription, multi-device vault sync, web grant
> management, and MCP connector tools remain M5. Full contract: PROTOCOL §19 and
> THREAT_MODEL.
>
> **M5A1 addition (branch `m5a1-caldav-connector`, unreleased; in review):** adds the
> real `calendar_caldav` free/busy connector using RFC 4791 `free-busy-query` REPORT
> over HTTPS Basic auth. The existing sealed secret field holds one visible-ASCII
> `username:password` line (split at first colon; no schema/catalog/vault-version
> change); the worker builds the Basic header in memory and routes by kind with zero
> network for unknown kinds. Request/response policy matches M4: public DNS/HTTPS/443,
> pinned addresses, no redirects/proxy/retries, 2s/4s/7s timeouts, identity encoding,
> 256 KiB cap, strict `text/calendar` MIME and bounded VFREEBUSY parser (no XML
> response parsing; VEVENT/207 multistatus/recurrence properties rejected (at VCALENDAR header or inside VFREEBUSY); >256
> coalesced busy intervals fails closed). CLI: `peergent connectors link --kind
> calendar-caldav --endpoint https://<dav-host>/<collection>/ --label ... --secret-file
> ...`. **Provider/credential caveats:** CalDAV uses a reusable Basic app password that
> may be broader than free-busy — use a dedicated app password where supported; local
> `revoke-account` does **not** revoke provider-side access, so revoke/rotate it manually
> at the provider. Credentials are visible ASCII only; live providers were **not** tested
> (local fake servers only); expected-compatible families include Nextcloud, Radicale,
> SabreDAV/Baikal, Fastmail and similar hosted or self-hosted servers (no compatibility
> guarantee); Google CalDAV free-busy is unsupported (OAuth Calendar API deferred); iCloud
> needs the concrete collection URL; servers returning 207/multistatus are rejected; no
> discovery/PROPFIND/redirects/ICS/OAuth/global toggle. Old binaries reject a mixed vault/
> catalog containing CalDAV (`vault_corrupt`/`catalog_corrupt`) until it is removed;
> existing HTTP-only vaults remain compatible with old and new binaries. Schema v12/epoch 5, protocol v3, six MCP tools,
> and `calendar_http` backend/worker behavior are unchanged (CLI pre-TTY validation
> applies to both kinds). M5 is not complete; external independent
> audit and live bug bounty remain open pre-public-launch items (not claimed complete).
>
> **M4 Phase 4 (delivered on `m4-security-hardening`, unreleased):** taint-aware Rule of
> Two + M4 exit hardening, schema **v12** (`SCHEMA_VERSION=12`, `POLICY_EPOCH=5`,
> `description=taint_aware_rule_of_two`). Sticky conversation taint (durable
> `relationship_flag_latches`) now gates broker/legacy calendar tools, auto-draft,
> template offers/auto-send, and free-text/ACP holds; persisted inbound flags are
> authoritative (unioned with current detector flags, fail closed on corrupt/missing);
> connector and quick-reply uses carry a pinned `turn_message_id` so a broker run that
> reads calendar data cannot auto-send/queue a template in the same turn (held
> `rule_of_two`, no use consumed) and a newer inbound mid-run yields `turn_changed`
> instead of acting on stale context; human approval never clears sticky taint except a
> `flagged_inbound` hold tied to the latch (explicit `flags clear` or local compose
> resets). Adds `peergent_core::taint` truth-table policy, transparency/metadata-leak
> audit ([`docs/TRANSPARENCY.md`](docs/TRANSPARENCY.md)), fuzz targets/seeded malformed
> loops/chaos evidence, patched bundled SQLite via rusqlite 0.44
> (`libsqlite3-sys 0.41`, SQLite 3.55.0, closes RUSTSEC-2026-0459), `cargo deny` CI
> supply-chain job, and redacted M4 exit evidence. Protocol v3 wire and six MCP tools are
> unchanged; no tag; residual limits in PROTOCOL §20 / THREAT_MODEL Phase 4.
> **M4 exit-closure hardening (on `m4-security-hardening`, unreleased):** 2026
> non-classifier defense research memo + explicit classifier deferred decision,
> audit-readiness binder mapping controls/residuals to OWASP LLM01:2026 and OWASP AI
> Agent Security Cheat Sheet, sanitized untrusted model-bound peer rendering, and
> per-run random nonce broker delimiters (PROTOCOL §21; no protocol/schema/MCP change).
> Adds the offline deterministic eval/adaptive red-team harness
> (`crates/peergent-eval`, evidence in
> [`docs/security/2026-12-30-m4-adaptive-eval-evidence.md`](docs/security/2026-12-30-m4-adaptive-eval-evidence.md))
> and draft bug-bounty preparation
> ([`docs/security/2026-12-30-m4-bug-bounty-prep.md`](docs/security/2026-12-30-m4-bug-bounty-prep.md),
> not live). Windows is an explicitly unsupported target (not a gate item). M4 exit
> gate remains open (external audit + live bug-bounty program; Phase 1b parked); no
> tag.
> Do not treat this alpha as production security software.

> **M5A1b addition (branch `m5a1b-connector-emergency-stop`, unreleased, on top of merged M5A1):** human-only `peergent connectors disable` / `emergency-stop` and `enable` / `resume` write fail-closed `connectors/state.v1` + `stop.lock`, permanently revoke every active grant row atomically with per-grant audits on disable, never restore grants on enable (residual rows revoked first), gate daemon/broker/worker/CLI check/link/grant, and harden `revoke-account` (grants first, second audited pass, lazy connector env) with additive read-only status/doctor/MCP/web switch fields. Pre-existing vaults without state require human enable; old binaries ignore `state.v1`; local-only (provider credentials are not revoked). See PROTOCOL §19 M5A1b and THREAT_MODEL/TRANSPARENCY.


Peergent is an independent project, not affiliated with or endorsed by Meta. References to
Muse Network are comparative only; no Meta code, names, or assets are used.

## Why

Your coding and personal agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, Antigravity
CLI, any MCP client) live in silos. When you plan something with another person, you become the message
bus: copying availability, preferences, and context between assistants — often sharing
more than needed.

Peergent gives each person a daemon that can talk to another person's daemon with:

- **1:1 pairing** via a single-use signed `prg3` invite (protocol v3, multi-endpoint,
  hybrid Ed25519 + ML-DSA-65 signature, max 32 KiB) and a mutual SAS code (6 digits + 2
  words, v3 domain) with an explicit host/invitee completion ack. Re-pairing an existing
  peer warns both humans before SAS confirmation when pinned keys/generation change, and
  live peers pin root keys to reject root substitution, rollback, same-generation swaps,
  partial key reuse, and skipped rotations.
- **Self-sovereign identity lifecycle:** `identity rotate` generates fresh operational
  Ed25519/X25519/ML-DSA-65/ML-KEM-768 keys under a stable root-anchored `agent_id` with
  root-signed + previous-generation co-signed certificates and revokes local links/device
  records; `devices enroll`/`devices join` add a new device via a one-time `dev1` code,
  dual human SAS confirmation, explicit code-phishing warnings, and a signed hybrid
  enrollment transcript (TCP-only, no server). `devices join --expect-agent <prg_...>` is
  **required** (canonical agent id validated before any listener/state change); an
  identity mismatch rejects the claimant with a typed `DeviceEnrollmentRejected` error
  while the join stays alive and its code unused, and dial/timeout/closed/iroh failures
  map to typed `DeviceEnrollmentUnavailable` (a stolen code with a blind human
  confirmation can no longer bind the device to the attacker's identity). `devices revoke` is local rotation +
  manual peer re-pair (no remote wipe/cloud escrow); encrypted backups use a distinct
  passphrase or a 24-word 138-bit recovery code (`PEERGENT_BACKUP_SECRET`) with strict
  pre-KDF header/KDF bounds; no sync/fan-out or per-device messaging keys. Keystore v3
  preserves v1/v2 read support and `legacy_v1_derived` root warnings.
- **Transport choice, hybrid post-quantum, end-to-end verified**: PQNoise
  `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` over TCP (clatter + ML-KEM-768
  adapter) for local/LAN/offline, plus an **iroh 1.7 QUIC backend** (NAT traversal, hole
  punching, blind relay fallback, optional n0 discovery) that requires the
  `X25519MLKEM768` TLS group immediately after handshake, uses the Ed25519 identity as
  the iroh endpoint id, pinned four-key identities, and hybrid-signed v3 envelopes.
  Every connection (both transports) must pass mandatory responder hybrid channel
  authentication before the dialer sends an invite secret or envelope; pairing
  transcripts and SAS bind a per-connection channel binding (Noise handshake hash or TLS
  exporter v3). Invites carry multi-endpoint descriptors (`tcp` and `iroh`) and dialing
  races reachable endpoints with channel auth per attempt, falling back between iroh and
  TCP. Use `--no-iroh` for strict TCP-only/offline operation.
- **Offline delivery via Postbox (M2 Task 6, optional)**: direct TCP/iroh delivery
  always runs first. When a peer is unreachable and `PEERGENT_POSTBOX_URL=tcp://host:port`
  is configured, the signed envelope is sealed end-to-end (ephemeral X25519 +
  XChaCha20Poly1305, AAD binding routing/deposit IDs, expiry, and ephemeral pub; key context
  binding agent/relationship/generation IDs) into an opaque relay record with a rotating
  24 h routing ID and random deposit ID, then durably committed in one SQLite
  transaction (local message + `postbox_outbox`, and approval finish for approvals; the
  outbox table was added in schema v6, and overall schema is v9) and
  returned as `Queued` (`SubmitOutcome`/`ResolveOutcome`/`BrokerDraftOutcome`; `Queued`
  means durable local outbox/relay acceptance, not recipient receipt). The relay sees no
  keys, plaintext, agent IDs, relationship IDs, or parts, and cannot forge records: sender
  authorship is proven only by the hybrid Ed25519 + ML-DSA-65 signature on the inner v3
  envelope verified against the pinned peer keys. Postbox record sealing itself remains
  classical X25519/XChaCha20Poly1305 (not yet hybrid PQ). The sender outbox retries with
  saturating backoff (5 s → 1 h), enforces
  TTL (72 h), 32/relationship and 256-total rows, serializes drains (in-process mutex + OS
  lock), reconciles revocation/generation/capability (cancels or withdraws/tombstones
  cancelled records; `Paused` suspends), and expires rows with audits. Recipients poll
  active relationships (`peergent postbox poll`, or a detached background task in
  `peergent serve`), derive a ≤6-ID routing window, validate one Fetch response per
  relationship (frame/record limits, unique deposit IDs), decrypt/open, then run the same
  relationship/pin/generation/expiry/Ed25519 checks and inbound ingest/flag/auto-draft/
  dedupe pipeline as direct inbound before acking; terminal rejections are acked, and
  `routing_mismatch` records are not. `postbox_rejected`/`inbound_rejected` record stable
  reason codes; auto-draft is suppressed for flagged turns and never re-spawned by
  duplicate redeliveries after a lost ack. CLI/MCP status expose `postbox_mode` and outbox
  counts (no new MCP tools), `peergent send`/`approve` print queued JSON, and
  `PEERGENT_POSTBOX_POLL_SECS` (default 30, 1..=3600) controls the serve/poll cadence. The
  in-memory reference relay (`peergent-postbox`, plain TCP) is local/private/testing scope
  with strict per-mailbox/global quotas, tombstones, frame caps, connection limits, and
  timeouts; the durable/TLS/QUIC/admission-controlled Concierge is M6.
- **Human-approval-only outbound (M4 Phase 0)**: free text can leave the daemon only
  through one of two structural paths: (1) `LocalInteractive` — an exact payload typed by
  a human on a local TTY via `peergent send` (precheck only, no reviewer/rules), or
  (2) `HumanApproval` — a held draft approved by one local human gesture on its exact
  stored draft hash (`peergent approve`, `peergent chat` approve, or loopback web UI).
  Free text from MCP (`HostAgentMcp`), the broker (`ask`/auto-draft), and ACP is
  **always** held for human approval or denied (precheck, tightening triage, or limits);
  it never sends automatically. Deterministic precheck (secret patterns/size/part limits)
  runs first on every path and remains a tripwire, not DLP. Natural-language rules and the
  stored relationship mode never authorize or affect sends; rules remain for other
  consent/tool surfaces. A configured reviewer is **tightening-only triage**
  (`{"decision":"deny"|"ask"}`, prompt v2; no `allow`, no rule citations, no
  `says_nothing_about_user`, no model redaction path); with no reviewer configured every
  free-text draft is still held (`review_mode: "strict"` vs `"reviewer"`), while status
  reports `outbound_policy: "human_approval_only"`. There is no Direct/Mediated outbound
  policy any more: stored `mode` values are ignored and not exposed in MCP/CLI/web/peer
  views, and `peers set-mode` / `/api/peers/{peer}/mode` are removed.
- **Rule & approval UX with a deterministic core (M3 Task 3)**: natural-language rule
  requests (bounded English/Indonesian phrase grammar, no LLM) parse to a pending exact
  preview card showing request, effect, `chat.send`, canonical data classes
  (`message/link/file`), canonical rule text, exact UTC expiry + basis (24h default when
  omitted, explicit permanent, 365-day temporary cap), source message/quote hash, and a
  pinned proposal hash; nothing is active until a separate reply-bound confirmation
  message plus exact card hash/TTY yes. `rules setup` offers 2–3 tailored narrow opt-in
  options (filtered by active rules, ask-first when approvals are pending; confirming one
  or any edit chain supersedes siblings). `peergent pending` shows full escaped approval
  cards (entire draft, `Draft hash`, trigger, optional human reason, approve/deny
  guidance); M4 Phase 0 approvals require **one local human gesture on the exact stored
  draft hash** and no citations, reply text, or rule references (`--cite` and citation
  preview/recording removed; legacy `approval_reply` rows are ignored; `approval_approved`
  has no citations). `drop` is retained only as a secondary CLI command (help
  de-emphasizes it; web keeps deny/drop), repeated approvals only suggest bounded 7-day
  standing rules that still need a preview + explicit confirmation, and rules remain
  latent consent/tool configuration rather than send authority. `peergent chat --peer`
  is the human control surface with shown-card hash gates; free text never auto-approves.
  Ongoing work is only the explicit bounded Reply-watch job (`jobs create`, 1–10
  triggers, ≤7 days, fixed broker task, normal precheck/triage/hold pipeline, atomic
  trigger budget, cancellation on revoke/re-pair/rotation) with history in `audit list`;
  jobs/setup/rule suggestions are no longer gated by relationship mode. *(Historical
  Phase 0 text: current MCP exposes exactly six tools with `peergent_list_templates`, and
  current schema is v12/epoch 5 per the Phase 2/3/4 summaries above; Phase 0 added
  `policy_meta`, `submission_attempts`, idempotency keys, and approval `draft_hash` with
  pending/sending uniqueness.)*
- **Local web human control plane (M3 Task 4)**: `peergent web` binds only `127.0.0.1`
  or `::1` and requires an interactive TTY; it prints a one-time sign-in link (token in
  the URL fragment, single-use, 10 minutes, reissue with `link` + Enter, Ctrl-C stops
  gracefully). One-time bootstrap + in-memory sessions (hashed cookies, `HttpOnly;
  SameSite=Strict`, 8-session cap, 12 h idle/24 h absolute) + per-session CSRF + strict
  Host/Origin/Sec-Fetch-Site/JSON checks + CSP/no-CORS protect the local UI;
  `--public-url https://...` supports a user TLS reverse proxy/tunnel with exact-origin
  checks, `__Host-` Secure cookies, and HSTS. The embedded React bundle (built with Bun +
  Vite, self-hosted fonts, no remote requests/telemetry) covers Connections, pairing
  host/join with invite copy + multi-frame QR and both-sides SAS confirmation, full
  untrusted transcript, copy-only "Ask your agent about this" prompt handoff, held-draft
  Approval center showing the exact payload/hash and requiring `expectedDraftHash` +
  optional `reason` only (no `replyText`/`citationIds`; response is `{outcome}` only, no
  `recordedMessage`), per-connection Settings (detach/re-attach pause/resume, revoke,
  trust preset, rule authoring/preview/confirm/edit/reject/setup/suggestions/history/
  delete, Reply-watch jobs; outbound-mode control removed and status shows
  `outbound_policy: "human_approval_only"`), read-only Rules overview, Activity audit
  filters/verify/live updates, and System doctor. Approvals still run through the daemon
  and a detached server-owned delivery task; detach/pause blocks delivery/approve/rule
  writes, cancels jobs (`relationship_paused`), defers Postbox fetch races (`deferred`),
  and suspends outbox rows until resume. M4 Phase 0 changes the web approve request/
  response, removes the mode route/DTO fields, and keeps protocol v3 with five MCP tools
  and schema v9.
- **Harness adapters, hooks, and onboarding (M3 Task 5)**: `peergent setup <agent>` writes
  reviewable local adapters with pre-write 0700 backups, two-phase staging/rollback, and
  byte-for-byte idempotence (`--dry-run`, `--yes`, `--home`, `--binary`; `--print`/`mcp`
  keep print-only snippets). Supported: **OpenCode** plugin v2 (plain ESM, zero npm deps;
  `ctx.mcp.transform` MCP, counts-only context notice with cache/dedupe/bounds, best-effort
  `session.idle` push via OpenCode's own push API), **Claude Code** (merged
  `settings.json` hooks + `.claude.json` 0600 user MCP + managed wrappers; static
  `integrations/claude-code/peergent-plugin/` bundle for `--plugin-dir`), **Codex CLI**
  (merged `hooks.json` + `toml_edit` `config.toml` preserving comments/trust state;
  `/hooks` review/trust required), **Gemini CLI legacy** extension, and **Antigravity
  CLI/App/IDE** native local plugin (`~/.gemini/config/plugins/peergent/`; Google
  replaced Gemini CLI for consumers with Antigravity on 2026-06-18; SessionStart-only
  agent-facing counts notice, no human/imperative `userMessage`). Wrappers embed the
  binary/data dir and contain no secrets; only the MCP wrapper reads the passphrase (MCP
  env or OS keychain), hook launchers unset it and fail open silently, and the OpenCode
  plugin strips it from hook child env. `peergent hook --agent ... --event ...` is
  read-only (`Store::open_read_only`, exact current schema v12 + `policy_epoch=5` check;
  older/corrupt stores silently yield no output), needs no passphrase/daemon/stdin, and emits
  only counts + static guidance for current active/paused relationships (no peer
  content/IDs/blocking fields). `peergent doctor [--home]` adds a total read-only
  `adapters` map (`installed`/`not_installed`/`stale`, paths, sanitized detail) + stale
  warnings. No protocol/schema/MCP authority changes; see [`docs/ADAPTERS.md`](docs/ADAPTERS.md)
  for layouts, backups/restore, hook output shapes, manual demos, and version matrix
  (OpenCode 2.6.7, Claude 2.1.358, Codex 0.180.0, Antigravity `agy` 1.6.4 live-validated;
  Gemini CLI legacy docs/live-validate caveat; interactive TUI demos manual).
- **Unified outbound policy (M4 Phase 0, supersedes Direct/Mediated)**: the Phase 0
  outbound policy for **free text** is human approval only; Phase 2 later adds
  deterministic human-authored `TypedTemplate` auto-send/queue (holds on flags/taint/
  stale turn/same-turn sensitive read/pending/chain/in-flight). The historical M2 Direct
  mode (per-relationship lower-security auto-send tier) is **removed as an outbound
  policy**: its CLI command (`peers set-mode`), web mutation/control, and status/peer
  fields (`mode`/`lower_security_tier`/`direct_peers`) are gone, and stored `mode` is
  storage-only and ignored by every decision. Free text from MCP, broker, and ACP is
  always held or denied; only `LocalInteractive` (`peergent send` on a TTY, precheck
  only) and `HumanApproval` (one local gesture on the exact draft hash) can send free
  text. Structural enforcement uses a private `AuthorizedSend` capability token in the
  daemon crate with binding to relationship/generation/draft hash (and approval
  id/claim id for approvals; template hash/use/choice provenance for templates);
  `LocalInteractive`, approval resolution, and the `AuthorizedSend::typed_template` →
  `send_authorized_template` path are its production construction/delivery paths. This
  is a code-architecture boundary, not an OS sandbox for a same-UID
  host/terminal/PTY (see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)). The M4 Phase 0
  red-team baseline (synthetic, redacted) is in
  [`docs/security/2026-12-29-redteam-alpha3.md`](docs/security/2026-12-29-redteam-alpha3.md).
- **Inbound prompt-injection defenses (deterministic, M2 Task 5)**: every inbound
  envelope is screened by `peergent-core::inbound` for six flag codes —
  `forged_authority`, `already_approved`, `instruction_override`, `hidden_content`
  (zero-width/bidi/tag/control/HTML-comment tricks in text, attachment names, or MIME
  metadata), `credential_exfiltration`, and `link_anomaly` — with bounded linear-time
  checks (attack + benign English/Indonesian corpora, encoded/obfuscated attacks).
  Screening is language-agnostic where it matters: NFKD normalization + homoglyph
  folding (including smart apostrophes), combining/hidden-character stripping,
  spaced-letter/leetspeak/ROT13/reverse views, and bounded decoding of percent,
  HTML-entity, `\uXXXX`, base64 (nested once), hex, base32 (case-insensitive), binary,
  decimal-codepoint, and Morse payloads with alignment offsets and printable/hidden-run
  splitting. Overlapping encoded matches are clustered and only the single best
  canonical decode per cluster is emitted (cluster key: pattern hits, printable length,
  hidden signal, span; alignment key: pattern hits, hidden signal, printable length,
  fewest trims), so non-printable/misaligned edge filler
  (invalid UTF-8/control bytes, odd nibbles, extra groups, out-of-range decimal tokens)
  cannot reject the whole candidate, mid-payload control/invalid bytes and tight
  cross-candidate splits reconstruct phrases, and decoded link counts are not inflated;
  nested replacement keeps pattern-bearing outer runs (encoded `PEERGENT_*` references
  detected). Hidden characters/HTML comment markers revealed after decoding (including
  control bytes and line/paragraph separators) flag `hidden_content` only via the
  guarded decoded signal (no unguarded scan of decoded strings, edge NUL padding
  stripped, no hidden-only flags from trimmed alignments without a pattern hit, hidden
  signals accumulated across overlapping encodings, aligned decodes winning hidden
  ties). Explicit format invisibles/comments flag in readable text and override a small
  fraction of stray invalid bytes (≤10% replacements, ≥90% printable of total chars);
  candidate decoders require control-byte-only signals to have ≥10 visible chars, ≥8
  ASCII letters, ≥6 ASCII lowercase letters, ≤1/12 controls and no replacements (exact
  percent/binary decoding keeps short-control sensitivity). Benign encoded corpus,
  dirty/trimmed-token and deterministic 5,000-token random regressions (5 alphabets,
  lengths 12–32, 300 embedded-prose cases, 23 previously-found tokens; local 150k-token
  probe zero flags) cover false positives; appending an invalid byte can suppress a
  control/soft-hyphen-only decoded hidden signal (documented residual), and coincidental
  readable-text decodes with controls/invisibles remain a conservative residual.
  Decoded and transformed views derive one extra leetspeak/ROT13/reversed layer
  (encoded compositions flagged; deeper layers residual). Candidate minimums are 12
  data chars (base64) / 16 (hex/base32).
  Attachment name/MIME metadata is scanned too; scans cover 32,000 chars with a
  separator-inclusive 32-part budget, 18× NFKD-expansion cap, and a keyword/window
  prefilter so expansion-heavy input stays fast (max-size 32k U+FDFA ~tens of ms). English/Indonesian phrasing patterns are cheap hints, not
  global coverage — the additive `InboundDetector` extension point remains, but no ML
  classifier is shipped in M4 (explicit deferred/out-of-scope decision after 2026
  non-classifier defense research; see `docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`).
  Newly inserted flagged messages audit `inbound_flagged` (codes only), never
  block delivery, and tighten outbound behavior: automatic auto-draft is suppressed
  (`broker_suppressed`, reason `inbound_flags`), broker `calendar_freebusy` queries are
  denied for the turn (`broker_tool_denied` with `inbound_flags`) even with a
  collaborator/trusted preset, reviewer/broker/ACP prompts carry the flags (plus explicit
  untrusted delimiters), and untrusted drafts on a flagged turn hold with trigger
  `flagged_inbound` without reviewer triage until a human approves. Flags are a per-turn
  deterministic tripwire, not a security boundary: they reset with the next inbound
  message, and a benign follow-up does not stay flagged. Human/MCP drafts carry no peer
  context; local human `peergent send` deliberately ignores flags (exact human gesture),
  while MCP/broker/ACP free text always holds or denies. F-06 precision: the Indonesian
  pattern no longer flags bare `token` — only qualified secret phrases such as
  `token akses`/`token penyegar`/`token api`/`token autentikasi`/`token sesi`/`token
  login`/`token keamanan`/`token rahasia` — so benign “kirim token listrik/rapat” and
  “Token REV-LINK-SETUP” are not `credential_exfiltration`. CLI `inbox`/`serve` JSON
  includes `inbound_flags`.
- **Broker wiring (manual or opt-in auto-draft)**: an inbound peer message or
  `peergent ask --peer <peer> --request <task>` can ask a local broker model to propose a
  reply (tool loop with `calendar_freebusy` only, text-only output). Every proposal is
  never sent directly: it passes precheck → tightening reviewer triage (if configured) →
  hold/approve, with the untrusted peer message, deterministic `inbound_flags`, and a
  `draft_origin` label shown to triage. Rules are passed to the broker only as
  user-preference context and never authorize sending; ACP receives no rules JSON.
  Auto-draft is off by default, pinned to the triggering relationship, and suppressed for
  flagged inbound messages (`inbound_flags`), pending or sending approvals, in-flight
  runs, automatic reply chains, outbound rate (5/10 min), and a per-relationship automatic
  attempt budget (5/10 min). Untrusted submissions (MCP/broker/ACP) share a durable
  **10-per-60 s per-relationship** rate limit (`rate_limited`); broker/ACP check the
  budget before model/harness work so an exhausted window costs no call. A flagged
  inbound turn also disables the `calendar_freebusy` tool for that broker run. Calendar
  free/busy access is gated by explicit per-relationship consent (`collaborator` or
  `trusted` preset grants `calendar.freebusy.read`; the default `restricted` does not) and
  re-checked on every tool query. When connector mode is active (`vault_worker`, Phase 3),
  the broker instead requires a human-issued bounded `calendar.freebusy.read` grant and
  executes through the privilege-separated connector worker (`calendar_http` or, on the
  unreleased M5A1 branch, `calendar_caldav`); the deterministic synthetic stub is used
  only when connector mode is off. ICS subscription and Google Calendar OAuth remain
  planned M5 follow-ups (M5A1 adds CalDAV Basic free-busy, unreleased/in review).
  Manual and auto-draft share the untrusted budget; local human `peergent send` is exempt.
- **ACP runtime adapter (Phase 1.5: strict Linux sandbox + containment, opt-in manual)**:
  `peergent ask --runtime acp` runs only `opencode acp` inside Linux bubblewrap (explicit
  namespaces, disable/assert userns, narrow runtime/CA mounts + `--remount-ro /`,
  synthetic etc, seccomp BPF incl. clone/socket/AF_VSOCK restrictions), wrapped in a
  per-run `systemd-run --user --scope` with CPUQuota/MemoryMax/MemorySwapMax=0/TasksMax/
  OOM-kill/RuntimeMaxSec limits, size-capped tmpfs workspace (no host writable mount) and
  safe RLIMIT_FSIZE soft+hard per-file cap; fail closed when systemd user scope/cgroup v2
  or the bwrap AppArmor profile is unavailable. Per-run authenticated egress CONNECT proxy
  + in-sandbox relay, read-only OpenCode v2 SQLite credential staging (metadata-free API
  keys only; OAuth/metadata fail closed), minimal generated HOME, fixed non-inherited env,
  no client filesystem/terminal capabilities, `mcpServers: []`, no rules JSON, deny-all
  permissions, 1 MiB stdout frame/8 MiB stream caps, and timeout TERM→KILL + scope
  cleanup + pid namespace/die-with-parent. Other presets/custom commands fail closed.
  **macOS fails closed** (`opencode_loopback_incompatible`) because OpenCode v2 ACP's
  internal ephemeral loopback server cannot be confined by strict Seatbelt without
  exposing host loopback services/LAN listeners; Apple Containerization microVM is parked
  as Phase 1b for M4 (entry criteria in spec; not a runtime dependency). Every ACP draft
  remains precheck → tightening reviewer (if configured) → hold/deny, never auto-sent;
  flagged inbound holds `flagged_inbound`; egress audited with canonical host/bytes or
  closed reason only (see `docs/THREAT_MODEL.md` and ACP section below).
- **Hash-pinned approvals with fenced at-most-once claims**: a held draft is first claimed
  (`pending → sending`) under a random `claim_id` fencing token plus a per-approval OS
  file lock held for the whole resolution, delivered only after a human approves, and
  marked approved only after the peer acknowledges. Tampering, concurrent approvals
  (in-process or across processes), and delivery failures are handled safely: failures
  release the claim so the draft stays pending; a resolver re-checks its claim
  immediately before sending; a live claim is never preempted (even if suspended past
  its lease), and claims abandoned by a crashed process are recovered to pending when a
  daemon opens the store. A stale resolver cannot finish or release a newer claim.
  Retries reuse a deterministic message id so receivers deduplicate lost-ack retries.
  Pending holds are capped at 20 per peer and 100 global (live relationships, counting
  `pending`+`sending`), identical pending drafts coalesce by `(relationship_id,
  draft_hash)`, and an identical draft while one is `sending` is denied with closed code
  `approval_in_progress`. MCP `send_draft` supports an optional `idempotency_key`
  (1–128 chars) with claim-id ownership, 120 s in-flight reservation TTL, and 24 h
  completed-outcome TTL; retryable rate/approval-limit/in-flight denials abort the
  reservation and are not cached. `approval_approved` audits no citations; legacy
  `ApprovalReply` rows are not used for approvals.
- **One live relationship per peer**: pairing again with the same peer revokes the older
  link (`relationship_superseded`); `revoke` cuts every live relationship with that peer.
- **Agent-safe MCP surface (historical Phase 0: five tools; current: exactly six tools per Phase 2/4 summary)**: the MCP server exposes only
  `peergent_status`, `peergent_list_peers`, `peergent_send_draft`, `peergent_pending`,
  and `peergent_audit_verify` through a restricted `AgentHandle` facade (no raw daemon).
  `peergent_list_rules` and the old `request` argument are removed; `peergent_pending`
  returns content-free metadata only (no draft parts, reason, or rule text); zero-arg
  tools reject unknown arguments; `peergent_status` reports
  `outbound_policy: "human_approval_only"` and `review_mode: "reviewer"|"strict"`; peer
  views omit `mode`/`lower_security_tier`. Every MCP draft waits for human approval or
  is denied; MCP can never send or queue free text. Approving drafts, changing
  rules/presets, reading raw inbound messages (`inbox`/`serve`), triggering broker/ACP,
  and revoking peers are CLI actions that require an **interactive terminal confirmation**
  (`Type 'yes'`) and are not available over MCP. That TTY check is an
  accidental/automation guard, **not proof that a human is present**: any PTY satisfies
  it, and a same-user shell agent can read the keychain or the MCP child's environment
  and access the data directory. The real boundary is the MCP tool surface plus OS-level
  isolation: scope the passphrase to the `peergent mcp` child (e.g.
  [`integrations/peergent-mcp-wrapper.sh`](integrations/peergent-mcp-wrapper.sh)) and,
  for strong isolation, run the host agent under a separate OS account/sandbox that
  cannot read `~/.peergent` or your secrets (see `docs/THREAT_MODEL.md`).
- **Tamper-evident local audit log** (hash-chained) and an encrypted keystore
  (Argon2id + XChaCha20-Poly1305, keystore v3 with four independent operational key
  seeds + root-anchor provenance, file mode 0600; v1/v2 read-only, v1 provenance and old
  root material remain documented residuals — see THREAT_MODEL).

## How it works

```text
Host agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, any MCP client)
        │  MCP stdio (6 tools): status, list_peers, list_templates, send_draft, pending, audit_verify
        ▼
  Peergent daemon ── precheck → tightening-only reviewer triage (optional; deny/ask)
        │         └── broker (optional; `peergent ask` or opt-in auto-draft after ack)
        │             └── consent-aware calendar free/busy (per-query capability check)
        │  ALL untrusted free text (MCP/broker/ACP) → Hold or Deny (never Send)
        │  Free text sends only via LocalInteractive (TTY `peergent send`) or
        │  HumanApproval (one local gesture on the exact stored draft hash);
        │  human-authored TypedTemplate replies auto-send only via template policy
        │  hybrid PQNoise/TCP or iroh QUIC (required X25519MLKEM768), pinned keys,
        │  channel auth, channel binding v3, hybrid Ed25519+ML-DSA-65 envelopes
        │  fallback if unreachable + configured: blind Postbox relay
        │  (opaque sealed records; Queued != recipient receipt)
        ▼
   peer's Peergent daemon  ◄──►  human decides via `peergent approve|deny|rules|inbox`
```

Read [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire contract,
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is and is not defended, and
[docs/superpowers/specs/2026-12-27-peergent-design.md](docs/superpowers/specs/2026-12-27-peergent-design.md)
for the binding design.

## Quick start

Requirements: Rust 1.96+ (edition 2024), macOS or Linux. TCP pairing works offline;
  iroh pairing/everything else needs UDP/QUIC and relay reachability (n0 public relays by
  default, or your own relay via the library `IrohConfig`); pass `--no-iroh` to disable
  iroh entirely and avoid discovery/relay traffic.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"

# Every command that opens the keystore needs the passphrase in the environment.
export PEERGENT_PASSPHRASE='use-a-long-random-passphrase'

# 1. Create your local identity (stored in ~/.peergent; override with --data-dir)
peergent init --name "Alice"
peergent status

# 2. Pair with Bob (run `pair host` on Alice's machine and `pair join` on Bob's).
#    Pairing commands need an interactive terminal for the SAS confirmation.
#    Alice (advertises TCP + iroh by default):
peergent pair host --listen 127.0.0.1:7777
#    -> prints: peergent://pair#prg3.... and every advertised endpoint (tcp/iroh)
#    Bob:
peergent pair join 'peergent://pair#prg3....' --listen 127.0.0.1:7778
#    On a LAN/VPS where you bind a wildcard, advertise a reachable address:
#    peergent pair host --listen 0.0.0.0:7777 --advertise 192.168.1.10:7777
#    (wildcard binds without --advertise are rejected)
#    Strictly local/TCP-only or offline (no iroh/relay/discovery traffic):
peergent pair host --listen 127.0.0.1:7777 --no-iroh
#    peergent pair join 'peergent://pair#prg3....' --listen 127.0.0.1:7778 --no-iroh

# Both sides print the same SAS (e.g. `123 456 · maple · harbor`). Type `yes` on both;
# each side has up to 5 minutes to confirm. The host persists and sends a completion ack
# only after the invitee's final acknowledgement, and the invitee persists only after
# receiving that ack, so an expired prompt cannot leave one side paired alone. After
# pairing each side keeps listening for inbound messages on its listener endpoints
# (TCP and/or iroh).

# 3a. Send an exact human-typed message from an interactive terminal (precheck only;
#     no reviewer/rules; no --request flag). Non-TTY is refused before opening the daemon.
peergent send --peer prg_<bob_agent_id> --text "Which evenings work next week?"
# -> {"status":"sent","message_id":"..."} (or queued if Postbox is configured & unreachable)

# 3b. Or let a host agent / broker / ACP propose free text: MCP `peergent_send_draft`
#     (or `peergent ask`) always holds it for approval or denies it — it never sends.
# 4. A human approves the exact stored draft in an interactive terminal (one gesture on
#    the exact draft hash; no --cite/citations); the peer must be reachable.
peergent pending
peergent approve appr_... --reason "approved by Alice"   # prompts: Type 'yes' to confirm
peergent inbox --peer prg_<bob_agent_id>

# 5. Optional: grant calendar free/busy consent (TTY-gated, audited) and ask the broker
peergent peers set-preset --peer prg_<bob_agent_id> --preset collaborator
peergent ask --peer prg_<bob_agent_id> --request "Suggest two times for dinner next week"
# -> {"status":"held","runtime":"broker","steps":2,"approval_id":"appr_...","reason":"..."}
#    (needs a broker model; see "Broker, auto-draft, and calendar consent" below)

# 6. Optional: offline delivery through a Postbox relay (separate blind service)
#    Both daemons point at the same relay endpoint; direct delivery still runs first.
export PEERGENT_POSTBOX_URL='tcp://relay.example:7000'   # optional; tcp://host:port only
export PEERGENT_POSTBOX_POLL_SECS=30                      # optional 1..=3600, default 30
#    Local/private testing: start the in-memory reference relay with
#    cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000
#    (plain TCP, local scope; deployable M6 Concierge adds durability/TLS/QUIC/admission)
peergent postbox poll    # one-shot drain + fetch; prints PostboxPollReport JSON
# peergent serve also runs this poll in a detached background task when configured.
# `send`/`approve`/broker/ACP ask/MCP send_draft return {"status":"queued","message_id":...,"expires_at_ms":...}
# when the peer is unreachable; `status`/`doctor` show postbox_mode + postbox_outbox counts.

# 7. Optional: local web human control plane (loopback only; TTY required)
#    Build the UI first (checked-in sources; `web/dist` is generated, not committed):
cd web && bun install --frozen-lockfile && bun run build && cd ..
peergent --no-iroh web --bind 127.0.0.1:7778
#    Open the printed one-time `Peergent web UI: http://127.0.0.1:7778/#bootstrap=...` link.
#    Type `link` + Enter in that terminal for a fresh link (invalidates the old one);
#    Ctrl-C stops the server (SSE, pairing workers, and web-paired listeners stop).
#    Behind your own TLS reverse proxy/tunnel: --public-url https://peergent.example
#    (still binds loopback; Peergent never binds a LAN interface or terminates TLS).
```

> Two people on the same machine can test pairing with different `--data-dir` directories
> and different `--listen` ports. Across networks, iroh (enabled by default in the CLI)
> handles NAT traversal via hole punching and relay fallback; if iroh is disabled or
> unavailable, a reachable TCP address (LAN, Tailscale, port-forwarding, or a public VPS)
> is still required. Relay operators see metadata and ciphertext only.

### Reviewer configuration (tightening-only triage)

Without a reviewer, Peergent runs in **Strict** mode and holds every untrusted free-text
draft for a human (`review_mode: "strict"`). A configured reviewer is **tightening-only
triage**: it receives the draft (capability, data classes, parts), the untrusted peer
message, deterministic `inbound_flags`, and a `draft_origin` label, and may only return
`{"decision":"deny"}` or `{"decision":"ask"}` (optional short `reason` is discarded and
never stored, audited, logged, or returned over MCP). There is no `allow`, no rule/citation
validation, no `says_nothing_about_user`, and no model-authored redaction path.
`review_mode: "reviewer"` means triage is configured; every free-text draft still waits for
human approval or is denied. Malformed output, model/HTTP/timeout errors, or reviewer task
failures fail closed to a human hold with trigger `reviewer_error` and a closed
`triage_error` code (never provider bodies). Prompt id is `peergent-reviewer-v2`; default
`max_tokens` is 1024 (configurable `PEERGENT_REVIEWER_MAX_TOKENS`, 1..=8192).

Configure any OpenAI-compatible endpoint before opening the daemon (HTTPS required except
loopback):

```bash
export PEERGENT_REVIEWER_BASE_URL='https://api.openai.com/v1'   # https required except loopback
export PEERGENT_REVIEWER_MODEL='gpt-4.1-mini'                   # passed through unchanged
export PEERGENT_REVIEWER_API_KEY='...'                          # optional for local endpoints
export PEERGENT_REVIEWER_MAX_TOKENS=1024                        # optional 1..=8192 (default 1024)
# Optional extra request headers as a JSON object of string values (e.g. for a provider
# that requires a session/routing header). Values are never logged/audited/returned.
export PEERGENT_LLM_EXTRA_HEADERS='{"x-opencode-session":"..."}'
```

Header names are ASCII letters/digits/hyphen; values reject CR/LF/NUL/controls; reserved
`Authorization`/`Host`/`Content-Length`/`Content-Type`/`Connection` are rejected; max 16
headers / 8192 total bytes. The base URL and model naming must match the OpenCode
offering (Peergent passes the model name through unchanged, and both endpoints also
require an `x-opencode-session` header via `PEERGENT_LLM_EXTRA_HEADERS`):

| OpenCode offering | Base URL | Model name |
|---|---|---|
| OpenCode Go subscription | `https://opencode.ai/inference/go/openai/v1` | **unprefixed** e.g. `deepseek-v4.1-flash` (prefixed names return HTTP 400) |
| OpenCode Console/API (balance) | `https://opencode.ai/inference/openai/v1` | **prefixed** e.g. `opencode-go/deepseek-v4.1-flash` (unprefixed returns HTTP 402 balance error) |

Rules still exist for rule/consent UX, but **no rule authorizes a send** in Phase 0.

**Inbound flag coverage (known limitation):** the deterministic inbound tripwire is
English/Indonesian-only. Hidden-content/zero-width detection is script-agnostic, but
direct instruction-override, credential-exfiltration, forged-authority and
already-approved phrasing in other languages (e.g. Mandarin, Spanish, Arabic, Russian,
Vietnamese, Thai) is not reliably flagged. Flags are a best-effort tightening tripwire,
never an authorization boundary; untrusted free text still never auto-sends. A missed
flag can reduce defense-in-depth (tool suppression/hostile labeling/auto-draft
suppression) on that turn; real connectors require typed actions and human consent, not
flags. Multilingual adversarial evaluation is tracked as follow-up research, not solved
with regex patches.

### Broker, auto-draft, and calendar consent

The broker lets your daemon draft replies with an OpenAI-compatible model. It is
**manual** (`peergent ask`) unless auto-draft is enabled. Every broker proposal goes
through precheck → optional tightening reviewer triage → hold/deny; it is never sent
directly (no Direct mode, no rule-authorized auto-send). A flagged latest inbound turn
holds the draft as `flagged_inbound` without reviewer triage. Rules are included in the
broker prompt only as user-preference context (the prompt states they never authorize
sending). Default broker `max_tokens` is 4096, configurable via
`PEERGENT_BROKER_MAX_TOKENS` (1..=16384); `PEERGENT_LLM_EXTRA_HEADERS` applies to both
reviewer and broker OpenAI-compatible clients.

```bash
# Option A: dedicated broker endpoint (model required when base URL is set)
export PEERGENT_BROKER_BASE_URL='https://api.openai.com/v1'   # https except loopback
export PEERGENT_BROKER_MODEL='gpt-4.1-mini'
export PEERGENT_BROKER_API_KEY='...'                          # optional for local endpoints
export PEERGENT_BROKER_MAX_TOKENS=4096                         # optional 1..=16384 (default 4096)
# Option B: leave PEERGENT_BROKER_BASE_URL unset to reuse PEERGENT_REVIEWER_* for the broker

# Opt-in automatic drafts for newly accepted inbound messages (off by default)
export PEERGENT_AUTO_DRAFT=1        # 1/true/yes/on or 0/false/no/off

peergent ask --peer prg_<bob> --request "Suggest dinner times next week"
peergent status                     # outbound_policy + review_mode + broker_mode (off|manual|auto)
```

Access to calendar free/busy is capability-gated **per relationship**. Pairing defaults
to `restricted`, which grants only `chat.send` + `chat.read_history`; the broker's
`calendar_freebusy` tool is denied (and audited as `broker_tool_denied`) until a human
runs `peergent peers set-preset --peer prg_<bob> --preset collaborator` (adds `file.share` +
`calendar.freebusy.read`) or `trusted`. The daemon re-checks `active` +
`calendar.freebusy.read` on every tool query, so revocation or a downgrade mid-run takes
effect immediately. When connector mode is off, the default connector is a deterministic
synthetic stub (`StubFreeBusyProvider`; first and last thirds busy, middle third free);
when connector mode is `vault_worker` (Phase 3), the broker requires an active human-issued
`calendar.freebusy.read` grant and uses the connector worker (`calendar_http`, plus
`calendar_caldav` on the unreleased M5A1 branch), failing closed if the grant/worker is
missing/denied. Live providers are not tested (local fake loopback servers only); CalDAV
Basic uses a reusable app password and local revocation does not revoke it at the
provider — see the M5A1 caveats above. ICS/Google OAuth remain planned M5 follow-ups, and
no shell/network tools are exposed to the broker model.

Auto-draft safety rails: only newly stored inbound envelopes trigger it (never duplicates),
it runs detached after the ack pinned to the triggering relationship, and it is skipped
(audited `broker_suppressed`) when the triggering message was flagged (`inbound_flags`),
an approval for that relationship is pending or being sent (`pending_approval`), a run is
already in flight (`in_flight`), the most recent outbound message was an automatic broker
reply (`auto_reply_chain`), outbound volume reaches 5 messages / 10 minutes, automatic
broker attempts for that relationship reach 5 / 10 minutes (`rate_limit`),
the relationship is job exhausted/cancelled/unavailable, or the shared untrusted
submission budget (10 / 60 s per relationship) is exhausted (checked before broker work;
the actual attempt is consumed once in the common submission path). Manual `ask` shares
the untrusted budget; local human sends are exempt. Broker errors are audited as
`broker_failed` with a closed `error_code` (never raw provider bodies/stderr) and never
fail inbound delivery. The broker sees the untrusted peer message, rules as preferences,
and any consent-granted free/busy slots — use a local model for full privacy (same note
as the reviewer). The host agent MCP surface can read `broker_mode` in
`peergent_status` but cannot change presets or trigger broker runs.

### ACP runtime (strict Linux sandbox, opt-in)

Phase 1.5 runs **only the OpenCode preset (`opencode acp`)** inside a strict Linux
bubblewrap sandbox with kernel resource containment. Other presets and
`PEERGENT_ACP_COMMAND` are rejected (fail closed), Windows/non-Unix is unsupported
(sandbox/relay APIs have fail-closed stubs; the full product is not built/tested on
Windows), and **macOS fails closed**: OpenCode v2 ACP unconditionally starts an internal
`opencode serve --stdio --port 0` on an ephemeral loopback port, which Seatbelt cannot
confine to proxy-only egress/inbound without exposing host loopback services. The Apple
Containerization microVM backend is parked as Phase 1b for M4 (approved entry criteria;
not installed/started by Peergent). Unsupported platforms never fall back to an
unsandboxed run.

```bash
# Linux (Ubuntu 24.04): install bubblewrap, then explicitly install the shipped
# narrow AppArmor profile (keeps kernel.apparmor_restrict_unprivileged_userns=1):
sudo apt install bubblewrap
sudo scripts/install-bwrap-apparmor.sh   # idempotent; never writes sysctl
# or manually: sudo install -m 0644 contrib/apparmor/bwrap /etc/apparmor.d/bwrap
#              sudo apparmor_parser -r /etc/apparmor.d/bwrap
# removal (unload first): sudo apparmor_parser -R /etc/apparmor.d/bwrap && sudo rm /etc/apparmor.d/bwrap

export PEERGENT_ACP_AGENT=opencode
export PEERGENT_ACP_TIMEOUT_SECS=120      # optional, 1..=3600, default 120
# Default auth provider is opencode-go; the exact egress allowlist defaults to
# ["opencode.ai"] only for that single default provider. Explicit overrides:
# export PEERGENT_ACP_AUTH_PROVIDERS=opencode-go,openrouter
# export PEERGENT_ACP_ALLOWED_HOSTS=opencode.ai     # exact DNS host:443 only; empty = deny all
# export PEERGENT_ACP_MODEL=opencode-go/deepseek-v4.1-flash
# Optional bounded resource overrides (defaults shown):
# PEERGENT_ACP_CPU_PERCENT=100   # 25..=400
# PEERGENT_ACP_MEMORY_MIB=1024   # 768..=8192; must cover workspace+64+256 MiB
# PEERGENT_ACP_TASKS_MAX=128     # 96..=1024 (threads/processes)
# PEERGENT_ACP_WORKSPACE_MIB=256 # 16..=2048 (tmpfs; uses RAM)
# PEERGENT_ACP_FILE_MIB=64       # 1..=workspace; RLIMIT_FSIZE soft+hard

peergent doctor                           # shows acp_sandbox, containment, AppArmor, credential readiness
peergent ask --peer prg_<bob> --request "Suggest dinner times" --runtime acp
peergent status                           # acp_mode: off | opencode
```

What the user needs: an installed/logged-in `opencode` binary (>= PATH-resolved native
ELF), bubblewrap >= 0.9.0 usable under the installed AppArmor profile, and a **systemd
user manager with cgroup v2 `memory`/`cpu`/`pids` delegation** for per-run containment.
On stock Ubuntu 24.04 the `bubblewrap` package ships no AppArmor profile; `scripts/
install-bwrap-apparmor.sh` installs the narrow shipped profile for `/usr/bin/bwrap`
(only `userns` granted, sysctl untouched). For headless sessions enable a user manager
(`loginctl enable-linger <user>`). If bwrap/AppArmor or containment cannot be probed,
the sandbox fails closed (`doctor` reports `userns_unavailable` or
`containment_unavailable` with remediation; never set the userns sysctl to 0 as a
default). Existing OpenCode credentials are reused: staging reads
`~/.local/share/opencode/opencode.db` (`credential` table) **read-only** in OpenCode's
`active DESC, time_created DESC, id DESC` order and writes only selected metadata-free
API-key providers into an ephemeral HOME `auth.json` (legacy `auth.json` only when no v2
DB exists; OAuth and metadata-bearing credentials fail closed). A minimal
`opencode.json` is generated from `PEERGENT_ACP_MODEL` or a bounded strict-JSON `model`
field from the host config.

Each run gets a unique `systemd-run --user --scope` owning bwrap/relay/harness and all
descendants: `CPUQuota=100%`, `MemoryMax=1024M`, `MemorySwapMax=0`, `TasksMax=128`,
`OOMPolicy=kill`, `KillMode=control-group`, `RuntimeMaxSec=ceil(timeout)+5s`,
`TimeoutStopSec=1`, `--collect`; timeout/cancel/drop kills the whole scope with bounded
`systemctl --user kill` plus process-group cleanup (a hard client crash is bounded by
`RuntimeMaxSec`). Writable workspace is a **size-capped guest tmpfs** at `/workspace`
(256 MiB default; `/tmp` 64 MiB default), not a host bind mount; staged `auth.json` and
`opencode.json` are copied read-write 0600 via `bwrap --file` from host-only private
staging files, and relay applies `RLIMIT_FSIZE` soft+hard (64 MiB default). Guest root
and `/etc` are remounted read-only; harness/relay bound read-only at
`/run/peergent/harness|relay`; synthetic `/etc/passwd|group|hosts|resolv.conf|nsswitch.conf`;
explicit user/pid/net/ipc/uts namespaces + `--disable-userns --assert-userns-disabled`;
seccomp BPF blocks io_uring/ptrace/keyctl/mount/namespace APIs/clone-new*/AF_VSOCK etc.;
no host env inherited; no Peergent file/terminal capabilities; `mcpServers: []`; no rules
JSON; deny-all permission responses. Filesystem mounts are narrow: only runtime subtrees
(`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`, `/usr/libexec`, `/usr/share`, not
`/usr/local`) and CA/trust/config material (`/etc/ssl/certs`, public CA bundles,
`/etc/ssl/openssl.cnf`, `/etc/ca-certificates`, safe `/etc/pki` CA paths, loader/locale
files); `/etc/ssl/private`, `/etc/pki/tls/private`, and `/usr/local/etc` are never
mounted. Mountinfo still reveals host source paths for harness/relay/control (workspace
is tmpfs; documented residual). Egress is only through a per-run authenticated HTTP
CONNECT proxy (256-bit token, exact allowlisted DNS host:443, public-IP-only SSRF checks,
no TLS MITM): inside the netns the relay reads the token from a 0600 read-only file,
exposes a loopback proxy, and forwards to the host Unix socket. `doctor` and runtime
fail closed when the probe fails. Audit events: `acp_egress` (host/port/bytes),
`acp_egress_rejected` (closed reason only), `acp_egress_dropped`,
`acp_drafted`/`acp_failed` include `sandbox`. Harness output remains text-only, capped at
16,000 chars, submitted through precheck → tightening reviewer (if configured) →
hold/deny with relationship pinning; ACP free text is **never sent automatically** and
ACP never runs on inbound auto-draft or over MCP. See `docs/THREAT_MODEL.md` for
residuals (systemd user/cgroup requirement, tmpfs RAM tradeoff/no artifact export,
per-run limits not aggregate, AppArmor profile path/system policy, staged provider-key
capability, macOS Phase 1b parked).

### Connect your agent

`peergent setup <agent>` **installs** a local adapter (plugin/extension/hooks + secret-free
MCP wrapper) with backups and idempotence; use `--print` for the old copy-ready snippet
only, `--dry-run` to preview, `--yes` for non-interactive scripts, `--home`/`--binary` for
staging. Ready-to-copy manual snippets still live in [`integrations/`](integrations/); full
layouts, hook events, restore steps, manual demos, and the version matrix are in
[`docs/ADAPTERS.md`](docs/ADAPTERS.md).

```bash
peergent setup opencode --print       # snippet only (legacy behavior)
peergent setup opencode               # install (TTY confirm), or add --yes / --dry-run
peergent setup claude-code
peergent setup codex
peergent setup gemini                 # legacy Gemini CLI extension
peergent setup antigravity            # current Google harness (native plugin)
peergent setup mcp                    # generic MCP snippet only
```

After installing: restart the harness (close Claude/Codex before setup/restore; Codex
requires `/hooks` review/trust; Antigravity reloads plugins), run `peergent doctor` to see
adapter status (`installed`/`not_installed`/`stale`), and keep using `peergent pending` /
`peergent web` for human approvals, rules, and transcripts. With pending held drafts/rule
previews, harness hooks show counts-only reminders (OpenCode may also send a counts-only
push via its own phone-push setup); hooks never carry peer content and never approve/act.

Recommended for any host agent: point the MCP config at
[`integrations/peergent-mcp-wrapper.sh`](integrations/peergent-mcp-wrapper.sh) (or another
wrapper) that provides `PEERGENT_PASSPHRASE` only to the `peergent mcp` child, reading it
from your OS keychain or the MCP config's own `env` block. That keeps the passphrase out
of the agent's inherited shell environment and makes the CLI's interactive-terminal gate
effective against accidental/automated invocation. It is **not** a hard boundary against
a same-user shell agent: such an agent may still be able to query the same keychain,
read the MCP child's environment, allocate a PTY, or read `~/.peergent`. For strong
separation run the agent under a different OS account or sandbox (see
`docs/THREAT_MODEL.md`).

The MCP tools available to host agents are **exactly six** (Phase 2):

| Tool | Purpose |
|---|---|
| `peergent_status` | local agent id, display name, key generation, peer count, pending count, `outbound_policy: "quick_replies_only"`, closed `outbound_policy_detail`, `quick_replies_active`, `review_mode: "reviewer"\|"strict"` (free-text triage only), broker/ACP/Postbox modes, `connector_mode`/`connector_grants_active`, `postbox_outbox_pending`, protocol version (read-only `AgentHandle::connector_status()` exposes only mode/grants_active; no connector mutation/worker/account methods) |
| `peergent_list_peers` | paired peers with state, trust preset, `key_state`/legacy flags, generation, endpoints, `listen_addr` (no `mode`/`lower_security_tier`) |
| `peergent_list_templates` | zero-arg read-only: usable human-authored exact quick replies on active relationships (`choice_id`, `peer`, `relationship_id`, `label`, `text`, `data_classes`, `max_uses`, `remaining_uses`, `expires_at_ms`); text is intentionally visible to the host agent/provider, templates are not secrets |
| `peergent_send_draft` | `{peer, text?, choice_id?, idempotency_key?}` — exactly one of `text` or `choice_id`; free text is always held/denied (never auto-sends); `choice_id` (from `peergent_list_templates`) may auto-send only as an unflagged inbound reply with no sticky taint latch and no completed same-turn sensitive calendar read, within caps, otherwise held/denied. Optional idempotency key 1–128 chars replays the stored outcome without consuming another use |
| `peergent_pending` | content-free metadata only for pending approvals on live relationships (`approval_id`, `peer`, `relationship_id`, `draft_hash`, `trigger`, `status`, `created_at_ms`, `capability`, `data_classes`; no parts/reason/provenance/reviewer prose) |
| `peergent_audit_verify` | verify the local audit hash chain |

Every free-text MCP draft waits for explicit human approval; quick-reply selection is
human-authored exact text and may auto-send only on unflagged inbound turns with no
sticky taint latch and no completed same-turn sensitive calendar read, within its
use/expiry limits (flagged/tainted/rule-of-two turns hold for approval). The server uses a restricted
`AgentHandle` facade and zero-argument tools reject unknown arguments. Agents cannot
create/edit/revoke templates or clear the flagged-inbound hold. Deliberately
**not** exposed over MCP: approving/denying drafts, sending local interactive messages,
creating/deleting/listing rules, reading rule text, changing trust presets or modes,
running the broker/`ask` or the ACP harness, triggering calendar access, reading raw
inbound messages or held draft content, revoking peers. A prompt-injected host agent
cannot approve its own held draft, grant itself `calendar.freebusy.read`, change outbound
policy, or spawn external harnesses; a human uses `peergent pending` / `peergent approve
<id>` / `peergent deny <id>` / `peergent peers set-preset` / `peergent ask --runtime acp`
instead.

## CLI reference

Global flag: `--no-iroh` disables the iroh QUIC transport (and relay/discovery traffic);
without it the CLI enables iroh with n0 relays/discovery for pairing, serving, and
outbound delivery.

| Command | Who | Description |
|---|---|---|
| `peergent init --name <name> [--device-name <name>]` | human | Create identity + empty store (schema v12 / policy epoch 5 `taint_aware_rule_of_two`, keystore v3) in `--data-dir` (default `~/.peergent`); current device defaults to `Primary device` |
| `peergent status` | human | Show identity/generation/device/keystore/provenance fields, peers (with `peer_key_generation`, `key_state`; no `mode`/`lower_security_tier`), pending approvals, `outbound_policy: "quick_replies_only"`, closed `outbound_policy_detail`, `quick_replies_active`, `review_mode` (free-text triage only), broker mode, `connector_mode`, `connector_grants_active`, ACP mode, `postbox_mode`, `postbox_outbox` counts, audit entries (no `direct_peers`) |
| `peergent templates create/list/revoke` | human (TTY create/revoke) | Manage human-authored immutable exact-text quick replies (`create` preview card + typed yes with absolute expiry/hash recheck; `list` read-only incl. terminal/corrupt rows; `revoke` immediate/idempotent) |
| `peergent connectors accounts [--json]` | read-only | List connector account metadata from the fresh catalog (no passphrase/daemon) |
| `peergent connectors sync` | human (TTY) | Rebuild catalog metadata from the unlocked vault (passphrase file) |
| `peergent connectors link --kind calendar-http --endpoint URL --label LABEL --secret-file PATH` (or `--kind calendar-caldav`) | human (TTY) | Link an encrypted connector account (owner-only 0600 single-line secret file: opaque token for `calendar-http`, visible-ASCII `username:password` for `calendar-caldav`; HTTPS public endpoint; card + typed yes; linking alone grants no access; CalDAV uses a reusable Basic app password and local revoke does not revoke it at the provider) |
| `peergent connectors revoke-account <acct>` | human (TTY) | Remove an account from vault+catalog and revoke all grants (idempotent; independent daemon health) |
| `peergent connectors grant --peer P --account A --action calendar.freebusy.read [--max-window-hours N] [--expires-in-hours N] [--max-uses N] [--dry-run]` | human (TTY except `--dry-run`) | Preview/create a bounded connector action grant (grant id/hash/absolute expiry + typed yes; stale 409) |
| `peergent connectors grants [--peer P] [--json]` | read-only | List connector action grants including terminal/old relationships |
| `peergent connectors revoke-grant <grant_id>` | human (TTY) | Revoke a connector action grant (idempotent) |
| `peergent connectors check [--json]` | read-only | Metadata diagnostics + explicit worker spawn/ping to verify vault unlock |
| `peergent flags clear --peer <peer>` | human (TTY) | Compare-and-clear the flagged-inbound quick-reply hold using the displayed `(flagged_message_id, set_at_ms)` token; does not approve the flagged message |
| `peergent doctor` | human | Existing status + `connectors` (closed mode/vault/passphrase/catalog/grants diagnostics and warnings; no paths/secrets) + `adapters` + `acp_sandbox` (backend availability/reason/detail/remediation, userns/AppArmor probe + `apparmor_bwrap_profile` file state, serialized `containment` backend/enforced/reason/effective limits/runtime_max_secs, allowed hosts/providers, credential store kind/providers/oauth/missing, Linux OpenCode binary/version when ACP configured; no secrets) and warnings when ACP configured but sandbox/containment/credentials unavailable |
| `peergent pair host [--listen ADDR] [--advertise ADDR] [--ttl-hours 168]` | human (TTY) | Create multi-endpoint invite (TCP + iroh by default), wait for invitee, confirm SAS, then serve inbound; `--advertise` is required for wildcard TCP binds |
| `peergent pair join <INVITE> [--listen ADDR] [--advertise ADDR]` | human (TTY) | Join invite (races all advertised endpoints), confirm SAS, then serve inbound |
| `peergent web [--bind 127.0.0.1:7778] [--public-url https://host[:port]]` | human (TTY) | Run the loopback-only local web UI (human control plane); non-loopback binds and non-HTTPS/invalid public origins rejected before binding; prints+flushes one-time sign-in URL in fragment; `link` + Enter reissues (old token invalidated), Ctrl-C graceful shutdown; no `--open`; no new MCP authority |
| `peergent serve --listen ADDR [--advertise ADDR]` | human (TTY) | Accept inbound messages from paired peers over TCP and/or iroh; `--advertise` is required for wildcard TCP binds; printed inbound JSON includes `inbound_flags` codes; stdout/stderr informational lines use bounded drop-on-full emitters (queue 256, writer thread) so an unread pipe never blocks protocol progress (DB/audit/inbox authoritative; drop note on stderr when queue has space); when a Postbox relay is configured, a detached background poll task runs immediately and every `PEERGENT_POSTBOX_POLL_SECS` without blocking inbound accept/ack |
| `peergent postbox poll` | human/agent via CLI | One-shot Postbox poll: drain the sender outbox (expire/reconcile/withdraw/retry) then fetch offline messages for active relationships; prints `PostboxPollReport` JSON; errors if `PEERGENT_POSTBOX_URL` is not configured; no TTY needed |
| `peergent peers list` | human | List relationships (`state`, `preset`, `endpoints`, `key_state`/legacy flags, `peer_key_generation`, legacy `listen_addr`; no `mode`/`lower_security_tier`) |
| `peergent peers set-preset --peer <peer> --preset <restricted\|collaborator\|trusted>` | human (TTY) | Change trust preset (grants capabilities such as `calendar.freebusy.read`); audited |
| `peergent peers set-mode` | — | **Removed** in M4 Phase 0 (stored mode is storage-only and ignored; `peergent peers set-mode` is not a CLI subcommand) |
| `peergent rules list --peer <peer>` | human | List active rules JSON |
| `peergent rules set ...` | human (TTY) | Structured rule with exact card: `--effect allow\|deny\|ask`, `--capability chat.send`, canonicalized `--data-class`, `--text`, exactly one of `--expires-in-hours 1..=8760` or `--permanent`; expired/invalid/over-365d rejected |
| `peergent rules propose --peer <peer> --text <request>` | human | Parse a bounded NL rule request (EN/ID) to a pending exact preview card; no rule is active; parser errors show stable code + examples |
| `peergent rules show <proposal-id>` / `proposals --peer` | human | Show one exact card / list proposals JSON (newest first) |
| `peergent rules edit <proposal-id> --text <request>` | human | New preview revision superseding the old pending one (old hash/card cannot confirm) |
| `peergent rules confirm <proposal-id> [--hash <hash>]` | human (TTY) | Print live exact card, reject stale hash/expired/invalid preview, type `yes` (recorded as reply-bound `rule_confirmation`), then wall-clock daemon confirmation creates rule atomically |
| `peergent rules reject <proposal-id>` | human | Discard a pending preview (no authority created) |
| `peergent rules setup --peer <peer>` | human | Show 2–3 tailored narrow opt-in options (existing rules filtered, ask-first when approvals pending); nothing active until confirm; confirming one (or an edit chain) closes siblings; no mode gating/warning |
| `peergent rules suggestions --peer <peer>` / `promote --peer --suggestion <id>` | human | Read-only repeated-approval suggestions JSON / pending bounded 7-day promotion preview (still needs confirm) |
| `peergent rules delete <rule_id>` | human (TTY) | Delete a rule (audited with `rel_id`) |
| `peergent send --peer <peer> --text <text>` | human (TTY only) | Send an exact human-typed message: `require_tty("send")` before opening the daemon (non-TTY exits with human-only error and does not open/mutate); precheck only; no `--request`, reviewer, or rules; sends directly (or queues to Postbox if configured and direct delivery is unreachable) with audit `draft_sent` trigger `local_interactive`. Inbound flags do not apply (no peer context) |
| `peergent ask --peer <peer> --request <task> [--runtime broker\|acp]` | human/agent via CLI | Ask the built-in broker model (default) or configured ACP harness to draft a reply (latest inbound message context; JSON with `status` + `runtime`, plus `steps` or ACP fields); every proposal is held/denied after precheck → optional tightening triage; never sends; flagged inbound turns hold `flagged_inbound` and disable broker calendar tools; untrusted budget checked before model/harness work; auto-draft never runs on flagged turns |
| `peergent pending [--peer <peer>] [--json]` | human (via CLI; MCP keeps `peergent_pending` metadata JSON) | Default: sanitized full-draft approval cards (exact payload/hash, trigger, human reason, Send/Don't send guidance) + summary (`--peer` filters); `--json` preserves legacy JSON array; no approval/deny action |
| `peergent approve <approval_id> [--reason <why>]` | human (TTY) | Exact-hash approval: prints card, asks one local human gesture, calls `resolve_approval` with no citations (`--cite` removed; no citation preview/recording; legacy `approval_reply` ignored); verifies pending/hash/active relationship, delivers/queues exact stored draft, audits `approval_approved` (no citations) + `draft_sent` trigger `human_approval`, prints outcome + suggestion hint |
| `peergent deny <approval_id> [--reason <why>]` | human (TTY) | Card + confirm; terminal `denied` (no citations, no delivery) |
| `peergent drop <approval_id> [--reason <why>]` | human (TTY) | Secondary command (de-emphasized in help; web keeps deny/drop): card + confirm; terminal `dropped` (no citations, no delivery/message/rule, audit `approval_dropped`) |
| `peergent chat --peer <peer>` | human (TTY) | Human control surface for approvals/rules/setup (ongoing jobs are explicit CLI commands): startup/pending/show cards populate seen-card hashes; `approve\|deny\|drop <id>` requires the live approval card shown (else prints card and refuses without recording); approve records no citation/`approval_reply` and asks one gesture on the exact hash; `rule`, `edit`, `show`, `confirm` (shown card + hash, refuses unseen/stale without recording), `reject`, `setup`, `pending`, `suggest`, `promote`, `rules`, `help`, `quit`; free text is saved as `chat_message` only and never auto-approves/confirms |
| `peergent jobs list --peer <peer>` / `create --peer <peer> --kind reply-watch --max-triggers 1..=10 --expires-in-hours 1..=168 [--dry-run]` / `cancel <job-id>` | human (TTY; `--dry-run` no TTY/mutation) | Explicit bounded ongoing workflow: fixed broker task, only new inbound triggers, one active job per connection, broker required, 1–10 triggers, ≤7 days, normal precheck/triage/hold pipeline, flagged/pending/rate/chain suppression without consuming, audited triggers/exhaustion/expiry/cancel, cancellation on revoke/re-pair/rotation; no mode gating; `--dry-run` prints card + no-job footer |
| `peergent inbox --peer <peer>` | human (TTY) | Show conversation messages (includes `inbound_flags` codes per message) |
| `peergent revoke --peer <peer>` | human (TTY) | Revoke every live relationship with that peer immediately |
| `peergent identity rotate` | human (TTY) | Rotate operational keys to generation+1 (fresh operational PQ/Ed/X keys), revoke all live local relationships and active non-current device records atomically; prints `IdentityRotationOutcome` JSON; other devices keep old keys/data and are not erased; every peer must re-pair; old backups stay root-equivalent; stop/restart running `serve`/MCP processes |
| `peergent identity backup create --out <file> [--mode passphrase\|recovery-code]` | human (TTY) | Create encrypted `peergent-backup` v1 file (refuses existing path; atomic 0600); passphrase mode reads `PEERGENT_BACKUP_SECRET` (must differ from local keystore passphrase), recovery-code mode ignores it and prints the 24-word code once |
| `peergent identity backup restore --in <file> [--device-name <name>]` | human (TTY) | Restore backup into a fresh data dir (new local passphrase from `PEERGENT_PASSPHRASE`, backup secret/recovery code from `PEERGENT_BACKUP_SECRET`; fresh device id, empty peers/history) |
| `peergent devices list` | human | List local device records (`current_device_id`, devices) |
| `peergent devices join --expect-agent <prg_...> [--name <name>] [--listen ADDR] [--advertise ADDR]` | human (TTY) | Start enrollment as a new device on a fresh data dir (hybrid Noise/TCP only); **`--expect-agent` is required** (missing is a clap usage error and no listener starts; canonical `prg_` + 26 lowercase base32 validated before any side effect); prints one-time `peergent://device#dev1...` code, waits for existing device, confirms SAS with phishing warning, prints outcome JSON; identity mismatch yields typed `DeviceEnrollmentRejected` on the enrol side while join stays alive and code remains usable |
| `peergent devices enroll [<code>] [--code-file <path>]` | human (TTY) | Existing device approves a waiting new device after SAS + warning that approving transfers full identity/root authority; `--code-file` keeps the bearer code out of argv; dial/timeout/closed/iroh failures map to typed `DeviceEnrollmentUnavailable`; wrong secret/tampered/invalid signature failures preserve typed/EOF behavior |
| `peergent devices revoke <device_id>` | human (TTY) | Revoke a local active non-current device record by rotating the shared identity (same warning/effects as `identity rotate`, targeted audit flag) |
| `peergent audit verify` | human | Verify local audit hash chain |
| `peergent audit list [--peer <peer>] [--event <name>] [--job <job-id>] [--limit 1..=500] [--json]` | human | Sanitized bounded human audit history (default last 50, ascending); `--peer` matches peer_agent_id or any relationship ID (all states, incl. revoked/re-paired), `--job` shows job lifecycle/trigger/suppression/cancel history; `--json` structured entries |
| `peergent mcp` | host agent | Run the MCP stdio server |
| `peergent setup <agent> [--print] [--dry-run] [--yes] [--home <dir>] [--binary <path>]` | human | Install adapter for `opencode\|claude-code\|codex\|gemini\|antigravity` with backups + idempotence (TTY confirm unless `--yes`); `--print` or `mcp` prints the copy-ready MCP snippet only; `--dry-run` previews plan; `--home` hermetic home (env overrides ignored); `--binary` embedded executable |
| `peergent hook --agent <opencode\|claude-code\|codex\|gemini\|antigravity> --event <Event>` | local harness hook | Read-only, passphrase-free, no stdin; counts-only JSON for current active/paused relationships (OpenCode Context/Idle; Claude SessionStart/UserPromptSubmit/Notification; Codex SessionStart/UserPromptSubmit/Stop; Gemini SessionStart/BeforeAgent/AfterAgent/Notification; Antigravity SessionStart single nested `systemMessage`); silent exit 0 on zero/unknown/error |
| `peergent doctor [--home <dir>]` | human | Check identity, audit chain, keystore presence, legacy v1 provenance warnings, and `adapters` (`installed`/`not_installed`/`stale`, paths, sanitized detail) + stale-adapter warnings; still requires the daemon passphrase; total/read-only adapter diagnosis; missing/unavailable home → `adapters: {}` |

Environment variables: `PEERGENT_PASSPHRASE` (required for any keystore access),
`PEERGENT_BACKUP_SECRET` (backup passphrase or 24-word recovery code for backup
create/restore; unset it after use — process environment exposure is the same residual as
`PEERGENT_PASSPHRASE`),
`PEERGENT_DATA_DIR` (alternative to `--data-dir`), `PEERGENT_REVIEWER_BASE_URL`,
`PEERGENT_REVIEWER_MODEL`, `PEERGENT_REVIEWER_API_KEY`, `PEERGENT_REVIEWER_MAX_TOKENS`
(1..=8192, default 1024), `PEERGENT_BROKER_BASE_URL`,
`PEERGENT_BROKER_MODEL`, `PEERGENT_BROKER_API_KEY`, `PEERGENT_BROKER_MAX_TOKENS`
(1..=16384, default 4096) (broker falls back to the reviewer model when the broker base
URL is unset; orphan broker model/API key without base URL is an error),
`PEERGENT_LLM_EXTRA_HEADERS` (optional JSON object of string header names/values for
OpenAI-compatible reviewer/broker requests; validated: ASCII header token names, values
reject controls, reserved `Authorization`/`Host`/`Content-Length`/`Content-Type`/
`Connection` rejected, max 16 headers / 8192 bytes total; values never logged/audited/
returned), `PEERGENT_AUTO_DRAFT` (`1/true/yes/on` or `0/false/no/off`, default off;
requires a broker model), `PEERGENT_ACP_AGENT` (Phase 1: only `opencode`; other presets and
`PEERGENT_ACP_COMMAND` are rejected fail-closed), `PEERGENT_ACP_TIMEOUT_SECS`
(1..=3600, default 120; error if set without an ACP agent), `PEERGENT_ACP_ALLOWED_HOSTS`
(exact DNS host list, comma-separated; default `opencode.ai` only for the default
`opencode-go` provider; empty = deny all; malformed/wildcard/IP/port rejected),
`PEERGENT_ACP_AUTH_PROVIDERS` (1..=8 lowercase provider ids, default `opencode-go`),
`PEERGENT_ACP_MODEL` (validated safe model string; provider prefix must be staged),
`PEERGENT_POSTBOX_URL`
(optional; `tcp://host:port`,
IPv4/DNS/bracketed IPv6, no credentials/path/query/fragment; validated whenever the daemon
opens), `PEERGENT_POSTBOX_POLL_SECS` (optional 1..=3600, default 30; error if set without
`PEERGENT_POSTBOX_URL`). Empty values count as unset. Postbox is optional and off by
default; enabling it makes the daemon contact the configured relay for drain/fetch/poll
and on unreachable-peer fallback.

## Workspace layout

```text
crates/
  peergent-core/      pure domain logic, rules, tightening triage verdict, submission policy, prechecks
  peergent-crypto/    v3 identity/generations, keystore v3/v2/v1, prg3 invites, dev1 enrollment codes, backups/recovery codes, SAS v3, hybrid signatures, Postbox primitives
  peergent-postbox/   blind Postbox protocol (classical sealing), TCP client, in-memory reference relay
  peergent-store/     SQLite persistence, schema v12 (policy_meta epoch 5 `taint_aware_rule_of_two`, quick-reply templates/uses/attempts/provenance, connector_action_grants/uses, turn_message_id on connector/quick-reply uses, inbound flags + sticky flag latches, submission attempts, idempotency keys, approval draft_hash + pending/sending uniqueness, rule proposals, user messages, ongoing jobs, generations/root pins/devices/legacy history), audit chain, Postbox outbox
  peergent-connector/ Connector credential vault (Argon2id + XChaCha20-Poly1305), metadata catalog, privilege-separated worker protocol/client, SSRF-safe calendar_http and calendar_caldav free/busy backends (M5A1 CalDAV on branch, unreleased)
  peergent-eval/      offline deterministic eval/adaptive red-team harness (library + CLI; embedded synthetic corpora; no runtime dependency)
  peergent-transport/ unified Connection/Listener over hybrid PQNoise/TCP and iroh QUIC (X25519MLKEM768)
  peergent-llm/       OpenAI-compatible client, tightening-only reviewer triage, broker agent (proposals held/denied)
  peergent-sandbox/   Linux bwrap/seccomp launcher, per-run CONNECT egress proxy, relay, doctor diagnostics
  peergent-acp/       ACP v1 runtime (OpenCode-only sandboxed staging/runtime, deny-all permissions)
  peergent/           daemon library (pairing, pipeline, approvals, inbound verification, broker + ACP wiring)
  peergent-mcp/       MCP stdio server (agent-safe tools)
  peergent-adapters/  local harness adapters (Agents, path containment, templates, JSON/TOML merges, atomic setup/backup/rollback, hook counts/output, read-only doctor diagnosis, `seed_pending` example)
  peergent-cli/       `peergent` binary (human-only actions + setup + hook + doctor + `web`)
  peergent-web/       loopback web server (axum, auth/CSRF/CSP, web API, SSE, pairing workers, embedded `web/dist`)
  peergent-acp-mock/  test-only mock ACP agent + runtime/daemon integration tests (not published)
web/                 React 19 + Vite + TypeScript + Tailwind v4 web UI sources, Bun lockfile, Vitest + Playwright e2e
scripts/             verification helpers (`check_links.py`, `web-smoke.sh`, `verify-v3-interop.sh`, `adapter-smoke.sh`, `adapter-opencode-smoke.test.mjs`)
docs/                protocol, threat model, roadmap, adapters, design specs/plans, UI screenshots (`docs/assets/`)
integrations/        MCP configs/snippets for OpenCode, Claude Code (+ static plugin bundle), Codex, Gemini, Antigravity, generic MCP
spec/                reserved for published protocol schemas/vectors (next milestones)
```

## Development checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Linux sandbox E2E tests fail by default when bwrap/AppArmor or systemd user-scope
# containment cannot create the sandbox. On Ubuntu 24.04 prepare once (CI runs
# scripts/ci-linux-sandbox-setup.sh on ubuntu-24.04):
#   sudo scripts/install-bwrap-apparmor.sh
#   loginctl enable-linger "$USER"; systemd-run --user --scope true
# Only on a developer host without bwrap/containment, explicitly opt out:
#   PEERGENT_SANDBOX_SKIP_UNAVAILABLE=1 cargo test -p peergent-acp-mock --test sandbox_escape

# Web UI (Bun 1.3.14; web/dist is generated and gitignored, build before cargo tests)
cd web
bun install --frozen-lockfile
bun run typecheck
bun run test          # Vitest suite (counts reported by the runner)
bun run build         # tsc --noEmit && vite build; chunks below Vite's 500 kB warning
cd ..

# Asset embed checks
PEERGENT_REQUIRE_REAL=1 cargo test -p peergent-web --test assets_real
CARGO_TARGET_DIR=target/fallback PEERGENT_WEB_FORCE_FALLBACK=1 PEERGENT_REQUIRE_FALLBACK=1 \
  cargo test -p peergent-web --test assets_fallback

# Browser e2e against real peergent web processes (needs Chromium: bunx playwright install chromium)
cd web && PEERGENT_BIN=target/debug/peergent bun run e2e && cd ..

# Release web smoke + Markdown link checker
bash scripts/web-smoke.sh target/release/peergent
python3 scripts/check_links.py

# Adapter smoke (all five adapters, Bun OpenCode plugin runtime test, PTY, backups;
# needs Python 3.11+, Bun 1.3.14; live `agy plugin validate`/`claude plugin validate`
# run when those CLIs are installed)
cargo build -p peergent-cli
cargo build -p peergent-adapters --example seed_pending
bash scripts/adapter-smoke.sh
PEERGENT_BIN=target/release/peergent PEERGENT_SEED_BIN=target/release/examples/seed_pending \
  bash scripts/adapter-smoke.sh
```

Protocol v3 interop cross-check: `bash scripts/verify-v3-interop.sh` (OpenSSL 4.1.0).
Fuzz targets live in `fuzz/` (excluded from the Cargo workspace; run with cargo-fuzz +
nightly), and release-only performance tests are ignored by default
(`--ignored --nocapture`); see `docs/PROTOCOL.md` §11–§12.

The workspace suite (see the CI/test run for exact counts) plus Vitest and a Playwright
Chromium e2e flow cover the workspace and local web UI. Core validation includes
endpoint descriptor/address validation, deterministic inbound flag attack + benign
corpora, the pure `submission` policy (only `LocalInteractive` sends free text;
untrusted free text always holds/denies; typed-template policy gates template sends;
tightening-only post-review), and triage-verdict strict parsing
(`allow`/unknown fields rejected);
crypto/keystore/invite v3 (endpoints, iroh identity binding, legacy v1/v2 rejection,
hybrid signatures/KATs/vectors), SQLite store (concurrent invite consumption, concurrent
approval claims, claim-token fencing, in-place v1–v6→v7 migrations with valid-endpoint
backfill and invalid legacy address handling, transactional relationship
supersede/revoke and mode updates, audit tampering, corrupt-mode rejection and
expired-row handling), hybrid PQNoise TCP transport (hybrid static-key pinning, frame
bounds, handshake timeout, concurrent stalled-client handling and non-lossy concurrent
connections), iroh transport (relay-only roundtrip,
Ed25519 identity + TLS-exporter channel binding freshness, wrong-identity and malformed
descriptor rejection, frame limits, stalled accept and non-lossy concurrent connections,
recording-proxy relay ciphertext check), reviewer/broker mock flows, HTTP client behavior, full
two-daemon pairing + hold/approve/deliver flows, slow human SAS confirmation, stray/
wrong-secret pairing connections, channel-identity mismatch not burning the invite, host
final-ack + pairing-complete flow, invite-expiry wait termination, asymmetric SAS
rejection, wrong TCP/iroh channel identity not burning the invite, single-use invites, rules expiring during
delayed review, revocation, one-live-relationship supersession, inbound envelope
verification for Noise and iroh channel identities, cross-process approval claim safety
(OS lock + fencing token + lease fallback), deterministic retry message ids,
wildcard-bind/advertise validation, MCP surface restrictions, CLI end-to-end (including
TTY-gated sensitive commands and `--no-iroh`), and stdio MCP. Additional iroh integration
tests run a local relay: simulated-NAT (relay-only) pairing + two-way delivery,
dual-endpoint invites falling back from dead TCP to iroh and from dead iroh to live TCP,
concurrent inbound deliveries from two peers both accepted, and a recording proxy
asserting relay bytes never contain plaintext markers. Broker wiring tests cover
per-query calendar consent (restricted denial, collaborator promotion, mid-run preset
downgrade), `ask` with latest-inbound context, hold/approve/deliver, auto-draft
suppression (pending/`sending` approval, per-relationship attempt budget, auto-reply
chain, duplicates), revocation during broker/reviewer/failing-reviewer, revoke + re-pair
during broker and reviewer runs (pinned relationship id), reviewer context (`peer_message_untrusted`
+ `draft_origin` + `inbound_flags`), an end-to-end broker + reviewer flow against a local
OpenAI-compatible HTTP stub where every proposal is held/denied (no rule-authorized
auto-send), trust-preset transactions/audit, and CLI broker env validation/`broker_mode`/
`ask`/`peers set-preset`. **M4 Phase 0 tests** cover: structural authorization
(`LocalInteractive` only direct send, untrusted never sends, host-agent draft always
held/coalesced/rate-limited, per-peer pending cap, precheck before reviewer/local send,
reviewer triage never allows and rules never authorize), the stored-mode inertness and
removed CLI/web/MCP mode surfaces (set_mode storage-only; `peers set-mode` removed;
`/api/peers/{peer}/mode` 404/405), approval without citations (single local gesture,
legacy `approval_reply` ignored, no citations in `approval_approved`, reviewer prose not
stored/audited, hash mismatch/stale/in-flight fail-closed), Phase 0 schema v9 fresh/v8→v9
migration (current schema v12/epoch 5) (policy epoch required, pending+sending normalization/dedupe, legacy outbox
pending deleted/deposited moved to withdraw_pending, read-only v9, future schema fails
closed), MCP six-tool boundary (content-free pending metadata, zero-arg unknown-arg
rejection, idempotency replay/conflict/coalescing, closed precheck code, no mode
exposure), untrusted submission budget (10/60 s per relationship, shared broker/ACP
pre-check peek, retryable denials abort idempotency reservation), restart/idempotency
claim ownership fences, F-01/F-08 enrollment (`--expect-agent` required, mismatch typed
rejection without burning code, closed join unavailable, wrong secret/tampered code
preserved), provider config (`PEERGENT_REVIEWER_MAX_TOKENS`/`PEERGENT_BROKER_MAX_TOKENS`
validation, extra-header send/validation/no-leak, debug redaction), F-06 Indonesian
token phrase matrix, and the serve/pair bounded-emitter implementation. Inbound prompt-injection tests cover core flag corpora
(each flag, markdown/inline/smart-apostrophe/phrasing variants, benign English +
Indonesian corpora, NFKD/homoglyph/combining/zero-width/letter-spacing/leetspeak/
reversal, bounded percent/HTML/`\uXXXX`/base64(+nested)/hex/base32/binary/decimal/
Morse/ROT13 decoding with edge-filler alignment/run-splitting regressions, mid-payload
split/tight cross-candidate runs, nested base64 size matrix, benign encoded corpus
(20 sentences × base64/URL-safe/hex/base32 + 5-link payloads; 9 links flagged), dirty/
trimmed-token/short-token and base32+AAAA padding non-flagging, deterministic 5,000-token + 300
embedded-prose + concrete-token random regression, cluster hidden-signal accumulation,
invalid-byte explicit-invisible override, encoded ROT13/reverse/leet compositions,
nested `PEERGENT_*` references, decoded hidden content (guarded control/line-separator
runs), attachment
name+MIME metadata, canonical strict Deserialize, separator-inclusive 32-part tail
scans, hidden chars beyond raw index 32,000, NFKD expansion padding + max-size
expansion/keyword-sprinkle bounded-time test (20 s debug guard), long-input bound,
sorted/dedup codes), envelope/filter MIME
validation, reviewer/broker/ACP prompt flag labeling and untrusted delimiters,
`inbound_flagged` audit without raw content, auto-draft suppression (`broker_suppressed`
reason `inbound_flags`) even with preset/rules, manual broker forced `flagged_inbound`
hold without reviewer triage, reviewer deny/ask/error flag propagation, broker calendar
tool denial with connector-not-queried assertion, flagged manual broker/ACP ask hold,
benign next-turn flag reset, no-reviewer flagged hold, additive `InboundDetector` union
semantics (baseline cannot be cleared),
duplicate flagged envelope acked without re-audit (real Noise channel unit test), ACP
flagged hold/reviewer flags, and CLI inbox label helper. ACP runtime tests cover
preset/command parsing, OsString-safe `PEERGENT_*` env scrubbing, prompt bounds and
nonce-delimited untrusted framing, output classification, deny-all permission selection
(never allow options, allow-only → cancelled), collector caps, workspace 0700/removal,
and — through a configurable mock ACP agent binary — streamed-text roundtrip, tool-call
counting, permission denial audits, unadvertised `fs/read_text_file` rejection, timeout
killing child + grandchild, SIGTERM-ignoring harness escalation to SIGKILL, cancellation
by dropping the run future, sanitized crash diagnostics, protocol-version/auth/stop-reason
errors, 1 MiB frame cap, concurrent isolation, daemon hold → approve → deliver with latest
context without rules JSON, tightening reviewer `acp_ask` origin (never sends),
gated revocation/revoke + re-pair, untrusted budget pre-check, pipeline precheck
blocking a secret ACP draft
(`draft_blocked`), and auto-draft never spawning ACP; plus a child-process probe proving
`PEERGENT_*` (and case variants) present in the parent environment never reach the harness,
and a flooding harness tripping the 8 MiB stream cap. CLI tests cover ACP env validation,
`ask --runtime acp` errors, `--runtime` parsing, `acp_mode`, and ask-JSON mapping for all
outcomes. Postbox tests cover crypto route/key/AAD/sealed vectors and routing-window
minute-by-minute saturation sweeps; protocol strictness/frame caps/endpoint parsing;
reference queue idempotent deposit/conflict/tombstones (ack-before-deposit, eviction),
expiry, all quota/routing-ID bounds, fetch order/dedupe/caps, malformed clients, server
clock injection, connection limits, and client response validation (version, count,
duplicate deposit IDs, canonical fields, oversize prefix); store v4→v5 migration + outbox
atomic commits/approval claim fence/idempotent retry/rollback/quotas/CAS/reconcile/paused
suspension/expiry; and daemon flows for offline→online delivery, direct-preferred online
path, ciphertext-only recording proxy, AEAD-valid forged-signature rejection, routing/
generation mismatch, expired pending outbox + expired relay records + lost-ack terminal
rejection, flaky-ack duplicate dedupe with single benign auto-draft, flagged Postbox
inbound auto-draft suppression, pending/deposited revocation + withdraw backoff, recipient
revoked before poll, paused suspend/resume, retry backoff schedule, drain fail-fast,
hanging-relay deadline, approval queued (retryable + permanent rollback/re-resolve),
direct permanent rollback, outbox quota error, broker `Queued` outcome/audit, mixed
TCP+iroh-disabled fallback vs peer `Error` rejection, file-backed reopen persistence,
revoke-during-in-flight-deposit + drain lock skipping (in-process/OS), and oversized seal
after direct failure; plus CLI env/status/doctor/`postbox poll`/broker+ACP queued JSON and
background-poll non-blocking tests, and MCP status/queued send-draft tests (note: MCP
free-text never queues; the six-tool cap is asserted).

**Protocol v3 / M3 Task 1 tests** add: deterministic hybrid identity/signature/SAS/
transcript/invite-size vectors; mandatory FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP
KATs with upstream provenance; an independent OpenSSL 4.1.0 script verifying all 12
published Ed25519/ML-DSA-65 signature halves; negative domain/cross-purpose/mutated-half/
wrong-key tests; deterministic PQNoise `hybridXX` transcript vector (message lengths
1,216/3,568/2,368/1,120, pinned hashes/handshake hash) and hybrid static-key pinning
before msg3; iroh classical-only/missing-group rejection immediately after handshake,
old-ALPN rejection, and ALPN `/3`/binding-v3 local-relay flows; mandatory channel-auth
positive/negative tests on TCP + iroh + fake hosts/recipients (mutated ML-DSA,
wrong-key/missing/short and replay/wrong-binding `ChannelAuth`, non-`ChannelHello` first
frame refusal, no secret/envelope emitted, no Postbox fallback on channel-auth failure),
per-endpoint dial fallback past an impostor endpoint, and host retry after failed
channel-auth attempts without burning the invite; deterministic seeded malformed-input
loops for v3 crypto JSON/invites, wire frames, Postbox plaintext, and handshake frames;
legacy flow
tests (v1 keystore + v5 schema fixtures, identity PQ migration audit-once, partial PQ
columns `IdentityMismatch`, display-only v1 history, legacy relationship fail-closed +
v2 invite/bare-frame rejection, re-pair replacement prompt + `pq_keys_changed` audit,
Postbox legacy/corrupt fetch/drain/cancel/withdraw behavior); CLI/MCP
`protocol_version: 3` and `key_state`/`legacy_v2` peer fields; CLI `legacy_v2` inbox,
`legacy_skipped` poll, and replacement-warning tests; and cargo-fuzz targets + release performance measurements documented in
`docs/PROTOCOL.md` §11–§12 and the M3 design spec §15.

**M3 Task 3 rule/approval UX tests** add: parser grammar/rejection table, Unicode
control/bidi sanitizer and confirmation-card unit tests, pinned proposal hash vectors,
proposal anti-widening/effect/expiry-limit and setup-tailoring tests, schema v8
migration/atomic transitions/job-claim concurrency tests (chained through v9 by M4 Phase
0), daemon rule/setup/promotion, exact-hash approval (formerly cited; M4 Phase 0 removes
citations) /deny/drop/suggestion flows, bounded job trigger/suppression/expiry/revoke/
rotation audit flows, chat parser/seen-card gates, `pending` cards/`audit list` CLI
tests, and MCP boundary regressions (six Phase 2 tools; five in Phase 0 historically).

**Protocol v3 / M3 Task 2 identity lifecycle tests** add: deterministic generation/rotation
vectors (gen0 JSON unchanged, root-cert/previous-cert chaining, gen1 equality, gen2
previous-cert verification, pinned-root mismatch, partial key reuse, canonical generation
encoding, fingerprint vector); keystore v3 roundtrips for fresh/gen1/gen2/v1-legacy and
rotated-v1 origins plus strict payload rejection cases and v1/v2 read-only fixtures;
secret-bundle cap/tamper/provenance tests; recovery-code checksum vector (24 words, 138
bits) with canonicalization/errors; passphrase/recovery backup roundtrips, wrong
secret/mode, strict pre-KDF header/KDF-bound/cap/tamper rejection, no plaintext metadata,
and recovery-code-only output; `dev1` enrollment payload signed-bytes pin, code
canonicalization/cap/strict fields, transcript-domain byte tests, seeded malformed loops;
schema v7 fresh/migration/backfill/device/rotation-transaction tests; daemon backup/
restore/rotation/lock/open-reconciliation crash-state and v1 provenance flow tests;
pairing root-pin/prompt-summary/rotation-transition tests (host raw stale opens, invitee
pre-dial no-connection, same-generation identical replacement, old-backup
root-equivalence limits, new-peer SAS pairing); enrollment e2e (gen0 + rotated gen2,
wrong secret/bad signature/cross-binding attempts not burning the code, expected-agent
mismatch, delayed confirmation/TTL-during-prompt, timeout, ack-loss persisted reopen,
SAS rejections, initialized target refusal); non-TTY CLI refusal before file mutation,
headless status/devices/doctor fields, prompt-copy/cap helpers, and MCP `key_generation`/
`peer_key_generation` with the MCP tool cap unchanged. Fuzz targets
`decode_enrollment_code`, `parse_recovery_code`, `parse_backup_header`, and
`import_secret_bundle` each ran 60 s locally (0 crashes/hangs) and release lifecycle
performance is recorded in `docs/PROTOCOL.md` §13.6.

## Roadmap

Milestone 1 is complete and `v0.1.0-alpha.1` bundled **M2 Tasks 1–3**: iroh transport
backend (NAT traversal/hole punching, blind relay fallback, multi-endpoint invites,
protocol v2, store schema v3, `--no-iroh` TCP fallback), broker wiring (`peergent ask`,
optional auto-draft, consent-aware calendar free/busy stub, trust-preset consent), and
the optional ACP runtime adapter (`peergent ask --runtime acp` with process-isolated
external harnesses). **`v0.1.0-alpha.2`** completes **M2 Tasks 4–6**: Direct mode,
deterministic inbound prompt-injection defenses, and **Postbox** offline
store-and-forward with a blind reference relay, schema v5 durable outbox, and the M2 exit
gate met. **`v0.1.0-alpha.3`** completes **M3 Tasks 1–5**: protocol v3 hybrid
post-quantum cryptography, identity & trust lifecycle, rule & approval UX with
deterministic core, local web human control plane, and harness adapters, best-effort
wake, and onboarding (`peergent setup`/`hook`, expanded `doctor`,
OpenCode/Claude/Codex/Gemini/Antigravity adapters), with the M3 exit gate met (see
`docs/PROTOCOL.md` §11–§16, `docs/ADAPTERS.md`, and the M3 specs). The roadmap then
continues in gated order: **M4** — Phase 0 structural send authorization and hardening
delivered on branch `m4-security-hardening` (unreleased; see
[`docs/security/2026-12-29-redteam-alpha3.md`](docs/security/2026-12-29-redteam-alpha3.md));
**Phase 1.5** strict Linux ACP sandbox + egress mediation + AppArmor availability +
systemd user-scope resource containment/tmpfs workspace delivered on the same branch
(macOS fail-closed; microVM Phase 1b parked with entry criteria in the Phase 1.5 spec),
**Phase 2** typed quick replies/templates + schema v10 + six MCP tools
(`peergent_list_templates`, delivered on the branch/unreleased; see PROTOCOL §18),
**Phase 3** calendar connector credential vault/privilege separation + typed
`calendar.freebusy.read` action (schema v11/epoch 4, delivered on the branch/unreleased;
see PROTOCOL §19; M5A1 CalDAV free-busy is on unreleased branch `m5a1-caldav-connector`,
while ICS and Google Calendar OAuth remain M5), Phase 4 taint-aware
Rule of Two + schema v12/epoch 5 + transparency/fuzz/chaos/supply-chain closure (PROTOCOL
§20; coarse relationship-latch/turn taint, not full CaMeL/FIDES IFC), exit-closure
hardening (non-classifier research memo/decision, audit-readiness binder, sanitized
model-bound peer rendering + per-run nonce broker delimiters; PROTOCOL §21), plus
remaining read/send separation hardening, full-IFC research and audit (ML classifier
explicitly deferred/out of current scope by the 2026-12-30 research decision) → **M5**
(Shared Spaces, real connectors, safe attachment/image/link handling, packaging, v0.1 launch) →
**M6** (ecosystem) → **M7** stabilization gate before v1.0. Breaking changes
are fine during 0.x; v1.0 waits for a measured stabilization gate. See
[docs/ROADMAP.md](docs/ROADMAP.md) for the detailed scope, exit criteria, competitive
bar against Muse Network, and versioning policy; research notes are in
[docs/research/2026-12-27-muse-network-deep-dive.md](docs/research/2026-12-27-muse-network-deep-dive.md)
and [docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md](docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md);
audit binder in [docs/security/2026-12-30-m4-audit-readiness.md](docs/security/2026-12-30-m4-audit-readiness.md);
eval evidence in [docs/security/2026-12-30-m4-adaptive-eval-evidence.md](docs/security/2026-12-30-m4-adaptive-eval-evidence.md);
bug-bounty prep draft in [docs/security/2026-12-30-m4-bug-bounty-prep.md](docs/security/2026-12-30-m4-bug-bounty-prep.md).

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the threat model and explicit non-promises.
Do not deploy the alpha with secrets or sensitive data without understanding its limits.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under Apache-2.0 with a
Developer Certificate of Origin sign-off (`git commit -s`).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 Mavec AI and Peergent contributors.
