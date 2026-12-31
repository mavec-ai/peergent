# Security Policy

Peergent is an alpha-stage security project: the latest release is `v0.1.0-alpha.3`
(M1 + M2 Tasks 1–6 + M3 Tasks 1–5 — protocol v3 hybrid post-quantum cryptography,
identity/trust lifecycle, rule & approval UX with deterministic core, loopback-only
local web human control plane, and local harness adapters/hooks/onboarding). M3 exit
gate met and tagged. **M4 Phase 0** (structural human-approval-only free-text send
authorization, tightening-only reviewer triage, five-tool MCP, schema v9, enrollment
`--expect-agent`, provider config hygiene, F-06 precision, N-01 non-blocking display
output, audit/error hygiene; Phase 2 later adds deterministic human-authored
`TypedTemplate` auto-send/queue) is implemented on branch `m4-security-hardening` and
**not yet released**;
version stays `v0.1.0-alpha.3` until the M4 gate. **M4 Phase 1.5** (strict Linux-only
bubblewrap/seccomp/egress proxy + systemd containment; macOS ACP fail-closed) is also on
the branch; **M4 Phase 2** is now implemented on the branch: human-authored exact-text
typed quick replies with deterministic policy, schema **v10** (`SCHEMA_VERSION=10`,
`POLICY_EPOCH=3`, `description=quick_replies_only`), six MCP tools
(`peergent_list_templates` plus `choice_id` selection), durable flagged-inbound latch and
persisted inbound flags, approval provenance, and `outbound_policy:
"quick_replies_only"`. **M4 Phase 3** is also implemented on the branch: encrypted
connector credential vault (`<data_dir>/connectors/vault.v1`, Argon2id v0x13 +
XChaCha20-Poly1305, separate 0600 passphrase file), privilege-separated
`peergent connector-worker` over an authenticated Unix socket, typed
`calendar.freebusy.read` action with bounded human-issued grants, schema **v11**
(`SCHEMA_VERSION=11`, `POLICY_EPOCH=4`, `description=quick_replies_and_connectors`),
and a strict SSRF-safe reference `calendar_http` adapter. Real Google/CalDAV OAuth
connectors remain M5. **M4 Phase 4** is also implemented on the branch: taint-aware
Rule of Two with sticky conversation taint, persisted-flag authority, turn-correlated
sensitive-read/template-egress fences, schema **v12** (`SCHEMA_VERSION=12`,
`POLICY_EPOCH=5`, `description=taint_aware_rule_of_two`), transparency/metadata-leak
audit, fuzz/seeded/chaos evidence, patched bundled SQLite via rusqlite 0.44
(`libsqlite3-sys 0.41`, SQLite 3.55.0, fixes RUSTSEC-2026-0459), and `cargo deny`
supply-chain CI. Full Phase 4 contract and residuals: PROTOCOL §20 and THREAT_MODEL
Phase 4; Phase 3/2 details remain in PROTOCOL §19/§18. **M4 exit-closure hardening** is also
on the branch: non-classifier defense research memo/decision (ML classifier explicitly
deferred/out of current scope), audit-readiness binder
(`docs/security/2026-12-30-m4-audit-readiness.md`), sanitized untrusted model-bound peer
rendering, and per-run random nonce broker delimiters (PROTOCOL §21); offline
deterministic eval/adaptive red-team harness (`crates/peergent-eval`,
`docs/security/2026-12-30-m4-adaptive-eval-evidence.md`); draft bug-bounty preparation
(`docs/security/2026-12-30-m4-bug-bounty-prep.md`, not live). Windows is an explicitly
unsupported target. M4 exit gate remains open (external audit + live bug-bounty
program; Phase 1b parked).
We take security reports seriously and welcome responsible disclosure.

## Reporting a vulnerability

Please **do not open a public issue** for suspected vulnerabilities. Instead:

- Use GitHub's private vulnerability reporting on `github.com/mavec-ai/peergent`
  (Security → Report a vulnerability), or
- Contact the maintainers privately via the repository's security advisory channel.

Include:

- affected version/commit,
- a clear description of the issue and impact,
- reproduction steps or a proof of concept (if safe to share),
- any suggested mitigation.

We aim to acknowledge reports within a few business days. Please allow reasonable time
for a fix before public disclosure.

## Scope

In scope (M1 + M2 Tasks 1–6 + M3 Tasks 1–5 + M4 Phases 0/1/1.5/2/3/4 on branch;
protocol v3, store schema v12 policy epoch 5, envelope v3, six MCP tools):
- pairing protocol and invite handling (single-use expiring signed multi-endpoint `prg3`
  invites, maximal 32 KiB code cap, hybrid Ed25519 + ML-DSA-65 signatures, atomic consume,
  v2 `prg1`/payload rejection, channel-auth-ordered pairing, SAS v3, pre-SAS replacement
  warnings);
- hybrid PQNoise TCP (`Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` via clatter +
  ML-KEM-768 adapter, hybrid static-key pinning before msg3, frame caps, panic boundary),
  iroh QUIC/TLS 1.3 with mandatory `X25519MLKEM768` group enforcement immediately after
  handshake and ALPN/exporter `/3`, and mandatory responder hybrid channel authentication
  on every connection before invite secrets or envelopes are sent;
- identity generations/root anchor: root-signed `rotation_cert` + previous-generation
  operational `previous_cert`, pinned peer root keys, rollback/same-generation/partial-
  reuse/skipped-generation rejection on both host and invitee before consume/dial/SAS,
  strict generation-0 compatibility; keystore v3 (`pq_key_origin`/`root_pq_origin`,
  v1/v2 read-only), zeroizing secret bundle; passphrase/recovery-code encrypted backups
  (Argon2id 64 MiB/t=3/p=1, pre-KDF strict header/KDF bounds/caps, 12..=1024 byte
  passphrase, 24-word checksummed 138-bit recovery code, no plaintext metadata, atomic
  0600 no-overwrite backup file writer); authenticated TCP-only device enrollment
  (`dev1` code, temporary generation-0 identity, dual human SAS, signed
  open/confirm/complete/ack transcripts, redacted/zeroized bundle wire wrapper, required
  pinned `--expect-agent <prg_...>` validated before join side effects, mismatch typed
  rejection while join stays alive/code unconsumed, typed `DeviceEnrollmentUnavailable`
  on dial/timeout/closed/iroh failures, preserved wrong-secret/tampered/signature
  behavior, mismatch-oracle documented residual, wrong-code/replay/phishing boundaries);
  `identity.lock` + `.next`/store atomic ordering/open reconciliation for
  init/restore/enroll/rotate; human-only TTY CLI gates and warnings;
- v3 envelopes and hybrid signatures (Ed25519 + ML-DSA-65 both required, purpose/domain
  separation, strict lengths/canonical encodings), legacy v1/v2 ingress rejection, hybrid
  inbound verification, precheck/tightening triage validation, **human-approval-only
  structural free-text send authorization** (Phase 0; private `AuthorizedSend` token;
  `LocalInteractive` exact TTY send or `HumanApproval` exact draft hash; Phase 2 later
  adds human-authored `TypedTemplate` auto-send/queue only through deterministic
  template policy; MCP/broker/ACP free text always held/denied; no Direct/Mediated
  outbound policy, no reviewer allow, no rules as send authority), approval
  integrity/coalescing/caps/idempotency, deterministic inbound
  prompt-injection defenses (F-06 Indonesian precision), broker runtime, optional ACP
  runtime adapter (process isolation, env scrubbing, deny-all permissions, bounded
  output; historical Phase 0 residual, superseded by Phase 1.5 Linux sandbox/egress and
  macOS fail-closed), Postbox blind store-and-forward (v3 envelopes/
  sealing boundaries, legacy/corrupt outbox handling, schema v9 outbox migration cancelling
  legacy queued authority), bounded serve/pair display emitters (N-01), schema v9
  downgrade guard + v8→v9 migration, audit/error hygiene, audit chain, MCP boundary
  (Phase 0 five tools, raised to six tools by Phase 2 `peergent_list_templates`) +
  restricted `AgentHandle`, CLI input handling;
- local data migrations: keystore v3 writes + v1/v2 read, SQLite v1–v8 → v9 in-place
  migrations (v8→v9 policy epoch 2 required, `draft_hash` backfill, pending+sending
  legacy approval normalization/dedupe/close, corrupt legacy approval JSON fails closed,
  legacy Postbox pending outbox deleted / deposited moved to withdraw_pending), v6→v7
  generation defaults + root-pin backfill for normal v3 rows (legacy/corrupt roots stay
  empty → no trusted baseline), device records/current uniqueness, identity PQ backfill
  + audit-once, legacy v1 message display-only history, legacy v2 relationship
  fail-closed and v3 re-pair semantics, partial/corrupt pin failure; old binaries reject
  schema v9 (downgrade guard);
- rule & approval UX (deterministic EN/ID rule parsing and canonical preview/confirmation
  cards, hash-pinned confirmation, exact-hash one-gesture approvals with no citations,
  draft-hash integrity, deny/drop, bounded standing-rule promotion, explicit Reply-watch
  jobs, human audit list; schema v8 base + v9 Phase 0 tables; rules never authorize sends);
- loopback-only local web control plane (one-time bootstrap token in URL fragment,
  in-memory hashed sessions + CSRF + strict Host/Origin/Sec-Fetch-Site/JSON checks,
  CSP/no-CORS/no-store, TTY gate, optional user TLS reverse proxy with exact-origin/
  `__Host-` cookies, CSRF-protected mutations routed through daemon authority, Phase 0
  approve with required `expectedDraftHash` + optional `reason` only and `{outcome}`
  response, removed mode route/UI, `outbound_policy`/`review_mode` status, pairing
  host/join workers with both-sides SAS, multi-frame QR, pause/resume/Postbox deferral,
  read-only views/SSE);
- local harness adapters and hooks (`peergent-adapters`, OpenCode/Claude Code/Codex/Gemini
  legacy/Antigravity adapters, canonical-home containment + 0700 backups + exclusive
  staging/rollback/idempotence, secret-free wrappers where only the MCP wrapper reads the
  passphrase from MCP env/OS keychain, fail-open hook launchers with passphrase unset,
  read-only query-only counts-only `peergent hook` with no peer content/blocking fields,
  Antigravity SessionStart-only single nested `systemMessage`, total read-only `doctor`
  adapter diagnosis, sanitized parse errors);
- published vectors/KATs and independent checks (FIPS 203/204 ACVP KATs, OpenSSL 4.1.0
  signature composition script, deterministic PQNoise transcript, SAS/invite/transcript
  vectors), identity lifecycle vectors/size pins/backup-header and enrollment transcript
  tests, adapter/smoke/live-CLI checks, fuzz targets, and performance bounds.

Out of scope / known limitations (see `docs/THREAT_MODEL.md`): prompt-injection success
against a human-approved flow; **precheck is not DLP** (arbitrary secrets/sensitive
content outside known patterns can be held and approved); **same-UID host/terminal and
PTY gates are not an OS sandbox** (the private `AuthorizedSend` token and TTY checks are
structural/automation guards, not proof of humanness; in-process embedders and same-UID
PTY automation are outside the boundary); kernel-level sandboxing/egress mediation for
ACP harnesses is delivered on Linux in **M4 Phase 1.5** (macOS ACP fails closed; microVM
Phase 1b parked); typed quick replies/templates, schema v10, and
`peergent_list_templates` (**M4 Phase 2, delivered on branch `m4-security-hardening`,
unreleased; MCP has six tools**; residuals: selection steering, template text visible to
agents/providers, no-refund uses, best-effort withdrawal); calendar connector credential
vault/privsep + typed `calendar.freebusy.read` grants (**M4 Phase 3, delivered on branch
`m4-security-hardening`, unreleased**, schema v11/epoch 4; residuals: same-UID boundary,
public DNS/CA port 443 only, no-refund uses, wall-clock TTL extension; real Google/CalDAV
OAuth connectors remain M5); **hybrid PQ sealing for Postbox records**
(records remain classical X25519/XChaCha20Poly1305 carrying v3 hybrid-signed envelopes);
no formal/commissioned audit of `clatter`, `ml-kem`, `ml-dsa`, or iroh/noq/rustls;
clatter's lack of SEEC bad-RNG hardening; no independent executable exact-suite PQNoise
interop (herrie covers BLAKE2s vectors only); no hybrid PQ ratchets; no classifier model
(explicitly deferred/out of current M4 scope after the 2026-12-30 non-classifier
defense research/decision; deterministic EN/ID tripwires + architectural controls only;
`docs/research/2026-12-30-prompt-injection-non-classifier-defenses.md`); Linux ACP
kernel sandbox/egress/
containment delivered in Phase 1.5 (macOS fail-closed, Phase 1b parked); no SSO/SCIM,
DLP, SIEM, or MDM; relationships are 1:1 only;
draft text is text-only with an 8,000-character cap; no Spaces yet; web UI is
loopback-only (user TLS tunnel/proxy is trusted; browser/session/same-UID/PTY residuals
in `docs/THREAT_MODEL.md`); harness adapters/hooks run with user permissions and inherit
user-exported env until launchers unset/plugin strips it, Codex `/hooks` trust is
harness-side and binds the hook definition not launcher bytes, Antigravity/Gemini
interactive TUI demos are manual, Gemini legacy newest-CLI integrity registration caveat,
no autonomous wake; DoS beyond implemented timeouts/limits/bounded queues (serve/pair
display output drops lines under backpressure by design; DB/audit/inbox remain
authoritative); default iroh uses **n0 public relays/DNS-PKARR discovery** (`--no-iroh`
disables; relay operator metadata visible); relay/discovery metadata visibility; the
Postbox reference relay is in-memory plain TCP for local/private/testing scope
(durable/TLS/QUIC/admission-controlled Concierge is M6) with documented unauthenticated-
relay/linkability/static-key-FS residuals; protocol v2 peers are intentionally
unsupported (no downgrade); v2-era recorded traffic is not retroactively protected; v1
migration sets persistent `legacy_v1_derived` provenance — rotation makes operational PQ
keys fresh but the root ML-DSA seed and old v1 backups remain root-equivalent until a
fresh identity is created (no remote wipe/escrow; root seeds/backups carry full identity
authority); no sync/fan-out or per-device messaging keys; enrollment code-phishing/
stolen-code requires human fingerprint/code hygiene (the required `--expect-agent`
mismatch error is an oracle to a code holder); ack loss/partial enrollment persistence is
not rolled back; same-UID local processes and running daemons not restarted after
rotation are outside the lock protection; compromise of the local OS/account.

## Hardening already in place (M1 + M2 Tasks 1–6 + M3 Tasks 1–5 + M4 Phase 0 on branch)

- **Hybrid PQ key exchange:** TCP PQNoise `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256`
  (clatter 2.3.0, prologue `peergent/transport/v3\0`, 4-message handshake, 4-byte frame
  prefix, 65,535-byte handshake cap, 65,519-byte app plaintext cap; hybrid static keys
  verified before msg3; panic boundary). iroh 1.7 QUIC/TLS 1.3 requires
  `X25519MLKEM768` immediately after handshake before stream creation/exporter binding;
  classical/missing groups fail closed; ALPN `peergent/transport/3`; old `/1` rejected;
  relay HTTPS may be classical (sees only ciphertext).
- **Mandatory responder channel authentication:** every connection on both transports
  performs `ChannelHello` → `ChannelAuth` (Ed25519+ML-DSA-65 signature over
  `peergent/channel-auth/v3/responder\0 || channel_binding`) and the dialer verifies it
  against pinned/invite keys before sending `InviteOpen`/secret or `Envelope`. Runs inside
  each endpoint attempt so impostors cannot block fallback. Closes active Ed25519-only
  iroh impersonation and gives TCP the same live hybrid responder proof; dialer
  authenticated by hybrid signature on its first application frame.
- **Hybrid signatures:** Ed25519 + ML-DSA-65, both required, over purpose/algorithm
  domain-separated prefixes (`Invite`, `PairOpen`, `PairConfirm`, `Envelope`,
  `ChannelAuth`, `IdentityRotate`, `DeviceEnroll`); strict canonical base64url/length/
  key validation; deterministic signatures; old Ed25519-only verification removed from
  active paths.
- **Identity lifecycle hardening:** root-anchored generations with dual certificates
  (root + immediately previous operational Ed25519/ML-DSA), live peer root pins, strict
  transition checks on both pairing roles (root mismatch/rollback/same-gen swap/skipped
  generation/partial reuse rejected before consume/dial/SAS); rotation atomically updates
  identity/revokes live links + active non-current devices/audits with `.next` crash
  recovery; keystore v3 persists origins; `identity.lock` + fsync/rename commit ordering;
  strict bundle/backup/recovery parsers validated before KDF with caps and zeroization;
  enrollment authenticates temporary and existing identities over hybrid PQNoise, uses
  dual SAS warnings/fingerprint summaries, signed transcript domains, one-time code
  secret hash, expected-agent pin, fresh-dir-only persistence, and transactional device
  records; required `devices join --expect-agent` pin with typed mismatch/unavailable
  errors and documented mismatch oracle; five MCP tools in Phase 0 with no lifecycle
  authority.
- **Protocol v3 strictness:** `prg3`/payload v3 invites (max 32 KiB before parsing),
  `WireFrame {v:3}` wrapper, envelope `v=3` prechecks on wire and in Postbox plaintext,
  v2 invites/bare frames/classical Noise/ALPN peers rejected; no downgrade.
- **Pin-state and legacy safety:** tri-state `classify_peer_pins` (`Complete`, `LegacyV2`,
  `Corrupt`) checked at every submit/draft/approve/deliver/dial/Postbox/inbound entry;
  legacy relationships fail closed (`LegacyRelationship`) and are superseded by fresh v3
  pairing with pre-SAS replacement warning and `pq_keys_changed` audit; corrupt/partial
  pins fail closed; legacy v1 messages are display-only history, never verified/stored
  via active ingress; legacy/corrupt Postbox outbox rows are cancelled locally or
  withdrawn without depositing new work.
- **Migrations:** keystore v3 (four independent OS-random operational seeds when
  generated; Argon2id 19 MiB/t=2/p=1 + XChaCha20-Poly1305, random salt/nonce, KDF header
  AAD, caps, atomic fsynced 0600 write in 0700 dir); v1/v2 read-only; SQLite schema v9
  (v7 generations/root pins/devices, v8 rule proposals/user messages/jobs, v9
  policy_meta epoch 2/submission_attempts/idempotency_keys/approval draft_hash +
  pending-sending uniqueness + v8→v9 legacy active approval/outbox cleanup) with
  in-place v1–v8 migrations; legacy identity row PQ columns backfilled transactionally
  with `identity_pq_migrated` audited once; partial identity columns fail
  `IdentityMismatch`; no automatic keystore rewrite; v1 provenance warnings persist
  until operational rotation (root provenance remains until fresh identity). Old
  binaries reject schema v9; open/read-only/open_in_memory require policy epoch 2.
- **Vectors/evidence:** FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP KATs with upstream
  provenance; pinned identity/signature/transcript/SAS/invite-size vectors; independent
  OpenSSL 4.1.0 script verifies all 12 published signature halves over exact
  domain-prefixed messages; deterministic PQNoise transcript vector; cargo-fuzz targets
  with bounded local sessions; release performance numbers and bounds.
- **Envelopes and pairing:** v3 hybrid-signed envelopes; inbound verification checks
  relationship/state/generation/sender/recipient/pin-state/channel/expiry/signature;
  message-id dedupe; single-use expiring invites with only secret hash stored; mutual SAS
  confirmation (v3 domain) with signed hybrid transcripts; nothing persisted unless both
  humans confirm and channel auth/confirmations verify.
- **Human-approval-only structural send authorization (M4 Phase 0, free text):** for
  free text, only `LocalInteractive` (exact human TTY `peergent send`; `require_tty`
  before opening the daemon; precheck only, no reviewer/rules/peer context) or
  `HumanApproval` (exact stored draft hash resolved by one local gesture; no
  citations/reply text) can send. Phase 2 later adds human-authored `TypedTemplate`
  quick replies that may auto-send/queue only through the deterministic template policy
  (holds on flags/taint/stale turn/same-turn sensitive read/pending/chain/etc.). MCP,
  broker (`ask`/auto-draft), and ACP free text is always held or denied; no rule, mode,
  or reviewer verdict authorizes a send. `AuthorizedSend` is a daemon-private
  capability token with private fields binding relationship/generation/draft hash (and
  approval/claim/message ids for approvals; template hash/use/choice provenance for
  templates), constructible only by the local, exact-hash approval, and deterministic
  `send_authorized_template` paths; all transport delivery is reached through it
  (delivery helper remains crate-internal by Rust sibling visibility — residual
  documented). Reviewer is
  tightening-only triage (`{"decision":"deny"|"ask"}`, prompt `peergent-reviewer-v2`,
  unknown fields/`allow` rejected, no citations/says-nothing/redaction auto-send,
  default `max_tokens` 1024); optional `reason` is discarded and never stored/audited/
  logged/returned over MCP. Direct/Mediated outbound modes removed/ignored/hidden (CLI
  `peers set-mode`, web mode route/UI removed; stored mode storage-only); rules remain
  for other consent/tool surfaces only. Deterministic precheck runs first on every path
  and returns/audits closed reason `precheck failed` + `violation_count` (not DLP).
- **Limits/idempotency/approval integrity:** untrusted submissions max 10 per 60 s per
  relationship (local human send exempt; broker/ACP pre-check budget before model/harness
  work); pending approvals capped at 20/peer and 100 global (live relationships,
  `pending`+`sending`); identical pending drafts coalesce; identical draft while
  `sending` denied with `approval_in_progress`; MCP `idempotency_key` (1–128 chars)
  with claim-id ownership, 120 s in-flight TTL, 24 h completed TTL, retryable denials
  aborted/not cached; store atomic APIs; schema v9 `draft_hash` + unique pending/sending
  index. Hash-pinned approvals re-verify hash/active/id/generation/`chat.send`; resolved
  only after peer acknowledgement; delivery failures remain pending; legacy
  `ApprovalReply` rows ignored.
- **Audit/error hygiene:** `LlmError::code()`/`AcpError::code()` closed codes audited for
  `broker_failed`/`acp_failed`/`draft_delivery_failed`/`approval_delivery_failed`
  (`error_code`); `acp_permission_denied` fixed kind `permission_request` (no harness
  title/kind); precheck public/audit reason closed; reviewer prose never stored/audited/
  MCP; `approval_approved` no citations; `draft_sent` triggers `local_interactive`/
  `human_approval`; hold triggers closed; `draft_held` may include closed `triage_error`.
  Audit log hash-chained (`peergent audit verify` detects naive row tampering; the chain
  is unkeyed, so same-UID recomputation or tail truncation is outside the boundary —
  accepted residual).
- **MCP boundary (Phase 0: exactly five tools):** `peergent_status`,
  `peergent_list_peers`, `peergent_send_draft`, `peergent_pending`,
  `peergent_audit_verify`; no `peergent_list_rules`, no `request`; restricted
  `AgentHandle` facade; status `outbound_policy: "human_approval_only"`, `review_mode`
  `"reviewer"|"strict"`, peers omit `mode`/`lower_security_tier`; pending returns
  content-free metadata only; zero-arg tools reject unknown args; `idempotency_key`
  optional; no approval/rule mutation/raw inbox/preset/broker/ACP authority; status
  reports `protocol_version: 3`, peers `key_state`/`legacy_v2`, inbox `legacy_v2`.
- **Provider config hygiene:** `PEERGENT_REVIEWER_MAX_TOKENS` (1..=8192, default 1024),
  `PEERGENT_BROKER_MAX_TOKENS` (1..=16384, default 4096), `PEERGENT_LLM_EXTRA_HEADERS`
  JSON object of string headers sent on OpenAI-compatible reviewer/broker requests;
  validated ASCII token names, no control chars, reserved `Authorization`/`Host`/
  `Content-Length`/`Content-Type`/`Connection` rejected, max 16 headers / 8192 bytes;
  header values never logged/audited/returned; model name passed unchanged.
- **Enrollment/UX/availability hardening:** F-06 Indonesian `credential_exfiltration`
  pattern drops bare `token` (only qualified `token akses|penyegar|api|autentikasi|
  sesi|login|keamanan|rahasia`; benign “kirim token listrik/rapat”, “Token
  REV-LINK-SETUP” unflagged; precision hygiene, not a boundary). `peergent serve`/postbox
  poll and `pair join` stdout **and** stderr use bounded drop-on-full emitters (queue
  256, writer thread, `try_send`); inbound protocol loop never blocks on an unread pipe;
  DB/audit/inbox authoritative; drop note on stderr when queue has space. Approval UX:
  CLI approve no `--cite`; chat approve records no citation/`approval_reply`; web
  approve requires `expectedDraftHash` + optional `reason` only (rejects `replyText`/
  `citationIds`; response `{outcome}` only); drop secondary in CLI help; jobs/setup/rule
  suggestions no mode gating.
- **Do not overstate:** precheck is not DLP; same-UID host/terminal/PTY gates are not an
  OS sandbox; Linux ACP is sandboxed/resource-contained in Phase 1.5 (macOS fails closed);
  Phase 2 quick replies/schema v10/`peergent_list_templates` are delivered on branch
  `m4-security-hardening` (unreleased; six MCP tools; selection steering/template text
  visibility/no-refund uses/best-effort withdrawal residuals); Phase 3 calendar
  connector vault/privsep + typed `calendar.freebusy.read` grants (schema v11/epoch 4)
  are delivered on branch `m4-security-hardening` (unreleased; residuals: same-UID
  boundary, public DNS/CA port 443 only, no-refund uses, wall-clock TTL extension; real
  Google/CalDAV OAuth connectors remain M5); Phase 4 taint-aware Rule of Two (schema
  v12/epoch 5) is delivered on branch (sticky taint, persisted flags, turn correlation;
  residuals: best-effort EN/ID flags, no full IFC/CaMeL, template selection steering on
  eligible unflagged templates, check-then-network linearization, `fuzz/Cargo.lock`/
  `web/bun.lock` outside `cargo deny` scope, no external audit; PROTOCOL §20,
  `docs/TRANSPARENCY.md`).
- Reviewer/broker endpoints must be HTTPS unless loopback; explicit timeouts; non-2xx
  errors fail closed; provider output token budgets configurable (defaults 1024/4096);
  extra headers validated and never logged.
- Broker: calendar free/busy requires `active` + `calendar.freebusy.read` re-checked on
  every tool query; audits never contain slot contents; auto-draft is opt-in, per-run
  detached after ack, rate/attempt bounded, and stops automatic reply chains; every
  proposal held/denied; rules are preferences only.
- ACP runtime: ephemeral 0700 temp workspace, `PEERGENT_*`/`PEERGENT` env removed
  (case-insensitively), no fs/terminal client capabilities, every permission request
  denied, 1 MiB frame and 8 MiB per-run stream caps, output cap, PID-reuse-safe
  timeout/process-group cleanup; no rules JSON in prompt; drafts always held/denied
  after precheck/triage (never auto-sent; Phase 4 adds sticky taint/turn fences).
  *(Phase 0 historical: same-UID/unsandboxed; superseded by Phase 1.5 strict Linux
  bwrap + seccomp + CONNECT proxy/relay + systemd user-scope containment; macOS ACP
  fails closed and Phase 1b microVM is parked.)*
- Outbound policy (Phase 0 free text): single human-approval-only free-text policy;
  Phase 2 later adds human-authored `TypedTemplate` auto-send/queue only through the
  deterministic template policy; historical Direct mode removed as an outbound policy
  (CLI/web toggles and mode fields gone; stored mode ignored/hidden); all untrusted free
  text is held/denied; local exact TTY send and exact-hash approval are the only
  free-text send bases; private `AuthorizedSend` capability token; rules never authorize
  sends.
- Inbound prompt-injection defenses: deterministic bounded linear-time screening for six
  flag codes over text and attachment name/MIME metadata with bounded decoding; prompts
  label peer content untrusted and carry flags; newly inserted flagged messages audit
  `inbound_flagged` (codes only); auto-draft suppressed, broker calendar tool denied,
  untrusted drafts on flagged turns hold with `flagged_inbound` before triage, optional
  additive `InboundDetector` union (tightening only); Phase 4 makes taint sticky via
  durable `relationship_flag_latches`, treats persisted flags as authoritative (unioned
  with detector, missing/corrupt fails closed), pins `turn_message_id` on connector/
  quick-reply uses, and holds same-turn sensitive read → template egress as
  `rule_of_two`; flags remain best-effort EN/ID tripwires, not a classifier; F-06
  Indonesian precision fix.
- Postbox: blind store-and-forward with opaque sealed records (ephemeral X25519 +
  XChaCha20Poly1305, context-bound key/AAD; classical sealing over v3 hybrid-signed
  envelopes; sender authenticity solely from the inner hybrid signature + pinned keys and
  pin-state/relationship checks; forged AEAD-valid records rejected/audited/acked);
  rotating 24 h routing IDs, ≤72 h TTL, duplicate/tombstone idempotency, bounded relay
  quotas/frames/timeouts, direct-first fallback only on unreachable-class errors with
  explicit `Queued` outcomes (not recipient receipt); schema v6 durable outbox with
  atomic commit/approval fence/claim-safe rollback/CAS/reconcile, `legacy_skipped` fetch
  count, legacy/corrupt outbox local cancellation/withdraw; recipient re-verifies
  relationship/pin-state/generation/expiry/hybrid signature and shares direct
  ingest/flag/auto-draft/dedupe parity; CLI/MCP queued/outbox/legacy status output and
  audit details contain no plaintext, ciphertext, keys, routing or deposit IDs. Reference
  relay is local/private/testing only; deployable Concierge is M6.

## Non-promises

The reviewer/broker models and external ACP harnesses can be wrong; reviewer triage is
advisory tightening only and never an authorization source; prompt injection is not
solved; precheck is not DLP; same-UID host/terminal/PTY gates are not an OS sandbox;
network metadata is visible to observers and relay operators (default iroh uses n0
relays/DNS-PKARR discovery; `--no-iroh` disables). Phase 1.5 delivers Linux ACP kernel
sandbox/egress mediation/containment (macOS ACP fails closed; microVM Phase 1b parked);
Phase 2 delivers quick replies/schema v10/`peergent_list_templates` on branch (six MCP
tools, unreleased; residuals in PROTOCOL §18); Phase 3 connector vault/privsep + typed
`calendar.freebusy.read` grants are delivered on branch (schema v11/epoch 4, unreleased;
PROTOCOL §19; real OAuth connectors remain M5); Phase 4 taint-aware Rule of Two + exit
hardening (schema v12/epoch 5) is delivered on branch (PROTOCOL §20/§21;
`docs/TRANSPARENCY.md`; audit-readiness binder
`docs/security/2026-12-30-m4-audit-readiness.md`; no external audit; classifier
explicitly deferred/out of current scope). Relationships are
1:1 only, drafts are text-only with an 8,000-character cap, Postbox sealing is classical,
and there is no SSO/SCIM, DLP, SIEM, or MDM integration. Hybrid PQ is
shipped for transports, channel auth, invitations, pairing transcripts, and envelopes, but
Postbox record sealing remains classical X25519/XChaCha20Poly1305, `clatter`/`ml-kem`/
`ml-dsa`/iroh are not formally audited, clatter lacks SEEC bad-RNG hardening, and no
independent exact-suite PQNoise executable interop is claimed. v2 peers are intentionally
rejected; v2-era traffic is not retroactively protected; v1-migrated keystores retain
persistent `legacy_v1_derived` warnings until operational rotation, and their root ML-DSA
seed/old backups remain root-equivalent credentials until a fresh identity is created.
Backups, keystores, and enrolled devices contain the full identity/root authority;
revocation is local rotation + manual peer re-pair, without remote wipe or cloud escrow.
Postbox reference-relay plain-TCP
metadata / static-key forward-secrecy and unauthenticated-relay residuals are documented
in `docs/THREAT_MODEL.md`; there is no kernel-level sandbox for ACP harnesses yet (M4), so
a same-UID harness is trusted software whose model behavior is contained rather than a
confined malicious process; real calendar connectors are not implemented yet; the Postbox
relay is not a production/deployable service until M6 Concierge. Do not use this alpha to
protect secrets or sensitive personal data in adversarial settings.

- **Rule & approval UX (M3 Task 3 + M4 Phase 0):** bounded linear-time EN/ID rule
  grammar; exact canonical rule preview/confirmation cards with pinned proposal hash and
  explicit TTY + reply-bound confirmation; exact-hash one-gesture approvals with
  daemon-verified draft-hash integrity (no citations/reply text; legacy `ApprovalReply`
  ignored); deny/drop (drop secondary in CLI help); bounded 7-day standing-rule promotion
  preview; explicit bounded Reply-watch jobs; human audit listing; schema v8 base + v9
  Phase 0 migrations; rules never authorize sends.
- **Local web control plane (M3 Task 4):** loopback-only `peergent web`, TTY gate,
  one-time fragment bootstrap token, in-memory hashed sessions, per-session CSRF, strict
  origin/content-type checks, CSP/no remote assets/no CORS, CSRF-only human mutations
  through daemon authority, pairing workers with SAS/QR, pause/resume with Postbox
  deferral, read-only GET/SSE.
- **Harness adapters (M3 Task 5):** `peergent setup` canonical-home containment, 0700
  backups, exclusive staging/atomic commit/rollback, sanitized config parse errors,
  `.claude.json` 0600, idempotence; secret-free wrappers (MCP wrapper sole passphrase
  reader via MCP env/OS keychain); hook launchers unset passphrase/fail open silently;
  read-only query-only counts-only `peergent hook` (exact schema v12 + `policy_epoch=5`
  check, no peer content/IDs/blocking fields); Antigravity SessionStart-only single
  nested `systemMessage`; total read-only `doctor` adapter diagnosis with stale warnings;
  adapter smoke + CI incl. Bun plugin runtime tests, PTY confirmation, and live CLI
  validation. Adapters add no MCP authority (six tools on branch, Phase 2; five in Phase 0).
