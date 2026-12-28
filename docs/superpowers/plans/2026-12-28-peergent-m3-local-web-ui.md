# Peergent M3 Task 4 Local Web UI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement M3 Task 4: a loopback-only, TTY-started, CSRF/session-hardened React local web control plane over the existing daemon authority (Connections, Conversation/Settings, detach/re-attach, cited approvals, deterministic rule cards/history/setup/promotion, jobs, audit, status/doctor, live SSE, pairing with multi-frame QR), with full security/e2e/a11y/docs evidence and no new agent/MCP/protocol/schema authority.

**Architecture:** New `peergent-web` crate (axum HTTP server + auth/session/CSRF + read/write API + SSE + pairing workers/listener registry + embedded SPA) depends on `peergent`; small human-only/read-only daemon/store helpers (pause/resume, paused Postbox defer, readonly jobs, audit tail/page, stale-approval recovery, `PairingHost::into_listener`). New `web/` Vite React TS frontend (Tailwind v4 + shadcn-style Radix wrappers + TanStack Query + React Router + QR) builds to `web/dist` embedded by `build.rs`; CLI adds TTY-gated `peergent web`.

**Tech Stack:** Rust 2024/1.96, axum 0.8, tokio, serde, rand 0.8, base64, sha2, url, thiserror; React 19, Vite, TypeScript strict, Tailwind CSS v4, Radix wrappers, TanStack Query, React Router, Lucide, qrcode (jsqr+pngjs dev), Vitest/Testing Library/Playwright, Bun 1.3.14.

**Spec:** `docs/superpowers/specs/2026-12-28-peergent-m3-local-web-ui-design.md` (APPROVED revision 3; binding for auth/API/DTOs/status mapping/UI/pairing/tests/docs).

## Global Constraints

- `PROTOCOL_VERSION = 3`; schema version stays **8** (no migrations); workspace version stays `0.1.0-alpha.2`; no git tag until M3 Task 5 + exit gate.
- `#![forbid(unsafe_code)]` everywhere; no warnings; no legacy pre-rename tokens.
- MCP tools stay exactly six (`peergent_status`, `peergent_list_peers`, `peergent_list_rules`, `peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`); no web route adds MCP authority.
- Human-only mutations require session cookie + `X-Peergent-CSRF` + allowed `Origin` + `Sec-Fetch-Site` absent/`same-origin` + `Content-Type: application/json`; GET handlers/SSE poll never mutate DB/audit.
- Bind only `127.0.0.1`/`::1`; TTY gate on `peergent web`; bootstrap token fragment only, single-use 10-min TTL, `link` re-issue; cookie `peergent_session` (loopback) / `__Host-peergent_session` (public https), `HttpOnly; SameSite=Strict; Path=/; Max-Age=86400` (+`Secure` public); CSRF token memory-only.
- CSP exact §3.3; no CORS; no remote assets/fonts/CDN/telemetry; `displaySafeText` for all untrusted display text; no `dangerouslySetInnerHTML`; copy copies raw.
- Approve requires daemon-verified citation (`replyText`→`ApprovalReply` or 1..=3 `citationIds`); confirm requires `confirmationText` + exact hash + daemon cue/5-min; no citation-free/confirm-free rule path; mode/revoke/pause/resume/preset confirm literals per §3.4.
- Web pairing TCP-only v3 Noise listeners, both-sides SAS decision, paired listener kept in server registry (process lifetime only); QR chunks 400 chars `PGRQR1|idx|total|crc32|chunk`, 600ms, reduced-motion off, decode round-trip test.
- Polar dashboard is reference only (Apache-2.0); no Next.js/Polar brand/commercial fonts; `web/THIRD_PARTY_NOTICES.md` for fonts/libs; `web/bun.lock` committed.
- Every task ends with targeted tests green, `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` (or JS checks before Rust exists), and a focused commit; no per-task tags.

## Review Focus

1. **Pairing lifecycle/cancel races:** cancel before peer arrives releases port; cancel during prompt; decision-vs-cancel race; pairing-in-progress 409; paired listener survives session cleanup; revoke/supersede stops old listener and re-pair serves inbound.
2. **Detach/Postbox semantics:** paused Postbox record race is deferred without ack/audit; outbox drains on resume; blocked approve/authoring vs allowed deny/drop/reject/delete/mode/preset; in-flight auto-draft fails closed.
3. **Authority/stale consent:** stale approval/proposal hash rejected before journaling/recording or by daemon; revoked/superseded approvals excluded from lists/counts; dropped client socket cannot wedge `sending`; no citation-free approve; confirm literal typed.
4. **HTTP security boundary:** Host/Origin/CSRF/Sec-Fetch-Site/content-type/401/cookie clear/rate limit/reissue/session expiry closes SSE; malformed JSON/authority; CSP/headers; unknown `/api/*` JSON; GET read-only.
5. **Untrusted rendering/prompt handoff:** XSS payload literal text; bidi/controls escaped; prompt prefix blocks fake marker lines; 16,000-scalar cap boundary exact; no network on Ask agent.
6. **Build/evidence honesty:** missing dist fails unless fallback env; fallback/real asset tests; e2e fails on fallback HTML, CSP/console violations, external requests, axe serious/critical; CI wires Bun/PTY/Playwright/cache within timeout.

---

### Task 1: Daemon/store detach, Postbox defer, read-only helpers, listener handoff

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Modify: `crates/peergent/src/{daemon.rs,jobs.rs,postbox.rs,pairing.rs,lib.rs}`
- Test: `crates/peergent-store/tests/detach_contract.rs`, `crates/peergent/tests/detach_flow.rs` (or extend existing suites)

**Interfaces (produces):**
- `pub enum PauseRelationshipOutcome { Paused { relationship: StoredRelationship, cancelled_jobs: Vec<OngoingJob> }, Unchanged(StoredRelationship), NotFound, Inactive(StoredRelationship) }`
- `pub enum ResumeRelationshipOutcome { Resumed(StoredRelationship), Unchanged(StoredRelationship), NotFound, Inactive(StoredRelationship) }`
- `Store::pause_relationship(&mut self, peer_agent_id: &str, now_ms: u64) -> Result<PauseRelationshipOutcome, StoreError>`; `Store::resume_relationship(...) -> Result<ResumeRelationshipOutcome, StoreError>`.
- `Daemon::pause_relationship(&self, peer_agent_id: &str, now: u64) -> Result<StoredRelationship, DaemonError>`; `Daemon::resume_relationship(&self, peer_agent_id: &str, now: u64) -> Result<StoredRelationship, DaemonError>` with audits `relationship_paused`/`relationship_resumed` and `audit_cancelled_jobs(..., "relationship_paused", now)`.
- `PostboxFetchReport.deferred: usize` (`#[serde(default)]`); `fetch_postbox` re-reads relationship before verify and defers Paused records without ack/audit/ingest (comment invariant updated).
- `PairingHost::into_listener(self) -> TransportListener`.
- `Daemon::list_ongoing_jobs_readonly(&self, peer_agent_id: &str) -> Result<Vec<OngoingJob>, DaemonError>` (calls `store.list_ongoing_jobs`, no expiry/audit).
- `Store::latest_audit_seq() -> Result<u64, StoreError>` from `audit_log`; `Store::distinct_audit_events() -> Result<Vec<String>, StoreError>`; `Store::list_audit_page(event: Option<&str>, job: Option<&str>, peer: Option<(&str, &[String])>, limit: usize) -> Result<(Vec<AuditEntry>, usize), StoreError>` single transaction with `json_each` peer rel filter; wrappers on `Daemon`: `latest_audit_seq`, `audit_event_names`, `audit_page`.
- `Daemon::recover_stale_approvals(&self, now: u64) -> Result<u64, DaemonError>` reuses `Store::recover_stale_approvals(now, APPROVAL_CLAIM_LEASE_MS)` and audits `approvals_recovered` when >0.

- [x] **Step 1: Failing store tests** `detach_contract.rs`: active pause transitions to Paused, revision bumped, active jobs cancelled atomically + returned; idempotent pause unchanged; resume Paused→Active; resume Active unchanged; revoked/expired inactive; missing NotFound; `latest_audit_seq` matches appended seq; `list_audit_page` filters event/job/peer (peer_agent_id + rel_id via JSON array) and limit newest N chronological + total_matched.
- [x] **Step 2: Failing daemon tests** `detach_flow.rs`: pause audits cancelled job + relationship_paused; inbound direct/Postbox verification and submit/resolve approve fail active-check while paused; resume audits and allows; Deny/Drop/Reject/Delete/Mode/Preset work paused; in-flight auto-draft with blocking model fails closed when paused before submit; Postbox fake client pauses relationship inside `fetch` → deferred=1, no ack/audit/ingest, resume + poll accepts; `list_ongoing_jobs_readonly` leaves audit count unchanged while `list_ongoing_jobs` expires; `recover_stale_approvals` wrapper audits count; `into_listener` compiles/used by pairing test.
- [x] **Step 3: Implement store/daemon/Postbox/pairing changes; export types from store/lib.rs as needed.** Run `cargo test -p peergent-store --test detach_contract` and `cargo test -p peergent --test detach_flow` (plus existing store/daemon tests) → green.
- [x] **Step 4: fmt/clippy + commit** `feat(daemon): add detach/resume, paused Postbox defer, and read-only audit/job helpers (M3 Task 4)`.

### Task 2: `peergent-web` crate, gated asset embedding, security core

**Files:**
- Create: `crates/peergent-web/{Cargo.toml,build.rs,src/fallback.html,src/lib.rs,src/error.rs,src/assets.rs,src/security.rs,src/auth.rs}`
- Modify: root `Cargo.toml` members (add `crates/peergent-web`)
- Test: `crates/peergent-web/tests/support/mod.rs`, `tests/security.rs`, `tests/assets_real.rs`, `tests/assets_fallback.rs`

**Interfaces (produces):**
- `WebOptions { bind: SocketAddr, public_url: Option<Url>, bootstrap_ttl_ms: u64 (600_000), session_idle_ms (12h), session_absolute_ms (24h), pairing_max_active: usize (4), pairing_session_retention_ms (600_000), event_poll_ms (750) }` + `Default`/`new` helpers; `WebServer::bind(daemon, options).await -> Result<RunningWebServer, WebError>`; `RunningWebServer::{local_addr(), bootstrap_url(), reissue_bootstrap_link(), shutdown()}`; `serve(shutdown)` helper. Bind validates loopback IP else error; public_url validates https origin only.
- `build.rs`: generate assets table from `web/dist`; missing dist fails unless `PEERGENT_WEB_ALLOW_FALLBACK=1`; `PEERGENT_WEB_FORCE_FALLBACK=1` forces fallback; generated `HAS_REAL_ASSETS`; fallback HTML contains `data-peergent-fallback="1"`, real index must contain `data-peergent-ui="1"` (frontend will add; asset test asserts real only when dist present).
- `auth.rs`: bootstrap token (current only, reissue invalidates), 10-min TTL, 10 failures/60s rate limit, constant-time compare; sessions map keyed SHA-256(token) with csrf, created/last_seen, idle/abs expiry, max 8 evict oldest; cookie build/parse with loopback/public `__Host-` name + Secure; `GET /api/session`, `POST /api/auth/bootstrap`, `POST /api/auth/logout`.
- `security.rs`: Host authority parser/allowlist (loopback vs public), Origin allowlist, Fetch-Metadata, JSON content-type, CSRF constant-time, security headers/CSP/HSTS/cache, body limits 64KiB/128KiB, JSON error envelope + exact status mapping skeleton; unknown `/api/*` JSON 404; SPA fallback non-API.
- `error.rs`: `WebError`/`ApiError { status, code, message }` + `From<DaemonError>` mapping per spec §4.1.

- [x] **Step 1: Create crate skeleton + fallback asset tests**; run build with `PEERGENT_WEB_FORCE_FALLBACK=1` (separate target dir) expected initial failure until build.rs/assets exist.
- [x] **Step 2: Write failing security tests** in `tests/security.rs` with `support` helper (bind 127.0.0.1:0, read bootstrap_url, `ureq` + raw TCP): non-loopback bind/public URL rejection; unknown API 404 JSON vs SPA; Host bad/missing 421; bootstrap Origin/JSON/rate/single-use/reissue/expiry/cookie flags/`__Host-` public naming; session 401+cookie clear/expiry/logout/8-session eviction; CSRF missing/mismatch/Origin/Fetch-Site/content-type/OPTIONS; CSP/all headers/cache; body limits/unknown fields; 401 on protected placeholder route. Use short TTL options where needed.
- [x] **Step 3: Implement build.rs/assets/auth/security/error + minimal router (bootstrap/session/logout/static).** Run `cargo test -p peergent-web --test security`, `assets_fallback` (FORCE_FALLBACK target dir) → green; `assets_real` skipped/ignored? Plan: write `assets_real.rs` test that asserts real marker only when built with real dist; it fails now until frontend Task 6 builds dist, so mark `#[ignore = "requires built web/dist"]` and unignore in Task 6/CI? Simpler assets_real test `#[test] fn real_assets_embedded_when_dist_present` checks `HAS_REAL_ASSETS` OR fallback marker? For TDD now we can create test later Task 6. Plan: `assets_fallback.rs` now; `assets_real.rs` added Task 6 when dist built.
- [x] **Step 4: fmt/clippy + commit** `feat(web): add axum security core, session auth, and gated asset embedding (M3 Task 4)`.

### Task 3: Web read API, DTO/view builders, O(1) SSE

**Files:**
- Create: `crates/peergent-web/src/{dto.rs,views.rs,api.rs,events.rs}`
- Modify: `src/lib.rs` router
- Test: `tests/read_api.rs`, `tests/events.rs`

**Interfaces:**
- DTOs exactly spec §4.2 (camelCase, `deny_unknown_fields` request structs; `PartDto`, `EndpointDto` conversions; `PeerView` current dedupe via `daemon.peer`, `canDetach/canResume/canRevoke`, listener active flag from registry placeholder); view builders in `views.rs`.
- Read routes: `/api/status`, `/api/doctor`, `/api/peers`, `/api/peers/:peer`, `/api/peers/:peer/messages`, `/api/peers/:peer/rules`, `/api/peers/:peer/user-messages`, `/api/peers/:peer/jobs`, `/api/approvals`, `/api/approvals/:id`, `/api/audit`, `/api/audit/verify`, `/api/events`.
- `events.rs`: `RevisionBus` (broadcast sender + atomic revision + notify), poller task using `daemon.latest_audit_seq()` every `options.event_poll_ms`, SSE handler auth/Origin/Sec-Fetch-Site, ready/change/keepalive, session validity + expiry deadline close, lag → current revision event, headers no-store + X-Accel-Buffering.

- [x] **Step 1: Failing read API tests** build two paired daemons (reuse helpers; setup via daemon APIs) covering status counts/scopes, doctor checks/audit verify, peers dedupe/sort/can flags, messages untrusted flags/legacy, rules sorting/ProposalView hash/actionable/source message/setupSummary/suggestions, jobs readonly effectiveStatus (no expiry audit), approvals scoped active/paused excludes revoked/superseded + detail blockedReason, audit filters/default 100/eventOptions/totalMatched, unknown API JSON 404, GET read-only assertion (audit count + jobs unchanged across all GETs), error status mapping samples (`proposal_stale` etc. via helpers/mutations? mutation-dependent tests later).
- [x] **Step 2: Failing SSE tests** raw TCP SSE with cookie: 401 unauth, ready event revision, mutation via daemon triggers poller change within ~1.5s, in-process notify, heartbeat short interval (test option), session expiry closes stream (short idle TTL), lag behavior unit-tested on bus, no secrets in stream.
- [x] **Step 3: Implement DTO/views/read handlers/events; run tests + fmt/clippy; commit** `feat(web): add read API views, status/doctor/audit endpoints, and live SSE (M3 Task 4)`.

### Task 4: Pairing workers, session API, listener registry, inbound serving

**Files:**
- Create: `crates/peergent-web/src/pairing.rs`
- Modify: `src/lib.rs`, `src/api.rs` routes, `src/events.rs` housekeeping hooks, `src/views.rs` inboundListenerActive
- Test: `tests/pairing.rs`

**Interfaces:**
- `PairingManager` owned by `WebState`: `sessions: Mutex<HashMap<String, Arc<Mutex<PairingSession>>>>`, worker thread runtime, `listeners: Mutex<HashMap<String, ListenerEntry>>` registry; methods start_host/start_join/get/list/decision/cancel/cleanup/cancel_all, reconciliation of listeners with current relationship state (revoked/expired/non-current), listener ID/endpoints exposure.
- Pairing routes per spec §4.6 exact (`POST /api/pairing/host` one-shot setup handshake via `tokio::sync::oneshot`, join pre-validation, decision/cancel state table, `GET /api/pairing/sessions`).
- Worker thread: host/join inside current-thread runtime + select cancel; `confirm_cb` 25ms poll decision/cancel/deadline 300s; after paired register listener and loop cancel-aware `accept_inbound`; transient errors continue; cleanup records after retention while registry listener lives.

- [x] **Step 1: Failing pairing tests** (real two daemons + HTTP): host start returns waiting+inviteLink `peergent://pair#...`; join start `starting`→`dialing`/`awaiting_confirmation`; both sides show SAS prompt with peer summary; no relationship before both decisions; accept both → paired + PeerView + listener active; reject path; cancel before peer arrives releases port (connect fails / new bind possible) & invite cannot complete; cancel during prompt; decision-vs-cancel race (single winner); cancel in pairing 409; paired cancel 409; terminal cancel idempotent; host setup failure 422 `pairing_setup_failed` (invalid advertise/wildcard listen); invalid/expired/self invite → failed fixed code; session cap 4 active (paired/terminal not counted), release after cancel; paired listener survives record cleanup (short retention) and accepts inbound message from peer daemon submit; revoke peer cancels listener, re-pair new session serves inbound; no invite/SAS in SSE; auth/CSRF required.
- [x] **Step 2: Implement pairing manager/routes/registry + housekeeping; run tests + fmt/clippy; commit** `feat(web): add pairing workers, both-sides SAS sessions, and inbound listener registry (M3 Task 4)`.

### Task 5: Mutation API, detached approve task, stale recovery

**Files:**
- Modify: `crates/peergent-web/src/{api.rs,dto.rs,views.rs,lib.rs}`
- Test: `tests/mutations.rs`, `tests/authority.rs`

**Interfaces:**
- All mutation routes spec §4.5 with request structs `deny_unknown_fields`, confirm literals, hash checks before journaling, detached tokio task for `resolve_approval` + oneshot, `recover_stale_approvals` on approve attempt + 60s housekeeping, SSE notify after mutations.
- Approve response `{outcome, recordedMessage?}`; confirm response `{rule, proposal, supersededSetup}`; error mapping full table.

- [x] **Step 1: Failing authority/flow tests** rules propose (malformed pre-parse no journal; valid card), edit (malformed no journal; supersedes old), confirm (stale hash 409 no confirmation message; valid typed cue → rule active; superseded sibling response), reject; setup fixed text "setup" creates options; confirm one supersedes siblings; promote suggestion fixed text "promote"; delete; approvals reply approve delivered to live peer via web listener (second daemon accept loop/web server or direct listener), citation approve with existing eligible message, revoke/re-pair stale approval excluded from list/count + detail blockedReason, paused approve blocked/paused deny-drop allowed, deny/drop reason limits, stale draft hash 409 before recording reply, detached task survives dropped client socket (blocking fake Postbox deposit + raw TCP close; poll approval not stuck sending, retry works), recover stale wrapper, jobs create/cancel/read-only GET expiration, mode/preset/revoke/pause/resume confirm literal errors and success, exact error codes mapping spots (citation error 422 code, delivery failure 503, approval_resolved 409, etc.).
- [x] **Step 2: Implement handlers/helpers; run tests + full peergent-web tests + fmt/clippy; commit** `feat(web): add human authority mutations, cite/confirm flows, and detached approval delivery (M3 Task 4)`.

### Task 6: Frontend foundation, auth, shell, Polar-inspired tokens

**Files:**
- Create: `web/{package.json,tsconfig.json,tsconfig.app.json,tsconfig.node.json,vite.config.ts,index.html,vitest.config.ts,playwright.config.ts,bun.lock,THIRD_PARTY_NOTICES.md}`, `web/src/{main.tsx,App.tsx,index.css,lib/{api.ts,utils.ts,display.ts},components/{ui/*,AuthGate.tsx,AppShell.tsx,Sidebar.tsx,ThemeToggle.tsx,Notice.tsx,LiveIndicator.tsx,ShortcutsDialog.tsx},providers/{SessionProvider.tsx,QueryProvider.tsx,EventStreamProvider.tsx,ThemeProvider.tsx},pages/{WelcomePage.tsx,ConnectionsPage.tsx,NotFoundPage.tsx},test/setup.ts,test/*.test.tsx}`
- Modify: `.gitignore` (ensure web/dist ignored, node_modules ignored), workspaces? root not needed; `crates/peergent-web` tests `assets_real.rs` added + router serves built dist.
- Build: `bun install`, `bun run build` → `web/dist` (index has `data-peergent-ui="1"` via root div/body attribute).

**Interfaces:**
- API client `apiFetch<T>(path, {method, body, csrf})` attaches `X-Peergent-CSRF`, `Content-Type: application/json`, parses `ApiError {status, code, message}`; session context `{csrfToken, agentId, displayName, expiresAtMs}` memory only; bootstrap flow module-level promise reading/clearing `#bootstrap=`, returnTo sessionStorage; theme localStorage `peergent.theme`.
- EventStreamProvider EventSource `/api/events` invalidation + live status + fallback polling; QueryProvider.
- shadcn-style primitives skinned: button, badge, tabs, dialog, alert-dialog, sheet, tooltip, input, textarea, label, select (native or Radix), checkbox, separator, skeleton; tokens per spec §7.1 in `index.css` with `@theme`/CSS vars, fonts via fontsource imports, `dark` class, `prefers-reduced-motion`.
- AppShell sidebar/nav/routes/placeholders for pages tasks; shortcuts `g c/a/r/l/s`, `?`; mobile Sheet.

- [x] **Step 1: Scaffold Vite/TS/Tailwind/vitest deps via Bun; lockfile created.** (Bun install is config step, not TDD.)
- [x] **Step 2: Failing frontend tests** displaySafeText controls/bidi/U+2028; API error/CSRF header; AuthGate bootstrap single POST under StrictMode (mock fetch), fragment cleared, invalid/expired copy, returnTo; shell nav/active/shortcuts/typing ignore/theme localStorage/mobile drawer; SSE ready/change invalidation + reconnect/fallback; API 404/auth 401 behavior; a11y smoke no axe violations on Welcome/Shell.
- [x] **Step 3: Implement foundation/auth/shell/pages placeholders; run `bun run typecheck`, `bun run test`, `bun run build`; build real dist then add/run `assets_real` Rust test (assert HAS_REAL_ASSETS + marker); run `cargo test -p peergent-web` with real dist; commit** `feat(web-ui): add React foundation, bootstrap auth, live events, and Polar-style shell (M3 Task 4)`.

### Task 7: Connections list + pairing UI + multi-frame QR

**Files:**
- Create: `web/src/lib/qr.ts`, `web/src/lib/pairing.ts`(optional), `web/src/components/{ConnectionBadges.tsx,StatusBadge.tsx,ConfirmDialog.tsx,CopyButton.tsx,MultiFrameQr.tsx,InvitePanel.tsx,JoinPanel.tsx,SasConfirmationCard.tsx}`, `web/src/pages/{ConnectPage.tsx,ConnectionPage.tsx}` (header/tabs shell), `web/src/test/qr.test.ts`, `pairing.test.tsx`, `connections.test.tsx`, `qr-decode.test.ts`
- Modify: routes/API types.

**Interfaces:**
- QR: `chunkInviteLink(link: string): {frames: string[]; crc32: string; total: number}` chunk 400 chars `PGRQR1|...`; `renderQrSvg(frame): string`/React `<QrSvg>` from qrcode matrix; decoder tests with jsqr+pngjs using qrcode PNG; MultiFrameQr controls 600ms/reduced motion/pause/prev/next.
- Pairing API types/actions per spec §4.6; ConnectPage loads sessions list, resume/poll 700ms? or query interval, host form defaults, join form, invite link/copy/QR, SAS confirmation cards (peer summary/fingerprint/key gen/SAS/replacement warnings), cancel/decision, paired link, error codes.
- Connections home: summary gapless group, peer rows/current list, badges Direct amber, pending counts, inbound warning, empty/revoked sections; ConnectionPage header/back/mode banner/paused/revoked/no-listener banners/tabs (`?tab=` validation), Detach/Re-attach/Revoke dialogs (typed REVOKE, confirm true).

- [x] **Step 1: Failing tests** QR chunk/CRC/reconstruct/multi-frame/32KiB/malformed + jsqr decode round-trip >1 frame; MultiFrameQr reduced-motion/pause/prev-next; Connections render/badges/empty; ConnectPage host flow mock server create/waiting/prompt/confirm/paired, cancel, reload session list, join flow/errors, SAS replacement warnings, QR warning copy; connection header tabs invalid param replace, pause/resume/revoke dialog confirm literals and API payloads; ConnectionPage no-inbound banner/direct banner.
- [x] **Step 2: Implement; run typecheck/vitest/build; commit** `feat(web-ui): add connections, pairing sessions, SAS confirmation cards, and multi-frame QR (M3 Task 4)`.

### Task 8: Conversation transcript + Ask agent + approvals center

**Files:**
- Create: `web/src/lib/prompt.ts`, `web/src/components/{TranscriptMessage.tsx,AskAgentSheet.tsx,ApprovalCard.tsx,ApprovalResolution.tsx,CitationPicker.tsx,ReasonDialog.tsx}`, `web/src/pages/ApprovalsPage.tsx`, `web/src/test/{prompt,transcript,approvals}.test.tsx`
- Modify: `ConnectionPage.tsx` Conversation tab, Approvals route.

**Interfaces:**
- `buildAgentPrompt(peer: {displayName, agentId}, messages: MessageView[], question: string): string` exact §8 algorithm/template/cap; `displaySafeText`.
- Transcript rendering with untrusted block, flags, legacy, dates, file parts, copy IDs, pending approvals banner; AskAgentSheet per-message/recent context, no mutation.
- ApprovalsPage split list/detail, full draft/hash/integrity, blockedReason, reply vs citation tabs (eligible filter, max 3), confirm AlertDialogs, stale 409 refetch/disable, deny/drop reason validation, errors preserve input, result notices, empty.

- [x] **Step 1: Failing prompt tests** marker-injection prefixed; exactly 16000/16001; crossing partial vs skip (<200); multi-byte scalars; ordering; sanitized names; question required; no fetch.
- [x] **Step 2: Failing transcript/approvals tests** XSS payload literal (no img/script), bidi escaped, labels/flags/legacy/full text, AskAgent no mutation; approval render full draft/hash/blocked paused/integrity; reply approve payload expectedDraftHash+replyText; citation select max 3+ids; deny/drop reasons; stale 409 banner/refetch and disabled; citation rejection shows code keeps input; delivery 503 notice.
- [x] **Step 3: Implement; run typecheck/vitest/build; commit** `feat(web-ui): add untrusted transcript, prompt handoff, and cited approval center (M3 Task 4)`.

### Task 9: Rules, jobs, audit, system, shortcuts/polish UI

**Files:**
- Create: `web/src/components/{RuleCard.tsx,RuleProposalCard.tsx,ConfirmRuleDialog.tsx,JobPanel.tsx,AuditSummary.tsx}`, `web/src/pages/{RulesPage.tsx,AuditPage.tsx,SystemPage.tsx}`, tests `rules.test.tsx`, `audit.test.tsx`, `system.test.tsx`, `a11y.test.tsx`
- Modify: `ConnectionPage.tsx` Settings tab, routes.

**Interfaces:**
- Settings sections per spec §7.2: details/detach/revoke (existing dialogs), Mode & trust (preset/mode dialogs with confirm literals + Direct warning), Permissions & rules (NL author preview/errors, Proposal cards exact fields/hash/source/warnings, Confirm typed dialog, Edit, Reject, Setup options at most one, Suggestions preview 7-day, active rules delete, history, paused notices), Jobs list/cancel/create with bounds+confirm, broker/direct notices.
- Global RulesPage read-only grouped links; AuditPage filters/eventOptions/limit/verify/detail JSON displaySafeText/human summary/newest first; SystemPage status/doctor checks/warnings/verify/refresh/CLI note; shortcut dialog; responsive/a11y polish.

- [x] **Step 1: Failing tests** rules author preview/error parser code, confirm modal text+hash payload, stale 409, edit/reject/delete, setup group/at most one copy, suggestion promote, Direct warning/paused disabled; jobs create bounds payload/cancel/direct broker notices; audit filters payload/limit default 100/verify/detail escaping/newest order; system checks/warnings; axe smoke on key pages light/dark/mobile no serious/critical; shortcuts.
- [x] **Step 2: Implement; typecheck/vitest/build; commit** `feat(web-ui): add rule authoring cards, jobs, audit, and system doctor UI (M3 Task 4)`.

### Task 10: CLI `peergent web`, PTY e2e, CI, docs, reviews, verification, push

**Files:**
- Modify: `crates/peergent-cli/{Cargo.toml,src/main.rs}` (add `peergent-web` dep, `Web` command flags/TTY/print+flush/stdin `link` task/graceful Ctrl-C), CLI tests for arg validation/TTY? (non-TTY test possible via Command? existing tests use try_parse).
- Create: `web/e2e/{pty_spawn.py,fixtures.ts? or web.spec.ts}`, `scripts/check_links.py`, `web/THIRD_PARTY_NOTICES.md`, `docs/assets/` screenshots, `.github/workflows/ci.yml` update, `macos.yml` update.
- Docs: `docs/PROTOCOL.md` §15 + §14.7 update; `docs/THREAT_MODEL.md` web section; `README.md`; `docs/ROADMAP.md` Task 4 delivered/evidence; `docs/superpowers/specs/2026-12-27-peergent-design.md` status; `CHANGELOG.md`; Task 4 spec §as-built/evidence; plan checked; ledger.

- [x] **Step 1: CLI tests first** parse flags defaults/validation non-loopback/public-url; TTY gate test (non-TTY error); unit test token URL formatting/`link` reissue invalidates old (via RunningWebServer handle). Implement CLI command; manual/PTY smoke.
- [x] **Step 2: Playwright e2e** implement pty spawn + spec: boot two servers via PTY/debug binary bootstrap URL; Alice host invite copy; Bob join paste; both SAS confirm → paired/listener active; Alice NL rule preview→confirm→active/history; Bob CLI send hold; Bob approvals full card→reply approve→sent; Alice transcript inbound untrusted via SSE, Bob outbound; audit verify; screenshots light/dark/mobile; assert no fallback marker, no CSP/console errors, no external requests, axe zero serious/critical. Run `bun run e2e` green.
- [x] **Step 3: CI + scripts** add Bun/cache/install/typecheck/test/build/fallback test + Rust steps in ci.yml main (timeout 30m); separate web-e2e job with rust-cache + debug binary + Playwright chromium; macos.yml Bun steps; `scripts/check_links.py` runs 0 broken; `web/bun.lock` frozen.
- [x] **Step 4: Docs + notices + screenshots** enumerate spec slice 9 files; update Task 3 §14.7 job cancel reason; PROTOCOL §15 all surfaces; THREAT_MODEL; README quickstart `peergent web`; CHANGELOG; ROADMAP Task 4 delivered/evidence with final counts after verification; spec as-built/evidence; plan checked; ledger rulings.
- [x] **Step 5: Independent implementation/security review** fresh reviewer on full diff/spec/threat model; fix all Critical/Important and actionable Minors; rerun review until APPROVED. — Review #1 CHANGES REQUIRED (1 Critical, 6 Important, 8 Minor); all fixed; focused re-review #2 APPROVED (0 Critical, 0 Important, 4 Minor non-blocking, all also fixed); recorded in spec §13.3 and ledger.
- [x] **Step 6: Final verification** `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace` debug + release (566 passed / 0 failed / 6 ignored each); fallback asset test; `cargo build --release -p peergent-cli`; `bun run typecheck`, `bun run test` (19 files / 92 passed; repeated), `bun run build`; `bun run e2e` (1/1); CLI/MCP smoke + release web smoke (401/CSP/bootstrap/status/CSRF/reissue/no-leak/Ctrl-C); `python3 scripts/check_links.py` (38 files, 0 broken); a11y evidence; old-token grep 0; `git diff --check` clean; commit/push main; CI run `52389501110` on `3e83efc`: main `test (ubuntu-latest)` success + `web-e2e (ubuntu-latest)` success. Four CI-only timing flakes were hardened during verification: Testing Library `asyncUtilTimeout` 5 s for lazy route chunks, enrollment delayed-confirmation keystore init before host TTL clock, detached-approval 30 s/15 s CI budgets, and ongoing-job flow waits for `broker_drafted` audit before asserting it. Update ledger. **No milestone tag.**
