# Peergent M4 Phase 0 — Structural Send Authorization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement M4 Phase 0: structural send authorization (policy inversion), enrollment hijack hotfix, schema v9 downgrade/limits/idempotency, MCP/CLI/web cleanup, provider/backpressure/regex hardening, docs and regression evidence — with no protocol v3 wire change.

**Architecture:** Pure decision policy in `peergent-core::submission` decides only among `LocalInteractive` send, human-approval hold, or closed deny; untrusted free text can never produce a send. Daemon paths call `submit_local_draft`, `submit_host_agent_draft`, or internal untrusted submission; all transport delivery goes through private authorized helpers. Reviewer becomes tightening-only triage (`Deny`/`Ask`) with a new v2 prompt. Store schema v9 adds policy metadata, submission attempts, idempotency, and caps/coalescing. MCP drops to five tools and returns metadata only; CLI `send` is TTY-only; approval is citation-free. F-01 requires `--expect-agent` and returns typed rejection; F-02/F-05 add provider `max_tokens`/custom-header config; F-06 tightens the Indonesian token regex; N-01 decouples stdout from the CLI protocol loops.

**Tech Stack:** Rust 2024 / MSRV 1.96; existing workspace crates (no new runtime crate in Phase 0); serde/serde_json, rusqlite, tokio, thiserror, tempfile tests; `#![forbid(unsafe_code)]`, zero warnings.

**Spec:** `docs/superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md` (REV 2; §15 adversarial review #1 resolutions are binding for every type, code, matrix, and test).

## Global Constraints

- Workspace version stays `0.1.0-alpha.3`; `PROTOCOL_VERSION = 3`; schema becomes **9**; Phase 0 MCP tools are exactly **five** (`peergent_status`, `peergent_list_peers`, `peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`).
- `#![forbid(unsafe_code)]`; zero warnings; no legacy pre-rename tokens (legacy pre-rename tokens); no `cargo` shortcuts; every production change test-first (RED→GREEN).
- Only three authorization bases exist (`LocalInteractive`, `HumanApproval`, `TypedTemplate` reserved Phase 2); no untrusted free-text send path; reviewer is triage-only, never authority; no `says_nothing_about_user`, no citation-based send, no Direct/Mediated send semantics.
- Reviewer/broker prose is never stored, audited, returned via MCP, or logged; MCP never sees draft parts/reviewer reason/rule text.
- All protocol v3 framing/signing unchanged; schema v9 migration is transactional and old binaries must fail closed on v9.
- Phase 0 does not add `peergent-sandbox`, quick-reply templates/schema v10, or calendar connector changes; those are Phase 1–3 separate plans. HPKE/crypto untouched.
- Every task ends with `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, targeted tests, and a focused commit on branch `m4-security-hardening` (never `main`).

## Review Focus

1. **No untrusted free-text send regression:** MCP send, broker ask/auto-draft, ACP ask, held legacy approvals, postbox queued approvals, web `replyText`/citation approve, and non-TTY CLI `send` must all hold/deny or fail closed; local human TTY send and exact-hash human approval remain the only sends. Tests: Tasks 2, 4, 5.
2. **Reviewer/prompt contract drift:** new reviewer schema rejects `allow`, unknown fields, empty/oversized/bad JSON fail to hold; prompt/request anchors update; no model reason leaks into approval/audit/MCP. Tests: Tasks 2, 4, 5.
3. **Schema/migration integrity:** v8→v9 preserves identity/relationships/approvals/messages/rules/devices; old pending approvals become `human_approval_required` with reason stripped and integrity intact; v9 store refuses old binaries/read-only version; migration is idempotent. Tests: Task 3.
4. **Limits/idempotency race behavior:** coalescing identical pending drafts, per-peer/global caps, 60 s attempt window, idempotency conflict/expiry, no duplicate delivery or double claim under concurrent calls. Tests: Tasks 3, 4.
5. **F-01 enrollment security/UX:** missing `--expect-agent` starts no listener; stolen code with mismatched pinned identity cannot enroll even with blind yes; mismatch gets typed rejection on both sides; join stays alive; legitimate device still enrolls; unknown secret/tampered code fail closed. Tests: Task 1.
6. **N-01/F-06/provider hygiene:** unread stdout does not stall protocol or lose core delivery; legit token phrases are not flagged but credential requests still are; extra headers/max_tokens never leak secret values in logs/errors/audit and invalid config errors. Tests: Tasks 6.
7. **Blast radius/test coherence:** every old Direct/Mediated/citation/says-nothing test is rewritten to assert the new invariant (not skipped/deleted to hide failures); existing core/store/wire/crypto/identity/pairing/revocation invariants remain green. Tests: all tasks + final full workspace debug/release.

---

### Task 1: Enrollment F-01/F-08 hotfix

**Files:**
- Modify: `crates/peergent/src/enrollment.rs`
- Modify: `crates/peergent-cli/src/main.rs` (`DevicesCommands::Join`, devices join call)
- Modify: `crates/peergent-web/src` only if it constructs `DeviceJoinOptions` (grep first)
- Test: `crates/peergent/src/enrollment.rs` unit/integration tests, `crates/peergent-cli/tests/cli.rs` (device join help/required flag if covered), `crates/peergent-cli/tests/lifecycle_cli.rs` if needed

**Interfaces:**
- Consumes existing `DeviceJoinOptions`, `DeviceJoinHost`, `WireMessage::Error`, `DaemonError::{DeviceEnrollmentRejected, DeviceEnrollmentUnavailable, DeviceEnrollmentExpired, InvalidRequest}`.
- Produces: `DeviceJoinOptions.expected_agent_id: String` (non-empty required); CLI `--expect-agent` required `String`; join mismatch sends `WireMessage::Error { message: "existing agent identity does not match the expected agent_id" }` and keeps accepting; dial failure in `enroll_device_with_timeouts` maps unreachable/refused to `DaemonError::DeviceEnrollmentUnavailable` (clear message).

- [ ] **Step 1: Write failing tests** in `enrollment.rs`/CLI tests:
  - mismatch: join started with expected `Main`, Eve tries enroll; join stays alive, Eve gets `DeviceEnrollmentRejected` with mismatch message; Main then enrolls successfully;
  - missing/empty expected agent is rejected before listener start (CLI/clap + options validation);
  - tampered/expired code local errors unchanged; dial failure maps to `DeviceEnrollmentUnavailable` (not opaque transport error).
- [ ] **Step 2: Run tests; verify RED** with exact missing field/error output.
- [ ] **Step 3: Implement** required type/CLI flag; reorder join checks so channel binding + transcript signature validate before expected-agent mismatch; send best-effort typed `WireMessage::Error` on mismatch and `continue`; wrap dial failure in `enroll_device_with_timeouts`.
- [ ] **Step 4: Run test + full `cargo test -p peergent -p peergent-cli`**; update existing tests constructing `expected_agent_id: None` to `Some(...)` or required String, adding pinned identity.
- [ ] **Step 5: fmt/clippy + commit** `fix(enrollment): require pinned agent and typed rejection for device enrollment (M4 Phase 0A)`.

### Task 2: Core policy inversion + reviewer triage

**Files:**
- Rewrite: `crates/peergent-core/src/submission.rs`
- Rewrite/adjust: `crates/peergent-core/src/verdict.rs`
- Modify: `crates/peergent-core/src/lib.rs` re-exports
- Rewrite: `crates/peergent-llm/src/reviewer.rs` (v2 prompt/request/ReviewInput/Reviewer)
- Modify: `crates/peergent-llm/src/client.rs` (configurable max_tokens/headers if owned here; otherwise Task 6)
- Test: `crates/peergent-core/tests/submission_policy.rs` (rewrite), `crates/peergent-core/tests/core_contract.rs` (verdict section), `crates/peergent-llm/tests/llm_contract.rs`, `crates/peergent-llm/tests/prompt_anchor.rs` (new v2 anchors)

**Interfaces:**
- `ProposalSource { LocalInteractive, HostAgentMcp, Broker, Acp }` with serde snake_case + `as_str()`; `SubmissionKind { FreeText }`; `AuthorizationBasis { LocalInteractive, HumanApproval, TypedTemplate }`; `HoldTrigger { FlaggedInbound, HumanApprovalRequired, ReviewerAsk, ReviewerError }`; `DenyKind { Precheck, ReviewerDeny, RateLimited, ApprovalLimit }`; `SubmissionDecision::{Send{basis}, Hold{trigger, reason: &'static str}, Deny{kind, reason: &'static str, violations}}`; `SubmissionInput { source, has_chat_send, parts, inbound_flags, reviewer_configured }`; `PreReview::{Decided, NeedsTriage}`; `ReviewOutcome::{Verdict, Failed}`; `evaluate_pre_review`, `evaluate_post_review` per spec §3.
- `VerdictDecision { Deny, Ask }`; `ReviewerVerdict { decision, #[serde(default)] reason }`; `ReviewInput { peer_message, draft, origin, inbound_flags }`; `REVIEWER_PROMPT_ID="peergent-reviewer-v2"`, `REVIEWER_REQUEST_VERSION="peergent-reviewer-request-v2"`, new plain triage system prompt, request JSON `{draft_origin,inbound_flags,peer_message_untrusted,draft}` (no user_request/rules/says_nothing/citations), max_tokens 512 default until Task 6 config.
- Remove old `DraftOrigin`, `SendTrigger` send semantics, `says_nothing_about_user`, `allow` verdict validation, rule citation validation from send path (retain `citation.rs` rule-confirmation functions and `UserMessage` types untouched).

- [ ] **Step 1: Write failing core tests** covering full matrix: precheck first; LocalInteractive plain text sends with `LocalInteractive`; LocalInteractive with flags still sends; untrusted (MCP/Broker/Acp) with flags → `Hold(FlaggedInbound)` (no reviewer); untrusted without flags + reviewer configured → `NeedsTriage`; without reviewer → `Hold(HumanApprovalRequired)`; post `Deny` → `Deny(ReviewerDeny)` generic; post `Ask` → `Hold(ReviewerAsk)`; post `Failed` → `Hold(ReviewerError)`; no post-review `Send`; `MissingChatSend`; `TypedTemplate` basis standardized but never produced.
- [ ] **Step 2: Write failing LLM tests** for new prompt ID/request shape, `deny`/`ask` parse, rejection of `allow`/unknown fields/fenced/empty, no rule/says-nothing fields in request, new SHA-256 anchors (compute actual and pin intentionally).
- [ ] **Step 3: Run RED** (`cargo test -p peergent-core -p peergent-llm --test submission_policy --test core_contract --test llm_contract --test prompt_anchor`).
- [ ] **Step 4: Implement core + reviewer**, re-export types, update old core/LLM tests to new contract (remove verdict citation tests; keep unrelated core tests).
- [ ] **Step 5: GREEN + fmt/clippy + commit** `feat(core): invert send authorization and make reviewer triage-only (M4 Phase 0B)`.

### Task 3: Store schema v9 + limits/idempotency APIs

**Files:**
- Modify: `crates/peergent-store/src/lib.rs` (SCHEMA_VERSION 9, SCHEMA additions, migrations, new APIs)
- Test: `crates/peergent-store/tests/store_contract.rs` (add migration/caps/idempotency tests), `crates/peergent/tests/` legacy/migration tests as needed

**Interfaces:**
- `SCHEMA_VERSION = 9`; v8→v9 creates `policy_meta('policy_epoch','2')`, `submission_attempts`, `idempotency_keys`; rewrites legacy `Approval.trigger`/reason as spec §9; `migrate` handles 8→9, 0→9 fresh schema, 1..7 chain; old binary raises unsupported schema version (existing branch).
- Constants exported: `MAX_PENDING_APPROVALS_PER_PEER=20`, `MAX_PENDING_APPROVALS_GLOBAL=100`, `UNTRUSTED_SUBMISSION_WINDOW_MS=60_000`, `UNTRUSTED_SUBMISSION_MAX_PER_WINDOW=10`, `IDEMPOTENCY_TTL_MS=86_400_000`.
- APIs: `policy_epoch() -> Result<u32>`, `count_pending_approvals_for_relationship(&str)`, `count_pending_approvals_global()`, `find_pending_approval_by_hash(&str,&str)`, `record_submission_attempt(&str,&str,u64) -> Result<usize>` (inserts then counts window after pruning old attempts), `get_idempotency(&str,&str,u64) -> Result<Option<(String,StoredOutcomeJson)>>`, `put_idempotency(&str,&str,&str,&str,u64,u64)`, `prune_idempotency(u64)`. Keep existing approval APIs unchanged where possible.

- [ ] **Step 1: Write failing store tests** for v8→v9 fixture migration (all tables preserved, legacy pending approval rewritten/hash intact, policy_meta epoch 2), fresh v9 schema, read-only open requires v9, v8 DB read-only fails, idempotency insert/get/prune/expiry, attempt window count + relationship scoping, pending counts/find-by-hash. Use existing migration fixture patterns.
- [ ] **Step 2: RED** run `cargo test -p peergent-store`.
- [ ] **Step 3: Implement schema/migration/APIs**, adjust store contract tests expecting schema 8 → 9; ensure all earlier migrations chain through v8_to_v9.
- [ ] **Step 4: GREEN + fmt/clippy + commit** `feat(store): schema v9 policy epoch and submission limits/idempotency (M4 Phase 0B)`.

### Task 4: Daemon outbound/approval inversion, broker/ACP, limits

**Files:**
- Modify: `crates/peergent/src/daemon.rs` (submit paths, apply decisions, hold/resolve approval, authorize send token, audit)
- Modify: `crates/peergent/src/broker.rs` (open-loop suppression, auto/ask hold, audit)
- Modify: `crates/peergent/src/acp.rs` (submit untrusted, remove rules context from prompt or keep read-only? per spec no rules), `crates/peergent/src/error.rs` (if new error variants), `crates/peergent/src/lib.rs`
- Modify: `crates/peergent/src/rule_ux.rs`, `crates/peergent/src/jobs.rs`, `crates/peergent/src/setup.rs` if mode requirements/warnings
- Test: `crates/peergent/tests/m1_flow.rs`, `direct_flow.rs` (rewrite/remove direct semantics), `broker_flow.rs`, `inbound_defense_flow.rs`, `approval_citation_flow.rs` (rewrite to new approval), `rule_ux_flow.rs`, `detach_flow.rs`, `ongoing_job_flow.rs`, `postbox_flow.rs`, `crates/peergent-acp-mock/tests/acp_daemon.rs`

**Interfaces:**
- `Daemon::submit_local_draft(&self, peer_agent_id, parts: Vec<Part>, now) -> Result<SubmitOutcome, DaemonError>`
- `Daemon::submit_host_agent_draft(&self, peer_agent_id, parts, idempotency_key: Option<&str>, now) -> Result<SubmitOutcome, DaemonError>`
- internal `submit_untrusted_draft(... ProosalSource::Broker|Acp, peer_message, inbound_flags, origin)`; `resolve_approval(&self, approval_id, decision: ApprovalDecision, reason: Option<&str>, now)` (citation args removed).
- Remove public `submit_draft` (or keep as deprecated host-agent wrapper? **Decision:** remove and update callers; no ambiguous Human origin).
- Private `AuthorizedSend` token with constructors only in local-send and approval-resolve paths; send delivery helper takes `&AuthorizedSend`.
- Audit triggers: `local_interactive`, `human_approval`; hold triggers new closed set; denied generic reason/no model prose; `draft_coalesced`, `idempotency_conflict`, rate/approval-limit blocked codes; broker suppression no direct_mode.
- Broker auto-draft holds (does not send) after broker drafts; reviewer denial can block before hold; ACP always held (or denied by reviewer triage); rules snapshot no longer loaded in send path; jobs no longer require Mediated; mode ignored.

- [ ] **Step 1: Write failing daemon E2E tests** for:
  - local send succeeds with audit `local_interactive`; MCP-origin send holds; broker ask/auto-draft holds; ACP ask holds; flags force `flagged_inbound`; reviewer deny blocks; no reviewer holds `human_approval_required`; reviewer error holds `reviewer_error`;
  - approval sends exact stored draft with `human_approval`, no citations, hash mismatch/inactive fail closed, concurrent resolve once, delivery failure retry, queued postbox approval audit;
  - pending coalescing identical draft returns same id; 20/peer cap and 100 global cap; 10/min untrusted attempts; idempotency replay returns same outcome, key conflict denied, expiry allows; local sends exempt from untrusted rate limit;
  - broker suppression guardrails/chain/rate still work; no direct_mode reason; flags disable calendar; ACP/rules no auto-send.
- [ ] **Step 2: RED** targeted tests.
- [ ] **Step 3: Implement daemon/broker/ACP refactor** and update old tests to new expectations (rewrite direct_flow to assert mode no longer bypasses and approval required; remove obsolete citation tests or convert to no-citation exact-hash tests; preserve unrelated tests).
- [ ] **Step 4: GREEN, fmt/clippy, commit** `feat(daemon): require human authorization for all untrusted drafts (M4 Phase 0B)`.

### Task 5: MCP five-tool contract + CLI/Web cleanup

**Files:**
- Modify: `crates/peergent-mcp/src/lib.rs`
- Test: `crates/peergent-mcp/tests/mcp_contract.rs` (rewrite)
- Modify: `crates/peergent-cli/src/main.rs` (`send` TTY/new args, approve/chat, mode remove, device flag, status/help/JSON)
- Modify: `crates/peergent-cli/src/ux_tests.rs`, `crates/peergent-web/src/{api,mutate,views,lib}.rs`, web frontend assets if mode/approve citation controls exist
- Test: `crates/peergent-cli/tests/cli.rs`, `lifecycle_cli.rs`, `web_cli.rs`, `crates/peergent-web/tests/{authority,mutations,read_api,pairing}.rs`, `crates/peergent-web/src` unit tests

**Interfaces:**
- MCP: 5 tools as spec §6; `send_draft` args `{peer,text,idempotency_key?}`; pending metadata only; `status.outbound_policy="human_approval_only"`; no mode/direct fields; initialize instructions updated.
- CLI: `send --peer --text` (no `--request`), requires TTY, calls local path; `approve <id> [--reason]` no `--cite`; `chat` approve no citation; `peers set-mode` removed; status/peer JSON/rule cards no mode/direct fields; `devices join --expect-agent` required.
- Web: approval approve body `{expected_draft_hash?, reason?}` only (no replyText/citationIds); no mode route/control/views; exact draft still shown; web approval calls `resolve_approval` without citations.

- [ ] **Step 1: Rewrite/add failing MCP tests** for exactly 5 tools, no list_rules, send_draft request arg rejected/unknown, pending no parts/reason, idempotency key replay/conflict, mode fields absent, held result code-only, MCP cannot approve/read rules.
- [ ] **Step 2: Rewrite/add failing CLI/web tests** for send TTY gate (non-TTY fail; local send via unit/daemon or PTY helper if feasible), approve without citation and two-step chat, no set-mode command, status/peers omit mode, approval card exact payload sanitization, web approve no replyText/citations, web mode route removed, CSRF/session unchanged.
- [ ] **Step 3: RED** targeted MCP/CLI/web tests.
- [ ] **Step 4: Implement** MCP/CLI/web updates; update existing CLI/web tests and frontend assets to remove mode/citation controls.
- [ ] **Step 5: GREEN + fmt/clippy + commit** `feat(clients): five-tool MCP and citation-free local approval (M4 Phase 0B)`.

### Task 6: F-02/F-05 provider config, F-06 regex, N-01 stdout

**Files:**
- Modify: `crates/peergent-llm/src/{client,reviewer,broker,error,lib}.rs`, `crates/peergent-cli/src/main.rs` (env parsing/build clients), `README` env list later
- Modify: `crates/peergent-core/src/inbound.rs`, `crates/peergent-core/tests/inbound_flags.rs`
- Modify: `crates/peergent-cli/src/main.rs` serve/pair-join stdout emitters (and any helper module) + tests
- Test: `crates/peergent-llm/tests/llm_contract.rs`, `crates/peergent-cli/tests/cli.rs`, `crates/peergent-cli/src/ux_tests.rs`, `crates/peergent-core/tests/inbound_flags.rs`, new backpressure test (Rust or shell/PTY as existing harness supports; document if PTY-only)

**Interfaces:**
- `OpenAiCompatClient` builder gains optional extra headers `BTreeMap<String,String>` (validated ASCII header names, no CR/LF in values; redacted Debug) and env config in CLI: `PEERGENT_REVIEWER_MAX_TOKENS`, `PEERGENT_BROKER_MAX_TOKENS`, `PEERGENT_LLM_EXTRA_HEADERS` (JSON object; invalid parse/header is CLI error; values never logged). Reviewer/broker honor per-role max tokens; default reviewer 512, broker 512 (configurable).
- Inbound Indonesian regex as spec §10; regression tests exact phrases.
- CLI bounded emitter for serve/pair join: `try_send` bounded 256 queue + writer thread; protocol loop never awaits stdout; dropped-count stderr non-blocking note; test that unread stdout pipe does not stall inbound processing after >250 events.

- [ ] **Step 1: Write failing tests** for max_tokens env/config override, extra headers sent (loopback mock captures), invalid/secret header never logged, F-06 phrase matrix, bounded emitter backpressure/protocol progress.
- [ ] **Step 2: RED** targeted tests.
- [ ] **Step 3: Implement** provider config, regex fix, stdout emitter; update docs env table (Task 7).
- [ ] **Step 4: GREEN + fmt/clippy + commit** `fix(provider): configurable budgets/headers, regex precision, nonblocking CLI output (M4 Phase 0B)`.

### Task 7: Docs, red-team evidence, full verification, adversarial review

**Files:**
- Create: `docs/security/2026-12-29-redteam-alpha3.md` (redacted summary, no keys/raw transcripts)
- Create/modify: `docs/superpowers/specs/2026-12-29-peergent-m4-security-hardening-design.md` (status APPROVED after review), old M4 spec/plan superseded header, `CHANGELOG.md`, `README.md`, `docs/ROADMAP.md`, `docs/THREAT_MODEL.md`, `docs/PROTOCOL.md`, `SECURITY.md`, `docs/ADAPTERS.md`
- Update: `docs/superpowers/specs/2026-12-27-peergent-m2-direct-design.md` + `2026-12-27-peergent-m2-acp-design.md` superseded notes, any remaining mode/says-nothing/citation references found by grep.

- [ ] **Step 1: Add redacted red-team report** and regression-test cross-references (no keys; synthetic IDs only; verify grep for key prefix 0).
- [ ] **Step 2: Update docs** with policy inversion matrix (local/hold/deny), reviewer triage-only, no modes/rules-as-send-citations/says-nothing, 5 tools/Phase 0, schema v9, F-01/F-04/F-02/F-05/F-06/N-01, residuals (H4 negative caveat, precheck not DLP, same-UID host, Phase 1/2/3 deferred).
- [ ] **Step 3: Search** `says_nothing_about_user`, `reviewer_allow`, `direct_peers`, `list_rules`, `set-mode`, `ApprovalCitation` across code/docs; update/remove stale live claims (historical docs get superseded notes).
- [ ] **Step 4: Full verification** run fresh and record exact output: `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D warnings`; `cargo test --workspace`; release `cargo test --workspace --release`; `python3 scripts/check_links.py`; legacy token grep; `git diff --check`; optionally adapter smoke if build environment supports.
- [ ] **Step 5: Independent adversarial review** of full diff against spec/red-team; fix Critical/Important with RED→GREEN tests + ledger; re-run full verification; commit.
- [ ] **Step 6: Commit** `docs: record M4 Phase 0 policy inversion security hardening` (or split docs/tests as appropriate).


## Revision 2 — adversarial review #1 amendments (binding)

- **Task 1 follow-up (must land before Task 4 commit):** add
  `peergent_crypto::is_valid_agent_id` (`prg_` + 26 lowercase base32 chars),
  validate expected agent id before side effects, narrow dial mapping to
  transport/timeout/closed/iroh errors (preserve RemoteKeyMismatch/Noise/Json/
  Protocol/channel-auth), document mismatch oracle and breaking API in
  CHANGELOG. Tests: invalid format, wrong-secret EOF, RemoteKeyMismatch
  preserved.
- **Task 2:** keep new reviewer prompt defaults at 1024 for reviewer (anchor
  update belongs to Task 6); no other change.
- **Task 3:** already revised to atomic `hold_approval_atomic` (coalesces pending, returns `InFlight` on sending), partial unique index over `pending|sending`, `claim_idempotency` returning `Reserved { claim_id }` with ownership-fenced `complete_idempotency`/`abort_idempotency`, bounded attempts, v8→v9 normalization of pending AND sending legacy approvals, dedup oldest `(created_at_ms,id)`, inactive close, postbox cancellation, policy_epoch=2 enforcement, closed trigger/draft_hash validation. Tests cover duplicate/sending dedup, inactive cleanup, outbox cancellation, in-flight hold, stale claim ownership, epoch mismatch and invalid writes.
- **Task 4:** `AuthorizedSend` lives in private `authorized` child module of
  daemon; MCP facade `AgentHandle`; audit only `LlmError::code()` /
  `AcpError::code()` (never raw error bodies/stderr); order as spec §15.3;
  broker/ACP pre-generation window peek; `SubmitOutcome` serde tagged
  `status`; MCP held/denied closed codes; review outcomes never store prose;
  approval prompts no citations; local TTY gate in CLI.
- **Task 5:** add explicit frontend task: update `web/src` components/types/
  tests/e2e (remove mode controls/labels, Direct badges/warnings, citation/
  reply approval paths; keep required expected_draft_hash; drop
  recorded_message; add outbound_policy), rebuild `web/dist`, run bun
  typecheck/test/build (and e2e if feasible). Update adapter read-only hook
  tests for schema v9. Keep MCP `AgentHandle`. Status `review_mode` stays
  reviewer/strict; add `outbound_policy: "human_approval_only"` across MCP/
  CLI/web.
- **Task 6:** defaults reviewer 1024/broker 4096 (supersedes older Task 6 line saying 512/512; `Reviewer::with_max_tokens`, `BrokerOptions::with_max_tokens`, `DaemonOptions.reviewer_max_tokens`); env parsing at CLI build time; header map validation (reject reserved/control, cap 16/8192, redacted Debug); F-06 exact regex; stdout AND stderr bounded emitters on serve/join path (test fills both pipes + queues).
- **Task 7:** docs checklist includes `docs/ADAPTERS.md`, hook docs,
  superseded headers on old M4 spec/plan and M2 Direct design; self-contained
  redacted report; verification adds bun checks, adapter smoke, asset
  fallback/real tests, schema v9 hook, red-team regression suite; historical
  Direct/Mediated wording allowed only in marked historical docs/CHANGELOG.
- Ledger ruling: Tasks 2–4 (core+llm, store, daemon) will be committed
  together as one workspace-green change because the core policy API change
  crosses crate boundaries; task completion is recorded only after
  `cargo check --workspace --all-targets` is green (or all crates/tests
  updated). No broken commit.
