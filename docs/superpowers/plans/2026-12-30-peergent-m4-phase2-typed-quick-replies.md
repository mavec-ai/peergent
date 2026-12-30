# Peergent M4 Phase 2 — typed quick replies implementation plan

**Spec:** `docs/superpowers/specs/2026-12-30-peergent-m4-phase2-typed-quick-replies-design.md`
(rev 2, adversarial security + integration design review findings folded; see spec §14).
**Predecessor:** Phase 1.5 commit `3db74b5` + CI toolchain fix `a02092e` on
`m4-security-hardening` (PR #1; CI run 52625107271 green).
**Goal:** implement human-authored typed quick replies with deterministic policy,
schema v10, six MCP tools, broker/MCP invocation, safe Postbox/latch/idempotency
semantics, CLI/web UX, docs, and full verification; no push/tag beyond PR branch
unless requested (push allowed on existing PR branch to run CI per user "gas").

## Task 0 — Design + adversarial review (done)

- Wrote spec + plan; researched prior art/security/integration via three subagents.
- Security design review (`ses_d3c1716c7ffe5ukv9EIqPkpErg`): 2 Critical / 9 Important /
  2 Minor; integration review (`ses_d3c1716c4ffeO4WUgBrrzW7IjJ`): 2 Critical / 10
  Important / 7 Minor. All resolved in spec rev 2 (§14): Postbox withdraw race/paused
  withdraw, latch compare-and-clear/atomic clear, reserved vs queued dispatch,
  strict auto-reply chain, OS-lock/claim/generation use fence, crash-consistent MCP
  idempotency recovery, inbound message-id collisions, persisted inbound flags +
  migration backfill/current-turn latch, policy/reserve ordering, held-approval
  provenance, budget semantics, exact DTO/error/audit shapes, broker prompt budget,
  retention pruning, touchpoints/CI gates, and all minors.
- No code changes before spec review closure.

## Task 1 — Core domain, policy, and broker LLM contract

Files: `crates/peergent-core/src/quick_reply.rs` (new), `submission.rs`, `lib.rs`,
`crates/peergent-core/tests/{quick_reply_contract.rs (new),submission_policy.rs}`;
`crates/peergent-llm/src/{broker.rs,lib.rs}`,
`crates/peergent-llm/tests/{llm_contract.rs,prompt_anchor.rs}`.

- `quick_reply.rs`: `QuickReplyTemplate` fields/hashes/draft/integrity/preview
  helper, constants (caps 10/50/200, retention 30d, TTL 1..168h default 24h,
  max uses 1..10 default 1, attempt window 5/10 min, in-memory lease 120s),
  `QuickReplyValidationError`/codes, `QuickReplyRevokeReason`, `TemplateAvailability`,
  `validate_*`, `is_valid_choice_id`, `template_hash` canonical JSON excluding
  choice_id/created_at/uses/revoked, `draft_hash` existing, fingerprint helper.
- `submission.rs`: `SubmissionKind::TemplateInvocation`, `DenyKind` variants/codes
  (`TemplateNotFound/Revoked/Expired/Exhausted/IntegrityFailed/NoInboundTurn/
  PendingApproval/AutoReplyChain/QuickReplyInProgress/RelationshipInactive/
  CapabilityMissing/DeliveryFailed/DeliveryUnknown`), `SubmissionPolicyError::
  TemplateNotAllowedForSource`, `TemplateInvocationInput`, `evaluate_template_
  invocation` exact order (source, NotFound, precheck, missing capability,
  revoked/expired/exhausted, no inbound, flags/latch hold, pending, strict chain,
  in-flight, Send TypedTemplate); free-text policy untouched; reviewer never
  invoked.
- `peergent-llm::broker`: `BrokerQuickReply`, `BrokerProposal::{FreeText,QuickReply}`,
  `BrokerOutput { proposal, steps }`, `BrokerInput.quick_replies`, prompt v2
  (`BROKER_PROMPT_ID = peergent-broker-v2`) with quick_reply action and exact allowed
  action key sets; render quick reply JSON within 16,000-char `MAX_BROKER_QUICK_
  REPLY_PROMPT_CHARS` (omit non-fitting entries, report omitted count, never truncate
  text/label); validate choice_id format/membership; reject unknown/extra fields;
  update prompt anchors/goldens + all BrokerInput/Output literals/tests; reviewer
  anchors unchanged.
- Tests: hash/tamper/draft/preview/validation bounds; full policy matrix incl
  no-inbound+latch precedence and ACP/local rejection; broker prompt listing/budget,
  valid/unknown/non-string/oversized/extra-field actions, free-text unaffected/file
  parts rejected; `cargo test -p peergent-core -p peergent-llm` + clippy.

## Task 2 — Store schema v10, migration, and persistence APIs

Files: `crates/peergent-store/src/lib.rs`; new `crates/peergent-store/tests/
m4_phase2_store.rs`; update `m4_phase0_store.rs`, `identity_store_v7.rs`,
`rule_ux_store_v8.rs`, `store_contract.rs`, `read_only_v8.rs`,
`crates/peergent-adapters/tests/hook.rs`.

- Schema v10 tables/indexes exactly per spec §7 (templates, flag latches,
  inbound_message_flags, approval_quick_reply_provenance, quick_reply_attempts,
  quick_reply_uses with claim/generation/reserved_at/idempotency columns, unique
  reserved partial index). `SCHEMA_VERSION=10`, `POLICY_EPOCH=3`, description
  `quick_replies_only` in fresh schema + migration v9→v10; chain all older versions;
  `open_read_only` exact v10+epoch3; old binary v10 rejection.
- Migration backfill: parse existing inbound v3/v1 envelope parts, compute
  deterministic inbound flags, insert inbound_message_flags (unparseable inbound
  fails migration closed), backfill current-turn flagged latch from latest flagged
  inbound after last outbound rowid; create no templates/attempts/uses/provenance;
  idempotent; reverse-shape test fixtures drop v10 tables.
- Store APIs per spec §7:
  - create (invalid/limits/active relationship, prune terminal older 30d + safe
    uses, caps), raw get/list, verified usable list, active count (Active
    relationships only), revoke idempotent/corrupt-safe with outbox CAS to
    withdraw_pending + queued use failed + counts/pending holds.
  - attempts sliding window separate from submission_attempts.
  - uses: OS-lock reservation guard (`use_id` lock file in `lock_dir`; in-memory
    lease fallback), stale cleanup committed before reserve (probe lock), exact
    policy order (no-inbound before latch; relationship/gen/capability outcomes),
    claim_id/generation/message/reserved_at/idempotency context; reserved dispatch
    status; queued dispatch status (latest message self-excluded, pending/latch/turn/
    template/relationship checks); finish failed; commit direct message + sent
    atomically; queued commit with fence + latch clear optional; rollback/use fail;
    idempotency lookup/recovery (`inspect_quick_reply_use_for_idempotency`).
  - inbound insert with flags + latch + collision outcome (`Inserted/Duplicate/
    IdCollision`, canonical envelope comparison; flagged collision sets latch);
    latch get/compare-and-clear; inbound latest flags + policy facts (rowid order).
  - approval provenance record/get/count.
  - Postbox: commit_postbox_tx template fence + `QuickReplyUnavailable(DenyKind)` +
    atomic queued use/latch clear field; withdraw/cancel helpers mark use failed;
    reconcile quick-reply rows pending/deposited→withdraw_pending even paused + new
    `PostboxCancelReason::QuickReplyUnavailable`; list_withdraw includes paused
    cancelled quick-reply rows; rollback pending removes outbox/message + use failed.
    All `Committed` pattern matches/tests updated for `latch_cleared`.
- Tests: fresh/migration/read-only/epoch/future version/reverse-shape; template caps/
  retention prune/integrity/corrupt revoke; concurrent last-use exactly one; OS-lock
  live-suspended owner not stale-closed, dead owner recovered, in-memory lease;
  claim/generation mismatch; strict chain/cancelled queued; pending/no-inbound/latch
  race parity; idempotency recovery outcomes; inbound duplicate/collision/flagged
  latch/flags persist; latch compare-and-clear mismatch/absent/cleared; provenance;
  aggregate Postbox commit/rollback/reconcile/withdraw paused/drain checks/revoke
  transition with deposit race barrier; migration flagged backfill.
- Gate: `cargo test -p peergent-store`, `cargo test -p peergent-adapters --test
  hook`, clippy.

## Task 3 — Daemon authority, template flows, latch/outbound atomicity, broker/AgentHandle

Files: `crates/peergent/src/{daemon.rs,postbox.rs,broker.rs,agent.rs,error.rs,lib.rs}`;
new `crates/peergent/tests/template_flow.rs`; update broker/postbox/inbound/direct/
m1/ongoing_job/acp tests; `crates/peergent-acp-mock` compile.

- `AuthorizedSend::typed_template` private constructor binding template/generation/
  use/claim/message/draft/hash; `send_authorized_template` holds reservation lock
  guard, reserved dispatch status, `PostboxAuth` fence, direct commit use+message,
  queued commit, all post-reservation branches (finish failed, delivery_failed/
  delivery_unknown/blocked code, flagged hold race with provenance); no latch clear;
  audit events per spec §8.5.
- `deliver_with_postbox` fence enum (None/Approval/TemplateUse) + expected latch
  clear and cleared-latch return; inspect `mark_postbox_deposited` result (withdraw
  race); rollback use failure; existing callers updated; direct/queued local and
  approval paths capture latch snapshot before delivery, clear conditionally in same
  message/outbox tx, audit cleared; approval direct finish+message+latch new store
  method; Deny/Drop no clear.
- Template core: MCP idempotency fingerprint (rel+choice), recovery lookup before
  reserve, key complete/abort retryable vs cached sets; attempt recorded before
  template load; raw load/integrity/availability; stored latest flags + broker flags
  union; policy; reserve with idempotency context; held/denied/sent/queued mapping;
  post-reservation denials cached; broker origin/expected pin/no fallback; quick
  reply attempt always recorded for broker (independent of free-text generation
  budget).
- Inbound ingest: use flags+latch/collision store API; collision audit/error/no
  duplicate ack; Postbox collision rejected/ack terminal; auto-draft only Inserted;
  flags/latch audits.
- Public daemon APIs: preview/create/list/revoke (async/drain when Postbox)/quick
  reply template, flag latch get/clear with expected token conflict, policy status
  exact typed detail/count, submit host quick reply, broker template core.
- Broker: load usable templates (omit on flagged turn), pass BrokerInput quick_replies
  budget, QuickReply action submit, BrokerDraft choice_id/template_hash metadata for
  broker_drafted/CLI ask; auto-draft pre-suppression checks store strict
  last_outbound_automatic (`auto_reply_chain`) before model work; existing audits
  carry template fields; no template prompt for ACP.
- AgentHandle: list_quick_reply_templates + submit_host_agent_quick_reply only.
- Errors: QuickReplyValidation, QuickReplyNotFound/Limit/FlagLatchChanged/
  QuickReplyBlocked/etc. with closed mapping for web/CLI; audit no text/label.
- Tests: create/preview/list/revoke; MCP template auto-send exact text + B receives +
  audit trigger typed_template; broker ask/auto quick reply; flagged inbound hold/
  coalescing/provenance/approval human_approval; latch clear token/mismatch, latest
  flagged still holds, benign follow-up human outbound clears; denied clear no clear;
  pending/chain/no-inbound/in-flight/rate; revoke/expiry/exhausted/integrity/paused/
  re-pair; idempotency replay after revoke/exhaustion/crash boundaries/conflict/
  delivery_failed/delivery_unknown; concurrent last use; Postbox offline queue/drain/
  revoke withdraw/rollback/deposit race/paused withdraw; audit text/label absence;
  free-text behavior unchanged; ACP source rejection.
- Gate: `cargo test -p peergent -p peergent-acp -p peergent-acp-mock`, clippy.

## Task 4 — MCP six-tool contract + CLI surfaces

Files: `crates/peergent-mcp/src/lib.rs`, `crates/peergent-mcp/tests/mcp_contract.rs`;
`crates/peergent-cli/src/{main.rs,ux_tests.rs}`, `crates/peergent-cli/tests/cli.rs`.

- MCP: six tools, exact `peergent_list_templates {}` (usable active rows, text/data
  classes/max/remaining/expiry), `peergent_send_draft` schema/validation precedence
  (exact one text/choice_id, pattern, unknown args, idempotency), instructions/
  descriptions/status policy detail+count; response codes; pending unchanged
  content-free; forbidden mutation tools tests; tool counts 5→6.
- CLI: `templates create/list/revoke`, `flags clear` with validate→TTY→open order,
  dry-run preview, absolute expiry/hash confirmation, escaped cards/provenance,
  JSON shapes, idempotent revoke/corrupt warning, status fields, broker ask
  `choice_id`, TTY matrix updates, card escaping tests.
- Gate: `cargo test -p peergent-mcp -p peergent-cli`, clippy.

## Task 5 — Web backend + frontend Templates UX

Files: `crates/peergent-web/src/{lib.rs,api.rs,mutate.rs,dto.rs,views.rs,error.rs}`;
`crates/peergent-web/tests/{read_api.rs,mutations.rs,security.rs}` + new template
tests; `web/src/lib/types.ts`, `SystemPage.tsx`, `ApprovalDetail.tsx`,
`AuditSummary.tsx`, new `pages/TemplatesPage.tsx`, `App.tsx`, `AppShell.tsx`;
`web/src/test/{helpers.tsx,shell.test.tsx,untrusted-names.test.tsx,system.test.tsx,
webFixtures.ts,a11y.test.tsx,new templates.test.tsx,approvals.test.tsx}`;
`web/e2e/web.spec.ts`.

- Web Rust: routes GET templates, POST preview, POST create, POST /api/templates/
  {id}/revoke, POST flags/clear; exact DTOs/status precedence/usable/flag latch;
  error mapping 404/409/422; CSRF/Host/Origin/Fetch-Metadata/JSON inherited + tests;
  preview hash/absolute expiry stale checks; provenance field in approval view;
  status outbound policy/detail/count; events notify.
- Frontend: nav/route `/templates`, TemplatesPage per-peer cards/latch banner/clear
  dialog/create preview-confirm flow/revoke/hear corrupt rows; SystemPage copy/detail;
  ApprovalDetail provenance & revoked warning; AuditSummary new event labels; types/
  fixtures/tests/a11y; Playwright route/page/a11y check (mandatory), update e2e if
  needed; build `web/dist`.
- Gate: `bun install --frozen-lockfile`, typecheck/test/build; fallback asset test
  isolated target; real asset test; `cargo test -p peergent-web`; Playwright e2e.

## Task 6 — Docs, adapters, integrations, evidence

- Update per spec §12: README, PROTOCOL §18/§17 refs, THREAT_MODEL, ROADMAP, ADAPTERS,
  SECURITY, integrations READMEs, adapter comments/tests, CHANGELOG, red-team report,
  historical M2/M3/M4 notes superseded-by-Phase-2, progress ledger. Stage new docs
  before `check_links.py`. Record specs/plans paths and CI evidence.

## Task 7 — Verification, adversarial code review + delta, commit

- Run gates exactly in spec §12 order: fmt, clippy local + 1.101, host debug+release,
  frontend, fallback/real assets, e2e, adapter smoke, check_links, diff/secret/
  whitespace, Windows-target check, push to PR #1 branch to trigger Linux CI, inspect
  `gh run` green (workspace tests + Linux sandbox + real assets + doctor + smoke).
- Independent adversarial code review + delta review; fix all Critical/Important with
  RED→GREEN tests and ledger; update progress.md and completion evidence; commit on
  `m4-security-hardening` (no tag; push existing branch allowed per user "gas").
