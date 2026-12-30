# Peergent M4 Phase 2 — human-authored typed quick replies (design)

**Status:** draft rev 2 (2026-12-30) after adversarial design reviews (security: 2 Critical /
9 Important / 2 Minor; integration: 2 Critical / 10 Important / 7 Minor); findings folded
below. Baseline: Phase 0 (`90c1d4d`), Phase 1 (`f3ad4f6`), Phase 1.5 (`3db74b5`, CI
toolchain fix `a02092e`) on branch `m4-security-hardening`; PR #1 CI green.
**Scope owner:** M4 Phase 2 — typed quick replies/templates UX, schema v10,
`peergent_list_templates` (MCP back to exactly six tools), broker/MCP invocation,
TTL/caps/atomic claim, flagged-inbound handling, and `outbound_policy:
quick_replies_only`.
**Non-goals:** no protocol v3 wire change; no changes to Phase 0 free-text policy or
Phase 1.5 ACP sandbox/containment; no model-authored/edited templates, placeholders,
global template library, permanent/auto-renewing templates, template sharing/export,
reviewer authority over templates, regex/ML classifier expansion (deferred by user
decision), macOS Phase 1b, or Phase 3 connector vault.

## 1. Intent and why

Phase 0 inverted outbound authorization: free text from MCP, broker, or ACP can only
be held for human approval or denied; local human sends and exact-hash approval
resolutions are the only send paths. That closed H1/H2/H3/H5 but leaves everyday
acknowledgements ("Running late", "Thursday works") requiring fresh human approval
each time.

Phase 2 adds the single narrow exception promised by the M4 spec: a local human may
author an exact, immutable quick reply for one relationship; an agent (MCP host agent
or broker model) may select it by opaque `choice_id`; the daemon sends that exact
text without further human approval only when every deterministic eligibility check
passes. The model never authors/edits/extends the text and never chooses an arbitrary
recipient. ACP cannot invoke templates.

The design follows an Action-Selector shape: the model selects from a closed,
human-authored set and the daemon validates/executes deterministically. It bounds
content and recipient, but **not** whether a fixed reply is contextually appropriate.
A prompt-injected peer can still steer the model toward an active quick reply in the
wrong context ("Yes, go ahead"); this residual is stated, tested defensively, and
mitigated by low-consequence defaults, short TTL/use caps, flagged-turn holds, and
visible history rather than by claiming prevention.

## 2. Goals, non-goals, anti-goals

### Goals

- Human-only create/list/revoke of exact-text templates per relationship through
  TTY-gated CLI and local authenticated web UI; no MCP/ACP/broker/host-agent mutation.
- MCP exposes exactly six tools: existing five plus `peergent_list_templates`;
  `peergent_send_draft` accepts exactly one of `text` (free text) or `choice_id`
  (quick reply).
- Broker manual `ask` and opt-in auto-draft may select a listed template via a new
  broker action; output is `choice_id`, never edited text.
- Deterministic policy: precheck, active relationship + generation + `chat.send`,
  template active/unexpired/unrevoked/unexhausted/integrity, inbound-turn
  requirement, persisted latest-inbound flags + durable flagged-inbound latch, no
  pending approval, no automatic-reply chain, no in-flight quick-reply reservation,
  and a separate quick-reply attempt budget. Reviewer triage is not on this path.
- Atomic reservation/fencing in SQLite + per-use OS lock; private `AuthorizedSend`
  constructor for `TypedTemplate`; direct and Postbox delivery use the same
  authorized token boundary; crash-consistent MCP idempotency recovery.
- Flagged inbound turns force a normal human-approval hold (`flagged_inbound`), do
  not consume a template use, and cannot be cleared by a benign follow-up; clearing
  is compare-and-clear and atomic with human outbound commits.
- Schema v10 (`policy_epoch = 3`, `description = quick_replies_only`), migration
  creates no templates and enables no sends (it backfills persisted inbound flags and
  any current-turn latch from existing flagged history); old binaries reject v10;
  read-only hook access requires exact v10 + epoch 3.
- `outbound_policy: "quick_replies_only"` plus a defined closed per-path policy
  detail and active-template count across CLI, web, and MCP.
- Bounded, honest UX: explicit safe defaults (1 use, 24 h), preview cards with exact
  escaped text/hash/data classes/limits, immediate revoke for new claims, no
  edit-in-place, visible status/provenance/history/audit without template text/label
  in audit.
- Full deterministic tests for concurrency, replay/idempotency recovery, flagged
  latch/turn sequences, revocation/expiry/chain/pending/in-flight/rate handling,
  Postbox queue/reconcile/drain/revoke races, MCP schema/facade, CLI, web API/UI,
  migrations, docs.

### Non-goals / anti-goals

- No model-written/edited/expanded text, placeholders, variables, merge fields,
  quoted peer text, attachments, or link rewriting.
- No global/cross-peer template library, sharing/export/import, multi-device sync,
  permanent/auto-renewing templates, or in-place editing/extending caps. "Edit" is
  revoke + create a new `choice_id`.
- No reviewer allow authority or reviewer dependence on the template path; reviewer
  remains tightening-only for free-text drafts only.
- No ACP template path, prompt listing, or fallback.
- No auto-promotion of repeated approvals into templates (separate future design).
- No human-armed next-reply mode, no ML classifier/regex expansion, no DLP, no
  Phase 1b/3 scope.
- No protocol v3 wire-format change; no `unsafe`.

## 3. Research basis and approaches compared

Research (2026-12-30) covered human-authored canned/quick replies, capability
attenuation, and 2025–2026 agentic security guidance:

- Smart Reply research documents tone/positivity/cultural mismatch risks (Kannan et
  al., KDD 2016; Robertson et al., CHI 2021; Hohenstein et al., Scientific Reports
  2023). Human-authored exact text avoids generated-content mismatch but not
  staleness, wrong-context selection, or perceived-automation penalties.
- Macaroons (Birgisson et al., NDSS 2014), Biscuit (offline attenuation, expiry,
  revocation identifiers, single-use refresh-token practice), and Progent (monotonic
  confinement) support an immutable capability whose caveats are relationship scope,
  content hashes, expiry, max uses, and human revocation. Stateful local SQLite
  counters/revocation are simpler and stronger than cryptographic bearer tokens.
- Meta "Agents Rule of Two" (2025-10-31), OWASP LLM01/LLM03:2026 and Top 10 for
  Agentic Applications 2026 (ASI02/ASI09), MCP Security/Trust guidance, and
  Beurer-Kellner et al. "Action-Selector" (arXiv:2506.08837) converge on deterministic
  complete mediation in code, minimal closed action sets, short-lived bounded
  authority, exact-action human review, explicit instructions, rate limits, and
  adaptive testing. An allowlisted action can still be steered; fixed text removes
  exfiltration payloads but not selection steering.
- Incident prior art (GitHub MCP 2025, Slack AI 2024, EchoLeak/CVE-2025-32711,
  Amazon Q AWS-2025-019, ChatGPT Atlas 2025-12-22, Zapier Gmail auto-reply demo)
  shows allowlist abuse and auto-reply/tool autonomy failures. No published incident
  studies prompt-injected selection of human-authored exact templates; selection
  steering, flag-reset sequences, and idempotency aliasing are explicit tests/
  residuals here.

### Approaches

| Approach | Security | Usability / model usefulness | Fit |
|---|---|---|---|
| **A. Per-relationship immutable reusable exact-text templates** (chosen) | Content + recipient fixed by human; scope/TTL/use/latch/turn/pending/chain/rate/in-flight bounds; residual = selection steering | High: recurring acknowledgements work; human authors once | Exact fit with `TypedTemplate`, `choice_id`, schema v10, six MCP tools |
| B. One-shot pre-authored drafts | Comparable per use; minimal amplification | Low: human must speculatively author each reply; collapses into approval busywork | Subsumed by A with `max_uses=1` default |
| C. Global template library | Cross-peer recipient/content mismatch; breaks per-relationship consent | Convenient but dangerous | Rejected |
| D. Human-armed next-reply (no model choice) | Strongest against steering | Does not deliver model-selectable path | Future additive option; out of scope |
| E. Model-generated quick reply suggestions | Reintroduces arbitrary model content/injection exfiltration | Familiar Smart Reply UX, forbidden by M4 invariants | Rejected |

**Chosen:** A configured with B's safe default (`max_uses = 1`, TTL 24 h), immutable
exact text, per-relationship scope, durable inbound-flag latch + persisted per-message
flags, deterministic policy, explicit closed denials.

## 4. Invariants (binding)

1. Only `LocalInteractive`, `HumanApproval`, and `TypedTemplate` authorize delivery.
   `TypedTemplate` requires a template created by a local human gesture, an exact
   stored text payload selected only by `choice_id`, an active relationship
   generation with `chat.send`, and passing every policy/reservation check.
2. No model, MCP caller, broker, ACP harness, reviewer, rule, preset, or relationship
   mode may create, edit, extend, raise caps, or revoke a template. Only the private
   daemon module constructs `AuthorizedSend`, including a private `typed_template`
   constructor; only `send_authorized_template` consumes that token.
3. Exact text is immutable and the only payload. No interpolation/placeholders/
   model-supplied parts; unknown/changed ids fail closed; no update-in-place. Revoke
   marks terminal; recreating requires a new `choice_id`.
4. Templates are scoped to one `relationship_id` and its peer; re-pair creates a new
   relationship id and never inherits templates. Lookup scoped to a different
   peer/relationship returns `template_not_found` (no cross-peer oracle).
5. Deterministic policy runs before any reservation/send: precheck → source/kind →
   relationship/capability → template availability → inbound turn → persisted latest
   inbound flags/latch → pending approval → automatic chain → in-flight → send. The
   tightening-only reviewer is not called on this path; reviewer/rule/preset never
   influence it. ACP is structurally excluded and pure policy rejects
   `ProposalSource::Acp`.
6. A flagged inbound turn forces `Hold(flagged_inbound)` for quick replies. Inbound
   flag codes are persisted atomically with each newly inserted inbound message;
   the durable per-relationship latch is set atomically on flagged insertion.
   Benign follow-ups do not clear it. Clearing is compare-and-clear with the
   displayed `(flagged_message_id, set_at_ms)` token; human-origin outbound success
   clears only if the latch still matches the snapshot captured at gesture start and
   in the same SQLite transaction as the outbound message/outbox commit. Explicit
   clear does not allow replying to the still-latest flagged inbound message (its
   persisted flags still hold); a later benign inbound turn or human outbound is
   required. Holds do not consume a template use; approving a held draft sends exact
   text under `HumanApproval`, never `TypedTemplate`.
7. Quick replies are replies to an inbound turn: at least one inbound message must
   exist after the last outbound message (rowid order); otherwise `no_inbound_turn`.
8. A pending/sending approval for the relationship blocks automatic quick-reply
   sends (`pending_approval`). A last outbound message that is an automatic quick
   reply blocks another automatic send (`auto_reply_chain`) **until a human-origin
   outbound/approval message**, not merely a new inbound turn; cancelled/failed
   queued uses whose message row remains still count as automatic outbound for chain
   purposes. At most one quick-reply reservation may be in flight per relationship
   (`quick_reply_in_progress`); live owners are fenced by an OS advisory lock plus
   claim/generation and are never stale-closed; dead owners are recovered without
   refund.
9. Use consumption is atomic and conservative: reservation increments `uses_count`
   and inserts a use row with claim/generation/fence columns in one immediate
   transaction; a reserved/claimed use is never refunded, including delivery
   failure, queue rejection/expiry, crash, or latch race. Pre-reservation denials/
   holds do not consume a use. Concurrent last-use reservations have exactly one
   winner. Stale cleanup may commit even when the new request is denied.
10. Audit records closed codes/ids/hashes/timestamps/counts only; never template
    text or label. Approval cards and human UI show exact escaped text plus
    content-free quick-reply provenance (choice id/hash/status); MCP pending metadata
    stays content-free. `peergent_list_templates` intentionally exposes
    human-authored template text to requesting host agents (non-secret).
11. Schema v10 is a downgrade guard: `SCHEMA_VERSION=10`, `POLICY_EPOCH=3`,
    `description=quick_replies_only`; migration creates empty template/attempt/use/
    provenance tables, backfills persisted inbound flags, and may backfill a current-
    turn flagged latch from existing stored flagged messages; it creates no templates
    and arms no sends. Old binaries reject v10; read-only hook open requires exact
    v10 + epoch 3.
12. Protocol v3 wire format is unchanged; library version remains `0.1.0-alpha.3`.

## 5. Domain model and bounds (`peergent-core::quick_reply`)

```rust
pub struct QuickReplyTemplate {
    pub choice_id: String,          // "tpl_" + 32 lowercase hex (CSPRNG UUID v4 simple)
    pub relationship_id: String,    // scope binding
    pub peer_agent_id: String,      // snapshot, must match relationship at create/read
    pub label: String,              // 1..=64 chars, single line, no Cc/Cf
    pub text: String,               // exact text; non-empty after trim; <= 8,000 chars
    pub template_hash: String,      // "sha256:<hex>" over canonical immutable fields
    pub draft_hash: String,         // existing draft_hash(relationship_id, draft)
    pub max_uses: u32,              // 1..=10 (default 1)
    pub uses_count: u32,            // 0..=max_uses
    pub created_at_ms: u64,
    pub expires_at_ms: u64,         // absolute; remaining 60 s..=168 h at create, no permanent
    pub revoked_at_ms: Option<u64>,
    pub revoke_reason: Option<QuickReplyRevokeReason>, // "human_revoked" (closed enum)
}
```

- `template_hash` canonical JSON `{v:1, relationship_id, peer_agent_id, label,
  text, max_uses, expires_at_ms}` SHA-256 (sorted/deduped data classes carried by
  draft hash separately). Excludes `choice_id`, `created_at_ms`, `uses_count`, and
  mutable revoked fields so preview can compute the expected hash and counters do not
  invalidate integrity. `draft_hash = draft_hash(relationship_id, draft())` where
  `draft()` is `Draft::chat_send(vec![Part::Text{text}])`. Store/list/reserve verify
  both hashes and relationship/peer binding; corrupt rows are never usable/sent/MCP-
  listed. Human list/show may display raw row with `integrity_ok=false` and allow
  revoke.
- Helpers: `uses_remaining()`, `is_expired(now)` (`now >= expires_at_ms`),
  `is_exhausted()`, `is_usable(now)` (`revoked_at.is_none() && !expired && !exhausted
  && integrity_ok`), `verify_integrity()`, `template_request_fingerprint()`.
- Validation: `is_valid_choice_id` (`tpl_` + 32 lowercase hex),
  `validate_template_label` (single-line, reject `Cc`/`Cf`, 1..=64 chars),
  `validate_template_text` (reject `Cc`/`Cf` except `\n` and `\t`; reject empty/
  whitespace-only; cap 8,000 chars; preserve exact bytes, no trim/normalization),
  TTL/use bounds. Creation runs deterministic `precheck_parts` on exact text;
  violations reject creation with closed `precheck_failed` error (no model prose).
  Links allowed if precheck passes; `data_classes` derived (`message`, plus `link`
  when present) shown on preview/card. Precheck reruns at invocation.
- Closed bounds/defaults (shared constants core/store):
  - `MAX_QUICK_REPLIES_PER_RELATIONSHIP = 10` active usable (unrevoked, unexpired,
    uses remaining, integrity ok) rows on that relationship;
    `MAX_QUICK_REPLIES_GLOBAL = 50` active usable rows on live (non-revoked/non-
    expired) relationships; `MAX_STORED_QUICK_REPLIES_PER_RELATIONSHIP = 200` rows
    including terminal, pruned for terminal rows older than
    `QUICK_REPLY_TERMINAL_RETENTION_MS = 30 * 24 * 3_600_000` on create (uses rows
    with no outbox reference pruned with template) so no lifetime lockout.
  - `DEFAULT_QUICK_REPLY_TTL_HOURS = 24`, `MIN_TTL_HOURS = 1`, `MAX_TTL_HOURS = 168`
    (7 days), `MIN_REMAINING_TTL_MS = 60_000` at create.
  - `DEFAULT_QUICK_REPLY_MAX_USES = 1`, `MIN = 1`, `MAX = 10`.
  - `QUICK_REPLY_WINDOW_MS = 600_000` (10 min), `QUICK_REPLY_MAX_PER_WINDOW = 5` per
    relationship in a separate durable attempt table (never shared with free-text
    `submission_attempts`).
  - `QUICK_REPLY_USE_LEASE_MS = 120_000` in-memory fallback; file-backed stores use
    per-use OS advisory locks as the primary live-owner fence.
- `QuickReplyValidationError` closed codes/codes: `invalid_choice_id`,
  `invalid_label`, `invalid_text`, `invalid_ttl`, `invalid_max_uses`,
  `precheck_failed`; maps to daemon/web `422` with sanitized detail and
  `code()` method. `QuickReplyRevokeReason::HumanRevoked` (`human_revoked`).
- `TemplateAvailability { Available, NotFound, Revoked, Expired, Exhausted }`
  (defined once in `quick_reply` and imported/re-exported by `submission`).
- `QuickReplyPreview` / preview helper (no persistence): validates relationship/
  peer/label/text/max_uses/expires_at_ms/now and returns exact draft, data classes,
  template_hash, draft_hash, label_chars, text_chars, expires_at_ms.

## 6. Pure policy (`peergent-core::submission`)

Do not weaken free-text `SubmissionInput`/`evaluate_pre_review`. Add:

```rust
pub struct TemplateInvocationInput<'a> {
    pub source: ProposalSource,        // HostAgentMcp | Broker only
    pub has_chat_send: bool,
    pub parts: &'a [Part],             // exact stored text when template exists
    pub availability: TemplateAvailability,
    pub inbound_flags: &'a [InboundFlag], // persisted latest-inbound flags (union broker turn flags)
    pub flagged_latched: bool,         // durable per-relationship inbound-flag latch
    pub has_inbound_turn: bool,
    pub pending_approval: bool,
    pub last_outbound_automatic: bool,
    pub invocation_in_progress: bool,
}
pub fn evaluate_template_invocation(
    input: &TemplateInvocationInput<'_>,
) -> Result<SubmissionDecision, SubmissionPolicyError>;
```

- Add `SubmissionKind::TemplateInvocation` (`as_str = "template_invocation"`) and
  `DenyKind` closed variants/codes: `TemplateNotFound` (`template_not_found`),
  `TemplateRevoked` (`template_revoked`), `TemplateExpired` (`template_expired`),
  `TemplateExhausted` (`template_exhausted`), `TemplateIntegrityFailed`
  (`template_integrity_failed`), `NoInboundTurn` (`no_inbound_turn`),
  `PendingApproval` (`pending_approval`), `AutoReplyChain` (`auto_reply_chain`),
  `QuickReplyInProgress` (`quick_reply_in_progress`), `RelationshipInactive`
  (`relationship_inactive`), `CapabilityMissing` (`capability_missing`),
  `DeliveryFailed` (`delivery_failed`), `DeliveryUnknown` (`delivery_unknown`),
  `QueuedReplySuperseded` (`queued_reply_superseded`; closed drain/cancel helper when
  a queued quick-reply outbox copy is superseded/withdrawn).
  Existing Precheck/RateLimited/ApprovalLimit remain; add
  `SubmissionPolicyError::TemplateNotAllowedForSource` (mapped to `InvalidRequest`).
- Exact order (shared by policy and store reservation):
  1. Reject non-`HostAgentMcp`/`Broker` with `TemplateNotAllowedForSource`.
  2. `Availability::NotFound` → `Deny(TemplateNotFound)` (unknown/wrong-peer/ineligible
     indistinguishable; no draft to precheck).
  3. Precheck exact `parts` → `Deny(Precheck)` on violations.
  4. `!has_chat_send` → `Err(MissingChatSend)`.
  5. `Revoked|Expired|Exhausted` → matching `Deny`.
  6. `!has_inbound_turn` → `Deny(NoInboundTurn)`.
  7. `flagged_latched || !inbound_flags.is_empty()` → `Hold(FlaggedInbound)` with
     fixed reason (precedes pending/chain/in-flight; holds coalesce/cap via normal
     approval storage).
  8. `pending_approval` → `Deny(PendingApproval)`.
  9. `last_outbound_automatic` → `Deny(AutoReplyChain)` (strict; new inbound does not
     clear).
  10. `invocation_in_progress` → `Deny(QuickReplyInProgress)`.
  11. Otherwise `Send { basis: AuthorizationBasis::TypedTemplate }`.
- Reviewer never invoked for TemplateInvocation; `evaluate_post_review` has no
  template Send path. Store reservation orders checks identically (after daemon
  precheck/integrity; store maps integrity fail to `TemplateIntegrityFailed`); race
  outcomes map to the same closed codes/Hold. Tests cover full matrix: source acp/
  local rejected, precheck first, missing capability, each availability code,
  flagged flags/latch, no inbound turn + latch (no_inbound wins), pending, chain,
  in-flight, clean MCP/broker sends, free-text matrix unchanged.

## 7. Store schema v10, migration, and store APIs

Fresh schema (`SCHEMA_VERSION = 10`, `POLICY_EPOCH = 3`; `policy_meta` seeds
`policy_epoch=3`, `description=quick_replies_only`):

```sql
CREATE TABLE quick_reply_templates (
  choice_id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  label TEXT NOT NULL,
  text TEXT NOT NULL,
  template_hash TEXT NOT NULL,
  draft_hash TEXT NOT NULL,
  max_uses INTEGER NOT NULL CHECK (max_uses BETWEEN 1 AND 10),
  uses_count INTEGER NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  revoke_reason TEXT CHECK (revoke_reason IS NULL OR revoke_reason = 'human_revoked'),
  CHECK ((revoked_at_ms IS NULL) = (revoke_reason IS NULL))
);
CREATE INDEX idx_quick_reply_templates_rel
  ON quick_reply_templates(relationship_id, created_at_ms, choice_id);
CREATE INDEX idx_quick_reply_templates_live
  ON quick_reply_templates(revoked_at_ms, expires_at_ms);

CREATE TABLE relationship_flag_latches (
  relationship_id TEXT PRIMARY KEY REFERENCES relationships(id),
  flagged_message_id TEXT NOT NULL,
  set_at_ms INTEGER NOT NULL
);

CREATE TABLE inbound_message_flags (
  message_id TEXT PRIMARY KEY REFERENCES messages(id),
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  flags_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_inbound_message_flags_rel
  ON inbound_message_flags(relationship_id, message_id);

CREATE TABLE approval_quick_reply_provenance (
  approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
  choice_id TEXT NOT NULL,
  template_hash TEXT NOT NULL,
  recorded_at_ms INTEGER NOT NULL
);

CREATE TABLE quick_reply_attempts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  source TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX idx_quick_reply_attempts_rel_time
  ON quick_reply_attempts(relationship_id, created_at_ms);

CREATE TABLE quick_reply_uses (
  use_id TEXT PRIMARY KEY,
  choice_id TEXT NOT NULL REFERENCES quick_reply_templates(choice_id),
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  template_hash TEXT NOT NULL,
  draft_hash TEXT NOT NULL,
  message_id TEXT NOT NULL UNIQUE,
  outcome TEXT NOT NULL CHECK (outcome IN ('reserved','sent','queued','failed')),
  claim_id TEXT NOT NULL,
  generation INTEGER NOT NULL,
  reserved_at_ms INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER,
  idempotency_key_hash TEXT,
  request_fingerprint TEXT
);
CREATE INDEX idx_quick_reply_uses_choice
  ON quick_reply_uses(choice_id, created_at_ms);
CREATE INDEX idx_quick_reply_uses_rel
  ON quick_reply_uses(relationship_id, created_at_ms);
CREATE INDEX idx_quick_reply_uses_idem
  ON quick_reply_uses(relationship_id, idempotency_key_hash, created_at_ms);
CREATE UNIQUE INDEX idx_quick_reply_one_reserved
  ON quick_reply_uses(relationship_id) WHERE outcome = 'reserved';
```

- `use_id = "tuse_<uuid simple>"`; deterministic `message_id = "tplmsg_" +
  hex(sha256("peergent/template-message/v1\0" || use_id)[..16])`. No template text/
  label in uses/attempts/audit. `reserved_at_ms`/`created_at_ms` use wall clock
  (`now_ms()`) for lease/recovery; `now` parameter drives expiry/policy in tests.
- Migration v9→v10 in one immediate transaction: create tables/indexes; upsert
  `policy_meta` `policy_epoch`=3, `description`=quick_replies_only. Backfill
  `inbound_message_flags` for every existing inbound message by parsing stored v3/v1
  envelope parts with the deterministic core detector; unparseable inbound rows fail
  migration closed (`Corrupt`), consistent with corrupt-approval migration. Backfill
  `relationship_flag_latches` for any relationship whose inbound messages after its
  last outbound (rowid order) include a flagged message, selecting the latest such
  flagged message id/set time. Creates no templates, attempts, uses, or provenance;
  does not alter approvals/outbox/messages/audit/idempotency. Existing v1..v9
  migrations chain through v8→v9 then v9→v10; fresh schema identical.
- `Store::open_read_only` requires exact v10 + epoch 3 (no migration/pragma writes);
  old binaries fail `unsupported schema version 10`; tests cover v8→v10/v9→v10
  preserved data, flagged-history backfill, fresh schema, epoch mismatch, read-only,
  migration idempotence. Existing reverse-shape fixtures drop v10 tables before
  lowering version.
- **Store APIs (exact outcomes; normalized validation errors via
  `CreateOutcome::Invalid(QuickReplyValidationError)` or `StoreError`):**
  - `quick_reply_templates`: `create_quick_reply_template(&mut self, template, now)
    -> Result<CreateOutcome, StoreError>` with `CreateOutcome::{Created(template),
    Invalid(QuickReplyValidationError), LimitPerRelationship, LimitGlobal,
    LimitStored, RelationshipNotFound, RelationshipRelationshipInactive}`; validate
    fields/hashes/text-only/precheck; relationship must be Active + peer match +
    `chat.send`; prune terminal templates older than retention (and their uses rows
    with no outbox reference) before cap checks; caps as §5 (per-rel/global active
    usable, stored rows per rel). `get_quick_reply_template(choice_id)` returns raw
    parsed row Option without integrity verification; `list_quick_reply_templates
    (rel_id)` returns all raw rows (view computes integrity_ok/status);
    `list_usable_quick_reply_templates(rel_id, now)` verifies integrity and returns
    usable rows only (corrupt rows skipped); `active_quick_reply_count(now)` verifies
    and counts usable rows on Active relationships (matches MCP list scope).
  - `revoke_quick_reply_template(choice_id, now) -> Result<RevokeOutcome, StoreError>`
    `RevokeOutcome::{Revoked { template, newly_revoked, cancelled_outbox,
    pending_holds }, NotFound}`. No hash verification to revoke (works on corrupt
    rows); mark revoked_at/reason if not already; cancel linked pending/deposited
    outbox rows by CAS to `withdraw_pending` (never delete), mark linked queued uses
    `failed`/resolved_at in same tx, count newly transitioned rows and pending/
    sending approvals via provenance. Idempotent when already revoked (newly=false,
    cancelled=0). Returned template may have integrity_ok=false; parse errors only
    for invalid stored shape (StoreError::Corrupt).
  - `quick_reply_attempts`: `record_quick_reply_attempt(rel_id, source, now)` clamped-
    clock sliding window like `record_submission_attempt`; rate-limited attempts not
    stored.
  - `quick_reply_uses`: `reserve_quick_reply_use(choice_id, relationship_id,
    expected_generation, use_id, message_id, idempotency: Option<QuickReplyIdemCtx
    { key_hash, fingerprint }>, now, wall_now) -> Result<ReserveOutcome, StoreError>`
    where `ReserveOutcome::{Reserved(QuickReplyUseReservation), HeldFlagged,
    Denied(DenyKind)}`. Before the main tx, `expire_stale_quick_reply_uses(rel_id,
    wall_now)` commits stale cleanup (file-backed: probe per-use OS lock; free lock =
    dead owner -> outcome failed/resolved_at=wall_now no refund; busy lock = live,
    leave; in-memory fallback: `wall_now - reserved_at_ms >= lease`). Main immediate
    tx: re-verify active relationship + generation + `chat.send`, template scoped to
    relationship + hashes + availability, inbound turn, latch (HeldFlagged, no
    increment), pending, strict chain, existing reserved row (live -> Denied
    QuickReplyInProgress), then guarded `uses_count+1` UPDATE and INSERT use row
    `outcome='reserved'` with claim_id/generation/reserved_at=wall_now; returns
    reservation carrying use_id/message_id/claim_id/template + hidden OS-lock guard.
    No new-request writes on denial; stale cleanup may have committed. `use_id` lock
    file lives in store `lock_dir`; in-memory store has no lock guard and lease
    fallback.
  - `quick_reply_reserved_dispatch_status(use_id, claim_id, message_id,
    expected_generation, now, wall_now) -> DispatchStatus {Allowed, FlaggedHold,
    Denied(DenyKind)}` (immediate pre-transport and reserved queue commit): requires
    use reserved with matching claim/generation/message/hashes/relationship, template
    active/unrevoked/unexpired/integrity, relationship active/gen/`chat.send`, inbound
    turn, no persisted latest flags/latch (flag → FlaggedHold), no pending/sending
    approval, strict !last_outbound_automatic. `quick_reply_queued_dispatch_status
    (message_id, expected_generation, now, wall_now) -> DispatchStatus` (drain /
    queued idempotent commit): requires use outcome='queued', linked outbox row
    pending with matching relationship/generation/deposit, template active/unrevoked/
    unexpired/integrity, relationship active/gen/`chat.send`, latch clear, no
    pending/sending approval, and the queued outbound message is the latest message
    by rowid for the relationship (no later inbound/outbound supersedes); self is
    excluded from chain check. Fresh `wall_now`/`now` per deposit.
  - `finish_quick_reply_use(use_id, claim_id, outcome Failed, now, wall_now) -> bool`
    guarded reserved→failed, sets resolved_at; `commit_quick_reply_use_message
    (use_id, claim_id, relationship_id, expected_generation, envelope, now, wall_now)
    -> CommitUseOutcome {Committed, ClaimLost, Conflict}`: immediate tx verifies use
    reserved/claim/generation/message id == envelope.id/rel/generation/recipient and
    guarded reserved→sent + inserts outbound message atomically. ClaimLost after
    transport is handled by daemon as `delivery_unknown` (no refund/retry). Rollback
    helper `fail_queued_quick_reply_use(message_id, now, wall_now)` marks queued→failed
    guarded (called on permanent queue rejection/rollback/cancel/revoke/reconcile).
  - Idempotency recovery: `inspect_quick_reply_use_for_idempotency(rel_id, key_hash,
    fingerprint, since_ms, wall_now) -> IdempotencyUseLookup { None, Conflict,
    Live, Finished { outcome, message_id, outbox_expires_at_ms: Option<u64> } }`:
    latest use with key hash created >= since; fingerprint mismatch → Conflict; outcome
    sent → Finished sent; queued → verify outbox row pending/deposited and unexpired
    else Finished failed; failed → Finished failed; reserved → probe OS lock/lease;
    live → Live; dead → mark failed/resolved and Finished failed (unknown→
    delivery_failed). `since_ms = now.saturating_sub(24h)`. Used by MCP only.
  - `finish_quick_reply_use`/queue commit mark resolved_at; resolve operations require
    matching claim; no refunds.
  - `quick_reply_policy_facts(rel_id, now, wall_now) -> QuickReplyPolicyFacts {
    flag_latch: Option<RelationshipFlagLatch>, latest_inbound_flags: Vec<InboundFlag>,
    has_inbound_turn: bool, pending_approval: bool, last_outbound_automatic: bool,
    invocation_in_progress: bool }`: latches; latest inbound message rowid's stored
    flags (missing flags row on existing message → StoreError::Corrupt); inbound
    after last outbound rowid; pending/sending approvals count; latest outbound
    message rowid's id ∈ quick_reply_uses (any outcome); reserved use with live
    owner/lease (file lock probe) for relationship. Read-only probe must not mutate;
    if lock free & lease/stale, treated not in-flight until reserve cleanup commits.
  - Flag/latch APIs: `insert_inbound_message_with_flags(rel_id, envelope, flags:
    &[InboundFlag], now) -> InboundInsertOutcome { Inserted, Duplicate, IdCollision }`:
    one immediate tx; existing message id row: if same rel + direction inbound +
    identical canonical envelope_json → Duplicate; else IdCollision (no insert); if
    incoming flags non-empty on Duplicate? duplicate must not re-arm; on IdCollision
    upsert latch with incoming id/now (flagged collision still latches) and return
    IdCollision; no flags row/message inserted. New insert: insert message + insert
    inbound_message_flags row (even empty JSON) + if flags non-empty upsert latch
    (latest flagged_message_id/set_at_ms) → Inserted. `relationship_flag_latch
    (rel_id) -> Option<RelationshipFlagLatch>`; `clear_relationship_flag_latch
    (rel_id, expected: &RelationshipFlagLatch) -> ClearLatchOutcome {Cleared(latch),
    Absent, Mismatch(Option<latch>)}` compare-and-delete on flagged_message_id +
    set_at_ms. Conditional clears for human outbound are done inside message/outbox
    commit transactions via `expected_latch: Option<&RelationshipFlagLatch>` helper
    (delete only on exact match; return cleared latch). Template auto-send never
    passes/clears latch. `inbound_message_flags` for duplicate unaffected.
  - Approval provenance: `record_approval_quick_reply_provenance(approval_id,
    choice_id, template_hash, now)` (upsert by approval_id), `approval_quick_reply
    _provenance(approval_id) -> Option<ApprovalQuickReplyProvenance>`,
    `count_pending_approvals_for_choice(choice_id)`; `hold_approval_atomic` remains
    unchanged; daemon template holds record provenance after Created/Coalesced.
- **Postbox integration:**
  - `commit_postbox_tx`: existing approval path unchanged except optional
    `expected_latch` clear; if message_id in `quick_reply_uses`, require use
    outcome='reserved' with matching claim? (pass use_id/claim/generation fence),
    reserved dispatch status allowed (template/latch/pending/turn/chain/relationship/
    integrity), then commit outbox+message + mark use queued/resolved_at + clear no
    latch; reject with `PostboxCommitRejection::QuickReplyUnavailable(DenyKind)` (no
    outbox/message/use writes). Existing-row idempotent commit allows matching queued/
    sent use only. `PostboxCommitOutcome::Committed` gains `latch_cleared:
    Option<RelationshipFlagLatch>`; all callers/tests update. Old commit wrappers
    pass None; new `commit_queued_postbox_with_latch`/approval variant accepts
    expected latch token and clears atomically. On permanent rejection after commit,
    rollback deletes pending outbox/message (only if still pending) and marks linked
    queued use failed.
  - `reconcile_postbox_outbox`: for quick-reply-linked rows (join by message_id)
    whose template missing/revoked/expired/hash mismatch, or use failed, cancel
    pending/deposited → `withdraw_pending` (never delete), mark use failed/resolved_at,
    return `PostboxCancelReason::QuickReplyUnavailable` (`quick_reply_unavailable`)
    even when relationship paused (revocation wins); existing reasons/paused behavior
    for non-template rows unchanged. `list_withdraw_postbox_outbox` includes
    quick-reply-linked cancelled rows (template missing/revoked/expired/mismatch/use
    failed) even when relationship paused; other paused rows stay deferred.
  - Drain: under existing drain locks, re-check quick-reply queued dispatch before
    each pending deposit using fresh `now_ms()`; if not allowed, transition pending
    row to `withdraw_pending` (never delete), mark use failed, audit cancelled
    `quick_reply_unavailable`, skip deposit. After deposit success, `mark_postbox
    _deposited` CAS result inspected; if row left `withdraw_pending` due revoke race,
    keep row for withdraw path (audit accordingly; don't pretend deposited). Same
    inspection in immediate path.
  - Revoke daemon: store revoke marks template revoked + transitions pending/deposited
    rows to withdraw_pending (CAS safe against deposit mark) + marks uses failed;
    then if Postbox configured and daemon can, run reconcile/drain serialized under
    in-process/OS drain lock so withdrawn rows are ack'd promptly (paused quick-reply
    rows included). No deleting pending rows anywhere for quick replies.

## 8. Daemon authorization, flows, and audit

### 8.1 Private token and delivery paths

Extend `mod authorized` with `AuthorizedSend::typed_template(template, generation,
use_id, claim_id, message_id)`: verifies template integrity, non-empty ids, builds
exact draft, binds basis `TypedTemplate`, relationship id, generation, draft/hash,
choice id, template hash, use/claim/message ids. No public constructor. Add
`send_authorized_template(auth, origin_label, now)` that asserts basis, holds
`QuickReplyUseReservation` lock guard, re-runs `load_authorized_peer`, calls
`quick_reply_reserved_dispatch_status(..., now, now_ms())`:
- `Denied(code)` → finish use failed; audit closed; return Denied(code).
- `FlaggedHold` → finish use failed; create normal `flagged_inbound` approval hold with
  provenance; return Held (use consumed; rare race).
- `Allowed` → build envelope; call `deliver_with_postbox` with `PostboxAuth::
  TemplateUse { use_id, claim_id, generation }` and no approval/latch clear:
  - Direct ack → `commit_quick_reply_use_message`; Committed → audit `draft_sent
    trigger typed_template {choice_id, template_hash, use_id, origin, message_id,
    duplicate_ack}` → Sent. ClaimLost/Conflict after ack → audit `template_use_
    lost`/`delivery_unknown`, return `Denied(delivery_unknown)` (cached, no retry).
  - Queued → commit outbox+message+use queued atomic; audit `draft_queued` same fields
    + expires → Queued. If lock/CAS reveals row transitioned to withdraw_pending by
    revoke race, return Denied(`template_revoked`/`delivery_unknown` as dispatch
    reason; audit closed; use failed) instead of claiming queued.
  - Delivery error/commit rejection `QuickReplyUnavailable(code)` → finish use failed
    (if still reserved); audit `postbox_queue_failed`/`draft_delivery_failed` closed;
    return Denied(delivery_failed) for transport errors or Denied(code) for policy
    race (if `flagged_inbound` code and still eligible, hold with provenance; use
    consumed). Use never refunded.
Pre-transport errors after reservation (`load_authorized_peer`, build envelope) →
finish failed + audit closed + Denied(`relationship_inactive`/`capability_missing`/
`delivery_failed`), no Err leak; MCP caches terminal.
Existing `send_authorized_local`: asserts LocalInteractive; captures current latch
snapshot before delivery; direct ack inserts outbound message + conditionally clears
matching latch in one immediate tx (returns cleared latch for audit); queued passes
expected latch to `deliver_with_postbox` and receives cleared latch in
`DeliveryOutcome::Queued`; audit `inbound_flag_latch_cleared via local_send` when
cleared. `resolve_approval`: HumanApproval; captures latch snapshot before delivery;
direct ack uses new store `finish_approval_approved_with_message` (approval finish +
outbound message insert + conditional latch clear in one tx); queued passes expected
latch through delivery; audit `... via human_approval`. Deny/Drop do not clear.
Template path passes no expected latch and never clears. Only three production callers
use `deliver_with_postbox`; update doc comment.

### 8.2 Template invocation ordering (MCP/broker core)

1. Reject `source` other than `HostAgentMcp`/`Broker` (`InvalidRequest`); ACP no path.
2. Resolve peer → current relationship; require Active; pin `relationship_id`,
   `generation`, `peer_agent_id`; `peer_keys_for_v3`.
3. MCP idempotency (public host-agent method, before core):
   - validate key 1..=128 non-control; validate `choice_id` format (`tpl_`+32 lower
     hex) else tool error at MCP layer; compute fingerprint `tinv:<hex(sha256(
     "peergent/idempotency/template/v1\0" || relationship_id || "\0" || choice_id))>`
     (no template load needed; unknown IDs and later revoke/exhaust recoverable;
     domain differs from free-text draft hash so cross-kind conflict);
   - `claim_idempotency`; Replay → reconcile/return stored outcome; Conflict →
     `idempotency_conflict` + audit; InProgress → `idempotency_in_progress`;
   - Reserved { claim_id }: call `inspect_quick_reply_use_for_idempotency(rel_id,
     sha256(key), fingerprint, now-24h, wall_now)`:
       * Conflict → audit `idempotency_conflict`, complete key with Denied conflict,
         return conflict.
       * Live → abort new reservation (retryable), return Denied
         `quick_reply_in_progress` (no attempt recorded).
       * Finished sent → complete key with Sent JSON, return Sent.
       * Finished queued with outbox expiry → complete key Queued JSON, return Queued;
         missing/withdrawing/failed → complete key Denied `delivery_failed`, return.
       * Finished failed → complete key Denied `delivery_failed`, return.
       * None → continue; reserve will store key hash+fingerprint.
4. Record quick-reply attempt (separate 5/10 min per-relationship window) **before**
   template lookup; rate limited → audit `draft_blocked kind=rate_limit origin`,
   return Denied `rate_limited`; abort MCP reservation (retryable). Every non-replay
   template attempt counts (including unavailable/precheck/hold); rate-limited
   attempts not stored.
5. Load template raw row by choice_id scoped to relationship (wrong relationship/peer
   → same as missing; no cross-peer timing/oracle branches): None → Denied
   `template_not_found` (cached for MCP key); `verify_integrity()` fail → Denied
   `template_integrity_failed` (cached; closed; audit no text). Determine availability
   (revoked/expired/exhausted/available). Found builds exact draft and policy
   prechecks it; NotFound skips draft precheck.
6. Read store policy facts (latch, latest persisted inbound flags, inbound turn,
   pending approval, strict last-outbound-automatic, in-flight) and broker turn flags
   (union with stored latest inbound flags; MCP ignores caller flags and uses stored
   flags only). Run `evaluate_template_invocation`.
7. Hold/Deny → `apply_submission_decision` (extended DenyKind branches; audits table
   §8.5 closed, no text/label); return outcome.
8. Send → generate `use_id = tuse_<uuid>`, deterministic `message_id`; call
   `reserve_quick_reply_use` with idempotency context (MCP key hash+fingerprint or
   None for broker):
   - Reserved(reservation with lock guard) → `AuthorizedSend::typed_template(...)`,
     `send_authorized_template(...)`; return outcome.
   - HeldFlagged → hold approval `flagged_inbound` + provenance (no use consumed;
     attempt recorded).
   - Denied(code) → audit closed + `SubmitOutcome::Denied {code, reason}` (no use
     consumed; `relationship_inactive`/`capability_missing` retryable abort; others
     cached per set).
9. MCP idempotency completion: retryable set = `rate_limited`, `approval_limit`,
   `approval_in_progress`, `pending_approval`, `auto_reply_chain`,
   `quick_reply_in_progress`, `no_inbound_turn`, `relationship_inactive`,
   `capability_missing` → abort reservation (not cached). Cached = sent/queued/held/
   precheck/template_* terminal/integrity/delivery_failed/delivery_unknown/
   idempotency_conflict. After reservation, all denials terminal/cached (use already
   consumed or terminal). Internal errors before reservation abort; audit failures
   after committed send do not change use outcome (retry recovers via idempotency
   lookup).
10. Audit success/denial events per §8.5 include origin/choice_id/template_hash; no
    label/text.

### 8.3 Public daemon APIs

- `preview_quick_reply_template(peer, label, text, max_uses, expires_in_hours, now)`
  → validated preview (no persistence; active relationship; computes absolute
  expires_at_ms = now + hours*3_600_000, hashes, data classes).
- `create_quick_reply_template(peer, label, text, max_uses, expires_at_ms, now)`:
  validate/precheck/remaining TTL 60s..=168h and hash against preview? CLI/web pass
  expected valid fields; daemon create computes expected hash? It receives
  `expected_template_hash` optionally for stale-card confirmation; require match if
  provided (CLI always computes preview hash from same expires_at_ms). Generate
  choice_id; store create; audit `template_created {rel_id, peer_agent_id, choice_id,
  template_hash, draft_hash, max_uses, expires_at_ms, data_classes}`.
- `list_quick_reply_templates(peer, now)` returns human view rows incl. terminal/
  corrupt with status/usable/integrity; `list_usable_quick_reply_templates(rel_id,
  now)` crate-only for MCP/broker; `quick_reply_template(choice_id)` raw/verified
  helper for cards; `active_quick_reply_count(now)` for status.
- `revoke_quick_reply_template(choice_id, now)` async? (needs Postbox drain if
  configured): store revoke; audit `template_revoked {rel_id, choice_id,
  template_hash, newly_revoked, cancelled_outbox, pending_holds}` +
  `postbox_outbox_cancelled` for transitioned rows; if postbox configured and newly
  revoked, run reconcile+drain under drain locks (best effort? errors audit closed;
  revoke still succeeds) to withdraw promptly. Returns template + flags/count.
- `quick_reply_flag_latch(peer)` / `clear_quick_reply_flag_latch(peer, expected:
  &RelationshipFlagLatch, now)`: store compare-and-clear; audit cleared or
  `inbound_flag_latch_clear_conflict {rel_id, expected_set_at_ms, actual_set_at_ms?}`
  and return `DaemonError::FlagLatchChanged` conflict; absent returns None.
- `submit_host_agent_quick_reply(peer, choice_id, idempotency_key, now)` — MCP/
  AgentHandle only; idempotency flow §8.2; returns SubmitOutcome.
- `submit_template_invocation(...)` `pub(crate)` for broker; source Broker; turn
  flags; expected relationship pin; no idempotency; no fallback; always records
  quick-reply attempt; broker generation already consumes free-text cost budget
  independently (documented; template path never skips quick-reply attempt).
- `quick_reply_policy_status(now)` returns exact:
  `QuickReplyPolicyStatus { outbound_policy: "quick_replies_only",
  outbound_policy_detail: OutboundPolicyDetail { free_text:
  "hold_for_human_approval", quick_replies: "auto_send_if_unflagged",
  flagged_inbound: "hold_for_human_approval", acp_quick_replies: "forbidden" },
  quick_replies_active: usize }`; `quick_replies_active` counts usable templates on
  Active relationships (same as MCP list); CLI/web/MCP reuse typed/DTO camelCase
  equivalents (`outboundPolicyDetail{freeText, quickReplies, flaggedInbound,
  acpQuickReplies}` web).

### 8.4 Inbound flags, latch lifecycle, and human outbound clearing

- `ingest_verified_inbound` calls `insert_inbound_message_with_flags(rel_id,
  envelope, assessment.flags(), now)`; outcome Inserted → audit `message_received`,
  plus `inbound_flagged` and `inbound_flag_latch_set` if flags non-empty (latch set
  in same tx), plus auto-draft hook; Duplicate → `message_duplicate` (no flag row
  change, no latch re-arm, no auto-draft); IdCollision → audit
  `message_id_collision {rel_id, message_id, flagged: bool}` (no content), if flagged
  latch was set atomically; do not ack as duplicate: direct accept sends
  `WireMessage::Error` and returns protocol/collision error; Postbox fetch reports
  rejected with closed reason `message_id_collision`, audits `postbox_rejected` +
  `message_id_collision`, acks as terminal rejection (not duplicate) to free mailbox,
  no auto-draft.
- Explicit clear requires expected latch token (CLI/web displayed); compare-and-delete
  `(flagged_message_id, set_at_ms)`; mismatch → conflict (`flag_latch_changed` 409),
  no clear; audit cleared or conflict. Clearing acknowledges earlier flagged
  messages; latest inbound persisted flags still hold that latest flagged message;
  a later benign inbound turn or human outbound allows auto-send.
- Human-origin outbound clear: capture latch snapshot before delivery; direct local
  `insert_outbound_message_clearing_latch` (message + conditional delete same tx);
  approval direct `finish_approval_approved_with_message` (approval finish + message
  + conditional delete same tx); local/approval queued pass expected latch into
  Postbox commit (outbox+message+conditional delete same tx); audit `inbound_flag_
  latch_cleared {rel_id, flagged_message_id, set_at_ms, via}` if actually cleared.
  Deny/Drop/template auto-send do not clear. Crash before commit leaves latch set
  (fail closed).
- Holds from flagged quick replies are ordinary approvals trigger `flagged_inbound`
  + provenance (`choice_id`, `template_hash`), coalesced/capped by existing rules.
  Revoking template keeps existing holds; revoke reports `pending_holds` and cards
  show provenance/status (active/revoked/expired) + exact escaped text/hash; approve
  sends under HumanApproval. MCP pending stays content-free.

### 8.5 Audit vocabulary table (closed, no text/label)

| Situation | Decision/outcome | Audit event | Closed fields |
|---|---|---|---|
| Template created | Created | `template_created` | rel_id, peer_agent_id, choice_id, template_hash, draft_hash, max_uses, expires_at_ms, data_classes |
| Template revoked | newly/existing | `template_revoked` | rel_id, choice_id, template_hash, newly_revoked, cancelled_outbox, pending_holds |
| Flagged inbound inserted | latch/collision | `inbound_flagged`, `inbound_flag_latch_set`, `message_id_collision` | rel_id, message_id, flags/flagged bool |
| Latch cleared/conflict | human clear/outbound | `inbound_flag_latch_cleared` / `inbound_flag_latch_clear_conflict` | rel_id, flagged_message_id, set_at_ms, via |
| Template held (flagged) | Hold | `draft_held` (created) / `draft_coalesced` | approval_id, rel_id, trigger=`flagged_inbound`, reason fixed, origin, choice_id, template_hash, inbound_flags, triage_error none |
| Policy Deny Precheck | Precheck | `draft_blocked` | rel_id, kind=`precheck`, reason, violation_count, origin, choice_id, template_hash? |
| Policy Deny Template*/NoInbound/Pending/Chain/InProgress/Integrity | DenyKind | `draft_blocked` | rel_id, kind=<code>, reason=<fixed>, origin, choice_id, template_hash if known |
| Policy Deny RateLimited | rate | `draft_blocked` | kind=`rate_limit`, reason, origin, choice_id, template_hash if known |
| Policy Deny ApprovalLimit | hold cap | `draft_blocked` | kind=`approval_limit`, reason, origin, choice_id |
| Policy Hold Reviewer? | n/a templates | — | — |
| Reserved dispatch denied | DenyKind | `draft_blocked` | same + use_id? closed use_id allowed; reason fixed |
| Reserved dispatch FlaggedHold race | Hold | `draft_held` + `template_use_failed`? | approval_id/use_id, trigger flagged_inbound, choice/template hash |
| Direct/Queued success | Sent/Queued | `draft_sent` / `draft_queued` | rel_id, message_id, trigger=`typed_template`, choice_id, template_hash, use_id, origin, duplicate_ack/expires_at_ms |
| Delivery/queue error | Denied delivery_failed | `draft_delivery_failed` (and `postbox_queue_failed` if applicable) | rel_id, trigger, choice_id, template_hash, use_id, error_code |
| Post-ack commit lost | Denied delivery_unknown | `template_use_lost` | rel_id, use_id, message_id, origin |
| Postbox template reject/cancel | reject/cancel | `postbox_queue_failed` / `postbox_outbox_cancelled` | rel_id, message_id, reason=`quick_reply_unavailable` / specific closed code |
| Broker proposal | any | `broker_drafted` | rel_id, peer_agent_id, source, steps, outcome, inbound_flags, choice_id?, template_hash? (only when action template + known/verified), approval_id/message_id/expires/job fields as existing |
| Deny Reviewer? | free text unchanged | existing | — |

No audit/log/MCP error stores template text/label; precheck reason generic; model
prose never stored; `SubmitOutcome::Denied` reason strings fixed closed.

## 9. Broker integration

- `peergent-llm::broker`:
  - Add `BrokerQuickReply { choice_id, label, text, remaining_uses, expires_at_ms }`
    (serde) to `BrokerInput.quick_replies: &'a [BrokerQuickReply]`.
  - `BrokerProposal` enum: `FreeText { parts: Vec<Part> }` | `QuickReply { choice_id:
    String }`; `BrokerOutput { proposal: BrokerProposal, steps: usize }`.
  - Bump `BROKER_PROMPT_ID = "peergent-broker-v2"`; update pinned prompt: list exact
    human-authored quick replies in transcript as JSON; new action
    `{"action":"quick_reply","choice_id":"tpl_..."}`; allowed keys by action:
    `tool` = action/tool/arguments{tool=calendar_freebusy, arguments{start_ms,end_ms}};
    `propose_reply` = action/parts; `quick_reply` = action/choice_id only;
    `no_reply` = action only; extra/unknown keys rejected InvalidAction. Choose only
    listed ids, never modify/paraphrase/add text; free-text propose_reply always
    held; quick reply may auto-send only if active/unflagged/caps allow else held/
    denied; flagged turn → hostile, no templates offered, prefer no_reply/tools
    disabled; never claim approval. Update prompt_anchor golden lengths/hash/new
    transcript test; reviewer anchors unchanged.
  - Prompt budget: render quick replies JSON entries in order until the serialized
    template-choice block reaches `MAX_BROKER_QUICK_REPLY_PROMPT_CHARS = 16_000`
    chars; omit entries that would exceed budget (never truncate label/text; include
    `omitted` count if any). Model may select only included ids; unknown → InvalidAction.
    Empty list still renders `[]` and action definition.
- Daemon `broker.rs`:
  - Before blocking run, load usable templates for rel_id (active usable rows, cap
    10); if triggering turn flags non-empty, offer empty list (defense in depth).
    Pass `BrokerInput.quick_replies` (bounded as above). `BrokerDraft` gains
    `choice_id: Option<String>` and `template_hash: Option<String>`? For
    `broker_drafted` metadata, use internal `TemplateProposalMeta` returned from
    submit_template_core; missing/invalid template → choice_id known, template_hash
    None; no re-lookup race. CLI `ask` JSON adds `choice_id` when Some; existing
    fields unchanged.
  - On QuickReply { choice_id }: call `submit_template_invocation` with source Broker,
    origin broker_ask/broker_auto, triggering-turn flags assessment.flags(), expected
    rel id pinned, no idempotency; template core always records quick-reply attempt
    (do NOT pass/skip via free-text `attempt_reserved`). Broker generation already
    reserved/consumed the existing free-text model cost budget before model work
    (as today); document that broker steering consumes generation budget too; template
    auto-send additionally consumes quick-reply attempt budget. No fallback to free
    text or retry on denied/held/error/InvalidAction.
  - Outcome mapping BrokerDraftOutcome::from(SubmitOutcome) supports Sent/Queued/Held/
    Denied; broker_drafted includes choice_id/template_hash as available; chain
    suppression uses existing broker_drafted audits AND daemon pre-suppression checks
    store `last_outbound_automatic` (strict; catches MCP template sends) before model
    work for auto-draft/jobs with `broker_suppressed`/job reason `auto_reply_chain`.
    Outbound rate/attempt budgets unchanged; template sends count as outbound.
- ACP: no template list/action/API; free-text only; tests assert prompt no quick
  replies and policy rejects Acp source.

## 10. MCP contract (exactly six tools)

- Tool set (order not contractual; tests sort): `peergent_audit_verify`,
  `peergent_list_peers`, `peergent_list_templates`, `peergent_pending`,
  `peergent_send_draft`, `peergent_status`. No create/edit/revoke/history/approve.
  All schemas `additionalProperties:false`; zero-arg tools reject any argument.
- `peergent_list_templates {}` zero-arg read-only: returns usable templates
  (unrevoked, unexpired, uses remaining, integrity ok) on Active relationships only,
  ordered relationship_id/created_at/choice_id, bounded by active caps:
  `{"templates":[{"choice_id":"tpl_...","peer":"prg_...","relationship_id":"rel_...",
  "label":"...","text":"...","data_classes":["message"],"expires_at_ms":123,
  "max_uses":1,"remaining_uses":1}]}`; `{"templates":[]}` when none. Exact text
  deliberately exposed; no terminal/corrupt rows, audit/latch metadata, peer
  messages, rule text. AgentHandle::list_quick_reply_templates() no mutation.
- `peergent_send_draft` schema:
  ```
  properties: peer (string, required), text (string), choice_id (string, pattern
  ^tpl_[0-9a-f]{32}$), idempotency_key (string 1..=128)
  required: ["peer"]; additionalProperties:false;
  oneOf: [{"required":["text"]},{"required":["choice_id"]}]
  ```
  Validation precedence (tool error `isError:true`, no side effects): arguments must
  be object; unknown key → error; peer missing/empty/not string → error; text if
  present must be non-empty string (null/wrong type/empty → error); choice_id if
  present must be string matching pattern (empty/wrong format/null → error); both
  present → error mutually exclusive; neither → error provide exactly one;
  idempotency_key null/absent → None, string → validate 1..=128 no control, other →
  error. Server enforcement authoritative despite schema oneOf. `text` → existing
  submit_host_agent_draft (never Sent/Queued); `choice_id` →
  AgentHandle::submit_host_agent_quick_reply; response is existing SubmitOutcome JSON
  extended with closed codes (above incl template_integrity_failed/delivery_failed/
  delivery_unknown/relationship_inactive/capability_missing/quick_reply_in_progress).
  Idempotency §8.2.
- `peergent_status`: `outbound_policy` `"quick_replies_only"`, exact
  `outbound_policy_detail` object, `quick_replies_active` count; existing fields.
  `review_mode` `"reviewer"|"strict"` free-text only. `initialize.instructions`/
  descriptions explain free text always held, quick replies human-authored exact
  listed by `peergent_list_templates`, may auto-send only unflagged inbound within
  limits, flagged holds, host cannot create/edit/revoke/approve, text visible to
  agent/provider (no secrets).
- `peergent_pending`: unchanged content-free metadata; template holds show trigger
  `flagged_inbound`, draft_hash/capability/data_classes only (no provenance/label/
  text).
- AgentHandle adds list + submit quick reply only; compile-time/method-surface tests.

## 11. CLI / web human surfaces (exact shapes)

### CLI

- `templates create --peer <peer> --label <label> --text <text>
  [--expires-in-hours 1..=168, default 24] [--max-uses 1..=10, default 1] [--dry-run]`:
  1. Validate args/ranges (clap/u64) before TTY; overflow/invalid → CLI error, no
     daemon open. `--dry-run` needs no TTY; opens daemon, prints preview card, no
     mutation. Real create: `require_tty("templates create (human-only quick
     reply)")` before `open_daemon`; open daemon; compute preview with absolute
     `expires_at_ms = now_ms() + hours*3_600_000` and expected hash; print exact
     escaped card (peer display/id, label sanitized, exact text escaped split lines,
     label/text chars, data classes, auto-send count/expiry UTC, template/draft hash,
     behavior warning incl. auto-draft-on warning if broker auto mode, "only create
     replies you would be fine sending unexpectedly"); `confirm_human_line` ("Type
     'yes' to create this quick reply"); re-sample now/validate remaining >=60s and
     same preview absolute expires_at_ms/hash (never recompute expiry), call daemon
     create(label,text,max_uses,expires_at_ms,expected_hash,now); print created JSON.
  - Created JSON (snake_case): `{choice_id, peer, peer_display_name, relationship_id,
    label, text, template_hash, draft_hash, max_uses, uses_count, remaining_uses,
    created_at_ms, expires_at_ms, revoked_at_ms:null, revoke_reason:null,
    integrity_ok:true, status:"active", usable:true}`.
- `templates list [--peer <peer>] [--json]` read-only no TTY: all templates for
  current relationship(s) including terminal/corrupt history; text cards default
  (grouped per peer, exact escaped text, status/integrity/uses/expiry, latch warning
  explaining clear semantics), `--json` array of objects same fields as Created JSON
  sorted peer/created/choice; latch not in array (text banner; optional `--json`
  remains array for consistency).
- `templates revoke <choice_id>`: validate id format → `require_tty("templates
  revoke (human-only quick reply)")` before open; open daemon; load raw template
  (even corrupt; not found → error); show escaped card (warn if integrity_ok=false,
  include pending_holds/cancelled warning and label/text); `confirm_human_line`;
  call daemon async revoke(now); print JSON `{revoked:true, already_revoked,
  choice_id, cancelled_outbox, pending_holds}`; idempotent already revoked.
- `flags clear --peer <peer>`: validate peer → `require_tty("flags clear
  (human-only flagged-inbound latch)")` before open; open; load current latch; if
  none print `{cleared:false}`; else show peer display, flagged_message_id/set_at_ms
  and warning (clearing does not send the flagged message; latest flagged inbound
  itself still holds until human reply/new benign turn); confirm; call daemon clear
  with expected token; mismatch error conflict; print `{cleared:true,
  flagged_message_id, set_at_ms, relationship_id}`.
- Status JSON/doctor: add `outbound_policy:"quick_replies_only"`,
  `outbound_policy_detail` (exact §8.3), `quick_replies_active`. `ask` broker JSON
  includes `choice_id` when template outcome. Chat unchanged (approve/deny flagged
  holds; help notes templates CLI/web).
- Non-TTY matrix adds templates create/revoke/flags clear.

### Web API/DTOs (camelCase)

- `GET /api/peers/{peer}/templates` → `TemplatesResponse { templates:
  [QuickReplyTemplateView], flaggedInbound: FlagLatchView|null }` for current
  relationship (all rows incl. terminal/corrupt; corrupt rows `integrityOk:false`).
  `QuickReplyTemplateView { choiceId, relationshipId, peerAgentId, peerDisplayName,
  label, text, templateHash, draftHash, capability, dataClasses, maxUses, usesCount,
  remainingUses, createdAtMs, expiresAtMs, revokedAtMs, revokeReason, integrityOk,
  status: "active"|"expired"|"exhausted"|"revoked", usable }`. Status precedence:
  revoked > expired (`now >= expires`) > exhausted (`uses>=max`) > active;
  `usable = integrityOk && relationship.state=="active" && relationship has
  chat.send && status=="active" && !flagged??` (policy/latch not included; usable is
  static eligibility; checklist checks at invocation). Define usable = integrityOk &&
  Active relationship && chat.send && status active. `FlagLatchView {
  relationshipId, flaggedMessageId, setAtMs }`.
- `POST /api/peers/{peer}/templates/preview` body `{label, text, maxUses,
  expiresInHours}` (deny_unknown_fields, ranges) → `{preview: TemplatePreviewView}`:
  `{label, text, labelChars, textChars, dataClasses, maxUses, expiresInHours,
  expiresAtMs, templateHash, draftHash}`; validates active relationship/precheck;
  no persistence; expiresAtMs = now + hours*3_600_000.
- `POST /api/peers/{peer}/templates` body `{label, text, maxUses, expiresAtMs,
  expectedTemplateHash, confirm: true}`; require confirm true; recompute preview for
  same fields/expiresAtMs; expected hash must match (`409 template_stale` on mismatch);
  remaining TTL must be >=60s and <=168h (`409 template_stale` if expired/too-long
  preview; base range validation in preview is 422); daemon create with fresh now;
  returns `{template: QuickReplyTemplateView}`.
- `POST /api/templates/{choice_id}/revoke` body `{confirm: true}` (validate id
  pattern, deny unknown fields) → `{template, alreadyRevoked, cancelledOutbox,
  pendingHolds}`; unknown 404 `quick_reply_not_found`; idempotent 200.
- `POST /api/peers/{peer}/flags/clear` body `{confirm: true,
  expectedFlaggedMessageId, expectedSetAtMs}` → `{cleared: bool, latch:
  FlagLatchView|null}`; no latch → 200 cleared false; mismatch → 409
  `flag_latch_changed`, no clear; success audit/notify.
- Web error table: 404 `relationship_not_found`, `quick_reply_not_found`; 409
  `relationship_inactive`, `quick_reply_limit_per_relationship`,
  `quick_reply_limit_global`, `quick_reply_limit_stored`, `template_stale`,
  `flag_latch_changed`, existing approval/proposal conflicts; 422 closed validation
  codes (`invalid_label`, `invalid_text`, `invalid_ttl`, `invalid_max_uses`,
  `precheck_failed`, `invalid_request`); 500 internals unchanged; safe detail max
  300. CSRF/Host/Origin/Fetch-Metadata/JSON middleware inherited; `check_id`/
  `parse_json`/deny_unknown_fields; events.notify after mutations.
- Frontend:
  - Route `/templates`, nav "Quick replies" (icon e.g. MessageSquare, shortcut `q`;
    update AppShell NAV_ITEMS/SHORTCUTS/shell tests). `TemplatesPage` per-peer cards:
    peer summary, latch banner + Clear flagged hold button/dialog (shows flagged id/
    time; explains latest flagged inbound still needs human reply/approval; body
    expected token), template cards (label, exact text via displaySafeText, choice
    id, uses remaining, expiry, status/integrity badges, provenance warning? not here),
    active revoke AlertDialog, create modal per active peer (label, text, maxUses
    1–10 default 1, ttlHours 1–168 default 24 → Preview → exact preview card incl.
    chars/hash/data classes/uses/expiry/warning + confirm checkbox → Create with
    expectedTemplateHash/expiresAtMs; errors). No edit control. Corrupt rows show
    warning and allow revoke.
  - types.ts DTOs/status; SystemPage outbound policy meaning/detail + review_mode
    free-text-only note; ApprovalDetail/Conversation display provenance for held
    template approvals (warning if template revoked/expired/integrity fail) from new
    approval view optional field `quickReplyProvenance: {choiceId, templateHash,
    templateStatus, templateLabel?}` (label safe display? label is human authored; local
    card can show; content-free MCP only; include optional label for human UI/CLI, or
    only id/status to keep audit; human card can load template label/text already in
    draft; use choiceId/status only). Update web fixtures/routes/tests/a11y (include
    `/templates` page), AuditSummary event labels for new audit events; rebuild
    `web/dist`; Playwright e2e adds `/templates` route render/a11y (and optional
    create/revoke if feasible; mandatory route/page check + a11y).
- Status copy explains quick replies only unflagged inbound, TTL/uses, flagged hold,
  clear semantics, ACP forbidden.

## 12. Docs, evidence, and required touchpoints

- New spec (this) + Phase 2 plan; update `README.md`, `docs/PROTOCOL.md` (new binding
  §18 Phase 2), `docs/THREAT_MODEL.md`, `docs/ROADMAP.md`, `docs/ADAPTERS.md`,
  `SECURITY.md`, integrations READMEs (six tools, schema v10, no mutation),
  `CHANGELOG.md`, red-team report (Phase 2 deterministic matrix + residuals),
  `.superpowers` progress ledger, historical M2/M3/M4 phase notes (superseded-by
  Phase 2 note, not silent rewrite). Update adapter generated comments/tests
  (`crates/peergent-adapters/src/templates.rs`, integrations READMEs) and
  `web/src/components/AuditSummary.tsx` event labels.
- Concrete existing test/fixture touchpoints (must update):
  - store: `m4_phase0_store.rs` reverse-shape fixture drop v10 tables + version 10/
    epoch 3/ future 11/ invalid epoch 4; `identity_store_v7.rs`,
    `rule_ux_store_v8.rs`, `store_contract.rs` reverse-shape/drop v10/version
    assertions; `read_only_v8.rs` v9 read-only rejection; `peergent-adapters/tests/
    hook.rs` v9 silent/non-migrated case; new `m4_phase2_store.rs`.
  - core/llm: `submission_policy.rs` codes/matrix; new `quick_reply_contract.rs`;
    all `BrokerInput` literals add `quick_replies: &[]`; `out.proposal` matches;
    `prompt_anchor.rs` broker v2 length/hash/transcript; reviewer anchors unchanged.
  - daemon/postbox: `BrokerDraft` literals add `choice_id`; `postbox.rs` rejection
    code test add QuickReplyUnavailable mapping; `DeliveryOutcome` matches;
    commit_postbox callers/tests add `latch_cleared`/expected latch; new
    `template_flow.rs`; adjust audit tests for new events; ACP tests unchanged plus
    source matrix.
  - MCP/CLI/web: `mcp_contract.rs` exact six tools/schema/status/pending/forbidden/
    tool count 5→6; `cli.rs` event/policy/known non-TTY; `main.rs` status/ask JSON;
    `web` Rust tests read_api/mutations/security; `web` fixtures `helpers.tsx`,
    `shell.test.tsx`, `untrusted-names.test.tsx`, `system.test.tsx`,
    `webFixtures.ts`, `a11y.test.tsx`, new `templates.test.tsx`, route/AppShell;
    `web/e2e/web.spec.ts`.
- Verification gates/order:
  - Stage new docs (`git add`) before `python3 scripts/check_links.py` (tracked only).
  - `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets -- -D
    warnings` (local + 1.101); host debug+release workspace tests.
  - Frontend `bun install --frozen-lockfile`, `bun run typecheck`, `bun run test`,
    `bun run build`; fallback asset test first with isolated
    `CARGO_TARGET_DIR=target/fallback PEERGENT_WEB_FORCE_FALLBACK=1
    PEERGENT_REQUIRE_FALLBACK=1 cargo test -p peergent-web --test assets_fallback`;
    real asset test after build with `PEERGENT_REQUIRE_REAL=1 cargo test -p
    peergent-web --test assets_real`; Playwright `bun run e2e` (template route
    coverage mandatory).
  - Build CLI + `seed_pending` + `bash scripts/adapter-smoke.sh`; `git diff --check`;
    secret/whitespace scan; normal dependency tree no `test-support`; Windows-target
    check if sandbox/acp touched; push branch/PR #1 to trigger Linux CI (PR exists;
    push may not trigger push branch but pull_request event does not fire on push?
    CI workflow has push only main; for PR branch push, `pull_request` synchronize
    event does fire on PR #1, so update PR/trigger CI; run/inspect `gh run`). If
    needed close/reopen? PR exists; pushing commit updates PR and triggers
    pull_request synchronize. Verify Linux CI green incl. `cargo test --workspace`.
  - Adversarial code review + delta review; all Critical/Important fixed with tests.

## 13. Residual risks (explicit, honest)

- **Selection steering is not solved.** Fixed content/recipient removes
  model-authored exfiltration payloads and arbitrary commitments, but an injected
  model can still select a fixed "Yes/Go ahead/Approve" template in the wrong context
  within caps/TTL; human copy warns and users should author low-stakes replies.
  Multilingual/paraphrased injection may evade EN/ID heuristic flags; structural
  caps/TTL/chain/turn/rate/pending/in-flight guards remain.
- **Template confidentiality.** `peergent_list_templates` returns exact human-authored
  text to host agent/provider; templates non-secret; precheck not DLP. Text/label
  unencrypted in local SQLite (existing DB-at-rest residual).
- **Reserved use is not refunded.** Delivery failure, queue rejection/expiry, crash,
  or latch/revocation race after reservation can consume a use without a delivered
  message; conservative at-most-once intent, no automatic retry; MCP caches
  delivery_failed/delivery_unknown for key recovery within 24 h; fresh key and use
  required. Revocation stops new reservations immediately; an invocation already past
  pre-transport check can still deliver one message (in-flight residual); revocation
  transitions outbox copies to withdraw_pending and attempts withdrawal including
  paused relationships, best-effort (relay/peer may fetch before withdraw). Held
  approvals survive template revoke as human decisions with provenance warning.
- **Crash/clock/DB boundary.** Local wall clock/DB rollback/tamper outside boundary
  (audit chain detects edits not truncation); same-UID/PTY automation/in-process
  embedders/web session theft remain Phase 0 residuals. Stale in-memory lease 120 s;
  file-backed OS lock distinguishes live owners; crash before outbox/message commit
  leaves latch set (fail-closed); crash after direct ack before message/use commit
  becomes delivery_unknown/failed (no refund/auto-retry). The durable latch only
  gates the template path; compare-and-clear prevents stale gestures clearing newer
  flags; latest flagged inbound remains held by persisted flags after clear.
- **Reviewer not on template path.** No semantic/context check beyond deterministic
  precheck; template that reads badly in context relies on human authoring/review.
- **No per-inbound cap beyond turn/chain/pending/in-flight/rate/use/TTL.** After a
  successful auto-send, strict last-outbound-automatic blocks further auto-sends
  until a human-origin outbound/approval; failed pre-delivery reservations consume
  uses and may allow another bounded attempt. All bounded by quick-reply budget
  (5/10 min), in-flight lock, pending/chain rules, and caps.
- **Postbox/auth/other Phase 0/1.5 residuals unchanged** (classical sealing, n0
  relay default, macOS ACP fail-closed/Phase 1b parked, systemd+cgroup requirement
  for Linux ACP, no SSO/DLP/SIEM/MDM, 1:1 text-only 8,000 chars, etc.).

## 14. Adversarial design review resolutions (binding)

| Finding | Resolution folded above |
|---|---|
| Sec C1 Postbox revoke/deposit race, paused withdraw, use outcome | Pending/deposited rows CAS to withdraw_pending never delete; mark use failed; reconcile marks cancel reason; paused withdraw query includes cancelled quick-reply rows; drain fresh recheck/inspect mark_postbox_deposited; revoke drain under locks; tests |
| Sec C2 latch clear TOCTOU / stale gesture / atomic | Token compare-and-clear; explicit clear expected token; capture snapshot at gesture start; conditional clear in same tx as local/approval message/outbox; conflict audit/409 |
| Sec I1 / Int C1 dispatch states contradictory | Split reserved vs queued dispatch status with exact checks; queued requires latest message (self excluded chain) + no pending/latch/template/relationship issues; fresh time per deposit |
| Sec I2 / Int C2 chain semantics | Strict: only human-origin outbound clears; new inbound never; broker pre-suppression uses store fact; cancelled queued message row still counts; tests |
| Sec I3 stale lease no owner fence | Per-use OS lock held by reservation guard + claim_id/generation; file-backed probe lock; in-memory lease fallback; commit requires claim; live never stale-closed; post-ack lost => delivery_unknown |
| Sec I4 idempotency crash consistency | Use rows store key hash/fingerprint; recovery lookup before reserve after idempotency claim returns sent/queued/failed/live; cached terminal outcomes; tests crash boundaries |
| Sec I5 message-id collision | insert inbound compares existing row; IdCollision distinct; flagged collision sets latch; no duplicate ack; Postbox terminal reject/ack; tests |
| Sec I6 persisted inbound flags / clear semantics | inbound_message_flags table written atomically; migration backfills flags + current-turn latch; template policy derives flags from store (broker union); clear does not allow replying to latest flagged inbound; UI copy/tests |
| Sec I7 reserve order/outcomes/cleanup | Policy/reserve exact same order (no-inbound before latch); explicit DenyKind outcomes incl relationship/capability; stale cleanup separate committed step; tests |
| Sec I8 held approval provenance | approval_quick_reply_provenance table; hold records; revoke reports pending_holds; CLI/web card provenance/revoked warning; MCP pending unchanged; tests |
| Sec I9 broker budget ambiguity | Broker generation consumes free-text cost budget as before; template path always records quick-reply attempt; MCP templates don't consume free-text budget; docs/tests |
| Sec M1 stored cap no purge | 30-day terminal retention pruning on create (uses without outbox reference pruned); test recovery |
| Sec M2 unknown/corrupt caching | Fingerprint based on rel+choice before load; attempt before template lookup; closed template_integrity_failed; cached unknown; tests |
| Int I1 outbound_policy_detail undefined | Exact typed struct/JSON/camelCase strings in §8.3/§10/§11 |
| Int I2 post-reservation failures/pending dispatch | All branches defined; pending_approval in reserved dispatch; post-ack lost delivery_unknown; commit rejection closed; tests |
| Int I3 missing template attempt/idempotency | Folded in §8.2 step 3-5 order and M2 |
| Int I4 revoke outbox lock | CAS withdraw + reconcile + revoke drain under in-process/OS drain locks; no delete; recheck before deposit; tests |
| Int I5 postbox rejection/codes/rollback/fence | QuickReplyUnavailable(DenyKind), PostboxAuth enum, commit/rollback use failure, error mapping/test update |
| Int I6 audit table | §8.5 explicit table/fields/codes/reasons; no text/label tests |
| Int I7 DTO/error shapes | §11 exact views/requests/responses/errors/preview fields/status precedence/usable |
| Int I8 store API/caps/order/corrupt revoke | Exact outcomes/signatures §7; caps/count predicates; policy/reserve order; raw get/list + integrity flag; revoke works corrupt; clear return semantics |
| Int I9 missing touchpoints | §12 explicit file/test/asset/doc/CI list; plan enumerates |
| Int I10 broker prompt budget/metadata/keys | 16,000-char choice JSON budget + omit; BrokerDraft metadata/template_hash; exact action key sets |
| Int I11 gates | §12 explicit staging/order/env/target-dir/PR CI/e2e mandatory |
| Minors M1-M8 | TemplateAvailability once; MCP schema/validation precedence; CLI TTY order + corrupt revoke; preview absolute expiry/hash confirmation; CHECK constraints/revoke outcome; usable/status/clear copy; rowid ordering/envelope checks/resolved_at; AuditSummary/integration docs touchpoints |
| Open questions decided | Strict chain (human only), 30-day retention pruning, migration backfills flags/latch history, held approvals kept with provenance + revoked warning (no auto-drop) |
