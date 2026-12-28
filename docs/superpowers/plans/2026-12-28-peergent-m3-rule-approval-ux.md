# Peergent M3 Task 3 Rule & Approval UX Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Implement M3 Task 3: deterministic natural-language rule authoring with exact preview/confirmation cards, tailored 2–3 option per-connection setup, chat-native cited approvals with deny/drop paths, bounded standing-rule promotion, explicit bounded Reply-watch jobs with human-visible audit, and full UI/audit/docs/evidence.

**Architecture:** New pure `peergent-core` modules own parsing, rule validation/anti-widening, consent citation verification, proposal hashing, setup/suggestion generation, and job models. `peergent-store` migrates to schema v8 with user messages, rule proposals, ongoing jobs, `Dropped` approvals, atomic confirm/setup/trigger transitions, and revoke/supersede/rotation job cancellation. `peergent` wires DAO/daemon APIs, wall-clock confirmation, cited approvals, and broker job attribution; `peergent-cli` renders sanitized full-fidelity cards, `pending` cards, `chat`, `rules`, `jobs`, `drop`, and `audit list`. The six MCP tools remain unchanged.

**Tech Stack:** Rust 2024/1.96, `serde`/`serde_json`, `sha2`, `regex`, `unicode-normalization`, SQLite/`rusqlite`, `tokio`, `clap`, `tempfile`, existing workspace crates only (no new dependencies).

**Spec:** `docs/superpowers/specs/2026-12-28-peergent-m3-rule-approval-ux-design.md` (APPROVED revision 4; binding authority for formats, copy, errors, transactions, and tests).

## Global Constraints

- `PROTOCOL_VERSION = 3`; no wire/protocol/pairing/crypto/envelope changes.
- Workspace version stays `0.1.0-alpha.2`; no git tag until the M3 exit gate.
- `#![forbid(unsafe_code)]`; no new crates; Rust edition 2024.
- Six MCP tools only (`peergent_status`, `peergent_list_peers`, `peergent_list_rules`, `peergent_send_draft`, `peergent_pending`, `peergent_audit_verify`); no MCP mutation for rules, approvals, citations, proposals, jobs, or user messages.
- Rule capability is only `chat.send`; data-class canonical order `message, link, file`; every rule includes `message`; temporary rules `now < expires_at_ms <= now + 365 days`; NL default 24h; permanent requires explicit phrase or `RuleExpiry::Permanent`; promotion max 7 days; setup candidates 7/7/30/14/14 days; jobs 1..=10 triggers and 1 minute..=7 days.
- Approval citations require kind `approval_reply` (reply-bound to that approval) or unbound `chat_message`; max 3 unique citations; within 14 days; affirmative cue without any negative cue; peer/rule/setup/promotion messages never approve.
- Rule confirmation requires kind `rule_confirmation`, `reply_to_proposal_id == Some(proposal_id)`, created at/after proposal and within 5 minutes, confirmation cue, no negatives; public daemon confirm uses internal wall clock.
- Approval cards show every draft part escaped with no truncation plus `Draft hash`; all cards escape C0/C1/DEL, listed Cf/bidi/zero-width/BOM/tag/variation-selector chars and U+2028/U+2029 as `\u{xxxx}`.
- Fresh schema `SCHEMA_VERSION = 8`; migrations v1–v7 chain atomically; no old legacy pre-rename tokens in tracked files.
- Every task ends with `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, relevant tests green, and a focused commit; no warnings.

## Review Focus

1. **Adversarial/malformed user and card text:** ambiguous/unsupported NL, conflicting expiry/effect, Unicode controls/bidi/zero-width/separators, long request/quote/draft, empty/whitespace inputs — parser never panics, invalid input fails closed with stable codes, escaped cards contain no raw controls and never hide the authoritative draft tail.
2. **Forged/stale/cross-context consent:** peer envelope IDs, wrong relationship, rule/setup/promotion messages, unbound `approval_reply`, bound `chat_message`, wrong reply targets, negated or paraphrased-without-cue text, future/stale timestamps, reused old confirmation, unseen card in chat — no state change, typed rejection, `approval_citation_rejected`/`rule_confirmation_rejected` audit, pending draft/rule remains unchanged.
3. **Concurrent/interrupted transitions and lifecycle races:** double confirm, confirm vs edit/reject/setup refresh/sibling confirm/revoke, simultaneous job trigger claims, revoke/re-pair/rotation while a job is active, Postbox-queued approval audit, crash/retry semantics — atomic conditional transactions, at most one rule/winner/active job, no delivery or over-budget, cancelled-job audit.
4. **Widening/tampering:** ask→allow effect mutation, added class/capability, expiry beyond limit, far-future >365d temporary rule, finite expiry under permanent-only limit, unsatisfiable limit, tampered stored proposal/payload-column mismatch, `Rule`/proposal mismatch, `set_rule` invalid/omitted expiry — rejected by core and store independently of daemon order; proposal hash changes for every authority field.
5. **UI/authority divergence and compatibility:** long draft sensitive suffix + hash, bidi spoofing, raw JSON `pending`, job audit not visible, setup "pick at most one" not enforced after >8 edits, pre-v8 >500-char rules and ACP prompt-budget test — human view shows exact live authority; UI contracts enforced; legacy rules readable/usable; existing test suite green.

---

### Task 1: Core rule authoring, formatting, and validation

**Files:**
- Create: `crates/peergent-core/src/rule_authoring.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Modify: `crates/peergent-core/src/rule.rs` (only if helper needed; `Rule` wire unchanged)
- Test: `crates/peergent-core/tests/rule_authoring_contract.rs`

**Interfaces:**
- Consumes: existing `Capability`, `RuleEffect`, `RuleConstraints`, `Rule`.
- Produces:
  - Constants: `RULE_CAPABILITIES: [Capability; 1]`, `RULE_DATA_CLASSES: [&str; 3] = ["message", "link", "file"]`, `MAX_RULE_REQUEST_CHARS = 500`, `MAX_RULE_TEXT_CHARS = 500`, `MIN_RULE_TTL_MS = 60_000`, `MAX_RULE_TTL_MS = 365*24*3600*1000`, `DEFAULT_RULE_TTL_MS = 24*3600*1000`.
  - `pub fn format_utc_ms(ms: u64) -> String` (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
  - `pub enum ExpiryBasis { Explicit, Default24h, Permanent }` with `as_str()` (`explicit`/`default_24h`/`permanent`), serde snake_case.
  - `pub struct ParsedRuleRequest { effect, capabilities, data_classes, constraints, expires_at_ms, expiry_basis, rule_text }` + `pub fn scope_limit(&self) -> RuleScopeLimit` (Task 3 type).
  - `pub enum RuleAuthoringError { EmptyRequest, RequestTooLong, ControlCharacter, MissingEffect, AmbiguousEffect, MissingDataClasses, UnsupportedScope, UnsupportedWorkflow, UnsupportedSchedule, UnsupportedExpiry, ConflictingExpiry, InvalidExpiry, AlreadyExpired, ExpiryTooShort, ExpiryTooLong }` + `pub const fn code(&self) -> &'static str`.
  - `pub fn parse_rule_request(text: &str, now_ms: u64) -> Result<ParsedRuleRequest, RuleAuthoringError>`.
  - `pub fn canonical_rule_text(effect: RuleEffect, data_classes: &[String]) -> String` exact: `Allow chat.send for data classes: {list} on this connection.` / `Deny ...` / `Require approval (ask) for chat.send with data classes: {list} on this connection.` (`list = data_classes.join(", ")`).
  - `pub fn normalize_supported_data_classes(input: &[String]) -> Result<Vec<String>, RuleValidationError>` (trim/lowercase, dedup, unknown → `UnsupportedDataClass`, add `message` if link/file, canonical order, empty/result-empty → `EmptyDataClasses`).
  - `pub enum RuleValidationError { EmptyCapabilities, UnsupportedCapability, DuplicateCapability, EmptyDataClasses, UnsupportedDataClass(String), DuplicateDataClass(String), MissingMessageClass, EmptyText, TextTooLong, ControlCharacter, InvalidTimeWindow, Expired, ExpiryTooLong, MissingExpiry, PermanentNotAllowed, InvalidExpiryBasis, InvalidRuleText, InvalidOrigin, InvalidSetupGroup, ScopeWidened { field: &'static str, attempted: String, allowed: String } }` + `pub const fn code(&self) -> &'static str`.
  - `pub struct ValidatedRuleFields { capabilities, data_classes, constraints, expires_at_ms, text }`.
  - `pub fn validate_rule_fields(capabilities: &[Capability], data_classes: &[String], constraints: &RuleConstraints, expires_at_ms: Option<u64>, text: &str, now_ms: u64) -> Result<ValidatedRuleFields, RuleValidationError>`.
  - `pub fn validate_rule_scope_against_limit` is defined in Task 3.

- [x] **Step 1: Write failing core tests** in `rule_authoring_contract.rs`:
  - Parser table for EN + ID: allow/deny/ask; message/link/file/all cues; implicit `message` and canonical order; "share files"/"file sharing" → file data class; literal `file.share`/`calendar.freebusy.read` tokens → `unsupported_scope`; workflow words (`watch`, `daily`, `setiap`, `remind me`, `follow up`) → `unsupported_workflow`; time-window words → `unsupported_schedule`.
  - Durations (`for 1 minute`, `for 24 hours`, `for 7 days`, `during 2 weeks`, `selama 3 hari`, `untuk 12 jam`), absolute `until 2026-12-31` → expiry `2027-01-01T00:00:00.000Z`, `until 2026-12-31T10:00:00Z`, leap day/invalid dates; default 24h `expiry_basis = Default24h`; permanent phrases → `None`/`Permanent`; residual `for a week`/`until friday` → `unsupported_expiry`; conflicts/past/too-short/>365d codes.
  - Effect conflicts ("deny links, allow messages", "never allow links and allow messages") → `ambiguous_effect`; negated allow only ("never allow links") → deny; missing effect/classes; over 500 chars; control char → `control_character`.
  - `canonical_rule_text` exact strings for allow/deny/ask.
  - `normalize_supported_data_classes`: `[" LINK ", "message", "link", "file"]` → `["message","link","file"]`; `["link"]` → `["message","link"]`; `["calendar"]` error; empty error.
  - `validate_rule_fields`: empty/duplicate/unsupported capability; unsupported class; noncanonical `["link","message"]`; missing `message`; empty/long/control text; temporary expiry past (`Expired`) and `now + MAX_RULE_TTL_MS + 1` (`ExpiryTooLong`); valid at exactly `now + MAX_RULE_TTL_MS`; invalid window start≥end/window start≥expiry.
  - `format_utc_ms` pinned vectors: 0 → `1970-01-01T00:00:00.000Z`, 1_700_000_000_000 → `2023-11-14T22:13:20.000Z`, 1_709_164_800_000 (2024-02-29) and 1_735_689_599_999 (2024-12-31T23:59:59.999Z).
  - Deterministic property-style loop (xorshift seed corpus of arbitrary strings with whitespace/Unicode/control chars): `parse_rule_request` never panics; any `Ok` has canonical non-empty classes/effect and canonical text; any `Err` has non-empty stable `code()`; repeat call deterministic.

- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent-core --test rule_authoring_contract`
Expected: compile failure for missing module/types.

- [x] **Step 3: Implement `rule_authoring.rs` and export from `lib.rs`**
  - Normalize with NFKC/lowercase for matching while keeping original text length/control checks on trimmed input; word-boundary padded phrase matching; explicit token rejects before word split.
  - Duration regex on normalized text as spec §5.2; absolute date parser with checked civil-date arithmetic (Howard Hinnant `days_from_civil`/`civil_from_days`, years 1970..=9999), date-only exclusive next-day UTC midnight.
  - All errors implement `Display`/`Error` via `thiserror` already in core.
  - `validate_rule_fields` enforces canonical data-class order, non-empty control-free trimmed text ≤500, capability `[ChatSend]`, valid window, and temporary expiry `now < e <= now.saturating_add(MAX_RULE_TTL_MS)`.

- [x] **Step 4: Run green**

Run: `cargo test -p peergent-core --test rule_authoring_contract && cargo test -p peergent-core`
Expected: PASS all core tests.

- [x] **Step 5: Commit**

```bash
git add crates/peergent-core
git commit -m "feat(core): add deterministic rule authoring and validation (M3 Task 3)"
```

---

### Task 2: Core user messages, consent contexts, and citation verification

**Files:**
- Create: `crates/peergent-core/src/citation.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Test: `crates/peergent-core/tests/citation_contract.rs`

**Interfaces:**
- Consumes: Task 1 constants/helpers, `sha2`, `unicode-normalization`, `regex`.
- Produces:
  - `MAX_USER_MESSAGE_CHARS = 2000`, `MAX_APPROVAL_CITATIONS = 3`, `MAX_CITATION_AGE_MS = 14*24*3600*1000`, `RULE_CONFIRMATION_MAX_AGE_MS = 5*60*1000`.
  - `pub enum ApprovalDecision { Approve, Deny, Drop }` (Debug/Clone/Copy/PartialEq/Eq/Serialize/Deserialize snake_case) + `as_str()`.
  - `pub enum UserMessageKind { ChatMessage, ApprovalReply, RuleRequest, RuleEditRequest, RuleConfirmation, SetupRequest, PromotionRequest }` serde snake_case + `as_str()` + `parse(&str) -> Result<Self, CitationError>` (or core error).
  - `pub struct UserMessage { id: String, relationship_id: String, peer_agent_id: String, kind: UserMessageKind, text: String, created_at_ms: u64, reply_to_approval_id: Option<String>, reply_to_proposal_id: Option<String> }` (Serialize/Deserialize/PartialEq/Eq/Clone/Debug) + `quote_hash(&self) -> String`.
  - `pub struct VerifiedCitation { message_id, relationship_id, peer_agent_id, kind, text, created_at_ms, quote_hash, reply_to_approval_id, reply_to_proposal_id }`.
  - `pub enum CitationError { EmptyMessage, MessageTooLong, ControlCharacter, MissingCitations, TooManyCitations, DuplicateCitation, UnknownCitation, WrongRelationship, WrongKind, FutureTimestamp, StaleCitation, ReplyMismatch, MissingApprovalBinding, NegativeIntent, MissingAffirmativeCue, ConfirmationBeforeProposal, StaleConfirmation, MissingConfirmationCue, UnexpectedCitations }` + `code()`.
  - `pub fn user_quote_hash(relationship_id: &str, text: &str) -> String`: `"sha256:" + hex(sha256(b"peergent/user-quote/v1\0" || u32_be(rel.len) || rel || u32_be(text.len) || text))`.
  - `pub fn validate_user_message_text(text: &str) -> Result<String, CitationError>` (trim; non-empty; ≤2000 scalar; allow only `\n`/`\t` controls, reject other `char::is_control`).
  - `pub fn has_negative_cue(text: &str) -> bool`, `pub fn has_affirmative_approval_cue(text: &str) -> bool`, `pub fn has_confirmation_cue(text: &str) -> bool` using exact cue lists in spec §5.4, NFKC/lowercase word-normalized padded phrase matching; positive false if any negative.
  - `pub fn verify_approval_citations(messages: &[UserMessage], relationship_id: &str, approval_id: &str, now_ms: u64) -> Result<Vec<VerifiedCitation>, CitationError>` with closed consent table: `ApprovalReply` requires `reply_to_approval_id == Some(approval_id)` (`MissingApprovalBinding` if missing, `ReplyMismatch` if another), no proposal binding; `ChatMessage` requires both reply targets `None` (proposal binding → `WrongKind`, approval binding → `ReplyMismatch`); all other kinds → `WrongKind`; then relationship, future, stale, text, negative, affirmative checks; 1..=3 unique.
  - `pub fn verify_rule_confirmation(message: &UserMessage, relationship_id: &str, proposal_id: &str, proposal_created_at_ms: u64, now_ms: u64) -> Result<VerifiedCitation, CitationError>` (kind `RuleConfirmation`, proposal reply binding match, relationship, `created >= proposal_created`, not future, age ≤5min, text, no negatives, confirmation cue).

- [x] **Step 1: Write failing tests** in `citation_contract.rs`:
  - Cue matrices EN/ID: `"Yes, go ahead"`, `"ok"`, `"Oke, kirim"`, `"setuju"`, `"I approve"` true; `"look"`/`"book"` not `ok`; `"no, don't send it"`, `"do not approve"`, `"tidak setuju"`, `"jangan kirim"`, `"ok but no"` false (negation wins); confirmation cues `"confirm rprop_x"`, `"ya, simpan aturan"`, `"apply"` vs missing cue/non-cue `"I hate this"`.
  - `user_quote_hash` deterministic pin (compute a fixed vector for `("rel-1", "Yes, send it.")` and assert exact `sha256:` hex), same text different relationship differs, whitespace-sensitive exact text.
  - `validate_user_message_text`: trim; empty; 2000/2001 scalar; `\n`/`\t` allowed; `\u{1b}`/NUL rejected.
  - `verify_approval_citations`: all error codes with focused cases: empty, 4 messages, duplicate ID, wrong relationship, future, stale at 14d+1, negative, missing cue; **unbound `approval_reply` → `missing_approval_binding`**, reply for other approval → `reply_mismatch`, **`chat_message` with `reply_to_approval_id: Some(id)` → `reply_mismatch`**, `chat_message` with proposal binding / `rule_confirmation` / `rule_request` / `rule_edit_request` / `setup_request` / `promotion_request` / `approval_reply` with proposal binding → `wrong_kind`; valid unbound `chat_message` + valid reply-bound `approval_reply` combination returns 2 verified citations in order; generic `chat_message` valid for two different approval IDs (reuse policy).
  - `verify_rule_confirmation`: success; wrong kind; wrong relationship; missing/wrong proposal binding; created before proposal; future; 5min+1 stale; negative; missing confirmation cue.
  - Property-style deterministic loop over generated message-like texts/kinds/bindings: no panics; any verified citation has matching relationship, non-empty quote hash, and `has_affirmative_approval_cue` true.

- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent-core --test citation_contract`
Expected: compile failure for missing `citation` module.

- [x] **Step 3: Implement `citation.rs` and export**
  - Use normalized word string `format!(" {} ", ...)` for cue phrase matching; include `"don t"` negative; phrasings exact as spec lists.
  - Implement structural checks in the exact order above; all errors typed.

- [x] **Step 4: Run green**

Run: `cargo test -p peergent-core --test citation_contract && cargo test -p peergent-core`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add crates/peergent-core
git commit -m "feat(core): add consent citation verification (M3 Task 3)"
```

---

### Task 3: Core proposals, canonical hash, setup/suggestions, and jobs

**Files:**
- Create: `crates/peergent-core/src/rule_proposal.rs`
- Create: `crates/peergent-core/src/setup.rs`
- Create: `crates/peergent-core/src/job.rs`
- Modify: `crates/peergent-core/src/lib.rs`
- Test: `crates/peergent-core/tests/proposal_setup_job_contract.rs`

**Interfaces:**
- Consumes: Task 1 `ExpiryBasis`, `validate_rule_fields`, `canonical_rule_text`, constants; Task 2 `ApprovalDecision` not needed; `Rule`, `Approval`, `ApprovalStatus`, `RelationshipMode`.
- Produces:
  - `PROMOTION_RULE_TTL_MS = 7*24*3600*1000`.
  - `RuleProposalStatus { Pending, Confirmed, Rejected, Superseded }` serde snake_case + `as_str`/`parse`.
  - `RuleProposalOrigin` internally tagged `kind`: `Authoring`, `Setup { option: u8 }`, `Promotion { approval_ids: Vec<String> }`, `Edit { previous_proposal_id: String }`.
  - `RuleScopeLimit { effect: RuleEffect, capabilities: Vec<Capability>, data_classes: Vec<String>, expires_at_ms: Option<u64>, allow_permanent: bool }` serde.
  - `RuleProposal` fields exactly spec §6.1 (including `setup_group: Option<String>`) serde; `pub fn proposal_hash(&self) -> String` pinned payload struct/order/domain `peergent/rule-proposal-hash/v1\0`; `pub fn validate_rule_proposal(proposal: &RuleProposal, now_ms: u64) -> Result<(), RuleValidationError>`; `pub fn validate_rule_scope_against_limit(proposal: &RuleProposal, limit: &RuleScopeLimit, now_ms: u64) -> Result<(), RuleValidationError>`; `RuleProposal::to_rule(&self, rule_id: impl Into<String>, now_ms: u64) -> Result<Rule, RuleValidationError>`.
    - Validation order: `validate_rule_fields` → effect equality → capability/data-class subsets → exhaustive expiry-limit cases (spec §5.3) → basis consistency (`Permanent`↔None; `Default24h` requires `created_at + DEFAULT_RULE_TTL_MS`; `Explicit` requires Some) → `rule_text == canonical_rule_text(effect, data_classes)` else `InvalidRuleText` → expiry `<= now` Expired → origin/setup invariants (Authoring/Promotion `setup_group == None`, `replaces == None`; Setup option 1..=3, `setup_group == Some("setup_...")`, `replaces == None`; Edit `replaces == Some(previous_proposal_id)`; Edit setup_group consistency checked by store) → source_quote_hash starts `"sha256:"`, original_request trimmed non-empty ≤500 no controls.
  - `setup.rs`:
    - `pub struct SetupCandidate { option: u8, effect: RuleEffect, capabilities: Vec<Capability>, data_classes: Vec<String>, expires_at_ms: u64, expiry_basis: ExpiryBasis, description: String, rule_text: String, already_covered: bool }`.
    - `pub fn existing_rule_covers(rules: &[Rule], effect: RuleEffect, data_classes: &[String], now_ms: u64) -> bool` (unexpired rule with same effect and `rule.covers(Capability::ChatSend, data_classes, now_ms)`).
    - `pub fn setup_rule_candidates(existing_rules: &[Rule], pending_approval_count: usize, now_ms: u64) -> Vec<SetupCandidate>` implementing pool A–E, coverage flags, ask-first tailored order for both uncovered and covered when pending count>0, select up to 3 uncovered + covered fillers to reach 2, renumber `option` 1..=N; expiry `now + TTL` checked (TTLs 7d/7d/30d/14d/14d; descriptions exact spec table).
    - `pub struct StandingRuleSuggestion` serde fields `id, relationship_id, peer_agent_id, peer_display_name, effect, capabilities, data_classes, approved_count, approval_ids, max_expiry_ms`.
    - `pub fn standing_rule_suggestions(relationship_id, peer_agent_id, peer_display_name, mode: RelationshipMode, approvals: &[Approval], existing_rules: &[Rule], now_ms) -> Vec<StandingRuleSuggestion>`: Direct → empty; exclude triggers `flagged_inbound`/`reviewer_error`; approved + ChatSend; canonicalize derived classes (message, link, file order; skip unknown/no message); group distinct approval IDs; count≥2; suppress if existing allow or deny rule covers scope via `existing_rule_covers`; ID `sug_<first 8 bytes hex sha256(b"peergent/rule-suggestion/v1\0"||rel||b"\0chat.send\0"||classes.join(","))>`; sorted `(Reverse(count), classes asc)`.
  - `job.rs`:
    - `MAX_JOB_TRIGGERS: u32 = 10`, `MIN_JOB_TTL_MS = 60_000`, `MAX_JOB_TTL_MS = 7*24*3600*1000`, `ONGOING_JOB_TASK` exact spec string.
    - `OngoingJobKind { ReplyWatch }` serde `reply_watch` + as_str/parse; `OngoingJobStatus { Active, Cancelled, Exhausted, Expired }` snake_case + as_str/parse.
    - `OngoingJob { id, relationship_id, peer_agent_id, kind, status, task, trigger, max_triggers, triggers_used, expires_at_ms, created_at_ms, updated_at_ms }` serde + `is_expired(now_ms) -> bool`, `effective_status(now_ms) -> OngoingJobStatus`, `validate(&self) -> Result<(), JobValidationError>`; `JobValidationError { InvalidKind, InvalidTrigger, InvalidTask, InvalidTriggers, InvalidTtl }` + code/Display/Error; `validate_job_creation(kind, max_triggers, ttl_ms) -> Result<(), JobValidationError>` (ReplyWatch; 1..=10; ttl min..=max).
    - `JobPreview { kind, max_triggers, expires_at_ms, task, trigger }` serde.
  - `pub fn new_id(prefix: &str) -> String`? Not needed; daemon creates `format!("rprop_{}", uuid::Uuid::new_v4().simple())`.

- [x] **Step 1: Write failing tests**:
  - Proposal validation: each field matches; valid allow/setup/promotion/permanent proposals pass; **ask setup option mutated to effect allow + canonical allow text → `scope_widened {field:"effect"}`**; extra capability/class → `scope_widened`; expiry > limit → `scope_widened`; finite expiry under permanent-only limit → `scope_widened`; any proposal under `expires None, allow_permanent false` → `scope_widened`; temporary `now + 365d + 1` → `ExpiryTooLong`; no expiry non-permanent → `MissingExpiry`/`InvalidExpiryBasis`; wrong canonical text → `InvalidRuleText`; expired → `Expired`; origin/setup_group invariant failures → `InvalidOrigin`/`InvalidSetupGroup`.
  - `proposal_hash` golden vectors: construct deterministic proposals for authoring (default 24h), setup, promotion, edit (with fixed timestamps/IDs), assert exact pinned `sha256:` strings (compute once during implementation and pin in test); hash stable after status/confirmed_rule_id/resolved changes; mutating each authority field (effect, capability, classes, expiry, setup_group, origin, original_request, scope_limit, source_quote_hash, replaces, created_at) changes hash.
  - `to_rule` sets id/relationship/effect/caps/classes/constraints/text/source_quote_hash/created_at/expiry; rejects invalid proposal.
  - Setup: fresh connection returns 3 options A,B,C with numbering 1..3 and descriptions/canonical text/exact TTLs; existing unexpired allow message rule → A covered filtered, uncovered B,C,D? assert tailored selection pool order and `already_covered` false for uncovered; pending approvals reorder ask candidates first for both uncovered and fillers (example only E uncovered, covered A/D, pending=1 → options [E uncovered, D covered]); all 5 covered → still 2 options marked covered in A,B pool order; expired rules don't cover; different-effect rule doesn't cover; capability not ChatSend doesn't cover; always 2..=3 options.
  - Suggestions: two approved message-only approvals → one suggestion (7d max expiry, allow chat.send message, 2 IDs sorted, deterministic ID); flagged_inbound/reviewer_error excluded; Direct empty; existing allow covering suppresses; active deny covering suppresses; expired deny doesn't; approvals different classes group separately; one approval no suggestion; duplicate approval IDs count once; order count desc.
  - Jobs: `ONGOING_JOB_TASK` exact; bounds valid 1,10,60_000,MAX; invalid 0,11,59_999,MAX+1 codes; `OngoingJob::validate` rejects wrong trigger/task/kind/triggers_used>max/expired-consistency; effective_status active+due→Expired else same; serde round-trip.

- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent-core --test proposal_setup_job_contract`
Expected: compile failure for missing modules.

- [x] **Step 3: Implement the three modules and exports**
  - Hash payload must be a dedicated struct with exact field order from spec §6.1; `[u8]` v=1; serialize with `serde_json::to_vec`; domain prefix `b"peergent/rule-proposal-hash/v1\0"`.
  - `RuleProposal::validate_rule_proposal` exported free function; all proposal writes validate fully.
  - Setup candidate code uses `existing_rule_covers`; class canonical order from Task 1.

- [x] **Step 4: Run green**

Run: `cargo test -p peergent-core --test proposal_setup_job_contract && cargo test -p peergent-core`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add crates/peergent-core
git commit -m "feat(core): add rule proposals, setup candidates, suggestions, and jobs (M3 Task 3)"
```

---

### Task 4: Store schema v8, proposals/jobs/user messages, Dropped, and atomic job cancellation

**Files:**
- Modify: `crates/peergent-store/src/lib.rs`
- Modify: `crates/peergent-store/tests/store_contract.rs` (schema version expectations + revoke/supersede return updates)
- Modify: `crates/peergent-store/tests/identity_store_v7.rs` (expected version 8; keep identity assertions)
- Create: `crates/peergent-store/tests/rule_ux_store_v8.rs`

**Interfaces:**
- Consumes: all core Task 2/3 types; existing `Store`, `StoredRelationship`, `StoreError`, `Rule`, `ApprovalStatus`.
- Produces:
  - `SCHEMA_VERSION = 8`; new tables/indexes exactly spec §9; `migrate_v7_to_v8`.
  - `ApprovalStatus::Dropped` in `approval_status_str` and `finish_approval` (allowed statuses Approved|Denied|Dropped).
  - Rules: `pub fn get_rule(&self, id: &str) -> Result<Option<Rule>, StoreError>`, `pub fn delete_rule_returning(&mut self, id: &str) -> Result<Option<Rule>, StoreError>`; `delete_rule` wraps and returns `is_some()`.
  - Relationships: `pub fn list_relationships_for_peer(&self, peer_agent_id: &str) -> Result<Vec<StoredRelationship>, StoreError>`; `upsert_relationship_superseding` returns `Result<(Vec<String>, Vec<OngoingJob>), StoreError>` (superseded IDs, cancelled jobs); `revoke_relationships_for_peer` returns `Result<(Option<StoredRelationship>, usize, Vec<OngoingJob>), StoreError>`; `IdentityRotationStoreOutcome` adds `pub cancelled_jobs: Vec<OngoingJob>`; all three cancel active jobs for revoked/superseded relations in the same transaction and update payload+columns.
  - User messages: `insert_user_message(&UserMessage)`, `get_user_message(id) -> Option<UserMessage>`, `list_user_messages(relationship_id, limit: Option<usize>) -> Vec<UserMessage>` (newest N then ascending).
  - Proposals:
    - `ConfirmRuleProposalOutcome { Confirmed { proposal: RuleProposal, rule: Rule, superseded_setup: Vec<RuleProposal> }, NotPending, RelationshipInactive }`.
    - `insert_rule_proposal(&RuleProposal)`, `get_rule_proposal(id) -> Option<RuleProposal>`, `list_rule_proposals(relationship_id, Option<RuleProposalStatus>) -> Vec<RuleProposal>` newest first;
    - `supersede_and_insert_rule_proposal(previous_id, new: &RuleProposal, now_ms) -> Option<RuleProposal>`;
    - `replace_pending_setup_proposals(relationship_id, new: &[RuleProposal], now_ms) -> Vec<RuleProposal>`;
    - `reject_rule_proposal(id, now_ms) -> Option<RuleProposal>`;
    - `confirm_rule_proposal(id, rule: &Rule, now_ms) -> ConfirmRuleProposalOutcome`.
  - Jobs:
    - `CancelOngoingJobOutcome { Cancelled(OngoingJob), Expired(OngoingJob), AlreadyTerminal(OngoingJob), NotFound }`;
    - `ClaimOngoingJobOutcome { Claimed { job: OngoingJob, trigger_index: u32 }, Expired(OngoingJob), Exhausted(OngoingJob), Cancelled(OngoingJob), Unavailable }`;
    - `insert_ongoing_job(&OngoingJob) -> bool` (false when active exists), `get_ongoing_job(id) -> Option<OngoingJob>`, `list_ongoing_jobs(relationship_id) -> Vec<OngoingJob>` newest first, `active_ongoing_job(relationship_id) -> Option<OngoingJob>`, `expire_due_ongoing_jobs(relationship_id, now_ms) -> Vec<OngoingJob>`, `cancel_ongoing_job(job_id, now_ms) -> CancelOngoingJobOutcome`, `claim_ongoing_job_trigger(job_id, relationship_id, now_ms) -> ClaimOngoingJobOutcome`.

- [x] **Step 1: Write failing store tests** in `rule_ux_store_v8.rs`:
  - Fresh store `PRAGMA user_version == 8`, tables/indexes `user_messages`, `rule_proposals`, `ongoing_jobs`, `idx_ongoing_jobs_one_active` exist.
  - v7→v8 migration: build a v7 schema fixture (copy existing store_contract v6→v7 style or create schema then `PRAGMA user_version = 7` without new tables? Use exact v7 schema snapshot lacking v8 tables) with identity/relationship/rule/approval/message/device/audit rows; open → version 8, rows preserved, new tables empty; reopen idempotent. Also existing v1–v6 migration tests now assert v8.
  - User messages: insert 3 ascending timestamps + 2 same timestamp sorted id; get; list all; `limit Some(2)` returns newest 2 ascending; unknown relationship FK insert error.
  - Proposal insert/get/list newest first + status filter; column/payload status mismatch (direct SQL update status column or payload_json) → `StoreError::Corrupt`.
  - Edit supersede: previous pending → returned superseded/resolved_at set, new exists; non-pending/missing → None; mismatched `replaces`/`setup_group` → `Corrupt`; origin/setup_group invariant violations on insert:
    authoring/promotion with Some group rejected, setup with None rejected, setup option 0/4 rejected, setup with `replaces` Some rejected.
  - Setup replace: 2–3 pending setup proposals group g1 + a pending authoring + a pending old setup edit group g0; replace with group g2 → supersedes all pending with `setup_group.is_some()` (g0/g1, incl edit) and returns them; authoring untouched; new inserted; mixed groups/null group/1 option/4 options → `Corrupt`, tx rollback.
  - Confirm: active relationship + pending proposal + matching rule → `Confirmed`, rule inserted, proposal confirmed+rule ID+resolved, sibling setup proposals same group superseded, other authoring/promotion/other-group untouched; non-pending → `NotPending`; revoked/paused relationship or mismatched peer → `RelationshipInactive` and no rule; mismatched `Rule` field (relationship, effect, caps, classes, constraints, expiry, text, source hash) each → `StoreError::Corrupt` and no rule/status unchanged; double confirm sequential → second `NotPending`; concurrent connections/threads confirm same proposal → exactly one `Confirmed` and one rule row.
  - `reject_rule_proposal` pending → rejected; non-pending → None.
  - Rules: `get_rule`, `delete_rule_returning` returns rule and removes; second None.
  - Relationships: `list_relationships_for_peer` returns revoked/superseded/current all states; revoke returns cancelled active job for that relationship (status Cancelled, payload/columns updated) while other peer's job untouched; `upsert_relationship_superseding` cancels old relation's job and returns it; `rotate_identity_and_revoke` outcome `cancelled_jobs` contains active jobs and statuses terminal.
  - Approvals Dropped: claim + `finish_approval(..., Dropped, ...)` succeeds, payload parse/list status `Dropped`, claim fence stale returns false; existing tests still green.
  - Jobs: insert first true, second active same rel false, after terminal insert true; unique index backstop; get/list ordering; expire_due marks due only once, returns transitioned, payload/columns synced; cancel active→Cancelled, due active→Expired, terminal→AlreadyTerminal, missing→NotFound; claim: active increments 1..max, reaches max sets Exhausted and returns Claimed with index max, next claim Exhausted; expired active returns Expired + status Expired; cancelled returns Cancelled; missing/wrong rel → Unavailable; concurrent claims (multiple store connections/threads on file DB) total claimed exactly max, indexes unique 1..max; payload/column mismatch on get/claim → `Corrupt`.

- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent-store --test rule_ux_store_v8`
Expected: compile failure/missing tables/methods.

- [x] **Step 3: Implement schema/migration/methods and update existing store tests**
  - Add `migrate_v7_to_v8` to `SCHEMA` and chain in all migration arms; bump `SCHEMA_VERSION`.
  - Update `identity_store_v7.rs` and `store_contract.rs` version assertions 7→8; update upsert/revoke destructuring for new tuple and rotation outcome literals (add `cancelled_jobs`).
  - Keep existing `insert_rule_proposal` validation via core `proposal.validate(proposal.created_at_ms)` and setup-group invariants. Helper parse rows validates column/payload fields (status, created, resolved; jobs all authority fields) → `Corrupt` on mismatch.
  - Transaction methods use `TransactionBehavior::Immediate`; setup sibling supersede uses `setup_group == Some(group)`.
  - `assert_rule_matches_proposal` compares all fields in spec §9 before insert.

- [x] **Step 4: Run green**

Run: `cargo test -p peergent-store`
Expected: all store tests PASS (new + existing).

- [x] **Step 5: Commit**

```bash
git add crates/peergent-store
git commit -m "feat(store): add schema v8 rule UX, citations, jobs, and dropped approvals (M3 Task 3)"
```

---

### Task 5: Daemon rule UX — authoring, proposals, setup, suggestions, promotion, and `set_rule` hardening

**Files:**
- Create: `crates/peergent/src/rule_ux.rs`
- Modify: `crates/peergent/src/daemon.rs` (imports/re-exports, errors, `set_rule`, `delete_rule`, `audit_events` helper unchanged, `approval` accessor)
- Modify: `crates/peergent/src/error.rs`
- Modify: `crates/peergent/src/lib.rs`
- Modify: all `set_rule` callers/tests: `crates/peergent-cli/src/main.rs`, `crates/peergent/src/daemon.rs` tests, `crates/peergent/tests/{broker_flow,inbound_defense_flow,m1_flow}.rs`, `crates/peergent-acp-mock/tests/acp_daemon.rs`
- Create: `crates/peergent/tests/rule_ux_flow.rs`

**Interfaces:**
- Consumes: core Tasks 1–3; store Task 4; existing `Daemon`, `DaemonError`, `audit`, `peer`.
- Produces:
  - `DaemonError` variants: `RuleAuthoring(#[from] RuleAuthoringError)`, `RuleValidation(#[from] RuleValidationError)`, `RuleProposalNotFound(String)`, `RuleProposalAlreadyResolved(String)`, `RuleProposalHashMismatch { expected: String, actual: String }`, `RuleConfirmationCitation(CitationError)`, `ApprovalCitation(CitationError)`, `SuggestionNotFound(String)`, `OngoingJobNotFound(String)`, `ActiveOngoingJobExists(String)`, `JobValidation(#[from] JobValidationError)`.
  - `RuleExpiry { Temporary(u64), Permanent }` in `daemon.rs`/exported from `peergent`.
  - `Daemon::set_rule(peer_agent_id, effect, capabilities: Vec<Capability>, data_classes: Vec<String>, text: &str, source_quote_hash: Option<String>, expiry: RuleExpiry, now: u64) -> Result<Rule, DaemonError>` (validates via `validate_rule_fields`, temporary expiry from variant, audit `rule_set` adds `expires_at_ms` only).
  - `Daemon::delete_rule(rule_id) -> Result<bool, DaemonError>` uses `delete_rule_returning`; audits `rule_deleted {rule_id, rel_id}` when deleted.
  - `Daemon::approval(&self, approval_id: &str) -> Result<Option<Approval>, DaemonError>` (human read; not MCP).
  - `Daemon::peer_relationship_ids(&self, peer_agent_id) -> Result<Vec<String>, DaemonError>`.
  - `Daemon::record_user_message(peer_agent_id, text, kind: UserMessageKind, reply_to_approval_id: Option<&str>, reply_to_proposal_id: Option<&str>, now: u64) -> Result<UserMessage, DaemonError>` enforcing closed target table §5.4 and active peer/rel; ID `umsg_<uuid>`; trims via `validate_user_message_text` (map CitationError to `InvalidRequest`? Define `DaemonError::UserMessage(CitationError)`? Spec did not list; use `DaemonError::InvalidRequest(err.to_string())` for text errors and `InvalidRequest` for binding errors; unknown target uses `ApprovalNotFound`/`RuleProposalNotFound`).
  - `user_messages(peer_agent_id) -> Vec<UserMessage>`, `user_message(id) -> Option<UserMessage>`.
  - `propose_rule_from_message(peer_agent_id, message_id, now) -> RuleProposal`; `edit_rule_proposal(previous_id, message_id, now) -> RuleProposal`; `reject_rule_proposal(proposal_id, now) -> RuleProposal`; `rule_proposals(peer_agent_id) -> Vec<RuleProposal>`; `rule_proposal(id) -> Option<RuleProposal>`; `confirm_rule_proposal(proposal_id, expected_hash, confirmation_message_id) -> Rule` (wall clock `now_ms()`) + `pub(crate) confirm_rule_proposal_at(..., now) -> Rule`.
  - `SetupOptionView { proposal: RuleProposal, already_covered: bool }`; `SetupOptionsView { relationship_id, peer_agent_id, peer_display_name, preset, mode, existing_rule_count, pending_approval_count, direct_mode_warning, expired_pending_count, options: Vec<SetupOptionView> }` (Serialize, Clone).
  - `create_setup_options(peer_agent_id, request_message_id, now) -> SetupOptionsView`; `standing_rule_suggestions(peer_agent_id, now) -> Vec<StandingRuleSuggestion>`; `propose_promoted_rule(peer_agent_id, suggestion_id, message_id, now) -> RuleProposal`.
  - Exact audit details per spec §13 for `rule_proposal_created`, `rule_proposal_edited`, `rule_proposal_superseded`, `rule_proposal_rejected`, `rule_confirmation_rejected`, `rule_confirmed`, `rule_setup_options_created`.
  - Constructor helpers internal: `build_proposal_from_parsed(peer, msg, parsed, origin, setup_group, replaces, now)`.
- [x] **Step 1: Write failing daemon tests** in `rule_ux_flow.rs` (pairing helper like `broker_flow.rs`):
  - NL propose/edit/confirm: pair A↔B; `record_user_message(A, "Allow plain-text replies for 2 days", RuleRequest...)`; propose → pending, list_rules empty, audit `rule_proposal_created` hash matches; record wrong-kind `rule_confirmation`? test confirm errors; confirmation message record `"confirm <id>"` RuleConfirmation reply_to proposal; confirm with wrong hash → `RuleProposalHashMismatch`, audit rejected, no rule; confirm correct → rule fields exact, expiry `now+2d`, canonical text, source_quote_hash = quote hash, audit `rule_confirmed`; `rule_set` not called; list_rules 1.
  - Parser reject leaves no proposal/rule (`rule_proposal_created` count unchanged).
  - `record_user_message` enforces table: unbound ApprovalReply, ChatMessage with reply target, RuleRequest with approval binding, RuleEditRequest missing/wrong proposal, RuleConfirmation without binding → errors and no row; validation trims and rejects >2000/control except newline/tab.
  - Edit: record `rule_edit_request` reply_to prev; edit → old superseded/new pending; old confirm fails `AlreadyResolved`; edit >8 times (9 edits) on setup-derived proposal keeps `setup_group` identical; old setup confirm? test in setup below.
  - Reject: pending→rejected, confirm fails; second reject AlreadyResolved.
  - Confirm expired via `confirm_rule_proposal_at` unit test inside `rule_ux.rs` (proposal created with `expires_at = now+60_000`, call at expiry → `RuleValidation(Expired)` + audit `rule_confirmation_rejected` reason expired); public wall-clock confirm uses current time (assert rule.created_at_ms near now_ms()).
  - Confirm wrong relationship: record confirmation message on B for proposal of A? (B's confirm message reply target A proposal rejected `record_user_message` because proposal not in B rel) test API-level mismatch with store? At least test `verify_rule_confirmation` wrong rel already core; daemon audit path test via unit constructing? Keep `confirm_rule_proposal_at` unit test with message in other relationship inserted via store? Store API test maybe; at least wrong hash/kind/missing reply/stale/expired tested.
  - `set_rule` explicit expiry validation: invalid capability/class/text/past/over365d → RuleValidation; `Permanent` works; `Temporary` audit includes expires_at_ms only (no text); `delete_rule` audit `rule_deleted` has rel_id.
  - Setup: record setup_request, create view → 2..=3 proposals, 0 rules, each setup_group same non-empty, view facts/pending count/direct warning false, audit `rule_setup_options_created` options count/hashes/active_rules_created 0; existing covering rule filters/tailors; pending approval reorders; Direct peer view direct_mode_warning true and rules unchanged; confirm first setup option with confirmation message (source setup message isn't confirmation; record new RuleConfirmation reply_to option) → creates exact rule and siblings superseded + audit; second sibling confirm fails `AlreadyResolved`; edit setup option 9 times record RuleEditRequest chain, confirm final → original siblings superseded, setup_group matches; re-run setup supersedes long-chain edit and old options; `already_covered` flag/filler behavior.
  - Suggestions: hold/approve two same-scope drafts via cited approval API (from Task 6? This task runs before Task 6 compile changes! To avoid dependency, create approvals directly via `submit_draft` no reviewer -> held; resolve_approval still old signature until Task 6. Suggestion test needs Approved approvals; Task 5 could resolve with old API but Task 6 changes signature, causing rework. Better move suggestions integration tests to Task 6 (after cited approvals exist) and keep Task 5 unit tests for `standing_rule_suggestions` wrapper Direct/none only; or implement Task 6 before Task 5? Interfaces cross. Simpler in Task 5 test suggestions with store direct `claim_approval/finish_approval Approved`? That bypasses daemon flow but sets up data; then `standing_rule_suggestions` returns suggestion and `propose_promoted_rule` tests; Task 6 adds E2E after cited approvals. Use store access? tests external can't access daemon.store; could open same DB? Daemon holds lock file store mutex; external `Store::open` second connection maybe works SQLite WAL but concurrent? Not ideal. Move all suggestion daemon integration tests to Task 6; Task 5 only tests `propose_promoted_rule` returns `SuggestionNotFound` when no suggestions. Plan notes Task 6 adds full suggestion/promotion tests.)
  - Promotion negative: propose with bogus suggestion id → `SuggestionNotFound`.
- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent --test rule_ux_flow`
Expected: compile failure for missing APIs.

- [x] **Step 3: Implement `rule_ux.rs`, errors, `set_rule`/delete/approval accessors, exports; update all `set_rule` callers/tests**
  - Update every `set_rule` call: `None → RuleExpiry::Permanent`, `Some(t) → RuleExpiry::Temporary(t)`.
  - **ACP oversized-rules fixture** in `acp_daemon.rs`: replace single 24k-char rule with a loop creating enough valid rules (e.g. 80 rules, each `format!("Rule-rrrr-{i:04}-{}", "r".repeat(480))` capped ≤500 chars, `RuleExpiry::Permanent`) to exceed `peergent_acp::MAX_ACP_CONTEXT_CHARS`; keep assertions prompt ≤ MAX_ACP_PROMPT_CHARS, contains `Start-mmmm`, `Rule-rrrr`, `[truncated]`, context budget. Add a separate store-level legacy >500-char rule test in Task 4 or `rule_ux_flow` via `Store::upsert_rule` then daemon.list_rules still returns it (no ACP).
  - Audit helper JSON details no text.
  - `confirm_rule_proposal_at` internal unit tests in module for expired/boundary/audit; public method wall clock.

- [x] **Step 4: Run green**

Run: `cargo test -p peergent --test rule_ux_flow && cargo test -p peergent --lib && cargo test -p peergent-acp-mock --test acp_daemon`
Expected: PASS (except other tests not yet using approval signature; do not run full workspace until Task 6).

- [x] **Step 5: Commit**

```bash
git add crates/peergent crates/peergent-cli/src/main.rs crates/peergent/tests crates/peergent-acp-mock/tests
git commit -m "feat(daemon): add rule authoring proposals, setup, promotion, and hardened set_rule (M3 Task 3)"
```

---

### Task 6: Cited approvals, deny/drop, standing-rule suggestions, and caller migration

**Files:**
- Modify: `crates/peergent/src/daemon.rs` (`ResolveOutcome::Dropped`, `resolve_approval` new signature, citation verification, audit, queued/direct citations, release known-terminal)
- Modify: `crates/peergent/src/rule_ux.rs` (suggestion/promotion tests only if needed)
- Modify: `crates/peergent/src/lib.rs` exports (`ApprovalDecision`, `UserMessageKind`, etc. via core re-export)
- Modify tests: `crates/peergent/tests/{m1_flow,broker_flow,direct_flow,inbound_defense_flow,iroh_flow,postbox_flow}.rs`, `crates/peergent/src/broker.rs` tests, `crates/peergent-acp-mock/tests/acp_daemon.rs`, `crates/peergent-cli/src/main.rs` (approve/deny calls only; full CLI UX in Task 9)
- Create: `crates/peergent/tests/approval_citation_flow.rs`

**Interfaces:**
- Consumes: core `ApprovalDecision`, `verify_approval_citations`, `CitationError`, `UserMessageKind`; store Dropped/user messages; Task 5 `record_user_message`.
- Produces:
  - `ResolveOutcome { Sent { message_id }, Queued { message_id, expires_at_ms }, Denied, Dropped }`.
  - `Daemon::resolve_approval(&self, approval_id: &str, decision: ApprovalDecision, citations: &[String], note: Option<&str>, now: u64) -> Result<ResolveOutcome, DaemonError>`:
    - load/integrity/non-pending checks; Deny/Drop non-empty citations → audit `approval_citation_rejected reason: unexpected_citations` + `ApprovalCitation(UnexpectedCitations)`; Approve loads each `user_messages` row (missing → unknown_citation audit+error), verifies via core, failure audit `{approval_id, rel_id, reason: code, citation_ids}` + `ApprovalCitation`; Deny/Drop claim → finish Denied/Dropped → audit `approval_denied`/`approval_dropped {approval_id, rel_id, reason}` → outcome.
    - Approve existing claim/delivery/queue logic; `approval_approved` audit in both queued and direct branches includes `citations: [{message_id, quote_hash}]`; known-terminal release status match includes `Dropped`.
  - Standing suggestion E2E tests (added to `approval_citation_flow.rs`): two cited approvals of same-scope held drafts → `standing_rule_suggestions` returns suggestion (0 rules), proposed promotion pending bound 7d & scope_limit, confirm with confirmation message creates rule only after explicit confirm; flagged_inbound/reviewer_error/deny/Direct cases.

- [x] **Step 1: Write failing tests** in `approval_citation_flow.rs`:
  - Pair peers A/B (no reviewer → strict hold). Submit draft A→B held. Test all invalid citations leave approval pending, no message at B, audit `approval_citation_rejected` with code/IDs, error `ApprovalCitation`:
    nonexistent ID, B's inbound/outbound envelope ID (record a peer message), another relationship user message (pair A-C), `rule_request` message, `rule_confirmation` (with cue text "confirm" but wrong kind), `approval_reply` unbound, `approval_reply` bound to a different approval, `chat_message` with approval binding (create via store? daemon rejects record; core test covers bound chat; API-level maybe skip), reply-bound approval_reply wrong approval, non-affirmative `"I hate this"`, negative `"do not send it"`, future timestamp, stale (>14d) reply-bound message, duplicate IDs, 4 citations, missing citations.
  - Valid `approval_reply` (`record_user_message(..., "approve " + approval_id? text "approve", ApprovalReply, Some(approval_id), None, now)`) approves/delivers; B receives exact draft; audit `approval_approved` has citations [{message_id, quote_hash}] and `draft_sent` trigger approval; approval Approved.
  - Generic `chat_message` "Yes, go ahead and send it." cited for approval 1 and reused for approval 2 (two held drafts) both succeed; reply-bound ApprovalReply for approval 1 fails for approval 2 `reply_mismatch`.
  - Multiple (2 and 3) valid citations accepted; 4 rejected.
  - Submit 3 held drafts: deny draft 1 (`ApprovalDecision::Deny, &[], Some("no"), now`) → status Denied, audit `approval_denied`, no message; drop draft 2 (`Drop, &[], Some("stale"), now`) → status Dropped, audit `approval_dropped`, no message; re-resolve both → `ApprovalAlreadyResolved`; Deny/Drop with citations → `UnexpectedCitations`, pending unchanged/audit rejection; drop approval stays terminal and not pending suppression count.
  - Postbox queued approval: existing postbox setup helper (copy from postbox_flow.rs) hold draft, cited approve with unreachable peer & configured Postbox → `ResolveOutcome::Queued`, audit `approval_approved` includes citations.
  - Suggestion promotion E2E: two cited approvals of message-only drafts → suggestions len 1 with 2 IDs; rules len 0; `propose_promoted_rule` with PromotionRequest message → pending 7d, scope_limit effect allow/classes/expires, no rule; confirm with RuleConfirmation → rule created; third approval after rule → no suggestion. Flagged inbound approvals excluded (construct flagged inbound scenario or use two held drafts with trigger `flagged_inbound` by sending flagged inbound / direct? Use `submit_draft_with_context`? Not public; easiest existing inbound defense test helper with no-reviewer + flagged inbound message set; or test core already; daemon at least test `reviewer_error`/flagged via store? We can set trigger by real flagged inbound flow; if too heavy, rely core test + daemon holds with `submit_draft` no_reviewer; plan requires daemon test flagged/error; implement via entering a flagged inbound direct mode hold? Look at `inbound_defense_flow.rs` helper to deliver flagged inbound then hold. Use similar.)
  - Promotion widening store-level rejected (core tests already; daemon `propose_promoted_rule` can't be mutated via API; test store tamper rejects). Confirm suggestion with rule confirmation works.
- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent --test approval_citation_flow`
Expected: compile failure for new signature/variants.

- [x] **Step 3: Implement `resolve_approval` changes + update all existing callers**
  - Add local helpers in test files to record citations before positive approvals; update deny calls to `ApprovalDecision::Deny, &[]`; update `postbox_flow` positive calls similarly.
  - Update CLI `approve/deny` arms minimally to compile (full flags/card in Task 9): approve records typed line as ApprovalReply or requires `--cite` (add args now optional `--cite`), calls cited API; deny uses Deny; map `ResolveOutcome::Dropped`.
  - Ensure `approval_approved` citations in queued branch (previously emitted inside `ApprovalDelivery::Queued` block) and direct branch.
- [x] **Step 4: Run green**

Run: `cargo test -p peergent --test approval_citation_flow && cargo test --workspace`
Expected: all workspace tests PASS (CLI tests still old pending output; that's Task 9).

- [x] **Step 5: Commit**

```bash
git add crates/peergent crates/peergent-cli/src/main.rs crates/peergent-acp-mock/tests
git commit -m "feat(approvals): require daemon-verified human citations and add drop path (M3 Task 3)"
```

---

### Task 7: Bounded Reply-watch jobs and broker attribution

**Files:**
- Create: `crates/peergent/src/jobs.rs`
- Modify: `crates/peergent/src/daemon.rs` (`maybe_spawn_auto_draft` job context, `auto_draft_inbound` call, revoke/supersede/rotation job-cancel audits, imports/exports)
- Modify: `crates/peergent/src/broker.rs` (job attribution, suppression, rate/auto-chain source counts, tests)
- Modify: `crates/peergent/src/identity.rs` (rotation audit cancelled jobs if daemon has outcome; inspect rotate method)
- Modify: `crates/peergent/src/lib.rs` exports (`OngoingJob*`, `setup_rule_candidates` via core etc.)
- Test: `crates/peergent/tests/ongoing_job_flow.rs`

**Interfaces:**
- Consumes: core `OngoingJob`, `OngoingJobKind`, `OngoingJobStatus`, `ONGOING_JOB_TASK`, bounds, `validate_job_creation`; store Task 4 job/revocation methods; existing broker suppression/audit/rate guard.
- Produces:
  - `Daemon::create_ongoing_job(&self, peer_agent_id: &str, kind: OngoingJobKind, max_triggers: u32, ttl_ms: u64, now: u64) -> Result<OngoingJob, DaemonError>` (active relationship, Mediated only, broker configured, bounds, expire due jobs + audit expired, insert false → ActiveOngoingJobExists(peer or rel), audit `ongoing_job_created` with task/max/expiry/peer).
  - `Daemon::cancel_ongoing_job(&self, job_id: &str, now: u64) -> Result<OngoingJob, DaemonError>` (audit cancelled reason user / expired; terminal unchanged; missing error).
  - `Daemon::list_ongoing_jobs(&self, peer_agent_id: &str) -> Result<Vec<OngoingJob>, DaemonError>` (uses `now_ms()`; expires due + audits `ongoing_job_expired`; all rows for current peer relationship newest first).
  - `Daemon::ongoing_job(&self, job_id: &str) -> Result<Option<OngoingJob>, DaemonError>`.
  - Helper `pub(crate) fn eligible_ongoing_job(&self, rel_id, now) -> Result<Option<OngoingJob>, DaemonError>` active, unexpired, `triggers_used < max_triggers`.
  - `maybe_spawn_auto_draft` keeps signature `(stored, envelope, assessment, inserted, now)`; spawns if global auto enabled OR eligible job exists; Direct/flag suppression audits `ongoing_job_suppressed {job_id, rel_id, peer_agent_id, reason, message_id, flags?}` for job, existing `broker_suppressed` for global auto; passes `Option<String>` job id to `auto_draft_inbound`.
  - `auto_draft_inbound(stored, envelope, job_id: Option<String>)`; after in-flight/suppression checks: claim job via store; audit triggered (+ exhausted if status now Exhausted) and run broker with source `"job"`/origin `BrokerAuto`/job details; Expired audit expired then fallback to global auto if enabled; Exhausted/Cancelled/Unavailable audit `ongoing_job_suppressed` reason then fallback if global enabled; job suppression before claim audits `ongoing_job_suppressed` no consume.
  - Broker `broker_drift`/`broker_drafted`/`broker_no_reply`/`broker_failed` job details: `job_id`, `trigger_index`, `max_triggers`; `auto_draft_suppressed_reason` parses `source` in {"auto","job"} for attempts/outbound counts/auto-chain.
  - Revoke/re-pair/rotation: daemon audits `ongoing_job_cancelled` reason relationship_revoked / relationship_superseded / identity_rotated for store-returned cancelled jobs and `ongoing_job_expired` when store transitions due job. Ensure `ongoing_job_cancelled` details include peer_agent_id, rel_id, job_id.
- [x] **Step 1: Write failing integration tests** (`ongoing_job_flow.rs`, using broker/reviewer queue stubs like `broker_flow.rs`; keep host listener guard):
  - Creation validation: without broker → Broker error; in Direct → InvalidRequest; bounds 0/11/59_999/MAX_TTL+1 → JobValidation/InvalidRequest; valid job created (used 0, max, expires=now+ttl, fixed task/trigger, no rules); second while active → ActiveOngoingJobExists; after cancel/exhaust/expire create allowed.
  - Trigger/flow: A and B paired; A has broker configured auto_draft=false, reviewer model stub or no reviewer strict, job max 2:
    * B sends inbound 1 to A (A accepts over listener) → job triggers once (wait until audit `ongoing_job_triggered` index 1 or draft held); no rule/reviewer → held approval (trigger no_reviewer) but broker called with ONGOING_JOB_TASK; audit broker_drafted source "job", job_id, trigger_index 1, max 2, origin broker_auto (draft_held); job triggers_used 1.
    * Duplicate inbound same envelope → no trigger, count stays 1.
    * Second new inbound with pending approval exists → `ongoing_job_suppressed` reason pending_approval, triggers_used stays 1; resolve/deny pending; third inbound → triggers index 2, job status Exhausted + audit `ongoing_job_exhausted`; fourth inbound → no trigger (global auto off), no broker call; `list_ongoing_jobs` shows Exhausted used 2.
    * With allow rule + reviewer allow stub, job draft sends via normal pipeline origin broker_auto (audit broker_drafted outcome sent? reviewer allow rule) confirming not bypassing pipeline; not direct-sent.
  - Direct mode suppression: create job while mediated; switch peer mode Direct; new inbound → `ongoing_job_suppressed` reason direct_mode, triggers_used unchanged; no broker call.
  - Flagged inbound suppression: new flagged inbound → `ongoing_job_suppressed` reason inbound_flags + flags, triggers_used unchanged.
  - Expiry: create job ttl=60_000 at now; advance by creating/calling? Use real `now_ms`; cannot wait 60s. For expiry trigger test, construct job with store? Integration tests can't; use internal `jobs.rs` unit test with explicit `now` for `expire_due_ongoing_jobs`? Daemon `create_ongoing_job` takes `now` but inbound accept uses real `now_ms`; expiry would be > now. We can add crate-internal test seam for job expiry/inbound `auto_draft_inbound` unit test in `jobs.rs` with `#[cfg(test)]` calling helper with explicit now? Or test store expiry core + daemon list with job created at `now_ms() - 60_001`? `create_ongoing_job` validation uses `now + ttl`; if pass old now, expires could be past real time; ttl valid, created old; daemon `create` checks `now` (past) and inserts expires past; then `list`/trigger at real now sees expired! This is allowed by API caller-supplied now, though production CLI uses real now. So test: `create_ongoing_job(peer, ReplyWatch, 1, MIN_JOB_TTL_MS, now_ms() - MIN_JOB_TTL_MS - 1000)` → job expires in past relative wall; `list_ongoing_jobs` marks Expired and audits `ongoing_job_expired`; inbound doesn't trigger. Also job created expired status? create accepts now+ttl; expired relative wall only test seam. Fine; and `cancel_ongoing_job` at past due. Unit tests inside `jobs.rs` can call helper for explicit times.
  - Cancel: create job; cancel → Cancelled, audit reason user, subsequent inbound no trigger; cancel again returns unchanged no second audit.
  - Revoke/re-pair/rotation cancellation: create job, revoke peer → list? old job cancelled with audit reason relationship_revoked (daemon revoke result/internal store); `audit_events` find cancelled job peer_agent_id/rel_id; re-pair new active rel then create job, pair/supersede via new invite → old job cancelled audit relationship_superseded; identity rotate with active job → cancelled audit identity_rotated (use existing rotation helpers).
  - Postbox parity: existing postbox fake client delivers inbound for peer with job; assert job trigger/audit path (could reuse helper or unit test `maybe_spawn` via Postbox fetch; add focused test maybe heavy; at minimum unit test in postbox? Plan requires).
  - Rate-limit/auto-chain: job attempts count toward `AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW` by injecting audit entries? Unit test in broker.rs for `auto_draft_suppressed_reason` with source job entries suppresses; integration maybe job max 2 < rate limit 5; skip full 5 attempts? Test unit + job suppressed `rate_limit` after 5 recent outbound messages pre-seeded? Could rely unit test for source job count and pending/in-flight integration. Add unit test broker.rs.
  - Global auto precedence/fallback: global auto enabled + active job → source job consumes trigger; job expired/cancelled before run → falls back to auto (unit/integration). Verify.
  - Confirm all job audit events carry peer_agent_id and audit chain verifies.
- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent --test ongoing_job_flow`
Expected: compile failure for missing API.

- [x] **Step 3: Implement jobs module + broker/daemon wiring + lifecycle audits**
  - Modify `Daemon::revoke`, `persist_paired_relationship`, rotation method in `identity.rs`/`daemon.rs` to audit cancelled jobs returned by store. Inspect `rotate_identity` method for `IdentityRotationStoreOutcome`; add `cancelled_jobs` audit loop (`ongoing_job_cancelled` reason identity_rotated).
  - `auto_draft_inbound` lock usage: don't hold store lock across await; claim job synchronously before broker spawn_blocking.
  - Update broker existing tests for changed internals but keep global-auto behavior identical.
- [x] **Step 4: Run green**

Run: `cargo test -p peergent --test ongoing_job_flow && cargo test -p peergent --lib && cargo test -p peergent --test broker_flow`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add crates/peergent
git commit -m "feat(jobs): add bounded reply-watch workflow with audited triggers (M3 Task 3)"
```

---

### Task 8: CLI cards, sanitizer, chat parser/session, and UI helpers

**Files:**
- Create: `crates/peergent/src/chat.rs` (`parse_chat_command`, `ChatCommand`, `ChatSession`; export from `lib.rs`)
- Modify: `crates/peergent-cli/src/main.rs` (add pure helper functions + unit tests; no command wiring required yet where unused, allow dead_code? If helpers not used yet compiler warnings! Wire at least helper use or put helpers in a new CLI module? Binary single file; dead_code warnings under clippy unless used. Better make helper functions `pub(crate)`? In binary crate unused pub still dead_code? pub items in bin crate may still dead_code warn. To avoid, either implement pure helpers and expose through a small command already using them (e.g., switch `pending` arm to human cards? that's Task 9) or mark `#[allow(dead_code)]` temporarily (not ideal). Alternative split Task 8+9 into one CLI task. But plan wants right-size; we can put helpers in `peergent` library `cards.rs`? Cards are CLI UI; could create `crates/peergent-cli/src/cards.rs` module and `mod cards;` and unit tests; unused items in private module still warnings. Could make Task 8 include wiring `pending`/`audit list`/`jobs --dry-run`? Hmm.
  - Simpler: combine CLI cards + chat parser + command wiring into Task 8 (CLI complete) and no separate Task 9. Task 8 will be big but cohesive. Yet step granularity can split into subtasks 8a helpers with immediate test-only use `#[cfg(test)]`? Rust warns unused functions in test build? Functions used by tests count as used under cfg(test), but normal build still warns dead_code. Clippy `-D warnings` checks normal + tests; normal binary build flags unused. Could wire pending early. I think one CLI task is cleaner: implement helpers and commands together, with substeps; plan Task 8 CLI complete, Task 9 docs/evidence. That means plan 9 tasks. Let's do Task 8 complete CLI, no placeholder warnings.
- Modify: `crates/peergent-cli/src/main.rs` extensively.
- Test: unit tests in `crates/peergent-cli/src/main.rs` and `crates/peergent/src/chat.rs`; smoke via binary commands.

**Interfaces:**
- Consumes: all daemon/core APIs from Tasks 1–7; existing `confirm_human` replaced/wrapped.
- Produces CLI:
  - `sanitize_card_text`, `escape_card_text`, `is_unsafe_card_char` per spec §11; renderers exact signatures:
    - `render_rule_card(proposal, source_message, peer_display, direct_mode, existing_rule_covers, now_ms) -> Vec<String>`
    - `render_structured_rule_card(effect, capabilities, data_classes, expires_at_ms, rule_text, peer_display, direct_mode, now_ms) -> Vec<String>`
    - `render_approval_card(approval, peer_display, now_ms) -> Vec<String>`
    - `render_setup_view(view, now_ms) -> Vec<String>`
    - `render_job_card(job, peer_display, now_ms) -> Vec<String>`
    - `render_job_confirmation(preview, peer_display, now_ms) -> Vec<String>`
    - `render_citation_preview(citation) -> Vec<String>`
    - `filter_audit_entries(entries, filter) -> Vec<AuditEntry>` + `render_audit_lines(entries) -> Vec<String>`
  - `confirm_human_line(action) -> CliResult<String>` (TTY check, prints sanitized prompt, reads line, accepts trimmed eq_ignore_ascii_case("yes"), returns trimmed String; otherwise error).
  - Commands: `pending [--peer] [--json]`; `drop`; `chat --peer`; `audit list [--peer] [--event] [--job] [--limit] [--json]`; `jobs list/create/cancel`; `rules set/propose/show/proposals/edit/reject/confirm/setup/suggestions/promote`; `approve --cite/--reason`; `deny`; existing `rules list/delete`.
  - `chat` logic uses `peergent::chat::{parse_chat_command, ChatCommand, ChatSession}` with seen-card gates, startup seen maps, plain message recording, suggestions, etc. spec §11.
- [x] **Step 1: Write failing unit tests** in `main.rs` and `chat.rs`:
  - Sanitizer: inputs with `\x1b[31m`, OSC `\x1b]0;title\x07`, `\n`, `\t`, DEL `\x7f`, C1 `\u{85}`, RLO `\u{202e}`, LRO, isolates `\u{2066}`–`\u{2069}`, ZWSP/ZWJ/ZWNJ `\u{200b}\u{200c}\u{200d}`, BOM `\u{feff}`, soft hyphen `\u{ad}`, CGJ `\u{034f}`, Mongolian FVS `\u{180b}`, variation selectors `\u{fe0f}`, tag char `\u{e0001}`, LS/PS `\u{2028}\u{2029}` → output contains `\u{...}` visible ASCII, no raw unsafe chars; `sanitize_card_text` truncates e.g. 10 chars `"abcdefghijklm"` → `"abcdefghij[truncated]"`; UTF-8 multi-byte boundary safe; `escape_card_text` never truncates 8,000-char draft.
  - Renderers:
    - rule card all fields + full hash; default-24h warning; permanent line; explicit expiry UTC/unix; Direct warning true/false; `existing_rule_covers` true/false; ask note; expired marker; escaped request/quote; exact canonical rule text.
    - structured rule card fields/footer/permanent warning/Direct warning.
    - approval card: 7,500-char draft ending `"SENSITIVE-SUFFIX"` rendered in full (no `[truncated]` in draft line) + `Draft hash: sha256:...`; ANSI/bidi in draft escaped; reason bounded; file part metadata full; pending commands approve/deny/drop and "never creates or widens"; no "always allow"; resolved Denied/Dropped/Approved hides commands/shows status.
    - setup view 2 and 3 options, at-most-one copy, Direct warning, already covered note, option hashes.
    - job card/preview fields, fixed task, never direct-sent sentence, dry-run footer; cancel hint.
    - citation preview escaped; audit lines escaped/bounded.
  - Audit filter: entries with detail peer_agent_id/rel_id variants; `AuditFilter { peer: Some((peer_id, rel_id_set)), event, job, limit }` matches old/revoked rel id history, peer id, event, job, returns newest `limit` in ascending order.
  - `chat.rs` parser: commands approve/deny/drop/rule/edit/show/confirm/reject/setup/pending/suggest/promote/rules/help/quit/exit; case/whitespace; missing args usage; extra args; ID validation; plain free text including "yes, go ahead", "please approve X" (not exact command) returns Plain; unknown `/foo` Plain; quote requests with EN/ID remain inside Rule/Edit remainder; `ChatCommand::Usage` static messages.
  - `ChatSession`: mark/seen exact hash, stale hash false, forget, independent approvals/proposals; startup mark behavior via methods.
  - CLI helper tests: expiry mode selection (`expires_in_hours` + `permanent` conflicts/both none/over 8760/zero), job bounds precheck, outcome JSON for Dropped, pending output builder human vs json, approve citation choice, `rules set` class canonicalization function result, TTY helper? confirm_human_line requires terminal hard to unit test; test pure validation helper.
- [x] **Step 2: Run tests to fail**

Run: `cargo test -p peergent --lib chat && cargo test -p peergent-cli`
Expected: compile/test failure for missing items.

- [x] **Step 3: Implement `chat.rs`, sanitizer/renderers/helpers, and all CLI command wiring**
  - Replace `Commands::Pending` unit variant with fields; adjust existing match/tests.
  - `approve`: load approval+peer display, card; `--cite` validation via core before display; confirm line; fresh time after prompt; record typed line when no cite; cite supplied id; resolve cited; print outcome JSON (include queued/denied/dropped); suggestions hint after approve.
  - `rules set`: select expiry mode required; canonicalize classes via core; build expiry preview timestamp before card; render structured card; confirm line; after yes ensure temporary expiry still > fresh now; call set_rule; print rule JSON.
  - `rules confirm`: load proposal; status pending; validate at now; optional hash check; print card; confirm line; after yes fresh now; record RuleConfirmation reply_to proposal; call daemon.confirm_rule_proposal (wall clock); print rule JSON.
  - `rules setup/propose/edit/reject/show/proposals/suggestions/promote`; card helper loads source user message, peer rules/existing covers, direct mode from newest peer relationship if any.
  - `jobs create`: `--kind` clap ValueEnum ReplyWatch mapping; validate bounds via core `validate_job_creation` (ttl hours*3600000 checked); build preview expires=now+ttl; card; if dry_run print footer return; else confirm line; fresh now; if preview expires - now < MIN_JOB_TTL_MS or <=0 error retry; create with remaining ttl and fresh now (results exact preview expiry); print job JSON. `jobs list` JSON; `jobs cancel` load job via daemon.ongoing_job (error if none), print card/action, confirm, fresh now, cancel, print JSON.
  - `audit list`: filters; peer requires daemon.peer(peer)? to validate + peer_relationship_ids; apply limit; render lines or JSON objects (seq, ts_ms, actor, event, detail_json, prev_hash, hash).
  - `pending`: if json print old array (filtered if --peer); else print approval cards for pending filtered (peer validation/display) + summary line; no TTY.
  - `deny`/`drop`: load approval, card, confirm line, fresh now, resolve denied/dropped, print JSON.
  - `chat`: require TTY, peer active; startup cards populate ChatSession seen maps; REPL loop all commands per spec §11 with gates and error handling; help text examples; `you> ` prompt; EOF/quit 0. Factor line handling into function taking `&Daemon`, `&StoredRelationship`, `&mut ChatSession`, `&ChatCommand`, `now` returning lines? To keep testability, implement `handle_chat_command` method in CLI returning `CliResult<Vec<String>>` plus out-of-band? We can keep IO in loop and test daemon integrations + parser; CLI unit tests cover renderers/helpers. Fine.
  - Remove unused imports/functions; ensure clippy clean.
- [x] **Step 4: Run green + smoke**

Run: `cargo test -p peergent --lib chat && cargo test -p peergent-cli && cargo build -p peergent-cli`
Expected: PASS; binary builds without warnings.
Run smoke (temp data dir with passphrase):
`PEERGENT_PASSPHRASE=smoke-pass target/debug/peergent --help` (new commands listed); `... jobs create --peer prg_x --kind reply-watch --max-triggers 3 --expires-in-hours 24 --dry-run` (peer lookup may fail before card if loads daemon/peer; for dry-run needs valid peer; so full smoke only `--help` and `--version`; card smoke covered unit tests). Note: `jobs create --dry-run` still needs peer relationship; verification later with paired dirs maybe. In this task run `--help`, `--version`, `pending --json` on fresh empty daemon.

- [x] **Step 5: Commit**

```bash
git add crates/peergent/src/chat.rs crates/peergent/src/lib.rs crates/peergent-cli/src/main.rs
git commit -m "feat(cli): add rule/approval cards, cited approvals, chat, jobs, and audit views (M3 Task 3)"
```

---

### Task 9: Documentation sync, evidence, full verification, and review gate

**Files:**
- Modify: `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`, `README.md`, `docs/ROADMAP.md`, `docs/superpowers/specs/2026-12-27-peergent-design.md`, this spec (status/as-built), this plan (checkboxes/as-built)
- Create: `docs/evidence/` Task 3 evidence file if existing convention (inspect prior Task 2 evidence path/name; e.g. `docs/evidence/2026-12-28-m3-rule-approval-ux.md`)
- Modify `.superpowers/sdd/2026-12-28-peergent-m3-rule-approval-ux/progress.md` (git-ignored ledger)

**Interfaces:**
- Consumes: all implementation tasks; independent implementation/security review findings to be appended/fixed.
- Produces: synced docs, evidence, full verification, review-clean state.

- [x] **Step 1: Update docs**
  - `docs/PROTOCOL.md`: rules/proposal model/hash payload/golden vectors, parser grammar+cues+expiry, consent context table/citation verification, approval decision API + drop, schema v8 tables/migration, audit events/details, job model/trigger state machine/rate counting/cancellation, CLI/MCP commands and output changes, compatibility/pre-v8 rules, residuals.
  - `docs/THREAT_MODEL.md`: assets, citation/card/job mitigations, Unicode sanitization, consent contexts, setup at-most-one/tailoring, wall-clock confirm, job cancellation, residuals (generic citation reuse, lexical cues, PTY residual), no claim web UI.
  - `README.md`: current state M3 Tasks 1–3, schema v8, CLI table (`chat`, `pending` cards/--json, `drop`, `rules propose/show/proposals/edit/reject/confirm/setup/suggestions/promote/set`, `jobs`, `audit list`, `approve --cite`), quickstart cited approval + rule authoring examples, MCP six tools unchanged, no new env, pre-v8 oversized rules note, tests counts updated.
  - `docs/ROADMAP.md`: Task 3 delivered/evidence row + schema v8, M3 status, next Task 4; no tag yet.
  - Main design doc status/crate summaries: schema v8, new modules/CLI/UX, M3 Task 3 delivered on main.
  - This spec status APPROVED/as-built + review history final; plan checkboxes and as-built notes.
- [x] **Step 2: Record evidence** (exact numbers from commands): debug/release workspace tests counts, clippy/fmt, release build, CLI/MCP smoke outputs, audit chain verify, schema v8 migration tests, localization examples, doc link check (script/style from prior tasks; `python` link check for local markdown links), old-token grep, `git diff --check`, perf/fuzz not required note. Add independent implementation/security review ledger entries.
- [x] **Step 3: Full verification commands**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace` and `cargo test --workspace --release`
  - `cargo build --release -p peergent-cli`
  - Release CLI smoke: `target/release/peergent --version`; `--help` lists commands; MCP `initialize`/`tools/list` via piping to `peergent mcp` with temp data dir shows 6 tools; fresh init + `pending --json` / `pending` / `audit list`; docs links; old-token grep; `git diff --check`
  - Fix all failures/warnings; re-run until clean.
- [x] **Step 4: Independent implementation/security review**
  - Dispatch fresh reviewer subagent with spec, plan, diff/commits, tests; require findings classification Critical/Important/Minor. Fix all Critical/Important and agreed Minors; focused re-review until APPROVED/CLEAN.
  - Append review outcomes/fixes to spec §17/plan/evidence/ledger; re-run full verification after final fixes.
- [x] **Step 5: Commit/push and CI**
  - Commit docs/evidence/fixes (`docs: document Task 3 rule approval UX and record evidence (M3 Task 3)` etc.); push `main`; wait CI green (format, clippy `-D warnings`, workspace tests on ubuntu-latest); fix any CI-only failure; no tag until M3 Tasks 4–5 + exit gate.

---

## Self-review (author)

- **Spec coverage:** §1–§4 goals/threats covered by Tasks 1–9; §5 core covered Tasks 1–2; §6 proposals/setup/promotion Task 3/5; §7 approvals Task 6; §8 jobs Task 3/4/7; §9 store Task 4; §10 daemon Tasks 5–7; §11 CLI Task 8; §12 compatibility/Task 5/6/8 (ACP fixture Task 5); §13 audit Tasks 5–8; §14 tests in Tasks 1–8; §15 slices mapped; §16 decisions embedded; §17 review gate Task 9.
- **Type consistency:** core names/signatures match across Tasks 1–3 and daemon/store/CLI blocks; store outcome enums match daemon matches; `RuleExpiry`, `ApprovalDecision`, `UserMessageKind` exports listed; renderer signatures match callers; `setup_group`, `setup_rule_candidates`, `existing_rule_covers`, `standing_rule_suggestions` shared core/daemon/CLI.
- **Review focus coverage:** each of the five risks has explicit tests assigned (Tasks 1/2/4/5/6/7/8).
- **Note:** suggestions E2E deferred to Task 6 intentionally because cited approvals exist then; Task 5 covers propose-promotion failure and core tests cover suggestion rules.


## As-built execution notes

- All tasks 1–9 executed inline on `main` (same workflow as M3 Tasks 1–2; see ledger rulings).
- Task 8 pure CLI helper/UI tests were factored into `crates/peergent-cli/src/ux_tests.rs`;
  chat parser/session tests live in `crates/peergent/src/chat.rs`; all planned functional
  tests are present (see Task 3 spec §18 for final counts/evidence).
- Deferred with ledger ruling: dedicated Postbox sealed-record job-trigger integration
  test (Postbox calls the same `maybe_spawn_auto_draft` path; no sealing code changed);
  a fresh independent implementation/security review is dispatched after docs/verification.

## Final review outcome

- Independent implementation/security review #1 (session
  `ses_d42cf538fffehX4s6sp26nUSFa`, range `647c33b..fadcd29`): **APPROVED — 0 Critical,
  0 Important, 9 Minor**.
- Minors M1–M8 fixed and verified (duplicate-envelope job replay test, MCP boundary
  assertions, doc corrections, unexpired setup rule count + test, `insert_ongoing_job`
  transactional active-relationship re-check + store test, trailing-expiry parser
  rejection + tests, confirm inactive/non-pending audit tests, committed docs edit).
  M9 legacy >500-char defensive truncation end-to-end fixture and the dedicated Postbox
  sealed-record job-trigger harness remain accepted optional follow-ups (unchanged
  generic/shared code paths). Final full verification re-run after fixes is recorded in
  the Task 3 spec §18/ledger.
