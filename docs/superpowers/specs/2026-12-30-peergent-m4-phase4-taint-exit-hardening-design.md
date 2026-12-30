# Peergent M4 Phase 4 — taint-aware Rule of Two + M4 exit hardening (design)

**Status:** rev 1 draft (2026-12-30) — to be hardened by adversarial design review, then rev 2 binding. Branch `m4-security-hardening`; base commit `04a179a` (Phase 3). No tag in this phase.
**Roadmap basis:** `docs/ROADMAP.md` M4 items 3 (taint-aware policy / Rule of Two / read–send
separation), 6 (transparency & audit / metadata-leak audit), 7 (fuzz/chaos/property/
supply-chain), and the M4 exit gate. Phases 0, 1, 1.5, 2, 3 are delivered on branch;
Phase 1b macOS microVM parked; ML/language classifier deferred per user decision
(2026-12-30). This phase closes the deterministic taint/policy and exit-evidence gaps; it
does **not** claim the external audit or classifier items are done.
**Research basis (2026-12-30):** security/literature subagent
(`ses_d385de604ffe86f7q0v5skIeMw`), integration/architecture map subagent
(`ses_d385de604ffdog2ev7Nh0HHx6B`), audit/fuzz/supply-chain inventory subagent
(`ses_d385de604ffc3HHft2Z3BeCy7m`). External anchors: Meta “Agents Rule of Two”
(2025-10-31), Simon Willison “lethal trifecta” (2025-06-16), OWASP LLM01:2026, CaMeL
(arXiv:2503.18813), FIDES (arXiv:2505.23643), Design Patterns (arXiv:2506.08837).

## 1. Intent and why

Peergent’s Phase 0 structural send authorization already keeps untrusted free text
human-approved and phase 2/3 keep automatic sends restricted to human-authored exact
templates and sensitive reads behind typed grants + a privilege-separated worker. Three
concrete gaps remain for M4 item 3 and the M4 exit gate:

1. **Per-turn flag reset (H6).** `calendar.freebusy.read`, broker context, ACP/free-text
   triage and auto-draft consult only the latest inbound message’s deterministic flags
   (`broker.rs` `latest_inbound_context`/`query_connector`; `daemon.rs`
   `maybe_spawn_auto_draft`). A flagged hostile message followed by a benign follow-up
   re-enables broker tools/auto-draft until a human acts; the durable
   `relationship_flag_latches` row is currently consumed only by quick-reply policy.
   Ask paths also recompute flags from parts instead of reading persisted
   `inbound_message_flags`, so detector evidence can disappear after reopen/config change.
2. **Unflagged A+B+C in one broker run.** On an unflagged turn a broker run can process
   untrusted peer text (A), execute `calendar.freebusy.read` so sensitive slot data enters
   the prompt (B), then select a human-authored `TypedTemplate` that may auto-send/queue
   externally (C) with no per-action human approval. Fixed template text limits content
   exfiltration but not selection steering or automated egress after private data access.
3. **M4 exit evidence gaps.** No consolidated “who can see what” transparency tables
   beyond Postbox; no fuzz coverage of Phase 3 sealed-vault/worker-protocol/connector HTTP
   parsers; no chaos/ENOSPC evidence; no supply-chain gate (`cargo deny` found
   **RUSTSEC-2026-0459** in bundled `libsqlite3-sys 0.30.1` via
   `rusqlite 0.32.1`); stale docs still say five MCP tools/schema v9; red-team H6 has no
   closed regression; no deterministic exit-evidence report.

This phase implements a small, reusable taint-aware Rule-of-Two core and wires it at
deterministic action boundaries, upgrades the store schema for turn correlation and
policy downgrade protection, closes the transparency/fuzz/chaos/supply-chain evidence
gaps, and records an honest red-team exit report.

## 2. Goals, non-goals, anti-goals

**Goals**
- Conversation-scoped sticky taint for flagged inbound messages across all automated
  paths (broker connector + legacy free/busy tool, auto-draft suppression, broker prompt
  quick-reply offering, template auto-send/hold, ACP/broker/MCP free-text hold), using
  persisted flags as authoritative evidence (union with current detector flags,
  tighten-only).
- A pure `peergent-core::taint` Rule-of-Two policy module with closed labels/decisions and
  an exhaustive truth-table test matrix; read/send separation enforced at the broker
  sensitive-read and template-egress boundaries.
- Turn-correlated sensitive-read fence: schema **v12**, `POLICY_EPOCH=5`,
  `description=taint_aware_rule_of_two`; `connector_action_uses.turn_message_id`
  nullable FK + index; v11→v12 migration; fresh/read-only/reverse-shape/downgrade tests.
- Deterministic closed outcomes: sticky-taint tool denial, taint/rule-of-two holds,
  audit fields with no content, UI/CLI/MCP trigger labels consistent; no extra approval
  click for free text (already held), exactly one hold when a broker reads calendar then
  selects a template in the same turn.
- Transparency: `docs/TRANSPARENCY.md` (all surfaces/observers/metadata/residuals) +
  automated canary/metadata sweep; fix stale docs pins (schema v9/five tools/Phase 3).
- Fuzz/chaos/supply-chain: new fuzz targets and always-on seeded malformed loops for
  sealed-vault header, connector worker protocol/HTTP parsing, Postbox frames; chaos/
  corruption/read-only tests; upgrade `rusqlite` to a patched release (bundled SQLite
  ≥3.54), add `deny.toml` + CI supply-chain job; red-team exit evidence doc.
- Full verification gates + adversarial code review + delta review; commit/push on
  `m4-security-hardening`, no tag.

**Non-goals**
- No CaMeL/FIDES dual-LLM interpreter or per-value information-flow tracking; no
  ML/multilingual classifier (deferred); no new MCP tools (still exactly six) or new web
  mutation routes; no new connector kinds/OAuth/CalDAV (M5), no Spaces/attachments, no
  macOS microVM (Phase 1b parked), no external audit execution/bug bounty (exit
  checklist records it as remaining).
- No per-call human approval for every calendar read (existing human-issued grant
  remains; Rule of Two is enforced by blocking automatic egress after a sensitive read
  in the same turn, or by hostile-taint suppression until a human resets).

**Anti-goals**
- Never auto-send/queue when all three Rule-of-Two legs are present without explicit
  human approval; never let a flagged/latched conversation silently regain automated
  sensitive reads or template auto-send because a newer benign inbound arrived.
- Do not weaken Phase 0 free-text hold, quick-reply caps/uses/no-refund, Postbox
  fences, connector grant authority, MCP restrictions, or ACP fail-closed behavior.
- Do not claim taint/flag detection is an injection classifier or immunity; do not claim
  a same-UID boundary; do not add a schema bump without migration/read-only/downgrade
  tests; do not introduce `unsafe` or heavy dependencies; do not silence `cargo deny`.

## 3. Research logic and approaches compared

**A. Documentation/transparency only (no policy change).** Codify existing structural
Rule-of-Two compliance and add fuzz/audit evidence. Pros: lowest risk. Cons: leaves H6
sticky-taint reset, unflagged A+B+C broker run, persisted-flag authority gap, and no
taint-aware policy to test; fails M4 item 3.

**B. Pure core taint + sticky latch + derived sensitive-read fact, no schema bump.**
Reuse `relationship_flag_latches` as session taint, add `taint` truth-table core, make
persisted flags authoritative, compute “sensitive read in current turn” from
`connector_action_uses.created_at_ms` vs latest inbound, add template hold + fences.
Pros: small, no migration; fixes H6 + A+B+C for current single read tool. Cons:
timestamp correlation is approximate (same-ms/concurrency conservative tightening), no
explicit turn id/audit correlation, and old binaries (schema v11/epoch 4) would still
open the DB while enforcing laxer policy — no downgrade guard for a policy change.

**C. B + schema v12/epoch 5 with explicit `turn_message_id` correlation (chosen).** Add
nullable `connector_action_uses.turn_message_id REFERENCES messages(id)` + index;
store the latest inbound message id on broker reads; SQL fences match completed uses on
the exact turn message id; bump schema/epoch/description as downgrade guard so old
binaries reject the DB. Keep taint state in the existing durable latch table (no
duplicate taint table) and keep labels derived; no new persisted authority beyond turn
correlation. Pros: deterministic turn correlation, auditable, rollback guard,
future-proof for M5 tools; still small schema delta and no full IFC rewrite. Cons:
migration/read-only/hook pin updates and test churn; still not per-value taint.

**D. Full provenance/taint tables + tokenized taint reset UX (schema v12 state + events
+ approval provenance).** Separate `relationship_taint_state`/`taint_events`, new
CLI/web reset gesture, labels on every card. Pros: richest model for M5. Cons:
duplicates the latch, large UI/API/migration/test surface, approval fatigue, roadmap
explicitly warns against full CaMeL/FIDES unless the tool surface grows; overkill for
one typed read tool. Rejected for Phase 4; revisit if M5 adds multiple tools/attachments.

**Chosen approach: C (B + schema v12 turn correlation + downgrade guard)**, combined
with exit-hardening workstreams: transparency/metadata audit, fuzz/seeded/chaos,
rusqlite advisory remediation + `cargo deny` CI, red-team exit evidence and stale-doc
cleanup. “Read/send separation” is enforced structurally: broker/tool code never gets
send authority; template egress after a sensitive read in the same turn is routed to
human approval; free text remains always held; connector worker never sees egress
content; ACP has no tools/templates; MCP stays read-only + deterministic template
selection.

**Schema downgrade rationale.** Phase 0/2/3 used schema/epoch bumps as policy
downgrade guards. Phase 4 changes policy semantics (sticky taint + turn read fence);
keeping v11/epoch 4 would let an older binary open the DB and skip the new holds. The
v12/epoch 5 bump is therefore a deliberate downgrade guard, justified by the new
`turn_message_id` correlation column.

## 4. Invariants and contract

### 4.1 Unchanged authority and structural send policy

- Free text from `HostAgentMcp`, `Broker`, or `Acp` is always held or denied; never
  sent without a human resolution; `LocalInteractive` requires exact local TTY gesture
  + precheck; `HumanApproval` is one local gesture on the exact stored draft hash. Rules,
  presets, reviewer verdicts, quick replies, taint labels, and connector grants never
  authorize free text. Reviewer remains tightening-only (`deny`/`ask`) and never runs on
  tainted/flagged turns or templates.
- Quick replies remain human-authored immutable exact text; auto-send only via
  deterministic `TypedTemplate` policy for `HostAgentMcp`/`Broker`, never ACP/local;
  caps/TTL/uses/no-refund/chain/pending/in-flight/Postbox fences unchanged. MCP remains
  exactly six tools; `AgentHandle` remains restricted; no new web mutation routes.
- Connector grants/worker protocol/vault/catalog/egress policy unchanged except for the
  turn-correlation column and taint-aware pre/post fences; one-use consume-before-execute
  and no-refund remain; worker never receives peer text, taint labels, or egress content.
- ACP sandbox/isolation and fail-closed macOS behavior unchanged; ACP has no tools,
  templates, connector/vault access, or send authority.

### 4.2 Taint/provenance labels (derived; no duplicate state table)

- **Peer content** (inbound envelope text/file metadata/link text) is always integrity
  `peer_untrusted` (leg A), even when heuristics return no flags. Detector flags add
  severity `hostile` for that message (best-effort EN/ID tripwire, not a classifier).
- **Persisted flags are authoritative evidence.** A single store helper defines
  “latest inbound” by insertion order (`ORDER BY rowid DESC LIMIT 1`); all helpers
  (`latest_inbound_context`, latest flags, turn id, sensitive-read fence) use it, not
  `created_at_ms`. For the latest inbound message, broker/ACP context and
  free-text/template policy use the stored `inbound_message_flags` row, unioned with
  current `assess_inbound(parts)` flags (union is tighten-only; stored flags must not
  disappear after reopen/detector config change, current detector may add flags). No
  inbound message → empty flags; an inbound message row with a missing/invalid flags row
  is `StoreError::Corrupt` (fail closed), never empty. Ingested messages persist flags
  computed with the configured detector(s); direct test inserts must write flags or
  expect closed corruption.
- **Conversation taint (sticky)** = the existing durable
  `relationship_flag_latches` row, set on flagged inbound. It is not cleared by a newer
  benign inbound; it stays set across broker/ACP/free-text/template/tool/auto-draft
  paths until cleared by the existing human compare-and-clear gesture (`flags clear` /
  web clear), by an explicit human local compose (`submit_local_draft`) whose expected
  latch snapshot matches, or by human approval **only when** the approval is a
  `flagged_inbound` hold directly tied to the latched message:
  `approval_clears_taint(trigger, approval_created_at_ms, latch_set_at_ms,
  approval_flagged_message_id, latch_flagged_message_id)` requires
  `approval.created_at_ms >= latch.set_at_ms` **and** equality between the linked
  flagged-message id snapshotted atomically at hold creation in
  `approval_taint_links(approval_id, flagged_message_id)` and the current latch's
  `flagged_message_id`, and the expected latch snapshot matches at commit. Hold
  creation uses `ApprovalTaintSource::Pinned(Option<&str>)` for broker/ACP/template
  runs (pinned `None` for an empty-turn run records **no** link, even if a flagged
  inbound arrives mid-run) or `ApprovalTaintSource::CurrentLatch` for unpinned MCP
  free-text holds. Approvals with
  `human_approval_required`/`reviewer_ask`/`reviewer_error`/`tainted_context`/
  `rule_of_two` triggers never clear the latch (they authorize only that one send);
  stale old pending drafts never clear a newer latch. Template auto-send/queue/drain
  never clears it. Clearing while latest inbound is still flagged does not re-enable
  automation (persisted latest-turn flags still hold). No TTL auto-clear, no new reset
  command. `approval_taint_links` (§5) is a small approval-link table, not a
  duplicate taint latch.
- **Sensitivity / read provenance**: `calendar.freebusy.read` output is
  `private_connector` (leg B) and inherently untrusted for control flow. The broker
  snapshots the triggering inbound message id once when loading its turn context
  (`turn_message_id` = latest inbound at run start, or the triggering envelope id for
  auto-draft/job) and threads it through connector consume and template invocation;
  it never re-resolves “latest inbound” for that run. A completed read is correlated by
  `connector_action_uses.turn_message_id` (nullable only for migrated legacy rows or
  direct store tests). “Sensitive read in turn” means a completed
  `calendar.freebusy.read` use for the relationship with `turn_message_id = pinned
  turn id`. Quick-reply uses also store `turn_message_id` (schema v12) for reservation/
  queue/drain fences. Failed/denied reads do not count. If the pinned turn is no longer
  the latest inbound at consume/reserve/queue/drain/post-execute time, the action is
  denied/hold/`turn_changed` and never auto-sends or deposits; this closes the
  run-mid-inbound race (C1).
  The legacy raw `FreeBusyProvider`/`StubFreeBusyProvider` path is synthetic and
  non-sensitive (values derived only from the request window); it is not a leg-B
  sensitive source. Sticky/hostile taint still blocks it; custom legacy providers are
  embedder/test-only and explicitly outside the production Rule-of-Two read fence
  (production CLI always installs the connector runtime; documented residual).
- **Egress** = any outbound message delivery or Postbox queue/deposit (leg C). Outbound
  content for `TypedTemplate` is fixed human text; free text requires human approval.

### 4.3 Pure core taint policy (`peergent-core::taint`)

New module (exported from `peergent-core`, no I/O/store deps):

```rust
pub enum TaintLeg { UntrustedInput, SensitiveAccess, ExternalEgress }
pub struct RuleOfTwoInput { pub untrusted_input: bool, pub sensitive_access: bool,
    pub external_egress: bool }
pub enum RuleOfTwoDecision { Allow, RequireHumanApproval, Deny } // count 0/1/2=Allow, 3=RequireHumanApproval
pub fn evaluate_rule_of_two(input: &RuleOfTwoInput) -> RuleOfTwoDecision;
pub enum HostileTaint { None, CurrentTurnFlagged, StickyConversationTaint, Both }
// closed label helper + whether hostile taint blocks automated sensitive reads /
// automatic template egress / auto-draft suppression reason code
pub fn hostile_taint_blocks_automated_sensitive_read(t: HostileTaint) -> bool; // true unless None
pub fn hostile_taint_blocks_template_autosend(t: HostileTaint) -> bool; // true unless None
```

Rule-of-Two truth table: 0–2 legs `Allow` (any two legs are permitted by the base
structural policy); all 3 legs `RequireHumanApproval` (never autonomous auto-send/deny
free text bypass). Hostile taint is **stricter than minimal Rule of Two** as a
tighten-only tripwire: when present, automated sensitive reads are denied before
plan/consume and automatic template egress is held/never auto-sent until human reset.
Core module also provides pure helpers used by daemon/store (`taint_reason_for` closed
codes) so labels cannot drift; no store/worker/network dependency.

### 4.4 Deterministic boundary rules

**Order/closed outcomes:**

1. **Connector/free-busy tool (broker)**:
   `ConnectorActionPolicyInput` gains `conversation_tainted: bool` (sticky latch) and
   keeps `flagged_inbound` (current-turn flags). `evaluate_connector_action` order:
   source Broker → relationship active → capability → `flagged_inbound` →
   `conversation_tainted` (new `ConnectorDenyKind::TaintedContext` code
   `tainted_context`) → grant integrity → revoked/expired/exhausted → action allowed →
   action validation/window. Both connector and legacy stub paths consult live store
   taint facts per query (current turn persisted flags ∪ current assessment, plus latch
   row). Deny before `client.plan`/consume so a tainted query never burns a grant use or
   calls the worker; post-execute fresh-clock re-check re-reads turn flags + latch +
   grant and discards slots if taint appeared mid-call (use outcome `failed`, no refund).
   Audit closed reasons: turn flags keep `flagged_inbound` (compat reason substring
   “flagged for prompt injection”); latch-only uses `tainted_context`.
2. **Broker context/auto-draft/templates**:
   - `latest_inbound_context` loads the latest inbound stored flags + message id,
     unions current assessment, and returns `tainted_context` (latch set). Broker/ACP
     `BrokerInput.inbound_flags` includes persisted flags; if latch set, broker prompt
     treats conversation as tainted without modifying the broker prompt template id
     (deterministic code still denies tools/templates; no prompt-anchor churn). Broker
     quick-reply list offered to the model is empty when `flagged_inbound || latch set`.
   - `maybe_spawn_auto_draft` suppresses before model work when current assessment
     flagged (existing reason `inbound_flags`) or latch set (new closed reason
     `tainted_context`, audited `broker_suppressed` with `flags` if any; no model call).
   - `TemplateInvocationInput` gains `conversation_tainted: bool`,
     `sensitive_read_in_turn: bool` and replaces the ambiguous `flagged_latched` field
     semantics with explicit `current_turn_flagged` (`inbound_flags` non-empty) +
     `conversation_tainted` (latch) + `pinned_turn_current` (or `turn_changed` deny).
     Order: source allowed → turn pin current check (`Deny TurnChanged` if pinned turn
     is no longer latest inbound) → availability lookup/deny →
     precheck → capability → availability state → inbound turn → current flags
     (`Hold FlaggedInbound`) → `conversation_tainted` (`Hold TaintedContext`) → pending
     approval deny → strict automatic chain deny → in-progress deny →
     `sensitive_read_in_turn` (`Hold RuleOfTwo`; no use consumed, no reservation) →
     `Send TypedTemplate`. `HoldTrigger` gains `TaintedContext` (`tainted_context`) and
     `RuleOfTwo` (`rule_of_two`); `CLOSED_APPROVAL_TRIGGERS`/`AgentHandle::closed_trigger`/
     setup trigger validators/UI/CLI labels updated. Hold paths use
     `hold_template_approval` with the matching trigger and closed safe reason;
     human approval then sends under `HumanApproval` as ordinary held draft (preserves
     provenance `choice_id`/`template_hash`).
   - `QuickReplyPolicyFacts` gains `sensitive_read_in_turn`; SQL facts load it from
     `connector_action_uses` joined to latest inbound message id. Store
     `reserve_quick_reply_use`, Postbox template queue commit and drain policy checks
     re-evaluate it inside the same transaction and mirror hold/deny behavior:
     `ReserveQuickReplyOutcome::HeldRuleOfTwo`, `QuickReplyBlock::RuleOfTwoHold`
     (code `rule_of_two`), `QuickReplyDispatchStatus::RuleOfTwoHold`. Race after a use
     was reserved: never deposit/send; cancel/mark failed per existing flagged-hold race
     pattern; no refund is introduced beyond existing semantics. Human-approved
     (non-template) Postbox queued drafts remain already-authorized and are not
     retroactively revoked by later taint (documented).
3. **Free-text untrusted submissions (MCP/broker/ACP)**:
   `SubmissionInput` gains `conversation_tainted: bool`; pre-review order: precheck →
   capability → LocalInteractive send → current flags (`Hold FlaggedInbound`) →
   `conversation_tainted` (`Hold TaintedContext`, skips reviewer) → reviewer config →
   triage. Sticky taint never adds an extra approval click (free text was already held);
   TaintedContext is the trigger when only sticky latch applies; audit `draft_held`
   carries `tainted_context`/`inbound_flags` closed fields; approval cards/CLI/web/MCP
   trigger labels show closed codes. Reviewer is skipped for tainted/flagged turns.
4. **ACP**: uses latest inbound persisted flags ∪ assessment and sticky latch in
   `submit_untrusted_draft`/draft hold; no tools/templates/send authority; sandbox and
   fail-closed behavior unchanged.
5. **MCP**: `peergent_send_draft choice_id` on a tainted conversation returns held
   `tainted_context` (or `rule_of_two` when a completed read is correlated to the same
   latest turn), no use consumed; free text unchanged. MCP still six tools; status
   fields unchanged (no sensitive/taint content). `peergent_pending` stays content-free.
6. **Audit/UI closed fields**: `connector_action_used` adds `turn_message_id`;
   `connector_action_denied`/`broker_tool_denied`/`broker_suppressed`/`draft_held`/
   template hold/deny audits use closed codes above and never include peer text,
   template text, calendar slots, secrets, or paths. Web/CLI approval cards keep
   showing the raw closed trigger code (consistent with existing
   `human_approval_required`/`flagged_inbound`/`reviewer_ask` rendering); JSON and card
   display both use the closed code; docs/TRANSPARENCY include the trigger-code legend.
   No raw prose in new fields.

## 5. Schema v12, migration, and store APIs

- `SCHEMA_VERSION = 12`, `POLICY_EPOCH = 5`, description `taint_aware_rule_of_two`.
  **Implementation order:** upgrade `rusqlite` to 0.44 first and make the full suite
  pass, then apply the v12 schema/store changes so failures are attributable.
- Fresh schema and v11→v12 migration (single immediate transaction; all existing
  tables/rows/audit preserved, no data loss; every migration arm v1..v11 chains
  `migrate_v11_to_v12`):
  - `ALTER TABLE connector_action_uses ADD COLUMN turn_message_id TEXT REFERENCES messages(id)`
    (nullable; existing rows NULL) + index
    `idx_connector_uses_turn(relationship_id, turn_message_id, outcome)`;
  - `ALTER TABLE quick_reply_uses ADD COLUMN turn_message_id TEXT REFERENCES messages(id)`
    (nullable; existing rows NULL) + index
    `idx_quick_reply_uses_turn(relationship_id, turn_message_id, outcome)`;
  - `CREATE TABLE approval_taint_links (approval_id TEXT PRIMARY KEY REFERENCES approvals(id) ON DELETE CASCADE, flagged_message_id TEXT NOT NULL)`
    (`IF NOT EXISTS` in migration; no rows backfilled for legacy approvals, so legacy
    approvals cannot clear a latch);
  - update `policy_meta` `policy_epoch=5`, `description=taint_aware_rule_of_two`.
  - Migration creates no grants/templates/uses/taint latch rows and no approval links
    for pre-existing approvals.
- **Shape check:** both `Store::open` and `open_read_only` require exact v12 + epoch 5
  and explicitly verify the v12 columns/table exist (`SELECT turn_message_id FROM
  connector_action_uses LIMIT 0` / `quick_reply_uses`, and `SELECT flagged_message_id
  FROM approval_taint_links LIMIT 0`), returning `StoreError::Corrupt` if missing. A
  v12/epoch-5 DB lacking any of them must fail closed.
- **Reverse-shape/downgrade:** fixtures reconstruct v11 by dropping indexes/columns
  (SQLite ≥3.55 supports DROP COLUMN) and restoring epoch 4/old description; `Store::open`
  must migrate that v11 shape back to v12, while `open_read_only` rejects v11 and a v12
  missing-column shape is rejected by both. Old binaries reject v12. Future-version
  tests move from 12 to 13. Update existing v11/epoch-4 assertions (store_contract,
  identity_store_v7, rule_ux_store_v8, m4_phase0/2/3_store) and add adapter hook
  v12-accept/v11-silent tests.
- Existing tables unchanged except the two turn columns/indexes and the new
  `approval_taint_links` table; `relationship_flag_latches` remains the single durable
  conversation-taint latch (no duplicate taint table); `inbound_message_flags` remains
  per-message evidence; both use rows now correlate to `turn_message_id`.
- Store APIs:
  - **Single turn helper:** `latest_inbound_message_id_conn(conn, rel)` =
    `SELECT id FROM messages WHERE relationship_id=? AND direction='inbound' ORDER BY rowid DESC LIMIT 1`.
    Used everywhere (latest flags, broker context, turn checks, sensitive-read fence);
    `created_at_ms` is display only. Add `Store::latest_inbound_message_id`,
    `Store::latest_inbound_message(rel) -> Option<StoredMessage>` / flags helpers with
    the same ordering.
  - `Store::latest_inbound_flags(rel) -> Vec<InboundFlag>`: no inbound → empty; inbound
    exists but `inbound_message_flags` row missing or corrupt JSON → `StoreError::Corrupt`
    (matches existing `latest_inbound_flags_conn`; never empty fail-open).
  - `Store::latest_inbound_state(rel)` returns `{message_id, flags}` (Joined rowid
    helper) for daemon fact loading; `Store::inbound_message_flags(message_id)` for
    pinned turn flags; `Store::latest_inbound_message_id` for turn pin/current check.
  - `Store::relationship_flag_latch` existing; add
    `Store::sensitive_read_in_turn(rel, turn_message_id: Option<&str>) -> bool` (SQL
    helper usable in transactions): resolves None to latest inbound id; EXISTS completed
    connector use for rel/action read/turn id. Add `turn_is_current_conn(conn, rel,
    turn_id: Option<&str>)`: compares `Option<latest inbound id>` to `turn_id`.
  - `consume_connector_action_use(grant_id, relationship_id, account_handle, action_id,
    turn_message_id: Option<&str>, worker_action_id, planned_hash, now)` runs all checks
    inside the Immediate transaction **before** incrementing uses or inserting a use row:
    existing grant/relationship/capability/action checks, then latest inbound flags
    (turn flags nonempty → `Denied(FlaggedInbound)`), latch
    (`Denied(TaintedContext)`), turn current (`Denied(TurnChanged)` when pinned turn !=
    latest inbound id; None only equals latest None), then revoked/expired/exhausted.
    No grant use is burned and no worker call happens on any denial. Foreign/unknown
    `turn_message_id` is a closed `Denied(TurnChanged)`, not StoreError/Corrupt. Insert
    stores `turn_message_id`; `ConnectorActionUse` exposes it. Post-execute recheck uses
    fresh store state (`turn_is_current`, latest flags, latch) and discards slots/finishes
    use failed when changed; closed reasons `flagged_inbound`/`tainted_context`/
    `turn_changed`.
  - `QuickReplyPolicyFacts` gains `sensitive_read_in_turn: bool`, `turn_message_id:
    Option<String>`, `turn_current: bool`, `conversation_tainted: bool` (latch),
    computed from one consistent snapshot reads (document sequence; reserve/queue/drain
    re-check inside their Immediate transaction). `quick_reply_policy_facts` is read-only
    snapshots; callers must not rely on it as a fence (store fence is authoritative).
  - Store enum additions (exact cause, no stale resolution):
    - `ReserveQuickReplyOutcome::{HeldFlagged (turn flags), HeldTainted (latch-only),
      HeldRuleOfTwo (sensitive read), Denied(DenyKind)}` where `DenyKind` adds
      `TurnChanged` (`turn_changed`) for pinned turn != latest inbound.
    - `QuickReplyBlock::{FlaggedHold, TaintedHold, RuleOfTwoHold, Denied(DenyKind)}` with
      codes `flagged_inbound`/`tainted_context`/`rule_of_two`/deny kind.
    - `QuickReplyDispatchStatus::{Allowed, FlaggedHold, TaintedHold, RuleOfTwoHold,
      Denied(DenyKind)}`.
    Exact store check order in reserve/queue-commit/drain: template/integrity/expiry →
    inbound turn → pinned turn current (use row turn id for queued; expected turn for
    reserve) → turn flags (`FlaggedHold`) → latch-only (`TaintedHold`) → pending deny →
    chain deny → in-progress deny (reserve only) → sensitive read in pinned turn
    (`RuleOfTwoHold`) → allow. Queue commit/drain do not re-check pending/chain for
    already-queued rows except existing logic (unchanged); add turn/taint/read checks.
    `reserve_quick_reply_use` gains `turn_message_id: Option<&str>` (daemon always Some;
    None resolves latest for direct store tests) and inserts into `quick_reply_uses`.
    `QuickReplyBlock::code()` maps new variants. Postbox queue commit (`commit_...`)
    returns `Rejected(QuickReplyUnavailable(block))` for new holds (not cancel), while
    drain reclassifies queued rows and cancels (`quick_reply_unavailable`) as today;
    post-reservation race marks use failed and never deposits (checkpoint wording in
    §10).
  - `hold_approval_atomic_for_source(approval, ApprovalTaintSource::{Pinned(Option<&str>), CurrentLatch})`
    (wrappers `hold_approval_atomic`, `hold_approval_atomic_for_turn`,
    `hold_approval_atomic_for_current_latch`) records a link in `approval_taint_links`
    only for `flagged_inbound` holds and exposes `approval_taint_link(approval_id)`;
    `resolve_approval` filters `expected_latch` through the link-equality check above.
  - `record_taint` not needed (latch rows exist); no new clear APIs.
- Migration/store tests: fresh v12/epoch5/read-only; v11 fixture with rows/audit migrated
  preserves rows and sets new columns NULL; future v13 reject; invalid epoch reject;
  reverse-shape v11 migrates on open and rejected read-only; v12 missing-column shape
  rejected both opens; latest ordering with equal/out-of-order timestamps; missing/
  corrupt flags row closed; latest flags/latch/turn sensitive-read queries; consume
  taint/turn atomic denials prove no use increment; reserve/queue/drain/rule-of-two
  fences concurrency; human-approved queued draft not revoked by later taint; existing
  schema pin updates in phase0/2/3/store tests + adapter hook tests.

## 6. Transparency & metadata-leak audit

- New `docs/TRANSPARENCY.md` with “Who can see what” tables for every surface:
  - direct Noise/TCP, iroh QUIC/TLS + n0 relay/discovery, Postbox relay/plain-TCP
    observer, ACP harness + provider proxy/contract, broker/reviewer provider,
    connector vault/worker/`calendar_http` provider, local CLI/web/MCP/adapters/hooks,
    OS/local filesystem/DB/audit.
  - For each: data class, who sees content, who sees metadata (IDs, timing, sizes,
    endpoints, paths, token/proxy URL, DNS/PKARR, routing/deposit IDs, invite fragment
    containing rel_id/identity/endpoints, web API path IDs behind a user reverse proxy,
    local status/doctor/audit fields), storage location, controls, residuals.
  - Explicit metadata-leak notes/gaps from audit subagent: web API IDs
    (`/api/peers/{peer}`, `/api/approvals/{id}`, `/api/templates/{id}`,
    `/api/pairing/sessions/{id}`) may appear in a user-configured proxy access log
    (`--public-url` trusts proxy); invite fragment carries rel_id/identity/endpoints;
    CLI/status/peer views expose local data dir/device/peer endpoints/IDs by design;
    MCP sees peers/endpoints/templates text/pending metadata; no peer content in
    audit/status/doctor by default; connector status counts only; ACP proxy token
    visible in proxy URL + mountinfo host paths; local same-UID/DB residual.
  - Link from README/SECURITY/THREAT_MODEL/ROADMAP; fix stale claims (five MCP tools,
    schema v9/only Phase 0, Phase 3 deferred, four fuzz targets).
- Automated transparency/metadata tests (explicit allowed-observer matrix):
  - Allowed by design: held draft text in human approval DTO/card
    (`/api/approvals`, CLI approval card/show) only; peer message text in human
    transcript/message DTOs and configured broker/reviewer/ACP prompts; template text
    in human template routes/CLI plus MCP `peergent_list_templates`; connector secret
    only in worker memory/outbound Authorization header; paths only in local CLI/error
    context where documented (never in connector diagnostics JSON).
  - Forbidden everywhere else: draft/peer/template/slot/secret/passphrase canaries must
    never appear in audit JSON, CLI `status`/`doctor` JSON, web `status`/`doctor`/`audit`
    verification, MCP `peergent_status`/`peergent_pending`/`peergent_audit_verify`,
    connector diagnostics, worker stderr/argv/env, or error strings. Add a focused Rust
    integration test covering both allowed-human surfaces (presence where intended) and
    forbidden surfaces (absence); keep existing connector/adapters canaries.
  - Existing relay plaintext-marker tests cited in docs as metadata-content evidence.

## 7. Fuzz / chaos / property hardening & supply chain

- **Fuzz targets** (`fuzz/`, workspace-excluded; cargo-fuzz 0.13.2/nightly installed
  locally): add
  - `sealed_envelope` — arbitrary UTF-8 into new public pure
    `peergent_crypto::validate_sealed_envelope(envelope, max_plaintext)` header/format/
    bounds validator shared by `open_secret` before KDF (no Argon2 per iteration);
  - `connector_frame` — arbitrary bytes into `peergent_connector::protocol::read_frame`
    + `Request::from_value`/`Response::from_value` (bounded max frame);
  - `calendar_response` — arbitrary bytes into new public pure
    `peergent_connector::backend::parse_freebusy_response_body(bytes, request_start,
    request_end)` (shared pure parser for strict JSON/bounds/normalization used by the
    backend after HTTP checks; no network);
  - `endpoint_url` — arbitrary UTF-8 into `peergent_connector::validate_endpoint_url`
    (scheme/host/port/path/dot-segment/ASCII validation only; DNS resolution is not
    fuzzed, covered by SSRF unit tests).
  Vault inner JSON: no public pure decrypt-free header validator exists; sealed envelope
  target covers crypto header and seeded connector tests cover vault/catalog malformed
  JSON (do not add a misleading vault fuzz target). Postbox: use a new sync public
  protocol helper only if the public serde decoders/validators are usable without tokio;
  otherwise keep existing `postbox_plaintext` target and add seeded frame/request/
  response loops in postbox tests (document exact coverage; no duplicate target).
  Add dependencies to `fuzz/Cargo.toml`, run `cargo +nightly fuzz build` and each target
  ≥60 s locally; record commit, runs, exec/s, coverage, 0 crashes/hangs/OOM artifacts in
  PROTOCOL §20 / red-team exit doc; keep targets stable-only excluded from CI.
- **Always-on seeded loops (stable CI)**: deterministic xorshift64 malformed/truncated/
  mutated vectors (no new crate) for: sealed envelope validator (crypto tests),
  connector protocol frames/requests/responses + vault/catalog bytes + calendar response
  body parser (connector tests), Postbox frame/plaintext/record (postbox tests if gap),
  plus property invariants for taint truth table and Rule-of-Two action boundaries
  (core tests, exhaustive + generated sequences). Seeded loops must never panic and
  always return closed errors.
- **Chaos/corruption tests**:
  - Connector vault/catalog: unwritable connectors dir (chmod 0500), truncated/corrupt
    vault/catalog, worker/socket/token stale dirs, read-only parent; fail-closed closed
    codes, no leftover temp/secret, no partial catalog marked fresh.
  - Store: truncated/corrupt SQLite and read-only parent dir fail closed; migration
    interruption/invalid future version; audit chain verify after reopen/migration;
    worker/vault crash-window already covered; document evidence in
    `docs/security/2026-12-30-m4-chaos-evidence.md`.
  - Do not add simulated ENOSPC requiring root/FUSE; use read-only directories/
    truncated files/injected invalid paths and state exact coverage honestly.
- **Supply chain (do this upgrade first before schema v12 work):**
  - Upgrade workspace `rusqlite` from 0.32 to `0.44.0` (cargo info verified:
    `libsqlite3-sys ^0.41.0` bundling SQLite **3.55.0**, MSRV 1.89 ≤ workspace 1.96;
    fixes RUSTSEC-2026-0459). Update Cargo.lock; fix API breakage; run full affected
    tests debug/release; record bundled SQLite version evidence (`PRAGMA
    compile_options`/`sqlite_version()` test or dependency tree proof).
  - Add `deny.toml` and make `cargo deny check` clean (advisories: vulnerability deny +
    unmaintained/yanked explicit policy; licenses: allowlist discovered from current
    deps e.g. MIT/Apache-2.0/BSD-2/3/ISC/Unicode-3.0/MPL-2.0/CC0? verify by running,
    no blanket allow-all; bans: wildcard deny, duplicate versions explicitly handled/
    warn only with documented reason; sources: crates.io only). Scope is workspace
    `Cargo.lock`; excluded `fuzz/Cargo.lock` (untracked) and `web/bun.lock` are not
    covered by cargo-deny — document scope and run `bun audit`/`cargo tree` evidence
    separately if feasible.
  - Add CI `supply-chain` job (checkout, Rust stable, `cargo install cargo-deny
    --version 0.22.3 --locked` or maintained action, `cargo deny check`; timeout 15m);
    keep existing test/web-e2e jobs. Optionally add local-only `scripts/fuzz-smoke.sh`
    (no nightly/cargo-fuzz in stable CI).
  - Record dependency delta (rusqlite 0.44/libsqlite3-sys 0.41.0/SQLite 3.55.0 +
    transitives) + advisory closure in exit evidence doc.

## 8. Docs, red-team exit evidence, and compatibility

- **PROTOCOL §20** “M4 Phase 4 — taint-aware Rule of Two & exit hardening”: taint labels,
  sticky latch semantics, schema v12/epoch5, turn correlation, boundary order, closed
  codes/holds, transparency/fuzz/chaos/supply-chain evidence, residuals. Add supersession
  notes to §6/§17.6/§18/§19 (and update schema/epoch pins there only where current-state
  text says exact values; historical design records stay historical with notes).
- **THREAT_MODEL**: new Phase 4 section with Rule-of-Two leg mapping, hostile-taint
  stronger-than-minimum policy, provider egress boundary (configured provider is an
  explicitly configured egress destination; calendar slots enter prompt only after grant
  and can never auto-send template after read), transparency link, updated H6/TOCTOU
  residuals (same-second/older binary downgrade guard closed by v12; multilingual flags
  still best-effort; no full IFC).
- **TRANSPARENCY.md** new; **README/SECURITY/ROADMAP/ADAPTERS/CHANGELOG/integrations
  READMEs** updated; fix stale five-tool/schema v9/Phase 3 deferred/“four fuzz targets”
  claims; `ADAPTERS`/integration hook pins move to v12/epoch 5.
- **Red-team exit report** `docs/security/2026-12-30-redteam-m4-exit.md` (redacted
  synthetic): H1–H8 baseline disposition + new hypotheses H9–H14 (quick-reply selection
  steering/taint; connector vault/worker/grant/SSRF; metadata leaks; ACP sandbox/egress
  and kill/restart; adapter env exposure; supply-chain advisory) with exact commands,
  tests/fuzz evidence, results, honest limits (no external audit, no real-model rerun if
  not performed, classifier deferred, macOS ACP fail-closed; M4 external-audit gate
  remains open). Do not mark M4 gate/tag complete.
- **Chaos evidence** `docs/security/2026-12-30-m4-chaos-evidence.md` listing each
  read-only/truncated/corrupt/restart test and observed closed failure behavior.
- Compatibility: protocol v3 wire/envelope unchanged; six MCP tools unchanged; no new
  web routes/CLI commands (existing `flags clear` remains the tokenized reset; approval
  UI labels new closed triggers); `peergent_status`/status/doctor fields unchanged except
  any closed trigger labels needed in approval DTOs (no secrets/paths/content); workspace
  version stays `0.1.0-alpha.3`; no tag.

## 9. Verification gates and test touchpoints

- **Core**: `taint` truth table (all 8 A/B/C combos; hostile taint helpers), updated
  `submission_policy` tests (TaintedContext skips reviewer; no extra click; free text
  never sends), `connector_action_contract` tests (TaintedContext order before grant,
  window etc), `quick_reply` contract tests (order/sensitive read hold).
- **Store**: `m4_phase4_store.rs` fresh v12/epoch5/read-only, v11→v12 migration preserves
  rows/audit and null column, future v13/invalid epoch reject, reverse-shape v11
  rejected, gating v11/4 in phase0/2/3/store/hook tests updated; latest flags/latch/
  sensitive-read facts; `turn_message_id` consume validation; atomic reserve/queue/drain
  RuleOfTwo fences, concurrency (one last use/read race), human-approved queued draft not
  revoked by later taint; corrupt flags JSON closed.
- **Daemon/broker**: `taint_flow.rs` / updated `broker_flow`, `inbound_defense_flow`,
  `template_flow`, `connector_flow`, `postbox_flow`, `acp_daemon` tests: sticky flag →
  benign inbound still suppresses auto-draft/denies connector+legacy tool/holds
  template/free-text; flags clear while latest flagged still holds; later benign/clear
  restores; persisted-detector flag survives reopen/ask/ACP; unflagged broker read →
  template selection holds `rule_of_two` with no send/queue/use consumed; tool denial
  burns no grant use; mid-call flag/latch discards slots and marks use failed; queued
  template + read/taint race never deposits; human approval delivers exact template;
  audit canary sweep (no peer/template/slot/secret text; turn_message_id present).
- **Transparency**: new/extended web/CLI/MCP canary tests for forbidden surfaces; docs
  link check.
- **Fuzz/seeded/chaos**: fuzz targets build + ≥60s each local 0 crashes/artifacts;
  always-on seeded malformed loops; chaos/read-only/truncated tests; evidence docs.
- **Supply chain**: `cargo deny check` clean; rusqlite upgrade tests; CI supply-chain
  job; no new unapproved dependencies.
- **Full gates (same as Phase 3 order)**: fmt; clippy local + 1.101 `-D warnings`; debug
  workspace tests; release workspace tests; web frozen install/typecheck/test/build;
  asset fallback/real; Playwright e2e; adapter smoke; check_links (stage new docs first);
  diff/secret/whitespace/unsafe scans; `cargo tree` normal no test-support; `cargo deny
  check`; fuzz runs; Windows check if environment allows (else document blocker);
  adversarial code review + delta review; commit/push PR #1; CI green; no tag.

## 10. Residual risks (explicit)

- Flags remain best-effort EN/ID deterministic tripwires, not an injection classifier;
  unflagged multilingual/adaptive prompt injection still reaches broker/ACP/provider
  context. Rule of Two contains consequences (no auto-send after sensitive read; no send
  without human) but cannot make model reasoning trustworthy; template selection steering
  on unflagged [A,C] paths remains within caps/TTL/chain/residual documented earlier.
- Taint is coarse (relationship-level latch + turn correlation + derived labels), not
  per-value information-flow tracking (CaMeL/FIDES rejected as overkill now); taint clear
  is the existing human tokenized latch gesture, human outbound/approval can clear it
  atomically; user social engineering/approval fatigue remains.
- Persisted flags/audit may be tampered with by a same-UID/local DB attacker; same-UID
  host/worker/ACP residual and keylogging/session theft remain outside the boundary.
- Calendar provider is an explicitly configured egress destination; slot data goes to
  the configured broker provider after grant; read→template auto-send is closed, but
  approved/human-reviewed free-text/held templates can still be sent by a human who
  approves them (approval is the permitted leg).
- Chaos tests cover unwritable dirs/truncated/corrupt files/restart paths (Unix chmod
  tests gated `cfg(unix)` and root-skip where chmod ineffective), not real kernel
  ENOSPC/power-loss or deterministic single-transaction migration interruption (no
  such claim); no external security audit performed (M4 exit gate external
  audit/bug-bounty item remains open); macOS ACP fail-closed and Phase 1b parked.
- **Linearization/check-then-network residual:** quick-reply dispatch/drain checks and
  direct network delivery are check-then-send/deposit (same as existing revocation
  race): a taint/read/turn change occurring after the pre-transport/drain check and
  before packet/relay write may still deliver one already-authorized message; queue
  commit/deposit fence is transactional at commit, but remote write happens after.
  Claim only “fences reject new auto-sends/queue commits/drain deposits at their
  transactional checkpoints”, not atomicity with network I/O.
- Legacy raw `BrokerOptions::with_freebusy` custom providers are embedder/test-only
  synthetic/non-sensitive and outside the production Rule-of-Two read fence; production
  CLI always installs `WorkerCalendar` (connector runtime) and uses stub only when
  connector mode off (stub data is synthetic/public, not sensitive).
- `fuzz/Cargo.lock`/`web/bun.lock` are outside `cargo deny` workspace scope; Bun/JS
  dependency advisories are only documented separately (no JS SBOM/audit gate claimed).
- Ui/CLI approval cards/JSON display closed raw trigger codes (`tainted_context`,
  `rule_of_two`, etc.) consistently; no new trigger-label localization beyond docs
  legend; stale UI eligibility helpers remain advisory display while daemon/store
  policy is authoritative (update where cheap; test server decisions).

## 11. Adversarial design review resolutions (binding, rev 2)

Design review 1 (security, `ses_d38541fcdffee2GZsUZjCfc1mu`): 1 Critical / 7 Important /
5 Minor. Design review 2 (feasibility, `ses_d38541fcdffd0GdhtusdKrfFiN`): 4 Critical /
8 Important / 4 Minor. All Critical/Important are folded above; dispositions:

| Finding | Resolution in rev 2 |
|---|---|
| C1 security / C2 feasibility: turn fence bypass by inbound arriving mid-broker-run | Broker snapshots `turn_message_id` once (trigger envelope id for auto-draft/job; latest inbound id for ask) and threads it through connector consume and template invocation; store `sensitive_read_in_turn(rel, pinned)` + `turn_is_current` fences; new `turn_changed` denial for pinned turn no longer latest at reserve/queue/drain/post-execute; `quick_reply_uses.turn_message_id` persisted; mid-run M2 test required (§4.2/§4.4/§5). |
| C1 feasibility: free-text/MCP/ACP didn't load persisted flags/latch | Single daemon/store fact loader (`latest_inbound_state` rowid DESC + latch) used by `submit_untrusted_core` (MCP/broker/ACP), `acp_draft`, `broker_draft_inner`, `maybe_spawn_auto_draft`; stored latest flags ∪ caller/current assessment; re-load facts after reviewer triage before `evaluate_post_review`; reviewer skipped on tainted; UI helpers use same facts where cheap; store fence authoritative (§4.2/§4.4). |
| I1/C3 latest inbound ordering inconsistent/wall-clock | One SQL helper `ORDER BY rowid DESC LIMIT 1` used by latest flags, context, turn id, read fence; `created_at_ms` display only; out-of-order timestamp test (§4.2/§5). |
| I2/#6 legacy stub & custom provider A+B+C | Stub provider explicitly synthetic/public, not a sensitive leg-B source; hostile taint still blocks it; custom legacy `with_freebusy` providers embedder/test-only outside production Rule-of-Two read fence; production CLI always connector runtime; documented residual + test (§4.2/§10). |
| I3 approval/local-send clears sticky taint | Only local compose (explicit new human message) or `flagged_inbound` approval tied to latched message (`created_at_ms >= latch.set_at_ms`) clears; stale/old/other-trigger approvals (`human_approval_required`, `reviewer_ask/error`, `tainted_context`, `rule_of_two`) never clear; tests added (§4.2). |
| I4/C4 missing flags row fail-open | No inbound → empty; inbound exists with missing/corrupt flags row → `StoreError::Corrupt`; direct test inserts must write flags; tests (§4.2/§5). |
| I5/#8 consume taint/turn race burns use | Taint/turn/flag/latch checks moved inside `consume_connector_action_use` Immediate tx before UPDATE; closed `Denied(FlaggedInbound/TaintedContext/TurnChanged)`; foreign/unknown turn id closed Denied(TurnChanged), never StoreError/Corrupt; no use burned/worker call on denial; post-execute fresh check remains; tests prove no increment (§4.4/§5). |
| I6 transparency canary allowed surfaces | Explicit allowed-observer matrix (human approval DTOs/cards, transcripts, template routes/MCP list, configured provider prompts) and forbidden surfaces sweep; tests assert allowed presence + forbidden absence (§6). |
| I7/#12 triggers & standing-rule suggestions | `HoldTrigger` adds `TaintedContext`/`RuleOfTwo`; `CLOSED_APPROVAL_TRIGGERS` (6), `hold_reason_for_trigger`/`hold_reason_for_code`, `AgentHandle::closed_trigger`, setup trigger validator, `standing_rule_suggestions` excludes both new triggers (shared helper/test); raw closed codes displayed consistently in cards/JSON with docs legend (no contradictory human-label claim) (§4.4). |
| #5 duplicate `flagged_latched` field | `TemplateInvocationInput` uses explicit `current_turn_flagged`/`conversation_tainted`/`sensitive_read_in_turn`/`pinned_turn_current`; `flagged_latched` removed/replaced (field, not just added); all constructors updated. |
| #7 store fence ordering/enums/overclaim | Exact reserve/queue-commit/drain precedence and distinct `HeldFlagged`/`HeldTainted`/`HeldRuleOfTwo`, `FlaggedHold`/`TaintedHold`/`RuleOfTwoHold`; `QuickReplyBlock::code` maps all; queue commit returns `Rejected(QuickReplyUnavailable(block))` (only drain cancels); linearization/check-then-network residual documented; no “never over network” claim (§5/§10). |
| #9 shape check/test cascade | Both opens verify v12 columns via `SELECT turn_message_id ... LIMIT 0`; reverse-shape v11 migrates on open, rejected by read-only; missing-column v12 rejected by both; all v1–v11 arms chain migration; future v13 tests; hook v12-accept/v11-silent tests; schema pin files enumerated (§5/§9). |
| #10 fuzz feasibility | Targets reduced to feasible pure APIs: `sealed_envelope` (new `validate_sealed_envelope` pre-KDF), `connector_frame`, `calendar_response` (new pure parser), `endpoint_url`; no misleading vault target; Postbox uses public serde validators/seeded loops only if feasible else seeded frame tests; DNS not fuzzed (§7). |
| #11 supply chain feasibility/order | rusqlite 0.44.0/libsqlite3-sys 0.41.0/SQLite 3.55.0 upgrade **first**; deny.toml explicit scopes (advisories, licenses allowlist, bans wildcard/duplicate policy, sources crates.io); scope excludes fuzz/Cargo.lock & web/bun.lock documented; CI job cargo-deny 0.22.3; bun audit evidence separately (§7). |
| Minor: reverse-shape wording | Rev 2 says v11 migrates on open, read-only rejects; missing-column shape rejected (§5). |
| Minor: `HeldFlagged` loses cause | New distinct HeldTainted/FlaggedHold/TaintedHold variants carry exact cause instead of re-reading stale facts (§5). |
| Minor: MCP guidance stale | Update `crates/peergent-mcp/src/lib.rs` instructions for sticky taint + read fence (no new tools/PII) and docs (§7/§8). |
| Minor: auto-draft persisted flags | `maybe_spawn_auto_draft` loads persisted latest flags ∪ assessment + latch; suppression reason `tainted_context`; job path same; audit closed (§4.4). |
| Minor: quick_reply_policy_facts snapshot wording | Document sequence reads; reserve/queue/drain are transactional fences (§5). |
| Minor: chaos claims | Unix-gated/root-skip read-only tests; no deterministic migration-interruption or ENOSPC claim; evidence doc lists exact coverage (§7/§10). |
| Scope/order oversized | Implementation plan splits ordered tasks: Task 0 rusqlite/deny spike; Task 1 core taint; Task 2 schema v12/store; Task 3 daemon/broker/approval/turn wiring; Task 4 Postbox/drain + UI/CLI/MCP labels/tests; Task 5 transparency/metadata sweep; Task 6 fuzz/seeded/chaos; Task 7 docs/red-team/exit evidence; Task 8 full gates/review/delta/commit/push CI. Single phase commit on branch after green gates (no tag). |
