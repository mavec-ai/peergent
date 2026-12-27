# Peergent M2 Task 2 — Broker wiring (design, as-built)

Status: **implemented**; this is the binding design for M2 Task 2 and builds on
`2026-12-27-peergent-design.md` and `2026-12-27-peergent-m2-iroh-design.md`. Scope is
limited to the second gated task of `docs/ROADMAP.md` M2: wire the existing broker agent
into the daemon, add `peergent ask`, optional auto-draft mode, and a consent-aware calendar
free/busy stub. ACP runtime, Direct mode, inbound heuristics and Postbox remain out of
scope. §6 records the post-review adjustments that shaped the final implementation.

## 1. Intent

M1 shipped a standalone `BrokerAgent` tool loop and the mediated draft pipeline, but the
daemon never called the broker. M2 Task 1 made peers reachable over iroh. Task 2 lets a
user's daemon turn an inbound peer message (or an explicit `peergent ask`) into a broker
proposal that goes through the same precheck → reviewer → hold/approve pipeline as any
other draft — with calendar free/busy access gated per relationship by an explicit
capability grant.

## 2. Goals, non-goals, anti-goals

**Goals**

- `Daemon` owns optional broker runtime configuration (`BrokerOptions`: model, raw
  free/busy connector, auto-draft flag, step budget).
- Optional **auto-draft** on newly accepted inbound envelopes: render the untrusted peer
  content, run `BrokerAgent`, and submit its proposed parts through the mediated pipeline.
  Strict mode holds the result for a human; Balanced mode can auto-send only through the
  existing cited-rule reviewer validation. Auto-draft runs detached after the ack.
- **`peergent ask --peer <id> --request <task>`** (daemon `Daemon::ask`): run the broker on
  demand using the peer's latest inbound message as context, submit the proposal through
  the pipeline, and print the mediated outcome.
- **Consent-aware free/busy tool**: the daemon wraps the calendar connector per broker run
  so every `calendar_freebusy` query re-checks that the relationship is `active` and its
  trust preset grants `calendar.freebusy.read` (default `restricted` does not). Denials and
  uses are audited. A deterministic synthetic stub connector is built in; real connectors
  (CalDAV/Google) remain M5.
- Human consent tool for trust presets: `Daemon::set_preset` and
  `peergent peers set-preset --peer <id> --preset <restricted|collaborator|trusted>`
  (interactive-terminal gated, audited).
- Guardrails: broker output is text-only; input sizes are capped; auto-draft is skipped
  for duplicates, when an approval is pending or `sending` for that relationship, when a
  run for that relationship is already in flight, when the last outbound message was an
  automatic broker reply (`auto_reply_chain`), when outbound volume hits the rate guard,
  or when the per-relationship automatic *attempt* budget is exhausted (counted from
  audits so no-reply/denied/failed runs cost budget too); errors are audited and never
  crash the serve loop or fail inbound delivery. Runs are pinned to the triggering
  relationship id, the clock is re-sampled inside the task with future timestamps clamped,
  and the reviewer receives the untrusted peer message and a `draft_origin` label
  (`broker_ask`/`broker_auto`) for broker drafts.

**Non-goals**

- No new transport/protocol fields or store schema migration (audit log records broker
  activity).
- No MCP tool changes (the host-agent surface stays the M1 safe tool set; broker is a
  daemon/CLI runtime feature; `peergent_status` only gains a `broker_mode` field).
- No real calendar connector, no ACP runtime, no automatic trust-preset escalation, no
  multi-turn autonomous conversations, no background scheduler.

**Anti-goals**

- The broker never bypasses precheck, reviewer validation, or human approval.
- A peer message (untrusted) must never be able to read calendar data without the
  relationship's capability grant, widen rules, or cause a send outside the pipeline.
- A revoked relationship must not receive a broker draft (checked before the run and
  re-checked by the tool provider and pinned pipeline).
- Auto-draft must not loop unboundedly, ping-pong between two daemons, or incur model
  calls when no broker is configured.

## 3. Approaches considered

1. **Wire broker inside `accept_inbound` with a daemon-owned consent wrapper (chosen).**
   `DaemonInner` holds optional `BrokerOptions`; `accept_inbound` triggers auto-draft after
   ack/store when enabled; a `ConsentAwareFreeBusy` adapter scoped to the relationship
   re-checks capability on every tool query and delegates to an injectable connector.
   Keeps the broker logic in one reusable module (`crates/peergent/src/broker.rs`), reuses
   the mediated draft pipeline for safety, and makes tests deterministic.
2. **Run broker in the CLI serve loop only.** Simpler daemon, but library callers and
   tests can bypass the behavior, and capability enforcement would be duplicated outside
   the daemon. Rejected.
3. **Let the free/busy connector itself take the relationship id and enforce consent.**
   Pushes policy into every connector and makes it easy for a future connector to forget
   the check. Rejected; the daemon always wraps connectors with the cap check.

## 4. Design

### 4.1 Broker runtime options (daemon + CLI)

`crates/peergent/src/broker.rs`:

```rust
pub struct BrokerOptions {
    pub model: Arc<dyn ChatModel>,
    pub freebusy: Arc<dyn FreeBusyProvider>, // raw connector (calendar source)
    pub auto_draft: bool,
    pub max_steps: usize, // default 6
}
impl BrokerOptions {
    pub fn new(model: Arc<dyn ChatModel>) -> Self; // StubFreeBusyProvider, auto_draft=false, max_steps=6
    pub fn with_freebusy(self, provider: Arc<dyn FreeBusyProvider>) -> Self;
    pub fn with_auto_draft(self, enabled: bool) -> Self;
    pub fn with_max_steps(self, max_steps: usize) -> Self; // clamped to >= 1
}
```

- `DaemonOptions` gains `pub broker: Option<BrokerOptions>` (default `None`) and
  `with_broker`. `DaemonInner` stores it. Existing constructors stay broker-free.
- `Daemon::broker_mode() -> &'static str`: `"off"` (no broker), `"manual"` (configured,
  auto-draft off), `"auto"` (configured + auto-draft on). Exposed as `broker_mode` in
  CLI `status`/`doctor` and MCP `peergent_status`.
- CLI environment:
  - `PEERGENT_BROKER_BASE_URL`, `PEERGENT_BROKER_MODEL`, `PEERGENT_BROKER_API_KEY`
    (OpenAI-compatible client, same validation/timeouts as reviewer).
  - If broker base URL is unset but the reviewer client is configured, the reviewer model
    client is reused for the broker (one model config in Balanced mode); otherwise the
    broker is off. An orphan `PEERGENT_BROKER_MODEL`/`PEERGENT_BROKER_API_KEY` without
    `PEERGENT_BROKER_BASE_URL` is a configuration error (never silently falls back). A
    reviewer base URL without `PEERGENT_REVIEWER_MODEL` keeps the existing reviewer error.
  - `PEERGENT_AUTO_DRAFT` (`1/true/yes/on` vs `0/false/no/off`/empty; trimmed,
    case-insensitive; other values are a configuration error) enables auto-draft; it
    requires a broker model (clear error otherwise), including reviewer-only fallback.
- `StubFreeBusyProvider`: deterministic synthetic connector (documented as a stub; real
  connectors are M5). For `end_ms > start_ms` it returns three contiguous intervals:
  first third busy, middle third free, last third busy (tiny spans collapse to fewer
  valid non-empty slices; zero/reversed windows return empty). Exported for tests/CLI
  default.

### 4.2 Consent-aware free/busy

`ConsentAwareFreeBusy` (private in `peergent/src/broker.rs`) implements
`peergent_llm::FreeBusyProvider` and wraps one `(daemon, relationship_id, peer_agent_id,
connector)` per broker run:

1. Re-read the relationship from the store by `relationship_id`. Require
   `state == Active` and `relationship.has_capability(Capability::CalendarFreebusyRead)`
   (which already denies `space_only` relationships). On denial: audit
   `broker_tool_denied` with rel id, peer id, tool, reason; return
   `LlmError::ToolDenied(reason)`. A lock-poisoned store fails closed with `ToolDenied`
   before the audit helper is reachable.
2. Reject windows with `end_ms < start_ms` (already rejected by `BrokerAgent` as
   `InvalidAction`) or span > 31 days (`ToolDenied`) before calling the connector; a
   zero-length window is allowed and returns whatever the connector returns (stub:
   empty).
3. Call the connector; cap returned slots to 256; audit `broker_tool_used` with rel id,
   peer id, tool, start/end, slot count (never slot contents); propagate audit errors as
   `ToolDenied` (fail closed). Connector errors propagate without a `broker_tool_used`
   audit.
4. Return slots to the broker transcript.

`LlmError` gains `ToolDenied(String)`.

### 4.3 Broker agent hardening (`peergent-llm`)

- `BrokerAgent::propose_reply` accepts only non-empty **text-only** parts
  (`Part::Text`); any file part is `LlmError::InvalidAction`. This prevents fabricated
  file descriptors from model output; the daemon still runs precheck/derived data
  classes/reviewer through the pipeline.
- `ReviewInput` gains `origin: &str`; the reviewer user prompt JSON gains `draft_origin`
  and the reviewer system prompt flags non-human origins (`broker_auto`, `broker_ask`)
  as machine-proposed from untrusted input and to be treated conservatively.
- Existing tool loop, step budget, `no_reply -> LlmError::NoDraft`, strict action parsing
  stay unchanged.

### 4.4 Inbound auto-draft flow

In `Daemon::accept_inbound`, after envelope verification, storage, audit and sending the
`ack`, `drop(conn)` (iroh lingers the ack) and, only when `inserted == true` and broker
`auto_draft` is enabled, spawn a detached task running
`auto_draft_inbound(&stored, &envelope)`. `accept_inbound` returns the `InboundMessage`
immediately; a slow model can never block accepting other peers' deliveries (which would
otherwise time out their 15 s ack), and broker failures never fail the inbound delivery
(ack already sent); they are audited. Duplicate inbound envelopes (`inserted == false`)
are acknowledged (`duplicate: true`), audited `message_duplicate`, and never enter the
auto-draft path.

`auto_draft_inbound`:

1. **Per-relationship in-flight guard** (`auto_draft_inflight: Mutex<HashSet<String>>`
   in `DaemonInner`, RAII guard cleared on drop): a concurrent automatic run for the same
   relationship is skipped with `broker_suppressed` `"in_flight"`. The clock is
   re-sampled with `now_ms()` after acquiring the guard (not carried over from accept
   time), so suppression windows and audits use the run's current time.
2. **Suppression guard** (pure helper `auto_draft_suppressed_reason(messages, audits,
   pending, rel_id, now)` for unit tests): skip with audit `broker_suppressed` if
   - an approval for this relationship is `Pending` or `Sending` (claimed for delivery)
     (`"pending_approval"`); the query is `list_approvals(None)`;
   - the most recent outbound message is an automatic broker reply — an audit
     `broker_drafted` with `rel_id` matching, `source == "auto"`, `outcome == "sent"`,
     and `message_id` equal to that message's id (`"auto_reply_chain"`); this prevents
     two-sided ping-pong auto-reply chains (at most one automatic turn per side after a
     human/proactive message);
   - outbound message timestamps within the last 10 minutes are >= 5 via core
     `check_rate` (`"rate_limit"`); or
   - automatic broker attempts for **this relationship** (`broker_drafted` /
     `broker_no_reply` / `broker_failed` audits with `source == "auto"` and the same
     `rel_id`) within the last 10 minutes are >= 5 via `check_rate` (`"rate_limit"`).
     This bounds paid model calls even when runs end in no_reply, tool denial, or error;
     other relationships have their own budget. The audit lookup is filtered in SQL with
     `Store::list_audit_by_events(&["broker_drafted", "broker_no_reply",
     "broker_failed"])` instead of loading the whole log. Constants
     `AUTO_DRAFT_WINDOW_MS = 600_000`, `AUTO_DRAFT_MAX_PER_WINDOW = 5`,
     `AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW = 5`.
   - Timestamps (outbound `created_at_ms` and audit `ts_ms`) are clamped with
     `.min(now)` before `check_rate`: `check_rate` ignores timestamps after `now`, so a
     clock step or an attempt that finished after a caller sampled its clock must still
     count inside the window.
3. Render `envelope.parts` as untrusted prompt context: text parts verbatim; file parts
   as `[file: <name> (<mime>, <size> bytes)]`; cap at
   `MAX_BROKER_PEER_MESSAGE_CHARS = 16_000` chars (UTF-8 boundary-safe with
   `\n[truncated]` suffix). The same rendering is used for `ask`'s latest-inbound
   context.
4. Call `broker_draft(peer_agent_id, &rendered, AUTO_DRAFT_TASK, source="auto",
   expected_relationship_id = Some(&stored.relationship.id))`. The triggering
   relationship id is pinned across the detached task: if the peer was revoked or
   revoked and re-paired before the run resolves the peer, the run fails closed
   (`RelationshipNotActive`, audited `broker_failed` for the triggering relationship)
   instead of using old context on a new link. `AUTO_DRAFT_TASK` asks for one concise
   helpful reply, calendar tool only when useful, and `no_reply` if nothing useful can
   be said.

### 4.5 `Daemon::broker_draft` and `Daemon::ask`

```rust
pub enum BrokerDraftOutcome {
    NoReply,
    Sent { message_id: String },
    Held { approval_id: String, reason: String },
    Denied { reason: String },
}
pub struct BrokerDraft { pub outcome: BrokerDraftOutcome, pub steps: usize }
```

`broker_draft(peer_agent_id, peer_message, task, source, expected_relationship_id:
Option<&str>)`:

- Requires broker config; else `DaemonError::Broker("broker model is not configured; set
  PEERGENT_BROKER_BASE_URL/MODEL (or PEERGENT_REVIEWER_BASE_URL/MODEL)")`.
- Validates task non-empty and <= `MAX_BROKER_TASK_CHARS = 4000` chars (UTF-8 chars);
  peer relationship must be `Active` **and** its id must equal
  `expected_relationship_id` when provided (auto-draft and `ask` always provide it).
  Callers pass already-rendered/truncated peer content; `broker_draft` only trims it
  (no second truncation marker). On failure the `broker_failed` audit is attributed to
  the expected relationship id.
- Snapshots rules for the relationship, builds `ConsentAwareFreeBusy`, and runs
  `BrokerAgent::with_max_steps(model, scoped_provider, max_steps)` inside
  `tokio::task::spawn_blocking` with `BrokerInput { peer_message, rules, task, now_ms }`.
- `LlmError::NoDraft` → audit `broker_no_reply`; return `BrokerDraft { NoReply, 0 }`.
- Other `LlmError` / join error → audit `broker_failed`; return `DaemonError::Broker...`.
- Success → re-sample `now_ms()`, call the internal `submit_draft_with_context` with the
  untrusted peer message, `origin` (`"broker_auto"` or `"broker_ask"`), and
  `expected_relationship_id = Some(rel_id)`. This feeds the peer message + origin to
  `ReviewInput` and pins the relationship so a revoke + re-pair during the blocking
  broker step cannot submit an old-context draft under a new link. On error audit
  `broker_failed` and return the error (e.g. revocation during run yields
  `RelationshipNotActive` and no approval). On success audit `broker_drafted` with rel
  id, peer id, source, steps, outcome status, plus `approval_id` (held) or `message_id`
  (sent); return `BrokerDraft`.
- Public `submit_draft` delegates to `submit_draft_with_context` with
  `peer_message = ""`, `origin = "human"`, and no relationship pin, preserving M1
  behavior. Reviewer-error holds in `submit_draft_with_context` re-read the relationship
  (state `Active` + pinned id match) before creating a pending approval, so revocation
  during a failing reviewer call leaves no pending approval.

`Daemon::ask(peer_agent_id, task)`:

- Requires broker config (checked first, so an unconfigured daemon reports "not
  configured" before peer lookup), an active relationship, and a non-empty task; resolves
  the peer once, uses that relationship's latest inbound stored message rendered as
  context (empty string if none), and calls `broker_draft(..., source="ask",
  expected_relationship_id = Some(&rel_id))`. Does not apply auto-draft suppression
  guards.
- CLI `peergent ask --peer <peer> --request <task>` prints JSON:
  `{"status":"held|sent|denied|no_reply", "steps":N, ...}` (same fields as `send` plus
  `steps`). No TTY gate needed: the result still flows through the mediated pipeline
  (Strict holds; Balanced requires valid rule citation); failure audits (`broker_failed`)
  are written for broker/pipeline errors.

### 4.6 Trust preset consent (`set_preset`)

- `Store::set_relationship_preset(peer_agent_id, preset, now) ->
  PresetUpdateOutcome::{NotFound, Inactive, Unchanged, Changed{relationship, previous}}`
  runs in one immediate SQLite transaction: re-reads the newest relationship inside the
  transaction (so a concurrent `revoke` cannot be overwritten by a stale read — this
  closes a cross-process TOCTOU), rejects `Revoked`/`Expired`, and only modifies
  `preset`/`revision`/`updated_at_ms` when the preset differs. No schema change.
- `Daemon::set_preset` maps `NotFound`/`Inactive` to `DaemonError` and audits
  `relationship_preset_changed` (`peer_agent_id`, `rel_id`, `old_preset`, `new_preset`)
  only for `Changed`. Idempotent when unchanged.
- CLI `peergent peers set-preset --peer <peer> --preset <restricted|collaborator|trusted>`:
  parse the preset *before* the TTY confirmation (invalid values fail clearly in non-TTY
  runs and humans are not prompted for invalid input), show the granted capability list
  in the `confirm_human` prompt, call the daemon, print peer JSON. Sensitive (grants
  capabilities) so TTY-gated and included in non-TTY tests.

### 4.7 Audit events (new)

`broker_tool_used` (rel_id, peer_agent_id, tool, start_ms, end_ms, slots),
`broker_tool_denied` (rel_id, peer_agent_id, tool, reason),
`broker_drafted` (rel_id, peer_agent_id, source, steps, outcome, plus `approval_id`
when held and `message_id` when sent),
`broker_no_reply` (rel_id, peer_agent_id, source),
`broker_failed` (rel_id, peer_agent_id, source, error),
`broker_suppressed` (rel_id, peer_agent_id, source="auto", reason ∈ pending_approval,
in_flight, auto_reply_chain, rate_limit),
`relationship_preset_changed` (peer_agent_id, rel_id, old_preset, new_preset).

### 4.8 Security / privacy analysis

- **Peer prompt injection → broker**: peer content is labelled untrusted in the broker
  system prompt; broker output is only a draft and runs through deterministic precheck,
  derived data classes, reviewer citation validation and approval; text-only parts. The
  reviewer receives the untrusted peer message and `draft_origin` (`broker_auto` /
  `broker_ask`) so the auto-send gate can see the injection source and treat
  machine-proposed drafts conservatively.
- **Calendar consent**: every tool call re-checks active + `calendar.freebusy.read` on the
  current relationship record; revoked/restricted peers get `ToolDenied` and no slots.
  Slot contents never enter audits. Window 31-day cap and 256-slot cap bound exposure.
- **Revocation / downgrade mid-run**: tool provider denies subsequent calls after
  revocation or preset downgrade; `submit_draft_with_context` re-reads the relationship
  (must be active and still the pinned relationship id) before/after the reviewer and
  before reviewer-error holds, so no approval/delivery occurs; every broker run (auto or
  `ask`) is pinned to the relationship id resolved before the run, so revoke or
  revoke + re-pair before/after the blocking broker step cannot submit an old-context
  draft under the new link.
- **Auto-draft cost/loops**: off by default; duplicate envelopes skipped; pending/`Sending`
  approval, in-flight run, auto-reply chain, outbound rate (5/10 min), and
  per-relationship automatic attempt budget (5/10 min from event-filtered audits, future
  timestamps clamped) suppress automatic broker runs; detached task after ack keeps the
  accept loop non-blocking; manual `ask` remains explicit.
- **Model privacy**: broker prompts include the untrusted peer message, rules and (with
  consent) free/busy slots, sent to the configured OpenAI-compatible model endpoint (same
  privacy note as reviewer; local model recommended).
- **Host agent boundary**: MCP tool surface unchanged (only `broker_mode` added to
  `peergent_status`); the host agent cannot change presets, trigger broker/calendar runs,
  or approve drafts; all draft outcomes still land in pending/approval or audited denial.

## 5. Test plan (as built)

- `peergent-llm`: broker rejects non-text parts; `ToolDenied` error variant renders.
- `peergent` unit tests (`src/broker.rs`; needed because the helpers are `pub(crate)`):
  `StubFreeBusyProvider` deterministic slots; suppression helper for pending/outbound
  rate/per-relationship attempt budget/future-timestamp clamping/auto-reply chain; prompt
  rendering with file metadata + UTF-8 truncation; `BrokerOptions` builder defaults;
  duplicate inbound envelope over a real Noise channel acknowledged `duplicate: true`
  without re-running the broker or holding a second draft.
- `peergent` integration (`tests/broker_flow.rs`; auto-draft runs detached, so tests poll
  for effects and accept on the sender's listener concurrently with auto-send):
  1. Restricted relationship denies `calendar_freebusy` (audit `broker_tool_denied`,
     `broker_failed`, no pending, model never sees slots; audit keys prove no slot
     contents); promoting preset to `collaborator` with `set_preset` allows the tool
     (audit `broker_tool_used`), broker drafts reply, Strict pipeline holds it, approve
     delivers to peer.
  2. `ask` uses latest inbound message as context, runs pipeline, returns `Held`, approve
     delivers; no auto-draft when disabled.
  3. Auto-draft suppression when a pending approval exists and while an approval is
     claimed as `Sending`; attempt budget bounds repeated failed runs (restricted +
     calendar tool) at 5 per window, and is per relationship (a two-peer test shows
     Carol's inbound still drafts after Alice's budget is exhausted); auto-reply chain
     test with two auto-draft daemons + reviewer auto-send stops after one automatic
     turn per side.
  4. Revocation during broker model call, during reviewer call, during a *failing*
     reviewer call, revoke + re-pair during a broker model call, and revoke + re-pair
     during the reviewer call (gated models make the pinned-relationship-id mismatch
     deterministic: no pending/delivery, `broker_failed` attributed to the old
     relationship id); no `broker_drafted`.
  5. Preset downgrade mid-run (connector downgrades after first query) blocks the next
     tool query and the draft (`broker_tool_used` once, `broker_tool_denied` once).
  6. Invalid/oversized freebusy window denied; empty/oversized task, missing broker,
     missing peer, revoked peer errors; `no_reply` audited.
  7. Reviewer sees peer message + `broker_auto` origin and allows a cited allow rule
     → auto-sent reply delivered to the peer.
  8. HTTP stub end-to-end: daemon with real `OpenAiCompatClient` broker + reviewer against
     a local OpenAI-compatible HTTP stub + auto-draft + collaborator preset + cited allow
     rule → inbound message triggers broker tool call + reply proposal + reviewer allow
     and auto-delivers a reply to the peer; request bodies prove slots, peer message,
     `draft_origin`, rules and draft flowed.
  9. `set_preset` changes revision/audit details/idempotency/revoked/unknown-peer
     rejection.
- CLI: `peergent ask` env config/error paths, `peers set-preset` validation-before-TTY and
  TTY gate, status `broker_mode` (`off`/`manual`/`auto`, reviewer fallback, orphan/boolean
  env errors); env cleanup in tests; MCP `peergent_status` includes `broker_mode`.
- Docs updated; 128 workspace tests, fmt/clippy/tests debug+release, independent
  subagent review.

## 6. As-built notes (post-review adjustments)

An independent design/plan review raised these items; all were addressed before
finalizing Task 2:

1. **Auto-draft amplification (Critical)**: added the per-relationship in-flight guard
   and the audit-derived automatic attempt budget (`AUTO_DRAFT_MAX_ATTEMPTS_PER_WINDOW =
   5` per 10 min), so `no_reply`/tool-denied/error runs no longer allow unbounded paid
   model calls.
2. **Two-sided auto-reply loop (Critical)**: added the `auto_reply_chain` guard (most
   recent outbound message was an auto-sent broker reply → suppress) with unit and
   two-daemon integration tests; documented residual behavior.
3. **Reviewer context (Important)**: `ReviewInput.origin` + `peer_message` are passed for
   broker drafts through private `submit_draft_with_context`; the reviewer prompt gains
   `draft_origin`; public `submit_draft` behavior is unchanged (`origin: "human"`, empty
   peer message).
4. **Accept-loop blocking (Important)**: auto-draft runs in a detached task after
   `drop(conn)`; tests poll and accept concurrently. A broker failure cannot fail the
   acknowledged inbound delivery.
5. **`set_preset` TOCTOU + relationship pinning (Important)**: preset updates moved into
   one immediate SQLite transaction (`Store::set_relationship_preset`); broker drafts pin
   the relationship id across the blocking step and `submit_draft_with_context` verifies
   it before/after review and before reviewer-error holds.
6. **CLI preset validation order (Important)**: `peers set-preset` parses the preset
   before the TTY confirmation and lists granted capabilities in the prompt.
7. **Minor**: double truncation removed; `broker_drafted` includes
   `approval_id`/`message_id`; `broker_tool_used` includes `tool`; MCP `peergent_status`
   includes `broker_mode`; orphan broker model/API-key env vars are rejected; CLI test
   helpers clear all broker/auto-draft env vars; docs (including the binding spec) updated
   to remove "broker not wired" statements.

An independent implementation review (`ses_d490e4569ffeiP63YlqfScVzie`) then found no
Critical issues and three Important defects in the auto-draft guard logic, all fixed
with tests:

1. **Attempt budget was global, not per relationship (Important)**: the suppression
   helper now takes `rel_id` and requires `detail["rel_id"] == rel_id` on attempt audits
   (and on the chain audit); a two-peer integration test shows one peer's exhausted
   budget does not suppress another peer's auto-draft.
2. **Stale accept-time `now` + `check_rate` ignoring future timestamps (Important)**:
   `auto_draft_inbound` now re-samples `now_ms()` after acquiring the guard, and the
   helper clamps outbound/audit timestamps with `.min(now)` so clock steps or
   just-completed attempts cannot escape the window; unit tests cover future timestamps.
3. **Auto-draft/`ask` not pinned from accept/entry to broker start (Important)**:
   `broker_draft`/`broker_draft_inner` take `expected_relationship_id`; auto-draft pins
   the triggering `stored.relationship.id` and `ask` resolves the peer once and pins it;
   mismatches fail closed (`RelationshipNotActive`) and failure audits use the pinned id.
   Added two deterministic gated-model integration tests (revoke + re-pair during the
   broker model call, and during the reviewer call) so both the entry and post-review
   `expected != peer.relationship.id` branches in `submit_draft_with_context` are
   exercised.
4. **Minors**: `pending_approval` suppression now treats `Pending` and `Sending`
   approvals as blocking (integration test holds an approval in `Sending` while a new
   inbound arrives); attempt-budget test replaces the fixed sleep with a retry on
   `in_flight` suppression; the weak `||` prompt assertion now checks the second run's
   request specifically; `Store::list_audit_by_events` filters broker audit events in SQL
   instead of scanning the whole audit log; post-submit audit-failure ordering is
   documented in code; docs wording aligned (`InvalidAction` vs nonexistent
   `invalid_broker_action`, stub slot shape, per-relationship budget, `ask` pin).

A focused re-review (`ses_d48fc4961ffeUolzh9I9EVjaqc`) confirmed the three Important fixes
are sound and raised three remaining Minors, all addressed: the clock is now sampled
after acquiring the in-flight guard (matching this spec); the revoke + re-pair tests use
a channel/condvar-gated model so the pinned-id mismatch branch is hit deterministically
(plus a second test for revoke + re-pair during review); the plan's helper signature
text was updated to include `rel_id`.
