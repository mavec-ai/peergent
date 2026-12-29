# Peergent M2 Task 4 — Direct mode (design)

> **SUPERSEDED by M4 Phase 0 (2026-12-29):** Direct mode is removed as an outbound
> policy. There is no Direct/Mediated send semantics; only `LocalInteractive` (exact
> human TTY send) or `HumanApproval` (one gesture on exact draft hash) can send, and all
> MCP/broker/ACP free text is held or denied. Stored `mode` is storage-only and hidden;
> CLI `peers set-mode`, web mode route/UI, and mode fields are removed. This document is
> historical for M2 Task 4 only; see
> `2026-12-29-peergent-m4-security-hardening-design.md` REV 3 and PROTOCOL §17.

Status: **implemented (historical; superseded by M4 Phase 0 — see note above)** (see §7 As-built notes and the reviewed implementation in
`docs/superpowers/plans/2026-12-27-peergent-m2-direct.md`), **amended by M2 Task 5**
(flagged-inbound model-origin drafts hold as `flagged_inbound` instead of direct send;
see `2026-12-27-peergent-m2-inbound-defense-design.md`). This is the binding design for
M2 Task 4 and builds on `2026-12-27-peergent-design.md`,
`2026-12-27-peergent-m2-iroh-design.md`, `2026-12-27-peergent-m2-broker-design.md` and
`2026-12-27-peergent-m2-acp-design.md`. Scope is limited to the fourth gated task of
`docs/ROADMAP.md` M2: an explicit, per-relationship, human-opt-in **Direct mode** for
teammates. Postbox remains Task 6; deterministic inbound prompt-injection defenses were
added by Task 5.

## 1. Intent

Mediated mode protects users by making every outbound draft pass deterministic precheck
→ (optional) reviewer → human hold/approval. For close teammates this can be too much
friction: the human wants their agent to exchange 1:1 messages directly. Muse Network
ships a default plan-coordination allowance, but Peergent keeps Strict-by-default as a
core promise. Direct mode is the honest, explicit escape hatch: a **lower security
tier**, **opt-in per relationship**, switched only by a human, clearly labelled
everywhere, and never assumed by re-pairing or by an agent.

Direct mode bypasses only the reviewer and the human hold/approval step. It does not
weaken the transport/crypto/integrity floor or the daemon's authority boundary:

- deterministic precheck (credential patterns, sizes, parts, file limits) still blocks
  unsafe drafts; links are **not** blocked by precheck in Direct mode (the `link` data
  class is a reviewer/rule input in Mediated, and reviewer/rule lookup is bypassed);
- Ed25519 signing, E2EE, envelope validation, one-live-link/generation pinning, revocation
  checks and audit logging still apply;
- automatic background broker replies (`broker_auto`) are **never** sent in Direct mode;
- MCP/host agents can submit drafts (they always could) but **cannot switch modes** and
  no MCP tool is added for it.

## 2. Goals, non-goals, anti-goals

**Goals**

- Add `RelationshipMode { Mediated (default), Direct }` to the core relationship model,
  persisted in SQLite schema v4 (`relationships.mode`), migrated transactionally from
  v1/v2/v3 with all existing rows defaulting to `mediated`.
- Human-only CLI `peergent peers set-mode --peer <id> --mode <mediated|direct>` with a
  strong interactive-terminal confirmation/warning, audited as
  `relationship_mode_changed` (peer, rel_id, old_mode, new_mode); invalid values fail
  before the TTY gate; re-applying the same mode is a no-op; revoked/expired relationships
  cannot change mode; unknown peers return `RelationshipNotFound`.
- Expose per-peer `mode` and `lower_security_tier` in CLI `peers list`/`status`/`doctor`
  peer objects and MCP `peergent_list_peers`; expose `direct_peers` count in CLI status
  (and doctor) and MCP `peergent_status`. Existing status fields stay unchanged.
- Enforce mode inside the daemon's single draft submission path
  (`submit_draft_with_context`) so every caller (CLI `send`, MCP `peergent_send_draft`,
  broker `ask`, ACP `ask_acp`, future UI) gets the same policy:
  - Direct: precheck → (chat.send capability guard) → sign envelope → deliver → store
    outbound message → audit `draft_sent` with `trigger: "direct"`, `mode: "direct"`,
    `origin` and `duplicate_ack`. No reviewer call, no rule lookup, no pending approval
    for benign turns. Exception (M2 Task 5): model-origin drafts (`BrokerAsk`/`AcpAsk`)
    whose latest inbound turn is deterministically flagged (including flags from an
    optional additive `InboundDetector`) hold as `flagged_inbound` for human approval;
    human/MCP drafts carry no peer context and are unaffected.
  - Direct with `origin == "broker_auto"`: never auto-sends; audited as `draft_blocked`
    (`reasons`, `mode: "direct"`, `origin: "broker_auto"`) and returns `Denied`.
  - Mediated: unchanged behavior (precheck → reviewer/strict hold → allow/hold/deny;
    broker/ACP origins continue to route through the reviewer).
- Auto-draft suppression: with auto-draft enabled and a Direct relationship, newly accepted
  inbound envelopes do not spawn broker work; the daemon audits `broker_suppressed` with
  `reason: "direct_mode"` (in `accept_inbound` when known, and defensively at the start of
  `auto_draft_inbound` / in the submit guard for the race where mode flips while a broker
  run is in flight).
- Manual broker/ACP `ask` remains available in Direct mode as a human-initiated draft: it
  goes through precheck and sends directly (no reviewer/hold) for benign turns, audited
  with the normal broker/ACP events plus `draft_sent` `trigger: "direct"`,
  `origin: "broker_ask"` / `"acp_ask"`. Flagged inbound turns hold as `flagged_inbound`
  (Task 5).
- Re-pairing creates a fresh relationship in `mediated` mode (Direct is never inherited
  across re-pairing); revoking ends delivery immediately (active check fails closed).
- Switching modes leaves existing pending approvals untouched (they stay in the inbox,
  inert, until a human explicitly approves/denies them; no automatic send). Sweeping mode
  back to `mediated` means subsequent drafts are reviewed/held again; direct sends never
  created pending approvals so nothing is queued for auto-send.

**Non-goals**

- No wire/protocol envelope format change (protocol version stays 2; mode is local policy
  state, not transmitted to the peer; the peer independently chooses its own mode).
- No new MCP tools and no mode mutation through MCP; `peergent_send_draft` schema is
  unchanged (direct behavior follows the relationship's mode; its description mentions
  this).
- No reviewer/classifier replacement. Task 4 originally shipped no inbound
  prompt-injection heuristics; M2 Task 5 later added deterministic inbound screening,
  force-hold, tool denial, and prompt/CLI labels (see the inbound defense spec).
- No automatic background sends in Direct (neither broker auto-draft nor any new queue).
- No change to mediated behavior, rule validation, approvals, transport, or pairing
  cryptography.

**Anti-goals**

- Direct mode must never be enabled implicitly: not by pairing, not by a config file,
  not by an environment variable, not by an MCP/agent request, and never across re-pair.
- A reviewer/hold bypass must never bypass precheck, signing, audit, revocation,
  one-live-link/generation pinning, or size/part limits.
- A compromised peer message must not trigger automatic outbound data in Direct mode
  (auto-draft suppressed; `broker_auto` hard-blocked in the submit path as defense in
  depth).
- Mode changes must not mutate trust presets/rules, silently deliver pending approvals,
  or rewrite audit history.

## 3. Approaches considered

1. **Per-relationship mode stored in the relationship row; daemon enforces in
   `submit_draft_with_context` with a dedicated direct delivery branch (chosen).**
   - Mode travels with the relationship through existing store/daemon APIs (`peer()`,
     `list_peers()`, status/MCP) and is transactionally updated like trust presets.
   - All draft producers converge on the daemon submission path, so policy cannot be
     forgotten by CLI/MCP/broker/ACP.
   - Requires schema v4 migration and updates to every relationship literal/test.
2. **Global daemon flag / env (`PEERGENT_DIRECT=1`) or CLI `--direct` per send.**
   - Rejected: not per-peer, easy to leave on, impossible to label per connection,
     bypasses relationship-scoped consent, and would make status/audit ambiguous.
3. **Skip reviewer in broker/ACP callers only, leaving `submit_draft` unchanged.**
   - Rejected: human/MCP `send` and future UI would diverge; policy lives in the wrong
     layer; MCP `send_draft` would still hold while `ask` sends direct; security review
     would have multiple code paths to audit.
4. **Keep reviewer but auto-approve with a rule in Direct.**
   - Rejected: still requires a model/rule citation and reviewer latency; Direct is
     explicitly the lower tier where the human accepts bypassing reviewer + hold.

## 4. Design

### 4.1 Core model (`peergent-core`)

Add to `crates/peergent-core/src/relationship.rs`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipMode {
    #[default]
    Mediated,
    Direct,
}
```

with `as_str() -> "mediated" | "direct"`, `Display`, `FromStr` (invalid →
`CoreError::InvalidMode`), and export from `peergent-core` (`lib.rs` + re-export from
`peergent`). Add `pub mode: RelationshipMode` to `Relationship`; `Relationship::new`
initializes `mode: RelationshipMode::Mediated`. Existing relationships loaded from
pre-v4 stores migrate to `mediated`.

### 4.2 Store schema v4 (`peergent-store`)

- `SCHEMA_VERSION = 4`.
- `relationships` table gains `mode TEXT NOT NULL DEFAULT 'mediated'` (fresh schema and
  `ALTER TABLE relationships ADD COLUMN mode TEXT NOT NULL DEFAULT 'mediated'` in
  `migrate_v3_to_v4`); `migrate()` chains v1→v2→v3→v4, v2→v3→v4, v3→v4; fresh v4 creates
  directly. Reopening a migrated DB is idempotent.
- `RelationshipRow`/`RELATIONSHIP_COLUMNS`/`upsert_relationship_conn` include `mode`;
  `into_stored` parses `RelationshipMode::from_str` (corrupt value → `StoreError::Core`).
- New `ModeUpdateOutcome { NotFound, Inactive(StoredRelationship), Unchanged(...),
  Changed { relationship, previous: RelationshipMode } }` and transactional
  `Store::set_relationship_mode(peer_agent_id, mode, now_ms)` mirroring
  `set_relationship_preset`: newest relationship for peer, reject revoked/expired, no-op
  if same mode, otherwise set mode + bump revision + updated_at in one immediate
  transaction. Never touches preset/rules/approvals.
- Existing v1/v2 migration tests assert mode defaults to `mediated`; add a v3→v4 migration
  test with both a normal and a revoked row, plus reopen idempotence and mode-setter
  store tests (change/unchanged/inactive/not-found/revision).

### 4.3 Daemon mode setter and policy enforcement (`peergent`)

- `Daemon::set_mode(&self, peer_agent_id: &str, mode: RelationshipMode, now: u64) ->
  Result<StoredRelationship, DaemonError>`:
  - Store outcome mapping matches `set_preset` (NotFound / Inactive / Unchanged / Changed).
  - On `Changed`: audit `relationship_mode_changed` with
    `{peer_agent_id, rel_id, old_mode, new_mode}`; return updated relationship.
  - On `Unchanged`: return relationship, no audit.
  - Human-only enforcement lives at the CLI/UI boundary (TTY); the daemon method itself
    is a library API used by tests and trusted local UI, same as `set_preset`.
- `submit_draft_with_context` takes a typed `pub(crate) enum DraftOrigin { Human,
  BrokerAsk, BrokerAuto, AcpAsk }` (`as_str()` for audit/reviewer text) instead of a raw
  `&str`, so the `BrokerAuto` guard is exhaustive and cannot be spoofed/mistyped by a
  future caller. Existing `submit_draft` passes `DraftOrigin::Human`; broker passes
  `BrokerAsk`/`BrokerAuto`; ACP passes `AcpAsk`. Flow:
  1. Resolve peer, require `Active` and matching `expected_relationship_id`.
  2. Run `precheck_parts`; on violation audit `draft_blocked` with
     `{rel_id, reasons, mode}` and return `Denied { reason }` (direct and mediated).
  3. If `peer.relationship.mode == Direct`:
     - if `origin == DraftOrigin::BrokerAuto`: audit `draft_blocked` with
       `{rel_id, reasons: ["automatic broker drafts are not sent in direct mode"],
       mode: "direct", origin: "broker_auto"}` and return `Denied`.
     - if `!peer.relationship.has_capability(Capability::ChatSend)` (e.g. `space_only`):
       return `DaemonError::InvalidRequest("relationship does not allow chat.send")`
       (fail closed, no send).
     - `send_direct_draft` re-reads the relationship immediately before signing/delivery
       and requires `active`, same relationship id, still `direct`, and `chat.send`
       (failing closed otherwise); builds the signed envelope
       (`build_signed_envelope`), delivers via `deliver_envelope`; on failure audits
       `draft_delivery_failed` with `{rel_id, origin, mode: "direct", error}` and returns
       the error (no outbound message stored); on ack stores the outbound message and
       audits `draft_sent` with `{rel_id, message_id, trigger: "direct", mode: "direct",
       origin, duplicate_ack}`; returns `Sent { message_id }`.
     - No reviewer call, no rules snapshot, no approval, no draft hash, no outbound rate
       cap (the auto-draft 5/10-min budget is suppression only).
     - Exception added by M2 Task 5: manual model-origin drafts (`BrokerAsk`/`AcpAsk`)
       whose latest inbound turn is deterministically flagged are held with trigger
       `flagged_inbound` (human approval) instead of direct send; human/MCP drafts carry
       no inbound flags and are unchanged.
  4. Else (Mediated): existing code unchanged (reviewer/strict hold, verdict validation,
     reviewer-allow delivery, downgrade/ask holds, reviewer-error holds, revocation
     re-checks).
- Revocation/generation pinning: the Direct branch runs after the initial active/pin
  check and has no blocking model step; `send_direct_draft` re-reads the relationship
  (active, same id, still Direct, `chat.send`) immediately before signing/delivery. A
  revoked/expired/re-paired peer or a concurrent Direct→Mediated switch fails closed
  before any send.
- Pending approvals: leave `resolve_approval` semantics unchanged; switching modes does
  not auto-resolve or auto-send any pending approval. A held approval created under
  mediated remains explicitly resolvable/deniable after a mode switch (human action).
- Doc comment on `submit_draft` updated to describe Direct mode and the Strict default
  for mediated peers.

### 4.4 Auto-draft suppression in Direct mode

Three layers of defense because auto-draft is detached:

1. `accept_inbound`: when `inserted && auto_draft_enabled()`, if
   `stored.relationship.mode == Direct`, do **not** spawn the broker task; append
   best-effort audit `broker_suppressed` with `{rel_id, peer_agent_id, source: "auto",
   reason: "direct_mode"}` at the inbound timestamp and continue.
2. `auto_draft_inbound`: at task start (after the in-flight guard), re-read the peer; if
   the relationship is still the same id and now `Direct`, audit `broker_suppressed`
   `reason: "direct_mode"` and return (covers mode switch between accept and task start).
3. `submit_draft_with_context`: the `origin == "broker_auto"` hard block above (covers a
   mode switch while the broker model call is in flight). Broker wrapper still audits
   `broker_drafted`/`broker_failed` as usual; no outbound message is delivered or stored.

Manual broker `ask` and ACP `ask_acp` keep their audit events (`broker_drafted`,
`acp_drafted`, etc.) and pass `origin: "broker_ask"` / `"acp_ask"` into the direct branch.

### 4.5 CLI (`peergent-cli`)

- New `PeersCommands::SetMode { --peer, --mode }`.
  - Parse via `RelationshipMode::from_str` **before** `require_tty`; invalid value:
    `invalid mode '<x>' (use mediated or direct)`.
  - Human confirmation via `confirm_human` with an explicit warning; for `direct`:
    `"Enable DIRECT mode (lower security tier) for peer <peer>: outbound drafts bypass
    reviewer and human approval; precheck, signing, audit, and revocation still apply;
    automatic background replies stay disabled"`. For `mediated`: clear label that
    outbound drafts are reviewed/held again. TTY gate covers non-interactive hosts.
  - Call `daemon.set_mode`, print `peer_json(&updated)`.
- `peer_json` adds `"mode"` and `"lower_security_tier": bool`.
- `status_json` adds `"direct_peers": count` (peers with mode direct); `doctor` inherits
  via `status_json`.
- Update CLI docs/help (`Peers` inspect comments) and `setup` text if needed; no command
  help text claiming mode changes are impossible—state human-only.

### 4.6 MCP (`peergent-mcp`)

- No tool additions. `tool_definitions` list stays the six M1 agent-safe tools; add
  `"peergent_set_mode"` (and similar) to forbidden-tools test.
- `tool_status` adds `"direct_peers": count` of live (non-revoked, non-expired)
  relationships with mode direct; `tool_list_peers` adds `"mode"` and
  `"lower_security_tier"` per peer (including historical revoked rows in the list, which
  still carry their recorded mode). `peergent_status` review_mode/broker_mode/acp_mode
  remain. CLI `status` computes `direct_peers` with the same live filter; CLI `peers
  list`/`status`/`doctor` peer JSON includes `mode`/`lower_security_tier`.
- `initialize.instructions` and `peergent_send_draft` description explain that drafts to
  Direct-mode peers are delivered directly after deterministic precheck (lower security
  tier; the human owner enabled it) while mediated peers still precheck/review/hold; the
  agent cannot approve drafts, change modes, change rules, or read raw inbox.
- Tests: existing MCP held-draft flow remains held (mediated default); new test: set peer
  mode direct via `a.set_mode`, spawn `b.accept_inbound` listener task, call
  `peergent_send_draft` via MCP → `status: "sent"` with message id, B stores message, A
  has no pending approvals; status `direct_peers` becomes 1 and list_peers shows
  `mode: "direct"` / `lower_security_tier: true`; unknown tool `peergent_set_mode`
  returns -32602; tool list has no set-mode tool.

### 4.7 Threat model delta

Direct mode is a user-visible lower tier (documented in `docs/THREAT_MODEL.md`,
`docs/PROTOCOL.md`, README, CLI warning, audit):

- Bypasses reviewer + human hold: peer prompt injection can steer outbound content or
  exfiltration directly within what the human's agent can send. Deterministic secret
  precheck, envelope limits, signing, E2EE, revocation/pinning and audit still apply.
- Mode is local-only: the peer does not see that this side is Direct; each side chooses
  its own outbound policy.
- Auto-draft is disabled in Direct, so untrusted inbound messages cannot trigger
  automatic outbound sends. Manual broker/ACP `ask` is human-initiated and sends directly
  in Direct for benign turns (audited with origin); flagged inbound turns hold as
  `flagged_inbound` (Task 5), but other untrusted content/links remain the main accepted
  residual.
- Pending approvals from before the switch remain inert until a human resolves them;
  approval resolution still requires human TTY and exact draft hash.
- Re-pairing resets to mediated; revocation fails closed immediately.
- No read/send separation or per-conversation container yet (M4); deterministic inbound
  flag screening / force-hold / tool denial landed in M2 Task 5, while taint-aware
  policy/Rule of Two, kernel sandbox + egress mediation, and the optional local
  multilingual classifier remain M4. Direct's blast radius is limited by the existing
  broker/ACP capability and precheck boundaries.

### 4.8 Audit events and invariants

- `relationship_mode_changed` `{peer_agent_id, rel_id, old_mode, new_mode}`
- `draft_blocked` `{rel_id, reasons, mode}` (precheck failures in either mode;
  broker_auto hard block includes `origin: "broker_auto"`, `mode: "direct"`)
- `draft_sent` `{rel_id, message_id, trigger: "direct", mode: "direct", origin,
  duplicate_ack}` (direct); mediated reviewer/approval triggers unchanged
- `draft_delivery_failed` `{rel_id, origin, mode: "direct", error}` (direct; mediated
  unchanged)
- `broker_suppressed` `{rel_id, peer_agent_id, source: "auto", reason: "direct_mode"}`
- Existing `broker_drafted`, `acp_drafted`, `approval_*` events unchanged.

## 5. Tests and exit evidence

- Core: default mode mediated, serde/display/fromstr roundtrip, invalid mode error, new
  relationship starts mediated.
- Store: schema v4 fresh; v1→v4, v2→v4, v3→v4 migrations with mode default mediated;
  idempotent reopen; `set_relationship_mode` change/unchanged/inactive (revoked and
  expired)/not-found/revision; upsert roundtrip preserves mode; corrupt mode text rejected
  as `StoreError::Core(CoreError::InvalidMode(_))`.
- Daemon (`crates/peergent/tests/direct_flow.rs`, plus existing suites):
  - default mediated unchanged (no reviewer → held);
  - human `set_mode` Direct audited/idempotent/revoked rejected/not found; revision bump;
  - direct send strict-mode no reviewer: end-to-end TCP delivery, stored outbound, audit
    `draft_sent` trigger direct, no pending approval, no reviewer call; switch back
    mediated → holds again;
  - direct delivery failure: audit `draft_delivery_failed` with `origin`/`mode: "direct"`,
    no outbound message stored, no pending approval;
  - direct precheck blocks secret (`sk-...`), audit `draft_blocked` with mode direct, no
    delivery/stored message;
  - direct `space_only`/missing chat.send guard fails closed (unit or integration);
  - direct revoke fails closed; re-pair creates mediated relationship (no inherited mode);
  - pending approval created in mediated stays pending/inert across mode switch, remains
    human-resolvable;
  - auto-draft enabled + Direct: inbound triggers `broker_suppressed` reason direct_mode,
    broker model not called, no reply, no outbound message;
  - auto-draft race: mode switches to Direct while broker model call is in flight →
    `broker_auto` blocked at submit, no send, audit `draft_blocked`;
  - manual broker `ask` in Direct sends directly end-to-end (precheck + origin audit);
  - ACP manual `ask_acp` in Direct sends directly (in `peergent-acp-mock` daemon tests).
- CLI: invalid `peers set-mode` fails before TTY with clear error; non-TTY gate error
  contains "interactive terminal"; `mode_change_prompt` unit test asserts the Direct
  warning copy and Mediated wording; integration test pairs via library, sets Direct,
  asserts `status`/`peers list`/`doctor` expose `mode: "direct"`,
  `lower_security_tier: true`, `direct_peers: 1`, then revokes and asserts
  `direct_peers: 0`.
- MCP: status `direct_peers` (0→1→0 after revoke), list_peers mode fields, forbidden
  set-mode tool, exact six-tool cap, MCP `send_draft` held default vs direct sent
  end-to-end, tools list unchanged.
- Verification: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --
  -D warnings`, `cargo test --workspace` debug + release, release build, CLI/MCP smoke;
  docs updated (`PROTOCOL`, `THREAT_MODEL`, `README`, `ROADMAP`, `CHANGELOG`, main design
  spec); independent implementation/security review subagent + focused re-review; CI
  green on `main`.

## 6. Known limitations / residuals

- Direct mode is intentionally lower security: no reviewer/hold, so outbound content can
  leak whatever the human's agent can access if driven by prompt injection; users must
  only enable it for trusted teammates. Deterministic flagged inbound turns still force
  human approval for manual model-origin drafts (M2 Task 5).
- Mode is local to this daemon; a remote peer's mode does not restrict what this side
  sends to it (and vice versa).
- No per-conversation read/send separation or inbound injection classifier yet (M4);
  M2 Task 5 deterministic screening forces flagged model-origin turns to human review,
  and auto-draft suppression remains the main guard against untrusted inbound → direct
  send. Multi-turn taint, Rule of Two, and classifier evaluation are M4.
- Pending approvals are not cleared on switch to Direct; they remain inert until a human
  resolves/denies them. Multiple pending approvals for a peer across a Direct period can
  exist from earlier mediated use.
- UI is CLI-only until M3 local web UI; mode change requires a TTY/authenticated UI.

## 7. As-built notes (post-review)

Implementation followed the plan; no Critical/Important code or security defects were
found by the independent implementation/security review. Changes made after the initial
implementation and in response to review findings:

- **Typed origin:** replaced the raw `&str` origin in `submit_draft_with_context` with
  `pub(crate) enum DraftOrigin { Human, BrokerAsk, BrokerAuto, AcpAsk }`; the Direct
  `BrokerAuto` guard is now an exhaustive enum comparison and audit/reviewer strings come
  from `as_str()`.
- **Pre-delivery re-check:** `send_direct_draft` re-reads the relationship immediately
  before signing/delivery and fails closed unless it is still active, the same
  relationship id, still `direct`, and grants `chat.send` (closes the small concurrent
  Direct→Mediated/revoke window before the first await).
- **Live `direct_peers`:** CLI `status`/`doctor` and MCP `peergent_status` count only
  live (non-revoked, non-expired) Direct relationships; revoked Direct history in
  `peers list`/`peergent_list_peers` still shows its recorded mode and
  `lower_security_tier` label.
- **Documentation accuracy:** corrected README/ROADMAP/spec wording so precheck is
  described as credential/size/part/file checks with links **not** blocked in Direct
  (link data class is Mediated reviewer input), no draft-hash/outbound-rate-cap claims
  for Direct, exact audit event names (`relationship_mode_changed`, `draft_sent` trigger
  direct, `draft_blocked` mode/origin, `draft_delivery_failed` origin/mode,
  `broker_suppressed` reason direct_mode), and qualified Mediated-only pipeline/rustdoc
  statements (`broker.rs`, `acp.rs`, main design spec).
- **Additional tests (195 total debug + release):** Direct delivery-failure audit and
  no-store; CLI `status`/`peers list`/`doctor` mode fields/live `direct_peers` and
  `mode_change_prompt` copy unit test; MCP exact six-tool cap and revoked
  `direct_peers` 0; store expired-row and corrupt-mode rejection; renamed v2 migration
  test for v3→v4 chain.
- **Verification:** fmt check, clippy `-D warnings`, 195 tests debug + release, release
  build, CLI/MCP smoke, link check, old-token grep, `git diff --check`; focused
  re-review after fixes confirmed all findings resolved.
