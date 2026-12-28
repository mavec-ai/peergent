# Peergent M3 Task 3 — Rule & Approval UX with Deterministic Core (design)

Status: **APPROVED after independent design/security review #1 and focused re-reviews
#2–#3** (round-1 I1–I11/M1–M10, round-2 N1–N2/M-N1–M-N9, and round-3 R3-M1–R3-M5
resolved in revision 4; re-review #3 verdict **APPROVED**, 0 Critical, 0 Important)
This is the binding design for M3 Task 3 (natural-language rule authoring with
deterministic validation and confirmation cards, per-connection setup options,
chat-native cited approvals, standing-rule promotion, and bounded ongoing jobs).
It builds on `2026-12-27-peergent-design.md`, `2026-12-28-peergent-m3-crypto-v3-design.md`,
`2026-12-28-peergent-m3-identity-lifecycle-design.md`, `docs/PROTOCOL.md`,
`docs/THREAT_MODEL.md`, and `docs/ROADMAP.md` M3 item 3. Review history and binding
resolutions are appended in §17.

## 1. Intent, goals, non-goals, anti-goals

**Intent.** Make Peergent's sharing rules and held-draft approvals usable by a person
without hand-writing JSON or remembering every flag, while keeping **all authority in
deterministic daemon code**. Natural language is only a *request* that produces an exact
structured preview; the model never gains new authority, can never approve a draft, and
can never create or widen a rule. The UX should carry Muse Network's strongest ideas
(conversational authoring, plain-language options, approval in conversation citing the
user's own words, bounded ongoing jobs) into Peergent's local-first, human-only control
plane, with the reviewable rigor Muse's closed cloud product cannot expose to users.

**Goals.**

1. **NL rule authoring → deterministic parsing → exact preview → explicit confirmation.**
   A human writes a bounded English or Indonesian rule request. A pure core parser maps
   it to exactly one structured scope or rejects it with a stable reason code (no LLM, no
   guessing). The daemon persists a *pending proposal* and renders a confirmation card
   showing exact effect, capabilities, data classes, expiry, canonical rule text, source
   message, quote hash, warnings, and proposal hash. **Nothing is active until** a
   separate confirmation message (explicit confirmation cue, bound to that proposal) and
   the exact card hash are verified and a human confirms.
2. **Per-connection setup questions with 2–3 narrow opt-in options.** `rules setup`
   generates 2–3 deterministic, bounded, plain-language pending options from a candidate
   pool tailored with what the daemon knows about the connection: options already covered
   by an active rule of the same effect are skipped/replaced, and pending approvals move
   protective `ask` options ahead of grant options; preset/mode/existing counts and the
   Direct-mode warning are shown on the card. Every option is a pending proposal; zero
   rules are created until one option (or an edited custom scope) is explicitly
   confirmed. **At most one setup option can ever be confirmed**; confirming one (or an
   edit rooted in one) atomically supersedes every other pending setup option.
3. **Chat-native approval with daemon-verified citations.** Held drafts are surfaced as
   full, sanitized cards in `peergent chat --peer <peer>`, `peergent pending` and
   per-approval prompts. Cards show the **entire exact draft** (never truncated below the
   precheck cap), `draft_hash`, data classes, trigger/reason, connection/IDs, and
   approve/deny/drop instructions. Approving requires one or more citations to the
   user's **own locally recorded messages** (an `approval_reply` or `chat_message`
   only; rule/setup/promotion messages are never approval consent). The daemon — never
   the caller or a model — verifies the message exists, belongs to the same
   relationship, is recent, is in the allowed human-consent kind, has no proposal reply
   binding, has affirmative approval intent without negation, and matches any approval
   reply binding. Invalid/unknown/peer/cross-context citations fail closed, audit the
   rejection, and leave the draft pending. There is **no citation-free approve path**.
   Chat refuses to act on an approval card not yet displayed in that session. Deny and
   Drop are always available without citations and never deliver.
4. **Repeated answers → standing-rule suggestion → two-step explicit promotion.**
   After repeated human approvals of the same draft scope, the daemon offers a read-only
   suggestion. It never creates a rule. Promotion creates a pending proposal bounded to
   the observed approvals' scope with a 7-day maximum expiry, shows the same confirmation
   card, and requires a separate explicit confirmation message. Any widening is rejected
   deterministically.
5. **"Rule as ongoing job" only as an explicit structured workflow.** Free-form NL rule
   parsing rejects workflow/trigger/schedule language. The only ongoing workflow is an
   explicit human-configured, TTY-confirmed **Reply-watch job**: on new inbound messages
   for one peer, ask the broker to draft a reply at most `max_triggers` (1..=10) times,
   before an expiry of at most 7 days. Its task text is fixed, its trigger is only a new
   inbound message, it never bypasses precheck/reviewer/rules/holds/Direct-mode/flags, and
   every trigger/suppression/exhaustion/cancellation is audited. A bounded, sanitized
   human audit view (`peergent audit list`, filterable by peer/event/job) makes that
   history visible without reading SQLite. There is no cron, arbitrary prompt, external
   connector, or follow-up loop.
6. **Reusable, testable architecture.** Pure parsing/validation/citation/hash/formatting
   logic lives in `peergent-core`; schema v8 and atomic state transitions live in
   `peergent-store`; orchestration/audit/broker integration lives in `peergent`; human
   TTY-gated cards and the chat surface live in `peergent-cli`. The six MCP tools are
   unchanged and expose no mutation path for rules, citations, proposals, approvals, or
   jobs.

**Non-goals (explicitly deferred; never silently approximated).**

- **No LLM/NLP rule interpretation.** The parser is a documented, deterministic phrase
  grammar; out-of-grammar text is rejected with guidance, never guessed. No model call is
  made for authoring or citations.
- **No web UI.** The human UI in this task is the CLI (`peergent chat`, `rules`, `jobs`,
  card renderers). The structured views/hashes/APIs are designed for reuse by the Task 4
  local web UI. No screenshots/browser a11y claims here.
- **No rule capabilities beyond outbound `chat.send`.** Data classes are exactly the
  daemon-derived `message`, `link`, `file`. Rules never grant `calendar.freebusy.read`,
  `file.share`, `space.*`, `memory.read`, or any peer capability; unsupported scope words
  are rejected. Existing trust presets remain the only capability grant path.
- **No in-place rule edit or silent widening.** Editing a pending proposal creates a new
  revision (new ID/hash) and marks the old one `superseded`; confirming the old card
  fails. Editing an existing active rule is delete + new preview + confirm, never an
  overwrite.
- **No time windows, recurring schedules, arbitrary triggers, or external actions in NL
  rules or jobs.** `RuleConstraints` remains in the structured model for compatibility but
  NL authoring does not parse time windows; schedule/workflow words are rejected. Jobs
  cannot run commands, call connectors, send without the normal pipeline, or run without
  new inbound triggers.
- **No automatic promotion, no auto-approval of held drafts from free text, no implicit
  "yes" inference in chat.** A free-text line such as "yes, go ahead" is stored as a user
  message that may be explicitly cited later, but chat never auto-approves an ambiguous
  card from free text; approval requires `approve <approval-id>` (the chat reply itself is
  the citation) or CLI `approve --cite <user-message-id>`.
- **No multi-device sync of citations, proposals, rules, or jobs.** As in Task 2, local
  stores are independent; rows reference the local relationship ID, and old-relationship
  citations/proposals fail closed after re-pairing.
- **No signing/wire/protocol change.** `PROTOCOL_VERSION = 3`, envelope formats, transport,
  pairing, and reviewer JSON remain unchanged; no legacy pre-rename tokens are introduced.
- **No remote control plane, hosted account, or telemetry.**

**Anti-goals.**

- Never auto-create a rule from natural language, repeated approvals, setup options, or
  job creation.
- Never let model-origin text (peer messages, drafts, reviewer/broker output, card text)
  act as a chat command, approval citation, or confirmation.
- Never accept a peer message ID, outbound auto-sent message, message from another
  relationship, message from a rule/setup/promotion consent context, forged timestamp,
  expired proposal, stale card hash, effect/scope/expiry widening, or unseen card in chat.
- Never add an MCP tool or MCP parameter that can approve, record user messages,
  propose/confirm/reject rules, create/cancel jobs, or stop the drop/deny paths.
- Never render untrusted draft/peer/request text into a terminal card without escaping
  C0/C1 controls, DEL, bidi controls/isolates, zero-width/format characters, line/paragraph
  separators and variation selectors; never truncate the authoritative draft text.
- Never silently convert absent expiry to permanent. Absent duration defaults to **24
  hours** (shown on the card); permanent requires an explicit permanent phrase or
  explicit `--permanent` on the structured command.

**Constraints.** Rust 1.96/edition 2024; `#![forbid(unsafe_code)]`; Apache-2.0; no new
crates/dependencies; no new MCP tools; SQLite schema `v8` (transactional v7→v8 migration);
protocol stays v3; cargo version stays `0.1.0-alpha.2`; no tag until the M3 exit gate.

## 2. Current state and gap

After M3 Task 2: structured `Rule` (`effect`, `capabilities`, `data_classes`,
`constraints`, `text`, `source_quote_hash`, timestamps) and `Rule::covers` exist;
`validate_verdict` deterministically rejects nonexistent/expired/non-covering allow-rule
citations; reviewer/broker/ACP pipeline, hash-pinned approvals with fenced claims,
approval inbox, `deny`, deterministic inbound defenses, audit hash chain, human-only CLI,
and six read/draft-only MCP tools exist.

Gaps versus Task 3:

- `rules set` accepts arbitrary capability/data-class strings and creates a rule after a
  generic "Create sharing rule" prompt that does not show the scope/expiry; no NL
  authoring, preview, pending proposal, edit/reject, or anti-widening validation.
- Approval resolution is citation-free (`resolve_approval(id, bool, reason)`), there is
  no local human-message journal, no affirmative/negative intent check, no rejection
  audit for bad citations, and no distinct `drop` path.
- There are no per-connection setup options, no standing-rule suggestions, and no
  human-readable sanitized approval/rule cards (only raw JSON).
- Broker auto-draft is a daemon-wide env flag, not an explicit per-connection bounded
  workflow; there is no `ongoing_job` record, trigger budget, job expiry, or job audit.
- Schema v7 has no user messages, rule proposals, or ongoing jobs tables.
- UI tests cover helper prompts/JSON mapping but not confirmation-card contents,
  sanitization, chat command routing, or stale-card behavior.

## 3. Muse Network comparison and design consequences

From `docs/research/2026-12-27-muse-network-deep-dive.md`:

| Muse pattern (observed/public) | Peergent adaptation (this task) | Deliberate difference / cost |
|---|---|---|
| Conversational permission setup after connecting; 2–3 plain-language options; user answers in own words; final plain-English card must be allowed | `rules setup` yields 3 bounded pending options; custom edits use deterministic NL parser; every result is a full structured card; confirmation needs a separate confirmation message | Deterministic phrase grammar, not an LLM; unsupported phrasing is rejected rather than guessed. Cost: narrower input language, mitigated by clear help. |
| Permissions page default empty; "Add permission" routes to chat | Active rules remain empty until confirmed; `rules setup`/chat is the authoring path; `rules set` stays as an advanced structured editor with an exact card | No web permissions page until Task 4; CLI cards are the current UI. |
| Rules can be standing permissions or ongoing jobs (e.g., watch schedule and flag gaps) | Standing permissions are bounded expiring rules; ongoing work is only the explicit Reply-watch job with fixed trigger/task, max 10 triggers, <=7 days, full audit | No external connectors/cron/autonomous side effects yet; such requests are rejected in NL rule authoring and documented. |
| Held messages go to main agent; release only when it cites something the user actually said; daemon verifies the cited message is the user's; approvals happen in chat to avoid popup fatigue | Local `user_messages` journal; approval card in chat; user replies `approve <id>` (that line is the citation) or CLI cites a stored user message; daemon verifies provenance/recency/intent/reply binding; approve-once never creates a rule | Peergent has no main-agent conversation loop; the human directly replies in `peergent chat`. The model cannot call the resolution API. |
| Allow once / task / site / always choices in cards; design against banner blindness | Card offers only cited `approve` once, `deny`, `drop`; no "always" button; standing rules need repeated-answer suggestion + separate preview + confirmation; pending-suppression/rate limits and no pop-up loop remain | Standing-rule promotion is intentionally two-step and bounded (7-day max), so fewer one-click conveniences. |
| Mislabeling risk (reviewer saw wrong relationship label on card) | Every card binds peer display name + agent ID + relationship ID + proposal/approval ID + hash; confirm re-reads the live relationship and exact proposal | Cards are longer by design. |

## 4. Threat model delta and safety invariants

**Assets added:** user-authored message journal (consent evidence), rule proposals
(pending policy intent), ongoing job definitions/trigger budgets, and the integrity of
confirmation cards/hashes.

**New adversaries / abuse paths and mitigations:**

1. **Prompt-injected model/peer tries to get a rule or approval.** Peer messages never
   enter `user_messages`; reviewer/broker/ACP text never enters `user_messages` or chat
   input; only human CLI/chat calls `record_user_message`. MCP has no tool for messages,
   proposals, confirmations, approvals, jobs, or rule mutation. Card/peer/draft text is
   data: the chat parser reads only typed user lines, never card content. A model cannot
   manufacture a citation ID that verifies because rows are created only by the daemon
   through the human surface and carry relationship/kind/timestamp/hash checks.
2. **Fabricated or misused citation.** Verification fails closed for: unknown ID, peer
   message ID (different table/ID namespace), wrong relationship, future timestamp,
   older than 14 days (approval) or outside the 5-minute confirmation window (rule
   confirmation), empty/oversized/control text, missing affirmative/confirmation cue,
   any negation cue, duplicate/too many citations (>3), or a citation replying to a
   different approval/proposal. Rejections are audited with reason codes/IDs, never text.
3. **Stale/mutated/widened rule card.** Proposal hash covers all policy/content fields
   (domain-separated SHA-256 over a pinned canonical JSON payload, §6.1); confirm
   compares the hash supplied by the reviewed card and re-validates against the stored
   `scope_limit` and current wall clock. `scope_limit` includes **effect**, capabilities,
   data classes, maximum expiry and whether permanent is allowed; changing ask→allow,
   adding a class/capability, extending expiry beyond the limit, permanent when
   disallowed, or any temporary expiry over `now + 365 days` is rejected with
   `scope_widened`/validation errors. Editing/setup refresh/setup sibling confirmation
   supersedes old proposals atomically; double-confirm cannot happen (conditional
   pending→confirmed transaction that also re-checks the relationship is still active).
   Confirmation freshness is checked against the daemon's wall clock at confirmation
   time; CLIs re-sample time after human input.
4. **Open-ended or runaway authority.** NL rules only use `chat.send` + derived data
   classes; missing duration defaults to 24h; temporary rules max 365 days (enforced for
   proposals, low-level writes, and explicit `RuleExpiry::Temporary`); permanent is
   explicit; promotion max 7 days and limited to observed approved scope; setup options
   are 7/7/30/14/14 days and at most one may be confirmed; jobs max 10 triggers and 7
   days, no cron/arbitrary prompt. Rules with unsupported scope/capability/workflow words
   are rejected, not truncated. Low-level `set_rule` takes an explicit `RuleExpiry`
   (`Temporary(ms)`/`Permanent`) so omission cannot create a permanent rule.
5. **Terminal/card injection.** Text rendered in human cards passes a shared sanitizer
   that escapes every C0/C1 control, DEL, ESC (so ANSI CSI/OSC cannot form), bidi
   controls/isolates (U+061C, U+200E/200F, U+202A–202E, U+2066–2069), zero-width/format
   characters (U+00AD, U+034F, U+180B–U+180F, U+200B–200D, U+2060–206F, U+FEFF,
   U+FFF9–FFFB, tag characters U+E0001/U+E0020–E007F, and the other Cf ranges listed in
   §11), variation selectors (U+FE00–FE0F, U+E0100–E01EF), and line/paragraph separators
   (U+2028/U+2029), rendering them as visible `\u{xxxx}` escapes. Authoritative draft/rule/quote/request text is
   **never truncated** (drafts are precheck-bounded at 8,000 chars); only non-authoritative
   metadata (display names, reasons, audit lines) is length-bounded with `[truncated]`.
   JSON output remains `serde_json` escaped. Tests cover ANSI, controls, RLO/LRO/isolates,
   zero-width chars, U+2028/U+2029, variation selectors, truncation boundaries, and a
   long draft with a sensitive suffix that must be displayed in full with `Draft hash`.
6. **Approval fatigue / accidental consent.** No auto-approval from free text; explicit
   `approve <approval-id>` or CLI cited approve; chat requires the live approval card to
   have been displayed in-session (matching `draft_hash`) before `approve`/`deny`/`drop`;
   no one-click permanent rule; suggestion is read-only and excludes flagged/error holds
   and active deny-rule scopes; setup creates no rules and allows one confirmation;
   drop/deny available without justification; `pending` shows cards by default (with
   `--json` escape hatch); existing pending-approval suppression and auto-draft rate
   limits still apply (jobs count against the same attempt/message budgets).
7. **Job abuse.** Only explicit `jobs create` (human CLI, TTY card) creates a job;
   creation requires broker configured + active Mediated relationship + no other active
   job; bounds validated; trigger claim is an atomic conditional update; every actual
   model attempt consumes exactly one trigger; Direct mode/flags suppress before claim
   and do not consume; pending/in-flight/chain/rate-limit suppression happens before
   claim and does not consume; cancellation/expiry/exhaustion are terminal; no trigger
   occurs for duplicate inbound envelopes or pre-existing messages. Each job run still
   goes through precheck, reviewer, rules, and hold/approval exactly like `broker_auto`
   (origin `broker_auto`; never direct-sends).
8. **Residuals (honest).** A human with a PTY can still be tricked by social engineering
   or malware in the same OS account; citation verification proves the cited message is a
   locally recorded human message in an approval-consent kind with affirmative wording,
   not that the human was not deceived. Deterministic intent detection is lexical
   (documented lists), so paraphrases without a cue are rejected (fail-closed annoyance,
   not bypass). A generic `chat_message` citation (e.g. "ok, send it") may be cited for
   more than one approval in the same relationship within the 14-day window; this is the
   explicit "recent message/original request" design, while `approval_reply` messages are
   reply-bound to one approval. The local SQLite DB remains trusted local state; an
   attacker who can write it directly is outside the threat model (same as rules/approvals
   today). Local LLM-less parsing cannot understand arbitrary natural language. No
   multi-device sync. Card rendering sanitization is for terminal safety, not a guarantee
   against a compromised terminal.

## 5. Core deterministic model (`peergent-core`)

New modules `rule_authoring.rs` and `citation.rs`; export from `peergent-core`. Rule
fields/serde JSON are unchanged; all new fields are local state only.

### 5.1 Bounds and canonical types

- `RULE_CAPABILITIES = [Capability::ChatSend]`.
- `RULE_DATA_CLASSES = ["message", "link", "file"]` (derived classes only, declared in
  canonical order **`message`, `link`, `file`**). Every valid rule scope must include `message`
  (all drafts carry it); `link`/`file` imply message coverage and the card states that a
  rule with `message, link` also covers plain-text drafts.
- `MAX_RULE_REQUEST_CHARS = 500`, `MAX_RULE_TEXT_CHARS = 500`,
  `MAX_USER_MESSAGE_CHARS = 2000`.
- `MIN_RULE_TTL_MS = 60_000`, `MAX_RULE_TTL_MS = 365 * 24 * 3600 * 1000`,
  `DEFAULT_RULE_TTL_MS = 24 * 3600 * 1000`.
- `MAX_APPROVAL_CITATIONS = 3`, `MAX_CITATION_AGE_MS = 14 * 24 * 3600 * 1000`,
  `RULE_CONFIRMATION_MAX_AGE_MS = 5 * 60 * 1000`.
- `PROMOTION_RULE_TTL_MS = 7 * 24 * 3600 * 1000`; setup candidate TTLs are 7 days
  (allow options) and 30/14 days (ask options) as defined in §6.2.
- `MAX_JOB_TRIGGERS = 10`, `MAX_JOB_TTL_MS = 7 * 24 * 3600 * 1000`,
  `MIN_JOB_TTL_MS = 60_000`.
- `format_utc_ms(ms) -> "YYYY-MM-DDTHH:MM:SS.mmmZ"` pure UTC formatter (no chrono).

Canonical `RuleScope` fields: `effect`, `capabilities` (exact one `[chat.send]`),
`data_classes` (non-empty canonical order, subset of supported, contains `message`),
`constraints` (default none), `expires_at_ms` (optional), `text` (canonical rule text).
`canonical_rule_text(effect, data_classes)` produces exactly:
`"Allow chat.send for data classes: message, link on this connection."` (and `Deny ...`,
`Require approval (ask) ...`) — expiry is a separate field and card line. `Rule.text`
created through proposals is this canonical text; `Rule.source_quote_hash` is the source
user message quote hash.

`user_quote_hash(relationship_id, text) = "sha256:" + hex(sha256(
"peergent/user-quote/v1\0" || u32_be(rel.len) || rel || u32_be(text.len) || text))`.

`normalize_supported_data_classes(input: &[String]) -> Result<Vec<String>,
RuleValidationError>` is the single normalization helper for CLI structured input:
trim/lowercase each entry, deduplicate, reject unknown classes, add `message` when
`link`/`file` is present, and return canonical order `message, link, file`. Empty input
or an input yielding no classes → `empty_data_classes`.

### 5.2 NL rule request parser

`parse_rule_request(text: &str, now_ms: u64) -> Result<ParsedRuleRequest, RuleAuthoringError>`
pure, no I/O, bounded by `MAX_RULE_REQUEST_CHARS` after trim. Normalization: Unicode NFKC,
lowercase, collapse whitespace; word-form replaces non-alphanumeric with spaces. Errors
carry a stable `code() -> &'static str` and human guidance.

Grammar (documented in CLI/help/PROTOCOL; English + Indonesian phrases; word-boundary
matching, not substring):

1. **Effect** (exactly one category; conflicts are rejected):
   - `allow`: positive cues `allow`, `auto send`, `automatically send`, `auto reply`,
     `izinkan`, `bolehkan`, `kirim otomatis`, `balas otomatis`.
     A cue immediately negated by `never/do not/don't/not/jangan/tidak` is not a positive
     allow cue.
   - `deny`: `deny`, `block`, `never allow`, `never send`, `do not send`, `don't send`,
     `refuse`, `tolak`, `blokir`, `larang`, `jangan kirim`, `jangan izinkan`.
   - `ask`: `ask me before`, `ask before`, `always ask`, `require approval`,
     `require my approval`, `hold for approval`, `tanya aku dulu`, `tanya saya dulu`,
     `selalu tanya`, `minta persetujuan`, `butuh persetujuan`.
   Zero matches → `missing_effect`; more than one category (e.g. "deny links, allow
   messages", "never allow links and allow messages") → `ambiguous_effect`.
2. **Scope / data classes** (must have at least one; unsupported words rejected):
   - `message`: `message(s)`, `text(s)`, `plain text`, `chat`, `reply`, `replies`,
     `pesan`, `teks`, `balasan`, `obrolan`.
   - `link`: `link(s)`, `url(s)`, `tautan`, `pranala`.
   - `file`: `file(s)`, `attachment(s)`, `lampiran`, `berkas`.
   - all: `anything`, `everything`, `any content`, `all content`, `apa saja`,
     `semua konten`, `semua isi` → request all three classes.
   - If `link`/`file` is requested, `message` is added (required by rule coverage);
     order is canonical `message, link, file`. No class cue → `missing_data_classes`.
   - Unsupported scope/capability cues anywhere → `unsupported_scope`: `calendar`,
     `kalender`, `memory`, `memori`, `space`, `spaces`, `ruang`, `contact`, `contacts`,
     `kontak`, `email`, `surel`, `location`, `lokasi`, `camera`, `kamera`, `microphone`,
     `mikrofon`, `password`, `credential`, `kredensial`, `money`, `payment`,
     `pembayaran`, `purchase`, `beli`. Phrases such as "share files" or "file sharing"
     are ordinary allow/ask/deny + `file` data-class requests (the only capability is
     still `chat.send`). The literal capability token `file.share` (checked in the
     normalized raw text before word splitting) is rejected as `unsupported_scope`;
     `token` checks for other `*.` capability names (`calendar.freebusy.read`,
     `memory.read`, `space.*`, `task.propose`, `chat.read_history`) use the same
     literal-token check.
   - Workflow/trigger/schedule language → `unsupported_workflow` (directs to `peergent
     jobs create`): `watch`, `monitor`, `every`, `daily`, `hourly`, `weekly`, `schedule`,
     `scheduled`, `recurring`, `cron`, `remind me`, `follow up`, `pantau`, `setiap`,
     `harian`, `mingguan`, `jadwal`, `terjadwal`, `berulang`, `ingatkan`, `tindak lanjut`.
   - Time-window language → `unsupported_schedule`: `weekday(s)`, `weekend(s)`,
     `between`, `hari kerja`, `akhir pekan`.
3. **Expiry** (at most one form; conflicts rejected):
   - Permanent (explicit): `permanent`, `permanently`, `no expiry`, `never expires`,
     `never expire`, `without expiry`, `until i remove it`, `until removed`, `selamanya`,
     `permanen`, `tanpa kedaluwarsa`, `tidak kedaluwarsa`, `sampai saya hapus`,
     `sampai aku hapus` → `expires_at_ms = None`, basis `permanent`.
   - Relative duration regex on normalized text:
     `\b(for|during|selama|untuk)\s+(\d{1,4})\s*(minutes?|mins?|menit|hours?|hrs?|jam|days?|hari|weeks?|minggu)\b`.
     More than one match → `conflicting_expiry`; converted ms must be within
     `[MIN_RULE_TTL_MS, MAX_RULE_TTL_MS]`, computed expiry must be `> now` and at least
     `MIN_RULE_TTL_MS` away.
   - Absolute: `(until|sampai|hingga)\s+YYYY-MM-DD(?:T HH:MM[:SS]Z)?` (normalized lowercase
     `t`/`z`; date-only means valid through that UTC day, i.e. exclusive expiry at
     `00:00:00.000Z` next day; datetime is the exclusive instant). Invalid calendar
     dates/times → `invalid_expiry`; more than one absolute/duration/permanent form →
     `conflicting_expiry`; past/too-soon → `already_expired`/`expiry_too_short`; span
     above 365 days → `expiry_too_long`.
   - No expiry phrase → default 24h (`expires_at_ms = now + DEFAULT_RULE_TTL_MS`, basis
     `default_24h`). If unparsed residual expiry words remain (`for`, `until`, `sampai`,
     `hingga`, `forever`, `selama`) with no parsed form → `unsupported_expiry` (never
     silently default when the user attempted a duration).
   - "always" in effect phrases (`always allow`, `always ask`) is not an expiry cue;
     only `permanently`/`permanent`/`no expiry`/`never expires` etc. mean permanent.
4. **Build result.** Returns `ParsedRuleRequest { effect, capabilities:
   [ChatSend], data_classes, constraints: default, expires_at_ms, expiry_basis,
   rule_text: canonical_rule_text(...) }`, then `RuleScopeLimit` equal to the parsed
   scope including `effect` (`effect`, `capabilities`, `data_classes`, `expires_at_ms`,
   `allow_permanent = basis == Permanent`). The parser output is re-validated by
   `validate_rule_proposal`.

`RuleAuthoringError` codes: `empty_request`, `request_too_long`, `control_character`,
`missing_effect`, `ambiguous_effect`, `missing_data_classes`, `unsupported_scope`,
`unsupported_workflow`, `unsupported_schedule`, `unsupported_expiry`,
`conflicting_expiry`, `invalid_expiry`, `already_expired`, `expiry_too_short`,
`expiry_too_long`. All variants implement `Display`; tests assert codes.

### 5.3 Rule validation and anti-widening

`validate_rule_fields(capabilities, data_classes, constraints, expires_at_ms, text,
now_ms) -> Result<ValidatedRuleFields, RuleValidationError>`:
- capabilities non-empty, no duplicates, each supported (`ChatSend` only) → else
  `empty_capabilities`/`unsupported_capability`/`duplicate_capability`;
- data classes non-empty, no duplicates, each in `{message,link,file}`, canonical order,
  must contain `message` → else `empty_data_classes`/`unsupported_data_class`/
  `duplicate_data_class`/`missing_message_class`;
- text trimmed, non-empty, `<= MAX_RULE_TEXT_CHARS` scalar values, no control characters
  (`char::is_control`) → `empty_text`/`text_too_long`/`control_character`; pre-existing
  database rules longer than 500 chars (from older versions) remain readable/listable/
  usable and are still handled by ACP/reviewer defensive truncation, but no new
  proposal or `set_rule` write may exceed 500 chars;
- constraints: if both window bounds exist `start < end`; window start must be `<`
  effective end (`min(window_end, expires)` when expiry exists) → `invalid_time_window`;
- temporary expiry: if `expires_at_ms = Some(e)`: `e > now` (`expired`) **and**
  `e <= now + MAX_RULE_TTL_MS` (`expiry_too_long`, saturating/checked); if window end
  exists it must be `> now` (`expired`). This 365-day cap applies to every non-permanent
  rule write (proposal or `set_rule`), closing the far-future mutation loophole;
- returns canonicalized fields.

`validate_rule_scope_against_limit(proposal, limit, now_ms)` used by
`validate_rule_proposal`:
- calls `validate_rule_fields`;
- **effect must equal `limit.effect`** → else `scope_widened {field:"effect", attempted,
  allowed}` (an `ask` setup option can never be mutated to `allow`);
- capabilities ⊆ `limit.capabilities`; data classes ⊆ `limit.data_classes`
  (canonical order) → else `scope_widened {field, attempted, allowed}`;
- expiry (exhaustive cases; no unreachable branch):
  - limit `expires_at_ms = Some(max), allow_permanent = false` (bounded temporary
    limit): proposal must have `Some(e)` with `e <= max` (narrowing to a shorter
    temporary expiry is allowed); `None` → `permanent_not_allowed`;
  - limit `expires_at_ms = Some(max), allow_permanent = true`: proposal may have
    `Some(e)` with `e <= max` (narrowing allowed) or `None`/permanent;
  - limit `expires_at_ms = None, allow_permanent = true` (permanent-only limit):
    proposal must have `None`/permanent **only**; any finite `Some(e)` is rejected as
    `scope_widened {field:"expiry"}` (the user must re-author a fresh preview to choose
    a finite duration; a permanent-scope limit cannot be converted to a temporary grant
    through this path);
  - limit `expires_at_ms = None, allow_permanent = false`: invalid/unsatisfiable limit;
    any proposal is rejected as `scope_widened {field:"expiry"}`;
  - every accepted temporary `Some(e)` still passes `validate_rule_fields`
    (`now < e <= now + MAX_RULE_TTL_MS`);
- basis consistency: `Permanent` ↔ `expires_at_ms = None`; `default_24h` requires
  `expires_at_ms = Some(created_at_ms + DEFAULT_RULE_TTL_MS)`; `explicit` requires
  `Some`; invalid → `invalid_expiry_basis`;
- text must equal `canonical_rule_text(proposal.effect, proposal.data_classes)` for all
  proposals (parser/setup/promotion/edit); mismatch → `invalid_rule_text`;
- `expires_at_ms <= now` → `expired` (proposal can no longer be confirmed).

`Daemon::set_rule(peer_agent_id, effect, capabilities, data_classes, text,
source_quote_hash, expiry: RuleExpiry, now)` takes an explicit
`RuleExpiry { Temporary(expires_at_ms), Permanent }` (no `Option` omission; all existing
callers/tests update `None → Permanent`, `Some(t) → Temporary(t)`). It calls
`validate_rule_fields`; invalid capabilities/data classes/text, temporary expiry past or
over 365 days, or invalid window fail with `DaemonError::RuleValidation`. The CLI
`rules set` path requires exactly one of `--expires-in-hours > 0` (<= 8760) or
`--permanent`, maps it to `RuleExpiry`, canonicalizes data-class input via
`normalize_supported_data_classes`, and renders `render_structured_rule_card` before
TTY confirmation.

### 5.4 User messages, citations, and deterministic intent

`UserMessage { id: "umsg_<uuid>", relationship_id, peer_agent_id, kind, text,
created_at_ms, reply_to_approval_id: Option<String>, reply_to_proposal_id: Option<String> }`.
Kinds: `chat_message`, `approval_reply`, `rule_request`, `rule_edit_request`,
`rule_confirmation`, `setup_request`, `promotion_request` (serde snake_case). IDs come
from the daemon, never callers. `validate_user_message_text`: original text trimmed
(no NFKC rewrite), non-empty, `<= MAX_USER_MESSAGE_CHARS` scalar values, control chars
allowed only `\n`/`\t` (stored; renderer escapes them). `quote_hash()` uses
`user_quote_hash`.

**Consent contexts (binding, closed rules).** Approval citations accept **only** kinds
`approval_reply` and `chat_message`, never with a proposal reply binding. The two kinds
have closed target rules:

| kind | `reply_to_approval_id` | `reply_to_proposal_id` | Rule confirmation |
|---|---|---|---|
| `approval_reply` | **required** `Some(approval_id)` | must be `None` | n/a |
| `chat_message` | must be `None` (generic) | must be `None` | n/a |
| `rule_request` / `setup_request` / `promotion_request` | must be `None` | must be `None` | n/a |
| `rule_edit_request` | must be `None` | **required** `Some(previous_proposal_id)` | n/a |
| `rule_confirmation` | must be `None` | **required** `Some(proposal_id)` | required |

`chat_message` is the human journal entry for an original request or recent free-text
message (e.g. "Yes, go ahead and send that"); it is always generic/unbound and may be
reused across approvals (reuse policy §7.2). `approval_reply` is a reply to exactly one
approval (chat `approve <id>` / `deny` / `drop` or typed CLI confirmation) and **must**
carry `reply_to_approval_id = Some(approval_id)`; an unbound `approval_reply` fails
`missing_approval_binding`, and a bound one for another approval fails `reply_mismatch`.
`rule_request`, `rule_edit_request`, `rule_confirmation`, `setup_request`,
`promotion_request`, any message with `reply_to_proposal_id = Some(...)`, or an approval
kind bound to another approval is rejected with `wrong_kind`/`reply_mismatch`, even if
its text contains an affirmative cue. `record_user_message` enforces this table before
inserting: `approval_reply` without `reply_to_approval_id`, `chat_message` carrying any
reply binding, or a rule/setup/promotion kind carrying an approval binding is rejected
with `DaemonError::InvalidRequest` (and wrong/missing proposal bindings for edit/
confirmation are rejected the same way). Rule confirmations accept only
`rule_confirmation` with `reply_to_proposal_id == Some(proposal_id)`.

Deterministic lexical intents (pure core, word-normalized, padded phrase matching):
- Negative cues (any → negative): `no`, `not`, `never`, `dont`, `don't`, `do not`,
  `deny`, `denied`, `reject`, `drop`, `cancel`, `stop`, `hold`, `wait`, `not yet`,
  `nope`, `tidak`, `jangan`, `tolak`, `batal`, `hentikan`, `tunggu`, `belum`, `gak`,
  `nggak`, `enggak`.
- Approval affirmative cues: `approve`, `approved`, `allow`, `send it`, `send this`,
  `send that`, `send the draft`, `go ahead`, `yes`, `ok`, `okay`, `confirm`,
  `confirmed`, `proceed`, `do it`, `looks good`, `lgtm`, `setuju`, `izinkan`, `kirim`,
  `kirim saja`, `lanjut`, `lanjutkan`, `ya`, `oke`, `konfirmasi`, `boleh`, `gas`,
  `silakan`.
- Confirmation affirmative cues: `confirm`, `confirmed`, `i confirm`, `approve`, `apply`,
  `save rule`, `save this rule`, `activate rule`, `yes`, `ok`, `okay`, `konfirmasi`,
  `setuju`, `ya`, `oke`, `simpan aturan`, `aktifkan aturan`, `izinkan`.
- `has_affirmative_approval_cue` / `has_confirmation_cue` return false if any negative
  cue is present, even if an affirmative cue also exists (fail closed).

`verify_approval_citations(messages: &[UserMessage], relationship_id, approval_id,
now_ms) -> Result<Vec<VerifiedCitation>, CitationError>`:
- exactly `1..=MAX_APPROVAL_CITATIONS` citations (`missing_citations`,
  `too_many_citations`), no duplicates (`duplicate_citation`);
- for each message, in order: kind must be `approval_reply` or `chat_message` and
  `reply_to_proposal_id` must be `None` (`wrong_kind`); `approval_reply` must have
  `reply_to_approval_id == Some(approval_id)` (missing → `missing_approval_binding`,
  other ID → `reply_mismatch`), while `chat_message` must have
  `reply_to_approval_id == None` (any binding → `reply_mismatch`); `relationship_id`
  equal (`wrong_relationship`); `created_at_ms <= now_ms` (`future_timestamp`);
  `now_ms - created_at_ms <= MAX_CITATION_AGE_MS` (`stale_citation`); valid text; any
  negative cue → `negative_intent`; at least one affirmative approval cue → else
  `missing_affirmative_cue`;
- returns verified IDs/hashes/text/timestamps/kinds in citation order. Daemon loads only
  from `user_messages`, so peer/outbound message IDs yield `unknown_citation`.

`verify_rule_confirmation(message, relationship_id, proposal_id, proposal_created_at_ms,
now_ms) -> Result<VerifiedCitation, CitationError>`:
- message kind must be `rule_confirmation` (`wrong_kind`), relationship equal
  (`wrong_relationship`), `reply_to_proposal_id == Some(proposal_id)`
  (`reply_mismatch`), timestamp `>= proposal_created_at_ms`
  (`confirmation_before_proposal`), `<= now_ms` (`future_timestamp`), and
  `now_ms - created_at_ms <= RULE_CONFIRMATION_MAX_AGE_MS` (`stale_confirmation`),
  valid text, any negative cue → `negative_intent`, at least one confirmation cue → else
  `missing_confirmation_cue`.

`CitationError` codes: `empty_message`, `message_too_long`, `control_character`,
`missing_citations`, `too_many_citations`, `duplicate_citation`, `unknown_citation`,
`wrong_relationship`, `wrong_kind`, `future_timestamp`, `stale_citation`, `reply_mismatch`,
`missing_approval_binding`, `negative_intent`, `missing_affirmative_cue`,
`confirmation_before_proposal`, `stale_confirmation`, `missing_confirmation_cue`,
`unexpected_citations`.

## 6. Rule proposals, setup options, and promotion

### 6.1 `RuleProposal` model and hash (core, serde)

```
RuleProposal {
  id: "rprop_<uuid>", relationship_id, peer_agent_id, peer_display_name,
  status: pending|confirmed|rejected|superseded,
  origin: RuleProposalOrigin,
  setup_group: Option<String>,           // "setup_<uuid>" for setup options + their edits
  original_request: String, effect: RuleEffect, capabilities: Vec<Capability>,
  data_classes: Vec<String>, constraints: RuleConstraints,
  expires_at_ms: Option<u64>, expiry_basis: explicit|default_24h|permanent,
  rule_text: String, source_message_id: String, source_quote_hash: String,
  scope_limit: RuleScopeLimit,
  replaces: Option<String>, created_at_ms: u64,
  resolved_at_ms: Option<u64>, confirmed_rule_id: Option<String>
}
RuleScopeLimit {
  effect: RuleEffect, capabilities: Vec<Capability>, data_classes: Vec<String>,
  expires_at_ms: Option<u64>, allow_permanent: bool
}
#[serde(tag = "kind", rename_all = "snake_case")]
enum RuleProposalOrigin {
  Authoring,
  Setup { option: u8 },                      // 1..=3 within the generated view
  Promotion { approval_ids: Vec<String> },
  Edit { previous_proposal_id: String },
}
```

`RuleEffect` serializes lowercase (`allow|deny|ask`); `ExpiryBasis` (`explicit`,
`default_24h`, `permanent`) serializes snake_case; `RuleProposalStatus` serializes
lowercase; `Capability` serializes its wire name (`chat.send`).

**Canonical proposal hash (pinned).** `proposal_hash() = "sha256:" +
hex(sha256("peergent/rule-proposal-hash/v1\0" || canonical_payload_bytes))`, where
`canonical_payload_bytes` is `serde_json::to_vec` (compact, no whitespace, UTF-8, object
keys emitted in the exact declared order below, standard serde_json string escaping) of:

```
struct ProposalHashPayload<'a> {
  v: u8,                                  // always 1
  id: &'a str,
  relationship_id: &'a str,
  peer_agent_id: &'a str,
  origin: &'a RuleProposalOrigin,         // internally tagged as above
  setup_group: Option<&'a str>,          // authority-bearing; copied through edits
  original_request: &'a str,
  effect: RuleEffect,                     // wire string
  capabilities: Vec<&'static str>,        // wire strings, canonical order [chat.send]
  data_classes: &'a [String],             // canonical order
  constraints: { time_window_start_ms: Option<u64>, time_window_end_ms: Option<u64> },
  expires_at_ms: Option<u64>,
  expiry_basis: &'a str,                  // explicit|default_24h|permanent
  rule_text: &'a str,
  source_message_id: &'a str,
  source_quote_hash: &'a str,
  scope_limit: {
    effect: RuleEffect,
    capabilities: Vec<&'static str>,
    data_classes: &'a [String],
    expires_at_ms: Option<u64>,
    allow_permanent: bool
  },
  replaces: Option<&'a str>,
  created_at_ms: u64,
}
```

Origin wire objects are exactly `{"kind":"authoring"}`,
`{"kind":"setup","option":1}`, `{"kind":"promotion","approval_ids":["..."]}`, and
`{"kind":"edit","previous_proposal_id":"rprop_..."}`. `setup_group` is `null` for
authoring/promotion and `Some("setup_<uuid>")` for every option generated in one
`create_setup_options` call; `edit_rule_proposal` copies `setup_group` verbatim from the
previous proposal (no chain walking, no depth limit), so an edit chain of any length
remains setup-rooted. Field order above is normative
(use a dedicated `#[derive(Serialize)]` struct, not a map). Status/resolved/confirmed
fields are excluded so the hash is stable; all authority-bearing fields are included.
Core tests pin fixed golden hash vectors for one proposal of each origin (plus a
default-24h authoring and a permanent proposal); Task 4 web UI reproduces this payload
byte-for-byte. `RuleProposal::to_rule(rule_id, now_ms)` is only called after validation.

### 6.2 Daemon flows (all human CLI/library; none via MCP)

- `record_user_message(peer_agent_id, text, kind, reply_to_approval_id,
  reply_to_proposal_id, now) -> UserMessage`: resolves the active relationship; validates
  text; enforces the closed consent-context target table in §5.4 exactly (wrong/missing
  bindings → `InvalidRequest`; `approval_reply` requires an existing approval in this
  relationship/peer, edit/confirmation require an existing proposal in this
  relationship); inserts row if valid; no audit of message text. Returns the row (ID).
- `user_messages(peer_agent_id) -> Vec<UserMessage>` and `user_message(id)` for CLI/card
  display (human surface; not MCP).
- `propose_rule_from_message(peer_agent_id, message_id, now) -> RuleProposal`: requires
  relationship active and message in same relationship with kind `rule_request`; message
  not future (`created_at_ms <= now`); parses `message.text` via `parse_rule_request`;
  builds proposal with `origin: authoring`, source = message, `scope_limit` = parsed
  scope including effect, canonical text, default/explicit/permanent expiry; runs
  `validate_rule_proposal`; stores pending proposal; audits `rule_proposal_created`.
  Parser failure returns typed error (no proposal, no rule).
- `edit_rule_proposal(previous_id, message_id, now) -> RuleProposal`: previous must exist,
  belong to active relationship, be `pending`, and unexpired at now; message kind
  `rule_edit_request`, `reply_to_proposal_id == Some(previous_id)`, same relationship,
  `created_at >= previous.created_at` and `<= now`; parses new text fresh (new limit/
  expiry/effect); builds new proposal with `origin: edit{previous_proposal_id}`,
  `setup_group: previous.setup_group.clone()` (copied verbatim, including through any
  number of edits), `replaces: Some(previous_id)`, source = edit message,
  original_request = message text; store transaction atomically marks previous
  `superseded` and inserts new pending; audits `rule_proposal_edited` with old/new
  IDs+hashes (race loser gets `RuleProposalAlreadyResolved`). Old card/hash can no
  longer confirm. An edit of a setup option remains setup-rooted via `setup_group`.
- `reject_rule_proposal(proposal_id, now) -> RuleProposal`: marks pending → rejected +
  resolved_at atomically; audits `rule_proposal_rejected {proposal_id, rel_id}`; errors
  for missing/already resolved. Confirmation cards become invalid.
- `confirm_rule_proposal(proposal_id, expected_hash, confirmation_message_id) -> Rule`:
  **public method samples the daemon's authoritative wall clock internally after all
  arguments are presented (`let now = now_ms()`)** — callers cannot supply an older
  `now` to bypass expiry/freshness. `pub(crate) confirm_rule_proposal_at(proposal_id,
  expected_hash, confirmation_message_id, now) -> Rule` is the deterministic crate
  test seam (unit tests inside `peergent` cover expired/boundary cases; external CLI
  always uses the wall-clock method). Steps:
  1. `now = now_ms()`; load proposal (missing → `RuleProposalNotFound`); require
     `pending` (`RuleProposalAlreadyResolved`);
  2. verify `expected_hash == proposal.proposal_hash()`; mismatch → audit
     `rule_confirmation_rejected {reason:"hash_mismatch"}` + `RuleProposalHashMismatch`;
  3. load confirmation message; verify via `verify_rule_confirmation(..., now)`;
     failure → audit `rule_confirmation_rejected {reason:<citation code>}` +
     `RuleConfirmationCitation(CitationError)`;
  4. load the proposal's **live** relationship; require same relationship id, same peer
     agent id, `Active`; failure → audit reason `relationship_inactive` +
     `RelationshipNotActive`;
  5. `validate_rule_proposal(&proposal, now)` (effect/scope/expiry not widened, not
     expired) → failure audit reason `<validation code>` + `RuleValidation`;
  6. build `Rule` (new `rule_<uuid>`, `source_quote_hash = Some(source_quote_hash)`,
     `created_at_ms = now`, expiry from proposal); store transactional
     `confirm_rule_proposal` (outcome in §9): inside one immediate transaction it
     **re-checks the relationship is still Active with the same peer**, conditionally
     updates the proposal `pending → confirmed` (double-confirm fails), inserts the rule,
     and if `proposal.setup_group` is `Some(group)` marks every other pending proposal
     for the relationship with `setup_group == Some(group)` (the setup siblings)
     `superseded` and returns them. Outcomes: `Confirmed { proposal, rule,
     superseded_setup }`, `NotPending`, `RelationshipInactive`; map `NotPending` →
     audit `proposal_not_pending` + `RuleProposalAlreadyResolved`, `RelationshipInactive`
     → audit `relationship_inactive` + `RelationshipNotActive`;
  7. audit `rule_proposal_superseded {reason:"setup_option_confirmed"}` for each
     superseded sibling; audit `rule_confirmed` with rule/proposal IDs, hashes, exact
     scope/expiry, origin, source and confirmation message IDs + quote hashes; return
     rule.
  Confirmation message reuse is impossible across proposals because
  `reply_to_proposal_id` must match and kind must be `rule_confirmation`. CLI/chat
  record the confirmation message only after the live card+hash is validated and the
  human replies, immediately before calling this method with a freshly sampled wall
  clock; the confirmation message stays reply-bound to that proposal and within the
  5-minute window if a concurrent store race rejects the confirm, so it cannot be used
  for any other proposal.
- `rule_proposals(peer_agent_id) -> Vec<RuleProposal>` (all, newest first) and
  `rule_proposal(id)`; pending expired ones remain listed as pending but confirm/edit
  rejects them as expired (CLI card marks "EXPIRED — cannot confirm").
- `create_setup_options(peer_agent_id, request_message_id, now) -> SetupOptionsView`:
  relationship active; source message kind `setup_request`, same relationship,
  `created_at_ms <= now` and `now - created_at_ms <= RULE_CONFIRMATION_MAX_AGE_MS`
  (normative 5-minute request freshness); reads connection facts: existing rules,
  unexpired at now, mode, preset, pending-approval count. Candidate pool in fixed order:

  | Candidate | Effect | Data classes | TTL | `original_request` description |
  |---|---|---|---|---|
  | A | allow | message | 7d | `Allow plain-text replies only for 7 days.` |
  | B | allow | message, link | 7d | `Allow plain-text replies and links for 7 days.` |
  | C | ask | message, link, file | 30d | `Ask me before sending messages, links, or files for 30 days.` |
  | D | ask | message | 14d | `Ask me before plain-text replies for 14 days.` |
  | E | ask | message, link | 14d | `Ask me before sending links or plain-text replies for 14 days.` |

  Candidate `already_covered = true` iff an unexpired existing rule for the current
  relationship has the same effect and `rule.covers(ChatSend, candidate.classes, now)`
  (capabilities include ChatSend). Build `uncovered` and `covered` lists in **tailored
  order**: if `pending_approval_count > 0` (count of this relationship's approvals in
  status `Pending` or `Sending`, matching existing pending-approval suppression), order each list with
  `ask` candidates first (C, D, E stable) then `allow` (A, B); otherwise pool order
  A–E. Select the first up to 3 uncovered candidates; if fewer than 2 are selected,
  append covered candidates **using the same tailored order** until 2 (so with a
  pending approval covered ask D precedes covered allow A; the view always has **2 or
  3** options, `already_covered` true only for such fallback fillers). Assign option numbers `1..=N` in selection order. Each option is a pending
  proposal: `origin: setup{option}`, `original_request` = table description, `rule_text`
  = canonical rule text, `effect/capabilities/data_classes/expiry` from candidate,
  `expiry_basis: explicit`, `scope_limit = {effect, capabilities, data_classes,
  expires_at_ms: Some(expiry), allow_permanent: false}`, source = request message.
  Store transaction `replace_pending_setup_proposals` marks every pending setup-rooted
  proposal for the relationship `superseded` (returns them for audit
  `rule_proposal_superseded {reason:"setup_refresh"}`) and inserts the new 2–3 pending
  proposals. Audits `rule_setup_options_created` with option IDs/hashes/scope/expiry and
  `active_rules_created: 0`. `SetupOptionsView` contains relationship id/peer
  display/preset/mode, `existing_rule_count`, `pending_approval_count`, per-option
  `already_covered`, `direct_mode_warning` (rules ignored in Direct mode),
  `expired_pending_count`, and the proposals. No rule is created. Confirming one option
  (or an edit rooted in one) supersedes all siblings atomically (§6.2 confirm).
- `standing_rule_suggestions(peer_agent_id, now) -> Vec<StandingRuleSuggestion>`:
  read-only. Resolve active relationship; if mode Direct return empty (rules are not
  consulted). Load approvals for relationship with status `approved`; **exclude**
  approvals with `trigger == "flagged_inbound"` or `trigger == "reviewer_error"` (safety
  holds are not consent patterns); group remaining by canonical `draft.data_classes` for
  capability `chat.send`; for each scope with `approved_count >= 2` distinct approvals,
  in deterministic order (count desc, classes asc): suppress if an existing unexpired
  `allow` rule with capability `chat.send` covers all those data classes, **or if an
  existing unexpired `deny` rule with capability `chat.send` covers all those data
  classes**; otherwise emit
  `StandingRuleSuggestion { id: "sug_<hex(sha256("peergent/rule-suggestion/v1\0" || rel
  || "chat.send" || classes.join(",")))[..16])>", relationship_id, peer_agent_id,
  peer_display_name, effect: allow, capabilities: [chat.send], data_classes,
  approved_count, approval_ids (sorted), max_expiry_ms: now + PROMOTION_RULE_TTL_MS }`.
  No rows are written and no audit is emitted by this read.
- `propose_promoted_rule(peer_agent_id, suggestion_id, message_id, now) ->
  RuleProposal`: message kind `promotion_request`, same relationship, recent
  (`created <= now`, `now - created <= 5 min`); recompute suggestions; find matching ID
  (missing → `SuggestionNotFound`); build pending proposal `origin:
  promotion{approval_ids}`, source = message, original request "Promote repeated
  approvals to a bounded standing rule.", effect allow, capabilities [chat.send],
  data_classes = suggestion classes, expiry = `now + 7 days`, basis explicit,
  scope_limit = {effect: allow, capabilities, data_classes, expires_at_ms:
  Some(expiry), allow_permanent: false}, rule_text canonical; validate against limit
  (unit/test constructor builds widened/tampered proposals to prove rejection); store +
  audit `rule_proposal_created`. Confirmation is the normal `confirm_rule_proposal` flow
  with a separate `rule_confirmation` message. Approvals never create rules
  automatically.

### 6.3 Structured `Daemon::set_rule` hardening

`Daemon::set_rule` takes explicit `RuleExpiry::Temporary(ms) | RuleExpiry::Permanent`
(no silent `None` permanent path), calls `validate_rule_fields` (supported capability/
data classes, non-empty/control-free/<=500-char text, temporary expiry `> now` and
`<= now + 365d`, valid window), and fails with `DaemonError::RuleValidation`. `rule_set`
audit keeps existing fields and adds only `expires_at_ms` (not `text`). Rule IDs remain
`rule_<uuid>`. Deleting rules is unchanged (audit `rule_deleted`). Existing callers/tests
update `None → RuleExpiry::Permanent` and `Some(t) → RuleExpiry::Temporary(t)`.

## 7. Approval citations, drop/reject paths, and standing-rule feedback

### 7.1 Decisions and status flow

- `ApprovalDecision { Approve, Deny, Drop }`; `ApprovalStatus` adds `Dropped` (serde
  `dropped`); store `approval_status_str` and `finish_approval` accept `Dropped`.
  `ResolveOutcome` adds `Dropped`.
- `resolve_approval(approval_id, decision, citations: &[String], note: Option<&str>,
  now) -> ResolveOutcome` replaces the citation-free boolean signature:
  - Load approval; missing → `ApprovalNotFound`; non-pending → `ApprovalAlreadyResolved`;
    integrity check as before.
  - **Deny/Drop citation rule:** citations are not accepted for these decisions. If
    non-empty, return `CitationError::UnexpectedCitations`, audit
    `approval_citation_rejected {approval_id, rel_id, reason: "unexpected_citations",
    citation_ids}` and leave the approval pending. All official callers pass `&[]`.
  - **Approve**: verify citations before claiming:
    - load each cited row from `user_messages`; unknown → `unknown_citation`; call
      `verify_approval_citations` with approval.relationship_id/approval.id/now
      (including kind/consent-context checks in §5.4); on failure audit
      `approval_citation_rejected {approval_id, rel_id, reason: <code>, citation_ids}`
      (IDs only) and return `DaemonError::ApprovalCitation(err)`. Do not claim or change
      approval; draft stays pending.
    - claim/validate active relationship/re-verify draft hash/fence, deliver/queue,
      finish as before. `approval_approved` audit adds `citations: [{message_id,
      quote_hash}]` in **both** the direct-sent branch and the queued Postbox branch
      (the existing queued audit path must also carry citations); other fields unchanged.
  - **Deny**: claim; finish `Denied`; audit `approval_denied` (existing fields).
  - **Drop**: claim; finish `Dropped`; audit `approval_dropped {approval_id, rel_id,
    reason: note}`; return `Dropped`. No delivery, no `draft_sent`, no message insert,
    no standing-rule count.
  - Failure semantics, fenced claims, deterministic approval message ID, Queue/Postbox
    commit, and recovery are unchanged; add `Dropped` to the known-terminal status match
    in the claim-release failure path so a concurrent drop is not misreported as a lost
    claim. A dropped/denied approval can never be resolved again; pending-approval
    suppression stops treating it as pending once finished.

### 7.2 Approval fatigue safeguards and citation reuse

- Existing broker auto-draft suppression (`pending_approval`, `in_flight`,
  `auto_reply_chain`, `rate_limit`) and per-relationship budgets remain; jobs use the same
  guards/budgets and count as automatic attempts.
- Approve-once never creates or widens a rule; no "always allow" action on an approval
  card. Repeated same-scope approvals only produce a read-only suggestion (excluding
  flagged/error holds and deny-covered scopes); promotion preview + confirmation is
  separate and bounded (7 days, one setup/observed scope).
- Deny and Drop require no justification and always work on a pending card once its
  card has been shown in chat / loaded by the CLI prompt; both clear inbox pressure.
- Chat surfaces cards; it does not pop modals or re-ask on a timer. It never infers
  approval from free text. Chat requires the live approval card (matching `draft_hash`)
  to have been displayed in that session before `approve`/`deny`/`drop`.
- **Citation reuse policy (explicit):** an approval is single-use/terminal, but consent
  evidence is not globally single-use: a generic `chat_message` citation (e.g. "ok, send
  it") may be cited for multiple approvals in the same relationship within the 14-day
  window (this is the "recent message / original request" basis); an `approval_reply`
  citation is reply-bound to exactly one approval (`reply_to_approval_id`) and fails with
  `reply_mismatch` for any other. Citing more than 3 messages, duplicates, negations, or
  wrong consent contexts is rejected. Tests cover both reuse and cross-approval rejection
  of a reply-bound citation.

## 8. Bounded ongoing jobs (explicit workflow only)

### 8.1 Model and invariants

- `OngoingJobKind { ReplyWatch }` (serde `reply_watch`; only variant).
- `OngoingJobStatus { Active, Cancelled, Exhausted, Expired }`.
- `OngoingJob { id: "job_<uuid>", relationship_id, peer_agent_id, kind,
  status, task: fixed constant, trigger: "new_inbound" (only value), max_triggers
  (1..=10), triggers_used (<= max), expires_at_ms, created_at_ms, updated_at_ms }`.
- Fixed `ONGOING_JOB_TASK`: `"Draft a concise, helpful reply to the peer's latest
  message. Do not claim anything is approved. If no useful reply is possible, choose
  no_reply."` (not caller-supplied; broker receives this as untrusted-task text like the
  built-in auto-draft task).
- Trigger is only a newly accepted, non-duplicate, stored inbound envelope from that
  peer after job creation (`inserted == true`), through both the direct accept path and
  the Postbox fetch path (both call the shared `maybe_spawn_auto_draft`). No timers, no
  startup scan, no old-message replay, no other event types.
- At most one `active` job per relationship (partial unique index); creation requires:
  active relationship, `RelationshipMode::Mediated` (Direct refuses job creation because
  rules/reviewer/holds are bypassed there), broker configured, `max_triggers` in
  `1..=10`, `ttl_ms` in `[MIN_JOB_TTL_MS, MAX_JOB_TTL_MS]`, no other active job after
  expiring due jobs. No rule is created; every draft still follows the normal pipeline
  with origin `broker_auto`, precheck, reviewer, rules, holds, inbound flags, Postbox,
  rate limits, and audit.
- Trigger budget is consumed only when a job-attributed broker attempt is about to run
  (after in-flight and suppression checks). Suppression never consumes a trigger.
  `broker_drafted`/`broker_no_reply`/`broker_failed` use `source: "job"` plus `job_id`,
  `trigger_index`, `max_triggers`; `DraftOrigin::BrokerAuto` still applies (Direct guard
  and rate-limit/auto-chain logic count `source` in {"auto","job"}).
- Job checks re-read live relationship/state; revocation, re-pair supersession, and
  identity rotation cancel active jobs atomically in their store transactions (returning
  cancelled job IDs for audit); older in-flight tasks pinned to the old relationship id
  fail closed as before. Direct/flagged/suppression checks happen before claim.
- Max one active job and finite triggers/TTL bound background model spend; existing
  per-window rate limits apply to job attempts and outbound messages in addition.

### 8.2 Lifecycle and audit

- `create_ongoing_job(peer_agent_id, kind, max_triggers, ttl_ms, now) -> OngoingJob`:
  validate as above; expire due active job(s) for rel first (returning IDs so daemon
  audits `ongoing_job_expired` once); store `insert_ongoing_job` (immediate
  check-and-insert; returns `false` if an active job exists → `ActiveOngoingJobExists`);
  audit `ongoing_job_created {job_id, rel_id, peer_agent_id, kind, max_triggers,
  expires_at_ms, task}`. `expires_at_ms = now + ttl_ms`; `triggers_used = 0`.
- `cancel_ongoing_job(job_id, now) -> OngoingJob`: store immediate transaction; active →
  `cancelled`; already-due active → `expired`; terminal → returns unchanged; missing →
  `OngoingJobNotFound`. Daemon audits `ongoing_job_cancelled {job_id, rel_id,
  reason: "user"}` only on active→cancelled and `ongoing_job_expired` on active→expired.
- `list_ongoing_jobs(peer_agent_id) -> Vec<OngoingJob>`: expire due active jobs for rel
  (store immediate update returning transitioned jobs; audit `ongoing_job_expired` each),
  return all jobs for relationship newest first. `list_ongoing_jobs` resolves the peer's
  current relationship only; jobs on revoked/superseded relationships have already been
  cancelled by revoke/supersede/rotation and are visible via `audit list --job <id>`.
- `ongoing_job(job_id)` read.
- Trigger path: after inbound is stored/audited/acked and `inserted`, daemon checks if
  an active unexpired unexhausted job exists for the relationship (and/or global
  `PEERGENT_AUTO_DRAFT`). Direct/flag suppression happens before spawn (does not claim);
  a job-attributed suppression audits `ongoing_job_suppressed {job_id, rel_id, reason,
  message_id, flags when inbound_flags}` (reasons `direct_mode`, `inbound_flags`); global
  auto keeps existing `broker_suppressed` behavior. Inside the detached task, after
  in-flight guard and suppression checks (`pending_approval`, `in_flight`,
  `auto_reply_chain`, `rate_limit`), daemon calls
  `store.claim_ongoing_job_trigger(job_id, rel_id, now)`:
  - `Claimed { job, trigger_index }` (atomic increment; if index reaches max, status set
    `exhausted` in same transaction and both columns+payload updated): audit
    `ongoing_job_triggered {job_id, rel_id, trigger_index, max_triggers, message_id}`;
    if now exhausted audit `ongoing_job_exhausted {job_id, rel_id, max_triggers}`; run
    broker with source "job" and job details.
  - `Expired(job)` → audit `ongoing_job_expired`; then fall back to global auto
    behavior iff `auto_draft_enabled()` (source auto), else return (no duplicate
    suppression event).
  - `Exhausted/Cancelled/Unavailable` → audit `ongoing_job_suppressed {job_id, rel_id,
    reason: "exhausted"|"cancelled"|"unavailable", message_id}`; fall back to global auto
    iff enabled.
  - Suppression checks for a job (`pending_approval`, `in_flight`, `auto_reply_chain`,
    `rate_limit`) audit `ongoing_job_suppressed` with that reason (not
    `broker_suppressed`) and do not claim/consume a trigger.
- A job's last allowed trigger runs normally even though the job status becomes
  `exhausted` in the claim transaction; no further inbound triggers run for it.
- In-flight guard remains per relationship and is checked before claim, so concurrent
  inbound messages cannot exceed budgets; rate-limit/auto-chain/global guards count
  job-sourced audit entries.
- No job description/trigger/task is parsed from NL; `parse_rule_request` rejects
  workflow words.

## 9. Persistence: schema v8 (`peergent-store`, `SCHEMA_VERSION = 8`)

Fresh schema and transactional `v7 → v8` migration add (existing tables/rows untouched;
`approvals.status` is TEXT so `dropped` needs no column change):

```sql
CREATE TABLE user_messages (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  reply_to_approval_id TEXT,
  reply_to_proposal_id TEXT
);
CREATE INDEX idx_user_messages_rel ON user_messages(relationship_id, created_at_ms, id);

CREATE TABLE rule_proposals (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  status TEXT NOT NULL CHECK (status IN ('pending','confirmed','rejected','superseded')),
  created_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER,
  payload_json TEXT NOT NULL
);
CREATE INDEX idx_rule_proposals_rel ON rule_proposals(relationship_id, created_at_ms, id);
CREATE INDEX idx_rule_proposals_status ON rule_proposals(status, relationship_id);

CREATE TABLE ongoing_jobs (
  id TEXT PRIMARY KEY,
  relationship_id TEXT NOT NULL REFERENCES relationships(id),
  peer_agent_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active','cancelled','exhausted','expired')),
  max_triggers INTEGER NOT NULL,
  triggers_used INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  payload_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_ongoing_jobs_one_active
  ON ongoing_jobs(relationship_id) WHERE status = 'active';
CREATE INDEX idx_ongoing_jobs_rel ON ongoing_jobs(relationship_id, created_at_ms, id);
```

- `migrate_v7_to_v8` runs `CREATE TABLE/INDEX` in the same immediate transaction; all
  older migration arms chain through it and set `user_version = 8`; version 8 opens
  unchanged; unknown versions fail as before. Existing v7 store tests update expected
  version to 8; new v8 tests verify fresh tables, v7→v8 migration with pre-existing
  relationships/rules/approvals/devices intact, and v1→v8 chain.
- `RuleProposal`: status/created/resolved columns duplicate payload fields; every read
  parses payload and checks column/payload status (and resolved timestamp presence)
  agree, mismatch → `StoreError::Corrupt`. Every transition updates columns and payload
  in the same immediate transaction:
  - `insert_rule_proposal(&RuleProposal)`; setup-group invariants are validated on every
    write via one helper: origin `authoring`/`promotion` ⇒ `setup_group == None`;
    origin `setup{..}` ⇒ `setup_group == Some(non-empty "setup_..." id)`;
    origin `edit{..}` ⇒ `setup_group` must equal the replaced proposal's `setup_group`
    (`Corrupt`/reject mismatch); a structural violation in a would-be insert is
    `StoreError::Corrupt`/`InvalidInput` and rolls back;
  - `get_rule_proposal(id)`, `list_rule_proposals(relationship_id, Option<status>)`
    newest first;
  - `supersede_and_insert_rule_proposal(previous_id, new: &RuleProposal, now) ->
    Result<Option<RuleProposal>, StoreError>` (immediate; only if previous is pending,
    else `None`; requires `new.replaces == Some(previous_id)` and
    `new.setup_group == previous.setup_group`, else `StoreError::Corrupt`; returns
    updated previous);
  - `replace_pending_setup_proposals(relationship_id, new: &[RuleProposal], now) ->
    Result<Vec<RuleProposal>, StoreError>` (immediate; validates 2–3 new proposals are
    pending, all origin `setup{..}`, all share the **same** non-null `setup_group`, else
    `StoreError::Corrupt`; marks every pending proposal for the relationship with
    `setup_group.is_some()` as superseded, inserts new, returns superseded). Setup-root
    detection is simply `proposal.setup_group.is_some()` persisted on the proposal and
    copied by edits — no `replaces` chain walking and no depth limit;
  - `reject_rule_proposal(id, now) -> Result<Option<RuleProposal>, StoreError>` (pending →
    rejected; returns updated or None);
  - `confirm_rule_proposal(id, rule: &Rule, now) -> Result<ConfirmRuleProposalOutcome,
    StoreError>` with
    `Confirmed { proposal, rule, superseded_setup: Vec<RuleProposal> }`,
    `NotPending`, `RelationshipInactive`: in one immediate transaction load/check
    proposal pending; load its relationship row and require `Active` and matching peer
    agent id (else rollback/`RelationshipInactive`); **assert the supplied `Rule` exactly
    matches the stored proposal** (`relationship_id`, effect, capabilities, data
    classes, constraints, `expires_at_ms`, `text`, and `source_quote_hash ==
    Some(proposal.source_quote_hash)`; mismatch → `StoreError::Corrupt` rollback, so the
    anti-widening invariant does not depend on daemon call order); `INSERT` the rule
    (conflict is corrupt/error); update proposal to confirmed + confirmed_rule_id +
    resolved_at; if `proposal.setup_group == Some(group)`, mark every other pending
    proposal for the relationship with `setup_group == Some(group)` (the setup siblings)
    superseded with resolved_at and return them; commit. Double-confirm racing
    transactions: only one commits `Confirmed`, the loser `NotPending` (or SQLite
    serialization) and never inserts a second rule.
- `user_messages`: `insert_user_message`, `get_user_message`, `list_user_messages`
  (`ORDER BY created_at_ms ASC, id ASC`, optional limit for newest N).
- Audit/CLI support reads: public `Store::list_relationships_for_peer(peer_agent_id) ->
  Vec<StoredRelationship>` (all states newest first; same query as internal
  `relationships_for_peer_conn`); `Store::get_rule(rule_id) -> Option<Rule>` and
  `Store::delete_rule_returning(rule_id) -> Option<Rule>` (single immediate transaction
  reads the stored rule then deletes it; `delete_rule` remains a thin wrapper returning
  `is_some()` so existing callers/tests stay valid). Daemon `delete_rule` uses
  `delete_rule_returning` to audit `rule_deleted {rule_id, rel_id}` when deleted.
- `ApprovalStatus::Dropped` supported in `approval_status_str`, `finish_approval`
  (`sending -> dropped`), payload parse/list; store tests cover drop finish + claim
  fence + recovery unchanged.
- `ongoing_jobs`: columns duplicate payload authority fields (`status`, `max_triggers`,
  `triggers_used`, `expires_at_ms`, `created_at_ms`, `updated_at_ms`); every transition
  below updates both columns and `payload_json` in the same immediate transaction, and
  every read parses payload and verifies those fields agree with the columns (mismatch →
  `StoreError::Corrupt`), so get-after-claim/cancel/expire never returns stale authority
  fields. Methods:
  - `insert_ongoing_job(&OngoingJob) -> Result<bool, StoreError>`: immediate transaction;
    if any active job exists for the relationship return `Ok(false)` (daemon maps to
    `ActiveOngoingJobExists`), else insert and return `Ok(true)`; the partial unique
    index remains a backstop.
  - `get_ongoing_job(id)`, `list_ongoing_jobs(relationship_id)` newest first,
    `active_ongoing_job(relationship_id)` (status active, any expiry; daemon checks
    clock);
  - `expire_due_ongoing_jobs(relationship_id, now) -> Vec<OngoingJob>`: immediate
    conditional active+`expires_at_ms <= now` → expired, returns transitioned rows
    (each once);
  - `cancel_ongoing_job(job_id, now) -> CancelOutcome { Cancelled(job), Expired(job),
    AlreadyTerminal(job), NotFound }`: immediate; active + unexpired → cancelled;
    active + due → expired; terminal returned unchanged;
  - `claim_ongoing_job_trigger(job_id, relationship_id, now) -> JobClaim { Claimed{job,
    trigger_index}, Expired(job), Exhausted(job), Cancelled(job), Unavailable }`:
    immediate; Unavailable if missing/relationship mismatch; Expired if active but due
    (updates status+payload); Exhausted if active but `triggers_used >= max_triggers`
    (updates status+payload); otherwise increments `triggers_used` (trigger index =
    new value, starting at 1), sets status `exhausted` when new value == max, updates
    both columns/payload, returns Claimed with the updated job.
- Relationship revocation transitions (`revoke_relationships_for_peer`,
  `upsert_relationship_superseding`, and identity rotation's revoke step) cancel active
  jobs for every revoked/superseded relationship ID in the same transaction and return
  the cancelled job IDs (or record them in the existing outcome struct) so the daemon
  audits `ongoing_job_cancelled {job_id, rel_id, reason}` with `relationship_revoked`,
  `relationship_superseded`, or `identity_rotated`. Existing store tests destructuring
  these methods update; tests assert active jobs are cancelled and old-relationship jobs
  cannot trigger. Inactive/revoked relationships' proposals/user messages remain stored
  but can never be confirmed/resolved (live relationship check fails).
- All timestamps convert via existing checked `u64_to_i64`; JSON/body bounds enforced in
  core/daemon before store. Store stays free of crypto/network/TTY.

## 10. Daemon orchestration and errors (`peergent`)

New modules: `rule_ux.rs` (rules/proposals/setup/promotion), `jobs.rs` (bounded job
lifecycle), `chat.rs` (pure chat command parser + session state); cohesive helpers with
public daemon methods:

- User messages: `record_user_message`, `user_messages`, `user_message`.
- Proposals: `propose_rule_from_message`, `edit_rule_proposal`, `reject_rule_proposal`,
  `confirm_rule_proposal(id, expected_hash, confirmation_message_id)` (wall clock
  internal; `pub(crate) confirm_rule_proposal_at(..., now)` test seam),
  `rule_proposals`, `rule_proposal`.
- Setup/promotion: `create_setup_options`, `standing_rule_suggestions`,
  `propose_promoted_rule`.
- Approvals: `resolve_approval(approval_id, decision, citations, note, now)` replacing
  the old signature; `pending_approvals` unchanged.
- Jobs: `create_ongoing_job`, `cancel_ongoing_job`, `list_ongoing_jobs`, `ongoing_job`.
- Existing `audit_events()` supplies entries for the new sanitized CLI audit view; new
  read-only `peer_relationship_ids(peer_agent_id) -> Vec<String>` wraps
  `Store::list_relationships_for_peer` (all states, including revoked/superseded) for
  `audit list --peer`; no new card DTO is needed (CLI renders cards from core/daemon
  models).
- Internal helpers: `maybe_spawn_auto_draft` extended with job context; broker
  attribution struct carries optional `(job_id, trigger_index, max_triggers)`; shared
  path also used by Postbox ingress (`postbox.rs` calls `maybe_spawn_auto_draft`).

New `DaemonError` variants (typed, `#[error(...)]`): `RuleAuthoring(RuleAuthoringError)`,
`RuleValidation(RuleValidationError)`, `RuleProposalNotFound(String)`,
`RuleProposalAlreadyResolved(String)`, `RuleProposalHashMismatch { expected, actual }`,
`RuleConfirmationCitation(CitationError)`, `ApprovalCitation(CitationError)`,
`SuggestionNotFound(String)`, `OngoingJobNotFound(String)`,
`ActiveOngoingJobExists(String)`. Unit errors implement `std::error::Error` via
`thiserror` (already a core dependency). Relationship lookup/active checks reuse
`RelationshipNotFound`/`RelationshipNotActive`. `record_user_message` with invalid reply
target returns `ApprovalNotFound`/`RuleProposalNotFound` or `InvalidRequest` for
mismatched relationship.

Atomic/consistency rules:

- `confirm_rule_proposal` (public wall-clock) re-reads live relationship and validates
  after loading confirmation message; the store confirm transaction re-checks
  relationship Active/peer and conditionally confirms, superseding setup siblings
  atomically; any race (edit/setup/reject/revoke concurrent) fails closed and never
  inserts a rule against an inactive relationship.
- `propose_rule_from_message` requires the source message row loaded from store (not a
  caller-supplied string); its relationship/kind/timestamp checked; created proposal uses
  the stored text.
- `edit_rule_proposal` source message must have `reply_to_proposal_id == Some(previous_id)`
  and be created `>= previous.created_at_ms` and `<= now`; invalid message fails before
  parse/store.
- `create_setup_options`, `edit`, `propose_promoted_rule` source message must be recent
  per §6.2 (setup/promotion: within 5 min; edit: >= proposal creation) and same
  relationship.
- `resolve_approval` audits citation lists in both direct and queued approval branches;
  claim-release known-terminal statuses include `Dropped`.
- Revoke/re-pair/identity-rotation audit every atomically cancelled job
  (`ongoing_job_cancelled` with reason); old active jobs become terminal and audited.
- All rule/proposal/approval/job mutations audit through existing hash-chained `audit`;
  failures after policy state changed are surfaced like existing pipeline audit behavior.
- No changes to `accept_inbound` verification or ack semantics; `maybe_spawn_auto_draft`
  remains detached and never delays/fails ack.

## 11. CLI / chat UI and card contract (`peergent-cli`)

New shared helpers (unit-tested pure functions in the CLI binary plus `chat.rs` in the
library). Define `is_unsafe_card_char(c)` with this explicit set (no new dependency):
`c.is_control()` (C0/C1/DEL) plus `U+00AD`, `U+034F`, `U+0600..=U+0605`, `U+061C`, `U+06DD`,
`U+070F`, `U+0890..=U+0891`, `U+08E2`, `U+180B..=U+180F`, `U+200B..=U+200F`,
`U+2028..=U+202E`, `U+2060..=U+206F`, `U+FE00..=U+FE0F`, `U+FEFF`,
`U+FFF9..=U+FFFB`, `U+110BD`, `U+110CD`, `U+13430..=U+1343F`, `U+1BCA0..=U+1BCA3`,
`U+1D173..=U+1D17A`, `U+E0001`, `U+E0020..=U+E007F`, `U+E0100..=U+E01EF`. This covers
all bidi controls/isolates, zero-width characters, BOM, Arabic letter mark, variation
selectors, tag characters, invisible math operators, soft hyphen, and line/paragraph
separators known in Unicode.

- `escape_card_text(input: &str) -> String`: map every `is_unsafe_card_char` to the
  visible ASCII escape `\u{<lowercase hex>}` (e.g. newline → `\u{a}`, ESC →
  `\u{1b}`, RLO → `\u{202e}`, U+2028 → `\u{2028}`); leave all other characters
  unchanged; **never truncates**.
- `sanitize_card_text(input: &str, max_chars: usize) -> String`: `escape_card_text`
  then truncate to at most `max_chars` scalar values (UTF-8-safe) appending
  `[truncated]` when shortened. Only non-authoritative metadata (peer display name
  max 80, reason max 1000, audit line detail max 500, generic error text max 1000) is
  bounded. Authoritative text (the **entire** draft, exact rule text, original request,
  source quote, option descriptions, file metadata) uses `escape_card_text` only.
  Drafts are already bounded by precheck (≤8,000 text chars; file metadata has its own
  bounds), so full display cannot be unbounded.
- `render_rule_card(proposal: &RuleProposal, source_message: &UserMessage,
  peer_display: &str, direct_mode: bool, existing_rule_covers: bool, now_ms: u64) ->
  Vec<String>` (exact lines; warnings derived deterministically):
  header with proposal ID + full `proposal_hash`; `Connection: <sanitized display>
  (<peer agent id>, <relationship id>)`; `Requested: "<escaped original_request>"`;
  `Effect: <allow|deny|ask> — <plain meaning>`; `Capability: chat.send`; `Data classes:
  <exact list> (<coverage note; message is always required; link/file rules also cover
  plain text>)`; `Expires: <UTC ms exact + unix ms> (<explicit|24h default because no
  duration was given|permanent — explicit|7d promotion bound|setup option>)` or
  `EXPIRED at ... — cannot confirm`; `Exact rule text: "<escaped rule_text>"`;
  `Source: your message <source_message_id> at <UTC> ("<escaped quote>")`; `Source
  quote hash: <source_quote_hash>`; warning lines (`Direct mode is ON: outbound rules
  are not consulted in Direct mode` when `direct_mode`, `Default 24-hour expiry was
  applied because no duration was given` when basis default_24h, `An existing rule
  already covers this scope` when `existing_rule_covers`, `Ask rules hold drafts for
  human approval; they never auto-send` when effect ask, expired warning);
  `Nothing is active until you confirm this exact card.`; commands (`peergent rules
  confirm <id> --hash <hash>` or chat `confirm <id>`; `edit <id> <new request>`;
  `reject <id>`).
- `render_structured_rule_card(effect, capabilities: &[Capability], data_classes:
  &[String], expires_at_ms: Option<u64>, rule_text: &str, peer_display: &str,
  direct_mode: bool, now_ms: u64) -> Vec<String>` for `rules set`: same connection/
  effect/capability/classes/expiry/exact text/warnings/footer, no proposal ID/hash/
  source; footer `No rule exists yet. Type yes to create this exact rule.` (permanent
  warning when no expiry). Uses canonicalized classes from
  `normalize_supported_data_classes`.
- `render_approval_card(approval: &Approval, peer_display: &str, now_ms: u64) ->
  Vec<String>`: header ID + status, connection (sanitized display, agent ID,
  relationship ID), held/resolved since UTC, **all draft parts in full after escaping**:
  every text part line-by-line via `escape_card_text` (no truncation), every file part
  metadata `[file: <escaped name> (<escaped mime>, <size> bytes, sha256 <hash>)]`;
  `Draft hash: <draft_hash>`; capability; derived data classes; trigger + reason
  (reason bounded 1000); when pending: `Approve once: reply "approve <id>" in peergent
  chat --peer <peer>, or cite your own message with peergent approve <id> --cite
  <user-message-id>`; `Reject: deny <id> [note]`; `Drop: drop <id> [note]`; `Approving
  once never creates or widens a rule. Standing rules need a separate preview and
  confirmation.` Pending-only commands shown only when pending; resolved cards show
  status/resolved time. No "always allow" text. `promotion` suggestions are rendered
  separately after resolution, not as an argument to this renderer.
  (`rules show` uses `render_rule_card` for one proposal; `rules proposals` outputs JSON;
  `pending` cards use `render_approval_card` plus counts; no separate proposal-list card
  renderer is required.)
- `render_setup_view(view: &SetupOptionsView, now_ms: u64) -> Vec<String>`: connection
  summary (sanitized peer, mode, preset, existing rule count, pending approval count),
  Direct-mode warning when applicable, intro `No option is enabled. Pick at most one
  option or edit it to your own words; confirming one option closes the others. Every
  choice needs an explicit confirmation.`; then each option (2–3) in order with option
  number, ID, hash, exact effect/classes/expiry/rule text via `render_rule_card` fields,
  `already covered` note when true, confirm instructions. Tailoring origin (uncovered
  filter / ask-first because pending approvals) is visible via option set/notes.
- `render_job_card(job: &OngoingJob, peer_display: &str, now_ms: u64) -> Vec<String>`:
  job ID, connection, effective status, workflow `Reply-watch (fixed broker drafting
  task)`, trigger `new inbound message from this peer only`, trigger budget `used/max`
  and max limit, expiry exact, fixed task text (escaped), statement "Each trigger still
  goes through precheck, reviewer, rules, and human approval holds; Direct mode and
  flagged inbound turns suppress it; it never sends directly.", cancel instructions.
- `render_job_confirmation(preview: &JobPreview, peer_display: &str, now_ms: u64) ->
  Vec<String>`: same fields without ID/used for a not-yet-created job plus `No job has
  been created yet.`; when `preview.dry_run` true the CLI appends `No job was created.
  (dry run)`. `JobPreview { kind, max_triggers, expires_at_ms, task, dry_run }`.
- `render_citation_preview(citation: &VerifiedCitation)` prints validated citation
  ID/text (escaped)/UTC/hash; only called after verifying the citation belongs to the
  approval relationship and context (never display another relationship's message).
- `render_audit_lines(entries: &[AuditEntry]) -> Vec<String>`: one sanitized line per
  entry: `#<seq> <UTC> <event> <compact JSON detail escaped and bounded 500>`. Used by
  `audit list` after `filter_audit_entries`; details contain IDs/reason codes/scope only
  (never raw message/draft text), and escaping/bounding is defensive.
- All untrusted text (draft, peer display name, reason, original request, quotes, job
  errors, audit detail) goes through escape/bounded helpers; IDs/hashes are validated
  ASCII printed verbatim. Tests assert ANSI ESC/OSC/CSI, newlines/tabs, C1 controls,
  DEL, RLO/LRO/bidi isolates, zero-width chars, BOM, variation selectors, U+2028/U+2029,
  truncation boundaries, and a long draft with a sensitive suffix rendered in full plus
  `Draft hash`.

CLI commands (clap):

- Existing `rules list --peer`, `rules delete <rule-id>` unchanged outputs.
- `rules set` (human TTY): same input flags plus explicit expiry mode required: exactly
  one of `--expires-in-hours <N>` (must be >0, <= 8760) or `--permanent`; CLI
  canonicalizes capabilities/data classes (`normalize_supported_data_classes`: lowercase/
  trim, dedup, implicit `message`, canonical order; unknown → error before prompt);
  renders `render_structured_rule_card`; `confirm_human_line`; on `yes` calls
  `set_rule` with `RuleExpiry::Temporary(now + N hours)` (re-sampled after prompt) or
  `RuleExpiry::Permanent`; prints rule JSON. No rule on non-`yes`/EOF.
- `rules propose --peer <peer> --text "<request>"`: opens daemon, records
  `rule_request` message with the trimmed text, calls `propose_rule_from_message`,
  loads source row and prints `render_rule_card` (direct_mode/existing cover computed
  from peer + rules). Parser errors print CLI error with code + supported examples; no
  rule/proposal. No TTY required (creates only a pending proposal).
- `rules show <proposal-id>`: prints `render_rule_card` (or expired marker) for that
  proposal.
- `rules proposals --peer <peer>`: prints JSON array of all proposals for the peer
  (newest first; serde escaped) — normative JSON for scriptability.
- `rules edit <proposal-id> --text "<request>"`: records `rule_edit_request` message
  with reply target, calls `edit_rule_proposal`, prints new card (no active change; no
  TTY).
- `rules reject <proposal-id>`: calls `reject_rule_proposal`; no confirmation/TTY
  needed because it only discards a pending preview. Prints JSON
  `{"status":"rejected","proposal_id": ...}`; errors for missing/already-resolved.
- `rules confirm <proposal-id> [--hash <hash>]`: human TTY required. Loads proposal,
  prints its live rule card, errors if `--hash` mismatches live hash (stale card) or if
  expired/invalid (preview validation; daemon re-checks). `confirm_human_line` typed
  `yes`; on success **after the prompt**, re-samples `now = now_ms()`, records the typed
  line as a `rule_confirmation` message with `reply_to_proposal_id` (at the post-prompt
  time), and calls public `confirm_rule_proposal(id, live_hash, msg.id)` (daemon uses
  its own wall clock). Prints created rule JSON. On non-yes/EOF no message recorded and
  error. If a concurrent race rejects the confirm, no rule is created; error shown.
- `rules setup --peer <peer>`: records `setup_request` message `"setup"`, calls
  `create_setup_options`, prints `render_setup_view` (2–3 cards; no rule active until
  confirm; confirming one closes the rest). No TTY (pending proposals only).
- `rules suggestions --peer <peer>`: prints JSON of `standing_rule_suggestions`.
- `rules promote --peer <peer> --suggestion <suggestion-id>`: records
  `promotion_request` message, calls `propose_promoted_rule`, prints rule card. No TTY
  (pending proposal only; confirmation is separate).
- `pending [--peer <peer>] [--json]`: default human view prints `render_approval_card`
  for every pending approval (optionally filtered by peer, resolved via peer relationship/
  ID) separated by blank lines, then a summary `N pending approval(s)`; no TTY needed
  (read-only). `--json` preserves the legacy pretty JSON array output (script
  compatibility); MCP `peergent_pending` is unchanged.
- `approve <approval-id> [--cite <user-message-id>] [--reason <text>]`: human TTY
  required. Loads approval + peer display; prints `render_approval_card`. If `--cite`
  is given, loads the user message and **before displaying its text** verifies it
  belongs to the approval's relationship, is kind `approval_reply`/`chat_message` with
  no proposal binding, and passes a single-citation preview check
  (`verify_approval_citations` with that message at now); on any failure print the
  error and abort without showing its text or prompting. On success prints
  `render_citation_preview`. `confirm_human_line` prompts `yes`; after `yes`,
  re-samples wall time. If `--cite` absent, records the typed confirmation line as
  `approval_reply` with reply target approval ID at the re-sampled time and uses that
  message ID as the citation; if `--cite` present, uses the supplied user message ID.
  Calls `resolve_approval(id, Approve, citations, reason, now)`; prints outcome JSON.
  After success prints any `standing_rule_suggestions` hint (never creates a rule).
  Non-yes/EOF: no record/resolve.
- `deny <approval-id> [--reason <text>]`: TTY + filled approval card prompt, after
  `yes` re-sample time, then `resolve_approval(id, Deny, &[], reason, now)`; JSON
  `{"status":"denied"}`.
- New `drop <approval-id> [--reason <text>]`: TTY + filled card prompt, after `yes`
  re-sample time, then `resolve_approval(id, Drop, &[], reason, now)`; JSON
  `{"status":"dropped"}`.
- `audit verify` unchanged (prints chain ok + entries). New
  `audit list [--peer <peer>] [--event <name>] [--job <job-id>] [--limit <1..=500>]
  [--json]`: read-only human audit view; default last 50 entries (most recent after
  filtering, printed oldest→newest), rendered with `render_audit_lines(entries:
  &[AuditEntry]) -> Vec<String>` (sanitized IDs/reason codes, never raw message/draft
  text). Filtering is a pure helper `filter_audit_entries(entries: &[AuditEntry],
  filter: &AuditFilter) -> Vec<AuditEntry>` with `AuditFilter { peer: Option<(&str,
  &HashSet<String>)>, event: Option<&str>, job: Option<&str>, limit: usize }`: peer
  matches detail `peer_agent_id == peer` **or** detail `rel_id` belongs to **any**
  relationship ID for that peer (all states, including revoked/superseded, from a new
  human-read daemon/store method `peer_relationship_ids(peer_agent_id) ->
  Vec<String>`; same underlying query as `relationships_for_peer`). Thus old approval/
  rule history keyed only by `rel_id` remains visible after revoke/re-pair; new
  `rule_deleted` audit also adds `rel_id` (old entries without `rel_id` except job
  events with `peer_agent_id` are inherently unlinkable and documented). Event exact
  match; job matches `job_id` in detail; `--json` prints array of AuditEntry. This is the
  human-visible job audit surface (`audit list --job <job_id>` shows
  created/triggered/suppressed/exhausted/expired/cancelled + broker events).
- `jobs list --peer <peer>`: JSON jobs (effective statuses, used/max, expiry, IDs).
- `jobs create --peer <peer> --kind reply-watch --max-triggers <1..=10>
  --expires-in-hours <1..=168> [--dry-run]`: TTY required unless `--dry-run`. Loads
  peer; builds `JobPreview` with computed expiry; prints `render_job_confirmation`; dry
  run prints card + dry-run footer and exits without daemon mutation or TTY. Otherwise
  `confirm_human_line` typed `yes`, re-samples now, calls `create_ongoing_job` (daemon
  re-validates), prints created job JSON. Invalid bounds rejected before prompt.
- `jobs cancel <job-id>`: TTY + job card/action prompt, after `yes` re-samples time and
  calls `cancel_ongoing_job`; prints job JSON or expired status; terminal no-op returns
  unchanged with message.
- `chat --peer <peer>`: human TTY required (`require_tty("chat")`); opens daemon;
  interactive loop over stdin lines. On start it prints peer binding + pending approval
  cards + pending rule-proposal cards + suggestions, and **populates `seen_approvals`
  and `seen_proposals` with the live hashes of every card it displayed** (startup cards
  count as shown); prompt `you> ` to stderr/stdout. Each line is handled by a reusable
  parser/session in `peergent` (`chat.rs`):
  `ChatSession { seen_proposals: HashMap<String, String>, seen_approvals: HashMap<String,
  String> }` (ID → live hash; pure methods mark/seen/stale/remove, unit-tested):
  - `approve <approval-id>`: require pending approval & same peer; **card-before-action
    gate**: load live approval; if `seen_approvals.get(id) != Some(&draft_hash)`, print
    `render_approval_card`, insert `(id, draft_hash)`, print `Review the card above,
    then type approve <id> again. No message was recorded and nothing was approved.`,
    and return without recording or resolving. Only when the seen card matches: remove
    seen, record line as `approval_reply` (reply target) at fresh now, resolve Approve
    with that message ID, print outcome and suggestion hint if any. Failure prints error.
  - `deny <approval-id> [note]` / `drop <approval-id> [note]`: same pending + seen-card
    gate (print card/refuse if unseen); when seen, remove seen, record `approval_reply`,
    resolve Deny/Drop with no citations and note text; print status.
  - `rule <request>`: require nonempty; record `rule_request` (text = request), call
    `propose_rule_from_message`; print card, mark seen; parser error shown (message
    stored as human note but no proposal/rule).
  - `edit <proposal-id> <request>`: record `rule_edit_request` with reply target, call
    `edit_rule_proposal`; print card, mark seen, drop old seen entry.
  - `show <id>`: `appr_...` prints approval card and marks seen approval; `rprop_...`
    prints rule card and marks seen proposal; unknown/other ID → error.
  - `confirm <proposal-id>`: load live proposal. If ID not seen or seen hash != live
    hash: print live card, update seen to live hash, instruct `Review the card above,
    then type confirm <id> again.`, and return **without recording a confirmation
    message or calling confirm**. If seen matches: record line as `rule_confirmation`
    (reply target) at fresh now and call public
    `confirm_rule_proposal(id, seen_hash, msg.id)` (wall clock internal). On daemon
    error/hash race, no rule is created; reload/print current card, update seen, and
    instruct re-confirm; other errors printed. On success remove seen and print rule
    JSON.
  - `reject <proposal-id>`: call reject; remove seen; print status. Extra arguments are
    a usage error (not stored); rejection never creates authority.
  - `setup`: record `setup_request` `"setup"`; call create_setup_options; print view;
    mark each option seen.
  - `pending`: print all pending approval cards + pending proposal cards + suggestions;
    mark all proposals and approvals seen with their live hashes.
  - `suggest`: print suggestions with promote hint.
  - `promote <suggestion-id>`: record `promotion_request` line; call
    `propose_promoted_rule`; print card, mark seen.
  - `rules`: print active rules as JSON (escaped).
  - `help`: print command list/examples (English + Indonesian examples).
  - `quit`/`exit` and EOF: exit 0.
  - Known command with missing/invalid args: print usage, do not store, no action.
  - Any other non-empty line: `record_user_message(..., chat_message, None, None,
    fresh now)`; print `Saved your message <umsg-id> (cite it with approve
    <approval-id> --cite <umsg-id> from another terminal).` Never auto-approve or infer
    intent from free text. Empty/whitespace line: ignored.
  Command keywords are English (rule requests inside `rule`/`edit` may be English/
  Indonesian).

Environment/help/status: no new env vars. `status` JSON unchanged except no new fields
required (pending count already there). README/PROTOCOL list new commands/changed
`pending`/`rules set`/`approve`/`audit list`; `setup` agent configs unchanged.

## 12. MCP and compatibility boundaries

- `tool_definitions()` remains exactly six tools (`peergent_status`,
  `peergent_list_peers`, `peergent_list_rules`, `peergent_send_draft`,
  `peergent_pending`, `peergent_audit_verify`); no new parameters alter mutation
  authority. `peergent_pending` output remains the existing view (no user messages,
  citations, proposals, or jobs). Unknown methods/tools still error. Existing MCP tests
  add assertions that names like `peergent_record_user_message`, `peergent_confirm_rule`,
  `peergent_resolve_approval`, `peergent_create_job` do not exist and that calling
  `peergent_pending` cannot approve/record anything.
- Protocol/wire: no change; protocol v3; rule/reviewer JSON unchanged (`Rule.text` still
  string; new proposals/jobs/user messages are local SQLite only and never sent to
  peers). Reviewer still sees `Rule` list; canonical rule text is human/model-readable.
- Existing APIs and test/caller updates:
  - `Rule` struct unchanged; `RuleEffect`, `RuleConstraints` unchanged;
    `ApprovalStatus` gains `Dropped`; `ResolveOutcome` gains `Dropped`.
  - `Daemon::resolve_approval` signature changes to decision + citations + note + now;
    all callers (CLI, tests in `crates/peergent/tests/*`,
    `crates/peergent-acp-mock/tests/*`, `crates/peergent/src/broker.rs` tests) are
    updated to record a valid human citation message before positive resolution and to
    pass `ApprovalDecision::Deny, &[]` for denies; Postbox queued-approval tests use the
    cited API too. Store `finish_approval` accepts `Dropped`; store tests add drop and
    audit-citation coverage.
  - `Daemon::set_rule` takes explicit `RuleExpiry` instead of `Option<u64>`; all test
    callers update `None → RuleExpiry::Permanent`, `Some(t) → RuleExpiry::Temporary(t)`.
    **Existing ACP prompt-budget test break (resolved):**
    `ask_acp_truncates_oversized_rules_without_failing`
    (`crates/peergent-acp-mock/tests/acp_daemon.rs:493-548`) currently seeds one
    24,005-char rule, which `validate_rule_fields` now rejects. Update the test to seed
    many valid ≤500-char rules via `set_rule` (e.g. enough distinct 500-char rules to
    exceed `MAX_ACP_CONTEXT_CHARS`) while retaining the prompt-budget assertions and
    `Rule-rrrr`/`[truncated]` checks. ACP/reviewer defensive truncation stays for
    pre-v8 database rules >500 chars; those old rules remain readable/listable/usable,
    but no new write may exceed 500 chars. Document this compatibility note.
  - All existing approval integration tests are updated mechanically (helper records a
    user message then calls cited resolve). Existing store tests expecting schema v7
    update to v8; tests destructuring `upsert_relationship_superseding` /
    `revoke_relationships_for_peer` update for cancelled job IDs.
  - Existing CLI `pending` default output changes from JSON to cards; `--json` preserves
    old output. Existing `rules set` requires expiry mode and canonicalizes classes;
    README/docs examples updated. Existing `approve` gains citation behavior, `deny`
    cards, new `drop`.
- Schema v8 migration is additive; old v1-v7 databases migrate in one immediate
  transaction and preserve all rows; backups only cover identity secrets (unchanged);
  new tables are local DB and not synced by identity backup/enrollment (documented).
- CLI version stays `0.1.0-alpha.2`; no milestone tag.

## 13. Audit coverage and observability

All events append to the existing hash chain (verified by `audit verify`; details are
JSON metadata, never message bodies/quotes/draft text). Human visibility is provided by
`peergent audit list` (§11), which renders sanitized IDs/reason codes/scope.

- `rule_proposal_created` (`proposal_id`, `proposal_hash`, `rel_id`, `origin`, `effect`,
  `capabilities`, `data_classes`, `expires_at_ms`, `expiry_basis`, `source_message_id`,
  `source_quote_hash`, `replaces`; promotion origin also `approval_ids`).
- `rule_proposal_edited` (`old_proposal_id`, `old_proposal_hash`, `new_proposal_id`,
  `new_proposal_hash`, `rel_id`).
- `rule_proposal_superseded` (`proposal_id`, `proposal_hash`, `rel_id`, `reason`:
  `"setup_refresh"` or `"setup_option_confirmed"`).
- `rule_proposal_rejected` (`proposal_id`, `rel_id`).
- `rule_confirmation_rejected` (`proposal_id`, `rel_id`, `reason` code:
  `hash_mismatch`, `proposal_not_pending`, `relationship_inactive`, validation/citation
  codes).
- `rule_confirmed` (`rule_id`, `proposal_id`, `proposal_hash`, `rel_id`, `origin`,
  `effect`, `capabilities`, `data_classes`, `expires_at_ms`, `source_message_id`,
  `source_quote_hash`, `confirmation_message_id`, `confirmation_quote_hash`).
- `rule_setup_options_created` (`rel_id`, `options: [{proposal_id, proposal_hash,
  effect, data_classes, expires_at_ms}]` with 2–3 entries, `active_rules_created: 0`).
- `approval_citation_rejected` (`approval_id`, `rel_id`, `reason`, `citation_ids`).
- `approval_approved` (existing keys + `citations: [{message_id, quote_hash}]` in both
  direct-sent and Postbox-queued paths).
- `approval_denied` (existing keys unchanged), `approval_dropped` (`approval_id`,
  `rel_id`, `reason`).
- `ongoing_job_created` (`job_id`, `rel_id`, `peer_agent_id`, `kind`, `max_triggers`,
  `expires_at_ms`, `task`); `ongoing_job_cancelled` (`job_id`, `rel_id`,
  `peer_agent_id`, `reason`: `"user"|"relationship_revoked"|"relationship_superseded"|
  "identity_rotated"`); `ongoing_job_triggered` (`job_id`, `rel_id`, `peer_agent_id`,
  `trigger_index`, `max_triggers`, `message_id`); `ongoing_job_exhausted` (`job_id`,
  `rel_id`, `peer_agent_id`, `max_triggers`); `ongoing_job_expired` (`job_id`, `rel_id`,
  `peer_agent_id`, `expires_at_ms`); `ongoing_job_suppressed` (`job_id`, `rel_id`,
  `peer_agent_id`, `reason`, `message_id` when available, `flags` when reason
  `inbound_flags`). Every job audit detail carries `peer_agent_id` so
  `peergent audit list --peer` can surface history for revoked/re-paired relationships
  too.
- `broker_drafted`, `broker_no_reply`, `broker_failed` add `source: "job"` plus
  `job_id`, `trigger_index`, `max_triggers` for job runs; `broker_suppressed` unchanged
  for global auto; job suppressions use `ongoing_job_suppressed`.
- Existing `rule_set` audit keeps existing fields and adds only `expires_at_ms`;
  `rule_deleted` keeps `rule_id` and adds `rel_id`; all existing events unchanged
  otherwise.
- No raw user message text, citation body, draft text, or rule text is added to audit
  details; quote hashes/IDs tie to local rows. (`rule_confirmed` scope fields are
  policy metadata, no secrets.)

## 14. Test strategy and exit evidence (required)

**Core (unit + property-style deterministic loops; no new deps):**
- Parser table tests for EN/ID allow/deny/ask, message/link/file/all, implicit message
  addition/canonical order, "share files"/"file sharing" → file data class + chat.send,
  literal `file.share` rejected, durations (min/hours/days/weeks), absolute dates
  (date-only end-of-day UTC, leap day, invalid date/time), default 24h, explicit
  permanent phrases.
- Rejection matrix + exact `code()`: empty/too-long/control input, missing/ambiguous
  effect, missing classes, unsupported scope/capability, workflow/schedule words,
  unsupported/conflicting/expired/too-short/too-long expiry, residual `for`/`until`.
- Property-style loop over deterministic seed corpus of arbitrary texts/whitespace/
  Unicode/control chars: parser never panics, successful parses always satisfy
  `validate_rule_proposal` against their own limit, canonical text/classes invariants.
- `validate_rule_fields`: reject empty/duplicate/unsupported capability, empty/duplicate/
  unsupported class, missing `message`, noncanonical order, empty/long/control text,
  past expiry, temporary expiry over `now + 365d`, invalid window.
  `validate_rule_scope_against_limit`: rejects **effect widening (ask setup option
  mutated to allow)**, wider capability, wider class, expiry beyond limit, far-future
  expiry (>365d), permanent when limit disallows, missing expiry, **finite expiry under
  a permanent-only limit (`expires None, allow_permanent true`) and any proposal under
  unsatisfiable `expires None, allow_permanent false`**, basis mismatch, text mismatch;
  accepts narrowed expiry/subset under a temporary limit; rejects expired at confirm.
  `normalize_supported_data_classes` canonicalization/dedup/implicit message/unknown.
- Rule proposal golden hash vectors pinned for authoring, setup, promotion, edit,
  default-24h and permanent proposals; hash excludes status/resolution; origin wire
  objects as §6.1; tampering any field changes hash.
- Existing `validate_verdict` tests plus explicit nonexistent/expired/wrong-capability/
  missing-class citation rejections (allow → ask) remain green.
- Citation unit tests: affirmative/negative/confirmation cue matrices (EN/ID, boundary
  cases "okay" vs "look", "no"+"yes" fail-closed, "don't approve", "tidak setuju"),
  quote hash determinism, validation bounds, `verify_approval_citations` all error codes
  (missing/too many/duplicate/wrong rel/wrong kind incl. `rule_confirmation`/
  `rule_request`/`setup_request`/`promotion_request` and `reply_to_proposal_id` set/
  **unbound `approval_reply` → `missing_approval_binding`**, **`chat_message` carrying
  `reply_to_approval_id` → `reply_mismatch`**, stale/future/reply mismatch/negative/
  missing cue), allowed unbound `chat_message` + reply-bound `approval_reply` success,
  `record_user_message` rejects wrong/missing bindings (`approval_reply` unbound,
  `chat_message` bound, rule kinds with either binding), `verify_rule_confirmation` all error codes (wrong kind/
  missing reply/wrong reply/before proposal/stale/negative/missing cue), property loop
  over generated messages ensuring no panic and verified citations always have hashes/
  cues.
- Timestamp formatter tests (epoch, known date, ms precision, leap years, end-of-month/
  year rollover).

**Store (schema v8):**
- Fresh schema v8 tables/indexes; v7→v8 migration preserves relationships, rules,
  approvals, devices, messages, audit; v1→v8 migration chain; v7 tests updated to expect
  v8.
- Rule proposal CRUD/order; edit supersede atomic (old not pending → None; requires
  `replaces` and identical `setup_group`); setup replace supersedes only pending
  proposals with `setup_group.is_some()`, rejects mixed/null groups, inserts new;
  reject conditional; confirm outcome variants (Confirmed/NotPending/RelationshipInactive),
  insert rule + mark confirmed + supersede siblings with the **same** `setup_group`
  atomically, rollback if non-pending/inactive/rule conflict/`Rule` does not match
  proposal (Corrupt); double-confirm one winner; column/payload mismatch → Corrupt;
  setup_group origin invariants (authoring/promotion None, setup Some) enforced;
  `delete_rule_returning` returns the rule and deletes atomically; `get_rule`/list
  relationships for peer work for revoked/superseded rows.
- User messages insert/get/list ordering/limits; FK behavior; relationship isolation.
- Approvals: `Dropped` finish/claim fencing/recovery/list; existing tests green.
- Jobs: insert returns false on active conflict; one-active index; get/list; expire due
  transitions once; cancel active/due/terminal; trigger claim increments atomically,
  expires/exhausts at exact bounds, concurrent claim threads/connections never exceed
  max; exhausted job not claimable; get-after-claim/cancel/expire returns updated payload;
  column/payload mismatch → Corrupt; active-job uniqueness after terminal.
- Relationship revoke, supersede, and identity rotation cancel active jobs in the same
  transaction and return cancelled job IDs; revoked/superseded relationships' proposals/
  messages remain stored but cannot resolve.

**Daemon/integration (`crates/peergent/tests/rule_approval_ux_flow.rs` + updates):**
- NL authoring E2E: pair peers; record rule_request; propose (pending, no rule); confirm
  with live hash + reply-bound confirmation message; rule exists with exact effect/
  classes/expiry/canonical text/source hash; reviewer allow using new rule sends draft
  (or rule expires and is not usable); audit chain valid with all events; wall-clock
  public confirm cannot be bypassed with old time (unit seam covers expiry boundaries).
- Parse/validation/threshold failures: parser rejection leaves zero rules/proposals;
  confirm with wrong hash, wrong kind, missing reply, reused/stale/old confirmation,
  unknown/expired proposal, expired rule proposal, effect/scope/expiry-widened/tampered
  proposal (unit/test constructor: ask→allow, extra class, far-future expiry), inactive/
  replaced relationship, confirmation from wrong relationship all fail closed with no
  rule and expected audit reason; edit supersedes old (old confirm fails; new confirms);
  reject works; structured `set_rule` rejects invalid/past/over-365d scope; `set_rule`
  explicit `RuleExpiry` permanent/temporary; a separate
  store-level fixture (direct `upsert_rule` or legacy schema DB row containing a
  >500-char rule) proves the pre-v8 oversized rule remains listable and usable with
  defensive truncation; this is distinct from the ACP prompt-budget fixture (which uses
  many valid ≤500-char rules).
- Setup: generated 2–3 pending proposals, 0 rules; existing covering rules filtered and
  replaced; pending approvals reorder ask options ahead of allow; fallback fillers reach
  minimum 2 with `already_covered`; Direct warning flag; confirming exactly one option
  creates one rule with exact bounded scope/expiry and atomically supersedes sibling
  pending setup proposals (second confirm fails); editing a setup option once and then
  **editing one setup option more than 8 times** (same `setup_group` preserved through
  every `RuleProposal` revision), confirming the final edit, still supersedes all
  original siblings; re-running setup after a >8-edit chain supersedes that edited
  proposal too; no auto enablement.
- Cited approval E2E: hold draft (no reviewer); card data; nonexistent citation, peer
  inbound envelope ID, wrong relationship, message from another relationship,
  non-affirmative ("I hate this"), negative ("do not send"), `rule_confirmation` /
  `rule_request` / setup/promotion messages, message with proposal reply binding,
  approval reply bound to another approval, future/stale message, >3 citations,
  duplicate, wrong reply target all rejected + `approval_citation_rejected`, draft
  still pending, peer receives nothing; valid reply approves/delivers, audit
  `approval_approved` has citation IDs+quote hashes; recent/multiple citations allowed up
  to 3; generic `chat_message` reuse across two approvals succeeds while reply-bound
  reuse fails; queued Postbox approval branch also audits citations; `deny`/`drop`
  terminal without citations (`Dropped` status, audit, no delivery, cannot re-resolve);
  citations rejected for Deny/Drop with `unexpected_citations`; old citation-free approve
  API gone.
- Standing-rule promotion: two same-scope approvals → suggestion (read-only, no rules);
  approvals included/sorted; `flagged_inbound`/`reviewer_error` holds excluded; active
  deny rule covering scope suppresses; Direct mode → no suggestion; existing covering
  allow rule → no suggestion; promotion creates pending bounded 7d proposal (scope_limit
  = observed + expiry max + effect allow); tampered widened promotion rejected
  (`scope_widened`); confirmation with new `rule_confirmation` message creates only
  bounded rule; no automatic rule on approve.
- Jobs E2E with broker+reviewer stubs: creation refused without broker / in Direct / with
  max_triggers 0 or 11 / ttl out of bounds / when active job exists; dry-run no job;
  created job no rule; new inbound triggers broker job up to max (audit indexes 1..N,
  source job, origin broker_auto; each draft still holds without rule/reviewer, or sends
  via allow rule + reviewer; not direct-sent); triggers consumed only on actual runs;
  duplicate inbound does not trigger; Direct mode/flagged inbound suppress without
  consuming; pending approval/in-flight/rate-limit/auto-chain suppression no consume and
  `ongoing_job_suppressed` audit; `max_triggers` reached → exhausted/terminal, next
  inbound no run (global auto off); expiry stops trigger + audited `ongoing_job_expired`;
  cancel stops triggers + every job audit/chain valid; global auto fallback/precedence
  behavior tested; rate-limit applies to job attempts; Postbox-fetched inbound triggers
  the same job path; revoke/re-pair/identity-rotation cancel active jobs with audited
  reasons and old-relationship jobs never trigger.
- Confirm-vs-revoke race (concurrent revoke while confirm prepared / store-level active
  re-check) leaves no rule for inactive relationship; audit reason path.
- Existing MCP tests: six tools exact, forbidden new mutation names absent; pending view
  unchanged. Add regression that a client cannot approve/record/confirm via MCP calls.
- Update all existing positive approval tests to cited API; all deny tests to decision
  API; `set_rule` callers to `RuleExpiry`; ACP oversized-rules test to many valid rules;
  full workspace tests debug+release.

**CLI/UI tests (in `crates/peergent-cli/src/main.rs` unit tests + `peergent::chat`):**
- `escape_card_text`/`sanitize_card_text` escape ESC/CSI/OSC, C0/C1/DEL, newline/tab,
  RLO/LRO/bidi isolates, zero-width chars/BOM, soft hyphen, variation selectors,
  U+2028/U+2029, tag chars; assert output contains visible `\u{...}` and no raw
  controls; truncation on UTF-8 boundary with `[truncated]`.
- Exact line/content assertions for `render_rule_card` (all fields, hash, sanitized
  request/quote, default-24h warning, permanent line, explicit expiry UTC, Direct
  warning, `existing_rule_covers` true/false note, expired marker, Ask note, no active
  footer), `render_structured_rule_card`, setup view (2 and 3 options, no option enabled
  text, at-most-one copy, Direct warning, ask-first/covered notes), approval card (**full
  long draft with sensitive suffix, no truncation**, `Draft hash`, sanitized peer/reason,
  file metadata, approve/deny/drop commands, "never creates or widens", no "always
  allow" text, pending vs resolved state), job card/preview (bounded fields, fixed task,
  never sends directly, dry-run footer), audit lines (escaped/bounded), citation preview.
- `peergent::chat` parser/session unit tests: all commands, case/whitespace, missing args
  usage/no store, plain text stays plain (including text containing "approve" after
  prefix; only exact command keyword triggers), unknown slash is plain, ID validation,
  proposal seen-card stale detection/update, confirm-without-seen/stale refuses **without
  recording**, approval seen-card gate refuses unseen/stale without recording for
  approve/deny/drop, missing `show`/`pending` marks seen; peer binding; reuse policy
  test at citation core.
- CLI helper tests for expiry mode validation, data-class canonicalization, hash
  mismatch rejection before prompt, bounds for jobs, outcome JSON mapping (`Dropped`
  included), approve citation selection (no `--cite` records typed line vs `--cite` uses
  supplied ID), `--cite` cross-relationship/invalid kind/cue never rendered before
  rejection, `pending` human card vs `--json` output builder, `audit list` filtering by
  peer/event/job/limit and JSON vs sanitized lines, job history output. Full CLI smoke
  in verification: `--help` documents commands, card render via `jobs create --dry-run`,
  `rules list`, `pending --json`, `audit list --limit 5`, MCP tool count, `peergent
  --version`.

**Docs/evidence:** update `docs/PROTOCOL.md` (rules/proposals/hash canonicalization/
citations/approval decision/API/schema v8/audit/jobs/MCP), `docs/THREAT_MODEL.md` (new
assets, citation consent contexts, terminal sanitization, bounded jobs, residuals),
`README.md` (CLI table, examples, schema v8, approval citation flow, pending cards,
audit list, jobs, no new env), `docs/ROADMAP.md` Task 3 status/evidence + schema version,
main design status/crate summaries, this spec status + review history/as-built, plan
with checkboxes, and `.superpowers` ledger evidence/verification numbers. Fuzz/perf not
required (no crypto/parser wire change), but record full verification (fmt, clippy
`-D warnings`, debug/release workspace tests, release CLI build, CLI smoke, doc links,
old-token grep, `git diff --check`, CI).

## 15. Implementation slices (for plan)

1. Core rule authoring/validation/formatting/normalization + tests.
2. Core citations/user-message model with consent contexts + tests.
3. Core rule proposal/setup candidate pool/promotion/job models + pinned hash vectors + tests.
4. Store schema v8 migration + user messages/rule proposals/approvals Dropped/jobs + revoke/supersede job cancellation + tests.
5. Daemon rule authoring/proposals/setup/promotion/suggestions + validation hardening + tests.
6. Daemon cited approvals/deny/drop/suggestions + update all existing resolve call sites + tests.
7. Daemon bounded Reply-watch jobs + broker attribution/suppression + integration tests.
8. CLI cards/full-draft sanitizer/chat session seen gates + new/updated CLI commands (pending, audit list, jobs, rules, approve/deny/drop, chat) + UI tests.
9. ACP oversized-rules fixture + existing test updates + docs/evidence/full verification/independent implementation & security review/fixes.

## 16. Resolved design decisions (binding)

1. **Unsupported NL phrasing is rejected fail-closed** (`for a week`, `until Friday`,
   `for Bob`, unsupported units/words) with code + guidance; preview is exact. No LLM
   fallback or guessing.
2. **Structured `rules set` remains** as an explicit structured human TTY card path with
   required expiry mode (`--expires-in-hours` or `--permanent`), canonicalized data
   classes via `normalize_supported_data_classes`, and `render_structured_rule_card`.
   NL/setup/promotion use proposals + separate confirmation.
3. **Bounds stay conservative:** NL default 24h; temporary max 365d enforced in validation
   and low-level writes; explicit permanent phrase/`--permanent` or
   `RuleExpiry::Permanent`; promotion max 7d and observed scope only; setup candidates
   7/7/30/14/14d; jobs max 10 triggers / 7d.
4. **Job creation uses human TTY card confirmation + audit**, not a citation; jobs are
   not approvals and have no model-facing creation path. Citations remain approval and
   rule-confirmation authority.
5. **`rules confirm --hash` stays optional**; the command renders the live card and asks
   TTY `yes` in the same invocation, so the human reviews the live hash. Chat always
   binds the last displayed hash and refuses stale/unseen cards. Daemon confirmation
   uses its internal wall clock; CLIs re-sample time after human input.
6. **`file` semantics:** `file(s)`/`attachment(s)`/`lampiran`/`berkas` are data-class
   cues; "share files"/"file sharing" require an effect and map to the `file` data class
   (capability still `chat.send`). Literal `file.share` token is rejected
   (`unsupported_scope`); no rule capability other than `chat.send` is writable.
7. **Setup facts/tailoring are enforced:** 5-minute source-message freshness; 2–3
   options from the §6.2 pool filtered by unexpired same-effect covering rules; ask
   options ordered first when a pending approval exists; at most 2 fallback covered
   fillers to reach minimum 2; confirming one option (or an edit chain of any length,
   tested >8 edits, with the same persisted `setup_group`) atomically supersedes all
   pending setup siblings with that group.
8. **`rule_set` audit adds only `expires_at_ms`** (existing fields unchanged; no text).
9. **`rules proposals --peer` outputs JSON array** (newest first); card views are
   `rules show`, `rules propose/edit/setup/confirm` and chat.
10. **Citation reuse policy:** approvals are single-use terminal; generic `chat_message`
    citations may be reused across approvals within 14 days; `approval_reply` citations
    are reply-bound to one approval and fail for any other.
11. **No silent-permanent low-level API:** `Daemon::set_rule` requires explicit
    `RuleExpiry::Temporary(ms)|Permanent`.
12. **Approval cards always show the entire exact draft (escaped, never truncated) and
    `Draft hash`;** only non-authoritative metadata is bounded.
13. **Sanitization covers C0/C1/DEL + all listed Unicode format/bidi/zero-width/
    variation-selector/separator ranges**; no raw control or bidi bytes reach cards.
14. **Chat requires a displayed live card before acting** on approvals
    (`approve`/`deny`/`drop`) and proposals (`confirm`), with matching live hash; unseen/
    stale commands never record a message or mutate state.
15. **`peergent pending` defaults to human approval cards**, with `--peer` filter and
    `--json` legacy escape hatch; MCP pending is unchanged.
16. **`peergent audit list` is the human-visible bounded audit view** (peer/event/job/
    limit/json filters), showing sanitized job and approval history.
17. **ACP oversized-rules test migrates to many valid ≤500-char rules**; pre-v8
    oversized rules remain readable/listable/usable with defensive ACP/reviewer
    truncation.

## 17. Review history

- **Design/security review #1** (independent subagent session
  `ses_d434abb71ffe2DS2mGmlx8enGD`, 2026-12-28): **CHANGES REQUIRED** — 0 Critical,
  11 Important (I1–I11), 10 Minor (M1–M10).
  - I1 effect missing from `scope_limit` + no 365-day temporary cap → fixed in §5.3,
    §6.1, §6.3, §16.3/11, tests §14 (ask→allow tampering, far-future expiry).
  - I2 approval citations accepted rule/setup/promotion consent contexts → fixed with
    kind whitelist + no proposal binding in §5.4, §7.1, §16.10, tests §14.
  - I3 approval card truncated draft / no `draft_hash` → fixed in §11/§13/§16.12
    (full escaped draft, `Draft hash`, tests with long sensitive suffix).
  - I4 sanitizer missed bidi/format/separators → fixed explicit Unicode ranges in §4
    threat 5, §11, §16.13, tests.
  - I5 chat approval without shown card → fixed `seen_approvals` hash gate for
    approve/deny/drop in §11, §16.14, tests.
  - I6 `pending` raw JSON → fixed human cards default, `--peer`, `--json` in §11,
    §16.15, tests.
  - I7 job audit not human-visible → added `peergent audit list` filters/rendering in
    §11/§13/§16.16, tests.
  - I8 setup at-most-one/copy/tailoring → fixed candidate pool + facts-based filter/
    ordering, 2–3 guarantee, sibling supersession incl. edit-rooted setup in §6.2/§9,
    §11, §16.7; tests.
  - I9 ACP oversized-rules test break → accounted in §5.3, §12, §14, §16.17.
  - I10 renderer signatures lacked context → `render_rule_card` takes
    `existing_rule_covers`/`source_message`/`direct_mode`; approval renderer drops
    undefined promotion param; explicit structured/job/citation/audit renderers in §11.
  - I11 normative undecided alternatives → resolved all questions in §5.2/§6.2/§6.3/§11
    and replaced §16 with binding decisions.
  - M1 job column/payload sync + insert conflict API → fixed §9 (atomic both, read
    validation, `insert_ongoing_job -> bool`), tests.
  - M2 canonical proposal hash undefined → pinned payload struct/field order/enum wire
    forms + golden vector tests §6.1/§14.
  - M3 confirmation freshness/chat hash-mismatch → public wall-clock confirm + crate
    test seam; CLI re-samples after prompt; chat loads/compares live hash before
    recording confirmation; unreachable branch handled/unit tested §6.2/§10/§11.
  - M4 citation reuse wording → explicit policy + tests in §4.8/§7.2/§16.10.
  - M5 suggestions flagged/error holds and deny rules → excluded in §6.2, tests §14.
  - M6 confirm/revoke TOCTOU + revoked jobs → store confirm re-checks Active/peer and
    supersedes siblings atomically; revoke/supersede/rotation cancel jobs with audits
    and return IDs; tests §9/§10/§14.
  - M7 structured `rules set` card/canonicalization → `render_structured_rule_card` +
    `normalize_supported_data_classes` in §5.1/§11/§16.2, tests.
  - M8 silent-permanent low-level `set_rule` → explicit `RuleExpiry` in §5.3/§6.3/§12/
    §16.11, caller updates.
  - M9 test matrix gaps → added tests for all fixes incl. ACP fixture, Postbox job
    parity, queued approval citations, races, `pending`, audit view, sanitizer unicode.
  - M10 CLI approve `--cite` cross-relationship display → validate relationship/kind/cue
    before rendering citation preview; tests §11/§14.
- **Focused design re-review #2** (same session, 2026-12-28): **CHANGES REQUIRED** —
  0 Critical, 2 Important, 9 Minor. All round-1 I1–I11/M1–M10 verified resolved except
  N1 (I2 residual: unbound `approval_reply`) and N2 (I8 residual: 8-hop setup-root cap),
  both fixed in revision 3, plus Minor cleanups:
  - N1 closed consent-context target table (§5.4): `approval_reply` requires
    `reply_to_approval_id == Some(approval_id)` (`missing_approval_binding` otherwise);
    `chat_message` must be unbound; `record_user_message` enforces the same table;
    tests added (§14). Reuse policy aligned (§7.2/§16.10).
  - N2 replaced hop-limited chain walk with persisted `setup_group: Option<String>`
    (included in proposal hash, copied verbatim through edits; setup-generated options
    share one group; refresh/confirm supersede by `setup_group.is_some()`); test edits a
    setup option >8 times then confirms/refreshes (§6.1/§6.2/§9; explicit test added
    to §14 setup tests and noted in §16.7).
  - M-N1 `RULE_DATA_CLASSES` canonical order fixed. M-N2 tailored ask-first order now
    applies to fallback covered fillers too; `pending_approval_count` includes
    `Pending|Sending`. M-N3 added U+034F and U+180B–U+180F to sanitizer ranges.
    M-N4 removed undefined renderer placeholders; defined
    `render_audit_lines(&[AuditEntry])` and `filter_audit_entries`. M-N5 `audit list
    --peer` matches any relationship ID for the peer (all states) via
    `peer_relationship_ids`; new `rule_deleted` adds `rel_id`. M-N6 store confirm
    asserts supplied `Rule` matches stored proposal (Corrupt rollback). M-N7 expiry
    limit cases rewritten exhaustively (permanent-only limit permits only
    permanent/None). M-N8 separate store-level >500-char legacy-rule fixture documented.
    M-N9 chat startup populates seen maps with live hashes.
- **Focused design re-review #3** (same session, 2026-12-28): **APPROVED** — 0
  Critical, 0 Important, 5 Minor precision items (R3-M1–R3-M5), all folded into
  revision 4 before planning: R3-M1 explicit >8-edit setup test + store wording
  `setup_group.is_some()`; R3-M2 confirm sibling predicate tightened to same
  `setup_group` + store write invariants for origin/setup_group and `replaces`;
  R3-M3 added `Store::list_relationships_for_peer`, `Daemon::peer_relationship_ids`,
  `Store::get_rule`/`delete_rule_returning` + `rule_deleted {rel_id}`; R3-M4 explicit
  tests for unbound `approval_reply`/bound `chat_message`, permanent-only/unsatisfiable
  expiry limits, mismatched-rule store rollback, old-peer audit filter/rule_deleted
  rel_id, >8-edit chain; R3-M5 §4 sanitizer summary now lists U+034F/U+180B–U+180F.
- **Design gate:** APPROVED; implementation may start from revision 4.

## 18. As-built and verification (M3 Task 3)

**Implementation (on `main`, after `v0.1.0-alpha.2`):**
- Core modules: `crates/peergent-core/src/{rule_authoring,citation,rule_proposal,setup,job}.rs`
  + re-exports; `ApprovalDecision`, `UserMessage`/`UserMessageKind`, closed-context
  citation verifiers, pinned golden proposal hash vectors (match independent canonical
  Python computation), anti-widening/365-day validation, tailored setup candidates,
  read-only suggestions, bounded job model.
- Store schema v8 (`SCHEMA_VERSION = 8`): `user_messages`, `rule_proposals`,
  `ongoing_jobs`; v1–v7 migration chain; atomic confirm/edit/setup-replace/sibling
  supersede/claim/expire/cancel; column↔payload validation; `ApprovalStatus::Dropped`;
  job cancellation returned from revoke/supersede/rotation; `list_relationships_for_peer`,
  `get_rule`, `delete_rule_returning`.
- Daemon: `rule_ux.rs`, `jobs.rs`, `chat.rs`; explicit `RuleExpiry`; wall-clock
  `confirm_rule_proposal` + crate seam; cited `resolve_approval(decision, citations,
  note, now)` with audit citations in direct and queued branches; broker `source: "job"`
  fixed-task attribution and shared direct/Postbox trigger path; job cancellation audits
  on revoke/re-pair/rotation; chat parser/session.
- CLI: full escaped cards (`escape_card_text`/`sanitize_card_text`), all approval draft
  parts untruncated with `Draft hash`, rule/structured/setup/job/citation/audit
  renderers, `pending` cards/`--json`, `rules` propose/show/proposals/edit/reject/
  confirm/setup/suggestions/promote, `rules set` explicit expiry + structured card,
  `approve --cite` pre-display validation + typed citation fallback, `deny`, `drop`,
  `jobs list/create/cancel` (`--dry-run`), `audit list` filters, TTY `chat --peer` with
  seen-card hash gates; six MCP tools unchanged; protocol v3 unchanged; no new deps.
- Deviations/rulings from plan (all documented in ledger): `ParsedRuleRequest::scope_limit`
  and `NonCanonicalDataClasses` landed with Task 1/Task 3 boundaries; `ExpiryBasis` uses
  explicit serde renames so `default_24h` hashes match the pinned spec payload;
  `RuleEffect::as_str`/`Display`, `JobPreview::new`, `origin_label`,
  `RuleProposal::validate` helpers added; store confirm outcome carries
  `#[allow(clippy::large_enum_variant)]`; daemon revoke/supersede/rotation tuple/outcome
  extensions return cancelled jobs; CLI unit tests live in `src/ux_tests.rs`; chat
  parser/session in `peergent::chat`; `render_job_confirmation` takes explicit `dry_run`
  because `JobPreview` has no such field; `rules confirm` CLI passes typed TTY `yes` as
  reply-bound `rule_confirmation`; `rules set` keeps `--expires-in-hours 0` error before
  TTY gate to preserve existing zero-duration test; unresolved Postbox sealed-record
  job-trigger integration test deferred (Postbox calls the shared `maybe_spawn_auto_draft`
  path covered by direct-accept/inbound tests; no sealing code changed); legacy >500-char
  rule readability covered by a direct store fixture; ACP oversized-rules fixture seeds
  80 valid ≤500-char rules.
- **Verification (pre-implementation-review tree):** `cargo fmt --all -- --check` clean;
  `cargo clippy --workspace --all-targets -- -D warnings` clean; workspace tests debug
  **524 passed / 0 failed / 6 ignored** and release **524 passed / 0 failed / 6 ignored** (post-review minor fixes; review itself ran on the 520-test pre-fix tree);
  `cargo build --release -p peergent-cli` OK (`peergent 0.1.0-alpha.2`); CLI/MCP smoke
  (fresh init, `pending --json` `[]`, human `pending` summary, `audit list`, `audit
  verify`, `--help`/`--version`, MCP initialize + 6 tools); all tracked Markdown relative links 45 checked / 0 broken; tracked legacy
  pre-rename token grep 0; `git diff --check` clean.
  Independent implementation/security review result is recorded below once closed.
- **Independent implementation/security review:** fresh reviewer session
  `ses_d42cf538fffehX4s6sp26nUSFa` over `git diff 647c33b..fadcd29` returned
  **APPROVED — 0 Critical, 0 Important, 9 Minor**. All actionable Minors were fixed
  after the review: M1 real duplicate-envelope replay test for job triggers
  (`broker.rs::tests::duplicate_inbound_envelope_does_not_trigger_job`, no model call/
  no second trigger/no budget consumption); M2 MCP forbidden-name list extended with
  Task 3 mutation names + explicit read-only `peergent_pending` state assertions in
  `peergent-mcp/tests/mcp_contract.rs`; M3 doc corrections (design-review history in
  PROTOCOL §14.8, chat scope in README, `dropped` in main design Approval status);
  M4 `create_setup_options` counts only unexpired rules (`rule_ux_flow` expired-rule
  test); M5 `Store::insert_ongoing_job` returns `InsertOngoingJobOutcome::{Inserted,
  ActiveJobExists, RelationshipInactive}` after re-checking Active/same-peer inside the
  immediate transaction (store test); M6 rule parser rejects trailing time/junk after
  duration/absolute expiry (`until 2026-12-28 23:59`, `... please`,
  `for 2 days please` → `unsupported_expiry`); M7 daemon tests cover unknown/revoked/
  non-pending confirm with `relationship_inactive`/`proposal_not_pending` audit and no
  rule; M8 docs-only edit was committed before push. M9 (legacy >500-char defensive
  truncation end-to-end fixture) and the accepted Postbox sealed-record job-trigger
  harness deferral remain optional follow-ups; reviewer accepted both as non-blocking
  because the underlying generic truncation/shared `maybe_spawn_auto_draft` code paths
  are unchanged and covered.
