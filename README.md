# Peergent

**Connect your AI. Get things done together.**

**Peergent** (Peer + Agent) is an open-source, local-first **trust daemon** that lets your
personal AI agent collaborate with the agents of people you trust — for work and life.
Every relationship is 1:1, end-to-end encrypted, governed by explicit sharing rules, and
mediated so that a compromised or confused agent cannot leak data on its own.

> **Status: `v0.1.0-alpha.2` release + M3 Tasks 1–5 (protocol v3 hybrid post-quantum +
> identity/trust lifecycle; rule & approval UX with deterministic core; loopback-only
> local web human control plane; first-class harness adapters/hooks/onboarding for
> OpenCode, Claude Code, Codex CLI, Gemini CLI legacy, and Antigravity CLI) on `main`;
> M1 + M2 exit gates met.**
> Core pairing, encrypted messaging, mediated outbound review/approval, inbound
> verification, MCP server, CLI, the iroh QUIC transport backend (NAT traversal, relay
> fallback, multi-endpoint invites), broker wiring (`peergent ask`, optional auto-draft,
> consent-aware calendar free/busy stub, trust-preset consent), an optional **ACP runtime
> adapter** (`peergent ask --runtime acp` with process-isolated external harnesses),
> explicit per-relationship **Direct mode** (human opt-in lower-security tier; bypasses
> reviewer/hold for benign turns only, keeps precheck/signing/audit/revocation, disables
> automatic auto-draft, and holds flagged-inbound model-origin drafts as `flagged_inbound`),
> **deterministic inbound prompt-injection defenses** (flagged inbound messages suppress
> auto-draft, disable broker calendar tools, force human review even after reviewer allow
> or model-origin Direct asks, and are labeled in prompts, audits, and CLI transcript),
> **Postbox offline store-and-forward** (optional blind relay; direct-first with explicit
> `Queued` outcomes, end-to-end sealed records with rotating routing IDs, durable SQLite
> v6 sender outbox, retry/backoff, idempotent deposit/ack/dedupe, bounded TTL/quotas,
> revocation/generation-pinning, recipient poll/auto-draft parity, and CLI/MCP status),
> and **protocol v3 hybrid post-quantum cryptography (M3 Task 1)** — hybrid PQNoise TCP
> (`X25519+ML-KEM-768`), iroh `X25519MLKEM768` enforcement, mandatory hybrid responder
> channel authentication, hybrid Ed25519+ML-DSA-65 signatures on invites/pairing/envelopes,
> legacy fail-closed/re-pair and display-only history), and **M3 Task 2 identity/trust
> lifecycle** — root-anchored key generations with dual rotation certificates, peer root
> pinning and rollback/same-gen/skip/partial-reuse rejection, keystore v3 with persistent
> v1 provenance, passphrase/recovery-code encrypted backups, authenticated multi-device
> enrollment, local device revocation/rotation, and schema v7), and **M3 Task 3
> rule & approval UX with deterministic core** — NL rule previews with exact
> confirmation cards, tailored 2–3 option per-connection setup (at most one confirmed),
> chat-native cited approvals with deny/drop paths, read-only standing-rule suggestions
> requiring explicit 7-day preview+confirmation, and explicit bounded Reply-watch jobs
> with human-visible `audit list` — and **M3 Task 4 local web human control plane** —
> loopback-only authenticated `peergent web` (one-time link in URL fragment, TTY `link`
> reissue, strict Host/Origin/CSRF/CSP, embedded React UI) with Connections + Conversation
> transcript (untrusted peer labels, flags, full text), copy-only "Ask your agent about
> this" prompt handoff, Approval center (full draft/hash, cited reply or citation
> approval, deny/drop), per-connection Settings (detach/re-attach, revoke, mode/preset,
> rule preview/confirm/edit/reject/setup/suggestions/history/delete, bounded Reply-watch
> jobs), pairing host/join with multi-frame QR + both-sides SAS confirmation, Activity
> audit/verify, and System doctor — and **M3 Task 5 harness adapters, best-effort wake,
> and onboarding** — backed-up/idempotent `peergent setup <agent>` (plain ESM OpenCode
> plugin v2 with context hook + idle push, Claude Code merged hooks/MCP + static plugin
> bundle, Codex merged hooks/config with `/hooks` trust, Gemini CLI legacy extension,
> native Antigravity plugin with `SessionStart`-only `injectSteps` system notice),
> read-only counts-only `peergent hook`, and total read-only adapter diagnostics in
> `peergent doctor` — are implemented and tested; adapters add no MCP/protocol/schema
> authority and TCP remains available via `--no-iroh`. The M3 milestone tag
> `v0.1.0-alpha.3` waits for the M3 exit gate. The
> reference Postbox relay is an in-memory plain-TCP service for local/private testing; the
> deployable durable/TLS/QUIC/admission-controlled **Concierge** service is M6 (same
> protocol). Not yet included: kernel-sandboxed harness execution, real calendar
> connectors, shared Spaces, ML classifier model,
> hybrid PQ Postbox record sealing, multi-device message/roster sync or cloud escrow/
> remote wipe, web identity/key/device management, or audited crypto dependencies. See
> [docs/ROADMAP.md](docs/ROADMAP.md).
> Do not treat this alpha as production security software.

Peergent is an independent project, not affiliated with or endorsed by Meta. References to
Muse Network are comparative only; no Meta code, names, or assets are used.

## Why

Your coding and personal agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, Antigravity
CLI, any MCP client) live in silos. When you plan something with another person, you become the message
bus: copying availability, preferences, and context between assistants — often sharing
more than needed.

Peergent gives each person a daemon that can talk to another person's daemon with:

- **1:1 pairing** via a single-use signed `prg3` invite (protocol v3, multi-endpoint,
  hybrid Ed25519 + ML-DSA-65 signature, max 32 KiB) and a mutual SAS code (6 digits + 2
  words, v3 domain) with an explicit host/invitee completion ack. Re-pairing an existing
  peer warns both humans before SAS confirmation when pinned keys/generation change, and
  live peers pin root keys to reject root substitution, rollback, same-generation swaps,
  partial key reuse, and skipped rotations.
- **Self-sovereign identity lifecycle:** `identity rotate` generates fresh operational
  Ed25519/X25519/ML-DSA-65/ML-KEM-768 keys under a stable root-anchored `agent_id` with
  root-signed + previous-generation co-signed certificates and revokes local links/device
  records; `devices enroll`/`devices join` add a new device via a one-time `dev1` code,
  dual human SAS confirmation, explicit code-phishing warnings, and a signed hybrid
  enrollment transcript (TCP-only, no server); `devices revoke` is local rotation +
  manual peer re-pair (no remote wipe/cloud escrow); encrypted backups use a distinct
  passphrase or a 24-word 138-bit recovery code (`PEERGENT_BACKUP_SECRET`) with strict
  pre-KDF header/KDF bounds; no sync/fan-out or per-device messaging keys. Keystore v3
  preserves v1/v2 read support and `legacy_v1_derived` root warnings.
- **Transport choice, hybrid post-quantum, end-to-end verified**: PQNoise
  `Noise_hybridXX_25519+MLKEM768_ChaChaPoly_SHA256` over TCP (clatter + ML-KEM-768
  adapter) for local/LAN/offline, plus an **iroh 1.7 QUIC backend** (NAT traversal, hole
  punching, blind relay fallback, optional n0 discovery) that requires the
  `X25519MLKEM768` TLS group immediately after handshake, uses the Ed25519 identity as
  the iroh endpoint id, pinned four-key identities, and hybrid-signed v3 envelopes.
  Every connection (both transports) must pass mandatory responder hybrid channel
  authentication before the dialer sends an invite secret or envelope; pairing
  transcripts and SAS bind a per-connection channel binding (Noise handshake hash or TLS
  exporter v3). Invites carry multi-endpoint descriptors (`tcp` and `iroh`) and dialing
  races reachable endpoints with channel auth per attempt, falling back between iroh and
  TCP. Use `--no-iroh` for strict TCP-only/offline operation.
- **Offline delivery via Postbox (M2 Task 6, optional)**: direct TCP/iroh delivery
  always runs first. When a peer is unreachable and `PEERGENT_POSTBOX_URL=tcp://host:port`
  is configured, the signed envelope is sealed end-to-end (ephemeral X25519 +
  XChaCha20Poly1305, AAD binding routing/deposit IDs, expiry, and ephemeral pub; key context
  binding agent/relationship/generation IDs) into an opaque relay record with a rotating
  24 h routing ID and random deposit ID, then durably committed in one SQLite v6
  transaction (local message + `postbox_outbox`, and approval finish for approvals) and
  returned as `Queued` (`SubmitOutcome`/`ResolveOutcome`/`BrokerDraftOutcome`; `Queued`
  means durable local outbox/relay acceptance, not recipient receipt). The relay sees no
  keys, plaintext, agent IDs, relationship IDs, or parts, and cannot forge records: sender
  authorship is proven only by the hybrid Ed25519 + ML-DSA-65 signature on the inner v3
  envelope verified against the pinned peer keys. Postbox record sealing itself remains
  classical X25519/XChaCha20Poly1305 (not yet hybrid PQ). The sender outbox retries with
  saturating backoff (5 s → 1 h), enforces
  TTL (72 h), 32/relationship and 256-total rows, serializes drains (in-process mutex + OS
  lock), reconciles revocation/generation/capability (cancels or withdraws/tombstones
  cancelled records; `Paused` suspends), and expires rows with audits. Recipients poll
  active relationships (`peergent postbox poll`, or a detached background task in
  `peergent serve`), derive a ≤6-ID routing window, validate one Fetch response per
  relationship (frame/record limits, unique deposit IDs), decrypt/open, then run the same
  relationship/pin/generation/expiry/Ed25519 checks and inbound ingest/flag/auto-draft/
  dedupe pipeline as direct inbound before acking; terminal rejections are acked, and
  `routing_mismatch` records are not. `postbox_rejected`/`inbound_rejected` record stable
  reason codes; auto-draft is suppressed for flagged turns and never re-spawned by
  duplicate redeliveries after a lost ack. CLI/MCP status expose `postbox_mode` and outbox
  counts (no new MCP tools), `peergent send`/`approve` print queued JSON, and
  `PEERGENT_POSTBOX_POLL_SECS` (default 30, 1..=3600) controls the serve/poll cadence. The
  in-memory reference relay (`peergent-postbox`, plain TCP) is local/private/testing scope
  with strict per-mailbox/global quotas, tombstones, frame caps, connection limits, and
  timeouts; the durable/TLS/QUIC/admission-controlled Concierge is M6.
- **Mediated outbound drafts (default)**: deterministic secret/size prechecks → optional
  reviewer model with strict, deterministically validated rule citations → allow, deny,
  or hold for human approval. With **no reviewer configured, every mediated draft is
  held** (Strict mode).
- **Rule & approval UX with a deterministic core (M3 Task 3)**: natural-language rule
  requests (bounded English/Indonesian phrase grammar, no LLM) parse to a pending exact
  preview card showing request, effect, `chat.send`, canonical data classes
  (`message/link/file`), canonical rule text, exact UTC expiry + basis (24h default when
  omitted, explicit permanent, 365-day temporary cap), source message/quote hash, and a
  pinned proposal hash; nothing is active until a separate reply-bound confirmation
  message plus exact card hash/TTY yes. `rules setup` offers 2–3 tailored narrow opt-in
  options (filtered by active rules, ask-first when approvals are pending; confirming one
  or any edit chain supersedes siblings). `peergent pending` shows full escaped approval
  cards (entire draft, `Draft hash`, reject/drop guidance); approving requires 1–3
  daemon-verified citations to the human's own `user_messages` (closed consent kinds:
  reply-bound `approval_reply` or unbound recent/original `chat_message`; rule/setup/
  promotion/confirmation messages never approve), `drop` discards without delivery, and
  repeated approvals only suggest bounded 7-day standing rules that still need a preview +
  explicit confirmation. `peergent chat --peer` is the human control surface with
  shown-card hash gates; free text never auto-approves. Ongoing work is only the explicit
  bounded Reply-watch job (`jobs create`, 1–10 triggers, ≤7 days, fixed broker task,
  normal reviewer/hold pipeline, Atomic trigger budget, cancellation on revoke/re-pair/
  rotation) with history in `audit list`. Six MCP tools remain unchanged; schema v8 adds
  local user messages, rule proposals, and jobs.
- **Local web human control plane (M3 Task 4)**: `peergent web` binds only `127.0.0.1`
  or `::1` and requires an interactive TTY; it prints a one-time sign-in link (token in
  the URL fragment, single-use, 10 minutes, reissue with `link` + Enter, Ctrl-C stops
  gracefully). One-time bootstrap + in-memory sessions (hashed cookies, `HttpOnly;
  SameSite=Strict`, 8-session cap, 12 h idle/24 h absolute) + per-session CSRF + strict
  Host/Origin/Sec-Fetch-Site/JSON checks + CSP/no-CORS protect the local UI;
  `--public-url https://...` supports a user TLS reverse proxy/tunnel with exact-origin
  checks, `__Host-` Secure cookies, and HSTS. The embedded React bundle (built with Bun +
  Vite, self-hosted fonts, no remote requests/telemetry) covers Connections, pairing
  host/join with invite copy + multi-frame QR and both-sides SAS confirmation, full
  untrusted transcript, copy-only "Ask your agent about this" prompt handoff, held-draft
  Approval center requiring cited replies/citations + `expectedDraftHash`, per-connection
  Settings (detach/re-attach pause/resume, revoke, trust preset, Mediated/Direct with
  typed confirmations, rule authoring/preview/confirm/edit/reject/setup/suggestions/
  history/delete, Reply-watch jobs), read-only Rules overview, Activity audit filters/
  verify/live updates, and System doctor. Approvals still run through the daemon and a
  detached server-owned delivery task; detach/pause blocks delivery/approve/rule writes,
  cancels jobs (`relationship_paused`), defers Postbox fetch races (`deferred`), and
  suspends outbox rows until resume. No new MCP tools, protocol or schema changes (v3,
  six tools, schema v8).
- **Harness adapters, hooks, and onboarding (M3 Task 5)**: `peergent setup <agent>` writes
  reviewable local adapters with pre-write 0700 backups, two-phase staging/rollback, and
  byte-for-byte idempotence (`--dry-run`, `--yes`, `--home`, `--binary`; `--print`/`mcp`
  keep print-only snippets). Supported: **OpenCode** plugin v2 (plain ESM, zero npm deps;
  `ctx.mcp.transform` MCP, counts-only context notice with cache/dedupe/bounds, best-effort
  `session.idle` push via OpenCode's own push API), **Claude Code** (merged
  `settings.json` hooks + `.claude.json` 0600 user MCP + managed wrappers; static
  `integrations/claude-code/peergent-plugin/` bundle for `--plugin-dir`), **Codex CLI**
  (merged `hooks.json` + `toml_edit` `config.toml` preserving comments/trust state;
  `/hooks` review/trust required), **Gemini CLI legacy** extension, and **Antigravity
  CLI/App/IDE** native local plugin (`~/.gemini/config/plugins/peergent/`; Google
  replaced Gemini CLI for consumers with Antigravity on 2026-06-18; SessionStart-only
  agent-facing counts notice, no human/imperative `userMessage`). Wrappers embed the
  binary/data dir and contain no secrets; only the MCP wrapper reads the passphrase (MCP
  env or OS keychain), hook launchers unset it and fail open silently, and the OpenCode
  plugin strips it from hook child env. `peergent hook --agent ... --event ...` is
  read-only (`Store::open_read_only`, schema v8 check), needs no passphrase/daemon/stdin,
  and emits only counts + static guidance for current active/paused relationships (no
  peer content/IDs/blocking fields). `peergent doctor [--home]` adds a total read-only
  `adapters` map (`installed`/`not_installed`/`stale`, paths, sanitized detail) + stale
  warnings. No protocol/schema/MCP authority changes; see [`docs/ADAPTERS.md`](docs/ADAPTERS.md)
  for layouts, backups/restore, hook output shapes, manual demos, and version matrix
  (OpenCode 2.6.7, Claude 2.1.358, Codex 0.180.0, Antigravity `agy` 1.6.4 live-validated;
  Gemini CLI legacy docs/live-validate caveat; interactive TUI demos manual).
- **Direct mode (explicit human opt-in, lower security tier)**: per relationship,
  `mediated` (default) or `direct`. A human enables Direct with `peergent peers set-mode
  --peer <peer> --mode direct` (interactive-terminal confirmation with a warning;
  MCP/agents cannot change it; re-pairing resets to mediated). Direct drafts bypass
  reviewer/rule lookup and hold/approval for benign turns only: deterministic precheck,
  Ed25519 signing, E2EE, audit, revocation/pinning, size/part limits and the `chat.send`
  capability still apply. Automatic broker auto-draft is suppressed in Direct
  (`broker_suppressed`, reason `direct_mode`); explicit human-initiated broker/ACP `ask`
  sends directly after precheck for benign turns with its origin audited, while
  model-origin drafts on a flagged-inbound turn hold as `flagged_inbound` for human
  approval (M2 Task 5; human/MCP drafts have no peer context and are unaffected). Mode is
  local (never transmitted to the peer); status and peer listings expose
  `mode`/`lower_security_tier`/`direct_peers`.
- **Inbound prompt-injection defenses (deterministic, M2 Task 5)**: every inbound
  envelope is screened by `peergent-core::inbound` for six flag codes —
  `forged_authority`, `already_approved`, `instruction_override`, `hidden_content`
  (zero-width/bidi/tag/control/HTML-comment tricks in text, attachment names, or MIME
  metadata), `credential_exfiltration`, and `link_anomaly` — with bounded linear-time
  checks (attack + benign English/Indonesian corpora, encoded/obfuscated attacks).
  Screening is language-agnostic where it matters: NFKD normalization + homoglyph
  folding (including smart apostrophes), combining/hidden-character stripping,
  spaced-letter/leetspeak/ROT13/reverse views, and bounded decoding of percent,
  HTML-entity, `\uXXXX`, base64 (nested once), hex, base32 (case-insensitive), binary,
  decimal-codepoint, and Morse payloads with alignment offsets and printable/hidden-run
  splitting. Overlapping encoded matches are clustered and only the single best
  canonical decode per cluster is emitted (cluster key: pattern hits, printable length,
  hidden signal, span; alignment key: pattern hits, hidden signal, printable length,
  fewest trims), so non-printable/misaligned edge filler
  (invalid UTF-8/control bytes, odd nibbles, extra groups, out-of-range decimal tokens)
  cannot reject the whole candidate, mid-payload control/invalid bytes and tight
  cross-candidate splits reconstruct phrases, and decoded link counts are not inflated;
  nested replacement keeps pattern-bearing outer runs (encoded `PEERGENT_*` references
  detected). Hidden characters/HTML comment markers revealed after decoding (including
  control bytes and line/paragraph separators) flag `hidden_content` only via the
  guarded decoded signal (no unguarded scan of decoded strings, edge NUL padding
  stripped, no hidden-only flags from trimmed alignments without a pattern hit, hidden
  signals accumulated across overlapping encodings, aligned decodes winning hidden
  ties). Explicit format invisibles/comments flag in readable text and override a small
  fraction of stray invalid bytes (≤10% replacements, ≥90% printable of total chars);
  candidate decoders require control-byte-only signals to have ≥10 visible chars, ≥8
  ASCII letters, ≥6 ASCII lowercase letters, ≤1/12 controls and no replacements (exact
  percent/binary decoding keeps short-control sensitivity). Benign encoded corpus,
  dirty/trimmed-token and deterministic 5,000-token random regressions (5 alphabets,
  lengths 12–32, 300 embedded-prose cases, 23 previously-found tokens; local 150k-token
  probe zero flags) cover false positives; appending an invalid byte can suppress a
  control/soft-hyphen-only decoded hidden signal (documented residual), and coincidental
  readable-text decodes with controls/invisibles remain a conservative residual.
  Decoded and transformed views derive one extra leetspeak/ROT13/reversed layer
  (encoded compositions flagged; deeper layers residual). Candidate minimums are 12
  data chars (base64) / 16 (hex/base32).
  Attachment name/MIME metadata is scanned too; scans cover 32,000 chars with a
  separator-inclusive 32-part budget, 18× NFKD-expansion cap, and a keyword/window
  prefilter so expansion-heavy input stays fast (max-size 32k U+FDFA ~tens of ms). English/Indonesian phrasing patterns are cheap hints, not
  global coverage — an optional **local** multilingual classifier (M4) plugs in
  additively via `InboundDetector` (flags union, never clear baseline; never sole
  authority). Newly inserted flagged messages audit `inbound_flagged` (codes only), never
  block delivery, and tighten outbound behavior: automatic auto-draft is suppressed
  (`broker_suppressed`, reason `inbound_flags`), broker `calendar_freebusy` queries are
  denied for the turn (`broker_tool_denied` with `inbound_flags`) even with a
  collaborator/trusted preset, reviewer/broker/ACP prompts carry the flags (plus explicit
  untrusted delimiters), and the daemon deterministically holds model-originated drafts
  with trigger `flagged_inbound` — overriding a reviewer `allow` (even with valid rule
  citations) and manual broker/ACP asks in Direct mode — until a human approves.
  Human/MCP drafts carry no peer context and are unaffected; flags reset with the next
  inbound message. CLI `inbox`/`serve` JSON includes `inbound_flags`.
- **Broker wiring (manual or opt-in auto-draft)**: an inbound peer message or
  `peergent ask --peer <peer> --request <task>` can ask a local broker model to propose a
  reply (tool loop with `calendar_freebusy` only, text-only output). In Mediated
  relationships proposals are never sent directly: they pass the same precheck → reviewer
  → hold/approve pipeline, with the untrusted peer message, deterministic
  `inbound_flags`, and a `draft_origin` label shown to the reviewer. In Direct
  relationships automatic auto-draft is suppressed, and explicit human-initiated `ask`
  sends directly after precheck with its origin audited (flagged inbound turns still hold
  for human review). Auto-draft is off by default, pinned to the triggering relationship,
  and suppressed for Direct relationships, flagged inbound messages (`inbound_flags`),
  pending or sending approvals, in-flight runs, automatic reply chains, outbound rate
  (5/10 min), and a per-relationship automatic attempt budget (5/10 min). A flagged
  inbound turn also disables the `calendar_freebusy` tool for that broker run. Calendar
  free/busy access is gated by explicit per-relationship consent (`collaborator` or
  `trusted` preset grants `calendar.freebusy.read`; the default `restricted` does not) and
  re-checked on every tool query; the built-in stub connector returns deterministic
  synthetic slots until real connectors arrive in M5.
- **ACP runtime adapter (opt-in, manual)**: `peergent ask --runtime acp` can run an external
  Agent Client Protocol harness (`opencode acp`, `claude-agent-acp`, `codex-acp`,
  `gemini --acp`, or a custom command) as the drafting runtime instead of the built-in
  broker. The harness runs in an ephemeral private temp workspace with every `PEERGENT_*`
  env variable and bare `PEERGENT` removed (case-insensitive), its own process group
  (Unix), 1 MiB stdout frame and 8 MiB per-run stream caps, and an overall timeout
  (default 120 s) with TERM → KILL cleanup. Peergent advertises no
  filesystem/terminal client capabilities, passes `mcpServers: []`, and **denies every**
  permission request; in Mediated relationships the draft flows through precheck →
  reviewer (`draft_origin: acp_ask`) → hold/approval, while in Direct relationships it is
  prechecked and sent directly with origin audited; flagged inbound turns hold with
  `flagged_inbound` in both modes. Kernel-level sandboxing
  (bwrap/Landlock/seccomp/cgroup) is
  M4; the harness is a same-UID trusted binary whose untrusted model behavior is
  contained, not a confined untrusted process (see `docs/THREAT_MODEL.md`).
- **Hash-pinned approvals with fenced at-most-once claims**: a held draft is first claimed
  (`pending → sending`) under a random `claim_id` fencing token plus a per-approval OS
  file lock held for the whole resolution, delivered only after a human approves, and
  marked approved only after the peer acknowledges. Tampering, concurrent approvals
  (in-process or across processes), and delivery failures are handled safely: failures
  release the claim so the draft stays pending; a resolver re-checks its claim
  immediately before sending; a live claim is never preempted (even if suspended past
  its lease), and claims abandoned by a crashed process are recovered to pending when a
  daemon opens the store. A stale resolver cannot finish or release a newer claim.
  Retries reuse a deterministic message id so receivers deduplicate lost-ack retries.
- **One live relationship per peer**: pairing again with the same peer revokes the older
  link (`relationship_superseded`); `revoke` cuts every live relationship with that peer.
- **Agent-safe MCP surface**: the MCP server exposes only status/list/read/send-draft/
  pending/audit-verify tools. Approving drafts, changing rules, reading raw inbound
  messages (`inbox`/`serve`), and revoking peers are CLI actions that require an
  **interactive terminal confirmation** (`Type 'yes'`) and are not available over MCP.
  That TTY check is an accidental/automation guard, **not proof that a human is
  present**: any PTY satisfies it, and a same-user shell agent can read the keychain or
  the MCP child's environment and access the data directory. The real boundary is the
  MCP tool surface plus OS-level isolation: scope the passphrase to the `peergent mcp`
  child (e.g. [`integrations/peergent-mcp-wrapper.sh`](integrations/peergent-mcp-wrapper.sh))
  and, for strong isolation, run the host agent under a separate OS account/sandbox that
  cannot read `~/.peergent` or your secrets (see `docs/THREAT_MODEL.md`).
- **Tamper-evident local audit log** (hash-chained) and an encrypted keystore
  (Argon2id + XChaCha20-Poly1305, keystore v3 with four independent operational key
  seeds + root-anchor provenance, file mode 0600; v1/v2 read-only, v1 provenance and old
  root material remain documented residuals — see THREAT_MODEL).

## How it works

```text
Host agents (OpenCode, Claude Code, Codex CLI, Gemini CLI, any MCP client)
        │  MCP stdio: status, list_peers, list_rules, send_draft, pending, audit_verify
        ▼
  Peergent daemon ── reviewer (optional OpenAI-compatible endpoint; absent => hold all)
        │         └── broker (optional; `peergent ask` or opt-in auto-draft after ack)
        │             └── consent-aware calendar free/busy (per-query capability check)
        │  hybrid PQNoise/TCP or iroh QUIC (required X25519MLKEM768), pinned keys,
        │  channel auth, channel binding v3, hybrid Ed25519+ML-DSA-65 envelopes
        │  fallback if unreachable + configured: blind Postbox relay
        │  (opaque sealed records; Queued != recipient receipt)
        ▼
   peer's Peergent daemon  ◄──►  human decides via `peergent approve|deny|rules|inbox`
```

Read [docs/PROTOCOL.md](docs/PROTOCOL.md) for the wire contract,
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is and is not defended, and
[docs/superpowers/specs/2026-12-27-peergent-design.md](docs/superpowers/specs/2026-12-27-peergent-design.md)
for the binding design.

## Quick start

Requirements: Rust 1.96+ (edition 2024), macOS or Linux. TCP pairing works offline;
  iroh pairing/everything else needs UDP/QUIC and relay reachability (n0 public relays by
  default, or your own relay via the library `IrohConfig`); pass `--no-iroh` to disable
  iroh entirely and avoid discovery/relay traffic.

```bash
cargo build --release
export PATH="$PWD/target/release:$PATH"

# Every command that opens the keystore needs the passphrase in the environment.
export PEERGENT_PASSPHRASE='use-a-long-random-passphrase'

# 1. Create your local identity (stored in ~/.peergent; override with --data-dir)
peergent init --name "Alice"
peergent status

# 2. Pair with Bob (run `pair host` on Alice's machine and `pair join` on Bob's).
#    Pairing commands need an interactive terminal for the SAS confirmation.
#    Alice (advertises TCP + iroh by default):
peergent pair host --listen 127.0.0.1:7777
#    -> prints: peergent://pair#prg3.... and every advertised endpoint (tcp/iroh)
#    Bob:
peergent pair join 'peergent://pair#prg3....' --listen 127.0.0.1:7778
#    On a LAN/VPS where you bind a wildcard, advertise a reachable address:
#    peergent pair host --listen 0.0.0.0:7777 --advertise 192.168.1.10:7777
#    (wildcard binds without --advertise are rejected)
#    Strictly local/TCP-only or offline (no iroh/relay/discovery traffic):
peergent pair host --listen 127.0.0.1:7777 --no-iroh
#    peergent pair join 'peergent://pair#prg3....' --listen 127.0.0.1:7778 --no-iroh

# Both sides print the same SAS (e.g. `123 456 · maple · harbor`). Type `yes` on both;
# each side has up to 5 minutes to confirm. The host persists and sends a completion ack
# only after the invitee's final acknowledgement, and the invitee persists only after
# receiving that ack, so an expired prompt cannot leave one side paired alone. After
# pairing each side keeps listening for inbound messages on its listener endpoints
# (TCP and/or iroh).

# 3. Propose a draft (in another terminal, with the same PEERGENT_PASSPHRASE)
peergent send --peer prg_<bob_agent_id> --text "Which evenings work next week?" \
  --request "Coordinate dinner with Bob"
# -> {"status":"held","approval_id":"appr_...","reason":"No reviewer configured; strict mode requires human approval."}

# 4. A human approves it in an interactive terminal; the peer must be reachable
peergent pending
peergent approve appr_... --reason "approved by Alice"   # prompts: Type 'yes' to confirm
peergent inbox --peer prg_<bob_agent_id>

# 5. Optional: grant calendar free/busy consent (TTY-gated, audited) and ask the broker
peergent peers set-preset --peer prg_<bob_agent_id> --preset collaborator
peergent ask --peer prg_<bob_agent_id> --request "Suggest two times for dinner next week"
# -> {"status":"held","runtime":"broker","steps":2,"approval_id":"appr_...","reason":"..."}
#    (needs a broker model; see "Broker, auto-draft, and calendar consent" below)

# 6. Optional: offline delivery through a Postbox relay (separate blind service)
#    Both daemons point at the same relay endpoint; direct delivery still runs first.
export PEERGENT_POSTBOX_URL='tcp://relay.example:7000'   # optional; tcp://host:port only
export PEERGENT_POSTBOX_POLL_SECS=30                      # optional 1..=3600, default 30
#    Local/private testing: start the in-memory reference relay with
#    cargo run -p peergent-postbox --example relay -- 127.0.0.1:7000
#    (plain TCP, local scope; deployable M6 Concierge adds durability/TLS/QUIC/admission)
peergent postbox poll    # one-shot drain + fetch; prints PostboxPollReport JSON
# peergent serve also runs this poll in a detached background task when configured.
# `send`/`approve`/broker/ACP ask/MCP send_draft return {"status":"queued","message_id":...,"expires_at_ms":...}
# when the peer is unreachable; `status`/`doctor` show postbox_mode + postbox_outbox counts.

# 7. Optional: local web human control plane (loopback only; TTY required)
#    Build the UI first (checked-in sources; `web/dist` is generated, not committed):
cd web && bun install --frozen-lockfile && bun run build && cd ..
peergent --no-iroh web --bind 127.0.0.1:7778
#    Open the printed one-time `Peergent web UI: http://127.0.0.1:7778/#bootstrap=...` link.
#    Type `link` + Enter in that terminal for a fresh link (invalidates the old one);
#    Ctrl-C stops the server (SSE, pairing workers, and web-paired listeners stop).
#    Behind your own TLS reverse proxy/tunnel: --public-url https://peergent.example
#    (still binds loopback; Peergent never binds a LAN interface or terminates TLS).
```

> Two people on the same machine can test pairing with different `--data-dir` directories
> and different `--listen` ports. Across networks, iroh (enabled by default in the CLI)
> handles NAT traversal via hole punching and relay fallback; if iroh is disabled or
> unavailable, a reachable TCP address (LAN, Tailscale, port-forwarding, or a public VPS)
> is still required. Relay operators see metadata and ciphertext only.

### Reviewer configuration (Balanced mode)

Without a reviewer, Peergent runs in **Strict** mode and holds every non-blocked draft for
a human. To let a reviewer model auto-allow drafts that are covered by a cited allow rule,
configure any OpenAI-compatible endpoint before opening the daemon (CLI commands read
these env vars):

```bash
export PEERGENT_REVIEWER_BASE_URL='https://api.openai.com/v1'   # https required except loopback
export PEERGENT_REVIEWER_MODEL='gpt-4.1-mini'                   # or a local Ollama model
export PEERGENT_REVIEWER_API_KEY='...'                          # optional for local endpoints
```

Then set an explicit allow rule for that peer, for example:

```bash
peergent rules set --peer prg_<bob> --effect allow \
  --capability chat.send --data-class message \
  --text "Allow coordinating dinner availability with Bob."
```

A reviewer `allow` only succeeds when it cites that existing, unexpired allow rule and the
rule covers the draft's capability and daemon-derived data classes (`message`, plus `file`
and/or `link` when present). Exception: the reviewer may allow a plain-text draft whose
data classes are only `message` via `says_nothing_about_user: true` (no links, no files,
no redactions). Reviewer errors, malformed JSON, missing/invalid citations, proposed
redactions, or rules that expired during the review all fail closed to a human hold. The
clock is re-sampled after the blocking reviewer call before validating the verdict.

### Broker, auto-draft, and calendar consent

The broker lets your daemon draft replies with an OpenAI-compatible model. It is
**manual** (`peergent ask`) unless auto-draft is enabled. In Mediated relationships every
proposal goes through precheck → reviewer → hold/approve (Strict holds everything;
Balanced auto-sends only with a valid cited allow rule). In Direct relationships automatic
auto-draft is suppressed and an explicit human-initiated `ask` is prechecked and sent
directly for benign turns with origin `broker_ask` audited; a flagged latest inbound turn
holds the draft as `flagged_inbound` for human approval.

```bash
# Option A: dedicated broker endpoint (model required when base URL is set)
export PEERGENT_BROKER_BASE_URL='https://api.openai.com/v1'   # https except loopback
export PEERGENT_BROKER_MODEL='gpt-4.1-mini'
export PEERGENT_BROKER_API_KEY='...'                          # optional for local endpoints
# Option B: leave PEERGENT_BROKER_BASE_URL unset to reuse PEERGENT_REVIEWER_* for the broker

# Opt-in automatic drafts for newly accepted inbound messages (off by default)
export PEERGENT_AUTO_DRAFT=1        # 1/true/yes/on or 0/false/no/off

peergent ask --peer prg_<bob> --request "Suggest dinner times next week"
peergent status                     # review_mode + broker_mode (off|manual|auto)
```

Access to calendar free/busy is capability-gated **per relationship**. Pairing defaults
to `restricted`, which grants only `chat.send` + `chat.read_history`; the broker's
`calendar_freebusy` tool is denied (and audited as `broker_tool_denied`) until a human
runs `peergent peers set-preset --peer prg_<bob> --preset collaborator` (adds `file.share` +
`calendar.freebusy.read`) or `trusted`. The daemon re-checks `active` +
`calendar.freebusy.read` on every tool query, so revocation or a downgrade mid-run takes
effect immediately. The default connector is a deterministic synthetic stub
(`StubFreeBusyProvider`; first and last thirds busy, middle third free) — real CalDAV/Google
connectors are M5, and no shell/network tools are exposed to the broker model.

Auto-draft safety rails: only newly stored inbound envelopes trigger it (never duplicates),
it runs detached after the ack pinned to the triggering relationship, and it is skipped
(audited `broker_suppressed`) when an approval for that relationship is pending or being
sent, a run is already in flight, the most recent outbound message was an automatic
broker reply (`auto_reply_chain`), outbound volume reaches 5 messages / 10 minutes, or
automatic broker attempts for that relationship reach 5 / 10 minutes (per-relationship
budget; other peers are unaffected).
Broker errors are audited (`broker_failed`) and never fail inbound delivery. The broker
sees the untrusted peer message, rules, and any consent-granted free/busy slots — use a
local model for full privacy (same note as the reviewer). The host agent MCP surface is
unchanged: it can read `broker_mode` in `peergent_status` but cannot change presets or
trigger broker runs.

### ACP runtime (external harness, opt-in)

If you already use a personal coding agent that speaks the Agent Client Protocol, you can
use it as the drafting runtime for explicit `peergent ask` calls. The built-in broker stays
the default and remains the only runtime used by auto-draft.

```bash
# Preset (direct argv, no shell): opencode -> `opencode acp`, claude -> `claude-agent-acp`,
# codex -> `codex-acp`, gemini -> `gemini --acp`
export PEERGENT_ACP_AGENT=opencode
# OR a custom command line (shell-words parsed, executed directly without a shell):
# export PEERGENT_ACP_COMMAND="npx -y @agentclientprotocol/codex-acp"
export PEERGENT_ACP_TIMEOUT_SECS=120      # optional, 1..=3600, default 120

peergent ask --peer prg_<bob> --request "Suggest dinner times" --runtime acp
peergent status                           # acp_mode: off | opencode | claude | codex | gemini | custom
```

The harness must already be installed and logged in. Each run gets a fresh temp workspace
with all `PEERGENT_*` variables and bare `PEERGENT` stripped case-insensitively (other
environment variables, including provider keys and proxy settings, are inherited so the
harness can authenticate), no Peergent file system/terminal client capabilities,
`mcpServers: []`, and deny-all permission responses.
Harness output is text-only, capped at 16,000 chars, and submitted through precheck and
then either the Mediated pipeline (reviewer → hold/approve → deliver) with the latest
inbound message, rules, and relationship pinning, or direct delivery for a Direct-mode
relationship (origin `acp_ask` audited) — except flagged-inbound turns, which hold as
`flagged_inbound` for human approval. ACP is not available over MCP and never runs on
inbound auto-draft. See `docs/THREAT_MODEL.md` for the same-UID residual and the M4
kernel-sandbox roadmap item.

### Connect your agent

`peergent setup <agent>` **installs** a local adapter (plugin/extension/hooks + secret-free
MCP wrapper) with backups and idempotence; use `--print` for the old copy-ready snippet
only, `--dry-run` to preview, `--yes` for non-interactive scripts, `--home`/`--binary` for
staging. Ready-to-copy manual snippets still live in [`integrations/`](integrations/); full
layouts, hook events, restore steps, manual demos, and the version matrix are in
[`docs/ADAPTERS.md`](docs/ADAPTERS.md).

```bash
peergent setup opencode --print       # snippet only (legacy behavior)
peergent setup opencode               # install (TTY confirm), or add --yes / --dry-run
peergent setup claude-code
peergent setup codex
peergent setup gemini                 # legacy Gemini CLI extension
peergent setup antigravity            # current Google harness (native plugin)
peergent setup mcp                    # generic MCP snippet only
```

After installing: restart the harness (close Claude/Codex before setup/restore; Codex
requires `/hooks` review/trust; Antigravity reloads plugins), run `peergent doctor` to see
adapter status (`installed`/`not_installed`/`stale`), and keep using `peergent pending` /
`peergent web` for human approvals, rules, and transcripts. With pending held drafts/rule
previews, harness hooks show counts-only reminders (OpenCode may also send a counts-only
push via its own phone-push setup); hooks never carry peer content and never approve/act.

Recommended for any host agent: point the MCP config at
[`integrations/peergent-mcp-wrapper.sh`](integrations/peergent-mcp-wrapper.sh) (or another
wrapper) that provides `PEERGENT_PASSPHRASE` only to the `peergent mcp` child, reading it
from your OS keychain or the MCP config's own `env` block. That keeps the passphrase out
of the agent's inherited shell environment and makes the CLI's interactive-terminal gate
effective against accidental/automated invocation. It is **not** a hard boundary against
a same-user shell agent: such an agent may still be able to query the same keychain,
read the MCP child's environment, allocate a PTY, or read `~/.peergent`. For strong
separation run the agent under a different OS account or sandbox (see
`docs/THREAT_MODEL.md`).

The MCP tools available to host agents are:

| Tool | Purpose |
|---|---|
| `peergent_status` | local agent id, peer count, pending approvals, review mode, broker mode, ACP mode, `direct_peers` |
| `peergent_list_peers` | paired peers with state, trust preset, `mode` and `lower_security_tier` |
| `peergent_list_rules` | sharing rules for a peer |
| `peergent_send_draft` | submit a text draft (precheck; Mediated peers review + hold/send/deny; Direct peers send directly after precheck) |
| `peergent_pending` | read-only list of drafts held for human approval |
| `peergent_audit_verify` | verify the local audit hash chain |

Deliberately **not** exposed over MCP: approving/denying drafts, creating/deleting rules,
changing trust presets, changing relationship modes, running the broker/`ask` or the ACP
harness, triggering calendar access, reading raw inbound messages, revoking peers. A
prompt-injected host agent cannot approve its own held draft, grant itself
`calendar.freebusy.read`, opt a peer into Direct mode, or spawn external harnesses; a
human uses `peergent pending` / `peergent approve <id>` / `peergent deny <id>` /
`peergent peers set-preset` / `peergent peers set-mode` / `peergent ask --runtime acp`
instead.

## CLI reference

Global flag: `--no-iroh` disables the iroh QUIC transport (and relay/discovery traffic);
without it the CLI enables iroh with n0 relays/discovery for pairing, serving, and
outbound delivery.

| Command | Who | Description |
|---|---|---|
| `peergent init --name <name> [--device-name <name>]` | human | Create identity + empty store (schema v8, keystore v3) in `--data-dir` (default `~/.peergent`); current device defaults to `Primary device` |
| `peergent status` | human | Show identity/generation/device/keystore/provenance fields, peers (with `mode`, `peer_key_generation`), pending approvals, review mode, broker mode, ACP mode, `postbox_mode`, `postbox_outbox` counts, `direct_peers`, audit entries |
| `peergent pair host [--listen ADDR] [--advertise ADDR] [--ttl-hours 168]` | human (TTY) | Create multi-endpoint invite (TCP + iroh by default), wait for invitee, confirm SAS, then serve inbound; `--advertise` is required for wildcard TCP binds |
| `peergent pair join <INVITE> [--listen ADDR] [--advertise ADDR]` | human (TTY) | Join invite (races all advertised endpoints), confirm SAS, then serve inbound |
| `peergent web [--bind 127.0.0.1:7778] [--public-url https://host[:port]]` | human (TTY) | Run the loopback-only local web UI (human control plane); non-loopback binds and non-HTTPS/invalid public origins rejected before binding; prints+flushes one-time sign-in URL in fragment; `link` + Enter reissues (old token invalidated), Ctrl-C graceful shutdown; no `--open`; no new MCP authority |
| `peergent serve --listen ADDR [--advertise ADDR]` | human (TTY) | Accept inbound messages from paired peers over TCP and/or iroh; `--advertise` is required for wildcard TCP binds; printed inbound JSON includes `inbound_flags` codes; when a Postbox relay is configured, a detached background poll task runs immediately and every `PEERGENT_POSTBOX_POLL_SECS` without blocking inbound accept/ack (prints activity-only `postbox_poll` report lines, never raw messages) |
| `peergent postbox poll` | human/agent via CLI | One-shot Postbox poll: drain the sender outbox (expire/reconcile/withdraw/retry) then fetch offline messages for active relationships; prints `PostboxPollReport` JSON; errors if `PEERGENT_POSTBOX_URL` is not configured; no TTY needed |
| `peergent peers list` | human | List relationships (including `state`, `preset`, `mode`, `lower_security_tier`, `endpoints`, legacy `listen_addr`) |
| `peergent peers set-preset --peer <peer> --preset <restricted\|collaborator\|trusted>` | human (TTY) | Change trust preset (grants capabilities such as `calendar.freebusy.read`); audited |
| `peergent peers set-mode --peer <peer> --mode <mediated\|direct>` | human (TTY) | Change outbound mode for one relationship; Direct is an explicit lower-security tier (bypasses reviewer/hold for benign turns only; flagged-inbound model-origin drafts still hold as `flagged_inbound`; warning + audit `relationship_mode_changed`; MCP/agents cannot change it) |
| `peergent rules list --peer <peer>` | human | List active rules JSON |
| `peergent rules set ...` | human (TTY) | Structured rule with exact card: `--effect allow\|deny\|ask`, `--capability chat.send`, canonicalized `--data-class`, `--text`, exactly one of `--expires-in-hours 1..=8760` or `--permanent`; expired/invalid/over-365d rejected |
| `peergent rules propose --peer <peer> --text <request>` | human | Parse a bounded NL rule request (EN/ID) to a pending exact preview card; no rule is active; parser errors show stable code + examples |
| `peergent rules show <proposal-id>` / `proposals --peer` | human | Show one exact card / list proposals JSON (newest first) |
| `peergent rules edit <proposal-id> --text <request>` | human | New preview revision superseding the old pending one (old hash/card cannot confirm) |
| `peergent rules confirm <proposal-id> [--hash <hash>]` | human (TTY) | Print live exact card, reject stale hash/expired/invalid preview, type `yes` (recorded as reply-bound `rule_confirmation`), then wall-clock daemon confirmation creates rule atomically |
| `peergent rules reject <proposal-id>` | human | Discard a pending preview (no authority created) |
| `peergent rules setup --peer <peer>` | human | Show 2–3 tailored narrow opt-in options (existing rules filtered, ask-first when approvals pending); nothing active until confirm; confirming one (or an edit chain) closes siblings; Direct-mode warning |
| `peergent rules suggestions --peer <peer>` / `promote --peer --suggestion <id>` | human | Read-only repeated-approval suggestions JSON / pending bounded 7-day promotion preview (still needs confirm) |
| `peergent rules delete <rule_id>` | human (TTY) | Delete a rule (audited with `rel_id`) |
| `peergent send --peer <peer> --text <text> [--request <why>]` | human/agent via CLI | Submit a draft: precheck always; Mediated peers go through reviewer/hold, Direct peers send directly; when Postbox is configured and direct delivery is unreachable, returns `{"status":"queued","message_id":...,"expires_at_ms":...}` |
| `peergent ask --peer <peer> --request <task> [--runtime broker\|acp]` | human/agent via CLI | Ask the built-in broker model (default) or the configured ACP harness to draft a reply (latest inbound message is context; prints JSON with `status` + `runtime`, plus `steps` or ACP `agent`/`tool_calls`/`permissions_denied`; holds/reviews in Mediated, sends directly after precheck in Direct; flagged inbound turns force `flagged_inbound` human review and disable broker calendar tools; automatic auto-draft never runs in Direct or on flagged turns) |
| `peergent pending [--peer <peer>] [--json]` | human (via CLI; MCP keeps `peergent_pending` JSON) | Default: sanitized full-draft approval cards + summary (`--peer` filters); `--json` preserves legacy JSON array; no approval/deny action |
| `peergent approve <approval_id> [--cite <user-message-id>] [--reason <why>]` | human (TTY) | Cited approval: prints card; optional `--cite` is validated (relationship/consent kind/affirmative cue) before its text is shown; after `yes`, either uses supplied citation or records typed yes as reply-bound `approval_reply`; daemon rejects missing/unknown/peer/rule/setup/negative/stale citations; delivers/queues exact draft, audits citation IDs+quote hashes, prints outcome + suggestion hint |
| `peergent deny <approval_id> [--reason <why>]` | human (TTY) | Card + confirm; terminal `denied` (citation-free, no delivery) |
| `peergent drop <approval_id> [--reason <why>]` | human (TTY) | Card + confirm; terminal `dropped` (citation-free, no delivery/message/rule, audit `approval_dropped`) |
| `peergent chat --peer <peer>` | human (TTY) | Human control surface for approvals/rules/setup (ongoing jobs are explicit CLI commands): startup/pending/show cards populate seen-card hashes; `approve\|deny\|drop <id>` requires the live approval card shown (else prints card and refuses without recording); `rule`, `edit`, `show`, `confirm` (shown card + hash, refuses unseen/stale without recording), `reject`, `setup`, `pending`, `suggest`, `promote`, `rules`, `help`, `quit`; free text is saved as `chat_message` only and never auto-approves/confirms |
| `peergent jobs list --peer <peer>` / `create --peer <peer> --kind reply-watch --max-triggers 1..=10 --expires-in-hours 1..=168 [--dry-run]` / `cancel <job-id>` | human (TTY; `--dry-run` no TTY/mutation) | Explicit bounded ongoing workflow: fixed broker task, only new inbound triggers, one active job per mediated connection, broker required, 1–10 triggers, ≤7 days, normal reviewer/rules/hold pipeline, Direct/flagged/pending/rate/chain suppression without consuming, audited triggers/exhaustion/expiry/cancel, cancellation on revoke/re-pair/rotation; `--dry-run` prints card + no-job footer |
| `peergent inbox --peer <peer>` | human (TTY) | Show conversation messages (includes `inbound_flags` codes per message) |
| `peergent revoke --peer <peer>` | human (TTY) | Revoke every live relationship with that peer immediately |
| `peergent identity rotate` | human (TTY) | Rotate operational keys to generation+1 (fresh operational PQ/Ed/X keys), revoke all live local relationships and active non-current device records atomically; prints `IdentityRotationOutcome` JSON; other devices keep old keys/data and are not erased; every peer must re-pair; old backups stay root-equivalent; stop/restart running `serve`/MCP processes |
| `peergent identity backup create --out <file> [--mode passphrase\|recovery-code]` | human (TTY) | Create encrypted `peergent-backup` v1 file (refuses existing path; atomic 0600); passphrase mode reads `PEERGENT_BACKUP_SECRET` (must differ from local keystore passphrase), recovery-code mode ignores it and prints the 24-word code once |
| `peergent identity backup restore --in <file> [--device-name <name>]` | human (TTY) | Restore backup into a fresh data dir (new local passphrase from `PEERGENT_PASSPHRASE`, backup secret/recovery code from `PEERGENT_BACKUP_SECRET`; fresh device id, empty peers/history) |
| `peergent devices list` | human | List local device records (`current_device_id`, devices) |
| `peergent devices join [--name <name>] [--listen ADDR] [--advertise ADDR] [--expect-agent <prg_...>]` | human (TTY) | Start enrollment as a new device on a fresh data dir (hybrid Noise/TCP only); prints one-time `peergent://device#dev1...` code, waits for existing device, confirms SAS with phishing warning, prints outcome JSON |
| `peergent devices enroll [<code>] [--code-file <path>]` | human (TTY) | Existing device approves a waiting new device after SAS + warning that approving transfers full identity/root authority; `--code-file` keeps the bearer code out of argv |
| `peergent devices revoke <device_id>` | human (TTY) | Revoke a local active non-current device record by rotating the shared identity (same warning/effects as `identity rotate`, targeted audit flag) |
| `peergent audit verify` | human | Verify local audit hash chain |
| `peergent audit list [--peer <peer>] [--event <name>] [--job <job-id>] [--limit 1..=500] [--json]` | human | Sanitized bounded human audit history (default last 50, ascending); `--peer` matches peer_agent_id or any relationship ID (all states, incl. revoked/re-paired), `--job` shows job lifecycle/trigger/suppression/cancel history; `--json` structured entries |
| `peergent mcp` | host agent | Run the MCP stdio server |
| `peergent setup <agent> [--print] [--dry-run] [--yes] [--home <dir>] [--binary <path>]` | human | Install adapter for `opencode\|claude-code\|codex\|gemini\|antigravity` with backups + idempotence (TTY confirm unless `--yes`); `--print` or `mcp` prints the copy-ready MCP snippet only; `--dry-run` previews plan; `--home` hermetic home (env overrides ignored); `--binary` embedded executable |
| `peergent hook --agent <opencode\|claude-code\|codex\|gemini\|antigravity> --event <Event>` | local harness hook | Read-only, passphrase-free, no stdin; counts-only JSON for current active/paused relationships (OpenCode Context/Idle; Claude SessionStart/UserPromptSubmit/Notification; Codex SessionStart/UserPromptSubmit/Stop; Gemini SessionStart/BeforeAgent/AfterAgent/Notification; Antigravity SessionStart single nested `systemMessage`); silent exit 0 on zero/unknown/error |
| `peergent doctor [--home <dir>]` | human | Check identity, audit chain, keystore presence, legacy v1 provenance warnings, and `adapters` (`installed`/`not_installed`/`stale`, paths, sanitized detail) + stale-adapter warnings; still requires the daemon passphrase; total/read-only adapter diagnosis; missing/unavailable home → `adapters: {}` |

Environment variables: `PEERGENT_PASSPHRASE` (required for any keystore access),
`PEERGENT_BACKUP_SECRET` (backup passphrase or 24-word recovery code for backup
create/restore; unset it after use — process environment exposure is the same residual as
`PEERGENT_PASSPHRASE`),
`PEERGENT_DATA_DIR` (alternative to `--data-dir`), `PEERGENT_REVIEWER_BASE_URL`,
`PEERGENT_REVIEWER_MODEL`, `PEERGENT_REVIEWER_API_KEY`, `PEERGENT_BROKER_BASE_URL`,
`PEERGENT_BROKER_MODEL`, `PEERGENT_BROKER_API_KEY` (falls back to the reviewer model when
the broker base URL is unset; orphan broker model/API key without base URL is an error),
`PEERGENT_AUTO_DRAFT` (`1/true/yes/on` or `0/false/no/off`, default off; requires a broker
model), `PEERGENT_ACP_AGENT` (`opencode|claude|codex|gemini`) or `PEERGENT_ACP_COMMAND`
(shell-words command line, not both), `PEERGENT_ACP_TIMEOUT_SECS` (1..=3600, default 120;
error if set without an ACP agent), `PEERGENT_POSTBOX_URL` (optional; `tcp://host:port`,
IPv4/DNS/bracketed IPv6, no credentials/path/query/fragment; validated whenever the daemon
opens), `PEERGENT_POSTBOX_POLL_SECS` (optional 1..=3600, default 30; error if set without
`PEERGENT_POSTBOX_URL`). Empty values count as unset. Postbox is optional and off by
default; enabling it makes the daemon contact the configured relay for drain/fetch/poll
and on unreachable-peer fallback.

## Workspace layout

```text
crates/
  peergent-core/      pure domain logic, rules, verdict validation, prechecks
  peergent-crypto/    v3 identity/generations, keystore v3/v2/v1, prg3 invites, dev1 enrollment codes, backups/recovery codes, SAS v3, hybrid signatures, Postbox primitives
  peergent-postbox/   blind Postbox protocol (classical sealing), TCP client, in-memory reference relay
  peergent-store/     SQLite persistence, schema v8 (rule proposals, user messages, ongoing jobs + generations/root pins/devices/legacy history), audit chain, Postbox outbox
  peergent-transport/ unified Connection/Listener over hybrid PQNoise/TCP and iroh QUIC (X25519MLKEM768)
  peergent-llm/       OpenAI-compatible client, reviewer, mediated broker agent
  peergent-acp/       ACP v1 runtime adapter (isolated harness execution, deny-all permissions)
  peergent/           daemon library (pairing, pipeline, approvals, inbound verification, broker + ACP wiring)
  peergent-mcp/       MCP stdio server (agent-safe tools)
  peergent-adapters/  local harness adapters (Agents, path containment, templates, JSON/TOML merges, atomic setup/backup/rollback, hook counts/output, read-only doctor diagnosis, `seed_pending` example)
  peergent-cli/       `peergent` binary (human-only actions + setup + hook + doctor + `web`)
  peergent-web/       loopback web server (axum, auth/CSRF/CSP, web API, SSE, pairing workers, embedded `web/dist`)
  peergent-acp-mock/  test-only mock ACP agent + runtime/daemon integration tests (not published)
web/                 React 19 + Vite + TypeScript + Tailwind v4 web UI sources, Bun lockfile, Vitest + Playwright e2e
scripts/             verification helpers (`check_links.py`, `web-smoke.sh`, `verify-v3-interop.sh`, `adapter-smoke.sh`, `adapter-opencode-smoke.test.mjs`)
docs/                protocol, threat model, roadmap, adapters, design specs/plans, UI screenshots (`docs/assets/`)
integrations/        MCP configs/snippets for OpenCode, Claude Code (+ static plugin bundle), Codex, Gemini, Antigravity, generic MCP
spec/                reserved for published protocol schemas/vectors (next milestones)
```

## Development checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Web UI (Bun 1.3.14; web/dist is generated and gitignored, build before cargo tests)
cd web
bun install --frozen-lockfile
bun run typecheck
bun run test          # Vitest: 92 tests across 19 files
bun run build         # tsc --noEmit && vite build; chunks below Vite's 500 kB warning
cd ..

# Asset embed checks
PEERGENT_REQUIRE_REAL=1 cargo test -p peergent-web --test assets_real
CARGO_TARGET_DIR=target/fallback PEERGENT_WEB_FORCE_FALLBACK=1 PEERGENT_REQUIRE_FALLBACK=1 \
  cargo test -p peergent-web --test assets_fallback

# Browser e2e against real peergent web processes (needs Chromium: bunx playwright install chromium)
cd web && PEERGENT_BIN=target/debug/peergent bun run e2e && cd ..

# Release web smoke + Markdown link checker
bash scripts/web-smoke.sh target/release/peergent
python3 scripts/check_links.py

# Adapter smoke (all five adapters, Bun OpenCode plugin runtime test, PTY, backups;
# needs Python 3.11+, Bun 1.3.14; live `agy plugin validate`/`claude plugin validate`
# run when those CLIs are installed)
cargo build -p peergent-cli
cargo build -p peergent-adapters --example seed_pending
bash scripts/adapter-smoke.sh
PEERGENT_BIN=target/release/peergent PEERGENT_SEED_BIN=target/release/examples/seed_pending \
  bash scripts/adapter-smoke.sh
```

Protocol v3 interop cross-check: `bash scripts/verify-v3-interop.sh` (OpenSSL 4.1.0).
Fuzz targets live in `fuzz/` (excluded from the Cargo workspace; run with cargo-fuzz +
nightly), and release-only performance tests are ignored by default
(`--ignored --nocapture`); see `docs/PROTOCOL.md` §11–§12.

The workspace suite covers **566 passing tests plus 6 ignored release-only performance
measurements** (572 total; 92 additional Vitest tests across 19 files + 1 Playwright
Chromium e2e flow cover the local web UI): core validation (including endpoint
descriptor/address validation, relationship modes, deterministic inbound flag attack +
benign corpora, and `validate_verdict` blocking empty/vacuous says-nothing contexts),
crypto/keystore/invite v3 (endpoints, iroh identity binding, legacy v1/v2 rejection,
hybrid signatures/KATs/vectors), SQLite store (concurrent invite consumption, concurrent
approval claims, claim-token fencing, in-place v1–v6→v7 migrations with valid-endpoint
backfill and invalid legacy address handling, transactional relationship
supersede/revoke and mode updates, audit tampering, corrupt-mode rejection and
expired-row handling), hybrid PQNoise TCP transport (hybrid static-key pinning, frame
bounds, handshake timeout, concurrent stalled-client handling and non-lossy concurrent
connections), iroh transport (relay-only roundtrip,
Ed25519 identity + TLS-exporter channel binding freshness, wrong-identity and malformed
descriptor rejection, frame limits, stalled accept and non-lossy concurrent connections,
recording-proxy relay ciphertext check), reviewer/broker mock flows, HTTP client behavior, full
two-daemon pairing + hold/approve/deliver flows, slow human SAS confirmation, stray/
wrong-secret pairing connections, channel-identity mismatch not burning the invite, host
final-ack + pairing-complete flow, invite-expiry wait termination, asymmetric SAS
rejection, wrong TCP/iroh channel identity not burning the invite, single-use invites, reviewer allow/downgrade paths, rules expiring during
delayed review, revocation, one-live-relationship supersession, inbound envelope
verification for Noise and iroh channel identities, cross-process approval claim safety
(OS lock + fencing token + lease fallback), deterministic retry message ids,
wildcard-bind/advertise validation, MCP surface restrictions, CLI end-to-end (including
TTY-gated sensitive commands and `--no-iroh`), and stdio MCP. Additional iroh integration
tests run a local relay: simulated-NAT (relay-only) pairing + two-way delivery,
dual-endpoint invites falling back from dead TCP to iroh and from dead iroh to live TCP,
concurrent inbound deliveries from two peers both accepted, and a recording proxy
asserting relay bytes never contain plaintext markers. Broker wiring tests cover
per-query calendar consent (restricted denial, collaborator promotion, mid-run preset
downgrade), `ask` with latest-inbound context, hold/approve/deliver, auto-draft
suppression (pending/`sending` approval, per-relationship attempt budget, auto-reply
chain, duplicates), revocation during broker/reviewer/failing-reviewer, revoke + re-pair
during broker and reviewer runs (pinned relationship id), reviewer context (`peer_message_untrusted`
+ `draft_origin`), an end-to-end broker + reviewer flow against a local OpenAI-compatible
HTTP stub with auto-send via a cited allow rule, trust-preset transactions/audit, and CLI
broker env validation/`broker_mode`/`ask`/`peers set-preset`. Direct mode tests cover
default-mediated and mode-switch audit/idempotence/revocation, Direct send without a
reviewer end-to-end (trigger/`mode`/`origin` audit, no hold), precheck blocking secrets,
space-only fail-closed, revoke/re-pair reset to mediated, inert pending approvals across
mode switches, auto-draft suppression (`broker_suppressed` reason `direct_mode`), a
mode-flip race during an in-flight broker call blocking `broker_auto`, manual broker and
ACP `ask` direct sends with origin audits, Direct delivery-failure audit/no-store,
CLI `peers set-mode` validation/TTY gate/prompt copy and `status`/`peers list`/`doctor`
mode fields/live `direct_peers`, and MCP mode exposure/direct `send_draft`/
no mode-change tool/six-tool cap. Inbound prompt-injection tests cover core flag corpora
(each flag, markdown/inline/smart-apostrophe/phrasing variants, benign English +
Indonesian corpora, NFKD/homoglyph/combining/zero-width/letter-spacing/leetspeak/
reversal, bounded percent/HTML/`\uXXXX`/base64(+nested)/hex/base32/binary/decimal/
Morse/ROT13 decoding with edge-filler alignment/run-splitting regressions, mid-payload
split/tight cross-candidate runs, nested base64 size matrix, benign encoded corpus
(20 sentences × base64/URL-safe/hex/base32 + 5-link payloads; 9 links flagged), dirty/
trimmed-token/short-token and base32+AAAA padding non-flagging, deterministic 5,000-token + 300
embedded-prose + concrete-token random regression, cluster hidden-signal accumulation,
invalid-byte explicit-invisible override, encoded ROT13/reverse/leet compositions,
nested `PEERGENT_*` references, decoded hidden content (guarded control/line-separator
runs), attachment
name+MIME metadata, canonical strict Deserialize, separator-inclusive 32-part tail
scans, hidden chars beyond raw index 32,000, NFKD expansion padding + max-size
expansion/keyword-sprinkle bounded-time test (20 s debug guard), long-input bound,
sorted/dedup codes), envelope/filter MIME
validation, reviewer/broker/ACP prompt flag labeling and untrusted delimiters,
`inbound_flagged` audit without raw content, auto-draft suppression (`broker_suppressed`
reason `inbound_flags`) even with preset/rules, manual broker forced `flagged_inbound`
hold despite reviewer allow + valid rule (then human approval delivers), reviewer
deny/ask/error flag propagation, broker calendar tool denial with connector-not-queried
assertion, Direct-mode flagged manual ask hold, benign next-turn flag reset, no-reviewer
flagged hold, additive `InboundDetector` union semantics (baseline cannot be cleared),
duplicate flagged envelope acked without re-audit (real Noise channel unit test), ACP
flagged hold/reviewer flags, and CLI inbox label helper. ACP runtime tests cover
preset/command parsing, OsString-safe `PEERGENT_*` env scrubbing, prompt bounds and
nonce-delimited untrusted framing, output classification, deny-all permission selection
(never allow options, allow-only → cancelled), collector caps, workspace 0700/removal,
and — through a configurable mock ACP agent binary — streamed-text roundtrip, tool-call
counting, permission denial audits, unadvertised `fs/read_text_file` rejection, timeout
killing child + grandchild, SIGTERM-ignoring harness escalation to SIGKILL, cancellation
by dropping the run future, sanitized crash diagnostics, protocol-version/auth/stop-reason
errors, 1 MiB frame cap, concurrent isolation, daemon hold → approve → deliver with latest
context + rules, reviewer `acp_ask` origin + allow rule, oversized rules truncation,
gated revocation/revoke + re-pair, pipeline precheck blocking a secret ACP draft
(`draft_blocked`), and auto-draft never spawning ACP; plus a child-process probe proving
`PEERGENT_*` (and case variants) present in the parent environment never reach the harness,
and a flooding harness tripping the 8 MiB stream cap. CLI tests cover ACP env validation,
`ask --runtime acp` errors, `--runtime` parsing, `acp_mode`, and ask-JSON mapping for all
outcomes. Postbox tests cover crypto route/key/AAD/sealed vectors and routing-window
minute-by-minute saturation sweeps; protocol strictness/frame caps/endpoint parsing;
reference queue idempotent deposit/conflict/tombstones (ack-before-deposit, eviction),
expiry, all quota/routing-ID bounds, fetch order/dedupe/caps, malformed clients, server
clock injection, connection limits, and client response validation (version, count,
duplicate deposit IDs, canonical fields, oversize prefix); store v4→v5 migration + outbox
atomic commits/approval claim fence/idempotent retry/rollback/quotas/CAS/reconcile/paused
suspension/expiry; and daemon flows for offline→online delivery, direct-preferred online
path, ciphertext-only recording proxy, AEAD-valid forged-signature rejection, routing/
generation mismatch, expired pending outbox + expired relay records + lost-ack terminal
rejection, flaky-ack duplicate dedupe with single benign auto-draft, flagged Postbox
inbound auto-draft suppression, pending/deposited revocation + withdraw backoff, recipient
revoked before poll, paused suspend/resume, retry backoff schedule, drain fail-fast,
hanging-relay deadline, approval queued (retryable + permanent rollback/re-resolve),
direct permanent rollback, outbox quota error, broker `Queued` outcome/audit, mixed
TCP+iroh-disabled fallback vs peer `Error` rejection, file-backed reopen persistence,
revoke-during-in-flight-deposit + drain lock skipping (in-process/OS), and oversized seal
after direct failure; plus CLI env/status/doctor/`postbox poll`/broker+ACP queued JSON and
background-poll non-blocking tests, and MCP status/queued send-draft tests keeping the
six-tool cap.

**Protocol v3 / M3 Task 1 tests** add: deterministic hybrid identity/signature/SAS/
transcript/invite-size vectors; mandatory FIPS 203 ML-KEM-768 and FIPS 204 ML-DSA-65 ACVP
KATs with upstream provenance; an independent OpenSSL 4.1.0 script verifying all 12
published Ed25519/ML-DSA-65 signature halves; negative domain/cross-purpose/mutated-half/
wrong-key tests; deterministic PQNoise `hybridXX` transcript vector (message lengths
1,216/3,568/2,368/1,120, pinned hashes/handshake hash) and hybrid static-key pinning
before msg3; iroh classical-only/missing-group rejection immediately after handshake,
old-ALPN rejection, and ALPN `/3`/binding-v3 local-relay flows; mandatory channel-auth
positive/negative tests on TCP + iroh + fake hosts/recipients (mutated ML-DSA,
wrong-key/missing/short and replay/wrong-binding `ChannelAuth`, non-`ChannelHello` first
frame refusal, no secret/envelope emitted, no Postbox fallback on channel-auth failure),
per-endpoint dial fallback past an impostor endpoint, and host retry after failed
channel-auth attempts without burning the invite; deterministic seeded malformed-input
loops for v3 crypto JSON/invites, wire frames, Postbox plaintext, and handshake frames;
legacy flow
tests (v1 keystore + v5 schema fixtures, identity PQ migration audit-once, partial PQ
columns `IdentityMismatch`, display-only v1 history, legacy relationship fail-closed +
v2 invite/bare-frame rejection, re-pair replacement prompt + `pq_keys_changed` audit,
Postbox legacy/corrupt fetch/drain/cancel/withdraw behavior); CLI/MCP
`protocol_version: 3` and `key_state`/`legacy_v2` peer fields; CLI `legacy_v2` inbox,
`legacy_skipped` poll, and replacement-warning tests; and cargo-fuzz targets + release performance measurements documented in
`docs/PROTOCOL.md` §11–§12 and the M3 design spec §15.

**M3 Task 3 rule/approval UX tests** add: parser grammar/rejection table, Unicode
control/bidi sanitizer and confirmation-card unit tests, pinned proposal hash vectors,
proposal anti-widening/effect/expiry-limit and setup-tailoring tests, schema v8
migration/atomic transitions/job-claim concurrency tests, daemon rule/setup/promotion,
cited approval/deny/drop/suggestion flows, bounded job trigger/suppression/expiry/
revoke/rotation audit flows, chat parser/seen-card gates, `pending` cards/`audit list`
CLI tests, and MCP six-tool boundary regressions.

**Protocol v3 / M3 Task 2 identity lifecycle tests** add: deterministic generation/rotation
vectors (gen0 JSON unchanged, root-cert/previous-cert chaining, gen1 equality, gen2
previous-cert verification, pinned-root mismatch, partial key reuse, canonical generation
encoding, fingerprint vector); keystore v3 roundtrips for fresh/gen1/gen2/v1-legacy and
rotated-v1 origins plus strict payload rejection cases and v1/v2 read-only fixtures;
secret-bundle cap/tamper/provenance tests; recovery-code checksum vector (24 words, 138
bits) with canonicalization/errors; passphrase/recovery backup roundtrips, wrong
secret/mode, strict pre-KDF header/KDF-bound/cap/tamper rejection, no plaintext metadata,
and recovery-code-only output; `dev1` enrollment payload signed-bytes pin, code
canonicalization/cap/strict fields, transcript-domain byte tests, seeded malformed loops;
schema v7 fresh/migration/backfill/device/rotation-transaction tests; daemon backup/
restore/rotation/lock/open-reconciliation crash-state and v1 provenance flow tests;
pairing root-pin/prompt-summary/rotation-transition tests (host raw stale opens, invitee
pre-dial no-connection, same-generation identical replacement, old-backup
root-equivalence limits, new-peer SAS pairing); enrollment e2e (gen0 + rotated gen2,
wrong secret/bad signature/cross-binding attempts not burning the code, expected-agent
mismatch, delayed confirmation/TTL-during-prompt, timeout, ack-loss persisted reopen,
SAS rejections, initialized target refusal); non-TTY CLI refusal before file mutation,
headless status/devices/doctor fields, prompt-copy/cap helpers, and MCP `key_generation`/
`peer_key_generation` with the six-tool cap unchanged. Fuzz targets
`decode_enrollment_code`, `parse_recovery_code`, `parse_backup_header`, and
`import_secret_bundle` each ran 60 s locally (0 crashes/hangs) and release lifecycle
performance is recorded in `docs/PROTOCOL.md` §13.6.

## Roadmap

Milestone 1 is complete and `v0.1.0-alpha.1` bundled **M2 Tasks 1–3**: iroh transport
backend (NAT traversal/hole punching, blind relay fallback, multi-endpoint invites,
protocol v2, store schema v3, `--no-iroh` TCP fallback), broker wiring (`peergent ask`,
optional auto-draft, consent-aware calendar free/busy stub, trust-preset consent), and
the optional ACP runtime adapter (`peergent ask --runtime acp` with process-isolated
external harnesses). **`v0.1.0-alpha.2`** completes **M2 Tasks 4–6**: Direct mode,
deterministic inbound prompt-injection defenses, and **Postbox** offline
store-and-forward with a blind reference relay, schema v5 durable outbox, and the M2 exit
gate met. On `main` after `v0.1.0-alpha.2`, **M3 Task 1 — protocol v3 hybrid post-quantum
cryptography**, **M3 Task 2 — identity & trust lifecycle**, **M3 Task 3 — rule & approval
UX with deterministic core**, **M3 Task 4 — local web human control plane**, and **M3 Task
5 — harness adapters, best-effort wake, onboarding (`peergent setup`/`hook`, expanded
`doctor`, OpenCode/Claude/Codex/Gemini/Antigravity adapters)** are implemented and tested
(see `docs/PROTOCOL.md` §11–§16, `docs/ADAPTERS.md`, and the M3 specs); the M3 milestone
tag `v0.1.0-alpha.3` remains reserved for the M3 exit gate. The roadmap then continues in gated order: **M3** (remaining tasks) → **M4**
(adaptive reviewer red-team, optional local multilingual classifier via `InboundDetector`,
taint-aware policy/Rule of Two + read/send separation, ACP sandbox + egress mediation
hard gate, connector vault, audit) → **M5** (Shared Spaces, real connectors, safe
attachment/image/link handling, packaging, v0.1 launch) → **M6** (ecosystem) →
**M7** stabilization gate before v1.0. Breaking changes
are fine during 0.x; v1.0 waits for a measured stabilization gate. See
[docs/ROADMAP.md](docs/ROADMAP.md) for the detailed scope, exit criteria, competitive
bar against Muse Network, and versioning policy; research notes are in
[docs/research/2026-12-27-muse-network-deep-dive.md](docs/research/2026-12-27-muse-network-deep-dive.md).

## Security

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the threat model and explicit non-promises.
Do not deploy the alpha with secrets or sensitive data without understanding its limits.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions are accepted under Apache-2.0 with a
Developer Certificate of Origin sign-off (`git commit -s`).

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 Mavec AI and Peergent contributors.
