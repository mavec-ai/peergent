# Peergent M3 Task 5 — Harness adapters, best-effort wake, and onboarding

**Status:** APPROVED rev 4.1 (2026-12-29; design reviews #1–#8 closed, #8 APPROVED;
rev 4 adds the **Antigravity CLI companion adapter** after verifying Google's documented
Gemini CLI → Antigravity CLI transition plus keeps the legacy Gemini CLI extension
adapter; rev 4.1 fixes C3 — Antigravity SessionStart injects only a nested
`systemMessage`, never `userMessage`/human text). Implementation as-built/evidence in §8;
implementation review and final verification recorded in §8.3 after Task 10.
**Baseline:** `main` @ `e9560bd` (M3 Tasks 1–4 delivered; protocol v3, six MCP tools,
schema v8).
**Scope owner:** M3 Task 5 (last M3 implementation task; followed by the M3 exit gate).

## 1. Intent and why

Peergent already works as a trust daemon, CLI, web UI, and agent-safe MCP server. Its
remaining M3 gap is the **last mile on real host agents**: users still copy snippets by
hand, build their own MCP wrappers, receive no reminders while the harness is idle, and
have no adapter-aware diagnostics. This task makes the supported harnesses (**OpenCode,
Claude Code, Codex CLI, Gemini CLI, and Antigravity CLI**) first-class local adapters:

1. one-command, reviewable, backed-up, idempotent installation (`peergent setup <agent>`);
2. native hooks + MCP wiring for each harness, with **no passphrase or other secret
   written into configs, scripts, or plugins**;
3. **best-effort push/wake reminders** that surface *structured counts only* of work
   awaiting human review (held drafts and pending rule previews) at natural harness
   boundaries — never peer content, draft text, IDs, or an instruction to act/approve;
4. **expanded `peergent doctor`** that reports adapter installation drift without ever
   mutating;
5. quickstart/demo documentation and automated adapter smoke evidence.

Google's official documentation (verified 2026-12-29) states that Gemini CLI was
replaced for consumer tiers by **Antigravity CLI (`agy`) on 2026-06-18** (enterprise
and paid Gemini API-key users can still use Gemini CLI), so we install a native
Antigravity plugin alongside the legacy Gemini extension. `peergent setup antigravity`
is the recommended Google-harness install for current users; `peergent setup gemini`
remains for Gemini CLI enterprise / API-key users. `agy` **v1.6.4 is installed locally**
(alongside latest `opencode v2.6.7`, `claude 2.1.358`, `codex-cli 0.180.0`). The
proposed plugin schema has been fixture-validated with `agy 1.6.4` (passes; logo note
only); generated-plugin `agy plugin validate` and generated-hook execution are required
Task 7b/8 verification to be run and recorded in as-built before claiming delivered; the
interactive authenticated TUI/`/mcp` demo remains a manual step. Gemini CLI itself is
absent locally (docs-only residual).

This follows Muse Network's onboarding lesson (reduce setup friction so the agent
actually reaches the user) without copying its cloud VM, social graph, or account-authority
model: Peergent stays local-first and BYO-agent.

### Goals

- `peergent setup <agent>` writes/merges harness configuration with pre-write backups
  under the user's home, is byte-for-byte idempotent on repeat, supports `--dry-run`,
  `--print` (MCP snippet only), `--home <dir>`, `--binary <path>`, and `--yes`.
- **OpenCode:** plugin v2 directory (plain ESM JS, zero npm dependencies) under the
  OpenCode config dir; registers MCP via `ctx.mcp.transform`, injects safe counts-only
  context via `ctx.session.hook("context")`, and best-effort phone push on
  `session.idle` via `ctx.experimental.push` when available.
- **Claude Code (2.1.87-compatible):** installed via managed hook scripts
  (`~/.claude/peergent/`) + merged hook entries in `~/.claude/settings.json` + merged
  user-scope MCP entry in `~/.claude.json`. The static bundle
  `integrations/claude-code/peergent-plugin/` is also shipped for `claude --plugin-dir`
  /future marketplace use, validated with `claude plugin validate` (no `displayName` in
  manifest).
- **Codex CLI:** managed hook launcher + MCP wrapper under `${CODEX_HOME:-~/.codex}/peergent/`,
  merged hook entries in `hooks.json` preserving user hooks, and a merged
  `[mcp_servers.peergent]` table in `config.toml` via `toml_edit` (preserves
  comments/formatting/user fields).
- **Gemini CLI (legacy/enterprise):** extension directory at `~/.gemini/extensions/peergent/`
  (`gemini-extension.json`, `hooks/hooks.json`, wrapper scripts), using documented
  `${extensionPath}` variables; no passphrase setting declared.
- **Antigravity CLI/App/IDE (successor):** native local plugin at
  `~/.gemini/config/plugins/peergent/` (`plugin.json` [no remote `$schema` fetch],
  `mcp_config.json`, `hooks.json`, `scripts/hook.sh`, `mcp-wrapper.sh`), using the
  documented personal-plugin discovery path (`~/.gemini/config/plugins/<name>/`),
  native global MCP format (`mcpServers.peergent` with `command`/`args`), and native
  plugin `hooks.json` named-group format with a single `SessionStart` handler that
  outputs counts-only `injectSteps` containing **only** `{"systemMessage":
  {"systemMessage": agentText}}` (no `userMessage`/human text: `userMessage` is a
  persisted, model-visible fake user turn and our human text says "Run `peergent
  pending`", which would instruct the agent to act and could pull raw peer content).
  No `Stop`/`PreInvocation` handlers are installed (Stop requires a `decision` field and
  PreInvocation would repeat injections every model call).
- `peergent hook --agent <opencode|claude-code|codex|gemini|antigravity> --event <Event>` reads only
  aggregate pending counts from local SQLite via `Store::open_read_only`; it never
  requires `PEERGENT_PASSPHRASE`, never opens the daemon/keystore, never writes
  application/audit state, ignores stdin, and returns no content/metadata/IDs.
- `peergent doctor [--home <dir>]` stays JSON and adds a total (never-error, never-write)
  `adapters` map with `not_installed` / `installed` / `stale`, `paths`, sanitized `detail`,
  and warnings only for stale adapters.
- Tests: adapter unit/integration tests, CLI integration tests (setup/hook/doctor),
  `scripts/adapter-smoke.sh` + real local harness load checks; docs/evidence updated.

### Non-goals / anti-goals

- **No protocol, schema, or MCP authority change:** protocol v3, schema v8, and the six
  agent-safe MCP tools are unchanged. No new MCP tool, no new daemon HTTP route, no
  approval/rule/mode authority in any adapter or hook.
- **No autonomous agent wake or self-approval:** best-effort reminders happen at harness
  lifecycle points (session start, prompt submit, idle/notification/stop). They never
  start an agent turn, never inject peer content, never block/retry/continue a turn, and
  never try to approve/confirm.
- **No cloud push/telemetry/accounts in Peergent.** Generated adapter code makes no
  network requests. The single host-mediated exception: the OpenCode plugin optionally
  calls OpenCode's own `ctx.experimental.push.send` on idle so the user's configured
  OpenCode phone push may show a **counts-only** body; if no phone/push API is available
  it is a no-op. No peer/draft/rule content is ever sent.
- **No secrets in generated configs/scripts/plugins/logs.** Adapter code never reads,
  requires, or persists `PEERGENT_PASSPHRASE`; generated hook launchers explicitly
  `unset PEERGENT_PASSPHRASE`; OpenCode plugin spawns hook CLI with a child env copy
  lacking it. The MCP wrapper is the sole reader (at MCP launch: env if provided, else OS
  keychain `security`/`secret-tool`), matching existing `integrations/peergent-mcp-wrapper.sh`.
  A user who exports the passphrase in a harness shell still exposes it to child
  processes by OS design — documented residual; Peergent hook code drops it immediately.
- **No runtime npm/Node dependency for the OpenCode plugin:** plain ESM JS using only
  Node/Bun built-ins (`node:child_process`, `node:url`, `node:util`).
- **No Windows support** (repo targets macOS/Linux): POSIX shell wrappers/quoting.
- **No milestone tag inside implementation:** M3 exit gate is evaluated after review/CI;
  tag/release prep is a separate explicit step.
- **No reliance on unverified features:** Claude skills-directory plugin loading is
  documented for newer Claude Code releases but was **not supported by verified baseline
  `claude 2.1.87`**; setup therefore uses universal merged hooks + user MCP config
  (validated on 2.1.87 and latest 2.1.358). OpenCode APIs are verified against 2.4.5 and
  re-checked on 2.6.7; Codex against 0.151.0 and 0.180.0. Gemini CLI is absent locally
  (docs-only residual); Antigravity CLI `agy` 1.6.4 is installed for live validation.

## 2. Research findings (2026-12-29)

Sources: official docs (Context7-indexed and live pages) for each harness, live probes
against locally installed `opencode v2.4.5`, `claude 2.1.87`, `codex-cli 0.151.0`, and
Antigravity docs + installed `agy 1.6.4`; later live checks also use updated latest
versions `opencode v2.6.7`, `claude 2.1.358`, `codex-cli 0.180.0` (§4.4). Gemini CLI
not installed (docs reference only). No peer/brand code copied.

### 2.1 OpenCode (verified on v2.4.5)

- Plugins load from `$XDG_CONFIG_HOME/opencode/plugins/<dir>/` (default
  `~/.config/opencode/plugins/`) automatically; verified `opencode debug paths` reports
  config `$XDG_CONFIG_HOME/opencode` or `$HOME/.config/opencode`.
- A local plugin directory without `package.json` uses root `index.js`; default export is
  a plain object `{ id, setup(ctx) }` (verified in 2.4.5; `@opencode/plugin` is
  runtime-provided, not needed here). `setup` may return a cleanup function.
- `await ctx.mcp.transform(editor => editor.set(name, config))` manages MCP servers at
  runtime. Verified v2.4.5 `McpLocalConfig`: `{ type: "local", command: string[], cwd?,
  environment?, enabled?, codemode?, timeout? }` — there is **no** `disabled`, `protocol`,
  or `pool` field. Use `enabled: true`.
- `ctx.session.hook("context", event => ...)` runs before agent-loop model requests;
  `event.sessionID` exists; `event.system.push({ type: "text", text })` adds a
  request-scoped system part.
- `ctx.event.subscribe({ types: ["session.idle"], signal })` yields idle events carrying
  `sessionID` (defensively read `event.sessionID ?? event.properties?.sessionID ??
  event.data?.sessionID`); `ctx.experimental.push.send({ id, sessionID, body, attention })`
  and `push.clear(ids)` exist in v2.4.5 (no phone registered → no-op) and are guarded/
  try-caught by our plugin.
- No JSONC edit or npm package needed.

### 2.2 Claude Code (verified on 2.1.87; current docs)

- Verified live on 2.1.87: `~/.claude/skills/peergent` with `.claude-plugin/plugin.json`
  is **not loaded** (`claude plugin list` empty; debug log `Processing 0 enabled
  plugins`) — skills-directory plugins are a newer documented feature. A plugin directory
  loaded with `claude --plugin-dir <dir>` **does** load (`Loaded inline plugin from path`,
  hooks registered, `.mcp.json` starts, `SessionStart`/`UserPromptSubmit` hooks run).
- `claude plugin validate <dir>` on 2.1.87 rejects `displayName` (`Unrecognized key`);
  without it, manifest/hooks validation passes. It validates shape, not runtime
  skills-dir loading.
- `claude mcp add --scope user` on 2.1.87 writes `mcpServers.peergent = { type: "stdio",
  command, args, env }` into `~/.claude.json` (or `$CLAUDE_CONFIG_DIR/.claude.json` when
  `CLAUDE_CONFIG_DIR` is set) and backs up the previous file under
  `$CLAUDE_CONFIG_DIR/backups/` when `CLAUDE_CONFIG_DIR` is set, else `~/.claude/backups/`.
  Verified on 2.1.87: Claude creates a fresh `.claude.json` as 0600, keeps an existing
  broader mode (e.g. 0644) on rewrite, and rewrites the file as live session state
  (projects, account metadata, user MCP env values). Setup therefore writes `.claude.json`
  with 0600 (tightening a broader existing mode) and requires Claude to be closed while
  running or restoring it.
- Settings hooks live in `~/.claude/settings.json` (or `$CLAUDE_CONFIG_DIR/settings.json`);
  shape `{"hooks": {Event: [{matcher?, hooks: [{type:"command", command, timeout?}]}]}}`;
  common output supports `systemMessage`; `SessionStart`/`UserPromptSubmit` support
  `hookSpecificOutput: { hookEventName, additionalContext }`. Verified 2.1.87
  `Notification` matcher includes `idle_prompt` (not `agent_needs_input`/
  `agent_completed`). `${CLAUDE_PLUGIN_ROOT}` path substitution works in plugin hooks and
  MCP config; hook processes receive it.
- **Selected Claude integration:** managed launcher/wrapper under
  `~/.claude/peergent/`; merged hooks in `settings.json` (`SessionStart`,
  `UserPromptSubmit`, `Notification` with matcher `idle_prompt`); merged user MCP entry in
  `.claude.json`. Works on 2.1.87 and future versions without marketplace/CLI dependency.
  Plus a static `integrations/claude-code/peergent-plugin/` bundle (no `displayName`)
  for `claude --plugin-dir` and future marketplace usage, validated with
  `claude plugin validate` and real `--plugin-dir` load in local evidence.

### 2.3 Codex CLI (verified on 0.151.0; hooks GA, `features.hooks = true`)

- User hooks: `$CODEX_HOME/hooks.json` (default `~/.codex/hooks.json`) or inline
  `[hooks]` in `~/.codex/config.toml`; shape `{"hooks": {Event: [{matcher?, hooks:
  [{type:"command", command, timeout?, statusMessage?, async?}]}]}}`; `timeout` seconds.
  Supported events include `SessionStart`, `UserPromptSubmit`, `Stop`. Non-managed hooks
  require review/trust via `/hooks`; trust is bound to the **hook definition hash** in
  `hooks.json` (not launcher script bytes); trust state lives in config
  (`hooks.state.*.trusted_hash`) and must be preserved. `SessionStart`/`UserPromptSubmit`
  accept `hookSpecificOutput.additionalContext` + universal `systemMessage`; `Stop`
  expects JSON on stdout when non-empty and accepts `systemMessage` (never
  `decision`/`continue`). Inline `[hooks]` + `hooks.json` are both loaded (Codex warns).
- MCP config: `[mcp_servers.peergent] command = ... args = [...]`; `toml_edit 0.25.22` is
  already in `Cargo.lock`.
- Hooks run with session `cwd` and user permissions; absolute launcher paths recommended.

### 2.4 Gemini CLI (docs current; not installed locally)

- Extensions load from `<home>/.gemini/extensions/<name>/` with `gemini-extension.json`
  (`name`, `version`, `description`, `mcpServers` using `${extensionPath}${/}` variables).
  Hooks live in `hooks/hooks.json` (not the manifest); `${extensionPath}` variables work in
  both. Events: `SessionStart`, `BeforeAgent`, `AfterAgent`, `Notification`; command hook
  timeout is **milliseconds**; stdout must contain only JSON or stay empty; exit 0.
  `SessionStart`/`BeforeAgent` support `additionalContext`; common output supports
  `systemMessage`; `AfterAgent`/`Notification` get `systemMessage` only (no
  decision/continue).
- Extension MCP servers receive only allowlisted env vars plus extension settings. Do
  **not** declare a passphrase setting; the MCP wrapper must use env (if present) or OS
  keychain. On Linux, `secret-tool` may need a D-Bus session/keyring unlocked; document
  failure message/residual.

### 2.5 Antigravity CLI (successor; docs verified 2026-12-29; `agy` v1.6.4 installed locally)

- Google's blog + Antigravity migration docs state Gemini CLI stopped serving consumer
  (free/Pro/Ultra) users on **2026-06-18** and was replaced by **Antigravity CLI (`agy`)**
  (Go binary); Gemini CLI remains for enterprise/paid Gemini API-key users. Antigravity
  App/CLI/IDE share `~/.gemini/config/` personal customizations; `~/.gemini/antigravity*`
  dirs are app data, not config.
- **Personal plugin path:** `~/.gemini/config/plugins/<plugin-folder>/` (App, CLI, IDE);
  workspace plugins `.agents/plugins/`. A plugin requires `plugin.json` at plugin root
  (or `.antigravity-plugin/plugin.json`), with lowercase kebab `name`, `version`,
  `description`, optional `author`/`license`/`keywords`; Marketplace extras (`logo`,
  `suggestedPrompts`) are optional for local folders. `agy plugin validate [--strict]`
  validates; `agy plugin install` installs into the same personal plugins tree. Our
  local folder plugin needs no marketplace/CLI install step; docs mention validation.
- **Native plugin components:** `mcp_config.json` at plugin root uses
  `{"mcpServers": {"peergent": {"command": "<abs wrapper>", "args": []}}}` (stdio
  `command`+`args`; global MCP at `~/.gemini/config/mcp_config.json`); `hooks.json` at
  plugin root uses **named hook groups** mapping to lifecycle events, e.g.
  `{"peergent": {"enabled": true, "SessionStart": [{"type":"command","command":"./scripts/hook.sh SessionStart # peergent-adapter","timeout":5}]}}`.
  Native hook `timeout` is **seconds** (default 30); command strings run via `sh` on
  macOS/Linux with cwd `<plugin-root>`; relative `./scripts/...` paths are recommended
  by Antigravity's pre-publish checklist. `SessionStart`, `PreInvocation`,
  `PostInvocation`, `Stop` take flat handler arrays (no matcher); `PreToolUse`/
  `PostToolUse` use matcher groups.
- **Native hook I/O:** stdin JSON with `conversationId`, `cwd`, `hookEventName`, etc.;
  stdout JSON camelCase. `SessionStart`/`PreInvocation` support
  `injectSteps`: array of `{ "systemMessage": {"systemMessage": "..."} }` (agent-facing
  out-of-band instruction) and/or `{ "userMessage": "..." }` (message from the user).
  `PreInvocation` fires before **every** model invocation and injected `systemMessage`
  **and `userMessage` steps persist in conversation history** (docs warn to inject only
  when changed), and `Stop` requires a `decision` field (`"continue"` keeps the loop
  running). **C3 design constraint:** `userMessage` is a model-visible user turn, not a
  human-only UI notification — our human text ("Run `peergent pending` or open
  `peergent web`") would act as an imperative from the user and could make the host
  agent run the non-TTY human CLI, pulling raw peer content into context. There is no
  safe user-only display field in native SessionStart hooks (`errorMessage` displays
  without hitting the model but marks the turn errored / non-zero in `-p` mode). Our
  adapter therefore installs **only `SessionStart`** (flat handler) and emits only
  `{"injectSteps": [{"systemMessage": {"systemMessage": agentText}}]}` — **never**
  `userMessage`/human text, no `Stop`, no `PreInvocation`, no
  `decision`/`terminationBehavior`/blocking/continuation fields. Antigravity gets an
  agent-facing counts-only notice only; human reminders remain in the other harnesses,
  CLI, and web. Because injected systemMessage persists, the SessionStart count snapshot
  can become stale during a long session and refreshes at the next session (M17).
  Coexistence caveat (M15): Antigravity onboarding / `agy plugin import gemini` converts
  legacy Gemini CLI extensions into native plugins, which could create a duplicate
  Peergent plugin/MCP/hooks if `setup gemini` and `setup antigravity` are both installed;
  docs tell users to skip importing the Peergent Gemini extension (or use only one).
- **Portable Agent Plugins format:** 1.0.0 works in App+CLI; 1.1.0 portable `hooks.json`
  (incl. `UserPromptSubmit`) is **App-only** per docs — native plugin format is required
  for CLI hooks, so we use native format.
- **Verification status:** `agy` v1.6.4 is installed locally (`~/.local/bin/agy`) and
  the proposed plugin schema fixture (same manifest/MCP/hooks shapes) passes non-strict
  `agy plugin validate` (logo note only). Generated plugin JSON/hooks/MCP shapes MUST
  be validated by unit tests + smoke (`sh -n`, JSON parsing, hook output exact shapes),
  **live non-strict `agy plugin validate <generated-plugin-dir>`**, and generated
  launcher execution in Task 7b/8, with results recorded in as-built before claiming
  delivered; interactive authenticated TUI/`/mcp`/session-start UI demo remains a
  manual step in docs/evidence (no model turn is made).

### 2.6 Alternatives considered

| Approach | What it would do | Why not chosen |
|---|---|---|
| **A. Selected — read-only count hook CLI + native adapter assets** | `peergent hook` reads SQLite read-only (no passphrase/daemon/keystore), outputs counts-only JSON shaped per harness; setup installs plain local plugin/extension/hooks + secret-free wrappers | Fast, works without passphrase in hook env, zero secret exposure, fail-open silent, offline-testable, no protocol/MCP authority |
| B. Hook opens daemon / uses MCP tool hooks | Hook calls daemon via passphrase or harness MCP tool hooks | Needs passphrase in hook env (violates adapter security rule), slow Argon2 per hook, not supported by all harnesses |
| C. Print-only setup / MCP-only docs | Keep M1 behavior, improve snippets | Does not deliver adapters/wake/doctor/onboarding evidence |
| D. Public npm/marketplace packages | Distribute via registries | Network/supply-chain/release infrastructure; local self-contained plugin is simpler and auditable |
| E. Background wake daemon polling inbox and starting agents | True autonomous wake | Violates human-authority model; peer messages would trigger agent work |

## 3. Architecture

### 3.1 New workspace crate `peergent-adapters`

Pure local sync library (`#![forbid(unsafe_code)]`, no async runtime); deps:
`peergent-core`, `peergent-store`, `serde`, `serde_json`, `toml_edit`, `thiserror`.
`[dev-dependencies]`: `tempfile` (tests only). `examples/seed_pending.rs` (compiled with
`cargo build -p peergent-adapters --example seed_pending`, binary path
`target/debug/examples/seed_pending`) takes `--data-dir <dir>` and seeds fixtures
directly through `peergent_store::Store::open(<dir>/peergent.sqlite)` — **no passphrase,
no daemon, no identity files**: it creates `<dir>` if needed, upserts a fixture
relationship (`upsert_relationship`), and inserts valid typed `Approval`
(`create_approval`) / `RuleProposal` (`insert_rule_proposal`) rows for the pending and
exclusion profiles used by hook smoke tests (plus zero-summary dirs). It never touches
the real data dir. No network, daemon handle, or keystore access in the library; the
example is test-only and never shipped. Modules:

- `agent.rs` — `Agent` enum (`Opencode`, `ClaudeCode`, `Codex`, `Gemini`, `Antigravity`,
  `GenericMcp`), CLI names (`opencode`, `claude-code`, `codex`, `gemini`, `antigravity`,
  `mcp`), display names, paths.
- `paths.rs` — path/home/env resolution, canonicalization/home-escape checks.
- `plan.rs` — `InstallContext { home, paths, data_dir, binary }`,
  `PlanEntry`/`PlanAction`/`InstallPlan`, `plan_install`, `apply_install` (two-phase
  stage/backup/commit/rollback), `diagnose`.
- `templates.rs` — pure generators (shell quoting, JS string literals via
  `serde_json::to_string`, MCP wrapper, hook launchers, OpenCode plugin, Claude/Gemini/
  Codex/Antigravity configs, `--print` snippets).
- `merge.rs` — shape-validated JSON/TOML merges for Codex hooks/config and Claude
  settings/.claude.json; sanitized error mapping; deterministic serialization.
- `hook.rs` — `PendingSummary`, `read_pending_summary(data_dir, now_ms)`,
  `hook_output(agent, event, data_dir, now_ms)`, counts-only text formatting.
- `diagnose.rs` — total read-only adapter status for `doctor`.
- `error.rs` — `AdapterError` with sanitized messages (`Io`, `InvalidConfig { path,
  line?, column? }`, `MissingHome`, `InvalidBinary`, `UnsafePath`, `UnsupportedAgent`,
  `StageFailed`, `CommitFailed`, …). **Parse errors never include source snippets**:
  `toml_edit::TomlError` Display embeds the source line (verified), so map to sanitized
  `"invalid TOML in <path>"` (+ safe line/column if available); JSON errors include only
  line/column/`serde_json` category, never raw content.

`peergent-store` addition:

```rust
/// Open an existing local store for read-only queries only (no migration, no
/// application writes). Rejects missing/corrupt/newer-schema stores.
pub fn open_read_only(path: &Path) -> Result<Self, StoreError>
```

Strategy: require existing regular file (no creation). Prefer `SQLITE_OPEN_READ_ONLY |
SQLITE_OPEN_NO_MUTEX` + `PRAGMA query_only=ON` + 500 ms busy timeout. Verify `PRAGMA
user_version == 8` (return error otherwise; never migrate). When sidecar (`-wal`/`-shm`)
files already exist (normal while the daemon runs), SQLite reads them without filesystem
writes; tests assert main DB bytes, audit rows, sidecars, and mtime unchanged. If the
database is in WAL mode with sidecars absent (daemon stopped/hot WAL), SQLite may create
`-wal`/`-shm` sidecar files even for a read-only connection; that SQLite-maintenance
fallback is documented, never touches application tables/audit, and is covered by tests
asserting main DB/rows unchanged and no `.locks`/temp/backup files created. No
`configure`/`migrate` calls. `&self` read methods only; `PRAGMA query_only` blocks writes.

### 3.2 Managed install layout, path safety, env resolution

**Effective paths resolution (shared by setup and doctor adapter checks):**

- `home`: `--home <dir>` (made absolute + canonicalized; the directory **must already
  exist** for setup and dry-run — setup never creates `home` itself; missing → error;
  doctor treats missing home as no adapters) or `$HOME` (error for writes/dry-run if
  unavailable; doctor treats missing home as no adapters).
- When `--home` is supplied, harness env overrides are **ignored** (hermetic):
  - OpenCode config base = `<home>/.config/opencode`; Claude = `<home>/.claude`
    (settings `<home>/.claude/settings.json`, state `<home>/.claude.json`, managed
    `<home>/.claude/peergent`); Codex = `<home>/.codex`; Gemini = `<home>/.gemini`;
    Antigravity = `<home>/.gemini/config` (plugins at `<home>/.gemini/config/plugins/peergent`).
  - Data dir for setup/dry-run/doctor = explicit `--data-dir` (if given) else
    `<home>/.peergent`; `PEERGENT_DATA_DIR` is ignored while `--home` is explicit.
- Without `--home` (`$HOME` effective):
  - OpenCode base = `${XDG_CONFIG_HOME:-$HOME/.config}/opencode` (verified v2.4.5).
  - Claude = settings dir `${CLAUDE_CONFIG_DIR:-$HOME/.claude}`; state file
    `${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json` per 2.1.87 probe (no env: `$HOME/.claude.json`);
    managed dir `<settings-dir>/peergent`.
  - Codex = `${CODEX_HOME:-$HOME/.codex}`.
  - Gemini = `$HOME/.gemini`.
  - Antigravity = `$HOME/.gemini/config` (no documented env override; personal config dir).
  - Data dir = explicit `--data-dir` flag > `PEERGENT_DATA_DIR` > `$HOME/.peergent`.
- **Data-dir provenance (implementation requirement):** the existing clap declaration
  `#[arg(long, global = true, env = "PEERGENT_DATA_DIR")]` cannot distinguish flag from
  env. Remove `env = ...` from clap and resolve manually, tracking
  `DataDirSource { Flag, Env, HomeDefault, CwdDefault }`. Precedence: `Flag` > (`Env`
  except when `--home` is explicit, where Env is ignored) > `<home>/.peergent` when
  `--home` explicit or `$HOME/.peergent` otherwise (preserve existing `.peergent`-in-cwd
  fallback when `$HOME` unset for legacy commands). All existing commands keep
  `Flag > Env > $HOME/.peergent` behavior; tests prove flag-vs-env provenance and
  `--home` ignoring `PEERGENT_DATA_DIR`.
- `peergent hook` has no `--home`; uses global data-dir precedence (`--data-dir` >
  `PEERGENT_DATA_DIR` > `$HOME/.peergent`); `doctor` uses the same resolution for the
  daemon it opens; `doctor --home` rebases the default data-dir like setup (explicit
  `--data-dir` still wins) so hermetic staging/tests never touch the real data dir.
- `--binary`: if given, resolve relative to cwd then canonicalize; must be an existing
  executable file (Unix execute bit required) else error; default = canonicalized
  `std::env::current_exe()`.
- **Env overrides vs containment:** when `--home` is absent, `XDG_CONFIG_HOME`,
  `CLAUDE_CONFIG_DIR`, and `CODEX_HOME` are honored only when the resolved target's
  nearest existing ancestor canonicalizes **inside** canonical `$HOME`; an override
  pointing outside canonical `$HOME` is refused before any staging/write with sanitized
  `UnsafePath` (setup) or reported `stale` with detail `unsafe target path` (doctor).
  Documented limitation: Peergent only installs under one canonical home root with its
  standard layout; to use a config dir outside `$HOME`, choose a `--home` root whose
  standard subtree holds that config (e.g. `<home>/.codex`; env overrides are then
  ignored) or move the config dir under `$HOME`.

**Targets (relative to resolved bases):**

| Agent | Targets |
|---|---|
| OpenCode | `<opencode-base>/plugins/peergent/` containing `index.js`, `mcp-wrapper.sh` (0755) |
| Claude Code | `<claude-managed>/` (`hook.sh`, `mcp-wrapper.sh` 0755); merged `<claude-settings-dir>/settings.json`; merged `<claude-state-file>` |
| Codex | `<codex-base>/peergent/` (`hook`, `mcp-wrapper.sh` 0755); merged `<codex-base>/hooks.json`; merged `<codex-base>/config.toml` |
| Gemini (legacy) | `<home>/.gemini/extensions/peergent/` (`gemini-extension.json`, `hooks/hooks.json`, `hook.sh`, `mcp-wrapper.sh` 0755) |
| Antigravity | `<home>/.gemini/config/plugins/peergent/` (`plugin.json`, `mcp_config.json`, `hooks.json`, `scripts/hook.sh`, `mcp-wrapper.sh` 0755) |
| Generic MCP | no files; `--print` snippets only |

**Containment / symlink policy (normative):** canonicalize `home`. For every target, find
the nearest existing ancestor and canonicalize it; the canonical ancestor must be inside
canonical `home`, otherwise return `AdapterError::UnsafePath` before any staging/backup/
write (e.g., `~/.codex` symlinked to another disk or outside home is refused with a clear
message to move the config under home or use a `--home` root whose standard subtree holds
it). Symlinked directories that resolve **inside** canonical home are allowed. A symlink at the target leaf itself
is treated as an opaque existing entry: it is moved (rename, not followed) to backup and
replaced. Non-regular/non-dir special files (FIFO/socket/device) encountered as existing
targets or config files are rejected with `UnsafePath`/`InvalidConfig` and left untouched.
All targets are fixed relative paths; no `..` components. No writes outside canonical
home. Tests cover symlinked harness dir outside home (refused, zero changes), symlink
inside home, leaf symlink, target-vs-symlink type mismatch, relative `--home`.

### 3.3 Backups, atomic apply, rollback, idempotence

- **Backup root:** `<home>/.peergent/backups/<UTC-compact-ms>-<agent>/` created lazily
  only when a change commits; both `backups/` and the timestamped directory are ensured
  mode **0700** even if `~/.peergent` already existed. Backup dir/file contents preserve
  original bytes and original file modes (moved via rename, not copied). A collision
  appends `-1`, `-2`, …. `UTC-compact` is `YYYYMMDDTHHMMSSmmmZ` (no colons, macOS/Linux
  safe). Each replaced target is stored at the same relative path under the backup run
  dir (e.g., `.codex/config.toml`, `.claude/peergent`, `.claude/settings.json`).
- **Two-phase apply (normative):**
  1. **Preflight/stage:** all plans computed and shape-validated; canonical containment
     checked; missing parent dirs planned; every new file/tree is written into a hidden
     staging path in the target's parent (`.peergent-stage-<pid>-<n>`) with final mode,
     fsynced best-effort. Stage paths are created exclusively (`create_new` / `O_EXCL`);
     allocation retries the next index on `AlreadyExists` and never overwrites an existing
     path. Any staging/preflight error removes staged paths; no target is modified and no
     backup is created.
  2. **Commit:** only if at least one target changes, create `backups/` (0700) and the
     timestamped run dir (0700); if either creation fails, remove all staged paths, touch
     no targets, remove any directory newly created in this attempt (both the new run dir
     and a newly created `backups/` parent) while preserving a pre-existing `backups/`
     parent, and return sanitized error. Then for each change sequentially: if target
     exists move (rename) target → backup path, then move staged → target. File
     permissions: merged configs preserve the original mode; new configs are 0644
     **except `.claude.json`, whose final mode is always 0600** (owner read+write present,
     no group/other bits ever; new file or staged temp 0600; existing modes normalized to
     0600 whether broader like 0644 or tighter like 0400); managed scripts 0755.
  3. **Rollback on any commit error:** stop mutating forward, reverse already-committed
     steps in reverse order (remove new target if present, restore backup → target via
     rename), clean remaining staged paths, remove backup run dir only if it is empty;
     return sanitized error. **Rollback-failure contract:** if any rollback step itself
     fails, stop further mutations immediately, keep the backup run dir intact (never
     delete a backup dir containing unrestored originals), and return a sanitized error
     that names the backup root path and explicitly distinguishes targets whose originals
     **remain in backup** (still needing manual restore, with their backup paths) from
     targets **already restored**. **Crash-during-commit:** if the process dies
     mid-commit, originals already moved are in the backup run dir (path is printed in the
     plan/summary; backups are never auto-deleted); docs describe restoring from that
     backup root and `doctor` reports `stale` meanwhile. Fault-injection tests (internal
     commit test hooks + read-only parent) cover: failure on second target restores the
     first target with no partial files/lost originals; backup-dir creation failure after
     staging cleans staged paths and leaves targets untouched; rollback restore failure
     preserves the backup root and error names it/affected targets.
- **Idempotence:** `plan_install` reads current state; an entry whose bytes/modes/tree
  (and merged file serialization) equal desired output is `Unchanged`. A second setup
  with same inputs has zero changes, zero backups, zero writes, exits 0, reports
  `unchanged`. A binary/data-dir/home/env path change plans updates and one backup per
  changed target. Extra user files inside a managed dir cause `ReplaceDir` (backup
  preserves them). Tests compare mtimes/content and backup absence on second run.
- **Merged-file safety:** all merge functions validate existing shapes before mutation
  and operate on parsed trees; any invalid/malformed/wrong-shape file returns sanitized
  `InvalidConfig` before staging, leaving every target untouched. Unknown/unrelated keys,
  comments (TOML), matcher groups, and handlers are preserved. Deterministic
  serialization: JSON pretty 2-space + trailing newline; TOML via `toml_edit`.
- **Restore documentation:** `ADAPTERS.md` explains how to restore any target from
  `~/.peergent/backups/<ts>-<agent>/<relative-path>` (and that backups may contain
  user-added secrets such as MCP env values or account metadata — 0700 protected, never
  printed/uploaded). Harness must be **closed** before setup or restore (Claude Code and
  the Codex TUI both rewrite their live config: Claude rewrites `.claude.json` session
  state; Codex `/hooks` trust writes `config.toml`). `.claude.json` special guidance:
  prefer removing only `mcpServers.peergent` from the live file or re-running setup while
  Claude is closed; restore a `.claude.json` backup only while Claude is closed and the
  backup is the newest available, because restoring an older `.claude.json` reverts
  unrelated Claude project/account state. If Claude was running and overwrote the merged
  entry, re-run setup with Claude closed. Codex inline `[hooks]` conflict and trust re-review
  are also documented.

### 3.4 MCP wrapper and hook launcher scripts

Both are generated with POSIX single-quote escaping (`'` → `'\''`; newlines preserved
inside single quotes) and contain no secrets.

**`mcp-wrapper.sh` (the only passphrase reader, at MCP launch):**

```sh
#!/bin/sh
# Generated by peergent setup <agent>. Contains no secrets.
set -eu
if [ -z "${PEERGENT_PASSPHRASE:-}" ]; then
  if command -v security >/dev/null 2>&1; then
    PEERGENT_PASSPHRASE=$(security find-generic-password -s peergent -w) || {
      printf '%s\n' "peergent: no PEERGENT_PASSPHRASE and OS keychain lookup failed (service 'peergent')" >&2; exit 1; }
  elif command -v secret-tool >/dev/null 2>&1; then
    PEERGENT_PASSPHRASE=$(secret-tool lookup service peergent) || {
      printf '%s\n' "peergent: no PEERGENT_PASSPHRASE and secret-tool lookup failed (service 'peergent')" >&2; exit 1; }
  else
    printf '%s\n' "peergent: set PEERGENT_PASSPHRASE for the MCP server or store it in the OS keychain (service 'peergent')" >&2
    exit 1
  fi
fi
if [ -z "${PEERGENT_PASSPHRASE:-}" ]; then
  printf '%s\n' "peergent: empty passphrase from environment/keychain" >&2; exit 1
fi
export PEERGENT_PASSPHRASE
exec '<binary>' --data-dir '<data_dir>' mcp
```

**Hook launcher (`hook`/`hook.sh`, fail-open/silent):**

```sh
#!/bin/sh
# Generated by peergent setup <agent>. Safe to regenerate. Contains no secrets.
unset PEERGENT_PASSPHRASE
BIN='<binary>'
DATA='<data_dir>'
[ -x "$BIN" ] || exit 0
out=$("$BIN" --data-dir "$DATA" hook --agent '<agent>' --event "${1:-}" 2>/dev/null) || exit 0
[ -n "$out" ] && printf '%s\n' "$out"
exit 0
```

Missing/non-executable binary, missing event arg, stub nonzero/exit 127, stub printing
stdout+stderr then failing: all produce exit 0 and empty output (stderr suppressed,
stdout buffered and discarded on failure). Exported `PEERGENT_PASSPHRASE` is unset before
invoking (tests with stub logging env confirm absence). No `set -e`/`set -u`.

### 3.5 Per-harness generated content and merges

- **OpenCode `index.js`** (plain default `{ id: "peergent", async setup(ctx) }`; Node
  built-ins only):
  - `await ctx.mcp.transform(editor => editor.set("peergent", { type: "local", command:
    [fileURLToPath(new URL("./mcp-wrapper.sh", import.meta.url))], enabled: true }))` when
    `ctx.mcp?.transform` exists; otherwise skip with no throw.
  - `ctx.session.hook("context", async event => ...)`: calls hook CLI via `execFile(BIN,
    ["--data-dir", DATA, "hook", "--agent", "opencode", "--event", "Context"], { timeout:
    2000, maxBuffer: 64*1024, env: childEnv })` where `childEnv = {...process.env}` with
    `PEERGENT_PASSPHRASE` deleted; parses JSON safely (try/catch for nonzero/timeout/
    invalid JSON/non-string), caches 5 s using `Date.now()` (Bun smoke controls time with
    `bun:test` `setSystemTime` — no production test seam, no sleeping), accepts
    `additionalContext` only if string after trim length 1..=2000. Per-session dedupe map
    keyed by a validated non-empty string `sessionID` only; bounded (`MAX_SESSIONS = 64`;
    evict oldest/expired entries older than 30 min; missing/non-string `sessionID` skips
    injection and push without creating map entries); map cleared on cleanup. Injects
    `{type:"text", text}` into `event.system` only when non-empty, changed for that
    session, and `Array.isArray(event.system)`; clears remembered value when empty so later
    pending re-injects. Whole callback try-caught; never throws to OpenCode.
  - Best-effort idle push: subscribes to `session.idle` when
    `ctx.event?.subscribe` exists with AbortController; on event extracts sessionID
    defensively and requires a non-empty string (else ignore); calls hook CLI event `Idle`
    via same safe runner; if `ctx.experimental?.push?.send` is a function and human
    `systemMessage` non-empty, `await push.send({ id: "peergent-pending-<sessionID>",
    sessionID, body: humanText, attention: true }).catch(() => {})`; if empty and
    `push.clear` exists, `await push.clear([id]).catch(() => {})`; missing APIs, sync
    throws, and rejected promises are all caught silently (handler is async; every push
    call is awaited or `.catch`ed). Setup returns `() => controller.abort()`.
  - Binary/data paths embedded via `serde_json::to_string` (valid JS double-quoted
    literal; handles quotes/backslashes/newlines/`${` safely).
- **Claude Code:**
  - Managed dir `<claude-managed>/`: `hook.sh` (`--agent claude-code`),
    `mcp-wrapper.sh`.
  - `<settings.json>` merge: validate root object; `hooks` if present must be object;
    each event value array of group objects with optional array `hooks` of handler
    objects (else sanitized error). Scan **all** events/groups, removing handlers whose
    `command` is a string containing the exact marker token `# peergent-adapter` (drop
    empty groups and empty event arrays); preserve every other setting/group/handler.
    Append groups: `SessionStart`, `UserPromptSubmit`, and `Notification` (matcher
    `idle_prompt`) each with one command handler `{type: "command", command: "<quoted
    launcher> <Event> # peergent-adapter", timeout: 5}`. Pretty JSON; unchanged if bytes
    equal.
  - `<state .claude.json>` merge (always mode 0600, see §3.3): validate root object;
    `mcpServers` if present must be object; existing `mcpServers.peergent` if present must
    be object (else sanitized error). If existing `peergent` has `url` or `headers` keys,
    or a string `type` other than `"stdio"`, return sanitized `InvalidConfig` (conflicting
    transport; file untouched, user must remove/edit entry). If `env` is present it must
    be an object (preserved; e.g. user-provided env from M1 — we never write it);
    otherwise construct a clean entry `{type: "stdio", command: "<abs mcp-wrapper path>",
    args: [], env: <preserved env or {}>}` preserving only `env` from any pre-existing
    entry (other pre-existing keys dropped) and unrelated servers/app state. Pretty JSON;
    unchanged if bytes equal.
  - Static bundle `integrations/claude-code/peergent-plugin/` (not installed by setup):
    `.claude-plugin/plugin.json` (no `displayName`; `name: "peergent"`, version,
    description, author Peergent, license Apache-2.0), `.mcp.json` with
    `${CLAUDE_PLUGIN_ROOT}/mcp-wrapper.sh`, `hooks/hooks.json` with
    `${CLAUDE_PLUGIN_ROOT}/hook.sh` (SessionStart/UserPromptSubmit/Notification
    `idle_prompt`), and executable wrappers (committed executable bits). Static
    `hook.sh` uses the same fail-open/buffered launcher invariants as §3.4 (no `set -e`,
    `unset PEERGENT_PASSPHRASE`, resolves `peergent` from PATH via `command -v`,
    honors `PEERGENT_DATA_DIR`/`$HOME/.peergent` through the CLI, exits 0 with empty
    stdout/stderr when binary is missing/non-executable/fails/missing arg); static
    `mcp-wrapper.sh` resolves `peergent` from PATH (else clear stderr/exit 1) and uses
    the same env/OS-keychain passphrase logic. Validated with `claude plugin validate`
    and loaded via `claude --plugin-dir` in real local evidence; docs warn never to run
    setup and `--plugin-dir` for the same harness at once (double hooks) and explain both
    options. No hooks installed twice by setup (setup installs only the merged files).
- **Codex:**
  - Managed dir `<codex-base>/peergent/`: `hook` (`--agent codex`), `mcp-wrapper.sh`.
  - `hooks.json` merge: shape validation as Claude (root/hook/event/group/handler
    objects/arrays). Remove handlers matching marker `# peergent-adapter` across **all**
    events, drop empty groups/events, preserve everything else. Append `SessionStart`,
    `UserPromptSubmit`, `Stop` groups with command `"<quoted launcher> <Event> #
    peergent-adapter"`, `timeout: 5`, `statusMessage: "Checking Peergent"`. Deterministic
    pretty JSON.
  - `config.toml` merge via `toml_edit`: parse (sanitized error on invalid TOML);
    `mcp_servers` existing non-table or `peergent` existing non-table → sanitized error;
    set command wrapper path + `args = []`, preserving all other keys/comments (including
    `hooks.state.*` trust state and user env). Existing inline `[hooks]` table is left
    untouched but setup output/docs/doctor warn that Codex loads inline hooks + hooks.json
    (duplicate load / startup warning); setup never removes user inline hooks.
  - Trust documentation: `/hooks` review/trust binds to hook definition hash; our command
    strings contain stable launcher path+event+marker so re-running setup with same home
    preserves definition/trust; changing home/`--home`/launcher path changes definition
    (requires re-trust); changing launcher script bytes is not covered by Codex trust and
    is detected by `doctor`/setup drift (backups kept). Hooks can be disabled globally via
    `[features] hooks = false`/managed policy (residual).
- **Gemini:** extension dir `~/.gemini/extensions/peergent/`:
  - `gemini-extension.json`: name `peergent` (matches dir), version, description,
    `mcpServers.peergent = { "command": "${extensionPath}${/}mcp-wrapper.sh", "args": [] }`.
    No `settings` array (never import passphrase).
  - `hooks/hooks.json`: command handlers with `type: "command"`, `name:
    "peergent-<event>"`, `command: "\"${extensionPath}${/}hook.sh\" <Event> # peergent-adapter"`,
    `timeout: 5000` (ms), for `SessionStart`, `BeforeAgent`, `AfterAgent`, `Notification`.
  - `hook.sh` (`--agent gemini`), `mcp-wrapper.sh`.
- **Antigravity CLI/App/IDE (native local plugin):** dir `~/.gemini/config/plugins/peergent/`:
  - `plugin.json`: `name: "peergent"` (kebab, matches dir), `displayName: "Peergent"`,
    version, description, `author: {"name": "Peergent"}`, `license: "Apache-2.0"`,
    keywords; **no** remote `$schema` URL/logo/marketplace fields (local folder plugin;
    generated artifacts make no network requests).
  - `mcp_config.json`: `{"mcpServers": {"peergent": {"command": "<abs managed_dir>/mcp-wrapper.sh",
    "args": []}}}` (native Antigravity stdio MCP format; no `type` field required).
  - `hooks.json`: native named-group format
    `{"peergent": {"enabled": true, "SessionStart": [{"type": "command", "command":
    "./scripts/hook.sh SessionStart # peergent-adapter", "timeout": 5}]}}` — flat
    handler array, timeout in **seconds** (5), relative script path per Antigravity
    pre-publish checklist, marker `# peergent-adapter`. Only `SessionStart` is installed
    (no `PreToolUse`/`PostToolUse`/`PreInvocation`/`PostInvocation`/`Stop`; Stop requires
    a `decision` field and PreInvocation repeats injections every model call).
  - `scripts/hook.sh` (0755): generated fail-open launcher (`--agent antigravity`,
    embedded binary/data dir, `unset PEERGENT_PASSPHRASE`, exit 0/empty on any failure);
    `mcp-wrapper.sh` (0755): generated secret-free MCP wrapper.
- **Generic MCP / `--print`:** exact copy-ready MCP snippets (existing M1 comment-bearing
  snippets for OpenCode/Claude/Codex/Gemini, new Antigravity `mcp_config.json` snippet,
  and generic JSON for `mcp`); no writes, no confirmation, no TTY.

### 3.6 Hook output contract and best-effort push/wake

`peergent hook --agent <opencode|claude-code|codex|gemini|antigravity> --event <Event>`:

- Reads **no stdin** (discards/ignores harness payload), never requires passphrase,
  never opens daemon/keystore/network, never writes filesystem (except SQLite WAL/SHM
  sidecar maintenance fallback described in §3.1), never creates `.locks`/temp/backups.
  Any internal error → no output, exit 0. Valid invocation always exits 0.
- Opens `<data_dir>/peergent.sqlite` with `Store::open_read_only` if it exists; failure →
  silent.
- `PendingSummary { pending_approvals, pending_proposals }`:
  - `pending_approvals`: approvals with status `Pending` whose `relationship_id` equals
    the **current (newest)** relationship for `peer_agent_id` (same
    `updated_at_ms DESC, rowid DESC` ordering as `get_relationship_by_agent`/web) and
    whose current state is `Active` or `Paused` (matches `peergent-web/src/views.rs`
    scoping; revoked/expired/superseded/old-relationship approvals excluded).
  - `pending_proposals`: for current relationships in `Active` or `Paused`, rule
    proposals with status `Pending` and `expires_at_ms.map_or(true, |exp| exp > now_ms)`
    (`expires_at_ms == now_ms` is expired/excluded). No expiry writes/recovery; corrupt
    rows cause silent no-output (fail-open).
  - Counts only; no names, IDs, hashes, text, paths, timestamps.
- If both counts are zero → print nothing, exit 0.
- **Exact human text (`systemMessage` / OpenCode push body):**
  `Peergent: {N} held draft(s) and {M} rule preview(s) await human review. Run \`peergent pending\` or open \`peergent web\`.`
- **Exact agent text (`additionalContext`, ≤ 400 chars):**
  `Peergent local notice (counts only): {N} held draft(s), {M} rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses \`peergent pending\` or \`peergent web\`.`
- Output JSON (compact single line + trailing newline) by `(agent, event)`:
  - `opencode`: `Context` → `{ "systemMessage": human, "hookSpecificOutput": {
    "hookEventName": "Context", "additionalContext": agentText } }`; `Idle` → `{
    "systemMessage": human }`.
  - `claude-code`: `SessionStart`/`UserPromptSubmit` → `{ "systemMessage": human,
    "hookSpecificOutput": { "hookEventName": "<Event>", "additionalContext": agentText }
    }`; `Notification` → `{ "systemMessage": human }`.
  - `codex`: `SessionStart`/`UserPromptSubmit` → context shape as Claude; `Stop` → `{
    "systemMessage": human }`.
  - `gemini`: `SessionStart`/`BeforeAgent` → `{ "systemMessage": human,
    "hookSpecificOutput": { "hookEventName": "<Event>", "additionalContext": agentText }
    }`; `AfterAgent`/`Notification` → `{ "systemMessage": human }`.
  - `antigravity`: `SessionStart` → `{ "injectSteps": [ { "systemMessage": {
    "systemMessage": agentText } } ] }` (exactly one nested systemMessage item; no
    `userMessage`/human text, no top-level `systemMessage`, no
    `decision`/`terminationBehavior`).
  - Unknown event/agent combination → print nothing, exit 0.
- Never emits `decision`, `continue`, `permissionDecision`, `retry`, `stopReason`,
  `terminationBehavior`, or any blocking/continuation field. No wake loop/automatic turn.
  (Antigravity `injectSteps` contains only the nested `systemMessage` agent notice at
  SessionStart, never `userMessage`/human text.)
- Best-effort reminder surfaces: Claude `SessionStart`/`UserPromptSubmit`/
  `Notification(idle_prompt)`; Codex `SessionStart`/`UserPromptSubmit`/`Stop` (requires
  `/hooks` trust); Gemini `SessionStart`/`BeforeAgent`/`AfterAgent`/`Notification`;
  Antigravity `SessionStart` (agent-facing counts-only `systemMessage` notice only; no
  human userMessage); OpenCode context injection +
  `session.idle` push (host push API may use OpenCode's configured relay; counts-only
  body).

### 3.7 CLI contracts

Global flags unchanged (`--data-dir`, `--no-iroh`). **Breaking upgrade note:** `peergent
setup <agent>` now installs by default (previously print-only); scripts that only want
the copy-ready snippet must pass `--print`.

- `peergent setup <agent> [--print] [--dry-run] [--yes] [--home <dir>] [--binary <path>]`
  - `<agent>`: `opencode | claude-code | codex | gemini | antigravity | mcp`.
  - Path resolution per §3.2; no passphrase/daemon/network. All paths printed via a
    control-character-sanitized display helper.
  - `--print` or `agent = mcp`: print copy-ready MCP snippet only; no writes, no TTY,
    no confirmation; exit 0.
  - `--dry-run`: compute plan + print header (agent, home, data dir, binary), each
    target's action (`create|update|unchanged`) and planned backup path for updates,
    plus next steps. No writes/backups/TTY; never prompts.
  - Default install: compute plan; print plan (stdout flushed); if not `--yes`, call
    `require_tty("setup (writes harness configuration and hooks)")` then
    `confirm_human("Install Peergent adapter for <agent> in <home>")`; declined/EOF/non-TTY
    → nonzero error before any staging/backup/write. Apply two-phase plan; print summary
    (`changed N, unchanged M`, backup root path if any, explicit restore hint), next steps
    (close the harness before setup/restore and restart after; Codex: open `/hooks` and
    trust/review plus inline `[hooks]` warning if present; Antigravity: reload plugins /
    restart Antigravity and check `/mcp`; passphrase wrapper note; `peergent doctor`;
    for Claude: if the harness was open and overwrote the entry, re-run setup with it
    closed). Exit 0 on success; sanitized `error: ...` nonzero on
    failure. On rollback failure the error includes the backup root and distinguishes
    targets whose originals remain in backup (with backup paths, for manual restore)
    from targets already restored; a backup root with unrestored originals is never
    deleted.
  - `--binary` default/validation per §3.2; `--home` optional override.
- `peergent hook --agent <opencode|claude-code|codex|gemini|antigravity> --event <Event>`: global
  `--data-dir` honored; no TTY/passphrase/stdin; output contract §3.6; errors silent
  exit 0.
- `peergent doctor [--home <dir>]`: existing JSON fields preserved; adds `"adapters":
  { "<agent>": { "status": "not_installed"|"installed"|"stale", "paths": ["..."],
  "detail": "..." }, ... }` for the five installable adapters (opencode, claude-code,
  codex, gemini, antigravity). `diagnose` is **total**
  (never returns Err/crashes/writes): all expected targets unchanged → `installed`; no
  managed target exists → `not_installed` (detail "not installed"; plain user configs
  that exist without Peergent marker/entry do not count as installed); otherwise `stale`
  with sanitized reason ("configuration differs from current setup", "invalid or
  unreadable configuration file", "unsafe target path", etc.) and **no file contents**.
  `paths` lists targets (relative-ish display under home; Codex lists managed dir,
  hooks.json, config.toml). One warning per stale adapter:
  `adapter <agent> is installed but differs from the current setup; run \`peergent setup
  <agent>\` to refresh (backups are kept).` No warning for not_installed. Invalid Codex
  JSON/TOML, wrong shapes, unreadable files, symlink escape, home-outside env override,
  FIFO/device targets → stale sanitized, no writes/backups/dirs created. Existing doctor
  daemon checks/warnings preserved; `--home` resolution per §3.2 (hermetic default data
  dir if no explicit `--data-dir`); doctor still opens daemon normally with passphrase.
  `diagnose` ignores hidden `.peergent-stage-*` crash leftovers (does not delete them;
  docs note they can be removed when no setup is running).

### 3.8 Reuse and ownership boundaries

- `peergent-adapters` owns templates, paths/containment, merges, backups/staging/rollback,
  hook summary/output, diagnostics; CLI is a thin arg/printer/confirmation layer. No
  daemon/MCP/web runtime dependency on adapters; authority surface unchanged.
- `Store::open_read_only` is the only store addition; used only by hook reads/tests.
- Existing `integrations/` manual MCP snippets/READMEs remain and point to `peergent
  setup`; static Claude plugin bundle lives in `integrations/claude-code/peergent-plugin/`.
- No `web/` runtime changes; no new web e2e screenshots.

## 4. Testing and evidence plan

### 4.1 `peergent-adapters` tests (temp dirs, deterministic `now_ms`)

- Templates/paths/quoting: agent names; required fields; no secrets/passphrase strings;
  `sh -n` syntax; executable modes; JS string literal escaping for paths containing
  spaces, `'`, `"`, backslashes, newlines, `${`; shell quoting for the same; no external
  imports/remote URLs (OpenCode plugin only Node built-ins).
- OpenCode plugin template: MCP local config uses `enabled: true`/no `disabled`;
  context hook safe-runner failure modes (missing binary, timeout, nonzero, invalid JSON,
  non-string/long text) silently no-op; missing `ctx.mcp.transform`/`session.hook`/
  `event.subscribe`/`experimental.push` skipped; push send/clear absent/sync-throwing/
  rejecting-promise caught; missing/non-string `sessionID` skipped without map entries;
  per-session cache TTL via `Date.now()` + fake clock, cap/eviction (64 entries / 30 min),
  clear-on-empty, cleanup clears maps and aborts loop. (Executed in Bun smoke for real JS
  behavior with `bun:test` fake time, no sleeps.)
- Claude merges: settings hooks shape validation; preserve unrelated settings/hooks;
  Peergent handlers identified by `# peergent-adapter` removed across all events; append
  SessionStart/UserPromptSubmit/Notification(`idle_prompt`); timeout 5; `.claude.json`
  `mcpServers.peergent` clean stdio entry preserving `env`/other servers/app state,
  rejecting `url`/`headers`/non-stdio `type` untouched; `.claude.json` final mode
  0600 in all cases: fresh install/staging temp 0600, existing 0644→0600, 0400→0600,
  0600→0600, no group/other bits ever; malformed/wrong-shape configs sanitized error with zero
  changes; compat verified against actual 2.1.87 (manual).
- Codex merges: shape validation (wrong root/hooks/event/group/handler types, non-table
  `mcp_servers`/`peergent`) errors leave all files untouched; user hooks/groups/events
  preserved; stale Peergent handlers in non-managed events removed; empty groups/events
  dropped; inline `[hooks]` warning; config.toml via `toml_edit` preserves comments/
  unrelated keys/`hooks.state` trust state; idempotent second serialize; sanitized errors
  with secret-marker fixture never echo content in error/stderr/detail.
- Gemini manifest/hooks fields, ms timeout, `${extensionPath}${/}`, no passphrase
  setting; Antigravity plugin manifest (`name` kebab `peergent`, version, no remote
  `$schema`/passphrase), `mcp_config.json` (absolute managed wrapper, args []),
  `hooks.json` named group `peergent` with only `SessionStart` flat handler
  `./scripts/hook.sh SessionStart # peergent-adapter`, timeout 5 seconds, generated
  `scripts/hook.sh` `sh -n`/executable/launch behavior via stub, no decision/continue
  fields; Claude static bundle manifest/hooks/MCP JSON valid (no `displayName`), wrapper
  executable bits committed in git, static `hook.sh` fail-open/buffered/`unset
  PEERGENT_PASSPHRASE`/PATH resolution behavior tested (missing binary, non-executable,
  failing stub, missing arg → exit 0 empty stdout+stderr; pending JSON passes through),
  static `mcp-wrapper.sh` syntax + missing-binary/keychain error + success paths (env
  passphrase forwarded with `PEERGENT_DATA_DIR` and `mcp` args to PATH-resolved stub
  `peergent`; mocked `security`/`secret-tool` on PATH supplies passphrase); adapter smoke
  runs `claude plugin validate` conditionally.
- Backup/apply: first install creates expected tree, second identical run zero
  changes/backups (content + mtimes unchanged); changed binary/data-dir creates update +
  backup preserving original bytes/modes; collision suffix; backup dirs/backups 0700 even
  with pre-existing `.peergent`; symlinked parent outside home refused with zero
  changes; symlinked parent inside home allowed; leaf symlink/FIFO/non-dir targets
  handled safely (backup leaf symlink; reject FIFO); missing `--home` rejected for setup
  and dry-run (home never created; doctor missing home → no adapters); relative `--home`;
  `--binary` canonicalization/executable validation; dry-run/plan never mutates; declined
  confirmation leaves zero stage/backup (PTY smoke); preflight failure (read-only parent)
  zero target changes; injected second-target commit failure rolls back first target and
  leaves originals intact; backup-dir creation failure after staging cleans staged paths,
  leaves targets untouched, removes newly created run dir and newly created `backups/`
  parent while preserving a pre-existing `backups/` parent (asserted directory state);
  injected rollback-restore failure keeps backup root intact and error names backup root
  + distinguishes targets whose originals remain in backup from already-restored targets
  (assert both); stage-path collision with
  pre-existing `.peergent-stage-*` skips to next index and never overwrites; staging/
  rollback leaves no temp files; crash-during-commit recovery documented/tested via
  backup contents.
- Store `open_read_only`: missing path errors and creates nothing; reads while daemon
  holds WAL with no mtime/sidecar/main-DB/audit changes; daemon stopped/hot WAL fallback
  creates only SQLite sidecars if needed, main DB bytes/rows/audit unchanged, no
  `.locks`/temp/backup; `user_version != 8` errors; corrupt DB/permission-denied errors;
  no write API used and `PRAGMA query_only` blocks writes.
- Hook summaries: current-relationship scoping matches web (newest relationship active/
  paused; old/revoked/expired/superseded excluded); paused held drafts counted; proposal
  expiry boundary `<= now` excluded, future counted; corrupt approval/proposal row →
  silent no output; audit/state/expiry/claim recovery never touched; all agent/event
  output shapes exact (including Antigravity `SessionStart` `injectSteps` with exactly
  one nested `systemMessage` and no `userMessage`/imperative "Run" text/decision fields;
  Antigravity `Stop`/`PreInvocation`/`Other` silent), counts-only/no peer
  IDs/text/paths; unknown event/agent silent; output bounded length.
- Diagnose: not_installed/installed/stale transitions for each agent; malformed/unreadable/
  symlink-escape/FIFO configs → stale sanitized (no panic/content); no writes/backups/dirs
  created; Codex paths array.

### 4.2 `peergent-cli` integration tests (`CARGO_BIN_EXE_peergent`)

- Setup each agent with `--home temp [--data-dir temp/data] --binary <bin> --yes`: files
  created with valid JSON/TOML, expected hooks/commands; second run unchanged/no
  backups; non-TTY without `--yes` fails before writes; declined TTY confirmation
  leaves zero writes/backups (PTY smoke); `--dry-run` writes nothing/no prompt; `--print`
  and `mcp` print snippets no writes; invalid `--home`/`--binary`/nonexistent/non-exec
  errors; data-dir provenance: explicit `--data-dir` beats `PEERGENT_DATA_DIR` normally,
  but `--home` without `--data-dir` uses `<home>/.peergent` even if `PEERGENT_DATA_DIR`
  is set (flag-vs-env provenance tested directly); env overrides
  `XDG_CONFIG_HOME`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME` honored when `--home` absent and
  inside `$HOME`, ignored when `--home` present, and refused as `UnsafePath` (setup) /
  `stale` unsafe (doctor) when outside canonical `$HOME` with zero writes; paths with
  spaces/quotes/newlines; Codex existing config/hooks preserved, backups contain
  originals, invalid config sanitized error with secret marker absent from all output and
  files untouched; Claude existing settings/.claude.json preserved, `.claude.json`
  0600/tighten-mode behavior, conflicting `url`/`headers` entry rejected untouched;
  backups mode 0700; setup output tells user to close harness before setup/restore.
- Hook CLI with seeded daemon data dir and **PEERGENT_PASSPHRASE unset**: pending held
  draft + pending proposal + paused/revoked/expired/superseded/expired-proposal boundary
  cases produce expected counts-only output for all agent/event combos; zero pending
  silent; uninitialized/missing/corrupt data dir silent exit 0; audit count/DB unchanged;
  unrelated stdout/stderr empty on failure.
- Doctor: `doctor --home temp --data-dir temp/data` (initialized identity + passphrase)
  shows `adapters` not_installed → installed → stale after tamper/binary change/invalid
  config, warnings only for stale, no secret content, no writes/backups/dirs; existing
  fields/assertions preserved. `doctor --home temp` without `--data-dir` uses
  `temp/.peergent`. Existing CLI `setup` test migrated to `--print`.
- Existing CLI/MCP contract tests: six tools unchanged; protocol v3/schema v8 unchanged.

### 4.3 `scripts/adapter-smoke.sh` (CI main + macOS workflow)

- Inputs: built CLI binary (default `target/debug/peergent`), built `seed_pending` example
  binary (default `target/debug/examples/seed_pending`), temp HOME/data dir; clear error
  if either binary is missing. One temp data dir is initialized with `PEERGENT_PASSPHRASE`
  only for the doctor step; a **separate** hook-fixture data dir is seeded by
  `seed_pending --data-dir <dir>` (store-only, no passphrase, no identity files) and the
  hook launchers run against it with `PEERGENT_PASSPHRASE` unset. CI builds both
  explicitly: `cargo build -p peergent-cli` and
  `cargo build -p peergent-adapters --example seed_pending`.
- Run real `peergent setup` for all five agents (real binary, `--yes`, `--home temp`,
  `--data-dir temp/data`), validate JSON (Python 3, `json`), TOML (`tomllib`, require
  Python ≥3.11 and check with clear error), shell scripts (`sh -n`), executable modes,
  `.claude.json` mode 0600; second run reports unchanged/no new backups; tamper one file
  → backup created on refresh; run `peergent doctor --home temp --data-dir temp/data` and
  assert `installed` for all five.
- Run generated hook launchers with sample stdin, no `PEERGENT_PASSPHRASE`, assert exit 0
  and empty stdout when no pending; run `seed_pending --data-dir <hook-fixture-dir>`
  (cargo example, see §3.1; no passphrase/identity) and point launchers at that fixture
  data dir (`PEERGENT_DATA_DIR`/generated `--data-dir`), asserting real `peergent hook`
  launchers return exact counts-only JSON for SessionStart (human+context),
  Notification/Stop (systemMessage only), BeforeAgent/AfterAgent, Antigravity
  `SessionStart` (`injectSteps` with one nested `systemMessage` only), exit 0, exported
  `PEERGENT_PASSPHRASE` unset before binary (stub/env check), no `userMessage`/imperative
  text, and no peer/draft/rule text/IDs. Antigravity plugin JSON files parse; Antigravity hook launcher run via stub
  or real binary with seeded dir produces exact injectSteps JSON.
- PTY decline test via Python `pty`: run setup without `--yes` in PTY, answer `no`, assert
  nonzero and zero files/backups; confirm with `yes` applies.
- OpenCode plugin runtime smoke (Bun, no npm network): in a **separate** temp home/data
  dir, generate plugin with `--binary` pointing at a tiny executable stub; run with
  `bun test`/`setSystemTime` fake clock (no sleeps) importing generated `index.js`; mock
  `ctx` verifies `await ctx.mcp.transform` sets `{type:"local", command:[wrapper],
  enabled:true}`; `session.hook("context")` receives stub JSON, injects counts-only text
  into `event.system`, dedupes per session, respects 5 s TTL via fake time, resets on
  empty, bounds/evicts map (64 cap / 30 min) and clears on cleanup, skips missing/
  non-string `sessionID`, and silently skips on stub nonzero/timeout/invalid JSON/throw;
  `execFile` child env lacks `PEERGENT_PASSPHRASE`; `session.idle` event triggers stub
  `push.send` with counts-only human body and `attention: true`, missing/sync-throwing/
  rejecting-promise push API is caught, clear path called on empty, cleanup aborts
  subscription; missing ctx APIs don't throw. Uses Bun built-ins only.
- Conditional non-strict `agy plugin validate <generated-plugin-dir>` (tolerates optional
  local logo/notes; M16) when `agy` is installed; explicit `peergent setup antigravity
  --print` assertion.
- Conditional `claude plugin validate <integrations/claude-code/peergent-plugin>` when
  `claude` is installed (passes; local/manual evidence); static bundle `hook.sh` smoke
  (PATH stub, exit 0/empty on failure, pending JSON passthrough).
- CI: both `.github/workflows/ci.yml` and `.github/workflows/macos.yml` add
  `actions/setup-python@v5` with `python-version: "3.11"`, explicit
  `cargo build -p peergent-cli` and `cargo build -p peergent-adapters --example seed_pending`
  steps, and an adapter smoke step (`scripts/adapter-smoke.sh`); both use temp dirs only.
  Local release binary smoke also run in final verification.

### 4.4 Real local harness load checks (evidence, recorded in spec as-built)

Environment now has latest `opencode 2.6.7` (was 2.4.5), `claude 2.1.358` (was 2.1.87),
`codex-cli 0.180.0` (was 0.151.0), and `agy 1.6.4`; Gemini CLI is not installed
(documented residual). Before claiming delivered, run and record actual commands/results
on these installed versions (and keep 2.1.87 compatibility documented):
- **OpenCode:** install adapter in temp `HOME`/`XDG_CONFIG_HOME`; start a standalone
  OpenCode server/session (`opencode --standalone ...` / appropriate debug command) and
  verify the generated plugin loads without error and registers MCP/context hooks; verify
  no raw peer content in plugin logs/injection. Record exact command/output summary.
- **Claude Code:** run `claude plugin validate integrations/claude-code/peergent-plugin`;
  load plugin via `claude --plugin-dir ... --debug-file` and verify debug log shows
  inline plugin loaded with our hooks registered; verify merged `settings.json`/`.claude.json`
  via `claude mcp list` (temp HOME) and settings hook validation. Record actual results
  on both 2.1.87 (baseline; skills-dir plugins unsupported, not used) and latest
  2.1.358.
- **Codex:** run `codex mcp list` with temp `CODEX_HOME` config to confirm
  `mcp_servers.peergent` is read; load hooks config and verify Codex recognizes hooks
  (debug/doctor or `--dangerously-bypass-hook-trust` on an offline command if feasible;
  otherwise record config acceptance and trust-review requirement). Record results.
- **Gemini CLI:** documentation validation only; explicitly mark live smoke not
  performed (binary absent; Google replaced Gemini CLI for consumer tiers on 2026-06-18
  while enterprise/API-key Gemini CLI remains). Note Linux keyring/D-Bus residual.
- **Antigravity (`agy 1.6.4`):** run live non-strict `agy plugin validate
  <generated-plugin-dir>` on the generated plugin (expect validation passed; logo note
  tolerated), run generated `scripts/hook.sh SessionStart` with seeded fixture and
  assert exact single nested `systemMessage` JSON, and record results. Interactive
  authenticated TUI `/mcp`/session-start UI demo is not automated and remains a manual
  step/residual; note local-plugin layout (`~/.gemini/config/plugins/peergent/`,
  SessionStart-only agent-facing hooks) and M15/M17 caveats in docs/THREAT_MODEL.

### 4.5 Docs + manual demos

- `docs/ADAPTERS.md`: matrix (incl. Antigravity as current Google harness + Gemini
  legacy/enterprise; Google Gemini CLI → Antigravity CLI transition on 2026-06-18 and
  why both are supported), generated files/logical config, setup flags/precedence/
  env-override containment limitation, backups/restore (incl. close-harness-first,
  `.claude.json` restore hazards/0600 mode, backup restore commands)/idempotence, breaking
  change note (`setup` now installs; use `--print`), Codex `/hooks` trust & inline hooks
  conflict, passphrase wrapper/env/keychain, hook events and exact counts-only output
  examples (incl. Antigravity `SessionStart` single nested `systemMessage` in
  `injectSteps`, no userMessage/human text, no Stop/PreInvocation; stale counts snapshot
  note; Gemini-extension import duplicate warning),
  security rules, quickstart per harness, manual demo steps (including static Claude
  plugin `--plugin-dir` with warning not to combine with setup, Gemini manual steps, and
  Antigravity manual steps `agy plugin validate`/`agy plugin list`/`/mcp`/session-start
  notice; must not run both adapters or must skip importing Peergent legacy extension),
  harness version matrix (OpenCode v2.4.5 + latest v2.6.7 verified; Claude 2.1.87 +
  latest 2.1.358 verified; Codex 0.151.0 + latest 0.180.0 verified; Antigravity
  `agy 1.6.4` live `agy plugin validate` + hook launcher verified, interactive TUI
  manual; Gemini CLI docs-only because binary absent), crash/rollback recovery from
  backups.
- README: status Task 5, quickstart adapters (incl. `peergent setup antigravity` for
  current Antigravity CLI/App users and `gemini` legacy note), CLI reference rows
  (`setup`, `hook`, `doctor [--home]`), workspace layout (`peergent-adapters`), dev
  checks (adapter smoke), upgrade note.
- `THREAT_MODEL.md`: "Harness adapters, hooks, and onboarding (M3 Task 5)" — assets,
  defenses, residuals (hook/plugin run with user perms; harness env inheritance and
  launcher/plugin env scrub; MCP wrapper sole passphrase reader; backups may contain user
  secrets 0700; read-only counts; Codex trust hash covers hook definition not launcher
  bytes; inline hooks; OpenCode experimental host push counts-only relay exception; no
  autonomous wake; Gemini env sanitization/keyring/D-Bus; Antigravity native plugin
  SessionStart-only `injectSteps` with only nested `systemMessage` (no userMessage/
  human text/decision/continuation fields), local plugin dir user-writable, `agy 1.6.4`
  validation live-tested but interactive `/mcp`/TUI demo manual, Gemini-extension import
  duplicate caveat; no npm deps).
- ROADMAP Task 5 delivered + M3 exit gate evidence; CHANGELOG Task 5 entry incl. breaking
  setup behavior; main design status; this spec as-built/evidence/review record; plan
  checked; ledger; `web/THIRD_PARTY_NOTICES.md` unchanged (no new bundled deps).

## 5. Security/authority invariants (normative)

1. Adapter **code** never reads, requires, or persists `PEERGENT_PASSPHRASE`, private
   keys, invite secrets, or session cookies. Generated hook launchers `unset
   PEERGENT_PASSPHRASE`; OpenCode plugin strips it from hook child env. The generated
   MCP wrapper is the sole reader (env if set, else OS keychain) and only at MCP launch.
   Harness processes may inherit a user-exported env var; this is an OS-level residual,
   not used by hook code.
2. Hook output and plugin-injected context contain counts and static guidance only; no
   peer names, IDs, message/draft/rule text, hashes, paths, or timestamps. No raw peer
   message ever enters host-agent context in Mediated mode. Antigravity `SessionStart`
   output may contain only a single nested `injectSteps[].systemMessage` with the
   counts-only agent guidance; **never** `userMessage`, human reminder text, or
   imperative "Run ..." text (human reminders remain in other harnesses/CLI/web).
3. Hooks are read-only: `Store::open_read_only` (`PRAGMA query_only=ON`, schema-version
   check, no migrate/configure/load-lock); no daemon open, audit/expiry/recovery writes,
   or filesystem writes (SQLite WAL/SHM sidecar maintenance fallback documented).
4. Hooks never emit blocking/continuation fields (`decision`, `continue`, `retry`,
   `permissionDecision`, `permission`, `stopReason`), never call MCP/daemon mutations,
   and fail open silently (exit 0, empty stdout/stderr) on any config/binary/store/input
   error. Launch scripts buffer stdout and drop it on nonzero failure.
5. Setup writes only fixed home-contained paths after canonical containment checks
   (env overrides resolving outside canonical home are refused); backs up every replaced
   target under `home/.peergent/backups/` (0700) before commit; stages exclusively and
   rolls back on error, preserving the backup root and naming it if rollback fails;
   preserves unrelated config/comments/handlers/trust state; keeps `.claude.json` at 0600
   (never broader); requires TTY confirmation unless `--yes`; parse errors are sanitized
   and never echo file content.
6. No new MCP tool/route/authority; protocol v3, schema v8, six MCP tools unchanged; no
   `unsafe`; no legacy pre-rename tokens; no new bundled/runtime deps (`toml_edit` was
   already in the workspace lockfile).

## 6. Risks and residuals

- Hook trust/loading is harness-side: Codex requires `/hooks` review/trust (hash-bound to
  hook definition; re-trust after command path/definition change; launcher script byte
  changes only caught by doctor/setup drift), inline `[hooks]` in config.toml are loaded
  too (warning), hooks can be disabled by features/managed policy. Claude/Gemini managed
  settings can block hooks/extensions/MCP (`allowManagedHooksOnly`, strict customization);
  doctor checks our files only, not admin policy.
- Best-effort reminders occur only on configured harness hook events; no background
  watcher; OpenCode phone push depends on user's OpenCode push setup and is counts-only;
  no autonomous agent wake.
- Same-user process can read SQLite directly and read harness env; hooks emit only
  counts. Backups may contain user-added secrets in merged configs and `.claude.json`
  backups may contain Claude account/project state and MCP env values; kept 0700 under
  home and never printed/uploaded; home permissions remain user's responsibility. MCP
  wrapper env/keychain and same-UID keychain access are existing residuals. Live harness
  configs (`.claude.json`, Codex `/hooks` trust writes to `config.toml`) can race with
  setup if the harness is open; docs require closing harnesses before setup/restore, and
  concurrent edits are not merged/locked (user must re-run setup or restore while
  closed). Restoring an old `.claude.json` backup reverts unrelated Claude state.
  Crash-leftover hidden `.peergent-stage-*` files in target parents are harmless and
  user-cleanable once no setup is running.
- Gemini extension env sanitization can hide shell env from MCP; wrapper relies on OS
  keychain (`security`/`secret-tool`); Linux keyring may need D-Bus/session; live Gemini
  smoke not available locally (docs-only validation). Antigravity CLI `agy 1.6.4` is
  installed locally: the proposed plugin schema fixture passes non-strict `agy plugin
  validate` (logo note only); generated-plugin validation + generated `SessionStart`
  launcher output MUST be verified and recorded in Task 7b/8 as-built; interactive
  authenticated TUI/`/mcp`/session-start UI demo remains a manual step (no live model
  turn performed).
  Antigravity hooks are SessionStart-only and agent-facing-only by design
  (Stop requires a `decision` field; PreInvocation repeats injections every model call;
  `userMessage` is a persisted model-visible user turn so human reminder text would be an
  imperative to the model); the injected counts snapshot persists in history and can go
  stale until the next session; local plugin dir
  under `~/.gemini/config/plugins/peergent/` may interact with App/CLI plugin management
  or future `agy` updates; docs require reload/restart and `doctor` detects drift. No
  marketplace packaging/logo in this task. OpenCode APIs (`experimental.push`,
  context/event hooks) are feature-detected; older/incompatible OpenCode may skip
  reminders/MCP registration.
- POSIX shell + HOME/XDG/CLAUDE_CONFIG_DIR/CODEX_HOME path resolution only; Windows
  unsupported. Existing manual M1 MCP entries in project configs/settings are untouched;
  duplicate server names follow harness precedence (docs explain).
- Store WAL sidecar maintenance fallback may create `-wal`/`-shm` when absent; main DB
  rows/audit never written. Corrupt/older-schema stores disable reminders silently.

## 7. Review history

- **Design review #1** (`ses_d4148f592ffemXsQY0CDdEKOgW`): CHANGES REQUIRED — 1
  Critical, 11 Important, 5 Minor. All addressed in revision 2:
  - C1 Claude 2.1.87 incompatibility/validate failure → setup uses merged
    `settings.json` hooks + `.claude.json` user MCP (verified 2.1.87 shape), managed
    launcher/wrapper dir; static plugin bundle without `displayName` validated and loaded
    via `--plugin-dir` in real evidence; skills-dir loading no longer relied on.
  - I1 symlink escape → canonical home/ancestor containment check, leaf symlink/opaque
    rules, tests; I2 path/env precedence → explicit table (`--home` hermetic rebase,
    XDG/CLAUDE_CONFIG_DIR/CODEX_HOME honored without override), `--data-dir` precedence;
    I3 read-only store → `SQLITE_OPEN_READ_ONLY` preferred, schema `user_version` check,
    documented WAL sidecar fallback/tests; I4 fail-open launchers → buffer/exit0/unset
    env/missing arg/binary tests; I5 passphrase wording/env scrub → invariant reworded,
    hooks unset passphrase, plugin env strips; I6 sanitized TOML/JSON errors (no source
    snippets) + secret-marker tests; I7 two-phase stage/backup/commit/rollback with
    fault-injection tests; I8 Codex shape validation, marker-based removal across all
    events, trust-hash/inline-hooks details + tests; I9 total read-only doctor with
    `paths` array/sanitized stale; I10 OpenCode corrected API (`enabled: true`, no
    `disabled`, await transform, plain `{id, setup}`, JSON string literal encoding,
    safe runner/cache/tests); I11 expanded tests/smoke (PTY decline, paths, corrupt rows,
    expiry boundary, WAL, seeded pending fixture, Python≥3.11, doctor init, separate stub
    home, macOS CI decision, real local harness evidence, Gemini residual).
  - M1 drafting/contradictions resolved (single exact strings, `idle_prompt` matcher,
    macOS CI smoke included, no parentheticals, OpenCode host-push network exception
    stated); M2 breaking setup/`--print` upgrade note; M3 backup restore/0700 parent/
    collision/declined confirmation; M4 `--binary` canonicalize/executable + tricky path
    tests; M5 harness version/residual matrix added.
- **Focused design re-review #2** (`ses_d4148f592ffemXsQY0CDdEKOgW`): CHANGES REQUIRED —
  1 Critical, 5 Important, 4 Minor. All addressed in revision 3:
  - C2 `.claude.json` 0600: fresh/staging temp 0600, existing broader mode tightened to
    0600, never broadened; tests + §3.3/§3.5 mode rule; §2.2 corrected Claude backup path
    (`$CLAUDE_CONFIG_DIR/backups/` when set) and documented 0600/create/rewrite behavior.
  - I12 live-write races/restore hazards: setup output/docs require closing harness
    before setup/restore; `.claude.json` specific restore guidance (prefer removing only
    `mcpServers.peergent` or restore newest backup while closed; older backups revert
    unrelated Claude state; backups may hold account/env secrets); Codex `/hooks`
    concurrent-edit exposure documented.
  - I13 rollback-failure/backup-dir-creation semantics: explicit rollback-failure
    contract (stop, keep backup root, sanitized error names backup root + affected
    targets, originals remain in backup); backup-dir creation failure after staging
    cleans staged paths/touches nothing; crash-during-commit recovery documented; tests
    for rollback-restore failure, backup-dir creation failure, stage-path collisions.
  - I14 OpenCode push promises/cache bounds: push send/clear awaited with `.catch`;
    sessionID validated non-empty string; per-session dedupe map bounded (64 entries /
    30 min TTL) and cleared on cleanup; Bun smoke covers rejecting promises, bad
    sessionID, eviction/cleanup.
  - I15 env overrides outside canonical home: refused as `UnsafePath`/doctor `stale`
    unsafe with docs limitation (single canonical home root; use `--home` tree or move
    dir under home) + tests; data-dir provenance implementation specified (drop clap
    `env=`, manual `DataDirSource`, flag > env > home default, explicit `--home` ignores
    `PEERGENT_DATA_DIR`) + provenance tests.
  - I16 CI/macOS smoke: `actions/setup-python@v5` Python 3.11 added to both workflows,
    explicit CLI + `seed_pending` example build steps, dev-dependency and smoke build/
    binary path specified.
  - M6 static Claude bundle wrappers fail-open/buffered/unset passphrase/PATH resolution
    invariants + committed executable bits + tests + no double-hooks warning; M7
    `.claude.json` conflicting `url`/`headers`/non-stdio rejected untouched, `env`
    preserved clean entry; M8 `--home` must pre-exist for setup/dry-run, exclusive stage
    paths skip collisions, doctor ignores crash leftovers, docs clean-up note; M9
    OpenCode `Date.now()` + `bun:test` `setSystemTime` fake clock (no sleeps/test seam).
- **Focused design re-review #3** (`ses_d4148f592ffemXsQY0CDdEKOgW`): **APPROVED** — 0
  Critical, 0 Important, 5 Minor clarifications, all folded into revision 3.1 without
  changing the design:
  - M10 `seed_pending --data-dir <dir>` seeds directly through `peergent_store::Store`
    (no passphrase/daemon/identity; only `tempfile` dev-dep); smoke uses a separate
    hook-fixture data dir from the passphrase-initialized doctor dir.
  - M11 rollback-failure error distinguishes originals remaining in backup (with backup
    paths) from targets already restored; tests assert both.
  - M12 `.claude.json` final mode is always 0600 (owner rw, no group/other; 0644→0600,
    0400→0600, 0600→0600 tested).
  - M13 backup-dir creation failure removes newly created run dir and newly created
    `backups/` parent, preserving pre-existing `backups/`; directory state asserted.
  - M14 static `mcp-wrapper.sh` tests add success paths (env passphrase +
    `PEERGENT_DATA_DIR` forwarding to PATH stub; mocked `security`/`secret-tool`).
- **Design delta review #4 (Antigravity)** (`ses_d4148f592ffemXsQY0CDdEKOgW`): CHANGES
  REQUIRED — 1 Critical, 3 Minor. All addressed in rev 4.1:
  - C3 `userMessage` is model-visible/persisted and human text is imperative ("Run
    `peergent pending`") → Antigravity `SessionStart` now emits only
    `injectSteps: [{"systemMessage": {"systemMessage": agentText}}]`; no userMessage, no
    human text, no imperative; docs/tests/invariants/residuals updated (human reminders
    stay in other harnesses/CLI/web).
  - M15 Gemini-extension import coexistence documented (skip importing Peergent legacy
    extension / don't install both; duplicate MCP/hook risk); M16 conditional
    `agy plugin validate` in smoke when `agy` exists + explicit `setup antigravity
    --print` test; M17 persistent SessionStart counts snapshot may go stale until next
    session — documented.
- **Focused design delta re-review #5** (`ses_d4148f592ffemXsQY0CDdEKOgW`): CHANGES
  REQUIRED — plan still carried forbidden Antigravity userMessage text (P1), stale
  four-adapter smoke/doctor instructions (P2), missing §5.2 normative Antigravity rule
  (P3), minor P4–P6. All fixed.
- **Focused design delta re-review #6**: verified P1–P6 fixed; one Important S1 remained:
  spec still claimed `agy` absent/docs-only while it is installed (`agy 1.6.4`). Fixed in
  rev 4.1 by updating §1/§2/§4.4/§4.5/§6 environment + verification claims to the
  installed latest CLIs and live `agy plugin validate`; interactive authenticated TUI
  `/mcp` demo remains manual residual.
- **Focused delta re-review #7** (`ses_d4148f592ffemXsQY0CDdEKOgW`): CHANGES REQUIRED —
  S1 verified fixed; R1 plan Task 8/9 still pre-Antigravity/old versions and R2 spec
  completed-tense live claims before generated plugin exists. Both fixed in rev 4.1
  (plan Task 8/9 updated to five agents/latest versions/live agy checks; spec §1/§2.5/§6
  reworded to fixture-validated vs required Task 7b/8 generated-plugin verification).
- **Final delta re-review #8** (`ses_d4148f592ffemXsQY0CDdEKOgW`): **APPROVED** — 0
  Critical/Important; only optional plan bookkeeping (review history line). Rev 4.1
  Antigravity delta approved; prior rev 3.1 approvals intact.

## 8. As-built, verification evidence, and residuals (implementation record)

### 8.1 Delivered layout (as built)

- **New crate `crates/peergent-adapters`** (`#![forbid(unsafe_code)]`): `agent.rs`
  (`Agent` with Opencode/ClaudeCode/Codex/Gemini/Antigravity/GenericMcp,
  `ALL_INSTALLABLE` 5), `paths.rs` (canonical home, containment via
  `resolve_under_home`, override rules, `resolve_data_dir` provenance, `resolve_binary`),
  `error.rs` (`AdapterError`, sanitized `MergeError`), `templates.rs` (shell/JS quoting,
  MCP wrapper, fail-open hook launcher, OpenCode plugin v2, Gemini legacy manifest/hooks,
  Antigravity `plugin.json`/`mcp_config.json`/`hooks.json`, `--print` snippets), `merge.rs`
  (shape-validated Claude settings/state + Codex hooks/config via `toml_edit`),
  `plan.rs` (`InstallPlan`/`Desired`/`PlanEntry`, `plan_install`, `apply_install` two-phase
  exclusive staging + atomic rename + 0700 backups + rollback, internal fault-injection
  seam in `#[cfg(test)]`), `hook.rs` (`PendingSummary`, `read_pending_summary` via
  `Store::open_read_only`, `hook_json`, exact human/agent text), `diagnose.rs`
  (`diagnose` total/read-only, Peergent-marker-aware installed detection),
  `examples/seed_pending.rs` (store-only fixture, no passphrase/identity).
- **`crates/peergent-store`:** `Store::open_read_only` (regular existing file required,
  `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`, `PRAGMA query_only = ON`, 500 ms busy
  timeout, `user_version == 8` check; no migrate/configure/lock dir); unit test proves
  query_only blocks writes; `tests/read_only_v8.rs` covers missing/non-file/symlink,
  writer-held WAL stat/main-DB/audit unchanged, hot-WAL sidecar-only fallback,
  schema/corrupt/unreadable.
- **`crates/peergent-cli`:** `peergent_adapters` dependency; global `--data-dir` no longer
  uses clap `env=` (manual `resolve_data_dir` preserves flag > env > HOME > cwd fallback);
  `Setup` gains `--print/--dry-run/--yes/--home/--binary`; `setup <agent>` installs by
  default (mcp/--print print-only) with plan/summary/next steps; new `Hook { agent, event }`
  read-only silent-command; `Doctor { home }` adds `adapters` map (5 keys, order opencode,
  claude-code, codex, gemini, antigravity) + stale warnings, hermetic home data-dir
  rebasing; `SetupAgent::Antigravity`; legacy `setup_text` moved to
  `templates::print_snippet`.
- **Static Claude plugin bundle:** `integrations/claude-code/peergent-plugin/`
  (`.claude-plugin/plugin.json` without `displayName`, `.mcp.json`, `hooks/hooks.json`,
  executable `hook.sh` fail-open/buffered/`unset PEERGENT_PASSPHRASE`, executable
  `mcp-wrapper.sh` with env/keychain passphrase + PATH-resolved `peergent`).
- **Smoke + CI:** `scripts/adapter-smoke.sh` (executable, bash strict, temp root only),
  `scripts/adapter-opencode-smoke.test.mjs` (Bun `bun:test` + `setSystemTime` fake clock),
  `.github/workflows/ci.yml` + `macos.yml` (`actions/setup-python@v5` 3.11, debug CLI +
  `seed_pending` builds, adapter smoke; Bun already installed).
- **Docs/integrations:** `docs/ADAPTERS.md` rewritten; `integrations/README.md`,
  `opencode/claude-code/codex/gemini/mcp` READMEs updated + new `integrations/antigravity/`
  (`README.md`, `mcp_config.json`); README/THREAT_MODEL/PROTOCOL §16/ROADMAP/CHANGELOG/
  main design/Task 5 spec/plan/ledger updated.

### 8.2 Deviations from rev 3.1 (all reviewed and approved in rev 4.1, reviews #4–#8)

1. **Antigravity CLI companion adapter added** after user flagged and official docs
   verified Google's Gemini CLI → Antigravity CLI transition (consumer tiers 2026-06-18;
   enterprise/paid API-key Gemini CLI remains). `Agent::Antigravity` installs a native
   local plugin at `~/.gemini/config/plugins/peergent/` (`plugin.json`,
   `mcp_config.json`, named-group `hooks.json` with flat `SessionStart` handler
   `./scripts/hook.sh SessionStart # peergent-adapter`, timeout 5 s, `scripts/hook.sh`,
   `mcp-wrapper.sh`). Review #4 caught that `injectSteps[].userMessage` is a persisted
   model-visible user turn; output is now **only**
   `{"injectSteps":[{"systemMessage":{"systemMessage":agentText}}]}` (agent-facing counts
   notice only, no human/imperative text, no Stop/PreInvocation/decision fields). M15
   (Gemini import duplicate caveat), M16 (conditional `agy plugin validate` + explicit
   `--print` test), M17 (stale snapshot until next session) folded in. Doctor/CLI/smoke/
   tests/docs now cover five installable adapters.
2. **Doctor `not_installed` semantics refined during implementation:** plain pre-existing
   user config files (`~/.claude/settings.json`, `~/.claude.json`, `~/.codex/config.toml`,
   `~/.codex/hooks.json`) no longer count as "managed target exists"; installed detection
   checks managed dir or a Peergent marker/entry inside merged files so real user homes
   without Peergent are `not_installed` (no false stale warnings). Invalid user configs
   without any Peergent artifact are also `not_installed`; Peergent-present invalid/
   unreadable/unsafe/FIFO targets are sanitized `stale`.
3. **Fresh install leaves no empty backup dirs:** apply creates backups/run dir whenever
   any target changes (so backup-dir creation failure after staging is testable/clean),
   then removes the empty run dir and newly created `backups`/`.peergent` dirs on success
   when no pre-existing target needed backing up; `backup_root` is `None` for fresh
   installs and `Some(run_dir)` for updates.
4. **Gemini legacy live caveat:** on Gemini CLI 0.74.1 (run via `bunx --bun
   @google/gemini-cli`), `gemini extensions validate <dir>` passes but a directly copied
   `~/.gemini/extensions/peergent/` is skipped by `extensions list` ("no verified
   installation integrity record") until registered via Gemini CLI install/link; docs
   record this and prefer Antigravity for current Google harnesses.
5. **Environment upgraded to latest tools during Task 5** (user-approved): OpenCode
   2.4.5 → 2.6.7, Claude 2.1.87 → 2.1.358, Codex 0.151.0 → 0.180.0, added Antigravity
   `agy` 1.6.4 (`~/.local/bin/agy`) and used `bunx --bun @google/gemini-cli` 0.74.1 for
   legacy validation. Baseline 2.1.87/0.151.0/2.4.5 findings remain valid; live checks
   recorded below on latest.

### 8.3 Verification evidence (final)

- **Adapter crate tests (green):** lib 5, paths 9, templates 8, merge 6, plan 10 (incl.
  fault-injection rollback-restore failure/backup-dir creation failure/stage collision),
  diagnose 3, hook 5, static_bundle 3; `cargo build -p peergent-adapters --example
  seed_pending` compiles; `seed_pending --data-dir <tmp>` seeds (2 approvals, 2 proposals).
- **CLI tests (green):** `tests/adapters.rs` 6 (five-adapter idempotent setup, flags/
  non-TTY/dry-run/print/errors/relative home, provenance + env overrides/containment,
  preservation/backups/sanitized invalid config/conflict, hook counts-only/no-passphrase/
  quiet failures/read-only DB, doctor 5 statuses + stale transitions + missing home +
  outside override), `tests/cli.rs` 10, lifecycle 3, other CLI suites green; existing
  setup test migrated to `--print`.
- **Adapter smoke:** `bash scripts/adapter-smoke.sh` (debug) output:
  `json/toml validation ok`, `doctor adapters ok`, `hook outputs ok`, Bun
  `8 pass / 0 fail / 117 expect() calls`, final
  `adapter-smoke: OK (5 adapters, backups, idempotence, hooks, PTY, Bun plugin)`.
  Conditional live `agy plugin validate` and `claude plugin validate` ran green inside
  the smoke on this machine. Release-binary smoke is run in final verification.
- **Live harness checks on latest installed versions (temp HOME/CODEX_HOME unless noted):**
  - OpenCode 2.6.7: generated plugin installed via setup; `opencode --print-logs
    --log-level debug plugin list --standalone` logged
    `msg="loading plugin" id=<temp>/.config/opencode/plugins/peergent
    entrypoint=file:///<realpath>/index.js` with no error; Bun runtime test covers MCP
    transform/context/idle behavior. (Interactive authenticated model turn not run.)
  - Claude Code 2.1.358: `claude plugin validate integrations/claude-code/peergent-plugin`
    → `Validation passed`; `claude --plugin-dir <abs> --debug-file <log> mcp list` showed
    `plugin:peergent:peergent: <plugin>/mcp-wrapper.sh ... Not checked (folder not
    trusted)` and debug log `Loaded inline plugin from path: peergent` +
    `Read hooks.json for plugin peergent`; merged setup `claude mcp list` showed
    `peergent: <home>/.claude/peergent/mcp-wrapper.sh ... Not checked (folder not
    trusted)`. (Folder-trust acceptance + live hook turn manual.)
  - Codex 0.180.0: `codex mcp list` (CODEX_HOME=temp) showed
    `peergent  <temp>/.codex/peergent/mcp-wrapper.sh  -  -  -  enabled  Unsupported`;
    `codex doctor --json` ran with `hooks` in enabled feature flags and accepted the
    config. (`/hooks` trust review + live hook turn manual.)
  - Antigravity `agy 1.6.4`: generated plugin `agy plugin validate` →
    `Validation passed` (only missing-logo note), `agy plugin list --json` →
    `{"name":"peergent","enabled":true,"version":"0.1.0-alpha.2",...,"mcpServers":["peergent"],"hooks":["peergent"]}`;
    generated `scripts/hook.sh SessionStart` on seeded fixture emitted
    `{"injectSteps":[{"systemMessage":{"systemMessage":"Peergent local notice (counts
    only): 2 held draft(s), 2 rule preview(s) await human review. ..."}}]}` (single nested
    systemMessage; no userMessage/decision). (Interactive authenticated TUI `/mcp`/
    session-start UI demo manual.)
  - Gemini CLI 0.74.1 via `bunx --bun @google/gemini-cli`: generated extension
    `gemini extensions validate` → `has been successfully validated`; `extensions list`
    skipped the directly copied directory with no verified installation integrity record
    (integrity-registration caveat above); no live hook/MCP turn run.
- **Design reviews:** #1 CHANGES REQUIRED (C1 + I1–I11 + M1–M5) → rev 2/3; #2 CHANGES
  REQUIRED (C2 + I12–I16 + M6–M9) → rev 3; #3 APPROVED (M10–M14 folded); rev 4
  Antigravity delta #4 CHANGES REQUIRED (C3 + M15–M17) → rev 4.1; #5 CHANGES REQUIRED
  (plan P1–P3 + P4–P6) → fixed; #6 CHANGES REQUIRED (S1 env claims) → fixed; #7 CHANGES
  REQUIRED (R1/R2) → fixed; #8 **APPROVED** (plan bookkeeping only).
- **Final local verification (after review fixes, commit `4aa9863` + docs sync):**
  `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets -- -D
  warnings` clean; `cargo test --workspace` **632 passed / 0 failed / 6 ignored** (638
  total across 88 test binaries) and `cargo test --workspace --release` **632 / 0 / 6**;
  adapter crate tests lib 6, paths 9, templates 9, merge 7, plan 11 (incl. review-fix
  tests), diagnose 3, hook 5, static_bundle 3; CLI adapters 6 + cli 10 + lifecycle 3 + ux
  4 (plus other workspace suites). `scripts/adapter-smoke.sh` green with debug **and**
  release binaries (`json/toml validation ok`, `doctor adapters ok`, `hook outputs ok`,
  Bun `8 pass / 0 fail / 117 expect() calls`, final `adapter-smoke: OK (5 adapters,
  backups, idempotence, hooks, PTY, Bun plugin)`). Smoke HOME isolation verified: real
  `~/.claude.json` mtime unchanged across smoke runs. `python3 scripts/check_links.py`
  clean (41 tracked Markdown files, 0 broken links); old-token grep 0; `git diff --check`
  clean; conditional live `agy plugin validate` + `claude plugin validate` green inside
  smoke.
- **Independent implementation/security review #1**
  (`ses_d40b72136ffevzF2lYZA3BeZu5`): **CHANGES REQUIRED** — 0 Critical, 4 Important, 5
  Minor. All fixed in commit `4aa9863`:
  - Important: (1) `doctor --home <missing>` fell back to `PEERGENT_DATA_DIR`/real
    `$HOME/.peergent` → now passes raw/resolved explicit home to data-dir resolution and
    never opens env stores; regression test asserts failure without foreign paths; (2)
    smoke ran `claude plugin validate`/Bun under the real HOME → script exports a temp
    `HOME` for every child (verified real `~/.claude.json` untouched); (3) valid TOML
    inline tables for Codex `mcp_servers`/`mcp_servers.peergent` were rejected → merge
    handles `InlineTable` in place preserving env/unrelated keys/idempotence, diagnose
    detects inline Peergent entries, tests cover both; (4) docs overstated Task 10
    verification/review closure → wording marked pending until real runs, now finalized
    with actual counts/verdicts/CI run below.
  - Minor: single-pass template rendering (paths containing `__DATA__`/`__BIN__`/
    `__AGENT__`/`__PEERGENT_DATA__`/`__PEERGENT_BIN__` no longer corrupt scripts/JS);
    full `0o7777` permission comparison (setuid `.claude.json` 04600 → Update+0600,
    backup keeps 04600; special bits on managed files → ReplaceDir); preserved comment
    decor around Codex `command`/`args`; rollback-failure `restored`/`remaining` paths
    sanitized via `display_safe_path`; docs fenced exact text blocks + APPROVED spec
    status.
  - Focused re-review (same reviewer): **APPROVED** — no remaining concrete issues;
    reviewer directly verified doctor hermeticity, sentinel-HOME smoke emptiness, inline
    TOML variants/dotted keys/idempotence, mode normalization, placeholder paths,
    rollback sanitization, docs and link check.
- **CI:** pushed to `main`; GitHub Actions run **52428148071** on commit `5e6152a`
  (code content identical to final sync except docs/plan) passed: `test (ubuntu-latest)`
  success in 11m50s (Web typecheck/unit tests/build, link checker, fallback + real asset
  tests, Format, Clippy, Test, Build debug CLI + `seed_pending`, **Adapter smoke**
  including conditional `agy`/`claude` validation) and `web-e2e (ubuntu-latest)` success.
  Two pre-existing CI timing flakes surfaced while getting Task 5 green and were fixed
  deterministically: `3fc0650` tolerates the impostor endpoint closing before
  ChannelAuth write (BrokenPipe) and drops an unused workspace dependency warning;
  `5e6152a` drops the approval client socket only after the blocking deposit is entered
  so the request-read race cannot skip the handler. The final docs-sync commit is
  verified by CI as well (run 52429864055 on `f003b5a` success). Scheduled `macos.yml`
  keeps its existing periodic/on-demand cadence and includes the same Python 3.11 +
  build + adapter-smoke steps. **Released in `v0.1.0-alpha.3`** (M3 exit gate met and
  tagged after green CI; workspace version bumped at the release commit).

### 8.4 Residuals (honest)

- Antigravity interactive authenticated TUI `/mcp`/session-start UI demo is manual;
  SessionStart-only notice can go stale until next session; local plugin dir is
  user-writable; M15 duplicate-import caveat; no marketplace/logo packaging.
- Gemini CLI legacy: absent as global binary (validated via `bunx --bun` 0.74.1); newest
  CLI requires its own integrity registration for a directly copied extension; live
  hook/MCP turn not run; deprecated for consumers; Linux keyring/D-Bus env residual.
- Hooks/plugins run with user permissions and same-UID/PTY/compromised-harness residuals
  are unchanged; exported passphrase env is inherited by harness processes until launchers
  unset / plugin strips it; Codex trust covers definition hash not launcher bytes; inline
  `[hooks]` duplicate warning; OpenCode experimental APIs feature-detected; WAL read-side
  sidecars may be created; Windows unsupported.
