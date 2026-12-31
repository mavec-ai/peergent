# Peergent Adapters (M3 Task 5 delivered)

The universal adapter is **MCP over stdio** (`peergent mcp`). Any agent that can launch an
MCP server can use Peergent's agent-safe tools. M3 Task 5 adds first-class local harness
adapters for **OpenCode**, **Claude Code**, **Codex CLI**, **Gemini CLI** (legacy/enterprise
extension), and **Antigravity CLI/App/IDE** (native plugin; Google replaced Gemini CLI for
consumer tiers with Antigravity CLI on 2026-06-18), plus read-only counts-only hooks,
best-effort reminders, and adapter-aware `peergent doctor`.

Protocol v3 is unchanged. Store schema is **v12** (`policy_epoch=5`,
`taint_aware_rule_of_two`; Phase 4 adds turn-correlation columns on connector and
quick-reply uses) and MCP exposes **exactly six** tools in M4 Phase 0/2/3/4 (on branch
`m4-security-hardening`, unreleased). Read-only hook open requires exact v12 +
`policy_epoch == 5` (no migration/pragma writes); hooks/adapters never read the connector
vault, worker run dir, passphrase file, or worker socket. Wrappers/hooks/plugins unset
`PEERGENT_CONNECTOR_PASSPHRASE_FILE`; `peergent_status` adds `connector_mode` and
`connector_grants_active` only (no connector tools or mutation paths; sticky taint and
Rule-of-Two holds are daemon policy, not adapter authority). Adapters add
**no** agent authority: approvals, rule confirmation, raw transcripts, revocation, and
setup remain human-only; every free-text draft from a harness goes through MCP and
always waits for human approval or is denied (no mode/rule/reviewer can authorize a
send). Shipped adapters in `v0.1.0-alpha.3` with the M3 exit gate met; Phase 0/2/3
changes are on branch.

## Quick decision guide

| You use | Run | What you get |
|---|---|---|
| OpenCode (v2) | `peergent setup opencode` | Plain ESM plugin v2 (MCP via `ctx.mcp.transform`, counts-only context notice, best-effort idle push via OpenCode's own push API) |
| Claude Code | `peergent setup claude-code` | Managed hook/wrapper dir + merged `~/.claude/settings.json` hooks + merged `~/.claude.json` user MCP entry (2.1.87-compatible; also verified on 2.1.358). Static plugin bundle also available for `claude --plugin-dir` |
| Codex CLI | `peergent setup codex` | Managed hook/wrapper under `~/.codex/peergent/` + merged `~/.codex/hooks.json` + merged `[mcp_servers.peergent]` in `~/.codex/config.toml` (review/trust hooks via `/hooks`) |
| Antigravity CLI/App/IDE | `peergent setup antigravity` | Native local plugin at `~/.gemini/config/plugins/peergent/` (plugin.json + mcp_config.json + hooks.json + scripts) — recommended for current Google harness users |
| Gemini CLI (legacy/enterprise/API key) | `peergent setup gemini` | Legacy extension at `~/.gemini/extensions/peergent/` (see caveat for newest Gemini CLI integrity registration) |
| Any MCP client | `peergent setup mcp` or `peergent setup <agent> --print` | Copy-ready MCP snippet only (no writes) |

**Breaking CLI change (M3 Task 5):** `peergent setup <agent>` now **installs** the adapter
by default (interactive TTY confirmation, or `--yes`). Scripts that only want the old
copy-ready MCP snippet must pass `--print` (or use `agent = mcp`). `--dry-run` prints the
plan without writing anything.

## Setup CLI

```text
peergent setup <opencode|claude-code|codex|gemini|antigravity|mcp>
  [--print] [--dry-run] [--yes] [--home <dir>] [--binary <path>]
```

- `--print` / `mcp`: print the copy-ready MCP snippet only; no writes, no TTY.
- `--dry-run`: print the plan (agent, home, data dir, binary, per-target
  `create|update|unchanged`, planned backup paths, warnings) + next steps; no writes, no
  TTY, never prompts.
- Default install: plan → TTY confirmation (`require_tty` + typed `yes`) unless `--yes` →
  apply → summary (`changed N, unchanged M`, backup root if any) + next steps. Non-TTY or
  declined confirmation exits non-zero **before** any staging/backup/write.
- `--home <dir>`: existing directory to install under (canonicalized; never created by
  setup). When `--home` is given, harness env overrides are ignored (hermetic).
- `--binary <path>`: Peergent executable embedded in generated wrappers; must be an
  existing executable file (canonicalized). Defaults to the current executable.
- Setup does **not** require `PEERGENT_PASSPHRASE`, does not open the daemon/keystore, and
  makes no network calls.

### Paths and data dir precedence

| Setting | Without `--home` (`$HOME` effective) | With `--home H` |
|---|---|---|
| OpenCode config base | `${XDG_CONFIG_HOME:-$HOME/.config}/opencode` | `H/.config/opencode` |
| Claude settings dir | `${CLAUDE_CONFIG_DIR:-$HOME/.claude}` | `H/.claude` |
| Claude state file | `${CLAUDE_CONFIG_DIR:-$HOME}/.claude.json` | `H/.claude.json` |
| Codex base | `${CODEX_HOME:-$HOME/.codex}` | `H/.codex` |
| Gemini extensions | `$HOME/.gemini/extensions` | `H/.gemini/extensions` |
| Antigravity config | `$HOME/.gemini/config` (personal config dir, no env override) | `H/.gemini/config` |
| Data dir embedded in wrappers | `--data-dir` flag > `PEERGENT_DATA_DIR` > `$HOME/.peergent` | `--data-dir` flag > `H/.peergent` (`PEERGENT_DATA_DIR` ignored) |

**Containment:** Peergent writes only under one canonical home root (plus `--data-dir`
which is embedded, never written by setup). Env overrides (`XDG_CONFIG_HOME`,
`CLAUDE_CONFIG_DIR`, `CODEX_HOME`) are honored only when their resolved existing ancestors
canonicalize **inside** canonical `$HOME`; an override outside `$HOME`, a relative override,
or a harness directory symlinked outside home is refused with `unsafe path` (setup) or
reported `stale`/`unsafe target path` (doctor) before any write. Symlinks that resolve
inside home are followed and canonicalized; a symlink at a target leaf is treated as an
opaque entry (moved to backup, never followed). Special files (FIFO/socket/device) at
targets are rejected with a sanitized error. Peergent does not install into a harness config
outside the chosen home root; use `--home` with a tree containing the standard layout or
move the config under `$HOME`.

### Managed layout

| Agent | Files | Hooks / wake |
|---|---|---|
| OpenCode | `<opencode-base>/plugins/peergent/index.js` (0644), `mcp-wrapper.sh` (0755) | Plugin v2: `ctx.mcp.transform` MCP registration; `ctx.session.hook("context")` counts-only notice (5 s cached, per-session dedupe, 64-entry/30-min bounds, clear on empty); `session.idle` → best-effort `ctx.experimental.push.send`/`clear` counts-only body |
| Claude Code | `<claude-settings-dir>/peergent/` (`hook.sh`, `mcp-wrapper.sh` 0755); merged `<settings-dir>/settings.json`; merged `<state-file>` (always 0600) | `SessionStart` + `UserPromptSubmit` (human `systemMessage` + agent `additionalContext`); `Notification` matcher `idle_prompt` (human `systemMessage` only) |
| Codex CLI | `<codex-base>/peergent/` (`hook`, `mcp-wrapper.sh` 0755); merged `hooks.json`; merged `config.toml` | `SessionStart` + `UserPromptSubmit` (human + agent context); `Stop` (human `systemMessage` only) |
| Gemini CLI (legacy) | `<home>/.gemini/extensions/peergent/` (`gemini-extension.json`, `hooks/hooks.json`, `hook.sh`, `mcp-wrapper.sh`) | `SessionStart`/`BeforeAgent` (human + agent context); `AfterAgent`/`Notification` (human only) |
| Antigravity CLI/App/IDE | `<home>/.gemini/config/plugins/peergent/` (`plugin.json`, `mcp_config.json`, `hooks.json`, `scripts/hook.sh` 0755, `mcp-wrapper.sh` 0755) | `SessionStart` only: agent-facing counts-only `injectSteps: [{"systemMessage":{"systemMessage": "<agent text>"}}]`; **no** `userMessage`, human reminder text, `Stop`, or `PreInvocation` |
| Generic MCP | none (print-only) | — |

Generated scripts contain **no secrets**: they embed the absolute Peergent binary path
and embedded `--data-dir` with POSIX single-quote escaping. `mcp-wrapper.sh` is the only
passphrase reader: it uses `PEERGENT_PASSPHRASE` from the MCP child environment if set,
otherwise the OS keychain (`security find-generic-password -s peergent -w` on macOS or
`secret-tool lookup service peergent` on Linux), then `exec`s `<binary> --data-dir <dir> mcp`.
Hook launchers `unset PEERGENT_PASSPHRASE`, suppress stderr, buffer stdout, and always
`exit 0` with empty output if the binary/event/store fails (fail-open, silent).

### Backups, restore, idempotence

- **Backups:** `<home>/.peergent/backups/<UTC-compact-ms>-<agent>[-N]/`, mode **0700**
  (both `backups/` and the timestamped run dir are ensured 0700 even if `~/.peergent`
  pre-existed); each replaced target is moved (renamed) to the same relative path inside
  the run dir, preserving bytes and original mode. Collisions append `-1`, `-2`, …. Fresh
  installs and no-op reruns leave **no** backup dirs.
- **Idempotence:** a second setup with the same inputs reports `changed 0, unchanged N`,
  writes nothing, and makes no backups; mtime/bytes are unchanged.
- **Atomic apply:** two-phase exclusive staging (`.peergent-stage-<pid>-<n>` hidden files
  in the target parent; existing stage collisions skipped), then commit with backup moves.
  Any commit error rolls back already-committed targets and removes staged/new backup
  dirs. If rollback itself fails, the backup root is kept intact and the error names the
  backup root and distinguishes targets whose originals remain in backup (with paths) from
  targets already restored. Crash-leftover `.peergent-stage-*` files are harmless and
  removable when no setup is running; `doctor` ignores them.
- **Restore:** close the harness first (Claude Code rewrites `.claude.json` session state;
  Codex `/hooks` trust writes `config.toml`). Copy files back from the backup run dir:

  ```bash
  cp -R ~/.peergent/backups/<stamp>-codex/.codex/. ~/.codex/          # Codex example
  cp -R ~/.peergent/backups/<stamp>-claude-code/.claude/. ~/.claude/   # Claude managed dir + settings.json
  # .claude.json: prefer removing only mcpServers.peergent, or restore only while
  # Claude is closed and the backup is the newest available; an older backup reverts
  # unrelated Claude project/account state.
  ```

  Backups may contain user-added secrets/account metadata and are 0700-protected; never
  share them. If a live Claude Code overwrote the merged entry, re-run setup with Claude
  closed.
- **Merged-file safety:** JSON merges validate shapes before writing; invalid/wrong-shape
  files produce sanitized `invalid JSON/TOML in <path>` errors (line/column if available,
  **never** file content/snippets) and leave every target untouched. Peergent handlers are
  identified by the exact marker `# peergent-adapter` and replaced deterministically across
  all events; user handlers/groups/settings are preserved. Codex `config.toml` uses
  `toml_edit` to preserve comments, unrelated keys, `hooks.state.*` trust state, and user
  env. Claude `.claude.json` final mode is always **0600** (0644/0400/0600 → 0600, never
  broadened); existing `mcpServers.peergent` is replaced with a clean stdio entry
  preserving only a valid `env`; conflicting `url`/`headers`/non-stdio `type` rejects with
  the file untouched.

## Per-harness notes and manual demos

### OpenCode (plugin v2; tested 2.4.5 and 2.6.7)

- Generated `index.js` is plain ESM (Node/Bun built-ins only, zero npm deps) discovered at
  `<config>/plugins/peergent/index.js`. `await ctx.mcp.transform(editor => editor.set(
  "peergent", { type: "local", command: [<wrapper>], enabled: true }))`.
- Context hook calls `peergent hook --agent opencode --event Context` with a child env
  copy **without** `PEERGENT_PASSPHRASE` (2 s timeout, 64 KiB output cap), caches 5 s via
  `Date.now()`, injects `additionalContext` (1..=2000 chars) into `event.system` only when
  changed for that session, skips missing/non-string session IDs, bounds the session map
  (64 entries, 30 min TTL), clears on empty, and returns a cleanup that aborts the idle
  subscription and clears maps/cache. All failures (missing APIs, nonzero/timeout/invalid
  JSON, push sync throw or rejected promise) are caught silently.
- Idle push calls `ctx.experimental.push.send({ id: "peergent-pending-<session>",
  sessionID, body: <human counts text>, attention: true })` and `push.clear([id])` when
  empty; if no API/phone is configured this is a no-op. This is the only host-mediated
  push (OpenCode's own configured relay may transmit the counts-only body).
- Manual demo: `peergent setup opencode --yes`, restart OpenCode, start a session; the
  `peergent` MCP server appears via plugin transform and the agent gets only the five
  Phase 0 agent-safe tools. With pending work, the next model request receives the counts-only
  notice; an idle session may send the counts-only push body.
- Verified live on 2.6.7: plugin file is loaded by OpenCode's server
  (`msg="loading plugin" .../plugins/peergent entrypoint=file:///.../index.js`, no errors);
  runtime behavior is covered by the Bun fake-clock smoke test.

### Claude Code (tested 2.1.87 baseline and 2.1.358 latest)

- Setup merges `settings.json` hooks (`SessionStart`, `UserPromptSubmit`,
  `Notification` matcher `idle_prompt`) and `.claude.json` user MCP entry, plus managed
  `~/.claude/peergent/{hook.sh,mcp-wrapper.sh}`. Close Claude Code before setup/restore.
- Future/newer Claude Code releases may support skills-directory plugins; this adapter does
  not rely on that (2.1.87 did not load them).
- Static plugin bundle: `integrations/claude-code/peergent-plugin/` validates with
  `claude plugin validate` and loads with
  `claude --plugin-dir integrations/claude-code/peergent-plugin` (plugin MCP tools are
  named `mcp__plugin_peergent_peergent__<tool>`). It resolves `peergent` from `PATH` and
  reads `PEERGENT_DATA_DIR`/`$HOME/.peergent`. **Do not combine `--plugin-dir` with
  `peergent setup claude-code`** on the same machine — hooks/MCP would be registered twice.
- Manual demo: `peergent setup claude-code --yes`, restart Claude Code, `/mcp` shows
  `peergent`, `peergent doctor` reports `installed`; with pending work, SessionStart/
  UserPromptSubmit show the counts notice. Live checks on 2.1.358:
  `claude plugin validate` passed; `--plugin-dir ... --debug-file` logged
  `Loaded inline plugin from path: peergent` and read `hooks/hooks.json`; `claude mcp list`
  showed the merged `peergent` wrapper (health check `Not checked` inside untrusted test
  folders).

### Codex CLI (hooks GA; tested 0.151.0 and 0.180.0)

- Setup merges `hooks.json` (`SessionStart`, `UserPromptSubmit`, `Stop`) and
  `config.toml` `[mcp_servers.peergent]`; managed launcher `~/.codex/peergent/hook`.
- **Trust:** Codex requires `/hooks` review/trust for non-managed hooks before they run;
  trust is bound to the hook definition hash in `hooks.json`, not launcher script bytes.
  Re-running setup with the same home preserves the command strings/trust; changing
  home/launcher path requires re-trust. Script-byte tampering is caught by `doctor`/setup
  drift (backups kept). Hooks can be disabled by `[features] hooks = false` or managed
  policy. If `config.toml` also has inline `[hooks]`, Codex loads both; setup leaves user
  inline hooks untouched and prints a warning (review `/hooks`).
- Manual demo: `peergent setup codex --yes`, restart Codex, `codex mcp list` shows
  `peergent`, open `/hooks` and trust the Peergent entries, then start a session with
  pending work to see the notices. Live checks on 0.180.0: `codex mcp list` showed
  `peergent` enabled with the generated wrapper; `codex doctor --json` ran with the
  `hooks` feature enabled and the generated config accepted.

### Antigravity CLI/App/IDE (native local plugin; `agy 1.6.4` verified)

- Google's docs (2026-12-29) state Gemini CLI was replaced for consumer free/Pro/Ultra
  users by **Antigravity CLI (`agy`)** on 2026-06-18; enterprise and paid Gemini API-key
  users can still use Gemini CLI. Prefer `peergent setup antigravity` for Google harnesses.
- Setup writes a native local personal plugin at `~/.gemini/config/plugins/peergent/`:
  - `plugin.json`: `name: "peergent"`, `displayName: "Peergent"`, version, description,
    author, Apache-2.0 license, keywords; no remote `$schema`/logo.
  - `mcp_config.json`: `{"mcpServers":{"peergent":{"command":"<abs wrapper>","args":[]}}}`.
  - `hooks.json`: `{"peergent":{"enabled":true,"SessionStart":[{"type":"command",
    "command":"./scripts/hook.sh SessionStart # peergent-adapter","timeout":5}]}}`
    (native named-group format; flat `SessionStart` handler; timeout in **seconds**;
    relative script path from plugin root; only `SessionStart`).
  - `scripts/hook.sh` (fail-open launcher, `--agent antigravity`), `mcp-wrapper.sh`.
- **Output:** `peergent hook --agent antigravity --event SessionStart` prints
  `{"injectSteps":[{"systemMessage":{"systemMessage":"<counts-only agent guidance>"}}]}`.
  It never emits `userMessage` (a persisted model-visible user turn), human reminder
  text/imperative "Run `peergent pending`" text, `Stop` (`decision` field required by
  Antigravity), or `PreInvocation` (would repeat injections every model call). Antigravity
  therefore gets an **agent-facing counts-only notice only**; human reminders remain in
  other harnesses/CLI/web. The injected notice persists in conversation history and may
  go stale until the next session; it is refreshed at each new `SessionStart`.
- **Gemini import coexistence:** Antigravity's first-run onboarding / `agy plugin import
  gemini` can convert legacy Gemini extensions into native plugins. Do not install both
  `peergent setup gemini` and `peergent setup antigravity` on one machine, or decline
  importing the Peergent legacy extension, to avoid duplicate MCP/hook registrations.
- Manual demo: `peergent setup antigravity --yes`, reload plugins/restart Antigravity,
  `agy plugin list` shows `peergent` (1 MCP server + 1 hook), `/mcp` shows Peergent, and a
  new session with pending work shows the counts notice. Live verification on `agy 1.6.4`:
  generated plugin passes non-strict `agy plugin validate` (only a missing-logo note);
  `agy plugin list --json` lists `peergent` with 1 MCP server and 1 hook; generated
  `scripts/hook.sh SessionStart` produced the exact single nested `systemMessage` JSON on a
  seeded fixture. Interactive authenticated TUI `/mcp`/session-start rendering remains a
  manual step (no live model turn is performed in tests).

### Gemini CLI legacy extension

- `peergent setup gemini` writes `~/.gemini/extensions/peergent/` with
  `gemini-extension.json` (`${extensionPath}${/}mcp-wrapper.sh`, no `settings`/passphrase),
  `hooks/hooks.json` (`SessionStart`, `BeforeAgent`, `AfterAgent`, `Notification`; timeout
  **milliseconds** 5000; `${extensionPath}${/}hook.sh`), launcher and wrapper.
- **Newer Gemini CLI caveat (observed with 0.74.1):** `gemini extensions validate <dir>`
  passes, but a directly copied directory is skipped by `gemini extensions list` with
  "no verified installation integrity record" until registered via Gemini CLI's own
  `gemini extensions install`/`link` flow (which may require workspace trust/auth). Until
  then that CLI will not load the extension/hooks/MCP. Prefer **Antigravity** for current
  Google harnesses; enterprise/API-key Gemini CLI users should register the generated
  directory with their Gemini CLI's supported install/link flow.
- Manual demo: `peergent setup gemini --yes`; `gemini extensions validate
  ~/.gemini/extensions/peergent` passes; register/link the extension with the Gemini CLI
  version in use; `/mcp`/`extensions list` should show `peergent`; with pending work a
  session start/agent turn shows the counts notice. Live validation on 0.74.1 (via
  `bunx --bun @google/gemini-cli`): `extensions validate` succeeded; direct copy was
  skipped by `extensions list` per the integrity caveat above (no live hook/MCP turn run).

### Generic MCP / `--print`

`peergent setup mcp` and `peergent setup <agent> --print` print copy-ready config only.
Ready-to-copy legacy snippets live in `integrations/`; generated wrappers are preferred
because they keep the passphrase out of the harness environment.

## Hook command contract (`peergent hook`)

```text
peergent hook --agent <opencode|claude-code|codex|gemini|antigravity> --event <Event>
```

- Global `--data-dir` > `PEERGENT_DATA_DIR` > `$HOME/.peergent` selects the data dir.
- Reads **no stdin** (harness payloads ignored), never requires `PEERGENT_PASSPHRASE`,
  never opens the daemon/keystore, never uses the network, never creates `.locks`, temp
  files, or backups. It opens `<data_dir>/peergent.sqlite` via `Store::open_read_only`
  (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, exact schema `user_version == 12`
  + `policy_epoch == 5` check, no migration/pragma writes). Missing/corrupt/wrong-schema
  stores (including pre-v12) or corrupt rows → no output, exit 0. SQLite may create
  `-wal`/`-shm` read-side sidecars when a WAL database
  has no sidecars and no writer; the main DB/rows/audit are never written.
- Counts match the web Approval/Status scope: only the newest relationship per peer
  (`updated_at_ms DESC, rowid DESC`) in `Active` or `Paused` state; pending approvals on
  that relationship; pending rule proposals not expired (`expires_at_ms == now` counts as
  expired). Counts only — no names, IDs, draft/rule text, hashes, paths, or timestamps.
- Zero counts or unknown `(agent, event)` → no output, exit 0. Valid invocation always
  exits 0; no blocking/continuation fields are ever emitted (`decision`, `continue`,
  `retry`, `permissionDecision`, `permission`, `stopReason`, `terminationBehavior`).

Exact text (counts substituted):

```text
Human: Peergent: {N} held draft(s) and {M} rule preview(s) await human review. Run `peergent pending` or open `peergent web`.
Agent: Peergent local notice (counts only): {N} held draft(s), {M} rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`.
```

Output JSON (compact single line + newline):

| Agent | Event | JSON |
|---|---|---|
| `opencode` | `Context` | `{"systemMessage":human,"hookSpecificOutput":{"hookEventName":"Context","additionalContext":agent}}` |
| `opencode` | `Idle` | `{"systemMessage":human}` |
| `claude-code` | `SessionStart`, `UserPromptSubmit` | `{"systemMessage":human,"hookSpecificOutput":{"hookEventName":"<Event>","additionalContext":agent}}` |
| `claude-code` | `Notification` | `{"systemMessage":human}` |
| `codex` | `SessionStart`, `UserPromptSubmit` | same context shape as Claude |
| `codex` | `Stop` | `{"systemMessage":human}` |
| `gemini` | `SessionStart`, `BeforeAgent` | `{"systemMessage":human,"hookSpecificOutput":{"hookEventName":"<Event>","additionalContext":agent}}` |
| `gemini` | `AfterAgent`, `Notification` | `{"systemMessage":human}` |
| `antigravity` | `SessionStart` | `{"injectSteps":[{"systemMessage":{"systemMessage":agent}}]}` |

### Best-effort push/wake

Reminders are best-effort and only fire when a harness invokes an installed hook:
OpenCode context notices + optional OpenCode phone push on `session.idle`; Claude
SessionStart/UserPromptSubmit/`Notification(idle_prompt)`; Codex SessionStart/
UserPromptSubmit/Stop after `/hooks` trust; Gemini SessionStart/BeforeAgent/AfterAgent/
Notification; Antigravity SessionStart (agent-facing only). There is **no** background
watcher, no automatic agent turn/wake loop, no self-approval, and no Peergent network
request from adapters. Peer messages never enter host-agent context (outbound is
free-text human-approval-only (typed templates follow deterministic policy); MCP returns content-free pending metadata); reminders carry counts
and static guidance only.

## Doctor (`peergent doctor [--home <dir>]`)

Existing doctor JSON gains an `"acp_sandbox"` object (Phase 1.5: backend availability/
closed reason/detail/remediation, Linux bwrap probe + userns/AppArmor detection +
`apparmor_bwrap_profile` file state, serialized `containment` backend/enforced/closed
reason/effective limits/`runtime_max_secs`, configured providers/allowed hosts, OpenCode
credential store kind/providers/oauth/missing, Linux resolved `opencode` binary/version
when ACP configured; never secrets) and an `"adapters"` map
with keys `opencode`, `claude-code`, `codex`, `gemini`, `antigravity` (existing fields
unchanged):

```json
"adapters": {
  "opencode": {
    "status": "installed",
    "paths": [".config/opencode/plugins/peergent"],
    "detail": "installed"
  }
}
```

- `installed`: all managed targets match the desired output (current binary/data dir,
  bytes, modes; `.claude.json` exactly 0600).
- `not_installed`: no Peergent artifact exists (plain user config files that merely exist
  without Peergent marker/entry do **not** count as installed), detail `not installed`.
- `stale`: Peergent is installed/partially present but differs (tampered file, extra file
  in managed dir, binary/data-dir change, stale/missing merged entry) with sanitized
  detail (`configuration differs from current setup`, `invalid or unreadable configuration
  file`, `unsafe target path`) and no file contents. One warning per stale adapter:
  `adapter <agent> is installed but differs from the current setup; run \`peergent setup
  <agent>\` to refresh (backups are kept).`
- `diagnose` is total and read-only: never errors/crashes/writes/creates backups. Invalid
  JSON/TOML, wrong shapes, unreadable files, symlink escapes, env overrides outside home,
  and FIFO/device targets become sanitized `stale`. `--home` is hermetic (env overrides
  ignored; default data dir `<home>/.peergent` unless `--data-dir` is given); missing home
  → `"adapters": {}` and no adapter warnings. Doctor still requires the daemon passphrase.

## Security rules for every adapter

1. Raw peer messages and held-draft content never enter the host agent's context;
   adapters and hooks deliver only counts and static guidance (no peer names/IDs/draft/
   rule text/hashes/paths), and MCP pending/peer/status metadata is content-free. Human
   commands (`peergent pending`, `peergent web`) remain the place where full drafts/cards
   are shown. Free-text outbound is human-approval-only: rules, modes, and reviewer
   triage never authorize a send; human-authored typed templates auto-send only through
   deterministic template policy.
2. Adapter **code** never reads, requires, or persists `PEERGENT_PASSPHRASE`, raw private
   keys, invite secrets, or session cookies. Generated hook launchers `unset
   PEERGENT_PASSPHRASE`; the OpenCode plugin strips it from hook child env. The generated
   MCP wrapper is the sole reader (env if provided, else OS keychain) at MCP launch.
   Harness processes still inherit a user-exported env var by OS design; that is a
   same-UID residual (see `docs/THREAT_MODEL.md`).
3. Adapters cannot bypass the daemon's precheck/triage/human-approval pipeline: they
   only call the MCP/CLI surface, and MCP free text always waits for human approval or
   is denied. `peergent hook` is read-only counts and is not exposed over MCP;
   `peergent setup`/`doctor` are human CLI commands (no passphrase needed for setup;
   doctor still uses the normal daemon passphrase).
4. Adapter env vars are documented: `PEERGENT_DATA_DIR`, `PEERGENT_PASSPHRASE` (MCP
   child only), optional harness overrides `XDG_CONFIG_HOME`, `CLAUDE_CONFIG_DIR`,
   `CODEX_HOME` (honored only inside `$HOME` unless `--home` is used). Backups under
   `~/.peergent/backups/` are 0700 and may contain user config secrets/account state;
   protect your home directory.

## Version matrix and validation evidence

| Harness | Versions verified | Evidence | Residuals |
|---|---|---|---|
| OpenCode | 2.4.5 (design probes), **2.6.7** live | Plugin loads in server logs (`msg="loading plugin" .../plugins/peergent`, no errors); Bun fake-clock runtime smoke covers MCP transform, context cache/dedupe/TTL/bounds, idle push send/clear/rejections, env strip, missing APIs, cleanup | Plugin APIs are experimental; missing APIs feature-detected/skipped; phone push depends on OpenCode setup |
| Claude Code | 2.1.87 baseline, **2.1.358** live | `claude plugin validate` passed; `--plugin-dir ... --debug-file` logged `Loaded inline plugin from path: peergent` and read hooks; `claude mcp list` showed merged `peergent` wrapper | Folder trust required for health check; close Claude before setup/restore; managed org policy may block hooks/MCP |
| Codex CLI | 0.151.0 baseline, **0.180.0** live | `codex mcp list` shows `peergent` enabled; `codex doctor --json` accepts config with `hooks` feature enabled | `/hooks` review/trust required before hooks run; trust hash covers definition not launcher bytes; inline `[hooks]` duplicate warning |
| Antigravity | **`agy 1.6.4`** live | Non-strict `agy plugin validate` passed (logo note only); `agy plugin list --json` shows `peergent` with 1 MCP server + 1 hook; generated `scripts/hook.sh SessionStart` exact single nested `systemMessage` JSON | Interactive authenticated TUI/`/mcp` session demo manual; SessionStart-only (no Stop/PreInvocation); notice can go stale until next session; skip importing legacy Gemini extension if both were used |
| Gemini CLI (legacy) | **0.74.1** via `bunx --bun @google/gemini-cli` | `gemini extensions validate` passed on generated extension | Directly copied extension is skipped by 0.74.1 (`no verified installation integrity record`) until registered via Gemini CLI install/link; live hook/MCP turn not run; Linux keyring/D-Bus residual; deprecated for consumers |
| Generic MCP | six agent-safe tools (M4 Phase 2 adds zero-arg `peergent_list_templates`; `peergent_send_draft` accepts exactly one of `text` or `choice_id`) | MCP contract tests updated for six tools, strict schema/idempotency, content-free pending metadata, and no template/flag mutations | Passphrase wrapper/keychain residual; same-UID/PTY gates not an OS sandbox; quick-reply selection steering residual |

CI (`ubuntu-24.04` and scheduled macOS) builds the debug CLI + `seed_pending` example and
runs `scripts/adapter-smoke.sh` (all five adapters, backups/idempotence, JSON/TOML/shell
validation, empty/pending hook outputs, PTY decline/confirm, Bun OpenCode plugin smoke,
conditional `agy plugin validate`/`claude plugin validate`). Local release-binary smoke is
run during final verification.
