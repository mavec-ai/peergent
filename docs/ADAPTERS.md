# Peergent Adapters (M1 + M2 + M3 Tasks 1–2 status)

The universal adapter is **MCP over stdio** (`peergent mcp`). Any agent that can launch
an MCP server can use Peergent's agent-safe tools today. `peergent setup <agent>` prints
the right snippet; copy-ready files live in [`../integrations/`](../integrations/).
Protocol v3 (M3 Tasks 1–2) changes no MCP tool names or count (six tools); it adds
`protocol_version: 3` and `key_generation` to `peergent_status`,
`key_state`/`legacy_v2`/`peer_key_generation` to peer JSON, and `legacy_v2` to
inbox/queued reporting as described below. No identity rotation, backup, enrollment, or
device-revocation operation is exposed over MCP — those remain human-only CLI/TTY
actions. Native plugin/hook adapters remain M3 work; the M3 milestone tag is
`v0.1.0-alpha.3`.

## Supported in M1 (MCP surface)

| Agent | Config | Notes |
|---|---|---|
| **OpenCode** | `integrations/opencode/opencode.jsonc` | Add the `mcp.peergent` entry to `opencode.jsonc` (project or `~/.config/opencode/opencode.jsonc`) and restart OpenCode. Native plugin/hooks/wake are M3. |
| **Claude Code** | `integrations/claude-code/.mcp.json` | Put `.mcp.json` at the project root, or run `claude mcp add peergent -- peergent mcp`. Native plugin/hooks are M3. |
| **Codex CLI** | `integrations/codex/config.toml` | Append the `[mcp_servers.peergent]` block to `~/.codex/config.toml` and restart Codex. Hooks are M3. |
| **Gemini CLI** | `integrations/gemini/settings.json` | Merge `mcpServers.peergent` into `~/.gemini/settings.json` and restart Gemini CLI. Extensions/hooks are M3. |
| **Any MCP client** | `integrations/mcp/README.md` | Generic stdio JSON config. |

The MCP server process uses the same `PEERGENT_DATA_DIR` / `--data-dir` and
`PEERGENT_PASSPHRASE` environment as the CLI. When launched by a host agent, make sure those
variables are present in the agent's environment (or pass `--data-dir` through a wrapper
script). The MCP server is the **host agent** surface; the human still uses the `peergent`
CLI to approve drafts, manage rules, and read conversations.

Separately, the optional **ACP runtime adapter** (M2 Task 3) lets a human run an external
ACP harness (`opencode acp`, `claude-agent-acp`, `codex-acp`, `gemini --acp`, or a custom
command) as the drafting runtime for `peergent ask --runtime acp`. It is not part of the
MCP surface: the host agent cannot invoke it, and auto-draft never uses it. See
`README.md` ("ACP runtime") and `docs/THREAT_MODEL.md` for the isolation model and
same-UID residual.

## Tools exposed to host agents

- `peergent_status` — includes `protocol_version: 3` plus informational `broker_mode`,
  `acp_mode`, `postbox_mode` (`on`/`off`), and `postbox_outbox_pending` (pending count
  only); Postbox fields never expose content or IDs.
- `peergent_list_peers` — peer JSON includes `key_state` (`v3`/`legacy_v2`/`corrupt`) and
  `legacy_v2` alongside mode/endpoint fields; legacy/corrupt peers cannot be sent to
  until re-paired. MCP keeps its six tools (no inbox/poll); legacy v1 messages remain
  display-only in human CLI `inbox` (`legacy_v2: true`) and are never exposed as raw
  conversation content to MCP.
- `peergent_list_rules`
- `peergent_send_draft` — returns `status: "sent"|"held"|"denied"|"queued"`. With an
  optional Postbox relay configured and an unreachable peer, `status: "queued"` carries
  `message_id` and `expires_at_ms`; this means durably queued locally/relay-accepted, not
  recipient receipt. Host agents cannot approve, poll/configure Postbox, or change modes.
- `peergent_pending`
- `peergent_audit_verify`

Intentionally **not** exposed over MCP: approval resolution, rule creation/deletion,
trust-preset changes, broker runs (`peergent ask`) and calendar access, raw inbox reading,
revocation, setup, doctor. This prevents a prompt-injected host agent from approving its
own held drafts, widening its own sharing rules, or granting itself
`calendar.freebusy.read`.

## Adapter roadmap

- **M2:** broker wiring **delivered** (`peergent ask`, optional auto-draft, consent-aware
  calendar free/busy stub, `peers set-preset`) and **ACP runtime adapter delivered**
  (`peergent ask --runtime acp` for OpenCode/Claude Code/Codex/Gemini or a custom command,
  process-isolated; MCP surface unchanged apart from `broker_mode`/`acp_mode` in
  `peergent_status`). M2 Task 4 Direct mode is delivered in `v0.1.0-alpha.2` (human
  opt-in per relationship; MCP surface only gains `mode`/`lower_security_tier` in
  `peergent_list_peers` and `direct_peers` in `peergent_status`). M2 Task 5 deterministic
  inbound prompt-injection defenses are delivered in `v0.1.0-alpha.2` (flagged inbound
  messages suppress auto-draft, disable broker calendar tools, force human review, and
  are labeled in reviewer/broker/ACP prompts/audits/CLI; MCP surface unchanged). M2 Task
  6 Postbox is delivered in `v0.1.0-alpha.2` (MCP surface unchanged at six tools, only
  `postbox_mode`/`postbox_outbox_pending` added to `peergent_status` and `queued` output
  status in `peergent_send_draft`; Postbox configuration/polling/status are CLI/env
  concerns). M2 exit gate met. **M3 Task 1 (protocol v3 hybrid PQ)** is delivered on
  `main` after `v0.1.0-alpha.2` without new MCP tools: `peergent_status` reports
  `protocol_version: 3`, `peergent_list_peers` reports `key_state`/`legacy_v2`, and
  `peergent_send_draft` returns queued outcomes for v3 envelopes only (legacy/corrupt
  peers fail closed). **M3 Task 2 (identity & trust lifecycle)** is delivered on `main`
  after `v0.1.0-alpha.2` without new MCP tools: `peergent_status` adds
  `key_generation`, `peergent_list_peers` adds `peer_key_generation`; rotation, backup/
  restore, device enrollment/list/revoke are human-only TTY CLI commands (the daemon
  still enforces protocol transition rules for host agents' pairing). Next M3 work:
  rule/approval UX, local web UI, native adapters/plugins/hooks/wake and multi-frame QR
  invite/enrollment handling (rotated `prg3` invites are 28,084 B, > single QR; never
  downgrade the protocol).
- **M3:** native OpenCode plugin v2 (hooks + MCP), Claude Code plugin/hooks, Codex hooks,
  Gemini extension; push/wake notifications; local web UI.
- **M6:** OpenClaw, Cursor CLI, Copilot CLI, Hermes, Pi, OpenBot/OpenMausBot adapters.

## Security rules for every adapter

1. In Mediated mode raw peer messages never enter the host agent's context; adapters deliver
   only structured holds/summaries or explicit user-requested transcripts (human UI/CLI).
2. Adapters must not receive keystore passphrases or raw private keys.
3. Adapters cannot bypass the daemon's precheck/reviewer/approval pipeline; they call the
   MCP/CLI surface.
4. Adapter contributions must pass the workspace checks and document required env vars.
