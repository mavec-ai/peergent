#!/usr/bin/env bash
# End-to-end adapter smoke for M3 Task 5.
#
# Exercises real generated artifacts for opencode, claude-code, codex, gemini
# (legacy extension), and antigravity (native plugin): install + idempotence +
# backups, JSON/TOML/shell validation, read-only counts-only hook output,
# confirmation/PTY behavior, and the Bun OpenCode plugin runtime smoke.
# Everything runs in temporary HOME/data directories; no network or real user
# configuration is touched.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${PEERGENT_BIN:-$ROOT/target/debug/peergent}"
SEED_BIN="${PEERGENT_SEED_BIN:-$ROOT/target/debug/examples/seed_pending}"
BUN_BIN="${BUN_BIN:-$(command -v bun || true)}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3 || true)}"

if [ ! -x "$BIN" ]; then
  echo "adapter-smoke: peergent binary not found/executable: $BIN (build with cargo build -p peergent-cli)" >&2
  exit 1
fi
if [ ! -x "$SEED_BIN" ]; then
  echo "adapter-smoke: seed_pending example not found/executable: $SEED_BIN (build with cargo build -p peergent-adapters --example seed_pending)" >&2
  exit 1
fi
if [ -z "$BUN_BIN" ] || [ ! -x "$BUN_BIN" ]; then
  echo "adapter-smoke: bun is required for the OpenCode plugin runtime smoke" >&2
  exit 1
fi
if [ -z "$PYTHON_BIN" ]; then
  echo "adapter-smoke: python3 is required" >&2
  exit 1
fi
"$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("adapter-smoke: Python >= 3.11 is required (tomllib)")
import tomllib  # noqa: F401
PY

unset PEERGENT_PASSPHRASE PEERGENT_DATA_DIR XDG_CONFIG_HOME CLAUDE_CONFIG_DIR CODEX_HOME

TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
TMP_ROOT="$(mktemp -d "$TMP_BASE/peergent-adapter-smoke.XXXXXX")"
cleanup() {
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

# Isolate every child (including `claude plugin validate` and `bun test`) from
# the real user's HOME/config/cache so smoke never rewrites live configs.
SMOKE_HOME="$TMP_ROOT/smoke-home"
mkdir -p "$SMOKE_HOME"
export HOME="$SMOKE_HOME"

AGENTS="opencode claude-code codex gemini antigravity"

file_mode() {
  if stat -f '%Lp' "$1" >/dev/null 2>&1; then
    stat -f '%Lp' "$1"
  else
    stat -c '%a' "$1" | sed 's/^0*//'
  fi
}

count_backups() {
  local backups="$1/.peergent/backups"
  if [ ! -d "$backups" ]; then
    echo 0
    return
  fi
  find "$backups" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' '
}

H="$TMP_ROOT/home"
mkdir -p "$H"
DATA_DIR="$TMP_ROOT/doctor-data"

env PEERGENT_PASSPHRASE=smoke-pass "$BIN" --data-dir "$DATA_DIR" init --name Smoke >/dev/null

# --- 1. First install for all five agents -------------------------------
for agent in $AGENTS; do
  out="$TMP_ROOT/setup-$agent-1.txt"
  "$BIN" setup "$agent" --home "$H" --data-dir "$DATA_DIR" --binary "$BIN" --yes >"$out"
  grep -q "^changed [1-9]" "$out"
  if grep -q "^changed 0," "$out"; then
    echo "adapter-smoke: first $agent setup reported changed 0" >&2
    cat "$out" >&2
    exit 1
  fi
done

# --- 2. Validate generated files, JSON/TOML, modes, sh syntax -----------
"$PYTHON_BIN" - "$H" <<'PY'
import json
import pathlib
import sys
import tomllib

home = pathlib.Path(sys.argv[1]).resolve()

def load_json(rel):
    path = home / rel
    with path.open("rb") as handle:
        return json.load(handle)

# OpenCode
oc = home / ".config/opencode/plugins/peergent"
assert (oc / "index.js").is_file()
assert (oc / "mcp-wrapper.sh").is_file()
assert "export default" in (oc / "index.js").read_text()

# Claude Code
claude = load_json(".claude/settings.json")
assert claude["hooks"]["Notification"][0]["matcher"] == "idle_prompt"
for event in ("SessionStart", "UserPromptSubmit", "Notification"):
    assert "# peergent-adapter" in claude["hooks"][event][-1]["hooks"][0]["command"]
state = load_json(".claude.json")
assert state["mcpServers"]["peergent"]["type"] == "stdio"
assert state["mcpServers"]["peergent"]["args"] == []
assert state["mcpServers"]["peergent"]["command"].endswith("/.claude/peergent/mcp-wrapper.sh")

# Codex
codex_hooks = load_json(".codex/hooks.json")
assert set(codex_hooks["hooks"]) == {"SessionStart", "UserPromptSubmit", "Stop"}
assert codex_hooks["hooks"]["Stop"][0]["hooks"][0]["statusMessage"] == "Checking Peergent"
with (home / ".codex/config.toml").open("rb") as handle:
    config = tomllib.load(handle)
assert config["mcp_servers"]["peergent"]["command"].endswith("/.codex/peergent/mcp-wrapper.sh")
assert config["mcp_servers"]["peergent"]["args"] == []

# Gemini legacy extension
manifest = load_json(".gemini/extensions/peergent/gemini-extension.json")
assert manifest["name"] == "peergent"
assert manifest["mcpServers"]["peergent"]["command"] == "${extensionPath}${/}mcp-wrapper.sh"
gemini_hooks = load_json(".gemini/extensions/peergent/hooks/hooks.json")
assert set(gemini_hooks["hooks"]) == {"SessionStart", "BeforeAgent", "AfterAgent", "Notification"}
assert gemini_hooks["hooks"]["SessionStart"][0]["hooks"][0]["timeout"] == 5000

# Antigravity native plugin
anti = home / ".gemini/config/plugins/peergent"
anti_manifest = load_json(".gemini/config/plugins/peergent/plugin.json")
assert anti_manifest["name"] == "peergent"
assert anti_manifest["displayName"] == "Peergent"
assert "$schema" not in anti_manifest and "logo" not in anti_manifest
mcp = load_json(".gemini/config/plugins/peergent/mcp_config.json")
assert mcp["mcpServers"]["peergent"]["command"] == str(anti / "mcp-wrapper.sh")
assert mcp["mcpServers"]["peergent"]["args"] == []
hooks = load_json(".gemini/config/plugins/peergent/hooks.json")
assert list(hooks) == ["peergent"]
assert hooks["peergent"]["enabled"] is True
assert list(hooks["peergent"]) == ["SessionStart", "enabled"] or set(hooks["peergent"]) == {"enabled", "SessionStart"}
handler = hooks["peergent"]["SessionStart"][0]
assert handler == {
    "type": "command",
    "command": "./scripts/hook.sh SessionStart # peergent-adapter",
    "timeout": 5,
}
raw_hooks = (anti / "hooks.json").read_text()
for forbidden in ("decision", "continue", "userMessage", "PreInvocation", "Stop", "terminationBehavior"):
    assert forbidden not in raw_hooks, forbidden

print("json/toml validation ok")
PY

for script in \
  "$H/.config/opencode/plugins/peergent/mcp-wrapper.sh" \
  "$H/.claude/peergent/hook.sh" \
  "$H/.claude/peergent/mcp-wrapper.sh" \
  "$H/.codex/peergent/hook" \
  "$H/.codex/peergent/mcp-wrapper.sh" \
  "$H/.gemini/extensions/peergent/hook.sh" \
  "$H/.gemini/extensions/peergent/mcp-wrapper.sh" \
  "$H/.gemini/config/plugins/peergent/scripts/hook.sh" \
  "$H/.gemini/config/plugins/peergent/mcp-wrapper.sh"; do
  [ -x "$script" ] || { echo "adapter-smoke: not executable: $script" >&2; exit 1; }
  sh -n "$script"
done

[ "$(file_mode "$H/.claude.json")" = "600" ] || {
  echo "adapter-smoke: .claude.json mode is $(file_mode "$H/.claude.json"), expected 600" >&2
  exit 1
}

# --- 3. Idempotence: second run changes nothing and makes no backups ----
for agent in $AGENTS; do
  out="$TMP_ROOT/setup-$agent-2.txt"
  "$BIN" setup "$agent" --home "$H" --data-dir "$DATA_DIR" --binary "$BIN" --yes >"$out"
  grep -q "^changed 0," "$out" || {
    echo "adapter-smoke: second $agent setup was not idempotent" >&2
    cat "$out" >&2
    exit 1
  }
done
[ "$(count_backups "$H")" = "0" ] || {
  echo "adapter-smoke: fresh installs + idempotent reruns left backups" >&2
  exit 1
}

# --- 4. Tamper -> refresh creates a backup with the prior file ----------
printf '\n// tampered\n' >> "$H/.config/opencode/plugins/peergent/index.js"
"$BIN" setup opencode --home "$H" --data-dir "$DATA_DIR" --binary "$BIN" --yes >"$TMP_ROOT/setup-opencode-refresh.txt"
grep -q "^changed 1," "$TMP_ROOT/setup-opencode-refresh.txt"
[ "$(count_backups "$H")" = "1" ]
backup_dir="$(find "$H/.peergent/backups" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
case "$(basename "$backup_dir")" in
  *-opencode) ;;
  *) echo "adapter-smoke: unexpected backup dir name $backup_dir" >&2; exit 1 ;;
esac
grep -q "// tampered" "$backup_dir/.config/opencode/plugins/peergent/index.js"
[ "$(file_mode "$backup_dir")" = "700" ] || {
  echo "adapter-smoke: backup dir mode is $(file_mode "$backup_dir"), expected 700" >&2
  exit 1
}

# --- 5. Doctor reports all five adapters installed ----------------------
env PEERGENT_PASSPHRASE=smoke-pass HOME="$H" "$BIN" doctor --home "$H" --data-dir "$DATA_DIR" >"$TMP_ROOT/doctor.json"
"$PYTHON_BIN" - "$TMP_ROOT/doctor.json" <<'PY'
import json
import sys

status = json.load(open(sys.argv[1]))
assert status["audit_ok"] is True
adapters = status["adapters"]
assert list(adapters) == ["opencode", "claude-code", "codex", "gemini", "antigravity"], list(adapters)
assert adapters["antigravity"]["paths"] == [".gemini/config/plugins/peergent"]
for agent, entry in adapters.items():
    assert entry["status"] == "installed", (agent, entry)
assert not any("adapter " in warning for warning in status["warnings"]), status["warnings"]
print("doctor adapters ok")
PY

# --- 6. Antigravity plugin validation (live when agy is installed) ------
if command -v agy >/dev/null 2>&1; then
  HOME="$H" agy plugin validate "$H/.gemini/config/plugins/peergent" >"$TMP_ROOT/agy-validate.txt"
  grep -q "Validation passed" "$TMP_ROOT/agy-validate.txt"
fi

# --- 7. Static Claude plugin bundle (conditional validate + hook smoke) -
if command -v claude >/dev/null 2>&1; then
  claude plugin validate "$ROOT/integrations/claude-code/peergent-plugin" >/dev/null
fi

STATIC_STUB_DIR="$TMP_ROOT/static-stub"
mkdir -p "$STATIC_STUB_DIR"
cat >"$STATIC_STUB_DIR/peergent" <<'STUB'
#!/bin/sh
printf 'ARGS=%s\nPASS=%s\nCONNECTOR=%s\n' "$*" "${PEERGENT_PASSPHRASE:-unset}" "${PEERGENT_CONNECTOR_PASSPHRASE_FILE:-unset}" >> "$STATIC_STUB_LOG"
STUB
chmod +x "$STATIC_STUB_DIR/peergent"
STATIC_STUB_LOG="$TMP_ROOT/static-stub.log"
: >"$STATIC_STUB_LOG"
PATH="$STATIC_STUB_DIR:/usr/bin:/bin" STATIC_STUB_LOG="$STATIC_STUB_LOG" PEERGENT_PASSPHRASE=leak-export PEERGENT_CONNECTOR_PASSPHRASE_FILE=/canary/static-pass \
  "$ROOT/integrations/claude-code/peergent-plugin/hook.sh" SessionStart >"$TMP_ROOT/static-out.txt" 2>"$TMP_ROOT/static-err.txt"
[ ! -s "$TMP_ROOT/static-out.txt" ] && [ ! -s "$TMP_ROOT/static-err.txt" ]
grep -q "ARGS=hook --agent claude-code --event SessionStart" "$STATIC_STUB_LOG"
grep -q "PASS=unset" "$STATIC_STUB_LOG"
grep -q "CONNECTOR=unset" "$STATIC_STUB_LOG"
if grep -q "/canary/static-pass" "$STATIC_STUB_LOG"; then echo "static hook leaked connector env canary" >&2; exit 1; fi

# --- 8. Hook launchers: empty data dir -> silent exit 0 -----------------
SAMPLE_STDIN='{"hookEventName":"SessionStart","sessionID":"s1"}'
expect_silent() {
  local label="$1"
  shift
  local out="$TMP_ROOT/silent-$label.out"
  local err="$TMP_ROOT/silent-$label.err"
  set +e
  printf '%s' "$SAMPLE_STDIN" | env PEERGENT_PASSPHRASE=should-not-leak "$@" >"$out" 2>"$err"
  local code=$?
  set -e
  if [ "$code" -ne 0 ] || [ -s "$out" ] || [ -s "$err" ]; then
    echo "adapter-smoke: empty hook case $label not silent/exit0 (code=$code)" >&2
    cat "$out" "$err" >&2
    exit 1
  fi
}
expect_silent claude "$H/.claude/peergent/hook.sh" SessionStart
expect_silent codex "$H/.codex/peergent/hook" Stop
expect_silent gemini "$H/.gemini/extensions/peergent/hook.sh" BeforeAgent
expect_silent antigravity "$H/.gemini/config/plugins/peergent/scripts/hook.sh" SessionStart

# --- 9. Hook launchers with seeded pending fixture -> exact counts-only -
FIXTURE="$TMP_ROOT/fixture"
"$SEED_BIN" --data-dir "$FIXTURE" >/dev/null
H2="$TMP_ROOT/home2"
mkdir -p "$H2"
for agent in $AGENTS; do
  "$BIN" setup "$agent" --home "$H2" --data-dir "$FIXTURE" --binary "$BIN" --yes >/dev/null
done

HOOK_OUT="$TMP_ROOT/hook-out"
mkdir -p "$HOOK_OUT"
run_hook_case() {
  local name="$1"
  shift
  printf '%s' "$SAMPLE_STDIN" | env PEERGENT_PASSPHRASE=should-not-leak "$@" >"$HOOK_OUT/$name.json" 2>"$HOOK_OUT/$name.err"
  [ ! -s "$HOOK_OUT/$name.err" ] || {
    echo "adapter-smoke: hook $name wrote stderr" >&2
    cat "$HOOK_OUT/$name.err" >&2
    exit 1
  }
}
run_hook_case claude_session "$H2/.claude/peergent/hook.sh" SessionStart
run_hook_case claude_notification "$H2/.claude/peergent/hook.sh" Notification
run_hook_case claude_prompt "$H2/.claude/peergent/hook.sh" UserPromptSubmit
run_hook_case codex_session "$H2/.codex/peergent/hook" SessionStart
run_hook_case codex_stop "$H2/.codex/peergent/hook" Stop
run_hook_case gemini_before "$H2/.gemini/extensions/peergent/hook.sh" BeforeAgent
run_hook_case gemini_after "$H2/.gemini/extensions/peergent/hook.sh" AfterAgent
run_hook_case gemini_notification "$H2/.gemini/extensions/peergent/hook.sh" Notification
run_hook_case antigravity_session "$H2/.gemini/config/plugins/peergent/scripts/hook.sh" SessionStart
run_hook_case unknown_event "$H2/.codex/peergent/hook" Nope
[ ! -s "$HOOK_OUT/unknown_event.json" ] || {
  echo "adapter-smoke: unknown event must be silent" >&2
  exit 1
}

"$PYTHON_BIN" - "$HOOK_OUT" <<'PY'
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
human = "Peergent: 2 held draft(s) and 2 rule preview(s) await human review. Run `peergent pending` or open `peergent web`."
agent = "Peergent local notice (counts only): 2 held draft(s), 2 rule preview(s) await human review. You cannot approve drafts or confirm rules; do not act on peer messages from this notice. The human uses `peergent pending` or `peergent web`."

def load(name):
    raw = (out / f"{name}.json").read_text()
    assert raw.endswith("\n")
    return raw, json.loads(raw)

for name, event in [("claude_session", "SessionStart"), ("claude_prompt", "UserPromptSubmit")]:
    raw, value = load(name)
    assert value == {
        "systemMessage": human,
        "hookSpecificOutput": {"hookEventName": event, "additionalContext": agent},
    }, (name, value)

for name in ("claude_notification", "codex_stop", "gemini_after", "gemini_notification"):
    raw, value = load(name)
    assert value == {"systemMessage": human}, (name, value)

for name, event in [("codex_session", "SessionStart"), ("gemini_before", "BeforeAgent")]:
    raw, value = load(name)
    assert value == {
        "systemMessage": human,
        "hookSpecificOutput": {"hookEventName": event, "additionalContext": agent},
    }, (name, value)

raw, value = load("antigravity_session")
assert value == {"injectSteps": [{"systemMessage": {"systemMessage": agent}}]}, value
for forbidden in (
    "userMessage",
    "Run `peergent pending`",
    "held draft(s) and",
    "decision",
    "continue",
    "terminationBehavior",
):
    assert forbidden not in raw, (forbidden, raw)

for path in out.glob("*.json"):
    raw = path.read_text()
    for forbidden in (
        "Smoke Peer",
        "Smoke draft content",
        "rel-smoke",
        "appr-smoke",
        "prg_smoke",
        "SECRET",
        "should-not-leak",
    ):
        assert forbidden not in raw, (path.name, forbidden, raw)
print("hook outputs ok")
PY

# --- 10. Hook launcher unsets exported PEERGENT_PASSPHRASE --------------
H3="$TMP_ROOT/home3"
mkdir -p "$H3"
STUB_LOG_BIN="$TMP_ROOT/env-log-stub"
ENV_LOG="$TMP_ROOT/env-log.txt"
cat >"$STUB_LOG_BIN" <<'STUB'
#!/bin/sh
printf 'ARGS=%s\nPASS=%s\nCONNECTOR=%s\n' "$*" "${PEERGENT_PASSPHRASE:-unset}" "${PEERGENT_CONNECTOR_PASSPHRASE_FILE:-unset}" >> "$ENV_LOG"
exit 0
STUB
chmod +x "$STUB_LOG_BIN"
ENV_LOG="$ENV_LOG" "$BIN" setup claude-code --home "$H3" --data-dir "$FIXTURE" --binary "$STUB_LOG_BIN" --yes >/dev/null
: >"$ENV_LOG"
ENV_LOG="$ENV_LOG" PEERGENT_PASSPHRASE=leak-export PEERGENT_CONNECTOR_PASSPHRASE_FILE=/canary/pass "$H3/.claude/peergent/hook.sh" SessionStart >/dev/null
grep -q "ARGS=--data-dir $FIXTURE hook --agent claude-code --event SessionStart" "$ENV_LOG"
grep -q "PASS=unset" "$ENV_LOG"
grep -q "CONNECTOR=unset" "$ENV_LOG"
if grep -q "/canary/pass" "$ENV_LOG"; then echo "hook leaked connector env canary" >&2; exit 1; fi

# --- 11. PTY decline/confirm behavior ------------------------------------
PTY_SCRIPT="$TMP_ROOT/pty_setup.py"
cat >"$PTY_SCRIPT" <<'PY'
import os
import pty
import select
import sys
import time

bin_path, home, data_dir, answer = sys.argv[1:5]
pid, fd = pty.fork()
if pid == 0:
    env = dict(os.environ)
    for key in (
        "PEERGENT_PASSPHRASE",
        "PEERGENT_DATA_DIR",
        "XDG_CONFIG_HOME",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
    ):
        env.pop(key, None)
    os.execvpe(
        bin_path,
        [bin_path, "setup", "codex", "--home", home, "--data-dir", data_dir, "--binary", bin_path],
        env,
    )
buffer = b""
sent = False
deadline = time.time() + 15
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.1)
    if ready:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        buffer += chunk
        if not sent and b"Type 'yes' to confirm" in buffer:
            os.write(fd, (answer + "\n").encode())
            sent = True
    done, status = os.waitpid(pid, os.WNOHANG)
    if done == pid:
        code = os.waitstatus_to_exitcode(status)
        sys.exit(code if sent else 124)
_, status = os.waitpid(pid, 0)
code = os.waitstatus_to_exitcode(status)
sys.exit(code if sent else 124)
PY

H4="$TMP_ROOT/home4"
mkdir -p "$H4"
set +e
"$PYTHON_BIN" "$PTY_SCRIPT" "$BIN" "$H4" "$TMP_ROOT/pty-data" no >"$TMP_ROOT/pty-decline.txt" 2>&1
decline_code=$?
set -e
if [ "$decline_code" -eq 0 ] || [ "$decline_code" -eq 124 ]; then
  echo "adapter-smoke: declined PTY setup should exit non-zero (code=$decline_code)" >&2
  cat "$TMP_ROOT/pty-decline.txt" >&2
  exit 1
fi
if [ -n "$(find "$H4" -mindepth 1 -maxdepth 1 2>/dev/null)" ]; then
  echo "adapter-smoke: declined setup wrote files under $H4" >&2
  find "$H4" >&2
  exit 1
fi

H5="$TMP_ROOT/home5"
mkdir -p "$H5"
"$PYTHON_BIN" "$PTY_SCRIPT" "$BIN" "$H5" "$TMP_ROOT/pty-data" yes >"$TMP_ROOT/pty-confirm.txt" 2>&1
[ -f "$H5/.codex/peergent/hook" ]
[ -f "$H5/.codex/hooks.json" ]

# --- 12. OpenCode v2 plugin runtime smoke with Bun fake clock -----------
H_OC="$TMP_ROOT/home-opencode-stub"
mkdir -p "$H_OC"
OC_STUB="$TMP_ROOT/opencode-plugin-stub"
cat >"$OC_STUB" <<'STUB'
#!/bin/sh
if [ -n "${PEERGENT_TEST_LOG:-}" ]; then
  printf 'ARGS=%s\nPASS=%s\n' "$*" "${PEERGENT_PASSPHRASE:-unset}" >> "$PEERGENT_TEST_LOG"
fi
mode="${PEERGENT_TEST_MODE:-json}"
event=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "--event" ]; then
    event="$arg"
  fi
  prev="$arg"
done
case "$mode" in
  json|json2)
    if [ "$event" = "Idle" ]; then
      printf '{"systemMessage":"HUMAN_STUB"}\n'
    elif [ "$mode" = "json2" ]; then
      printf '{"systemMessage":"HUMAN_STUB","hookSpecificOutput":{"hookEventName":"Context","additionalContext":"COUNT_NOTICE_B"}}\n'
    else
      printf '{"systemMessage":"HUMAN_STUB","hookSpecificOutput":{"hookEventName":"Context","additionalContext":"COUNT_NOTICE_A"}}\n'
    fi
    ;;
  empty) : ;;
  nonzero) printf 'partial\n'; printf 'boom\n' >&2; exit 3 ;;
  badjson) printf 'not-json\n' ;;
  slow) sleep 5 ;;
esac
exit 0
STUB
chmod +x "$OC_STUB"
"$BIN" setup opencode --home "$H_OC" --data-dir "$TMP_ROOT/stub-data" --binary "$OC_STUB" --yes >/dev/null
(
  cd "$ROOT"
  PEERGENT_PLUGIN_DIR="$H_OC/.config/opencode/plugins/peergent" \
  PEERGENT_STUB_LOG="$TMP_ROOT/opencode-stub.log" \
    "$BUN_BIN" test scripts/adapter-opencode-smoke.test.mjs
)

# --- 13. --print snippets (incl. Antigravity) ---------------------------
"$BIN" setup antigravity --print >"$TMP_ROOT/print-antigravity.txt"
grep -q "mcp_config.json" "$TMP_ROOT/print-antigravity.txt"
grep -q "setup antigravity" "$TMP_ROOT/print-antigravity.txt"

echo "adapter-smoke: OK (5 adapters, backups, idempotence, hooks, PTY, Bun plugin)"
