#!/bin/sh
# Peergent Claude Code plugin hook launcher. Fail-open, silent, no secrets.
unset PEERGENT_PASSPHRASE
unset PEERGENT_CONNECTOR_PASSPHRASE_FILE
BIN=$(command -v peergent 2>/dev/null) || exit 0
[ -n "$BIN" ] && [ -x "$BIN" ] || exit 0
out=$("$BIN" hook --agent claude-code --event "${1:-}" 2>/dev/null) || exit 0
[ -n "$out" ] && printf '%s\n' "$out"
exit 0
