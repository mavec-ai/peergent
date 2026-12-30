#!/bin/sh
# Peergent Claude Code plugin MCP wrapper. Contains no secrets.
set -eu
unset PEERGENT_CONNECTOR_PASSPHRASE_FILE
BIN=$(command -v peergent 2>/dev/null) || {
  printf '%s\n' "peergent: 'peergent' was not found on PATH; install the Peergent CLI first" >&2
  exit 1
}
if [ -z "${PEERGENT_PASSPHRASE:-}" ]; then
  if command -v security >/dev/null 2>&1; then
    PEERGENT_PASSPHRASE=$(security find-generic-password -s peergent -w) || {
      printf '%s\n' "peergent: no PEERGENT_PASSPHRASE and OS keychain lookup failed (service 'peergent')" >&2
      exit 1
    }
  elif command -v secret-tool >/dev/null 2>&1; then
    PEERGENT_PASSPHRASE=$(secret-tool lookup service peergent) || {
      printf '%s\n' "peergent: no PEERGENT_PASSPHRASE and secret-tool lookup failed (service 'peergent')" >&2
      exit 1
    }
  else
    printf '%s\n' "peergent: set PEERGENT_PASSPHRASE for the MCP server or store it in the OS keychain (service 'peergent')" >&2
    exit 1
  fi
fi
if [ -z "${PEERGENT_PASSPHRASE:-}" ]; then
  printf '%s\n' "peergent: empty passphrase from environment/keychain" >&2
  exit 1
fi
export PEERGENT_PASSPHRASE
exec "$BIN" mcp
