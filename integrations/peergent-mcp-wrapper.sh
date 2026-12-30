#!/bin/sh
# Wrapper for MCP clients: gives PEERGENT_PASSPHRASE only to the `peergent mcp` child
# process instead of exporting it into the host agent's shell environment.
#
# 1. Store your passphrase in an OS secret store, e.g. on macOS:
#      security add-generic-password -a "$USER" -s peergent -w
#    or on Linux (libsecret):
#      secret-tool store --label='peergent' service peergent account "$USER"
# 2. Point your MCP client at this script, e.g.:
#      { "command": "/path/to/peergent-mcp-wrapper.sh" }
#    (or keep PEERGENT_PASSPHRASE in the MCP server's own "env" block, which many
#    clients keep out of the agent's shell).
#
# Note: this keeps the passphrase out of the agent's inherited environment, but it is
# NOT a hard boundary against a same-user shell agent: it can often query the same
# keychain (security/secret-tool), read the MCP child's environment (/proc/<pid>/environ
# on Linux), or allocate a PTY to satisfy the CLI's interactive-terminal check. For
# strong isolation run the agent under a separate OS account/sandbox that cannot read
# PEERGENT_DATA_DIR or your secrets. See docs/THREAT_MODEL.md.
set -eu
unset PEERGENT_CONNECTOR_PASSPHRASE_FILE

if [ -z "${PEERGENT_PASSPHRASE:-}" ]; then
    if command -v security >/dev/null 2>&1; then
        PEERGENT_PASSPHRASE=$(security find-generic-password -s peergent -w)
    elif command -v secret-tool >/dev/null 2>&1; then
        PEERGENT_PASSPHRASE=$(secret-tool lookup service peergent)
    else
        echo "peergent-mcp-wrapper: PEERGENT_PASSPHRASE is not set and no OS keychain tool was found" >&2
        exit 1
    fi
fi
export PEERGENT_PASSPHRASE
: "${PEERGENT_DATA_DIR:=$HOME/.peergent}"
export PEERGENT_DATA_DIR

exec peergent mcp
