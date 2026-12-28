#!/usr/bin/env bash
# Local web UI smoke test: starts `peergent web` under a PTY from a built
# binary, bootstraps with the one-time link, checks unauthenticated 401/CSP/
# headers/status, exercises TTY `link` re-issuance, verifies no tokens leaked
# outside the printed TTY lines, and checks graceful Ctrl-C shutdown.
#
# Usage: scripts/web-smoke.sh [path-to-peergent-binary]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-$ROOT/target/release/peergent}"
if [[ "$BIN" != /* ]]; then
  BIN="$ROOT/$BIN"
fi
if [[ ! -x "$BIN" ]]; then
  echo "web-smoke: binary not found/executable: $BIN" >&2
  exit 1
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/peergent-web-smoke.XXXXXX")"
PTY_PID=""
cleanup() {
  if [[ -n "$PTY_PID" ]] && kill -0 "$PTY_PID" 2>/dev/null; then
    kill -INT "$PTY_PID" 2>/dev/null || true
    sleep 1
    kill -KILL "$PTY_PID" 2>/dev/null || true
  fi
  exec 3>&- 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

PASS="web-smoke-passphrase"
export PEERGENT_PASSPHRASE="$PASS"
unset PEERGENT_DATA_DIR PEERGENT_AUTO_DRAFT || true
for var in $(env | awk -F= '/^PEERGENT_(REVIEWER|BROKER|ACP|POSTBOX)_/{print $1}'); do
  unset "$var" || true
done

"$BIN" --no-iroh --data-dir "$TMP/data" init --name "Smoke Alice" >/dev/null

mkfifo "$TMP/stdin"
python3 "$ROOT/web/e2e/pty_spawn.py" --log "$TMP/pty.log" -- \
  "$BIN" --no-iroh --data-dir "$TMP/data" web --bind 127.0.0.1:0 \
  <"$TMP/stdin" >"$TMP/pty.out" 2>"$TMP/pty.err" &
PTY_PID=$!
exec 3>"$TMP/stdin"

wait_for_url() {
  python3 - "$1" "$TMP/pty.out" <<'PY'
import sys, time
minimum, path = int(sys.argv[1]), sys.argv[2]
deadline = time.time() + 20
while time.time() < deadline:
    try:
        lines = [line.strip() for line in open(path, encoding="utf-8") if line.startswith("BOOTSTRAP_URL=")]
    except FileNotFoundError:
        lines = []
    if len(lines) >= minimum:
        print(lines[minimum - 1].split("=", 1)[1])
        raise SystemExit(0)
    time.sleep(0.1)
raise SystemExit("timed out waiting for bootstrap URL")
PY
}

URL1="$(wait_for_url 1)"
ORIGIN="$(python3 -c "import sys; from urllib.parse import urlsplit; u=urlsplit(sys.argv[1]); print(f'{u.scheme}://{u.netloc}')" "$URL1")"
TOKEN1="${URL1#*#bootstrap=}"
if [[ -z "$TOKEN1" || "$TOKEN1" == "$URL1" ]]; then
  echo "web-smoke: bootstrap URL did not contain a fragment token" >&2
  exit 1
fi
if [[ "$TOKEN1" == *[!A-Za-z0-9_-]* ]]; then
  echo "web-smoke: bootstrap token has unexpected characters" >&2
  exit 1
fi

# 1. Unauthenticated session/status must be 401.
curl -sS -o "$TMP/unauth_session.json" -w '%{http_code}' "$ORIGIN/api/session" > "$TMP/unauth_session.status"
[[ "$(cat "$TMP/unauth_session.status")" == "401" ]] || { echo "web-smoke: expected 401 for /api/session" >&2; exit 1; }
grep -q 'unauthenticated' "$TMP/unauth_session.json"
curl -sS -o /dev/null -w '%{http_code}' "$ORIGIN/api/status" > "$TMP/unauth_status.status"
[[ "$(cat "$TMP/unauth_status.status")" == "401" ]] || { echo "web-smoke: expected 401 for /api/status" >&2; exit 1; }

# 2. Static UI + strict security headers, real embedded UI marker.
curl -sS -D "$TMP/index.headers" -o "$TMP/index.html" "$ORIGIN/"
grep -q 'data-peergent-ui="1"' "$TMP/index.html"
if grep -q 'data-peergent-fallback' "$TMP/index.html"; then
  echo "web-smoke: fallback HTML was served instead of the real UI" >&2
  exit 1
fi
grep -iq '^content-security-policy: .*default-src .none..*style-src .self..*style-src-attr .unsafe-inline..*frame-ancestors .none.' "$TMP/index.headers"
grep -iq '^x-content-type-options: nosniff' "$TMP/index.headers"
grep -iq '^referrer-policy: no-referrer' "$TMP/index.headers"
grep -iq '^x-frame-options: DENY' "$TMP/index.headers"
if grep -qi '^access-control-allow-origin:' "$TMP/index.headers"; then
  echo "web-smoke: unexpected CORS header" >&2
  exit 1
fi

# 3. Bootstrap with Origin/Sec-Fetch-Site/JSON; capture session cookie.
curl -sS -D "$TMP/bootstrap.headers" -c "$TMP/cookies.txt" -o "$TMP/bootstrap.json" \
  -X POST "$ORIGIN/api/auth/bootstrap" \
  -H 'Content-Type: application/json' \
  -H "Origin: $ORIGIN" \
  -H 'Sec-Fetch-Site: same-origin' \
  --data "{\"token\":\"$TOKEN1\"}"
grep -q '"csrfToken"' "$TMP/bootstrap.json"
grep -iq '^set-cookie: peergent_session=.*HttpOnly.*SameSite=Strict' "$TMP/bootstrap.headers"

# 4. Authenticated status shows the daemon and protocol version; verify chain OK.
curl -sS -b "$TMP/cookies.txt" -o "$TMP/status.json" "$ORIGIN/api/status"
python3 - "$TMP/status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["agentId"].startswith("prg_"), data
assert data["protocolVersion"] == 3, data
assert data["displayName"] == "Smoke Alice", data
PY
curl -sS -b "$TMP/cookies.txt" -o "$TMP/verify.json" "$ORIGIN/api/audit/verify"
python3 - "$TMP/verify.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data["ok"] is True and data["entries"] >= 1, data
PY

# 5. Rejected CSRF: an authenticated mutation without X-Peergent-CSRF must fail closed.
CODE="$(curl -sS -b "$TMP/cookies.txt" -o "$TMP/csrf.json" -w '%{http_code}' \
  -X POST "$ORIGIN/api/peers/prg_missing/pause" \
  -H 'Content-Type: application/json' -H "Origin: $ORIGIN" -H 'Sec-Fetch-Site: same-origin' --data '{}')"
[[ "$CODE" == "403" ]] || { echo "web-smoke: mutation without CSRF returned $CODE" >&2; exit 1; }
grep -q 'csrf_missing' "$TMP/csrf.json"

# 6. TTY `link` reissue prints a fresh URL and invalidates the previous token.
echo "link" >&3
URL2="$(wait_for_url 2)"
TOKEN2="${URL2#*#bootstrap=}"
if [[ "$TOKEN2" == "$TOKEN1" || -z "$TOKEN2" ]]; then
  echo "web-smoke: link reissue did not mint a fresh token" >&2
  exit 1
fi
OLD_REPLAY_CODE="$(curl -sS -o "$TMP/old_replay.json" -w '%{http_code}' \
  -X POST "$ORIGIN/api/auth/bootstrap" \
  -H 'Content-Type: application/json' -H "Origin: $ORIGIN" -H 'Sec-Fetch-Site: same-origin' \
  --data "{\"token\":\"$TOKEN1\"}")"
[[ "$OLD_REPLAY_CODE" == "401" ]] || { echo "web-smoke: old token was not invalidated ($OLD_REPLAY_CODE)" >&2; exit 1; }
grep -q 'invalid_bootstrap' "$TMP/old_replay.json"

# 7. The PTY transcript is the only place tokens may appear; none in plain files/stdout/stderr.
grep -q "$TOKEN1" "$TMP/pty.log"
grep -q "$TOKEN2" "$TMP/pty.log"
if grep -R -q -e "$TOKEN1" -e "$TOKEN2" "$TMP/data"; then
  echo "web-smoke: bootstrap token leaked into the data directory" >&2
  exit 1
fi
if grep -q -e "$TOKEN1" -e "$TOKEN2" "$TMP/pty.err"; then
  echo "web-smoke: bootstrap token leaked to stderr" >&2
  exit 1
fi
# pty_spawn stdout intentionally carries BOOTSTRAP_URL lines only.
if grep -v '^BOOTSTRAP_URL=' "$TMP/pty.out" | grep -q .; then
  echo "web-smoke: unexpected non-URL output from pty wrapper" >&2
  exit 1
fi

# 8. Ctrl-C stops the server gracefully with exit code 0.
kill -INT "$PTY_PID"
for _ in $(seq 1 60); do
  if ! kill -0 "$PTY_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if kill -0 "$PTY_PID" 2>/dev/null; then
  echo "web-smoke: peergent web did not stop on Ctrl-C" >&2
  exit 1
fi
wait "$PTY_PID" || { echo "web-smoke: peergent web exited non-zero after Ctrl-C" >&2; exit 1; }
PTY_PID=""

echo "web-smoke: OK (401/CSP/headers/bootstrap/status/verify/reissue/no-leak/Ctrl-C)"
