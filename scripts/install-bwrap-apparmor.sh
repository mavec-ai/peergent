#!/usr/bin/env bash
# Explicit administrator/CI helper: allow /usr/bin/bwrap to create user namespaces
# under Ubuntu 24.04 AppArmor's unprivileged-userns restriction without modifying
# any kernel sysctl. Peergent never runs this automatically.
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROFILE_SOURCE="$SCRIPT_DIR/../contrib/apparmor/bwrap"
BWRAP="/usr/bin/bwrap"
PARSER="/usr/sbin/apparmor_parser"
RUNUSER="/usr/sbin/runuser"
ENV_BIN="/usr/bin/env"
SYSCTL_FILE="/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
APPARMOR_ENABLED="/sys/module/apparmor/parameters/enabled"
PROFILE_DIR="/etc/apparmor.d"
PROFILE_OURS="$PROFILE_DIR/bwrap"
PROFILE_RESTRICT="$PROFILE_DIR/bwrap-userns-restrict"
DISABLE_DIR="$PROFILE_DIR/disable"

fail() {
  echo "install-bwrap-apparmor: $*" >&2
  exit 1
}

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  fail "must be run as root (for example: sudo scripts/install-bwrap-apparmor.sh)"
fi

# The shipped profile attaches only to the canonical /usr/bin/bwrap path.
if [[ ! -f "$BWRAP" || -L "$BWRAP" || ! -x "$BWRAP" ]]; then
  fail "$BWRAP must be a regular, executable, non-symlink file"
fi
if [[ "$(readlink -f -- "$BWRAP")" != "$BWRAP" ]]; then
  fail "$BWRAP must resolve to itself (no symlinks in its path)"
fi
read -r bwrap_uid bwrap_mode < <(stat -c '%u %a' "$BWRAP")
if [[ "$bwrap_uid" != "0" ]]; then
  fail "$BWRAP must be owned by root (uid 0)"
fi
if (( (8#$bwrap_mode & 8#022) != 0 )); then
  fail "$BWRAP must not be group- or world-writable"
fi
if (( (8#$bwrap_mode & 8#6000) != 0 )); then
  fail "$BWRAP must not be setuid or setgid (a setuid bwrap bypasses the unprivileged probe)"
fi
if [[ ! -x "$RUNUSER" || ! -x "$ENV_BIN" ]]; then
  fail "$RUNUSER and $ENV_BIN are required for an unprivileged probe"
fi

PROBE_USER="${SUDO_USER:-}"
probe_uid=""
if [[ -n "$PROBE_USER" ]] && id -u "$PROBE_USER" >/dev/null 2>&1; then
  probe_uid="$(id -u "$PROBE_USER")"
fi
if [[ -z "$PROBE_USER" || -z "$probe_uid" || "$probe_uid" == "0" ]]; then
  PROBE_USER="nobody"
  if id -u "$PROBE_USER" >/dev/null 2>&1; then
    probe_uid="$(id -u "$PROBE_USER")"
  fi
fi
if [[ -z "$PROBE_USER" || -z "$probe_uid" || "$probe_uid" == "0" ]]; then
  fail "no unprivileged probe user found (SUDO_USER with uid != 0, or nobody)"
fi

probe_bwrap() {
  # Always probe unprivileged with a cleared environment: root (or a setuid
  # binary) bypasses the AppArmor userns restriction and would give a false pass.
  "$RUNUSER" -u "$PROBE_USER" -- "$ENV_BIN" -i "$BWRAP" \
    --unshare-user --unshare-net --disable-userns --assert-userns-disabled \
    --die-with-parent --ro-bind / / -- /usr/bin/true >/dev/null 2>&1
}

check_root_profile_file() {
  local path="$1"
  if [[ ! -f "$path" || -L "$path" ]]; then
    fail "$path must be a regular, non-symlink profile file"
  fi
  local owner mode
  read -r owner mode < <(stat -c '%u %a' "$path")
  if [[ "$owner" != "0" ]]; then
    fail "$path must be owned by root (uid 0)"
  fi
  if (( (8#$mode & 8#022) != 0 )); then
    fail "$path must not be group- or world-writable"
  fi
}

if probe_bwrap; then
  echo "install-bwrap-apparmor: bwrap userns probe already works as $PROBE_USER; no changes needed"
  exit 0
fi

if [[ ! -r "$SYSCTL_FILE" ]]; then
  fail "$SYSCTL_FILE is missing; this host is not using the AppArmor unprivileged-userns restriction, so an AppArmor profile is not the fix"
fi
sysctl_value="$(tr -d '[:space:]' < "$SYSCTL_FILE")"
if [[ "$sysctl_value" != "1" ]]; then
  fail "kernel.apparmor_restrict_unprivileged_userns is '$sysctl_value', not 1; refusing to change anything (this script never writes sysctl values)"
fi
if [[ ! -r "$APPARMOR_ENABLED" ]] || [[ "$(tr -d '[:space:]' < "$APPARMOR_ENABLED")" != "Y" ]]; then
  fail "AppArmor is not enabled in the kernel; this script never changes sysctl values"
fi
if [[ ! -x "$PARSER" ]]; then
  fail "$PARSER is missing; install the apparmor package and retry"
fi

# Disabled profiles still exist as files plus a disable/ link; never overwrite or
# silently re-enable an admin-disabled profile.
for name in bwrap-userns-restrict bwrap; do
  if [[ -e "$DISABLE_DIR/$name" || -L "$DISABLE_DIR/$name" ]]; then
    fail "profile $name is disabled under $DISABLE_DIR; remove that disable entry and load it explicitly before retrying"
  fi
done

profile=""
created=""
if [[ -e "$PROFILE_RESTRICT" || -L "$PROFILE_RESTRICT" ]]; then
  check_root_profile_file "$PROFILE_RESTRICT"
  profile="$PROFILE_RESTRICT"
elif [[ -e "$PROFILE_OURS" || -L "$PROFILE_OURS" ]]; then
  check_root_profile_file "$PROFILE_OURS"
  if [[ ! -f "$PROFILE_SOURCE" ]] || ! cmp -s -- "$PROFILE_SOURCE" "$PROFILE_OURS"; then
    fail "$PROFILE_OURS already exists with different content; refusing to overwrite it. Inspect or remove it explicitly"
  fi
  profile="$PROFILE_OURS"
else
  [[ -f "$PROFILE_SOURCE" && -r "$PROFILE_SOURCE" ]] || fail "shipped profile $PROFILE_SOURCE is missing"
  if ! "$PARSER" -Q -- "$PROFILE_SOURCE" >/dev/null; then
    fail "shipped profile failed parser validation: $PROFILE_SOURCE"
  fi
  tmp="$PROFILE_DIR/.bwrap.peergent.$$"
  trap 'rm -f -- "$tmp"' EXIT
  install -m 0644 -o 0 -g 0 -- "$PROFILE_SOURCE" "$tmp"
  if ! "$PARSER" -Q -- "$tmp" >/dev/null; then
    fail "temporary profile failed parser validation"
  fi
  mv -- "$tmp" "$PROFILE_OURS"
  trap - EXIT
  profile="$PROFILE_OURS"
  created="1"
fi

rollback_new() {
  "$PARSER" -R -- "$profile" >/dev/null 2>&1 || true
  rm -f -- "$profile"
}

if ! "$PARSER" -r -- "$profile" >/dev/null; then
  if [[ -n "$created" ]]; then
    rollback_new
  fi
  fail "apparmor_parser -r failed for $profile"
fi
if ! probe_bwrap; then
  if [[ -n "$created" ]]; then
    rollback_new
    fail "installed profile $profile did not make the bwrap userns probe pass; rolled back the new profile"
  fi
  fail "loaded profile $profile did not make the bwrap userns probe pass; no files were removed"
fi

echo "install-bwrap-apparmor: profile $profile loaded; bwrap userns probe passed as $PROBE_USER (sysctl unchanged: $sysctl_value)"
