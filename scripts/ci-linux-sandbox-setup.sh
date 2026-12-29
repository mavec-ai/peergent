#!/usr/bin/env bash
# CI bootstrap for the strict Linux ACP sandbox on Ubuntu 24.04:
# installs bubblewrap/apparmor, verifies the AppArmor userns restriction is active
# before installing the bwrap profile, starts/waits for the systemd user manager,
# and verifies the full-property containment scope works. Never writes sysctl.
set -euo pipefail

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

fail() {
  echo "ci-linux-sandbox-setup: $*" >&2
  exit 1
}

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SYSCTL_FILE="/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

if ! command -v bwrap >/dev/null 2>&1 || [[ ! -x /usr/sbin/apparmor_parser ]]; then
  sudo apt-get update
  sudo apt-get install -y --no-install-recommends bubblewrap apparmor
fi
for tool in /usr/bin/bwrap /usr/bin/systemd-run /usr/bin/systemctl /usr/sbin/apparmor_parser; do
  [[ -x "$tool" ]] || fail "required tool missing: $tool"
done

# Verify the runner actually exercises the AppArmor profile path on Ubuntu 24.04.
if [[ ! -r "$SYSCTL_FILE" ]]; then
  fail "$SYSCTL_FILE missing; CI must run on a host with the AppArmor userns restriction"
fi
sysctl_value="$(tr -d '[:space:]' < "$SYSCTL_FILE")"
[[ "$sysctl_value" == "1" ]] || fail "expected kernel.apparmor_restrict_unprivileged_userns=1, got '$sysctl_value'"
if /usr/bin/bwrap --unshare-user --unshare-net --disable-userns \
  --assert-userns-disabled --die-with-parent --ro-bind / / -- /usr/bin/true >/dev/null 2>&1; then
  fail "baseline bwrap unexpectedly works before profile installation; cannot verify the AppArmor path"
fi

# Ensure the runner user has a systemd user manager/private socket. systemd-run
# --scope only needs XDG_RUNTIME_DIR=/run/user/<uid>, not a session D-Bus daemon.
RUNNER_USER="$(id -un)"
sudo loginctl enable-linger "$RUNNER_USER" || true
sudo systemctl start "user@$(id -u).service" || true
export XDG_RUNTIME_DIR="/run/user/$(id -u)"
for _ in $(seq 1 50); do
  [[ -S "$XDG_RUNTIME_DIR/systemd/private" ]] && break
  sleep 0.2
done
[[ -S "$XDG_RUNTIME_DIR/systemd/private" ]] || fail "systemd user manager socket did not appear at $XDG_RUNTIME_DIR/systemd/private"

probe_ok=0
for attempt in $(seq 1 10); do
  if /usr/bin/systemd-run --user --scope --quiet --collect \
    --unit="peergent-ci-probe-$$-$attempt.scope" \
    -p MemoryMax=268435456 -p MemorySwapMax=0 -p CPUQuota=25% \
    -p TasksMax=96 -p OOMPolicy=kill -p KillMode=control-group \
    -p RuntimeMaxSec=5 -p TimeoutStopSec=1 -- /usr/bin/true; then
    probe_ok=1
    break
  fi
  sleep 0.5
done
[[ "$probe_ok" == "1" ]] || fail "full-property systemd user scope probe failed"

sudo bash "$SCRIPT_DIR/install-bwrap-apparmor.sh"
sudo bash "$SCRIPT_DIR/install-bwrap-apparmor.sh"

if ! /usr/bin/bwrap --unshare-user --unshare-net --disable-userns \
  --assert-userns-disabled --die-with-parent --ro-bind / / -- /usr/bin/true >/dev/null 2>&1; then
  fail "unprivileged bwrap probe still fails after profile installation"
fi

echo "ci-linux-sandbox-setup: ready (sysctl=$sysctl_value, systemd user scope verified; installer output above identifies the loaded profile)"
