#!/bin/sh
# Runs scripts/install.sh against assembled release assets on a disposable
# Linux or macOS runner: installs, checks that the controller runs, runs the
# installer again expecting no change, then removes everything. Needs
# passwordless sudo.
#
#   install-test.sh ASSETS
set -eu

[ $# -eq 1 ] || { echo "Usage: $0 ASSETS" >&2; exit 2; }
root="$(cd "$(dirname "$0")/../.." && pwd)"
MASTERVPN_DOWNLOADS="file://$(cd "$1" && pwd)"
export MASTERVPN_DOWNLOADS
fail() { echo "[FAILED] $*" >&2; exit 1; }
wait_for() {
  i=0
  until eval "$1"; do
    i=$((i + 1)); [ "$i" -le 30 ] || fail "$2"; sleep 1
  done
}

echo "First run"
sh "$root/scripts/install.sh" || fail "install.sh failed"
case "$(uname -s)" in
Linux)
  version="$(dpkg-query -W -f='${Version}' mastervpn)" || fail "the package is not installed"
  wait_for "systemctl is-active --quiet mastervpn" "mastervpn.service is not active: $(systemctl is-active mastervpn || true)"
  ;;
Darwin)
  version="$(defaults read /Applications/MasterVPN.app/Contents/Info CFBundleShortVersionString)" || fail "the app is missing"
  sudo -n launchctl print system/com.mastervpn.controller >/dev/null || fail "launchd did not load the controller"
  wait_for "[ -S /var/run/mastervpn/control.sock ]" "the controller socket never appeared"
  sudo -n /Library/PrivilegedHelperTools/mastervpn-service status | grep -q '"phase": "disconnected"' ||
    fail "the controller does not answer status"
  ;;
*) fail "unsupported system" ;;
esac
echo "[ok] installed $version; the controller runs"

echo "Second run"
second="$(sh "$root/scripts/install.sh" 2>&1)" || fail "the second run failed: $second"
[ "$second" = "MasterVPN $version is already up to date." ] || fail "the second run said: $second"
echo "[ok] $second"

case "$(uname -s)" in
Linux)
  sudo -n apt-get purge -y mastervpn >/dev/null || fail "apt-get purge failed"
  if dpkg-query -W -f='${Status}' mastervpn 2>/dev/null | grep -q installed; then fail "the package is still installed"; fi
  if systemctl cat mastervpn >/dev/null 2>&1; then fail "mastervpn.service remains"; fi
  ;;
Darwin)
  sudo -n /Library/PrivilegedHelperTools/mastervpn-uninstall.sh || fail "uninstall failed"
  [ ! -e /Applications/MasterVPN.app ] || fail "the app remains"
  [ ! -e /Library/PrivilegedHelperTools/mastervpn-service ] || fail "the controller remains"
  if sudo -n launchctl print system/com.mastervpn.controller >/dev/null 2>&1; then fail "launchd still has the controller"; fi
  ;;
esac
echo "[ok] removed"
