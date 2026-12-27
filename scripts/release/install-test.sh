#!/bin/sh
# Runs scripts/install.sh against assembled release assets on a disposable
# Linux or macOS runner: installs, checks that the controller runs, runs the
# installer again expecting no change, then removes everything. Needs
# passwordless sudo. On Linux it first signs a copy of SHA256SUMS with a
# throwaway key, as job `sign` does with the release key, and pins that key's
# fingerprint; a release signed by another key must be refused.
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

# Installs on a terminal, with an apt hook that reads a line from it: apt-get must
# have the terminal's foreground, or it is stopped and the installer hangs.
terminal_install() {
  sudo --version | head -n 1
  hook=/etc/apt/apt.conf.d/99mastervpn-install-test
  # shellcheck disable=SC2016 # the hook's shell expands it
  echo 'DPkg::Pre-Invoke { "read -r line </dev/tty && echo terminal-line=$line"; };' | sudo -n tee "$hook" >/dev/null
  result=0
  echo typed | timeout -k 5 "${INSTALL_TIMEOUT:-300}" script -qec "sh '$root/scripts/install.sh'" "$scratch/terminal.log" || result=$?
  sudo -n rm -f "$hook"
  [ "$result" -ne 124 ] && [ "$result" -ne 137 ] || fail "install.sh hung on a terminal"
  [ "$result" -eq 0 ] || fail "install.sh failed"
  grep -q "terminal-line=typed" "$scratch/terminal.log" || fail "apt-get could not read the terminal"
}

if [ "$(uname -s)" = Linux ]; then
  scratch="$(mktemp -d)"
  trap 'GNUPGHOME="$scratch/gnupg" gpgconf --kill gpg-agent 2>/dev/null || :; rm -rf -- "$scratch"' EXIT
  mkdir -m 700 "$scratch/gnupg"
  cp -R "$1" "$scratch/assets"
  test_gpg() { GNUPGHOME="$scratch/gnupg" gpg --batch --quiet --pinentry-mode loopback --passphrase '' "$@"; }
  test_gpg --quick-gen-key 'MasterVPN install test <test@example.invalid>' ed25519 sign 1d
  fingerprint="$(test_gpg --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')"
  test_gpg --armor --detach-sign --output "$scratch/assets/SHA256SUMS.asc" "$scratch/assets/SHA256SUMS"
  test_gpg --export --output "$scratch/assets/mastervpn-release-key.gpg" "$fingerprint"
  MASTERVPN_DOWNLOADS="file://$scratch/assets"

  echo "Another key"
  before="$(dpkg-query -W -f='${Status} ${Version}' mastervpn 2>/dev/null || :)"
  if MASTERVPN_RELEASE_FINGERPRINT=0123456789ABCDEF0123456789ABCDEF01234567 sh "$root/scripts/install.sh"; then
    fail "install.sh accepted a release signed by another key"
  fi
  [ "$(dpkg-query -W -f='${Status} ${Version}' mastervpn 2>/dev/null || :)" = "$before" ] || fail "the package changed"
  echo "[ok] refused a release signed by another key"
  MASTERVPN_RELEASE_FINGERPRINT=$fingerprint
  export MASTERVPN_RELEASE_FINGERPRINT
fi

echo "First run"
if [ "$(uname -s)" = Linux ]; then
  terminal_install
else
  sh "$root/scripts/install.sh" || fail "install.sh failed"
fi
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
