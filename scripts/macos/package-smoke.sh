#!/bin/sh
# Installs the built package on a disposable Mac, checks that launchd runs the
# controller and it answers over its socket, then uninstalls and checks that
# nothing is left. Run with passwordless sudo after packaging/macos/build-pkg.sh.
# MASTERVPN_EXPECT_PROTOCOLS ("OpenVPN IKEv2 ..."), when set, names protocols
# the installed controller must offer: a package built with the bundled engines.
set -eu

root="$(cd "$(dirname "$0")/../.." && pwd)"
pkg="$(ls "$root"/target/release-artifacts/mastervpn-*-macos-*.pkg | head -n 1)"
bin=/Library/PrivilegedHelperTools/mastervpn-service
label=com.mastervpn.controller
fail() { echo "[FAILED] $*" >&2; sudo -n tail -n 40 /Library/Logs/MasterVPN/service.log 2>/dev/null || true; exit 1; }

echo "Installing $pkg"
sudo -n installer -pkg "$pkg" -target / >/dev/null || fail "installer failed"
[ -x "$bin" ] || fail "the controller binary is missing"
[ -d /Applications/MasterVPN.app ] || fail "the app is missing"
sudo -n launchctl print "system/$label" >/dev/null || fail "launchd did not load $label"
i=0
until [ -S /var/run/mastervpn/control.sock ]; do
  i=$((i + 1)); [ "$i" -le 30 ] || fail "the controller socket never appeared"; sleep 1
done
status="$(sudo -n "$bin" status)" || fail "status failed"
echo "$status" | grep -q '"phase": "disconnected"' || fail "unexpected status: $status"
sudo -n "$bin" macos-session-active || fail "the installer check reports a session while idle"
for protocol in ${MASTERVPN_EXPECT_PROTOCOLS:-}; do
  # Status also names a protocol it does not offer, among unavailableProtocols.
  echo "$status" | python3 -c 'import json, sys; sys.exit(sys.argv[1] not in json.load(sys.stdin)["supportedProtocols"])' "$protocol" ||
    fail "the controller does not offer $protocol: $status"
done
echo "[ok] installed; launchd runs the controller and it answers"

echo "Reinstalling over the running controller"
sudo -n installer -pkg "$pkg" -target / >/dev/null || fail "update failed"
sudo -n "$bin" status >/dev/null || fail "the updated controller does not answer"
echo "[ok] update"

if [ -d "$root/target/openconnect-stage" ]; then
  helper=/Library/PrivilegedHelperTools/mastervpn-openconnect
  [ -x "$helper/openconnect-helper" ] || fail "the package carries no OpenConnect helper although it was built"
  uid="$(id -u _mastervpnoc)" || fail "the package did not create _mastervpnoc"
  { [ "$uid" -gt 400 ] && [ "$uid" -lt 500 ]; } || fail "_mastervpnoc has the number $uid"
  if id -Gn _mastervpnoc | tr ' ' '\n' | grep -q -x -e admin -e wheel; then fail "_mastervpnoc is an administrator"; fi
  [ "$(dscl . -read /Users/_mastervpnoc UserShell)" = "UserShell: /usr/bin/false" ] || fail "_mastervpnoc has a shell"
  changeable="$(find "$helper" \( ! -user root -o -perm +022 \))"
  [ -z "$changeable" ] || fail "others than root can change $changeable"
  echo "[ok] the OpenConnect helper is root's, and _mastervpnoc is user $uid with no shell"
else
  echo "[SKIP] this package carries no OpenConnect helper"
fi

sudo -n /Library/PrivilegedHelperTools/mastervpn-uninstall.sh
[ ! -e "$bin" ] || fail "the controller binary remains"
[ ! -e /Applications/MasterVPN.app ] || fail "the app remains"
[ ! -e /Library/LaunchDaemons/$label.plist ] || fail "the launch daemon plist remains"
for helper in libmastervpn_openvpn.dylib mastervpn-charon mastervpn-remote-hook mastervpn-strongswan mastervpn-openconnect; do
  [ ! -e "/Library/PrivilegedHelperTools/$helper" ] || fail "$helper remains"
done
if dscl . -read /Users/_mastervpnoc >/dev/null 2>&1; then fail "the user _mastervpnoc remains"; fi
if dscl . -read /Groups/_mastervpnoc >/dev/null 2>&1; then fail "the group _mastervpnoc remains"; fi
[ ! -S /var/run/mastervpn/control.sock ] || fail "the socket remains"
[ ! -e /Library/Logs/MasterVPN ] || fail "the log directory remains"
if sudo -n launchctl print "system/$label" >/dev/null 2>&1; then fail "launchd still has $label"; fi
echo "[ok] uninstall left nothing behind"
