#!/bin/sh
# Removes Pyxis: releases traffic protection, stops and removes the
# controller, then deletes the app and its data. Run with sudo.
set -u
LABEL=com.pyxis.controller
BIN=/Library/PrivilegedHelperTools/pyxis-service
HELPER_USER=_pyxisoc

[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
launchctl bootout "system/$LABEL" 2>/dev/null || true
# launchctl returns before the daemon has ended, and the command below refuses
# beside a running one.
waited=0
while launchctl print "system/$LABEL" >/dev/null 2>&1 && [ "$waited" -lt 30 ]; do
  sleep 1
  waited=$((waited + 1))
done
# With the daemon stopped, stop a charon or L2TP service a session left and
# release the pf anchor and the DNS entry.
if [ -x "$BIN" ] && ! "$BIN" macos-restore-networking; then
  echo "Could not release traffic protection; nothing was removed. Retry: sudo $BIN macos-restore-networking" >&2
  launchctl bootstrap system "/Library/LaunchDaemons/$LABEL.plist" 2>/dev/null || true
  exit 1
fi
rm -f "/Library/LaunchDaemons/$LABEL.plist" "$BIN" \
  /Library/PrivilegedHelperTools/pyxis-charon /Library/PrivilegedHelperTools/pyxis-remote-hook \
  /Library/PrivilegedHelperTools/libpyxis_openvpn.dylib
rm -rf /Library/PrivilegedHelperTools/pyxis-strongswan /Library/PrivilegedHelperTools/pyxis-openconnect
# The OpenConnect helper's user: no process may keep a number that is free again.
if dscl . -read "/Users/$HELPER_USER" UniqueID >/dev/null 2>&1; then
  pkill -KILL -U "$HELPER_USER" 2>/dev/null || true
  dscl . -delete "/Users/$HELPER_USER" || echo "Could not delete the user $HELPER_USER." >&2
fi
if dscl . -read "/Groups/$HELPER_USER" PrimaryGroupID >/dev/null 2>&1; then
  dscl . -delete "/Groups/$HELPER_USER" || echo "Could not delete the group $HELPER_USER." >&2
fi
rm -rf /var/run/pyxis "/Library/Application Support/Pyxis" /Library/Logs/Pyxis /Applications/Pyxis.app
pkgutil --forget com.pyxis.controller >/dev/null 2>&1 || true
pkgutil --forget com.pyxis.strongswan >/dev/null 2>&1 || true
pkgutil --forget com.pyxis.openconnect >/dev/null 2>&1 || true
pkgutil --forget app.pyxis.desktop >/dev/null 2>&1 || true
echo "Pyxis was removed. Profiles saved in your user account remain."
