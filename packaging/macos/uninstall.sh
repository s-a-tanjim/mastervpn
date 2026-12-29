#!/bin/sh
# Removes MasterVPN: releases traffic protection, stops and removes the
# controller, then deletes the app and its data. Run with sudo.
set -u
LABEL=com.mastervpn.controller
BIN=/Library/PrivilegedHelperTools/mastervpn-service
HELPER_USER=_mastervpnoc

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
  /Library/PrivilegedHelperTools/mastervpn-charon /Library/PrivilegedHelperTools/mastervpn-remote-hook \
  /Library/PrivilegedHelperTools/libmastervpn_openvpn.dylib
rm -rf /Library/PrivilegedHelperTools/mastervpn-strongswan /Library/PrivilegedHelperTools/mastervpn-openconnect
# The OpenConnect helper's user: no process may keep a number that is free again.
if dscl . -read "/Users/$HELPER_USER" UniqueID >/dev/null 2>&1; then
  pkill -KILL -U "$HELPER_USER" 2>/dev/null || true
  dscl . -delete "/Users/$HELPER_USER" || echo "Could not delete the user $HELPER_USER." >&2
fi
if dscl . -read "/Groups/$HELPER_USER" PrimaryGroupID >/dev/null 2>&1; then
  dscl . -delete "/Groups/$HELPER_USER" || echo "Could not delete the group $HELPER_USER." >&2
fi
rm -rf /var/run/mastervpn "/Library/Application Support/MasterVPN" /Library/Logs/MasterVPN /Applications/MasterVPN.app
pkgutil --forget com.mastervpn.controller >/dev/null 2>&1 || true
pkgutil --forget com.mastervpn.strongswan >/dev/null 2>&1 || true
pkgutil --forget com.mastervpn.openconnect >/dev/null 2>&1 || true
pkgutil --forget app.mastervpn.desktop >/dev/null 2>&1 || true
echo "MasterVPN was removed. Profiles saved in your user account remain."
