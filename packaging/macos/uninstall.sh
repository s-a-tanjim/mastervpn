#!/bin/sh
# Removes MasterVPN: releases traffic protection, stops and removes the
# controller, then deletes the app and its data. Run with sudo.
set -u
LABEL=com.mastervpn.controller
BIN=/Library/PrivilegedHelperTools/mastervpn-service

[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
launchctl bootout "system/$LABEL" 2>/dev/null || true
# With the daemon stopped, release the pf anchor and the DNS entry it may have left.
[ -x "$BIN" ] && "$BIN" macos-restore-networking
rm -f "/Library/LaunchDaemons/$LABEL.plist" "$BIN" /var/log/mastervpn-service.log
rm -rf /var/run/mastervpn "/Library/Application Support/MasterVPN" /Applications/MasterVPN.app
pkgutil --forget com.mastervpn.controller >/dev/null 2>&1 || true
pkgutil --forget app.mastervpn.desktop >/dev/null 2>&1 || true
echo "MasterVPN was removed. Profiles saved in your user account remain."
