#!/bin/sh
# Builds the macOS installer package: the desktop app and the controller, which
# runs as a LaunchDaemon. Built and install-tested by CI; never on a real Mac:
# see docs/macos.md.
#
# Signing is optional. With MASTERVPN_INSTALLER_IDENTITY ("Developer ID
# Installer: <Name> (<TEAMID>)") the package is signed; with
# MASTERVPN_NOTARY_PROFILE (a keychain profile from `xcrun notarytool
# store-credentials`) it is also notarized and stapled. Without them the output
# is marked UNSIGNED: Gatekeeper rejects it when it is opened from the Finder,
# but scripts/install.sh and `sudo installer -pkg` install it.
#
# MASTERVPN_MACOS_CLIENT_REQUIREMENT is the code requirement the controller
# checks callers against (crates/service/src/macos/authorization.rs). A signed
# package requires it, and the app must satisfy it; an empty value is dropped,
# as if unset.
#
# With MASTERVPN_BUNDLE_STRONGSWAN=1 the package also carries strongSwan's
# charon for IKEv2 (build-strongswan.sh), as its own component
# com.mastervpn.strongswan. Without it the controller offers L2TP but not IKEv2.
#
# With MASTERVPN_BUNDLE_OPENVPN=1 the controller component also carries the
# OpenVPN engine, libmastervpn_openvpn.dylib (build-openvpn.sh), beside the
# controller. Without it the controller does not offer OpenVPN.
#
# When build-openconnect.sh has left target/openconnect-stage, the package also
# carries the OpenConnect helper, as its own component com.mastervpn.openconnect.
set -eu

if [ -z "${MASTERVPN_MACOS_CLIENT_REQUIREMENT:-}" ]; then
  # The controller does not build with an empty value.
  unset MASTERVPN_MACOS_CLIENT_REQUIREMENT
  if [ -n "${MASTERVPN_INSTALLER_IDENTITY:-}" ]; then
    echo "A signed package needs MASTERVPN_MACOS_CLIENT_REQUIREMENT, so the controller checks its callers' code signature." >&2
    exit 1
  fi
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
out="$root/target/release-artifacts"
stage="$root/target/macos-pkg"
case "$(uname -m)" in arm64) arch=arm64 ;; x86_64) arch=x86_64 ;; *) echo "Unsupported architecture." >&2; exit 1 ;; esac
version="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$root/apps/desktop/src-tauri/tauri.conf.json")"

# The controller answers only an app that satisfies its requirement, and the
# hardened runtime keeps other code out of one only without these entitlements.
check_signed_app() {
  codesign --verify --strict -R="$MASTERVPN_MACOS_CLIENT_REQUIREMENT" "$1" ||
    { echo "$1 does not satisfy MASTERVPN_MACOS_CLIENT_REQUIREMENT." >&2; exit 1; }
  entitlements="$(codesign --display --entitlements - --xml "$1")" ||
    { echo "The entitlements of $1 cannot be read." >&2; exit 1; }
  for entitlement in com.apple.security.cs.disable-library-validation \
    com.apple.security.cs.allow-dyld-environment-variables com.apple.security.get-task-allow; do
    case "$entitlements" in
      *"$entitlement"*) echo "$1 has the entitlement $entitlement, which lets other code into it." >&2; exit 1 ;;
    esac
  done
}

rm -rf "$stage"
mkdir -p "$stage/controller/Library/PrivilegedHelperTools" "$stage/controller/Library/LaunchDaemons" "$out"

# 1. The controller.
(cd "$root" && cargo build --release --locked -p mastervpn-service)
install -m 755 "$root/target/release/mastervpn-service" "$stage/controller/Library/PrivilegedHelperTools/mastervpn-service"
install -m 755 "$root/packaging/macos/uninstall.sh" "$stage/controller/Library/PrivilegedHelperTools/mastervpn-uninstall.sh"
install -m 644 "$root/packaging/macos/com.mastervpn.controller.plist" "$stage/controller/Library/LaunchDaemons/com.mastervpn.controller.plist"

# 1a. Optional: the OpenVPN engine, loaded by the controller from beside itself.
if [ "${MASTERVPN_BUNDLE_OPENVPN:-0}" = 1 ]; then
  dylib="$("$root/packaging/macos/build-openvpn.sh" | tail -n 1)"
  install -m 755 "$dylib" "$stage/controller/Library/PrivilegedHelperTools/libmastervpn_openvpn.dylib"
fi

# 1b. Optional: strongSwan's charon, a separate GPL program the controller starts.
strongswan_choice=""
strongswan_line=""
strongswan_ref=""
if [ "${MASTERVPN_BUNDLE_STRONGSWAN:-0}" = 1 ]; then
  mkdir -p "$stage/strongswan"
  "$root/packaging/macos/build-strongswan.sh" "$stage/strongswan"
  pkgbuild --root "$stage/strongswan" --identifier com.mastervpn.strongswan --version "$version" \
    --scripts "$root/packaging/macos/strongswan-scripts" --install-location / "$stage/strongswan.pkg"
  strongswan_line='<line choice="com.mastervpn.strongswan"/>'
  strongswan_choice='<choice id="com.mastervpn.strongswan" visible="false"><pkg-ref id="com.mastervpn.strongswan"/></choice>'
  strongswan_ref="<pkg-ref id=\"com.mastervpn.strongswan\" version=\"$version\">strongswan.pkg</pkg-ref>"
fi

# 1c. Optional: the OpenConnect helper, checked against what its build recorded.
# Its preinstall is strongSwan's: no update under a live session.
openconnect_choice=""
openconnect_line=""
openconnect_ref=""
openconnect="$root/target/openconnect-stage"
if [ -d "$openconnect" ]; then
  python3 "$root/packaging/openconnect_payload.py" verify macos "$openconnect" ||
    { echo "$openconnect cannot be packaged: build it again or delete it." >&2; exit 1; }
  installed="$stage/openconnect/Library/PrivilegedHelperTools/mastervpn-openconnect"
  mkdir -p "$installed" "$stage/openconnect-scripts"
  install -m 755 "$openconnect/openconnect-helper" "$openconnect/libopenconnect.5.dylib" "$installed/"
  install -m 644 "$openconnect"/*.txt "$installed/"
  install -m 755 "$root/packaging/macos/strongswan-scripts/preinstall" \
    "$root/packaging/macos/openconnect-scripts/postinstall" "$stage/openconnect-scripts/"
  pkgbuild --root "$stage/openconnect" --identifier com.mastervpn.openconnect --version "$version" \
    --scripts "$stage/openconnect-scripts" --install-location / "$stage/openconnect.pkg"
  openconnect_line='<line choice="com.mastervpn.openconnect"/>'
  openconnect_choice='<choice id="com.mastervpn.openconnect" visible="false"><pkg-ref id="com.mastervpn.openconnect"/></choice>'
  openconnect_ref="<pkg-ref id=\"com.mastervpn.openconnect\" version=\"$version\">openconnect.pkg</pkg-ref>"
fi

# 2. The desktop app.
(cd "$root" && npm ci && npm run tauri --workspace '@mastervpn/desktop' -- build --bundles app)
app="$root/target/release/bundle/macos/MasterVPN.app"
[ -d "$app" ] || { echo "Tauri did not produce $app." >&2; exit 1; }

# 3. Component packages, then one product package.
pkgbuild --root "$stage/controller" --identifier com.mastervpn.controller --version "$version" \
  --scripts "$root/packaging/macos/scripts" --install-location / "$stage/controller.pkg"
# A bundle package is relocatable by default: the installer would treat the copy
# in the build tree as the installed app and skip /Applications. Stage the app
# under a payload root and turn relocation off.
mkdir -p "$stage/app/Applications"
ditto "$app" "$stage/app/Applications/MasterVPN.app"
if [ -n "${MASTERVPN_INSTALLER_IDENTITY:-}" ]; then
  check_signed_app "$stage/app/Applications/MasterVPN.app"
fi
pkgbuild --analyze --root "$stage/app" "$stage/app.plist"
/usr/libexec/PlistBuddy -c "Set :0:BundleIsRelocatable false" "$stage/app.plist"
pkgbuild --root "$stage/app" --component-plist "$stage/app.plist" --identifier app.mastervpn.desktop \
  --version "$version" --install-location / "$stage/app.pkg"
cat > "$stage/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>MasterVPN</title>
  <options customize="never" require-scripts="true" hostArchitectures="$arch"/>
  <choices-outline><line choice="default"><line choice="app.mastervpn.desktop"/>$strongswan_line$openconnect_line<line choice="com.mastervpn.controller"/></line></choices-outline>
  <choice id="default"/>
  <choice id="app.mastervpn.desktop" visible="false"><pkg-ref id="app.mastervpn.desktop"/></choice>
  $strongswan_choice$openconnect_choice
  <choice id="com.mastervpn.controller" visible="false"><pkg-ref id="com.mastervpn.controller"/></choice>
  <pkg-ref id="app.mastervpn.desktop" version="$version">app.pkg</pkg-ref>
  $strongswan_ref$openconnect_ref
  <pkg-ref id="com.mastervpn.controller" version="$version">controller.pkg</pkg-ref>
</installer-gui-script>
XML
name="mastervpn-$version-macos-$arch.pkg"
if [ -n "${MASTERVPN_INSTALLER_IDENTITY:-}" ]; then
  productbuild --distribution "$stage/distribution.xml" --package-path "$stage" \
    --sign "$MASTERVPN_INSTALLER_IDENTITY" "$out/$name"
  if [ -n "${MASTERVPN_NOTARY_PROFILE:-}" ]; then
    xcrun notarytool submit "$out/$name" --keychain-profile "$MASTERVPN_NOTARY_PROFILE" --wait
    xcrun stapler staple "$out/$name"
  fi
  rm -f "$out/UNSIGNED-macos.txt"
else
  productbuild --distribution "$stage/distribution.xml" --package-path "$stage" "$out/$name"
  echo "UNSIGNED: install with scripts/install.sh or sudo installer -pkg; the Finder refuses it. Set MASTERVPN_INSTALLER_IDENTITY to sign." > "$out/UNSIGNED-macos.txt"
fi
echo "Built $out/$name"
