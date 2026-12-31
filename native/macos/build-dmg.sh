#!/usr/bin/env bash
# UNVERIFIED: never run. Outline of the macOS release build: Developer ID
# signing, notarization and DMG. See docs/macos.md.
#
# Required environment (placeholders; never commit real values):
#   PYXIS_DEVELOPER_ID   "Developer ID Application: <Name> (<TEAMID>)"
#   PYXIS_TEAM_ID        10-character Apple team ID
#   PYXIS_APP_PROFILE    Developer ID provisioning profile for app.pyxis.desktop
#   PYXIS_EXT_PROFILE    Developer ID provisioning profile for app.pyxis.desktop.tunnel
#   PYXIS_NOTARY_PROFILE Keychain profile created with
#                            `xcrun notarytool store-credentials`
set -euo pipefail

for name in PYXIS_DEVELOPER_ID PYXIS_TEAM_ID PYXIS_APP_PROFILE \
            PYXIS_EXT_PROFILE PYXIS_NOTARY_PROFILE; do
  if [[ -z "${!name:-}" ]]; then
    echo "Set $name (see the header of this script)." >&2
    exit 1
  fi
done

root="$(cd "$(dirname "$0")/../.." && pwd)"
native="$root/native/macos"
out="$root/target/macos-release"
mkdir -p "$out"

# 1. System extension (needs Xcode, XcodeGen and Go for WireGuardKit).
(cd "$native" && xcodegen generate)
xcodebuild -project "$native/PyxisMac.xcodeproj" -scheme PyxisTunnel \
  -configuration Release -derivedDataPath "$out/xcode" \
  DEVELOPMENT_TEAM="$PYXIS_TEAM_ID" CODE_SIGNING_ALLOWED=NO build
ext="$out/xcode/Build/Products/Release/app.pyxis.desktop.tunnel.systemextension"

# 2. Desktop app via Tauri (links the PyxisApp static library once the
#    Rust side of DesktopBridge exists; not written yet).
(cd "$root/apps/desktop" && npm run tauri build -- --bundles app)
app="$root/target/release/bundle/macos/Pyxis.app"

# 3. Embed the extension and provisioning profiles.
mkdir -p "$app/Contents/Library/SystemExtensions"
rm -rf "$app/Contents/Library/SystemExtensions/$(basename "$ext")"
cp -R "$ext" "$app/Contents/Library/SystemExtensions/"
cp "$PYXIS_EXT_PROFILE" \
  "$app/Contents/Library/SystemExtensions/$(basename "$ext")/Contents/embedded.provisionprofile"
cp "$PYXIS_APP_PROFILE" "$app/Contents/embedded.provisionprofile"

# 4. Sign inside-out with hardened runtime and secure timestamps. Entitlement
#    files contain $(TeamIdentifierPrefix); substitute the real prefix.
expand() { sed "s/\$(TeamIdentifierPrefix)/${PYXIS_TEAM_ID}./g" "$1" > "$2"; }
expand "$native/Extension/PyxisTunnel.entitlements" "$out/extension.entitlements"
expand "$native/App/Pyxis.entitlements" "$out/app.entitlements"
codesign --force --options runtime --timestamp --sign "$PYXIS_DEVELOPER_ID" \
  --entitlements "$out/extension.entitlements" \
  "$app/Contents/Library/SystemExtensions/$(basename "$ext")"
codesign --force --options runtime --timestamp --sign "$PYXIS_DEVELOPER_ID" \
  --entitlements "$out/app.entitlements" "$app"
codesign --verify --strict --deep --verbose=2 "$app"

# 5. DMG, notarization, stapling.
dmg="$out/Pyxis.dmg"
rm -f "$dmg"
hdiutil create -volname Pyxis -srcfolder "$app" -ov -format UDZO "$dmg"
codesign --force --timestamp --sign "$PYXIS_DEVELOPER_ID" "$dmg"
xcrun notarytool submit "$dmg" --keychain-profile "$PYXIS_NOTARY_PROFILE" --wait
xcrun stapler staple "$dmg"
spctl --assess --type open --context context:primary-signature --verbose=2 "$dmg"
echo "Built $dmg"
