#!/bin/sh
# Adds the tunnel extension to the Xcode project that `npx tauri ios init`
# generated. Run it after each init; a second run only generates the project
# again. Needs XcodeGen, which init installs. UNVERIFIED: never run.
#
# APPLE_DEVELOPMENT_TEAM signs the extension, as it does the app.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
tauri="$root/apps/desktop/src-tauri"
project="$tauri/gen/apple"
spec="$project/project.yml"
fragment=../../../../../native/ios/extension.yml

fail() {
  echo "$1" >&2
  exit 1
}

[ -f "$spec" ] || fail "Run 'npx tauri ios init' in apps/desktop first."
grep -q '^  mastervpn-desktop_iOS:' "$spec" ||
  fail "The app's target has another name than extension.yml expects."

if ! grep -qF "$fragment" "$spec"; then
  # A second `include` would replace the first.
  ! grep -q '^include:' "$spec" || fail "The project already includes something else."
  printf '\ninclude:\n  - path: %s\n' "$fragment" >>"$spec"
fi

MASTERVPN_VERSION=$(sed -n 's/^  "version": "\([^"]*\)",*$/\1/p' "$tauri/tauri.conf.json")
[ -n "$MASTERVPN_VERSION" ] || fail "tauri.conf.json names no version."
export MASTERVPN_VERSION

cd "$project"
xcodegen generate --spec project.yml
