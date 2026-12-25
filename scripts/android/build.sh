#!/usr/bin/env bash
# Builds the Android app; arguments go to `tauri android build`, for example
#   scripts/android/build.sh --debug --apk --target aarch64
# The Android project is generated, not committed: this makes it when it is
# missing, and gives it the app's icon in place of Tauri's.
set -euo pipefail

cd "$(dirname "$0")/../../apps/desktop"
project=src-tauri/gen/android

[[ -d $project ]] || npx tauri android init --ci

# `tauri icon` writes every platform's icons; only Android's are taken, so the
# desktop's in src-tauri/icons stay as they are.
icons=$(mktemp -d)
trap 'rm -rf "$icons"' EXIT
npx tauri icon android-icon.json --output "$icons" > /dev/null
cp -R "$icons/android/." "$project/app/src/main/res/"

npx tauri android build "$@"
