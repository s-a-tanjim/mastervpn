#!/usr/bin/env bash
# Builds the Android app; arguments go to `tauri android build`, for example
#   scripts/android/build.sh --debug --apk --target aarch64
# The Android project is generated, not committed: this makes it when it is
# missing, gives it the app's icon in place of Tauri's, and pins the Gradle, the
# plugins and the libraries it downloads.
set -euo pipefail

# The Gradle that the installed Tauri asks for. Its published checksum:
# https://services.gradle.org/distributions/<file>.sha256
gradle=gradle-9.6.1-bin.zip
gradle_sha256=9c0f7faeeb306cb14e4279a3e084ca6b596894089a0638e68a07c945a32c9e14

cd "$(dirname "$0")/../../apps/desktop"
project=src-tauri/gen/android

[[ -d $project ]] || npx tauri android init --ci

# `tauri icon` writes every platform's icons; only Android's are taken, so the
# desktop's in src-tauri/icons stay as they are.
icons=$(mktemp -d)
trap 'rm -rf "$icons"' EXIT
npx tauri icon android-icon.json --output "$icons" > /dev/null
cp -R "$icons/android/." "$project/app/src/main/res/"

# The wrapper compares the file it downloads with the checksum.
wrapper=$project/gradle/wrapper/gradle-wrapper.properties
if ! grep -qxF "distributionUrl=https\\://services.gradle.org/distributions/$gradle" "$wrapper"; then
  echo "$wrapper does not ask for $gradle: pin its new Gradle in $0" >&2
  grep '^distributionUrl=' "$wrapper" >&2 || true
  exit 1
fi
sed -i.unpinned '/^distributionSha256Sum=/d' "$wrapper"
rm "$wrapper.unpinned"
echo "distributionSha256Sum=$gradle_sha256" >> "$wrapper"

# Gradle takes no artifact whose checksum is not in it.
cp ../../scripts/android/verification-metadata.xml "$project/gradle/"

# After `--` for cargo, also for the builds that Gradle starts.
npx tauri android build "$@" -- --locked
