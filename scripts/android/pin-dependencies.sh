#!/usr/bin/env bash
# Writes the checksums of all plugins and libraries that Gradle downloads for
# the Android app to verification-metadata.xml, which build.sh hands to Gradle.
# Run it when they changed, after a build.sh that refused them. It trusts what
# it downloads now: review the difference. The file holds the Android build
# tool (aapt2) of the system it ran on, which has to be CI's, Linux on x86-64.
set -euo pipefail

if [[ $(uname -sm) != "Linux x86_64" ]]; then
  echo "Run this on Linux x86_64, as CI builds there." >&2
  exit 1
fi

cd "$(dirname "$0")"
pinned=$PWD/verification-metadata.xml
cd ../../apps/desktop/src-tauri/gen/android
if [[ ! -f tauri.settings.gradle ]]; then
  echo "Run scripts/android/build.sh first: it makes the Gradle project." >&2
  exit 1
fi

# An empty home: Gradle does not record all of what it has already.
GRADLE_USER_HOME=$(mktemp -d)
export GRADLE_USER_HOME
trap 'rm -rf "$GRADLE_USER_HOME"' EXIT

# Without the Rust build, which only the Tauri command can start.
rm -f gradle/verification-metadata.xml
./gradlew --no-daemon --no-configuration-cache --write-verification-metadata sha256 \
  :app:assembleUniversalDebug :app:assembleUniversalRelease \
  :tauri-plugin-mastervpn:testDebugUnitTest :tauri-plugin-mastervpn:lintDebug \
  -x :app:rustBuildUniversalDebug -x :app:rustBuildUniversalRelease
cp gradle/verification-metadata.xml "$pinned"
