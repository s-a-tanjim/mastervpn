#!/usr/bin/env bash
# Builds the Android app; arguments go to `tauri android build`, for example
#   scripts/android/build.sh --debug --apk --target aarch64
# Without a target it builds all that the app is for: aarch64, armv7 (32-bit
# phones) and x86_64. Each gets its OpenVPN engine first
# (packaging/mobile/build-openvpn.sh).
# The Android project is generated, not committed: this makes it when it is
# missing, gives it the app's icon in place of Tauri's, takes out Tauri's offer
# to televisions, and pins the Gradle, the plugins and the libraries it downloads.
set -euo pipefail

# The Gradle that the installed Tauri asks for. Its published checksum:
# https://services.gradle.org/distributions/<file>.sha256
gradle=gradle-9.6.1-bin.zip
gradle_sha256=9c0f7faeeb306cb14e4279a3e084ca6b596894089a0638e68a07c945a32c9e14

targets=()
after_target=
for argument in "$@"; do
  case "$argument" in
  -t | --target) after_target=yes ;;
  --target=*) targets+=("${argument#--target=}") ;;
  -*) after_target= ;;
  *) [[ -z $after_target ]] || targets+=("$argument") ;;
  esac
done
if [[ ${#targets[@]} == 0 ]]; then
  targets=(aarch64 armv7 x86_64)
  set -- "$@" --target "${targets[@]}"
fi

cd "$(dirname "$0")/../.."
for target in "${targets[@]}"; do
  case "$target" in
  aarch64) packaging/mobile/build-openvpn.sh android-arm64 ;;
  armv7) packaging/mobile/build-openvpn.sh android-arm ;;
  x86_64) packaging/mobile/build-openvpn.sh android-x64 ;;
  *)
    echo "The app is built for aarch64, armv7 and x86_64, not for $target." >&2
    exit 2
    ;;
  esac
done

cd apps/desktop
project=src-tauri/gen/android

[[ -d $project ]] || npx tauri android init --ci

# `tauri icon` writes every platform's icons; only Android's are taken, so the
# desktop's in src-tauri/icons stay as they are.
icons=$(mktemp -d)
trap 'rm -rf "$icons"' EXIT
npx tauri icon android-icon.json --output "$icons" > /dev/null
cp -R "$icons/android/." "$project/app/src/main/res/"

# Tauri's manifest offers the app to Android TV, which it is not made for.
manifest=$project/app/src/main/AndroidManifest.xml
sed -i.tv \
  -e '/^ *<!-- AndroidTV support -->$/d' \
  -e '/^ *<uses-feature android:name="android\.software\.leanback" android:required="false" \/>$/d' \
  -e '/^ *<category android:name="android\.intent\.category\.LEANBACK_LAUNCHER" \/>$/d' \
  "$manifest"
rm "$manifest.tv"
if grep -inE 'leanback|television' "$manifest" >&2; then
  echo "$manifest still offers the app to televisions: remove these lines too in $0" >&2
  exit 1
fi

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
npx tauri android build --features openvpn-native "$@" -- --locked
