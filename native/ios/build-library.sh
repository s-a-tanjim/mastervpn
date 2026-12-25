#!/bin/sh
# Builds the controller's static library for the tunnel extension. Xcode runs
# it (extension.yml) and sets the variables. UNVERIFIED: never run.
set -eu

case "$PLATFORM_NAME" in
iphoneos) target=aarch64-apple-ios ;;
iphonesimulator) target=aarch64-apple-ios-sim ;;
*)
  echo "error: no controller for $PLATFORM_NAME" >&2
  exit 1
  ;;
esac

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
# Xcode does not read the shell's profile.
PATH="$HOME/.cargo/bin:$PATH"
export PATH

case "$CONFIGURATION" in
debug | Debug) profile=debug release= ;;
*) profile=release release=--release ;;
esac

# With SDKROOT, build scripts would be linked for iOS instead of this Mac.
# shellcheck disable=SC2086 # Empty or one flag.
env -u SDKROOT cargo build -p mastervpn-mobile --lib --locked --target "$target" $release

mkdir -p "$DERIVED_FILE_DIR"
cp "${CARGO_TARGET_DIR:-target}/$target/$profile/libmastervpn_mobile.a" "$DERIVED_FILE_DIR/"
