#!/bin/sh
# Builds the controller's static library for the tunnel extension. Xcode runs
# it (extension.yml) and sets the variables.
set -eu

case "$PLATFORM_NAME" in
iphoneos) target=aarch64-apple-ios engine=ios ;;
iphonesimulator) target=aarch64-apple-ios-sim engine=ios-sim ;;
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

# It is built before Xcode starts, as the app's own library needs it too.
openvpn=
if [ -d "target/openvpn-mobile/$engine/lib" ]; then
  openvpn="--features openvpn-native"
else
  echo "warning: no OpenVPN: packaging/mobile/build-openvpn.sh $engine did not run"
fi

# With SDKROOT, build scripts would be linked for iOS instead of this Mac.
# shellcheck disable=SC2086 # Empty or an option.
env -u SDKROOT cargo build -p mastervpn-mobile --lib --locked --target "$target" $release $openvpn

mkdir -p "$DERIVED_FILE_DIR"
cp "${CARGO_TARGET_DIR:-target}/$target/$profile/libmastervpn_mobile.a" "$DERIVED_FILE_DIR/"
