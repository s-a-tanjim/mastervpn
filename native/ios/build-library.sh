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
# Xcode does not read the shell's profile. CMake comes from Homebrew.
PATH="$HOME/.cargo/bin:$PATH:/opt/homebrew/bin:/usr/local/bin"
export PATH

case "$CONFIGURATION" in
debug | Debug) profile=debug release= ;;
*) profile=release release=--release ;;
esac

# Each time, so that no build ships an engine of older sources; what is up to
# date is not built again. Without Xcode's variables, which are for the
# extension: CMake and vcpkg also build tools for this Mac.
env -i HOME="$HOME" PATH="$PATH" \
  ${TMPDIR+"TMPDIR=$TMPDIR"} ${DEVELOPER_DIR+"DEVELOPER_DIR=$DEVELOPER_DIR"} \
  ${VCPKG_ROOT+"VCPKG_ROOT=$VCPKG_ROOT"} \
  ${VCPKG_DEFAULT_BINARY_CACHE+"VCPKG_DEFAULT_BINARY_CACHE=$VCPKG_DEFAULT_BINARY_CACHE"} \
  packaging/mobile/build-openvpn.sh "$engine"

# With SDKROOT, build scripts would be linked for iOS instead of this Mac.
# shellcheck disable=SC2086 # Empty or an option.
env -u SDKROOT cargo build -p mastervpn-mobile --lib --features openvpn-native --locked --target "$target" $release

mkdir -p "$DERIVED_FILE_DIR"
cp "${CARGO_TARGET_DIR:-target}/$target/$profile/libmastervpn_mobile.a" "$DERIVED_FILE_DIR/"
