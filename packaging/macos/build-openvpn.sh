#!/bin/sh
# Run by CI (macos-smoke.yml, release.yml); never on a real Mac: see docs/macos.md.
#
# Builds libmastervpn_openvpn.dylib, the OpenVPN 3 Core adapter in
# experiments/openvpn, for Apple silicon with static OpenSSL, LZ4 and Asio
# from a pinned vcpkg (the same pin as packaging/windows/build-openvpn.ps1),
# then runs its portable ABI test when asked. Prints the dylib's path last.
#
#   build-openvpn.sh [--test] [build-dir]   (default target/openvpn-macos)
#   build-openvpn.sh --vcpkg-only           only prepares vcpkg at the pinned commit
#                                           and prints its directory last
#                                           (build-openconnect.sh uses the same pin)
#
# VCPKG_ROOT may name a vcpkg checkout at the pinned commit; otherwise the
# script clones it into target/vcpkg. Packages come from vcpkg's binary cache
# (VCPKG_DEFAULT_BINARY_CACHE) when their ABI hash matches.
set -eu

# vcpkg of 2026-12-02 (OpenSSL 3.5.10, LZ4 1.11.1, Asio 1.38.2).
# Its OpenSSL is of a long-term support line.
VCPKG_COMMIT=d7174ea7ca8398c3aa270ce7d8e48470913fd71b
TRIPLET=arm64-osx

run_tests=0
vcpkg_only=0
case "${1:-}" in
--test) run_tests=1; shift ;;
--vcpkg-only) vcpkg_only=1; shift ;;
esac
root=$(cd "$(dirname "$0")/../.." && pwd)
build=${1:-"$root/target/openvpn-macos"}

[ "$(uname -s)" = Darwin ] || { echo "build-openvpn.sh runs on macOS." >&2; exit 1; }
[ "$(uname -m)" = arm64 ] || { echo "build-openvpn.sh builds for Apple silicon (arm64)." >&2; exit 1; }

vcpkg=${VCPKG_ROOT:-"$root/target/vcpkg"}
fresh() {
    rm -rf "$vcpkg"
    git clone --quiet https://github.com/microsoft/vcpkg.git "$vcpkg"
}
# Only a repository of its own: a cache can restore target/vcpkg without a
# working .git, and git would then act on this checkout instead.
top=$(git -C "$vcpkg" rev-parse --show-toplevel 2>/dev/null || true)
if [ -z "$top" ] || [ "$top" != "$(cd "$vcpkg" && pwd -P)" ]; then
    [ -z "${VCPKG_ROOT:-}" ] || { echo "VCPKG_ROOT ($vcpkg) is not a git clone." >&2; exit 1; }
    fresh
fi
git -C "$vcpkg" fetch --quiet origin "$VCPKG_COMMIT"
git -C "$vcpkg" checkout --quiet --detach "$VCPKG_COMMIT"
head=$(git -C "$vcpkg" rev-parse HEAD)
[ "$head" = "$VCPKG_COMMIT" ] || { echo "vcpkg is at $head, not the pinned $VCPKG_COMMIT." >&2; exit 1; }
[ -x "$vcpkg/vcpkg" ] || "$vcpkg/bootstrap-vcpkg.sh" -disableMetrics
if [ "$vcpkg_only" = 1 ]; then
    echo "$vcpkg"
    exit 0
fi
"$vcpkg/vcpkg" install --classic --triplet "$TRIPLET" openssl lz4 asio

cmake -S "$root/experiments/openvpn" -B "$build" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=13.0 \
    "-DCMAKE_TOOLCHAIN_FILE=$vcpkg/scripts/buildsystems/vcpkg.cmake" \
    "-DVCPKG_TARGET_TRIPLET=$TRIPLET" -DMVP_OVPN_RUST_TEST=OFF
cmake --build "$build" --parallel
if [ "$run_tests" = 1 ]; then
    ctest --test-dir "$build" --output-on-failure
fi

dylib="$build/libmastervpn_openvpn.dylib"
[ -f "$dylib" ] || { echo "$dylib was not built." >&2; exit 1; }
# Nothing outside the system may be loaded with the controller's rights.
if otool -L "$dylib" | tail -n +2 | awk '{print $1}' | grep -v -e '^/usr/lib/' -e '^/System/Library/' -e '@rpath/libmastervpn_openvpn.dylib' | grep .; then
    echo "$dylib links a library outside the system." >&2
    exit 1
fi
echo "$dylib"
