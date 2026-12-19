#!/bin/sh
# UNVERIFIED on a real Mac, and not yet run by CI: see docs/macos.md.
#
# Builds libmastervpn_openvpn.dylib, the OpenVPN 3 Core adapter in
# experiments/openvpn, for Apple silicon with static OpenSSL, LZ4 and Asio
# from a pinned vcpkg (the same pin as packaging/windows/build-openvpn.ps1),
# then runs its portable ABI test when asked. Prints the dylib's path last.
#
#   build-openvpn.sh [--test] [build-dir]   (default target/openvpn-macos)
#
# VCPKG_ROOT may name a vcpkg checkout at the pinned commit; otherwise the
# script clones it into target/vcpkg. Packages come from vcpkg's binary cache
# (VCPKG_DEFAULT_BINARY_CACHE) when their ABI hash matches.
set -eu

# vcpkg release 2026.10.16 (OpenSSL 3.6.5, LZ4 1.10.0, Asio 1.32.0).
VCPKG_COMMIT=9eec002df1cd109f8f104cd966a763daf9751489
TRIPLET=arm64-osx

run_tests=0
if [ "${1:-}" = "--test" ]; then
    run_tests=1
    shift
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
build=${1:-"$root/target/openvpn-macos"}

[ "$(uname -s)" = Darwin ] || { echo "build-openvpn.sh runs on macOS." >&2; exit 1; }
[ "$(uname -m)" = arm64 ] || { echo "build-openvpn.sh builds for Apple silicon (arm64)." >&2; exit 1; }

vcpkg=${VCPKG_ROOT:-"$root/target/vcpkg"}
fresh() {
    rm -rf "$vcpkg"
    git clone --quiet https://github.com/microsoft/vcpkg.git "$vcpkg"
}
[ -d "$vcpkg/.git" ] || fresh
# A clone restored from a cache can refuse the pinned commit ("not our
# ref"); a fresh clone of master contains it.
if ! git -C "$vcpkg" fetch --quiet origin "$VCPKG_COMMIT"; then
    echo "vcpkg at $vcpkg ($(git -C "$vcpkg" remote get-url origin)) refused the fetch; cloning again." >&2
    [ -z "${VCPKG_ROOT:-}" ] || { echo "VCPKG_ROOT is set; not replacing it." >&2; exit 1; }
    fresh
    git -C "$vcpkg" fetch --quiet origin "$VCPKG_COMMIT"
fi
git -C "$vcpkg" checkout --quiet --detach "$VCPKG_COMMIT"
head=$(git -C "$vcpkg" rev-parse HEAD)
[ "$head" = "$VCPKG_COMMIT" ] || { echo "vcpkg is at $head, not the pinned $VCPKG_COMMIT." >&2; exit 1; }
[ -x "$vcpkg/vcpkg" ] || "$vcpkg/bootstrap-vcpkg.sh" -disableMetrics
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
