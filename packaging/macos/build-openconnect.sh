#!/bin/sh
# Run by CI (macos-smoke.yml, release.yml); never on a real Mac: see docs/macos.md.
#
# Builds the OpenConnect helper (helpers/openconnect) and its library,
# libopenconnect.5.dylib, for Apple silicon into target/openconnect-stage.
# build-pkg.sh puts the helper into the package when that directory exists.
#
#   build-openconnect.sh [--test]
#
# --test also runs the helper's own tests, among them sign-ins and packets
# against small servers on 127.0.0.1; they need Python's cryptography package.
#
# openconnect's release is pinned in helpers/openconnect/source.env. A copy in
# target/openconnect-downloads (or MASTERVPN_OPENCONNECT_DOWNLOADS) is used if it
# has the right hash. OpenSSL is static, from vcpkg at the commit that
# build-openvpn.sh pins. libxml2, zlib and iconv are macOS's own.
set -eu

TRIPLET=arm64-osx
MACOSX_DEPLOYMENT_TARGET=13.0
export MACOSX_DEPLOYMENT_TARGET

run_tests=0
if [ "${1:-}" = "--test" ]; then
  run_tests=1
  shift
fi
[ $# -eq 0 ] || { echo "usage: $0 [--test]" >&2; exit 2; }
[ "$(uname -s)" = Darwin ] || { echo "build-openconnect.sh runs on macOS." >&2; exit 1; }
[ "$(uname -m)" = arm64 ] || { echo "build-openconnect.sh builds for Apple silicon (arm64)." >&2; exit 1; }

root="$(cd "$(dirname "$0")/../.." && pwd)"
helper="$root/helpers/openconnect"
payload="$root/packaging/openconnect_payload.py"
stage="$root/target/openconnect-stage"
work="$root/target/openconnect-macos"
downloads="${MASTERVPN_OPENCONNECT_DOWNLOADS:-$root/target/openconnect-downloads}"
# No earlier result may stand in for a build that fails.
rm -rf "$stage" "$work"
mkdir -p "$work/pkgconfig" "$downloads"

# 1. The source; fetch-source.sh checks the hash again.
# shellcheck source=/dev/null
. "$helper/source.env"
archive="$downloads/openconnect-$OPENCONNECT_VERSION.tar.gz"
has_pinned_hash() { [ -f "$archive" ] && echo "$OPENCONNECT_SHA256  $archive" | shasum -a 256 -c - >/dev/null 2>&1; }
if ! has_pinned_hash; then
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors -A curl -o "$archive" "$OPENCONNECT_URL"
fi
"$helper/fetch-source.sh" "$work/source" "$archive"

# 2. OpenSSL, and descriptions of macOS's own libraries, which have none.
# PKG_CONFIG_LIBDIR replaces pkg-config's directories, so nothing of Homebrew's
# can be found.
vcpkg="$("$root/packaging/macos/build-openvpn.sh" --vcpkg-only | tail -n 1)"
"$vcpkg/vcpkg" install --classic --triplet "$TRIPLET" openssl
libraries="$vcpkg/installed/$TRIPLET"
sdk="$(xcrun --sdk macosx --show-sdk-path)"
cat >"$work/pkgconfig/libxml-2.0.pc" <<EOF
Name: libxml2
Description: macOS's libxml2
Version: $(sed -n 's/^#define LIBXML_DOTTED_VERSION "\(.*\)"$/\1/p' "$sdk/usr/include/libxml2/libxml/xmlversion.h")
Cflags: -I$sdk/usr/include/libxml2
Libs: -lxml2
EOF
cat >"$work/pkgconfig/zlib.pc" <<EOF
Name: zlib
Description: macOS's zlib
Version: $(sed -n 's/^#define ZLIB_VERSION "\(.*\)"$/\1/p' "$sdk/usr/include/zlib.h")
Libs: -lz
EOF
PKG_CONFIG_LIBDIR="$work/pkgconfig:$libraries/lib/pkgconfig"
PKG_CONFIG="pkg-config --static"
export PKG_CONFIG_LIBDIR PKG_CONFIG
unset PKG_CONFIG_PATH

# 3. The library, then the helper, which takes over the name the library gives
# itself: beside the program that loads it. strchrnul came with macOS 15.4:
# configure finds it in the SDK, but calling it would crash on the older systems
# this is built for, so the library uses its own. The compiler refuses any other
# function that is too new.
prefix="$work/prefix"
"$helper/build-library.sh" "$work/source" "$prefix" ac_cv_func_strchrnul=no \
  CFLAGS="-O2 -fstack-protector-strong -Werror=unguarded-availability-new"
dylib="$prefix/lib/libopenconnect.5.dylib"
install_name_tool -id @loader_path/libopenconnect.5.dylib "$dylib"
# The change broke the linker's signature, without which arm64 loads nothing.
# Ad hoc, as the linker signs the other engines.
codesign --force --sign - "$dylib"
make -C "$helper" PREFIX="$prefix" OUT="$work/out" helper
if [ "$run_tests" = 1 ]; then
  cp "$dylib" "$work/out/"
  make -C "$helper" PREFIX="$prefix" OUT="$work/out" check check-library
fi

# 4. The staging directory.
mkdir "$stage"
install -m 755 "$work/out/openconnect-helper" "$stage/openconnect-helper"
install -m 755 "$dylib" "$stage/libopenconnect.5.dylib"
install -m 644 "$work/source/COPYING.LGPL" "$stage/LICENSE-openconnect.txt"
install -m 644 "$libraries/share/openssl/copyright" "$stage/LICENSE-openssl.txt"
# The helper loads its library from beside itself; all else must be macOS's own.
# otool -L gives one a line: its path, then its versions.
for file in openconnect-helper libopenconnect.5.dylib; do
  if otool -L "$stage/$file" | tail -n +2 | awk '{print $1}' |
    grep -v -e '^/usr/lib/' -e '^/System/Library/' -e '^@loader_path/libopenconnect\.5\.dylib$' | grep .; then
    echo "$file links a library outside the system." >&2
    rm -rf "$stage"
    exit 1
  fi
done
python3 "$payload" record macos "$stage" || { rm -rf "$stage"; exit 1; }
echo "$stage"
