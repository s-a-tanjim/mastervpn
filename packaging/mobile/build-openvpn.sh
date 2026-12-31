#!/usr/bin/env bash
# Builds the OpenVPN 3 Core adapter in experiments/openvpn for a phone, as static
# libraries for the app's own library: OpenSSL, LZ4 and Asio from the vcpkg
# commit of the desktops' builds. Prints the directory of the libraries last.
#
#   build-openvpn.sh <android-arm64|android-arm|android-x64|ios|ios-sim>
#
# The Android targets need NDK_HOME, or without it ANDROID_NDK_HOME, with the NDK
# pinned below; the iOS targets a Mac with Xcode. GitHub's runners build ios-sim
# and link the app and its extension with it. UNVERIFIED: ios, for a device, has
# never been built.
#
# Everything is under target/openvpn-mobile: vcpkg, its binary cache (or
# VCPKG_DEFAULT_BINARY_CACHE, which must exist), Core's source and one directory
# per target. VCPKG_ROOT may name a vcpkg checkout at the pinned commit instead.
set -euo pipefail

# vcpkg of 2026-12-02 (OpenSSL 3.5.10, LZ4 1.11.1, Asio 1.38.2).
# Its OpenSSL is of a long-term support line.
vcpkg_commit=d7174ea7ca8398c3aa270ce7d8e48470913fd71b
# The app's: .github/workflows/check.yml, minSdk, native/ios/extension.yml.
ndk_version=29.0.14206865
android_api=29
ios_version=15.0

target=${1:-}
case "$target" in
android-arm64) triplet=arm64-android-pyxis abi=arm64-v8a clang=aarch64-linux-android ;;
android-arm) triplet=arm-android-pyxis abi=armeabi-v7a clang=armv7a-linux-androideabi ;;
android-x64) triplet=x64-android-pyxis abi=x86_64 clang=x86_64-linux-android ;;
ios) triplet=arm64-ios-pyxis sdk=iphoneos clang=arm64-apple-ios$ios_version ;;
ios-sim) triplet=arm64-ios-simulator-pyxis sdk=iphonesimulator clang=arm64-apple-ios$ios_version-simulator ;;
*)
  echo "usage: $0 <android-arm64|android-arm|android-x64|ios|ios-sim>" >&2
  exit 2
  ;;
esac

mobile=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$mobile/../.." && pwd)
work=$root/target/openvpn-mobile
build=$work/$target/build
lib=$work/$target/lib
mkdir -p "$work"

case "$target" in
android-*)
  # NDK_HOME first: GitHub's images set ANDROID_NDK_HOME to an NDK of their own.
  ndk=${NDK_HOME:-${ANDROID_NDK_HOME:-}}
  if ! grep -qx "Pkg.Revision = $ndk_version" "$ndk/source.properties" 2> /dev/null; then
    echo "NDK_HOME, or without it ANDROID_NDK_HOME, must name the NDK $ndk_version; it is '$ndk'." >&2
    exit 1
  fi
  export ANDROID_NDK_HOME=$ndk # vcpkg's toolchain reads it.
  tools=$(echo "$ndk"/toolchains/llvm/prebuilt/*/bin)
  platform_options=(
    "-DVCPKG_CHAINLOAD_TOOLCHAIN_FILE=$ndk/build/cmake/android.toolchain.cmake"
    "-DANDROID_ABI=$abi" "-DANDROID_PLATFORM=android-$android_api" -DANDROID_STL=c++_static)
  ;;
ios*)
  if [[ $(uname -s) != Darwin ]]; then
    echo "The iOS libraries are built on a Mac." >&2
    exit 1
  fi
  platform_options=(-DCMAKE_SYSTEM_NAME=iOS "-DCMAKE_OSX_SYSROOT=$sdk" -DCMAKE_OSX_ARCHITECTURES=arm64
    "-DCMAKE_OSX_DEPLOYMENT_TARGET=$ios_version" -DCMAKE_CXX_FLAGS=-fstack-protector-strong)
  ;;
esac

# Whether $vcpkg is a checkout at the pinned commit. Its repository is named, as
# git would otherwise answer for the one around a directory without any.
at_pin() {
  [[ -e $vcpkg/.git && $(git --git-dir="$vcpkg/.git" rev-parse --verify --quiet HEAD) == "$vcpkg_commit" ]]
}

vcpkg=${VCPKG_ROOT:-$work/vcpkg}
if [[ -z ${VCPKG_ROOT:-} ]] &&
  ! { at_pin && git --git-dir="$vcpkg/.git" --work-tree="$vcpkg" diff --quiet HEAD; }; then
  # This script's own, so one that is missing, old or damaged (a cache of
  # target/ may keep a part) is made again: the pinned commit, without the
  # history. The packages come back from the binary cache.
  rm -rf "$vcpkg"
  git init --quiet "$vcpkg"
  git -C "$vcpkg" fetch --quiet --depth 1 https://github.com/microsoft/vcpkg.git "$vcpkg_commit"
  git -C "$vcpkg" checkout --quiet --detach FETCH_HEAD
fi
if ! at_pin; then
  echo "$vcpkg is not a vcpkg checkout at the pinned $vcpkg_commit." >&2
  exit 1
fi
[[ -x $vcpkg/vcpkg ]] || "$vcpkg/bootstrap-vcpkg.sh" -disableMetrics
if [[ -z ${VCPKG_DEFAULT_BINARY_CACHE:-} ]]; then
  export VCPKG_DEFAULT_BINARY_CACHE=$work/vcpkg-cache
  mkdir -p "$VCPKG_DEFAULT_BINARY_CACHE"
fi
"$vcpkg/vcpkg" install --classic --disable-metrics --triplet "$triplet" "--overlay-triplets=$mobile/triplets" \
  --clean-buildtrees-after-build --clean-packages-after-build openssl lz4 asio

cmake -S "$root/experiments/openvpn" -B "$build" -DCMAKE_BUILD_TYPE=Release \
  "-DCMAKE_TOOLCHAIN_FILE=$vcpkg/scripts/buildsystems/vcpkg.cmake" "-DVCPKG_TARGET_TRIPLET=$triplet" \
  "-DFETCHCONTENT_BASE_DIR=$work/source" \
  "${platform_options[@]}" -DBUILD_TESTING=OFF
cmake --build "$build" --target pyxis_openvpn --parallel

rm -rf "$lib"
mkdir -p "$lib"
cp "$build/libpyxis_openvpn.a" "$vcpkg/installed/$triplet/lib/"lib{ssl,crypto,lz4}.a "$lib/"

# A program from these libraries and the system's alone: nothing is missing, and
# all of it is for this target.
libraries=("$lib/libpyxis_openvpn.a" "$lib/libssl.a" "$lib/libcrypto.a" "$lib/liblz4.a")
check=$work/$target/link-check
case "$target" in
android-*)
  "$tools/$clang$android_api-clang" -Wall -Werror -I "$root/experiments/openvpn" "$mobile/link-check.c" \
    "${libraries[@]}" -lc++_static -lc++abi -lm -o "$check"
  # libc++_shared.so would have to ship beside the app's library.
  if "$tools/llvm-readelf" --dynamic "$check" | grep NEEDED | grep -v -e '\[libc\.so\]' -e '\[libm\.so\]' -e '\[libdl\.so\]'; then
    echo "The engine needs a library outside the system." >&2
    exit 1
  fi
  ;;
ios*)
  # The linker refuses objects for the other platform, and only warns of those
  # for a newer iOS.
  xcrun --sdk "$sdk" clang -target "$clang" -Wall -Werror -I "$root/experiments/openvpn" "$mobile/link-check.c" \
    "${libraries[@]}" -lc++ -Wl,-fatal_warnings -o "$check"
  ;;
esac

rm "$check"
echo "$lib"
