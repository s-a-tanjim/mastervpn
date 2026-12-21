#!/bin/sh
# Builds the strongSwan charon the macOS controller runs for IKEv2, and stages
# it under a package payload root. Run by CI (the protocols job of
# macos-smoke.yml); never on a real Mac: see docs/remote-access.md.
#
#   packaging/macos/build-strongswan.sh <payload root>
#
# Stages, relative to the payload root:
#   Library/PrivilegedHelperTools/mastervpn-charon          charon (GPLv2 or later)
#   Library/PrivilegedHelperTools/mastervpn-remote-hook     the updown hook
#   Library/PrivilegedHelperTools/mastervpn-strongswan/     its libraries, licences,
#                                                           source record and source
#
# charon is a separate program the controller starts; it is not linked into
# MasterVPN. OpenSSL is built static (no shared libraries, no provider modules)
# and linked into charon's libraries. MD4 and DES, which MS-CHAPv2 needs and
# OpenSSL 3 keeps in its legacy provider, come from strongSwan's own plugins.
set -eu

STRONGSWAN_VERSION=5.9.14
STRONGSWAN_SHA256=728027ddda4cb34c67c4cec97d3ddb8c274edfbabdaeecf7e74693b54fc33678
OPENSSL_VERSION=3.0.15
OPENSSL_SHA256=23c666d0edf20f14249b3d8f0368acaee9ab585b09e1de82107c66e1f3ec9533

payload="${1:?usage: build-strongswan.sh <payload root>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$root/target/macos-strongswan"
helpers=/Library/PrivilegedHelperTools
prefix="$helpers/mastervpn-strongswan"
case "$(uname -m)" in
arm64) openssl_target=darwin64-arm64-cc ;;
x86_64) openssl_target=darwin64-x86_64-cc ;;
*) echo "Unsupported architecture." >&2; exit 1 ;;
esac
jobs="$(sysctl -n hw.ncpu)"

# The flags charon is built with; written to the source record as well.
STRONGSWAN_FLAGS="--prefix=$prefix --sysconfdir=$prefix/etc --with-piddir=/var/run/mastervpn \
--enable-monolithic --enable-openssl --disable-gmp \
--enable-libipsec --enable-kernel-libipsec --enable-kernel-pfroute --disable-kernel-netlink \
--enable-vici --enable-updown --disable-stroke --disable-ikev1 \
--enable-eap-identity --enable-eap-mschapv2 --enable-md4 \
--disable-osx-attr --disable-resolve --disable-attr \
--disable-swanctl --disable-pki --disable-load-warning"

fetch() { # url sha256 file
  if [ ! -f "$3" ] || ! echo "$2  $3" | shasum -a 256 -c - >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$3" "$1"
  fi
  echo "$2  $3" | shasum -a 256 -c -
}

rm -rf "$work/build" "$work/openssl"
mkdir -p "$work/build"
fetch "https://download.strongswan.org/strongswan-$STRONGSWAN_VERSION.tar.bz2" "$STRONGSWAN_SHA256" \
  "$work/strongswan-$STRONGSWAN_VERSION.tar.bz2"
fetch "https://www.openssl.org/source/openssl-$OPENSSL_VERSION.tar.gz" "$OPENSSL_SHA256" \
  "$work/openssl-$OPENSSL_VERSION.tar.gz"

# 1. OpenSSL, static, into the work tree only.
tar -xzf "$work/openssl-$OPENSSL_VERSION.tar.gz" -C "$work/build"
(
  cd "$work/build/openssl-$OPENSSL_VERSION"
  ./Configure "$openssl_target" no-shared no-module no-tests \
    --prefix="$work/openssl" --libdir=lib
  make -j"$jobs"
  make install_sw
)

# 2. strongSwan against it.
tar -xjf "$work/strongswan-$STRONGSWAN_VERSION.tar.bz2" -C "$work/build"
(
  cd "$work/build/strongswan-$STRONGSWAN_VERSION"
  # shellcheck disable=SC2086 # the flags are words
  ./configure $STRONGSWAN_FLAGS \
    CPPFLAGS="-I$work/openssl/include" LDFLAGS="-L$work/openssl/lib"
  make -j"$jobs"
  make install DESTDIR="$payload"
)

# 3. The program, the hook, licences and the source record.
staged="$payload$prefix"
install -d -m 755 "$payload$helpers" "$staged/share/licenses" "$staged/share/source"
install -m 755 "$staged/libexec/ipsec/charon" "$payload$helpers/mastervpn-charon"
install -m 755 "$root/packaging/macos/remote-hook" "$payload$helpers/mastervpn-remote-hook"
install -m 644 "$work/build/strongswan-$STRONGSWAN_VERSION/COPYING" "$staged/share/licenses/strongSwan-COPYING"
install -m 644 "$work/build/openssl-$OPENSSL_VERSION/LICENSE.txt" "$staged/share/licenses/OpenSSL-LICENSE.txt"
# The corresponding source of the GPL program travels with it.
install -m 644 "$work/strongswan-$STRONGSWAN_VERSION.tar.bz2" "$staged/share/source/"
cat >"$staged/share/source/SOURCE" <<EOF
mastervpn-charon is strongSwan's charon, unmodified.
strongSwan $STRONGSWAN_VERSION (GPLv2 or later)
  https://download.strongswan.org/strongswan-$STRONGSWAN_VERSION.tar.bz2
  sha256 $STRONGSWAN_SHA256 (included in this directory)
  configure $STRONGSWAN_FLAGS
OpenSSL $OPENSSL_VERSION (Apache-2.0), static
  https://www.openssl.org/source/openssl-$OPENSSL_VERSION.tar.gz
  sha256 $OPENSSL_SHA256
  Configure $openssl_target no-shared no-module no-tests
Build script: packaging/macos/build-strongswan.sh in the MasterVPN repository.
EOF
# Only charon is run; the rest of strongSwan's install is not shipped.
rm -rf "$staged/etc" "$staged/sbin" "$staged/bin" "$staged/share/man" "$staged/share/strongswan"
find "$staged/libexec/ipsec" -type f ! -name charon -exec rm -f {} +
echo "Staged charon under $payload$helpers"
