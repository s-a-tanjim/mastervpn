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
# MasterVPN. OpenSSL is built static and linked into charon's libraries, its
# legacy provider included. It supplies the algorithms; strongSwan's own MD4 and
# DES, which MS-CHAPv2 needs, are built as well.
set -eu

# Both releases are signed: the same URL with .sig (strongSwan) or .asc
# (OpenSSL), by the keys with these fingerprints. Checked by hand when the pins
# were set; a new release needs the same check before its SHA-256 goes here.
#   strongSwan  948F158A4E76A27BF3D07532DF42C170B34DBA77
#               https://download.strongswan.org/STRONGSWAN-RELEASE-PGP-KEY
#   OpenSSL     B146647E45A7B33947AB226B2A2C87D161692D40
#               https://openssl-library.org/source/pubkeys.asc
STRONGSWAN_VERSION=6.2.0
STRONGSWAN_SHA256=d67e527b9d5c4293e5f018e58736e2617f51a2c1761665ca1b6ff34cf3a0421c
STRONGSWAN_URL="https://download.strongswan.org/strongswan-$STRONGSWAN_VERSION.tar.bz2"
# The long-term support line, until April 2030.
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"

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
--enable-eap-identity --enable-eap-mschapv2 --enable-md4 --enable-des --disable-compsigs \
--disable-osx-attr --disable-resolve --disable-attr \
--disable-swanctl --disable-pki --disable-load-warning"
STRONGSWAN_CFLAGS="-O2 -fstack-protector-strong"

# charon runs as root, and strongSwan has OpenSSL load its configuration. Its
# directories therefore lie in the installed, root-owned directory, where none of
# them exists, and it is built unable to load a library.
openssl_prefix="$prefix/openssl"
openssl_directory="$openssl_prefix/ssl"
openssl_root="$work/openssl$openssl_prefix"
OPENSSL_FLAGS="no-shared no-dso no-engine no-autoload-config no-apps no-docs no-tests \
--prefix=$openssl_prefix --openssldir=$openssl_directory --libdir=lib"

fetch() { # url sha256 file
  if [ ! -f "$3" ] || ! echo "$2  $3" | shasum -a 256 -c - >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 -o "$3" "$1"
  fi
  echo "$2  $3" | shasum -a 256 -c -
}

rm -rf "$work/build" "$work/openssl"
mkdir -p "$work/build"
fetch "$STRONGSWAN_URL" "$STRONGSWAN_SHA256" \
  "$work/strongswan-$STRONGSWAN_VERSION.tar.bz2"
fetch "$OPENSSL_URL" "$OPENSSL_SHA256" \
  "$work/openssl-$OPENSSL_VERSION.tar.gz"

# 1. OpenSSL, static, into the work tree only.
tar -xzf "$work/openssl-$OPENSSL_VERSION.tar.gz" -C "$work/build"
(
  cd "$work/build/openssl-$OPENSSL_VERSION"
  # shellcheck disable=SC2086 # the flags are words
  ./Configure "$openssl_target" $OPENSSL_FLAGS
  make -j"$jobs"
  make install_sw DESTDIR="$work/openssl"
)

# 2. strongSwan against it.
tar -xjf "$work/strongswan-$STRONGSWAN_VERSION.tar.bz2" -C "$work/build"
(
  cd "$work/build/strongswan-$STRONGSWAN_VERSION"
  # shellcheck disable=SC2086 # the flags are words
  ./configure $STRONGSWAN_FLAGS CFLAGS="$STRONGSWAN_CFLAGS" \
    CPPFLAGS="-I$openssl_root/include" LDFLAGS="-L$openssl_root/lib"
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
  $STRONGSWAN_URL
  sha256 $STRONGSWAN_SHA256 (included in this directory)
  configure $STRONGSWAN_FLAGS CFLAGS="$STRONGSWAN_CFLAGS"
OpenSSL $OPENSSL_VERSION (Apache-2.0), static
  $OPENSSL_URL
  sha256 $OPENSSL_SHA256
  Configure $openssl_target $OPENSSL_FLAGS
Build script: packaging/macos/build-strongswan.sh in the MasterVPN repository.
EOF
# Only charon is run; the rest of strongSwan's install is not shipped.
rm -rf "$staged/etc" "$staged/sbin" "$staged/bin" "$staged/share/man" "$staged/share/strongswan"
find "$staged/libexec/ipsec" -type f ! -name charon -exec rm -f {} +
find "$staged/lib" -type f \( -name '*.a' -o -name '*.la' \) -exec rm -f {} +

# 4. What is staged loads code and configuration only from the system or from
# the installed directory: a path of the build tree or of a home directory is one
# that someone else than root could create on a user's Mac.
binaries="$work/binaries"
find "$staged/lib" "$staged/libexec" "$payload$helpers/mastervpn-charon" -type f >"$binaries"
found_openssl_directory=0
while IFS= read -r binary; do
  strings -a "$binary" >"$work/strings"
  if grep -F -e "$root/" -e /Users/ "$work/strings"; then
    echo "$binary holds the paths above, of the build tree or a home directory." >&2
    exit 1
  fi
  if grep -q -F "$openssl_directory" "$work/strings"; then found_openssl_directory=1; fi
  if { otool -L "$binary" | tail -n +2 | awk '{ print $1 }'
    otool -l "$binary" | awk '$1 == "cmd" { command = $2 } command == "LC_RPATH" && $1 == "path" { print $2 }'
  } | grep -v -e '^/usr/lib/' -e '^/System/Library/' -e "^$prefix/"; then
    echo "$binary loads libraries from the paths above, outside the system and $prefix." >&2
    exit 1
  fi
done <"$binaries"
[ "$found_openssl_directory" = 1 ] ||
  { echo "No staged binary holds OpenSSL's directory, $openssl_directory." >&2; exit 1; }
echo "[ok] $(wc -l <"$binaries" | tr -d ' ') binaries name no path outside the system and $prefix"
echo "Staged charon under $payload$helpers"
