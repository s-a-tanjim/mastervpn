#!/bin/sh
# Builds the patched libopenconnect as a shared library, with OpenSSL and without
# every optional part: no other TLS library, tokens, smart cards, Kerberos, proxy
# discovery, compression or browser.
#
#   build-library.sh SOURCE PREFIX [CONFIGURE-ARGUMENT...]
#
# SOURCE is what fetch-source.sh made. OpenSSL comes from pkg-config: set
# PKG_CONFIG_PATH for one that is not the system's.
set -eu
[ $# -ge 2 ] || { echo "usage: $0 SOURCE PREFIX [CONFIGURE-ARGUMENT...]" >&2; exit 2; }
source=$1
mkdir -p "$2"
prefix=$(cd "$2" && pwd)
shift 2

cd "$source"
# The script is never run: the helper has no device. Configure wants a name.
./configure --prefix="$prefix" --disable-static --disable-maintainer-mode --disable-dependency-tracking \
	--with-openssl --without-gnutls --with-builtin-json --with-vpnc-script=/nonexistent/vpnc-script \
	--without-external-browser --without-lz4 --without-libproxy --without-stoken --without-libpcsclite \
	--without-libpskc --without-gssapi --without-java --disable-nls --disable-docs --disable-vhost-net \
	--disable-dsa-tests "$@"
make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" libopenconnect.la
make install-libLTLIBRARIES install-includeHEADERS
