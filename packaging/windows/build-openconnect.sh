#!/bin/sh
# The part of build-openconnect.ps1 that needs a POSIX shell: builds the patched
# libopenconnect-5.dll and openconnect-helper.exe with the MinGW-w64 GCC on PATH.
#
#   build-openconnect.sh LIBRARIES ARCHIVE WORK
#
# LIBRARIES is vcpkg's installed/<triplet>: static OpenSSL, libxml2 and zlib.
# ARCHIVE is the openconnect release; fetch-source.sh checks its hash. WORK must
# not hold an earlier build; the results are in WORK/out.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 LIBRARIES ARCHIVE WORK" >&2; exit 2; }
helper=$(cd "$(dirname "$0")/../../helpers/openconnect" && pwd)
libraries=$(cd "$1" && pwd)
archive=$2
mkdir -p "$3"
work=$(cd "$3" && pwd)
host=x86_64-w64-mingw32
hardening="-Wl,--dynamicbase,--nxcompat,--high-entropy-va"

"$helper/fetch-source.sh" "$work/source" "$archive"

# Only our libraries: PKG_CONFIG_LIBDIR replaces the default directories.
PKG_CONFIG_LIBDIR="$libraries/lib/pkgconfig:$libraries/share/pkgconfig"
PKG_CONFIG="pkg-config --static"
export PKG_CONFIG_LIBDIR PKG_CONFIG
unset PKG_CONFIG_PATH

# --static makes GCC link libgcc, libssp and winpthread from their archives. It is
# GCC's other name for -static, which libtool would take for itself wherever it
# stands, in CC too, and then build an archive instead of a DLL. pass_all: libtool
# otherwise drops a static library that a DLL needs. No iconv: the compiler's
# archive could bring one that nothing here pins.
"$helper/build-library.sh" "$work/source" "$work/prefix" --build="$host" --host="$host" \
	CC="$host-gcc --static" CFLAGS="-O2 -fstack-protector-strong" LDFLAGS="$hardening" \
	lt_cv_deplibs_check_method=pass_all am_cv_func_iconv=no

mkdir "$work/out"
cd "$helper"
# The import library by its path: -static makes -lopenconnect look for an archive.
"$host-gcc" -static -std=c11 -O2 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 \
	-D__USE_MINGW_ANSI_STDIO=1 -fstack-protector-strong -I "$work/prefix/include" \
	-o "$work/out/openconnect-helper.exe" \
	helper.c platform_windows.c trust_windows.c channel.c forms.c report.c text.c \
	"$work/prefix/lib/libopenconnect.dll.a" -lws2_32 -lcrypt32 "$hardening"
cp "$work/prefix/bin/libopenconnect-5.dll" "$work/out/"
strip --strip-unneeded "$work/out/openconnect-helper.exe" "$work/out/libopenconnect-5.dll"
cp "$work/source/COPYING.LGPL" "$work/out/LICENSE-openconnect.txt"
