#!/bin/sh
# Collects the release workflow's packages into the release assets that
# scripts/install.sh and scripts/install.ps1 expect, with one SHA256SUMS.
#
#   assemble-assets.sh ARTIFACTS OUTPUT
#
# ARTIFACTS holds one directory per downloaded workflow artifact:
#   build-linux-<image>/<codename>/mastervpn_<version>_<arch>.deb
#                                           -> mastervpn-<codename>-<arch>.deb
#   mastervpn-macos-arm64[-unsigned]/mastervpn-<version>-macos-<arch>.pkg (as is)
#   mastervpn-windows-x64[-unsigned]/mastervpn-<version>-windows-x64.msi (as is)
# Marker files are never copied. scripts/install.sh and scripts/install.ps1 are
# added too, so the release serves the installers it checksums.
set -eu

[ $# -eq 2 ] || { echo "Usage: $0 ARTIFACTS OUTPUT" >&2; exit 2; }
artifacts=$1
out=$2
root="$(cd "$(dirname "$0")/../.." && pwd)"
mkdir -p "$out"

for deb in "$artifacts"/*/*/mastervpn_*.deb; do
  [ -f "$deb" ] || continue
  codename=$(basename "$(dirname "$deb")")
  arch=${deb##*_}
  cp "$deb" "$out/mastervpn-$codename-$arch"
done
for pkg in "$artifacts"/mastervpn-macos-*/mastervpn-*-macos-*.pkg; do
  [ -f "$pkg" ] && cp "$pkg" "$out/"
done
for msi in "$artifacts"/mastervpn-windows-x64*/mastervpn-*-windows-x64.msi; do
  [ -f "$msi" ] && cp "$msi" "$out/"
done

[ -n "$(ls "$out")" ] || { echo "No packages found in $artifacts." >&2; exit 1; }
cp "$root/scripts/install.sh" "$root/scripts/install.ps1" "$out/"
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
(cd "$out" && rm -f SHA256SUMS && $sum -- * > SHA256SUMS.tmp && mv SHA256SUMS.tmp SHA256SUMS)
cat "$out/SHA256SUMS"
