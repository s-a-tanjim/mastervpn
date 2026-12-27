#!/bin/sh
# Gets the pinned openconnect source, checks it, and applies the patches.
#
#   fetch-source.sh DIR [ARCHIVE]
#
# DIR must not exist; it becomes the patched source tree. ARCHIVE is a copy of the
# release that was downloaded before, such as a CI cache's; it gets the same check.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
. "$here/source.env"
[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: $0 DIR [ARCHIVE]" >&2; exit 2; }
[ ! -e "$1" ] || { echo "$1 exists" >&2; exit 1; }
mkdir -p "$1"
tree=$(cd "$1" && pwd)
trap 'rm -rf "$tree"' EXIT
archive=$tree/source.tar.gz

if [ $# -eq 2 ]; then
	cp "$2" "$archive"
else
	curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
		--connect-timeout 20 --retry 3 --retry-all-errors --user-agent curl --output "$archive" "$OPENCONNECT_URL"
fi
if command -v sha256sum >/dev/null; then
	actual=$(sha256sum "$archive")
else
	actual=$(shasum -a 256 "$archive")
fi
if [ "${actual%% *}" != "$OPENCONNECT_SHA256" ]; then
	echo "this is not openconnect $OPENCONNECT_VERSION: its SHA-256 is not the pinned one" >&2
	exit 1
fi
tar -xzf "$archive" -C "$tree" --strip-components=1
rm "$archive"
for patch in "$here"/patches/*.patch; do
	patch --directory="$tree" --strip=1 --fuzz=0 --forward <"$patch"
done
trap - EXIT
