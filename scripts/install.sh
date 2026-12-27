#!/bin/sh
# Install or update MasterVPN from the latest GitHub release on Linux or macOS.
#
# Release assets this script expects, each listed in SHA256SUMS:
#   mastervpn-<codename>-<arch>.deb        Linux (apt): ubuntu noble/resolute, debian trixie
#   mastervpn-<version>-macos-<arch>.pkg   macOS, arch is arm64 or x86_64
# With a release key, also SHA256SUMS.asc and mastervpn-release-key.gpg.
set -eu

# Fingerprint of the release signing key; empty until there is one.
# MASTERVPN_RELEASE_FINGERPRINT overrides it. When set, Linux requires
# SHA256SUMS.asc from that key (gpgv).
RELEASE_FINGERPRINT=""
# Developer ID team of the signed macOS package; empty while it is unsigned.
# When set, the package must be signed by that team.
MACOS_TEAM_ID=""

downloads=${MASTERVPN_DOWNLOADS:-https://github.com/s-a-tanjim/mastervpn/releases/latest/download}
case "$downloads" in
https://*) proto='=https' ;;
file://*) proto='=file' ;;
*) echo "MASTERVPN_DOWNLOADS must be an https:// or file:// URL." >&2; exit 1 ;;
esac
fingerprint="$(printf '%s' "${MASTERVPN_RELEASE_FINGERPRINT:-$RELEASE_FINGERPRINT}" | tr -d ' ' | tr abcdef ABCDEF)"
case "$fingerprint" in *[!0123456789ABCDEF]*) echo "Invalid release key fingerprint." >&2; exit 1 ;; esac
os="$(uname -s)"
arch="$(uname -m)"

work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"

fetch() { curl -fsSL --proto "$proto" --proto-redir '=https' --tlsv1.2 "$downloads/$1" -o "$1"; }
# Reads SHA256SUMS once into `sums`: what the signature covers is then what
# every later look-up uses, whatever becomes of the file.
fetch_sums() {
  fetch SHA256SUMS
  sums="$(cat SHA256SUMS)"
  [ -n "$fingerprint" ] || return 0
  command -v gpgv >/dev/null ||
    { echo "Install gpgv (sudo apt-get install gpgv) to check the release signature." >&2; exit 1; }
  fetch SHA256SUMS.asc
  fetch mastervpn-release-key.gpg
  mkdir -m 700 gnupg
  # VALIDSIG names the signing key and, last, its primary key.
  printf '%s\n' "$sums" |
    GNUPGHOME="$work/gnupg" gpgv --status-fd 1 --keyring ./mastervpn-release-key.gpg SHA256SUMS.asc - 2>/dev/null |
    awk -v key="$fingerprint" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && ($3 == key || $12 == key) { ok = 1 } END { exit !ok }' ||
    { echo "SHA256SUMS is not signed by the MasterVPN release key $fingerprint." >&2; exit 1; }
}
# Leaves the package's expected hash in `want`.
verify() {
  want="$(printf '%s\n' "$sums" | awk -v name="$1" 'NF == 2 && $2 == name { print tolower($1); n++ } END { if (n != 1) exit 1 }')" ||
    { echo "Expected one $1 entry in SHA256SUMS." >&2; exit 1; }
  if [ "$os" = Darwin ]; then have="$(shasum -a 256 "$1")"; else have="$(sha256sum "$1")"; fi
  if [ "${have%% *}" != "$want" ]; then
    echo "SHA-256 mismatch for $1" >&2
    exit 1
  fi
}

# Run as root with the package on standard input, its name, its SHA-256 and the
# macOS team ID. While sudo waits for the password, any program of this user can
# replace the downloaded file. So root copies it into a directory that only root
# can change, checks that copy and installs that copy.
# shellcheck disable=SC2016 # root's shell expands it
install_as_root='
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 022
cd /
held="$(mktemp -d /var/tmp/mastervpn-install.XXXXXX)"
trap "rm -rf -- \"$held\"" EXIT
chmod 755 "$held"
package="$held/$1"
cat >"$package"
os="$(uname -s)"
if [ "$os" = Darwin ]; then have="$(shasum -a 256 "$package")"; else have="$(sha256sum "$package")"; fi
if [ "${have%% *}" != "$2" ]; then
  echo "$1 changed after it was checked; nothing was installed." >&2
  exit 1
fi
# The package is read: questions go to the terminal, if there is one.
if (exec </dev/tty) 2>/dev/null; then exec </dev/tty; else exec </dev/null; fi
if [ "$os" = Darwin ]; then
  if [ -n "$3" ]; then
    signature="$(pkgutil --check-signature "$package")" || { echo "$1 is not signed." >&2; exit 1; }
    { printf "%s\n" "$signature" | grep -q "Status: signed by a developer certificate issued by Apple" &&
      printf "%s\n" "$signature" | grep -q "^ *1\. Developer ID Installer: .*($3)"; } ||
      { echo "$1 is not signed by the MasterVPN Developer ID (team $3)." >&2; exit 1; }
  fi
  installer -pkg "$package" -target /
else
  # sudo can start this shell in the background of its terminal. When apt-get then
  # uses the terminal, the whole group is stopped, and sudo-rs continues only this
  # shell. So the shell stops itself first, alone, and sudo continues it in the
  # foreground. A sudo-rs that leaves SIGTTIN ignored has no such stop to avoid.
  if [ -t 0 ]; then
    read -r _ _ _ _ group _ _ foreground _ <"/proc/$$/stat"
    if [ "$group" != "$foreground" ]; then kill -TTIN "$$"; fi
  fi
  apt-get install -y "$package"
fi
'
install_package() {
  sudo /bin/sh -c "$install_as_root" install-mastervpn "$1" "$want" "$MACOS_TEAM_ID" <"$1"
}

case "$os" in
Linux)
  command -v apt-get >/dev/null || { echo "MasterVPN ships a .deb; this needs an apt-based distribution." >&2; exit 1; }
  codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")"
  deb_arch="$(dpkg --print-architecture)"
  file="mastervpn-$codename-$deb_arch.deb"
  fetch_sums
  printf '%s\n' "$sums" | grep -q "  $file\$" ||
    { echo "No MasterVPN package for $codename ($deb_arch) in the latest release." >&2; exit 1; }
  fetch "$file"
  verify "$file"
  version="$(dpkg-deb --field "$file" Version)"
  installed="$(dpkg-query -W -f='${Version}' mastervpn 2>/dev/null || true)"
  if [ -n "$installed" ]; then
    if [ "$installed" = "$version" ]; then
      echo "MasterVPN $version is already up to date."
      exit 0
    fi
    if dpkg --compare-versions "$installed" gt "$version"; then
      echo "Installed MasterVPN $installed is newer than release $version."
      exit 0
    fi
    echo "Updating MasterVPN from $installed to $version."
  fi
  # apt resolves the package's dependencies and replaces the earlier master-vpn
  # and mastervpn-controller packages. It refuses to replace the controller
  # while a connection is active; disconnect and rerun.
  install_package "$file"
  echo "Installed MasterVPN $version."
  ;;
Darwin)
  # A shell running under Rosetta reports x86_64 on an Apple silicon Mac.
  if [ "$arch" = x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=arm64; fi
  case "$arch" in arm64 | x86_64) ;; *) echo "No MasterVPN build for $arch." >&2; exit 1 ;; esac
  fetch_sums
  file="$(printf '%s\n' "$sums" | awk -v suffix="-macos-$arch.pkg" '
    NF == 2 && $2 ~ /^mastervpn-[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*-macos-/ &&
      substr($2, length($2) - length(suffix) + 1) == suffix { print $2; n++ }
    END { if (n != 1) exit 1 }')" ||
    { echo "The latest MasterVPN release has no macOS $arch installer yet." >&2; exit 1; }
  version=${file#mastervpn-}
  version=${version%"-macos-$arch.pkg"}
  app=/Applications/MasterVPN.app
  installed="$(defaults read "$app/Contents/Info" CFBundleShortVersionString 2>/dev/null || true)"
  if [ "$installed" = "$version" ]; then
    echo "MasterVPN $version is already up to date."
    exit 0
  fi
  if [ -n "$installed" ]; then
    if [ "$(printf '%s\n%s\n' "$installed" "$version" | sort -V | tail -n 1)" = "$installed" ]; then
      echo "Installed MasterVPN $installed is newer than release $version."
      exit 0
    fi
    echo "Updating MasterVPN from $installed to $version."
  fi
  fetch "$file"
  verify "$file"
  # The package installs the app and the controller (a LaunchDaemon), and refuses
  # to replace the controller while a connection is active: disconnect and rerun.
  install_package "$file"
  echo "Installed MasterVPN $version. Open it from Applications."
  ;;
*)
  echo "No MasterVPN package for $os; on Windows run scripts/install.ps1." >&2
  exit 1
  ;;
esac
