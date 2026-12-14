#!/bin/sh
# Install or update MasterVPN from the latest GitHub release on Linux or macOS.
#
# Release assets this script expects, each listed in SHA256SUMS:
#   mastervpn-<codename>-<arch>.deb        Linux (apt): ubuntu noble/resolute, debian trixie
#   mastervpn-<version>-macos-<arch>.dmg   macOS, arch is arm64 or x86_64
set -eu

downloads=${MASTERVPN_DOWNLOADS:-https://github.com/s-a-tanjim/mastervpn/releases/latest/download}
os="$(uname -s)"
arch="$(uname -m)"

work="$(mktemp -d)"
trap 'if [ -n "${mount:-}" ]; then hdiutil detach -quiet "$mount" || true; fi; rm -rf -- "$work"' EXIT
cd "$work"

fetch() { curl -fsSL "$downloads/$1" -o "$1"; }
verify() {
  want="$(awk -v name="$1" 'NF == 2 && $2 == name { print tolower($1); n++ } END { if (n != 1) exit 1 }' SHA256SUMS)" ||
    { echo "Expected one $1 entry in SHA256SUMS." >&2; exit 1; }
  if [ "$os" = Darwin ]; then have="$(shasum -a 256 "$1")"; else have="$(sha256sum "$1")"; fi
  if [ "${have%% *}" != "$want" ]; then
    echo "SHA-256 mismatch for $1" >&2
    exit 1
  fi
}

case "$os" in
Linux)
  command -v apt-get >/dev/null || { echo "MasterVPN ships a .deb; this needs an apt-based distribution." >&2; exit 1; }
  codename="$(. /etc/os-release && echo "${VERSION_CODENAME:-}")"
  deb_arch="$(dpkg --print-architecture)"
  file="mastervpn-$codename-$deb_arch.deb"
  fetch SHA256SUMS
  grep -q "  $file\$" SHA256SUMS ||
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
  sudo apt-get install -y "./$file"
  echo "Installed MasterVPN $version."
  ;;
Darwin)
  # A shell running under Rosetta reports x86_64 on an Apple silicon Mac.
  if [ "$arch" = x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=arm64; fi
  case "$arch" in arm64 | x86_64) ;; *) echo "No MasterVPN build for $arch." >&2; exit 1 ;; esac
  fetch SHA256SUMS
  file="$(awk -v suffix="-macos-$arch.dmg" '
    NF == 2 && $2 ~ /^mastervpn-[0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z._+-]*-macos-/ &&
      substr($2, length($2) - length(suffix) + 1) == suffix { print $2; n++ }
    END { if (n != 1) exit 1 }' SHA256SUMS)" ||
    { echo "The latest MasterVPN release has no macOS $arch installer yet." >&2; exit 1; }
  version=${file#mastervpn-}
  version=${version%"-macos-$arch.dmg"}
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
  mount="$work/mount"
  mkdir "$mount"
  hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mount" "$file"
  [ -d "$mount/MasterVPN.app" ] || { echo "$file does not contain MasterVPN.app." >&2; exit 1; }
  # Copy beside the old app first so an interrupted update leaves it in place.
  sudo rm -rf "$app.new"
  sudo ditto "$mount/MasterVPN.app" "$app.new"
  sudo rm -rf "$app"
  sudo mv "$app.new" "$app"
  echo "Installed MasterVPN $version. Open it from Applications."
  ;;
*)
  echo "No MasterVPN package for $os; on Windows run scripts/install.ps1." >&2
  exit 1
  ;;
esac
