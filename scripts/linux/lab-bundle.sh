#!/usr/bin/env bash
# Build one archive with the linux-lab desktop, the lab controllers and their
# launcher, for a disposable VM running the same Ubuntu release as this machine.
set -euo pipefail
fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help || $# -gt 1 ]]; then
  printf '%s\n' 'Usage: bash scripts/linux/lab-bundle.sh [output.tar.gz]' \
    'Builds the OpenVPN and WireGuard lab controllers and the linux-lab desktop, then packs them with' \
    'scripts/linux/desktop-lab.sh into one archive (default: target/mastervpn-lab.tar.gz).' \
    'Needs no root. The VM must run the same Ubuntu release: the binaries use this system'"'"'s libraries.'
  [[ ${1:-} == --help ]] && exit 0 || exit 2
fi

root=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/../..")
output=$(readlink -f -- "${1:-$root/target/mastervpn-lab.tar.gz}")
for tool in cargo cmake npm patchelf objcopy tar; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
done
cd "$root"
[[ -d node_modules ]] || fail 'Run npm ci first.'

printf '%s\n' 'Building the OpenVPN lab controller ...'
cache=target/openvpn/CMakeCache.txt
configured=$(sed -n 's/^CMAKE_COMMAND:INTERNAL=//p' "$cache" 2>/dev/null || true)
if [[ -z $configured || ! -x $configured ]]; then
  # Missing, or configured by a cmake that no longer exists: start clean.
  rm -rf -- "$cache" target/openvpn/CMakeFiles
  cmake -S experiments/openvpn -B target/openvpn -DCMAKE_BUILD_TYPE=Debug
fi
cmake --build target/openvpn --parallel --target openvpn_guard_lab
printf '%s\n' 'Building the WireGuard lab controller ...'
cargo build -p mastervpn-service --locked
printf '%s\n' 'Building the linux-lab desktop ...'
(cd apps/desktop && npm run tauri -- build --debug --no-bundle --features linux-lab)

stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
bundle=$stage/mastervpn-lab
mkdir -p "$bundle/bin" "$bundle/scripts/linux"
for binary in target/openvpn/openvpn_guard_lab target/openvpn/libmastervpn_openvpn.so \
              target/debug/mastervpn-service target/debug/mastervpn-desktop; do
  # Debug builds keep their assertions; only the large debug sections are dropped.
  objcopy --strip-debug "$binary" "$bundle/bin/$(basename -- "$binary")"
done
chmod 0755 "$bundle/bin/openvpn_guard_lab" "$bundle/bin/mastervpn-service" "$bundle/bin/mastervpn-desktop"
chmod 0644 "$bundle/bin/libmastervpn_openvpn.so"
# The build tree's absolute library path does not exist in the VM.
patchelf --set-rpath '$ORIGIN' "$bundle/bin/openvpn_guard_lab"
install -m 0755 scripts/linux/desktop-lab.sh scripts/linux/lab-namespace.sh scripts/linux/lab_machine.py scripts/linux/root_directory.py "$bundle/scripts/linux/"

cat > "$bundle/run.sh" <<'RUN'
#!/usr/bin/env bash
# Start the MasterVPN lab desktop with a lab controller. Run it from a terminal
# in the VM's graphical session, as your ordinary user; it asks for sudo.
set -euo pipefail
here=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
case ${1:-openvpn} in
  openvpn) controller=$here/bin/openvpn_guard_lab ;;
  wireguard) controller=$here/bin/mastervpn-service ;;
  *) printf '%s\n' 'Usage: ./run.sh [openvpn|wireguard]' >&2; exit 2 ;;
esac
exec bash "$here/scripts/linux/desktop-lab.sh" "$controller" "$here/bin/mastervpn-desktop"
RUN
chmod 0755 "$bundle/run.sh"

cat > "$bundle/README.txt" <<README
MasterVPN lab bundle, built $(date -u +%Y-%m-%dT%H:%MZ) on $(lsb_release -ds 2>/dev/null || uname -sr)
from $(git rev-parse --short HEAD 2>/dev/null || echo unknown)$(git diff --quiet 2>/dev/null || echo ' with uncommitted changes').

For a disposable VM running the same Ubuntu release. Experimental: live traffic
protection is not qualified.

Install once in the VM:
  sudo apt-get install -y nftables systemd-resolved dbus iproute2 util-linux \\
    libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 liblz4-1

Unpack on the VM's own disk (not a shared folder), then, from a terminal in
the VM's desktop session, as your ordinary user:
  ./run.sh            OpenVPN profiles
  ./run.sh wireguard  WireGuard profiles

The app and controller run in their own network namespace, which reaches the
internet through NAT; the VM's own network is not changed. Quit the app to
disconnect and clean up. Logs: /var/tmp/mastervpn-desktop-lab/
If an interrupted run leaves state behind:
  sudo ip netns del mvdesk; sudo nft delete table ip mvdesk_nat
README

mkdir -p "$(dirname -- "$output")"
tar -C "$stage" -czf "$output" mastervpn-lab
printf '%s\n' "Bundle: $output ($(du -h -- "$output" | cut -f1))"
