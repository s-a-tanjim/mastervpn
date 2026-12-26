#!/usr/bin/env bash
# Real Linux socket approval and TUN qualification. No authenticated VPN transport.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/openvpn-tun-smoke.sh [path/to/openvpn_tun_test]' \
    'Build experiments/openvpn first. Run only on a disposable Linux VM.' \
    'Requires iproute2, util-linux, coreutils, IPv6, and /dev/net/tun.' \
    'Creates private network/mount namespaces before opening any socket or TUN device.' \
    'Checks socket approval/mark/namespace binding without connecting or sending transport packets.'
  exit 0
fi
[[ $(uname -s) == Linux ]] || fail 'This experiment requires Linux.'
python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
[[ $EUID == 0 ]] || fail 'Run this test as root on a disposable Linux VM.'
for tool in ip unshare readlink timeout; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
done
if [[ ${1:-} != --isolated ]]; then
  [[ $# -le 1 ]] || fail 'Unexpected arguments. See --help.'
  binary=$(readlink -f -- "${1:-target/openvpn/openvpn_tun_test}")
  [[ -x $binary ]] || fail 'Build the OpenVPN experiment before running this test.'
  script=$(readlink -f -- "${BASH_SOURCE[0]}")
  entry_net=$(readlink /proc/self/ns/net)
  entry_mount=$(readlink /proc/self/ns/mnt)
  exec unshare --net --mount --propagation private --fork \
    /bin/bash "$script" --isolated "$entry_net" "$entry_mount" "$binary"
fi
[[ $# == 4 ]] || fail 'Unexpected arguments. See --help.'
[[ $(readlink /proc/self/ns/net) != "$2" ]] || fail 'Network namespace isolation failed.'
[[ $(readlink /proc/self/ns/mnt) != "$3" ]] || fail 'Mount namespace isolation failed.'
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || fail 'Refusing the init network namespace.'
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || fail 'Refusing the init mount namespace.'
[[ -c /dev/net/tun ]] || fail 'The VM must provide /dev/net/tun before this test runs.'
exec timeout --signal=TERM --kill-after=5 30 "$4" --linux-lab
