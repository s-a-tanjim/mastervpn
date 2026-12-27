#!/usr/bin/env bash
# Real host-policy/native approval integration. No server handshake or TUN setup.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/openvpn-guard-smoke.sh [path/to/openvpn_guard_lab]' \
    'Build experiments/openvpn with Rust tests enabled first. Use a disposable Linux VM.' \
    'Requires nftables, iproute2, util-linux, procps, coreutils, dbus, systemd-resolved and Python 3.' \
    'Creates fresh network/mount namespaces, private /run and /etc, and a private system bus and resolver before any mutation.' \
    'Checks real socket approval after host policy verification, then joined cleanup; no VPN handshake.'
  exit 0
fi
python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
[[ $EUID == 0 ]] || fail 'Run this test as root on a disposable Linux VM.'
root=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/../..")
. "$root/scripts/linux/lab-namespace.sh"
lab_require_tools readlink timeout python3
if [[ ${1:-} != --isolated ]]; then
  [[ $# -le 1 ]] || fail 'Unexpected arguments. See --help.'
  binary=$(readlink -f -- "${1:-target/openvpn/openvpn_guard_lab}")
  [[ -x $binary ]] || fail 'Build the OpenVPN guard lab first.'
  script=$(readlink -f -- "${BASH_SOURCE[0]}")
  exec unshare --net --mount --propagation private --fork /bin/bash "$script" \
    --isolated "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$binary"
fi
[[ $# == 4 ]] || fail 'Unexpected isolated arguments.'
[[ $(readlink /proc/self/ns/net) != "$2" && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || fail 'Network namespace isolation failed.'
[[ $(readlink /proc/self/ns/mnt) != "$3" && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || fail 'Mount namespace isolation failed.'
binary=$4
# These settings are private to the newly created network namespace.
sysctl -q -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.lo.rp_filter=0
trap lab_inner_down EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ip link set lo up
# The guard names the user systemd-resolved runs as, which it reads from the bus.
lab_private_up mastervpn-openvpn-lab
trap '"$binary" --recover --owner 1000 >/dev/null 2>&1 || true; lab_inner_down' EXIT
python3 - "$binary" "$root" <<'PY'
import json, pathlib, subprocess, sys, uuid
binary, root = sys.argv[1], pathlib.Path(sys.argv[2])
def capture(*args):
    return json.loads(subprocess.check_output(args, text=True))
def state():
    rules = capture('nft', '-j', 'list', 'ruleset')['nftables']
    return ([v for v in rules if 'metainfo' not in v],
            capture('ip','-j','-4','rule','show'), capture('ip','-j','-6','rule','show'),
            capture('ip','-j','-4','route','show','table','all'), capture('ip','-j','-6','route','show','table','all'))
initial = state()
assert not initial[0], 'The fresh namespace unexpectedly has firewall objects.'
prefix = (root/'experiments/openvpn/fixture.ovpn').read_text().split('<ca>')[0]
ca = (root/'tests/fixtures/openvpn/server-ca.crt').read_text()
for host, protocol in [('198.51.100.1','udp'), ('198.51.100.1','tcp-client'), ('2001:db8::1','udp6'), ('2001:db8::1','tcp6-client')]:
    profile = prefix.replace('198.51.100.1',host).replace('proto udp',f'proto {protocol}') + f'<ca>\n{ca}</ca>\n'
    request = {'profile':profile,'destinations':['0.0.0.0/0','::/0'], 'username':'synthetic-user','password':'synthetic-password'}
    result = subprocess.run(['timeout','--signal=TERM','--kill-after=5','40',binary,'--owner','1000','--profile-id',str(uuid.uuid4()),'--revision','1'],
        input=json.dumps(request), text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    assert [json.loads(line)['event'] for line in result.stdout.splitlines()] == ['transport-approval-queued','protection-released']
    assert not (pathlib.Path('/run/mastervpn-openvpn-transport-lab')/'device.json').exists()
    assert state() == initial, 'Owned firewall cleanup or unchanged routing verification failed.'
print('OpenVPN guard lab: IPv4/IPv6 TCP/UDP approvals, joined cleanup, removed journals, and unchanged routing passed; no handshake tested.')
PY
