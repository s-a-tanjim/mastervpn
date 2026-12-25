#!/usr/bin/env bash
# The phones' controller and its OpenVPN engine against a real server.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/openvpn-phone-smoke.sh <service tests>' \
    'The service unit tests, built with the feature mobile and the adapter for phones: docs/development.md.' \
    'Run on a disposable Linux VM with OpenVPN 2.6+, OpenSSL, iproute2, util-linux and /dev/net/tun.' \
    'Creates a private network and mount namespace before any server starts.' \
    'Checks packets over UDP and TCP, a lost server, a dynamic challenge and a refused socket.'
  exit 0
fi
[[ $(uname -s) == Linux ]] || fail 'This test requires Linux.'
python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
[[ $EUID == 0 ]] || fail 'Run this test as root on a disposable Linux VM.'
for tool in ip mktemp mount openssl openvpn readlink timeout unshare; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
done
if [[ ${1:-} != --isolated ]]; then
  [[ $# == 1 ]] || fail 'Unexpected arguments. See --help.'
  tests=$(readlink -f -- "$1")
  [[ -x $tests ]] || fail 'Build the service unit tests first. See --help.'
  exec unshare --net --mount --propagation private --fork /bin/bash "$(readlink -f -- "${BASH_SOURCE[0]}")" \
    --isolated "$(readlink /proc/self/ns/net)" "$tests"
fi
[[ $# == 3 ]] || fail 'Unexpected arguments. See --help.'
[[ $(readlink /proc/self/ns/net) != "$2" && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] ||
  fail 'Network namespace isolation failed.'
[[ -c /dev/net/tun ]] || fail 'The VM must provide /dev/net/tun before this test runs.'
mount -t tmpfs -o mode=0700,nosuid,nodev mastervpn-openvpn-phone /mnt
cd /mnt
ip link set lo up
ip address add 192.0.2.1/32 dev lo

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt \
  -days 2 -subj '/CN=Lab CA' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout server.key -out server.csr \
  -subj '/CN=vpn.example.com' 2>/dev/null
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=serverAuth' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 \
  -extfile server.ext 2>/dev/null

# alice needs her password, carol a code after it.
cat > verify <<'VERIFY'
#!/bin/sh
{ read -r username; read -r password; } < "$1"
case "$username $password" in
  'alice secret' | 'carol CRV1::bGFi::123456') exit 0 ;;
  'carol secret') printf 'CRV1:R:bGFi:Y2Fyb2w=:Code' > "$auth_failed_reason_file" ;;
esac
exit 1
VERIFY
chmod 0700 verify

for transport in udp tcp; do
  mkdir "$transport"
  [[ $transport == udp ]] && server=udp client=udp || server=tcp-server client=tcp-client
  cat > "$transport/server.conf" <<SERVER
dev tun
proto $server
local 192.0.2.1
port 1194
topology subnet
server 10.200.0.0 255.255.255.0
ca ../ca.crt
cert ../server.crt
key ../server.key
dh none
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify ../verify via-file
tmp-dir /mnt
data-ciphers AES-256-GCM
keepalive 2 10
push "route 10.200.0.0 255.255.255.0"
push "dhcp-option DNS 10.200.0.1"
push "dhcp-option DOMAIN corp.example"
verb 1
SERVER
  [[ $transport == tcp ]] || echo 'explicit-exit-notify 1' >> "$transport/server.conf"
  {
    printf '%s\n' client 'dev tun' "proto $client" 'remote 192.0.2.1 1194' nobind auth-user-pass \
      'remote-cert-tls server' 'data-ciphers AES-256-GCM' '<ca>'
    cat ca.crt
    echo '</ca>'
  } > "$transport/client.ovpn"
done

MASTERVPN_LIVE_OPENVPN=/mnt timeout --signal=TERM --kill-after=5 180 \
  "$3" --ignored --test-threads=1 mobile::openvpn::tests::live::
