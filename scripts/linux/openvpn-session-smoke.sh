#!/usr/bin/env bash
# Live OpenVPN server and MasterVPN host-policy qualification in private namespaces.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/openvpn-session-smoke.sh [openvpn_guard_lab] [mastervpn-service]' \
    'Run on a disposable Linux VM with OpenVPN 2.6+, OpenSSL, TUN, nftables, iproute2, util-linux, iputils-ping, procps, dbus, systemd-resolved and Python 3.' \
    'Creates fresh network/mount namespaces and private /run and resolver configuration before any mutation.' \
    'Exercises mutual TLS, static/dynamic authentication, approved hostname bootstrap, retry, dual-stack full/split traffic, profile options, an HTTP proxy, web sign-in, DNS blocking, cancellation and recovery.'
  exit 0
fi
python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
[[ $(uname -s) == Linux && $EUID == 0 ]] || fail 'Run this test as root on a disposable Linux VM.'
for tool in unshare mount umount readlink mktemp timeout python3 nft ip ping setpriv sysctl dbus-daemon busctl resolvectl openssl openvpn; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
done
[[ -c /dev/net/tun && -x /usr/lib/systemd/systemd-resolved ]] || fail 'TUN and systemd-resolved are required.'
if [[ ${1:-} != --isolated ]]; then
  [[ $# -le 2 ]] || fail 'Unexpected arguments. See --help.'
  binary=$(readlink -f -- "${1:-target/openvpn/openvpn_guard_lab}")
  service=$(readlink -f -- "${2:-target/debug/mastervpn-service}")
  [[ -x $binary && -x $service ]] || fail 'Build the OpenVPN lab and ordinary service first.'
  # A packaged build finds its engine only beside itself.
  problem=$("$service" --build-info 2>&1 >/dev/null) || fail "$service does not start here: ${problem:-no reason given}. See docs/development.md for the build to pass."
  script=$(readlink -f -- "${BASH_SOURCE[0]}")
  exec unshare --net --mount --propagation private --fork /bin/bash "$script" \
    --isolated "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$binary" "$service"
fi
[[ $# == 5 ]] || fail 'Unexpected isolated arguments.'
[[ $(readlink /proc/self/ns/net) != "$2" && $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || fail 'Network namespace isolation failed.'
[[ $(readlink /proc/self/ns/mnt) != "$3" && $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || fail 'Mount namespace isolation failed.'
binary=$4 service=$5
scripts=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")")
mount --make-rprivate /
mount -t tmpfs -o mode=0755,nosuid,nodev,noexec mastervpn-openvpn-session /run
workdir=$(mktemp -d /run/mastervpn-openvpn-session.XXXXXX)
lab_mounts=()
mount_owned() { mount "$@"; lab_mounts+=("${!#}"); }
cleanup() {
  for pid in ${runner_pid:-} ${dns_pid:-} ${resolver_pid:-} ${bus_pid:-}; do
    kill -TERM "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  ip netns del mvovpn-client >/dev/null 2>&1 || true
  ip netns del mvovpn-server >/dev/null 2>&1 || true
  local unmounted=true
  for ((i=${#lab_mounts[@]}-1; i>=0; i--)); do
    umount -- "${lab_mounts[i]}" >/dev/null 2>&1 || unmounted=false
  done
  [[ $unmounted != true ]] || rm -rf -- "$workdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ip netns add mvovpn-client
ip netns add mvovpn-server
ip -n mvovpn-client link add lan0 type veth peer name peer0
ip -n mvovpn-client link set peer0 netns mvovpn-server
ip -n mvovpn-server link set peer0 name lan0
for side in client server; do
  [[ $side == client ]] && number=1 || number=2
  ip -n "mvovpn-$side" address add "192.0.2.$number/30" dev lan0
  ip -n "mvovpn-$side" -6 address add "2001:db8:0::$number/64" dev lan0 nodad
  ip -n "mvovpn-$side" link set lo up
  ip -n "mvovpn-$side" link set lan0 up
done
ip netns exec mvovpn-client sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.lan0.rp_filter=0
ip -n mvovpn-server address add 203.0.113.9/32 dev lo
ip -n mvovpn-server -6 address add 2001:db8:200::9/128 dev lo nodad
# Learned only by looking up deep.ruled.mastervpn.test (domain-rule cases).
ip -n mvovpn-server address add 203.0.113.10/32 dev lo
ip -n mvovpn-server -6 address add 2001:db8:200::10/128 dev lo nodad
# The HTTP proxy, beside the VPN server it reaches.
ip -n mvovpn-server address add 198.51.100.8/32 dev lo
ip -n mvovpn-client route add 198.51.100.8/32 via 192.0.2.2 dev lan0
# Plaintext fallback routes make the retained-guard checks distinguish blocking
# from mere lack of a route after the nonpersistent TUN disappears.
for address in 10.200.0.1 203.0.113.9 203.0.113.10; do
  ip -n mvovpn-client route add "$address/32" via 192.0.2.2 dev lan0
done
for address in fdc0:200::1 2001:db8:200::9 2001:db8:200::10; do
  ip -n mvovpn-client -6 route add "$address/128" via 2001:db8:0::2 dev lan0
done
# A private bus and resolver prevent this test from contacting host services.
mkdir -p /run/dbus /run/systemd
chmod 0755 /run/dbus /run/systemd
install -d -o systemd-resolve -g systemd-resolve -m 0755 /run/systemd/resolve
touch /run/systemd/resolve/stub-resolv.conf /run/systemd/resolve/resolv.conf
[[ -f /usr/lib/systemd/resolv.conf ]] || fail 'The VM needs the systemd static stub resolver configuration.'
# All /etc writes go to the private tmpfs upper layer; failure stops before ln.
mkdir "$workdir/etc-upper" "$workdir/etc-work"
# The merged /etc takes its root mode from the upper layer; umask 077 would
# otherwise hide /etc from systemd-resolved after it drops to its own user.
chmod 0755 "$workdir/etc-upper"
mount_owned -t overlay -o "lowerdir=/etc,upperdir=$workdir/etc-upper,workdir=$workdir/etc-work" mastervpn-etc /etc
ln -sfn /usr/lib/systemd/resolv.conf /etc/resolv.conf
# The controller's own mode saves its lockdown setting here.
mkdir "$workdir/lib-upper" "$workdir/lib-work"
chmod 0755 "$workdir/lib-upper"
mount_owned -t overlay -o "lowerdir=/var/lib,upperdir=$workdir/lib-upper,workdir=$workdir/lib-work" mastervpn-lib /var/lib
mkdir -p /var/lib/mastervpn
mount_owned -t tmpfs -o mode=0700,nosuid,nodev,noexec mastervpn-state /var/lib/mastervpn
mkdir "$workdir/systemd" "$workdir/empty"
chmod 0755 "$workdir/systemd" "$workdir/empty"
cat > "$workdir/systemd/resolved.conf" <<'RESOLVED'
[Resolve]
DNS=
FallbackDNS=
Domains=
DNSStubListener=yes
DNSOverTLS=no
DNSSEC=no
LLMNR=no
MulticastDNS=no
Cache=no
RESOLVED
chmod 0644 "$workdir/systemd/resolved.conf"
mount_owned --bind "$workdir/systemd" /etc/systemd
for directory in /usr/lib/systemd/resolved.conf.d /usr/local/lib/systemd/resolved.conf.d; do
  [[ ! -d $directory ]] || mount_owned --bind "$workdir/empty" "$directory"
done
cat > "$workdir/bus.conf" <<'BUS'
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
  "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="root"/>
    <allow user="systemd-resolve"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
  </policy>
  <policy user="root"><allow own="*"/></policy>
  <policy user="systemd-resolve"><allow own="org.freedesktop.resolve1"/></policy>
</busconfig>
BUS
env -i PATH="$PATH" dbus-daemon --nofork --config-file="$workdir/bus.conf" > "$workdir/bus.log" 2>&1 &
bus_pid=$!
for _ in {1..100}; do
  [[ -S /run/dbus/system_bus_socket ]] && break
  kill -0 "$bus_pid" 2>/dev/null || fail 'The private bus failed to start.'
  sleep 0.1
done
[[ -S /run/dbus/system_bus_socket ]] || fail 'The private bus did not create its socket.'
chmod 0666 /run/dbus/system_bus_socket
ip netns exec mvovpn-client env -i PATH="$PATH" SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=warning \
  /usr/lib/systemd/systemd-resolved > "$workdir/resolved.log" 2>&1 &
resolver_pid=$!
resolver_ready=false
for _ in {1..100}; do
  if timeout 1s busctl --system get-property org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager ResolvConfMode > "$workdir/resolver.mode" 2>/dev/null; then
    [[ $(< "$workdir/resolver.mode") == 's "static"' ]] || fail 'The private resolver did not recognize its stub configuration.'
    resolver_ready=true
    break
  fi
  kill -0 "$resolver_pid" 2>/dev/null || fail 'The private resolver failed to start.'
  sleep 0.1
done
[[ $resolver_ready == true ]] || fail 'The private resolver did not become ready.'

ip netns exec mvovpn-server python3 "$scripts/dns-fixture.py" serve "$workdir/dns.ready" --counts "$workdir/dns.counts" --names "$workdir/dns.names" > "$workdir/dns.log" 2>&1 &
dns_pid=$!
for _ in {1..100}; do
  [[ -f $workdir/dns.ready ]] && break
  kill -0 "$dns_pid" 2>/dev/null || fail 'The private DNS fixture failed to start.'
  sleep 0.1
done
[[ -f $workdir/dns.ready ]] || fail 'The private DNS fixture did not become ready.'
python3 "$scripts/openvpn-session-smoke.py" "$binary" "$service" "$workdir" &
runner_pid=$!
wait "$runner_pid"
runner_pid=
