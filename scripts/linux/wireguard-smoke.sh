#!/usr/bin/env bash
# MasterVPN network-policy adapters against an upstream peer in an isolated lab.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }

if [[ ${1:-} == --help ]]; then
  printf '%s\n' 'Usage: sudo bash scripts/linux/wireguard-smoke.sh [path/to/mastervpn-service] [path/to/service-tests]' \
    'Build first with: cargo build -p mastervpn-service --locked' \
    'Run on a disposable Linux VM with wireguard-tools, nftables, systemd-resolved, dbus, iproute2, util-linux, iputils-ping, procps and Python 3.' \
    'Creates private mount/network namespaces before making any network changes.' \
    'An optional service test executable checks resolver notifications against the private bus.' \
    'Set MASTERVPN_DESKTOP=path/to/linux-lab mastervpn-desktop and MASTERVPN_TAURI_DRIVER=path/to/tauri-driver' \
    'to run only the native desktop-to-tunnel scenario (needs Xvfb, dbus and WebKitWebDriver; ordinary UID 1000).'
  exit 0
fi

[[ $(uname -s) == Linux ]] || fail 'This experiment requires Linux.'
python3 "$(dirname -- "${BASH_SOURCE[0]}")/lab_machine.py" "${BASH_SOURCE[0]}"
[[ $EUID == 0 ]] || fail 'Run this test as root on a disposable Linux VM.'
for tool in ip wg nft ping unshare mount readlink mktemp timeout python3 sysctl dbus-daemon busctl resolvectl; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
done

if [[ ${1:-} != --isolated ]]; then
  [[ $# -le 2 ]] || fail 'Unexpected arguments. See --help.'
  binary=$(readlink -f -- "${1:-target/debug/mastervpn-service}")
  [[ -x $binary ]] || fail 'Build mastervpn-service before running this experiment.'
  tests_binary=''
  if [[ -n ${2:-} ]]; then
    tests_binary=$(readlink -f -- "$2")
    [[ -x $tests_binary ]] || fail 'The supplied service test executable is unavailable.'
  fi
  if [[ -n ${MASTERVPN_DESKTOP:-} ]]; then
    MASTERVPN_DESKTOP=$(readlink -f -- "$MASTERVPN_DESKTOP")
    MASTERVPN_TAURI_DRIVER=$(readlink -f -- "${MASTERVPN_TAURI_DRIVER:-}")
    [[ -x $MASTERVPN_DESKTOP && -x $MASTERVPN_TAURI_DRIVER ]] || fail 'The desktop scenario needs MASTERVPN_DESKTOP and MASTERVPN_TAURI_DRIVER executables.'
    for tool in Xvfb dbus-run-session WebKitWebDriver; do
      command -v "$tool" >/dev/null || fail "Missing desktop prerequisite: $tool"
    done
    export MASTERVPN_DESKTOP MASTERVPN_TAURI_DRIVER
  fi
  script=$(readlink -f -- "${BASH_SOURCE[0]}")
  entry_net=$(readlink /proc/self/ns/net)
  entry_mount=$(readlink /proc/self/ns/mnt)
  # The child verifies both namespaces changed before mounting or creating links.
  exec unshare --net --mount --propagation private --fork \
    /bin/bash "$script" --isolated "$entry_net" "$entry_mount" "$binary" "$tests_binary"
fi

[[ $# == 5 && $1 == --isolated ]] || fail 'Unexpected arguments. See --help.'
binary=$4
tests_binary=$5
[[ $(readlink /proc/self/ns/net) != "$2" ]] || fail 'Network namespace isolation failed.'
[[ $(readlink /proc/self/ns/mnt) != "$3" ]] || fail 'Mount namespace isolation failed.'
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || fail 'Refusing to test in the init network namespace.'
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || fail 'Refusing to mount in the init mount namespace.'

mount --make-rprivate /
# /run/netns and ephemeral keys exist only in this private tmpfs mount.
mount -t tmpfs -o mode=0755,nosuid,nodev,noexec mastervpn-lab /run
workdir=$(mktemp -d /run/mastervpn-lab.XXXXXX)
dns_fixture=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/dns-fixture.py")
lab_mounts=()
mount_owned() {
  mount "$@"
  lab_mounts+=("${!#}")
}
cleanup() {
  if [[ -n ${client_pid:-} ]]; then
    kill -TERM "$client_pid" >/dev/null 2>&1 || true
    wait "$client_pid" >/dev/null 2>&1 || true
  fi
  for pid in ${resolver_pid:-} ${dns_pid:-} ${bus_pid:-}; do
    kill -TERM "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  ip netns del mvpn-client >/dev/null 2>&1 || true
  ip netns del mvpn-server >/dev/null 2>&1 || true
  local unmounted=true
  for ((i=${#lab_mounts[@]}-1; i>=0; i--)); do
    umount -- "${lab_mounts[i]}" >/dev/null 2>&1 || unmounted=false
  done
  # A still-mounted upper layer is discarded with this private /run namespace.
  [[ $unmounted != true ]] || rm -rf -- "$workdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ip netns add mvpn-client
ip netns add mvpn-server
ip -n mvpn-client link add lan0 type veth peer name server0
ip -n mvpn-client link set server0 netns mvpn-server
ip -n mvpn-server link set server0 name lan0
ip -n mvpn-client address add 192.0.2.1/30 dev lan0
ip -n mvpn-server address add 192.0.2.2/30 dev lan0
ip -n mvpn-client -6 address add 2001:db8:0::1/64 dev lan0 nodad
ip -n mvpn-server -6 address add 2001:db8:0::2/64 dev lan0 nodad
# This changes only the test namespace. The adapter itself refuses strict RPF
# and never adjusts a host's sysctls; mark-aware RPF support remains pending.
ip netns exec mvpn-client sysctl -qw net.ipv4.conf.all.rp_filter=0 \
  net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.lan0.rp_filter=0

for side in client server; do
  ip -n "mvpn-$side" link set lo up
  ip -n "mvpn-$side" link set lan0 up
  wg genkey > "$workdir/$side.key"
  wg pubkey < "$workdir/$side.key" > "$workdir/$side.pub"
done

ip -n mvpn-server link add wg0 type wireguard
ip netns exec mvpn-server wg set wg0 \
  private-key "$workdir/server.key" listen-port 51820 \
  peer "$(cat "$workdir/client.pub")" \
  allowed-ips 10.200.0.1/32,fdc0:200::1/128 endpoint 192.0.2.1:51820

ip -n mvpn-server address add 10.200.0.2/30 dev wg0
ip -n mvpn-server -6 address add fdc0:200::2/64 dev wg0 nodad
ip -n mvpn-server link set wg0 up
ip -n mvpn-server address add 203.0.113.9/32 dev lo
ip -n mvpn-server -6 address add 2001:db8:200::9/128 dev lo nodad
# A subdomain only a lookup can reveal, for the domain-rule first-packet check.
ip -n mvpn-server address add 203.0.113.10/32 dev lo
ip -n mvpn-server -6 address add 2001:db8:200::10/128 dev lo nodad
# These ordinary routes make protected destinations reachable without WireGuard,
# so failure checks can distinguish a working guard from mere lack of a route.
ip -n mvpn-client route add 203.0.113.9/32 via 192.0.2.2 dev lan0
ip -n mvpn-client route add 10.200.0.2/32 via 192.0.2.2 dev lan0
ip -n mvpn-client -6 route add 2001:db8:200::9/128 via 2001:db8:0::2 dev lan0
ip -n mvpn-client -6 route add fdc0:200::2/128 via 2001:db8:0::2 dev lan0
ip -n mvpn-client route add 203.0.113.10/32 via 192.0.2.2 dev lan0
ip -n mvpn-client -6 route add 2001:db8:200::10/128 via 2001:db8:0::2 dev lan0
# Resolvers a routing map adds: one on the uplink, one behind the tunnel that
# the uplink reaches too, so a lookup leaving the wrong way would be answered,
# and one on the uplink where nobody answers (.54).
ip -n mvpn-server address add 192.0.2.53/32 dev lan0
ip -n mvpn-server address add 203.0.113.53/32 dev lo
for resolver in 203.0.113.53 192.0.2.53 192.0.2.54; do
  ip -n mvpn-client route add "$resolver/32" via 192.0.2.2 dev lan0
done
ip netns exec mvpn-client nft add table inet unrelated_mastervpn_test
# Later than the guard (priority 300): DNS that escapes onto the underlay is counted here.
ip netns exec mvpn-client nft -f - <<'NFT_OBSERVER'
table inet mastervpn_observer {
  counter dns {}
  chain egress {
    type filter hook postrouting priority 400; policy accept;
    oifname "lan0" meta l4proto { tcp, udp } th dport { 53, 853, 5353, 5355 } counter name dns
  }
}
NFT_OBSERVER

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
ip netns exec mvpn-client env -i PATH="$PATH" SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=warning \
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
if [[ -n $tests_binary ]]; then
  timeout 30s ip netns exec mvpn-client "$tests_binary" --ignored --exact \
    wireguard::dns::changes::tests::private_resolver_dns_change_reaches_monitor
fi
ip netns exec mvpn-server python3 "$dns_fixture" serve "$workdir/dns.ready" --counts "$workdir/dns.counts" \
  --also 192.0.2.53 --also 203.0.113.53 > "$workdir/dns.log" 2>&1 &
dns_pid=$!
for _ in {1..100}; do
  [[ -f $workdir/dns.ready ]] && break
  kill -0 "$dns_pid" 2>/dev/null || fail 'The synthetic DNS server failed to start.'
  sleep 0.1
done
[[ -f $workdir/dns.ready ]] || fail 'The synthetic DNS server did not become ready.'
ip -n mvpn-client -j -4 route show table main > "$workdir/main4.before"
ip -n mvpn-client -j -6 route show table main > "$workdir/main6.before"

cat > "$workdir/client.conf" <<EOF
[Interface]
PrivateKey = $(cat "$workdir/client.key")
Address = 10.200.0.1/30, fdc0:200::1/64
DNS = 10.200.0.2, fdc0:200::2
MTU = 1420
ListenPort = 51820

[Peer]
PublicKey = $(cat "$workdir/server.pub")
Endpoint = 192.0.2.2:51820
AllowedIPs = 10.200.0.2/32, fdc0:200::2/128
PersistentKeepalive = 25
EOF
if [[ -n ${MASTERVPN_DESKTOP:-} ]]; then
  # The desktop scenario replaces the adapter checks; it shares this topology only.
  desktop_fixture=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/desktop-smoke.py")
  ip netns exec mvpn-client python3 "$desktop_fixture" "$binary" "$MASTERVPN_DESKTOP" \
    "$MASTERVPN_TAURI_DRIVER" "$workdir/client.conf"
  exit 0
fi
# Development shortcut: MASTERVPN_SMOKE_ONLY=domains runs only the domain-rule
# and exclude-mode checks on this topology. Qualification runs the whole file.
if [[ ${MASTERVPN_SMOKE_ONLY:-} == domains ]]; then
  sed -i 's|AllowedIPs = 10.200.0.2/32, fdc0:200::2/128|AllowedIPs = 0.0.0.0/0, ::/0|' "$workdir/client.conf"
  ip netns exec mvpn-client python3 "$(dirname -- "${BASH_SOURCE[0]}")/domain-rules-smoke.py" "$binary" "$workdir/client.conf"
  exit 0
fi
start_client() {
  local expected_mode=${1:-split}
  local options=()
  [[ -z ${2:-} ]] || options+=("$2")
  # Create the log before forking so the first readiness check cannot race redirection.
  : > "$workdir/client.log"
  ip netns exec mvpn-client "$binary" wireguard-lab "${options[@]}" \
    < "$workdir/client.conf" > "$workdir/client.log" 2> "$workdir/client.error" &
  client_pid=$!
  wait_ready "$expected_mode"
}

# The session log lives in the discarded private /run; show its last state.
report_session() {
  python3 - "$workdir/client.log" >&2 <<'PY_REPORT' || true
import json, sys
from pathlib import Path
snapshots = []
for line in Path(sys.argv[1]).read_text().splitlines():
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get('event') == 'connection':
        value = event['snapshot']
        state = (value['phase'], value['protection'], value.get('failure'), value.get('retryCount'))
        if not snapshots or snapshots[-1] != state:
            snapshots.append(state)
for phase, protection, failure, retries in snapshots[-6:]:
    print(f'Session: {phase}, protection {protection}, failure {failure}, retries {retries}')
PY_REPORT
}
wait_ready() {
  local expected_mode=$1 previous_interface=${2:-}
  interface=
  for _ in {1..100}; do
    interface=$(python3 - "$workdir/client.log" "$previous_interface" <<'PY'
import json, re, sys
from pathlib import Path
for line in reversed(Path(sys.argv[1]).read_text().splitlines()):
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get('event') == 'ready' and event.get('interface') != sys.argv[2]:
        name = event['interface']
        assert re.fullmatch(r'mvpn[0-9a-f]{11}', name)
        print(name)
        break
PY
  )
    [[ -n $interface ]] && break
    if ! kill -0 "$client_pid" 2>/dev/null; then
      cat "$workdir/client.error" >&2
      report_session
      fail 'MasterVPN device setup failed.'
    fi
    sleep 0.1
  done
  [[ -n $interface ]] || fail 'MasterVPN did not report its device in time.'
  routing_table=$(python3 - "$workdir/client.log" "$expected_mode" <<'PY_TABLE'
import json, sys
from pathlib import Path
for line in reversed(Path(sys.argv[1]).read_text().splitlines()):
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get('event') == 'ready':
        table = event['routingTable']
        assert event['fullTunnelRoutes'] == (sys.argv[2] == 'full'), 'Unexpected routing mode'
        assert isinstance(table, int) and table & 0xff000000 == 0x6d000000
        print(table)
        break
PY_TABLE
)
  [[ $routing_table =~ ^[0-9]+$ ]] || fail 'No routing table was reported.'
  firewall_table=$(python3 - "$workdir/client.log" <<'PY_FIREWALL'
import json, re, sys
from pathlib import Path
for line in reversed(Path(sys.argv[1]).read_text().splitlines()):
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get('event') == 'ready':
        name = event['firewallTable']
        assert re.fullmatch(r'mvpn_[0-9a-f]{32}', name)
        print(name)
        break
PY_FIREWALL
)
  [[ -n $firewall_table ]] || fail 'No traffic guard was reported.'
}

check_firewall_removed() {
  ip netns exec mvpn-client nft -j list ruleset > "$workdir/firewall.json"
  python3 - "$workdir/firewall.json" "$1" <<'PY_FIREWALL_REMOVED'
import json, sys
from pathlib import Path
tables = [obj['table']['name'] for obj in json.loads(Path(sys.argv[1]).read_text())['nftables'] if 'table' in obj]
assert sys.argv[2] not in tables, 'Owned traffic guard remains after explicit release'
assert 'unrelated_mastervpn_test' in tables, 'Unrelated firewall table was removed'
PY_FIREWALL_REMOVED
}

wait_connection() {
  local expected=$1 retries=${2:-0} matched=false
  for _ in {1..200}; do
    if python3 - "$workdir/client.log" "$expected" "$retries" <<'PY_CONNECTION'
import json, sys
from pathlib import Path
snapshots = []
for line in Path(sys.argv[1]).read_text().splitlines():
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        continue
    if event.get('event') == 'connection':
        snapshots.append(event['snapshot'])
ready = snapshots and snapshots[-1]['phase'] == sys.argv[2] and snapshots[-1]['retryCount'] >= int(sys.argv[3])
if ready and sys.argv[2] == 'connected':
    assert snapshots[-1]['protection'] == 'enforcing'
sys.exit(0 if ready else 1)
PY_CONNECTION
    then
      matched=true
      break
    fi
    if ! kill -0 "$client_pid" 2>/dev/null; then
      cat "$workdir/client.error" >&2
      report_session
      fail 'The lifecycle session stopped before the expected state.'
    fi
    sleep 0.1
  done
  [[ $matched == true ]] || { report_session; fail 'The lifecycle session did not reach the expected state.'; }
}

blocked_ping() {
  local status=0
  timeout 5s ip netns exec mvpn-client ping "$1" -c 1 -W 2 "$2" >/dev/null 2>&1 || status=$?
  [[ $status == 1 ]] || fail "Protected traffic was not blocked as expected (status $status)."
}

dns_query() {
  timeout 4s ip netns exec mvpn-client python3 "$dns_fixture" query "$@"
}

underlay_dns_packets() {
  ip netns exec mvpn-client nft -j list counter inet mastervpn_observer dns \
    | python3 -c 'import json, sys; print(next(o["counter"]["packets"] for o in json.load(sys.stdin)["nftables"] if "counter" in o))'
}

check_dns() {
  local mode=$1 before
  dns_query 127.0.0.53 --record A
  dns_query 127.0.0.53 --record AAAA
  timeout 10s ip netns exec mvpn-client python3 - <<'PY_SYSTEM_DNS'
import socket
addresses = {record[4][0] for record in socket.getaddrinfo('probe.mastervpn.test', None)}
assert {'10.200.0.2', 'fdc0:200::2'} <= addresses, 'System DNS did not use the tunnel resolver'
PY_SYSTEM_DNS
  for server in 10.200.0.2 fdc0:200::2; do
    dns_query "$server"
    dns_query "$server" --tcp
  done
  before=$(underlay_dns_packets)
  for server in 192.0.2.2 2001:db8:0::2; do
    for port in 53 853 5353 5355; do
      if [[ $mode == split ]]; then
        dns_query "$server" --port "$port" --blocked
        dns_query "$server" --port "$port" --tcp --blocked
      else
        # Full routing carries these underlay addresses through the tunnel, where the
        # peer may answer; only the underlay counter below decides whether DNS escaped.
        dns_query "$server" --port "$port" --blocked >/dev/null 2>&1 || true
        dns_query "$server" --port "$port" --tcp --blocked >/dev/null 2>&1 || true
      fi
    done
  done
  [[ $(underlay_dns_packets) == "$before" ]] || fail 'Off-tunnel DNS escaped onto the underlay.'
}

check_route() {
  local family=$1 destination=$2 expected=$3
  ip -n mvpn-client -j "$family" route get "$destination" > "$workdir/lookup.json"
  python3 - "$workdir/lookup.json" "$expected" <<'PY_ROUTE'
import json, sys
from pathlib import Path
route = json.loads(Path(sys.argv[1]).read_text())[0]
assert route['dev'] == sys.argv[2], 'The kernel selected the wrong output interface'
PY_ROUTE
}

check_removed_routes() {
  local table=$1
  for family in -4 -6; do
    ip -n mvpn-client -j "$family" rule show > "$workdir/rules.json"
    ip -n mvpn-client -j "$family" route show table all > "$workdir/routes.json"
    python3 - "$workdir/rules.json" "$workdir/routes.json" "$table" <<'PY_REMOVED'
import json, sys
from pathlib import Path
for path in sys.argv[1:3]:
    assert not any(str(item.get('table')) == sys.argv[3] for item in json.loads(Path(path).read_text())), 'Owned routing objects remain after cleanup'
PY_REMOVED
  done
}

check_main_routes() {
  ip -n mvpn-client -j -4 route show table main > "$workdir/main4.after"
  ip -n mvpn-client -j -6 route show table main > "$workdir/main6.after"
  python3 - "$workdir" <<'PY_MAIN'
import json, sys
from pathlib import Path
directory = Path(sys.argv[1])
for family in (4, 6):
    before = json.loads((directory / f'main{family}.before').read_text())
    after = json.loads((directory / f'main{family}.after').read_text())
    assert sorted(before, key=str) == sorted(after, key=str), 'The main routing table changed'
PY_MAIN
}

crash_client() {
  kill -KILL "$client_pid"
  local status=0
  wait "$client_pid" 2>/dev/null || status=$?
  client_pid=
  [[ $status == 137 ]] || fail "Expected SIGKILL, got status $status."
  [[ -s /run/mastervpn-wireguard-lab/device.json ]] || fail 'Crash lost the ownership journal.'
}

# Existing policy must be rejected without creating an interface or replacing it.
ip -n mvpn-client rule add priority 9000 table main
conflict_status=0
timeout 15s ip netns exec mvpn-client "$binary" wireguard-lab < "$workdir/client.conf" \
  > "$workdir/conflict.log" 2> "$workdir/conflict.error" || conflict_status=$?
[[ $conflict_status == 1 ]] || fail 'Conflicting policy was not rejected promptly.'
case $(< "$workdir/conflict.error") in
  'The existing routing policy conflicts'*) ;;
  *) fail 'Routing preflight failed for an unexpected reason.' ;;
esac
[[ ! -e /run/mastervpn-wireguard-lab/device.json ]] || fail 'Conflicting policy created device intent.'
ip -n mvpn-client rule del priority 9000 table main
# Another VPN's catch-all routing domain is rejected without replacing its DNS.
# The local network's own is not: the dummy link is of a kind no network card has.
# More specific search/routing domains are accepted: the guard blocks their
# off-tunnel queries.
ip -n mvpn-client link add othervpn type dummy
ip -n mvpn-client link set othervpn up
ip netns exec mvpn-client resolvectl dns othervpn 192.0.2.2
ip netns exec mvpn-client resolvectl domain othervpn '~.'
dns_conflict=0
timeout 15s ip netns exec mvpn-client "$binary" wireguard-lab < "$workdir/client.conf" \
  > "$workdir/conflict.log" 2> "$workdir/conflict.error" || dns_conflict=$?
[[ $dns_conflict == 1 ]] || fail 'Conflicting resolver policy was not rejected.'
case $(< "$workdir/conflict.error") in
  "Another interface's DNS servers answer every name"*) ;;
  *) fail 'Resolver preflight failed for an unexpected reason.' ;;
esac
case $(ip netns exec mvpn-client resolvectl dns othervpn) in
  *192.0.2.2*) ;;
  *) fail "The other VPN's DNS was changed." ;;
esac
[[ ! -e /run/mastervpn-wireguard-lab/device.json ]] || fail 'Resolver conflict created device intent.'
ip -n mvpn-client link del othervpn
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 203.0.113.9
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:200::9
dns_query 192.0.2.2
dns_query 2001:db8:0::2 --tcp
start_client

timeout 15s ip netns exec mvpn-client ping -4 -c 3 -W 2 10.200.0.2
timeout 15s ip netns exec mvpn-client ping -6 -c 3 -W 2 fdc0:200::2
check_route -4 10.200.0.2 "$interface"
check_route -6 fdc0:200::2 "$interface"
check_route -4 192.0.2.2 lan0
check_route -6 2001:db8:0::2 lan0
check_main_routes
check_dns split
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 192.0.2.2
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:0::2
# Let the adapter publish a sample after the ping traffic.
sleep 2
kill -TERM "$client_pid"
wait "$client_pid"
client_pid=

python3 - "$workdir/client.log" <<'PY'
import json, sys
from pathlib import Path
events = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
assert events[-1]['event'] == 'stopped', 'MasterVPN did not confirm cleanup'
samples = [event['stats'] for event in events if event['event'] == 'statistics']
assert any(s['handshakenPeers'] == 1 and s['receivedBytes'] > 0 and s['sentBytes'] > 0 for s in samples), 'No verified handshake and bidirectional counters from MasterVPN'
PY
if ip -n mvpn-client link show "$interface" >/dev/null 2>&1; then
  fail 'MasterVPN left its interface behind.'
fi
check_removed_routes "$routing_table"
check_firewall_removed "$firewall_table"
read -r _ handshake < <(ip netns exec mvpn-server wg show wg0 latest-handshakes)
[[ $handshake =~ ^[0-9]+$ && $handshake -gt 0 ]] || fail 'No server handshake.'
read -r _ received sent < <(ip netns exec mvpn-server wg show wg0 transfer)
[[ $received =~ ^[0-9]+$ && $sent =~ ^[0-9]+$ ]] || fail 'Invalid server counters.'
[[ $received -gt 0 && $sent -gt 0 ]] || fail 'No bidirectional server traffic.'
# An in-process retry keeps the guard while replacing the interface identity.
start_client split --retry
old_interface=$interface
old_firewall=$firewall_table
old_table=$routing_table
kill -USR1 "$client_pid"
retry_ready=false
for _ in {1..100}; do
  if python3 - "$workdir/client.log" <<'PY_RETRY_READY'
import json, sys
from pathlib import Path
events = []
for line in Path(sys.argv[1]).read_text().splitlines():
    try:
        events.append(json.loads(line))
    except json.JSONDecodeError:
        pass
sys.exit(0 if any(event.get('event') == 'retry-ready' for event in events) else 1)
PY_RETRY_READY
  then
    retry_ready=true
    break
  fi
  kill -0 "$client_pid" 2>/dev/null || fail 'Guarded retry cleanup failed.'
  sleep 0.1
done
[[ $retry_ready == true ]] || fail 'Guarded retry did not reach its blocking stage.'
if ip -n mvpn-client link show "$old_interface" >/dev/null 2>&1; then
  fail 'Retry kept the old interface.'
fi
check_removed_routes "$old_table"
blocked_ping -4 10.200.0.2
blocked_ping -6 fdc0:200::2
dns_query 192.0.2.2 --blocked
dns_query 2001:db8:0::2 --tcp --blocked
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 192.0.2.2
kill -USR1 "$client_pid"
wait_ready split "$old_interface"
[[ $firewall_table == "$old_firewall" && $routing_table == "$old_table" ]] || fail 'Retry replaced the protection identity.'
timeout 10s ip netns exec mvpn-client ping -4 -c 2 -W 2 10.200.0.2
timeout 10s ip netns exec mvpn-client ping -6 -c 2 -W 2 fdc0:200::2
dns_query 127.0.0.53 --record A
dns_query 127.0.0.53 --record AAAA
check_main_routes
python3 - /run/mastervpn-wireguard-lab/device.json "$interface" <<'PY_RETRY_RECORD'
import json, sys, uuid
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_text())
assert record['version'] == 5
assert 'mvpn' + uuid.UUID(record['interfaceId']).hex[:11] == sys.argv[2]
assert record['interfaceId'] != record['deviceId']
PY_RETRY_RECORD
# Split protection survives a process crash and interface loss after that retry.
crash_client
ip -n mvpn-client link del "$interface"
check_route -4 10.200.0.2 lan0
check_route -6 fdc0:200::2 lan0
blocked_ping -4 10.200.0.2
blocked_ping -6 fdc0:200::2
dns_query 192.0.2.2 --blocked
dns_query 2001:db8:0::2 --tcp --blocked
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 192.0.2.2
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:0::2
timeout 20s ip netns exec mvpn-client "$binary" wireguard-lab --recover > "$workdir/recovery.log"
check_removed_routes "$routing_table"
check_firewall_removed "$firewall_table"
dns_query 192.0.2.2
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 10.200.0.2
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 fdc0:200::2
# Full routing must reach destinations outside the tunnel's address prefixes.
python3 - "$workdir/client.conf" <<'PY_FULL'
import sys
from pathlib import Path
path = Path(sys.argv[1])
path.write_text(path.read_text().replace('AllowedIPs = 10.200.0.2/32, fdc0:200::2/128', 'AllowedIPs = 0.0.0.0/0, ::/0'))
PY_FULL
start_client full
timeout 15s ip netns exec mvpn-client ping -4 -c 3 -W 2 203.0.113.9
timeout 15s ip netns exec mvpn-client ping -6 -c 3 -W 2 2001:db8:200::9
check_route -4 203.0.113.9 "$interface"
check_route -6 2001:db8:200::9 "$interface"
check_main_routes
check_dns full
ip -n mvpn-client -j -4 route get 192.0.2.2 mark "$routing_table" > "$workdir/transport.json"
python3 - "$workdir/transport.json" <<'PY_TRANSPORT'
import json, sys
from pathlib import Path
assert json.loads(Path(sys.argv[1]).read_text())[0]['dev'] == 'lan0', 'Encrypted transport routes into its own tunnel'
PY_TRANSPORT
# A crash must preserve protection even if the tunnel is subsequently removed.
old_interface=$interface
old_table=$routing_table
crash_client
ip -n mvpn-client link del "$interface"
check_route -4 203.0.113.9 lan0
check_route -6 2001:db8:200::9 lan0
blocked_ping -4 203.0.113.9
blocked_ping -6 2001:db8:200::9
dns_query 192.0.2.2 --blocked
dns_query 2001:db8:0::2 --tcp --blocked
restart_status=0
timeout 15s ip netns exec mvpn-client "$binary" wireguard-lab < "$workdir/client.conf" \
  > "$workdir/restart.log" 2> "$workdir/restart.error" || restart_status=$?
[[ $restart_status == 1 ]] || fail 'Restart silently released an existing guard.'
case $(< "$workdir/restart.error") in
  'A journaled traffic guard requires explicit recovery'*) ;;
  *) fail 'Restart failed for an unexpected reason.' ;;
esac
blocked_ping -4 203.0.113.9
timeout 20s ip netns exec mvpn-client "$binary" wireguard-lab --recover > "$workdir/recovery.log"
check_firewall_removed "$firewall_table"
check_removed_routes "$old_table"
timeout 5s ip netns exec mvpn-client ping -4 -c 1 -W 2 203.0.113.9
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:200::9
start_client full
[[ $interface != "$old_interface" ]] || fail 'Restart reused a crashed interface name.'
if ip -n mvpn-client link show "$old_interface" >/dev/null 2>&1; then
  fail 'Restart left the previous interface behind.'
fi
check_removed_routes "$old_table"

# Explicit recovery must refuse a changed owner and preserve unrelated links.
crash_client
ip -n mvpn-client link add mvpn-foreign type dummy
ip -n mvpn-client link set dev "$interface" alias foreign-owner
recovery_status=0
timeout 20s ip netns exec mvpn-client "$binary" wireguard-lab --recover \
  > "$workdir/recovery.log" 2> "$workdir/recovery.error" || recovery_status=$?
[[ $recovery_status == 1 ]] || fail 'Recovery did not reject the ownership change promptly.'
case $(< "$workdir/recovery.error") in
  'The interface identity or ownership changed.'*) ;;
  *) fail 'Recovery failed for an unexpected reason.' ;;
esac
ip -n mvpn-client link show "$interface" >/dev/null
[[ -s /run/mastervpn-wireguard-lab/device.json ]] || fail 'Failed recovery erased its journal.'
# Restore only this fixture's original alias, then perform authorized cleanup.
fixture_alias=$(python3 - <<'PY_ALIAS'
import json, uuid
from pathlib import Path
record = json.loads(Path('/run/mastervpn-wireguard-lab/device.json').read_text())
print(f"mastervpn:{uuid.UUID(record.get('interfaceId') or record['deviceId'])}")
PY_ALIAS
)
ip -n mvpn-client link set dev "$interface" alias "$fixture_alias"
timeout 20s ip netns exec mvpn-client "$binary" wireguard-lab --recover > "$workdir/recovery.log"
timeout 20s ip netns exec mvpn-client "$binary" wireguard-lab --recover >> "$workdir/recovery.log"
python3 - "$workdir/recovery.log" <<'PY_RECOVERY'
import json, sys
from pathlib import Path
assert [json.loads(line)['event'] for line in Path(sys.argv[1]).read_text().splitlines()] == ['recovered', 'recovered']
PY_RECOVERY
if ip -n mvpn-client link show "$interface" >/dev/null 2>&1; then
  fail 'Explicit recovery left its interface behind.'
fi
[[ ! -e /run/mastervpn-wireguard-lab/device.json ]] || fail 'Successful recovery left its journal.'
check_removed_routes "$routing_table"
check_firewall_removed "$firewall_table"
ip -n mvpn-client link show mvpn-foreign >/dev/null
ip -n mvpn-client link del mvpn-foreign
check_main_routes

# All IPv4 without the IPv6 Internet (an IPv4-only server) must block IPv6
# rather than let it leave directly; selected IPv6 and the link stay usable.
cp "$workdir/client.conf" "$workdir/full.conf"
python3 - "$workdir/client.conf" <<'PY_IPV4'
import sys
from pathlib import Path
path = Path(sys.argv[1])
path.write_text(path.read_text().replace('AllowedIPs = 0.0.0.0/0, ::/0', 'AllowedIPs = 0.0.0.0/0, fdc0:200::2/128'))
PY_IPV4
start_client split
timeout 15s ip netns exec mvpn-client ping -4 -c 2 -W 2 203.0.113.9
check_route -4 203.0.113.9 "$interface"
timeout 10s ip netns exec mvpn-client ping -6 -c 2 -W 2 fdc0:200::2
check_route -6 fdc0:200::2 "$interface"
if ip -n mvpn-client -6 route get 2001:db8:200::9 >/dev/null 2>&1; then
  fail 'IPv6 Internet was routable beside an IPv4-only tunnel.'
fi
# Unreachable, not silently dropped: applications fall back to IPv4 at once.
started=$(date +%s%N)
if timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:200::9 >/dev/null 2>&1; then
  fail 'IPv6 left directly beside an IPv4-only tunnel.'
fi
(( ($(date +%s%N) - started) < 1000000000 )) || fail 'Blocked IPv6 timed out instead of failing at once.'
# A socket bound to the uplink skips policy routing; the guard still drops it.
if timeout 5s ip netns exec mvpn-client ping -6 -I lan0 -c 1 -W 2 2001:db8:200::9 >/dev/null 2>&1; then
  fail 'Device-bound IPv6 bypassed the guard beside an IPv4-only tunnel.'
fi
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 ff02::1%lan0 >/dev/null || fail 'IPv6 link-local multicast was blocked.'
ipv4_table=$routing_table
ipv4_firewall=$firewall_table
kill -TERM "$client_pid"
wait "$client_pid"
client_pid=
check_removed_routes "$ipv4_table"
check_firewall_removed "$ipv4_firewall"
timeout 5s ip netns exec mvpn-client ping -6 -c 1 -W 2 2001:db8:200::9 >/dev/null || fail 'Disconnect did not restore IPv6.'
check_main_routes
mv "$workdir/full.conf" "$workdir/client.conf"

# The same native adapter now runs through ConnectionManager and its executor.
: > "$workdir/client.log"
ip netns exec mvpn-client "$binary" wireguard-session-lab --owner 1000 \
  < "$workdir/client.conf" > "$workdir/client.log" 2> "$workdir/client.error" &
client_pid=$!
wait_ready full
timeout 10s ip netns exec mvpn-client ping -4 -c 2 -W 2 10.200.0.2
timeout 10s ip netns exec mvpn-client ping -6 -c 2 -W 2 fdc0:200::2
wait_connection connected
dns_query 127.0.0.53 --record A
dns_query 127.0.0.53 --record AAAA
old_interface=$interface
old_firewall=$firewall_table
old_table=$routing_table
ip -n mvpn-client link del "$old_interface"
wait_ready full "$old_interface"
[[ $firewall_table == "$old_firewall" && $routing_table == "$old_table" ]] || fail 'Automatic retry released its protection identity.'
timeout 10s ip netns exec mvpn-client ping -4 -c 2 -W 2 10.200.0.2
timeout 10s ip netns exec mvpn-client ping -6 -c 2 -W 2 fdc0:200::2
wait_connection connected 1
dns_query 127.0.0.53 --record AAAA
kill -TERM "$client_pid"
wait "$client_pid"
client_pid=
python3 - "$workdir/client.log" <<'PY_SESSION_CLEANUP'
import json, sys
from pathlib import Path
events = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
snapshots = [event['snapshot'] for event in events if event['event'] == 'connection']
assert snapshots[-1]['phase'] == 'disconnected' and snapshots[-1]['protection'] == 'off'
assert not snapshots[-1]['cleanupRequired'] and snapshots[-1]['session'] is None
assert events[-1]['event'] == 'stopped'
sequences = [int(snapshot['sequence']) for snapshot in snapshots]
assert all(before < after for before, after in zip(sequences, sequences[1:]))
measured = [snapshot for snapshot in snapshots if snapshot.get('statistics') is not None]
assert measured and any(snapshot['phase'] == 'connected' and snapshot['retryCount'] >= 1 for snapshot in measured)
for before, after in zip(measured, measured[1:]):
    for key in ('receivedBytes', 'sentBytes', 'connectedMillis'):
        assert int(after['statistics'][key]) >= int(before['statistics'][key])
for snapshot in measured:
    stats = snapshot['statistics']
    if snapshot['phase'] != 'connected':
        assert not stats['current'] and stats['downloadBytesPerSecond'] is None and stats['uploadBytesPerSecond'] is None
    if snapshot['phase'] == 'connected' and snapshot['retryCount'] >= 1:
        assert not stats['totalsComplete']
    if snapshot['phase'] != 'connected':
        assert 'latency' not in stats
# The probe goes to the profile's DNS server through the tunnel; the fixture answers it.
latencies = [snapshot['statistics']['latency']['roundTripMicros'] for snapshot in measured
             if 'latency' in snapshot['statistics']]
assert any(type(value) is int and 0 < value < 2_000_000 for value in latencies), 'No tunnel latency was measured.'
assert snapshots[-1]['statistics'] is None
PY_SESSION_CLEANUP
check_removed_routes "$routing_table"
check_firewall_removed "$firewall_table"
[[ ! -e /run/mastervpn-wireguard-lab/device.json ]] || fail 'Lifecycle disconnect left its journal.'
check_main_routes
network_controller_fixture=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/network-controller-smoke.py")
ip netns exec mvpn-client python3 "$network_controller_fixture" "$binary" "$workdir/client.conf" "$workdir/dns.counts"
check_main_routes
domain_rules_fixture=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")/domain-rules-smoke.py")
ip netns exec mvpn-client python3 "$domain_rules_fixture" "$binary" "$workdir/client.conf"
check_main_routes
ip -n mvpn-server link del wg0

printf '%s\n' 'PASS: isolated WireGuard full/split/IPv4-only (IPv6 blocked) traffic, system DNS, domain rules, exclude mode, retained protection, lifecycle verification/retry, explicit release, and journaled SIGKILL recovery.' \
  'This does not qualify sleep/wake, DHCP, strict reverse-path filtering, or production connection orchestration.'
