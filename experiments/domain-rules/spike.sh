#!/usr/bin/env bash
# M7 feasibility spike for domain rules. Run as root in a disposable VM only:
# it creates a WireGuard tunnel, a peer namespace and changes systemd-resolved
# per-link DNS on the tunnel. Everything it creates is removed on exit.
#
# Questions it answers (PLAN.md, M7 first item):
#  1. Where can a controller-owned DNS forwarder listen so that
#     systemd-resolved's per-link socket reaches it? Candidates: the tunnel's
#     own address, and a loopback address.
#  2. Does an address route installed before the answer is relayed carry the
#     very first packet of the application's connection?
#  3. What does IP_PKTINFO report for resolved's queries versus a query sent
#     by the tunnel peer, so the forwarder can refuse remote clients?
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
NS=mvspk
WG=mvspk0
LOG=$(mktemp -d)
FWD_PID=""

cleanup() {
  set +e
  [[ -n "$FWD_PID" ]] && kill "$FWD_PID" 2>/dev/null
  pkill -f "[d]ns-fixture-spike" 2>/dev/null
  pkill -f "[t]cpdump -ni $WG" 2>/dev/null
  pkill -f "[t]cpdump -ni $UPLINK" 2>/dev/null
  resolvectl revert "$WG" 2>/dev/null
  ip link del "$WG" 2>/dev/null
  ip link del mvspkv 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  ip route del 198.51.100.7/32 2>/dev/null
}
trap cleanup EXIT

UPLINK=$(ip -4 route show default | awk '{print $5; exit}')
echo "uplink: $UPLINK; logs: $LOG"

# Peer namespace reached over a veth pair; WireGuard runs across it.
ip netns add "$NS"
ip link add mvspkv type veth peer name mvspkp
ip link set mvspkp netns "$NS"
ip addr add 10.250.0.1/30 dev mvspkv
ip link set mvspkv up
ip -n "$NS" addr add 10.250.0.2/30 dev mvspkp
ip -n "$NS" link set mvspkp up
ip -n "$NS" link set lo up

umask 077
wg genkey > "$LOG/host.key"; wg pubkey < "$LOG/host.key" > "$LOG/host.pub"
wg genkey > "$LOG/peer.key"; wg pubkey < "$LOG/peer.key" > "$LOG/peer.pub"

ip -n "$NS" link add wgp type wireguard
ip netns exec "$NS" wg set wgp listen-port 51999 private-key "$LOG/peer.key" \
  peer "$(cat "$LOG/host.pub")" allowed-ips 10.251.0.2/32
ip -n "$NS" addr add 10.251.0.1/24 dev wgp
ip -n "$NS" link set wgp up
# The "ruled" destination lives behind the peer.
ip -n "$NS" link add dummy0 type dummy
ip -n "$NS" addr add 198.51.100.7/32 dev dummy0
ip -n "$NS" link set dummy0 up

ip link add "$WG" type wireguard
wg set "$WG" private-key "$LOG/host.key" peer "$(cat "$LOG/peer.pub")" \
  endpoint 10.250.0.2:51999 allowed-ips 0.0.0.0/0 persistent-keepalive 1
ip addr add 10.251.0.2/32 dev "$WG"
ip link set "$WG" up
# Only the peer's resolver is routed through the tunnel up front.
ip route add 10.251.0.1/32 dev "$WG"

# Upstream DNS fixture in the peer namespace (the "profile DNS server").
ip netns exec "$NS" python3 "$here/dns-fixture-spike.py" 10.251.0.1 >"$LOG/fixture.log" 2>&1 </dev/null &
ip netns exec "$NS" python3 -c '
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("198.51.100.7",8080)); s.listen(8)
while True:
    c,_=s.accept(); c.sendall(b"HTTP/1.0 200 OK\r\n\r\nvia-tunnel\n"); c.close()
' >/dev/null 2>&1 </dev/null &
sleep 1
ping -c1 -W2 10.251.0.1 >/dev/null && echo "tunnel: up"

tcpdump -ni "$WG" -l 'tcp port 8080' >"$LOG/wg.pcap.txt" 2>/dev/null &
tcpdump -ni "$UPLINK" -l 'host 198.51.100.7' >"$LOG/uplink.pcap.txt" 2>/dev/null &
sleep 1

run_candidate() {
  local listen=$1 label=$2
  echo
  echo "== candidate: $label (forwarder on $listen:53)"
  ip route del 198.51.100.7/32 2>/dev/null || true
  resolvectl flush-caches
  python3 "$here/forwarder-spike.py" "$listen" 10.251.0.1 "$WG" ruled.test >"$LOG/fwd-$label.log" 2>&1 </dev/null &
  FWD_PID=$!
  sleep 0.5
  resolvectl dns "$WG" "$listen"
  resolvectl domain "$WG" '~.'
  resolvectl default-route "$WG" yes
  sleep 0.5
  # Resolve through the system stub, then connect at once: the first SYN must
  # already take the tunnel.
  python3 - <<'EOF' || true
import socket, time
t0 = time.monotonic()
try:
    infos = socket.getaddrinfo("ruled.test", 8080, socket.AF_INET, socket.SOCK_STREAM)
except Exception as error:
    print("resolve failed:", error); raise SystemExit(1)
address = infos[0][4]
t1 = time.monotonic()
s = socket.create_connection(address, timeout=3)
print("resolved", address[0], "in %.1f ms;" % ((t1 - t0) * 1000), "reply:", s.recv(100).split(b"\r\n\r\n")[-1].strip().decode())
EOF
  resolvectl query --cache=no other.test 2>&1 | head -1 || true
  kill "$FWD_PID" 2>/dev/null; wait "$FWD_PID" 2>/dev/null || true; FWD_PID=""
  resolvectl revert "$WG"
  echo "-- forwarder log:"; sed 's/^/   /' "$LOG/fwd-$label.log"
}

run_candidate 10.251.0.2 tunnel-address
run_candidate 127.0.0.2 loopback

echo
echo "== remote client: the peer queries the tunnel address directly"
python3 "$here/forwarder-spike.py" 10.251.0.2 10.251.0.1 "$WG" ruled.test >"$LOG/fwd-remote.log" 2>&1 </dev/null &
FWD_PID=$!
sleep 0.5
ip netns exec "$NS" python3 - <<'EOF' || true
import socket, struct
q = struct.pack(">HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + b"\x05ruled\x04test\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
s.sendto(q, ("10.251.0.2", 53))
try:
    data, _ = s.recvfrom(512); print("peer got an answer of", len(data), "bytes, rcode", data[3] & 15)
except socket.timeout:
    print("peer got no answer")
EOF
kill "$FWD_PID" 2>/dev/null; wait "$FWD_PID" 2>/dev/null || true; FWD_PID=""
sed 's/^/   /' "$LOG/fwd-remote.log"

sleep 1
echo
echo "== SYNs to 198.51.100.7:8080 on the tunnel:"; grep -c 'Flags \[S\]' "$LOG/wg.pcap.txt" || true
echo "== packets to 198.51.100.7 on the uplink:"; grep -c . "$LOG/uplink.pcap.txt" || true
