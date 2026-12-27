#!/bin/bash
# Local IKEv2, L2TP/IPsec, PPTP, SSTP, AnyConnect, WireGuard and OpenVPN servers for qualifying the engines.
# Run as root in a disposable VM (mvpn-lab); it never touches the VM's own routes
# except 172.31.1.0/24, 203.0.113.0/24 and 198.18.0.2, and, while the router is on, the
# default routes. It uses only documentation ranges.
#
#   remote-access-peer.sh up      start the servers (state in /var/tmp/ra-peer); one that does not
#                                 start fails it, and everything is taken down again
#   remote-access-peer.sh down    stop them and remove every namespace and link; fails if a server stays
#   remote-access-peer.sh outage on|off   the VPN servers go silent; the "internet" stays up
#   remote-access-peer.sh nat on|off      the servers see the client as behind a NAT router
#   remote-access-peer.sh rekey NAME      rekey connection NAME (eap, cert, psk, l2tp) from the server
#   remote-access-peer.sh spis            the SPIs of the servers' IPsec SAs, on one line
#   remote-access-peer.sh wg-peer         the WireGuard server forgets the client's last handshake
#   remote-access-peer.sh mppe 128|40|none   the encryption the PPTP server takes from now on
#   remote-access-peer.sh ocserv NAME restart   an AnyConnect server starts again and forgets its sessions
#   remote-access-peer.sh compression cstp|dtls|off   the servers of anyconnect-sso-peer.py switch on, unasked,
#                                         compression of the tunnel or of its DTLS from the next CONNECT on
#   remote-access-peer.sh hang-up         they close the tunnel's connection; the client may come back
#   remote-access-peer.sh files [chr]     the files this script needs beside it, itself included, to copy
#                                         to a server VM; chr: also those of independent-peer.py. Runs anywhere
#   remote-access-peer.sh name ADDRESS    the servers' name leads to ADDRESS in the lab's DNS
#   remote-access-peer.sh sign-in expect SECONDS|hold SECONDS|approve|refuse|state
#                                         VM mode: what the OpenVPN server that asks for a web sign-in does
#                                         with its client (openvpn-sign-in-peer.py)
#   remote-access-peer.sh router on|off   namespace mode: the servers' far address and the
#                                         "internet" lie behind a NAT router with two uplinks
#   remote-access-peer.sh uplink a|b v4|v6|dual|none [HOST]   the client leaves by this uplink alone,
#                                         with these families (none: it is down); HOST (default 2) ends its address
#
# RA_MODE=vm runs the servers directly on a dedicated server VM instead (no
# namespaces): RA_NIC (default enp0s8) is the lab network, address 172.31.1.2,
# for a client VM at 172.31.1.1. "internet" 203.0.113.10 and "inside" 10.200.0.2
# are addresses of the server itself, so a direct page shows exit=172.31.1.1
# and a page through a tunnel shows the client's address in a tunnel pool. A second OpenVPN
# server there asks for a web sign-in; its page is on 203.0.113.20, and a site that no profile
# lists on 203.0.113.21, both also addresses of the server. AnyConnect's servers run too, over IPv4
# alone; the page of their browser sign-in, login.lab.test, is on 203.0.113.10. The package ocserv
# starts a server of its own and brings dnsmasq, which take ports 443 and 53. Before `up`:
#   systemctl disable --now ocserv.service ocserv.socket dnsmasq.service
# CLIENT_LINKS in other-vpn-server.py names the interfaces of these servers' tunnels.
#
# Topology (client is the VM's main namespace):
#   main --ra0/ra1-- rasrv (VPN servers, 172.31.1.2; "inside": 10.200.0.2 HTTP+DNS)
#   main --rd0/rd1-- rainet ("internet": 203.0.113.10, replies exit=<source address>)
#   rasrv --rs0/rs1-- rainet (the servers NAT client pools to 172.31.4.1)
# A page fetched directly shows exit=172.31.3.1, through a tunnel exit=172.31.4.1.
# Tunnels of IKEv2, WireGuard and OpenVPN carry IPv6 too, NATed to 2001:db8:4::1. The network
# has a DNS server of its own on 172.31.3.2 and 2001:db8:3::2. It knows the servers by name; in VM
# mode the servers' own at 172.31.1.2 does.
#
# With the router on, everything but the client's attached networks goes through it:
#   main --ru0/ru1-- rarouter   uplink a: 172.31.5.0/24, 2001:db8:5::/64
#   main --rv0/rv1-- rarouter   uplink b: 172.31.6.0/24, 2001:db8:6::/64
#   rarouter --rw0/rw1-- rasrv, rarouter --rx0/rx1-- rainet; IPv4 is NATed, IPv6 is not
# A page fetched directly then shows exit=172.31.8.1, or the uplink's own IPv6 address.
set -euo pipefail

dir=/var/tmp/ra-peer
here=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")")
server_ip=172.31.1.2
# An address of the server behind a router, which a full tunnel's own routes cover: the client must
# keep its carrier off the tunnel. In VM mode every server answers there, behind the client's
# default gateway (this VM); in namespace mode it is behind the server's own, or the router.
far_ip=198.18.0.2
far_ip6=2001:db8:98::2
client_ip=172.31.1.1
nat_ip=172.31.1.77
server_name=vpn.lab.test
user=alice
password='lab-password-1'
psk='lab-shared-secret-1'
wrong_password='not-the-password'
challenge_user=bob
challenge_prompt='Enter the lab code'
challenge_code=246810
# The web sign-in, as in openvpn-sign-in-peer.py.
page_name=sign-in.lab.test
page_ip=203.0.113.20
other_name=elsewhere.lab.test
other_ip=203.0.113.21

mode=${RA_MODE:-ns}
nic=${RA_NIC:-enp0s8}

# Where the servers listen: the far address too. xl2tpd answers
# from the address the route picks, not the one asked, so each address gets
# its own xl2tpd: a reply from the wrong one misses the IPsec transport SA.
ike_addrs="$server_ip, $far_ip"
l2tp_addrs="$server_ip $far_ip"
# Inside a namespace the servers also listen on IPv6, and IKEv2 carries it.
ike_ts=0.0.0.0/0
v6_pool() { :; }
# SSTP listens on every address of its namespace. In VM mode the pages need TCP 443 on theirs; the
# relay among its servers reaches the first over loopback.
sstp_addrs=()
own_files=(remote-access-peer.sh lab_machine.py root_directory.py dns-fixture.py dns_counters.py sstp-peer.py
  anyconnect-sso-peer.py openvpn-sign-in-peer.py)
chr_files=(independent-peer.py independent_servers.py)
if [[ $mode != ns ]]; then sstp_addrs=(127.0.0.1 "$server_ip" "$far_ip"); fi
if [[ $mode == ns ]]; then
  ike_addrs+=", $far_ip6"
  ike_ts+=", ::/0"
  v6_pool() { printf ', pool-%s6' "$1"; }
fi

in_srv() { if [[ $mode == ns ]]; then ip netns exec rasrv "$@"; else "$@"; fi; }
in_net() { if [[ $mode == ns ]]; then ip netns exec rainet "$@"; else "$@"; fi; }
# What tells a process from any other that has or had its pid: the boot, and its start in clock ticks since then.
# A file's time would not do: the wall clock is adjusted, and a case sets it.
identity() {
  local fields
  fields=$(cat "/proc/$1/stat" 2>/dev/null) || return 0
  # The name, in parentheses, may hold spaces. The start is field 22, and what follows the name begins with 3.
  read -ra fields <<<"${fields##*) }"
  echo "$(</proc/sys/kernel/random/boot_id) ${fields[19]}"
}
# The pid of a service just started, for recorded_pid: a job of the calling shell, so nothing else has the pid yet.
record() { echo "$2 $(identity "$2")" > "$dir/$1.pid"; }
# The recorded pid, if that very process still runs. The folder outlives a reboot, and a pid its process.
recorded_pid() {
  local pid known
  read -r pid known 2>/dev/null < "$dir/$1.pid" || return 1
  [[ -n $known && $known == "$(identity "$pid")" ]] || return 1
  echo "$pid"
}
# A recorded pid is the shell that ran in_srv or in_net in the background; the service is its child.
process_tree() {
  local child
  for child in $(pgrep -P "$1"); do process_tree "$child"; done
  echo "$1"
}

# Ends `up`, which then takes down what it started: the log goes too, so its end is shown.
failed() {
  local service=$1 message=$2
  echo "$message; the end of its log:" >&2
  tail -n 15 "$dir/$service.log" >&2 || true
  exit 1
}

# SSTP: sstp-peer.py on TCP 443, and on 4431 to 4434 the servers a
# client must refuse. Clients get addresses in 10.206.0.0/24. The certificates of the refused ones
# come from the same CA, so only what each is for can be the reason.
sstp_server() {
  local name san extra
  for name in other-name relay revocation login; do
    san=$server_name extra=''
    [[ $name != other-name ]] || san=other.lab.test
    [[ $name != login ]] || san=login.lab.test
    [[ $name != revocation ]] || extra='crlDistributionPoints=URI:http://crl.lab.test/lab.crl'
    openssl req -newkey rsa:3072 -nodes -keyout "$dir/$name.key" -out "$dir/$name.csr" -subj "/CN=$san" 2>/dev/null
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n%s\n' \
      "$san" "$extra" > "$dir/$name.ext"
    openssl x509 -req -in "$dir/$name.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial \
      -out "$dir/$name.pem" -days 30 -extfile "$dir/$name.ext" 2>/dev/null
    chmod 600 "$dir/$name.key"
  done
  (in_srv python3 "$here/sstp-peer.py" "$dir" "$dir/options.ppp" "${sstp_addrs[@]}" > "$dir/sstp.log" 2>&1 < /dev/null & record sstp $!)
}

# AnyConnect: an ocserv for each thing a server can ask or push, on TCP 4440 to 4446 and 4449. Clients get
# addresses in 10.207.N.0/24 and fdc0:207:N::/64. UDP 443, the one DTLS port a client accepts,
# belongs to the first; the server of pushed routes names another. anyconnect-sso-peer.py has the servers
# with browser sign-in, the one that refuses every password and the one that takes it on 4452. UDP 443 stays
# open for the clients without DTLS too: they must connect without it.
ocserv_config() {
  local name=$1 number=$2 auth=$3 certificate=${4:-server}
  cat > "$dir/ocserv/$name.conf" <<CONF
auth = "$auth"
tcp-port = $((4440 + number))
run-as-user = nobody
run-as-group = nogroup
socket-file = $dir/ocserv/$name.sock
server-cert = $dir/$certificate.pem
server-key = $dir/$certificate.key
ca-cert = $dir/ca.pem
cert-user-oid = 2.5.4.3
isolate-workers = false
max-clients = 8
max-same-clients = 0
rate-limit-ms = 0
max-ban-score = 0
keepalive = 60
dpd = 30
mobile-dpd = 60
try-mtu-discovery = false
tls-priorities = "NORMAL:%SERVER_PRECEDENCE"
auth-timeout = 60
cookie-timeout = 300
use-occtl = false
cisco-client-compat = true
device = oc$number
predictable-ips = true
ipv4-network = 10.207.$number.0
ipv4-netmask = 255.255.255.0
dns = 10.200.0.2
connect-script = $dir/ocserv/connect.sh
CONF
}

ocserv_start() {
  (in_srv ocserv --foreground --config "$dir/ocserv/$1.conf" >> "$dir/ocserv/$1.log" 2>&1 < /dev/null & record "ocserv/$1" $!)
}

ocserv_restart() {
  local name=${1:?server name}
  local -A running=() identities=()
  [[ -f $dir/ocserv/$name.conf ]] || { echo "no ocserv $name" >&2; exit 2; }
  end_server "ocserv/$name"
  servers_gone || exit 1
  ocserv_start "$name"
}

anyconnect_servers() {
  local plain="plain[passwd=$dir/ocserv/passwd]" name number
  install -d "$dir/ocserv" "$dir/ocserv/groups" "$dir/sso"
  printf '%s:staff:%s\n' "$user" "$(openssl passwd -5 "$password")" > "$dir/ocserv/passwd"
  printf 'HOTP/T30 %s - %s\n' "$user" "$(printf %s 'lab-otp-secret-1' | od -An -tx1 | tr -d ' \n')" > "$dir/ocserv/otp"
  chmod 600 "$dir/ocserv/passwd" "$dir/ocserv/otp"
  # Replies to a client carry the "inside" address, as in the other tunnels.
  cat > "$dir/ocserv/connect.sh" <<'SCRIPT'
#!/bin/sh
PATH=/usr/sbin:/usr/bin:/sbin:/bin
[ "$REASON" = connect ] || exit 0
printf %s "$REMOTE_HOSTNAME" > "${0%/*}/client-name"
ip route replace "$IP_REMOTE/32" dev "$DEVICE" src 10.200.0.2
[ -z "$IPV6_REMOTE" ] || ip -6 route replace "$IPV6_REMOTE/128" dev "$DEVICE" src fdc0:200::2
exit 0
SCRIPT
  chmod 755 "$dir/ocserv/connect.sh"
  ocserv_config main 0 "$plain"
  ocserv_config otp 1 "plain[passwd=$dir/ocserv/passwd,otp=$dir/ocserv/otp]"
  ocserv_config certificate 2 certificate
  ocserv_config split 3 "$plain"
  ocserv_config hostile 4 "$plain"
  ocserv_config other-name 5 "$plain" other-name
  ocserv_config groups 6 "$plain"
  # These route everything, and in namespace mode carry IPv6 as well.
  for number in 0 2; do
    name=main; [[ $number == 0 ]] || name=certificate
    echo 'route = default' >> "$dir/ocserv/$name.conf"
    [[ $mode == ns ]] || continue
    cat >> "$dir/ocserv/$name.conf" <<CONF
ipv6-network = fdc0:207:$number::/64
ipv6-subnet-prefix = 128
dns = fdc0:200::2
split-dns = corp.mastervpn.test
CONF
  done
  echo 'udp-port = 443' >> "$dir/ocserv/main.conf"
  cat >> "$dir/ocserv/split.conf" <<CONF
udp-port = 4449
route = 10.200.0.0/255.255.255.0
no-route = 203.0.113.0/255.255.255.0
CONF
  {
    echo "no-route = $server_ip/255.255.255.255"
    echo 'route = 0.0.0.0/0.0.0.0'
    for number in $(seq 0 249); do echo "route = 10.99.$number.0/255.255.255.0"; done
    echo "split-dns = $(printf 'a%.0s' $(seq 300)).test"
    echo 'banner = "hostile-banner"'
  } >> "$dir/ocserv/hostile.conf"
  cat >> "$dir/ocserv/groups.conf" <<CONF
select-group = staff
select-group = admins
auto-select-group = false
config-per-group = $dir/ocserv/groups
CONF
  printf 'ipv4-network = 10.207.8.0\nipv4-netmask = 255.255.255.0\n' > "$dir/ocserv/groups/staff"
  touch "$dir/ocserv/groups/admins"
  # Compresses every packet of a client that can: ours says it cannot.
  ocserv_config compressing 9 "$plain"
  printf 'compression = true\nno-compress-limit = 0\n' >> "$dir/ocserv/compressing.conf"
  for name in main otp certificate split hostile other-name groups compressing; do ocserv_start "$name"; done
  (in_srv python3 "$here/anyconnect-sso-peer.py" "$dir" vpn > "$dir/sso-vpn.log" 2>&1 < /dev/null & record sso-vpn $!)
  (in_net python3 "$here/anyconnect-sso-peer.py" "$dir" page > "$dir/sso-page.log" 2>&1 < /dev/null & record sso-page $!)
}

openvpn_ready() {
  for _ in $(seq 30); do
    ! grep -q 'Initialization Sequence Completed' "$dir/$1.log" 2>/dev/null || return 0
    sleep 1
  done
  failed "$1" "$1 did not start"
}

# An OpenVPN server on UDP 1195, pool 10.205.1.0/24, that holds each client until its user has
# signed in at a page; any name and password will do. openvpn-sign-in-peer.py decides over its
# management socket, and serves the pages. VM mode only: on Linux, openvpn-session-smoke.py has its own.
sign_in_server() {
  install -d -m 0700 "$dir/sign-in"
  openssl req -newkey rsa:3072 -nodes -keyout "$dir/sign-in.key" -out "$dir/sign-in.csr" -subj "/CN=$page_name" 2>/dev/null
  printf 'subjectAltName=DNS:%s,DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nauthorityKeyIdentifier=keyid\n' \
    "$page_name" "$other_name" > "$dir/sign-in.ext"
  openssl x509 -req -in "$dir/sign-in.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial \
    -out "$dir/sign-in.pem" -days 30 -extfile "$dir/sign-in.ext" 2>/dev/null
  chmod 600 "$dir/sign-in.key"
  cat > "$dir/openvpn-sign-in.conf" <<OVPN
dev ovpn1
dev-type tun
proto udp
local $server_ip
port 1195
topology subnet
server 10.205.1.0 255.255.255.0
dh none
disable-dco
data-ciphers AES-256-GCM
auth SHA256
tls-version-min 1.2
verify-client-cert none
username-as-common-name
keepalive 5 30
push "dhcp-option DNS 10.200.0.2"
management $dir/sign-in/management.sock unix
management-client-auth
ca $dir/ca.pem
cert $dir/server.pem
key $dir/server.key
log $dir/openvpn-sign-in.log
verb 3
OVPN
  (openvpn --config "$dir/openvpn-sign-in.conf" >> "$dir/openvpn-sign-in.log" 2>&1 < /dev/null & record openvpn-sign-in $!)
  openvpn_ready openvpn-sign-in
  ip route replace 10.205.1.0/24 dev ovpn1 src 10.200.0.2
  (python3 "$here/openvpn-sign-in-peer.py" "$dir" serve > "$dir/sign-in.log" 2>&1 < /dev/null & record sign-in $!)
  sed 's/^\(remote .*\) 1194$/\1 1195/' "$dir/openvpn-client.ovpn" > "$dir/openvpn-sign-in.ovpn"
}

# What the servers of anyconnect-sso-peer.py add to their next answers to CONNECT.
compression() {
  local header
  case $1 in
  cstp) header=X-CSTP-Content-Encoding ;;
  dtls) header=X-DTLS-Content-Encoding ;;
  off) rm -f "$dir/sso/terms"; return ;;
  esac
  echo "$header: lzs" > "$dir/sso/terms.new"
  mv "$dir/sso/terms.new" "$dir/sso/terms"
}

hang_up() { pkill -HUP -f "anyconnect-sso-peer.py $dir vpn"; }

files() {
  printf '%s\n' "${own_files[@]}"
  if [[ ${1:-} == chr ]]; then printf '%s\n' "${chr_files[@]}"; fi
}

up() {
  [[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
  local file unit
  for file in "${own_files[@]}"; do
    [[ -f $here/$file ]] || { echo "$here lacks $file: copy every file that '$0 files' lists" >&2; exit 1; }
  done
  # The package's own server takes port 443, and the dnsmasq it brings port 53. The lab's namespaces hide both.
  if [[ $mode != ns ]]; then
    for unit in ocserv.service ocserv.socket; do
      ! systemctl is-active --quiet "$unit" ||
        { echo "$unit holds port 443: systemctl disable --now ocserv.service ocserv.socket" >&2; exit 1; }
    done
    ! systemctl is-active --quiet dnsmasq.service ||
      { echo "dnsmasq.service holds port 53: systemctl disable --now dnsmasq.service" >&2; exit 1; }
  fi
  [[ -e $dir ]] && { echo "already up ($dir exists); run down first" >&2; exit 1; }
  # Any user can make names in /var/tmp: this fails if there is one, even a dangling link.
  mkdir -m 0755 -- "$dir"
  trap 'down || true' EXIT
  install -d -m 0755 "$dir/swanctl/x509" "$dir/swanctl/x509ca" "$dir/swanctl/private" "$dir/www"
  modprobe ppp_mppe 2>/dev/null || true
  modprobe ppp_generic pppoe 2>/dev/null || true
  modprobe nf_conntrack_pptp nf_conntrack_proto_gre 2>/dev/null || true

  if [[ $mode != ns ]]; then
    ip addr add "$server_ip/24" dev "$nic"; ip link set "$nic" up
    # A second address for the client VM's default gateway: its "internet" route must not point at the VPN server itself.
    ip addr add 172.31.1.3/24 dev "$nic"
    ip addr add 10.200.0.2/32 dev lo
    ip addr add 203.0.113.10/32 dev lo
    ip addr add "$page_ip/32" dev lo
    ip addr add "$other_ip/32" dev lo
    ip addr add "$far_ip/32" dev lo
    sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    # As in the namespace lab: replies to IKEv2 virtual addresses carry the "inside" address.
    ip route add 10.201.0.0/24 via 172.31.1.1 dev "$nic" src 10.200.0.2 onlink
    ip rule add priority 100 to 10.201.0.0/24 lookup main
  else
    # Namespaces and links.
    ip netns add rasrv; ip netns add rainet
    ip link add ra0 type veth peer name ra1; ip link set ra1 netns rasrv
    ip link add rd0 type veth peer name rd1; ip link set rd1 netns rainet
    ip link add rs0 type veth peer name rs1; ip link set rs0 netns rasrv; ip link set rs1 netns rainet
    ip addr add 172.31.1.1/24 dev ra0; ip link set ra0 up
    ip addr add 172.31.3.1/24 dev rd0; ip link set rd0 up
    ip -n rasrv addr add "$server_ip/24" dev ra1; ip -n rasrv link set ra1 up; ip -n rasrv link set lo up
    ip -n rasrv addr add 172.31.4.1/24 dev rs0; ip -n rasrv link set rs0 up
    ip -n rasrv addr add 10.200.0.2/32 dev lo
    ip -n rasrv addr add "$far_ip/32" dev lo
    # Resolvers inside the VPN that no selected network covers.
    ip -n rasrv addr add 10.210.0.53/32 dev lo
    ip route add "$far_ip/32" via "$server_ip"
    ip -n rainet addr add 172.31.3.2/24 dev rd1; ip -n rainet link set rd1 up
    ip -n rainet addr add 172.31.4.2/24 dev rs1; ip -n rainet link set rs1 up; ip -n rainet link set lo up
    ip -n rainet addr add 203.0.113.10/32 dev lo
    ip route add 203.0.113.0/24 via 172.31.3.2
    ip -n rasrv route add default via 172.31.4.2
    # Replies to IKEv2 virtual addresses must carry the "inside" address, or a
    # UDP DNS client rejects them. (PPP's local address is 10.200.0.2 as well.)
    ip -n rasrv route add 10.201.0.0/24 via 172.31.4.2 src 10.200.0.2
    # charon's own routes for the virtual addresses (table 220) pick the outer source.
    ip -n rasrv rule add priority 100 to 10.201.0.0/24 lookup main
    ip -n rainet route add 172.31.1.0/24 via 172.31.4.1 || true
    # IPv6: the "inside", the servers' far address and the resolvers, in the same places.
    ip -6 addr add 2001:db8:3::1/64 dev rd0 nodad; ip -n rainet -6 addr add 2001:db8:3::2/64 dev rd1 nodad
    ip -n rasrv -6 addr add 2001:db8:4::1/64 dev rs0 nodad; ip -n rainet -6 addr add 2001:db8:4::2/64 dev rs1 nodad
    ip -n rasrv -6 addr add fdc0:200::2/128 dev lo; ip -n rasrv -6 addr add "$far_ip6/128" dev lo
    ip -n rasrv -6 addr add fdc0:210::53/128 dev lo; ip -n rainet -6 addr add 2001:db8:113::10/128 dev lo
    # A resolver of the "internet", for the routing map.
    ip -n rainet addr add 203.0.113.53/32 dev lo
    ip -n rasrv -6 route add default via 2001:db8:4::2
    ip -n rasrv -6 route add fdc0:201::/64 via 2001:db8:4::2 src fdc0:200::2
    ip -n rasrv -6 rule add priority 100 to fdc0:201::/64 lookup main
    in_srv sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
      net.ipv6.conf.all.forwarding=1
    in_srv nft -f - <<NFT
table ip lab_nat {
  chain post { type nat hook postrouting priority 100; ip saddr 10.200.0.0/13 oifname "rs0" masquerade; }
}
table ip6 lab_nat {
  chain post { type nat hook postrouting priority 100; ip6 saddr fdc0::/16 oifname "rs0" masquerade; }
}
NFT

  fi

  # Services: "inside" page and DNS (rasrv), "internet" echo page (rainet).
  echo 'hello through remote access' > "$dir/www/index.txt"
  # A file large enough to need full-size packets for a while, and its checksum.
  head -c 8388608 /dev/urandom > "$dir/www/big.bin"
  sha256sum < "$dir/www/big.bin" | cut -d' ' -f1 > "$dir/www/big.sha256"
  if [[ $mode == ns ]]; then
    (in_srv python3 -m http.server 8080 --bind fdc0:200::2 --directory "$dir/www" > "$dir/inside6.log" 2>&1 & record inside6 $!)
  fi
  (in_srv python3 -m http.server 8080 --bind 10.200.0.2 --directory "$dir/www" > "$dir/inside.log" 2>&1 & record inside $!)
  name "$server_ip"
  # In VM mode the Windows harness also asks the gateway address 172.31.1.3 directly (split DNS).
  if [[ $mode == ns ]]; then also=(--also 10.210.0.53 --also fdc0:210::53); else also=(--also 172.31.1.3); fi
  (cd "$here" && in_srv python3 dns-fixture.py serve "$dir/dns.ready" --names "$dir/dns.names" --hosts "$dir/hosts" "${also[@]}" > "$dir/dns.log" 2>&1 & record dns $!)
  # The network's own DNS server gives the same answers: only who was asked tells them apart.
  if [[ $mode == ns ]]; then
    (cd "$here" && in_net python3 dns-fixture.py serve "$dir/network-dns.ready" --names "$dir/network-dns.names" --hosts "$dir/hosts" --also 203.0.113.53 \
      > "$dir/network-dns.log" 2>&1 & record network-dns $!)
  fi
  cat > "$dir/echo.py" <<'PY'
import http.server, socket, socketserver, sys, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"exit={self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
class V4(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer's own looks up the address's name before it listens: 10 s without an answer.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]
class V6(V4):
    address_family = socket.AF_INET6
if len(sys.argv) > 1:
    threading.Thread(target=V6((sys.argv[1], 80), H).serve_forever, daemon=True).start()
V4(("203.0.113.10", 80), H).serve_forever()
PY
  echo6=(); [[ $mode != ns ]] || echo6=(2001:db8:113::10)
  (in_net python3 "$dir/echo.py" "${echo6[@]}" > "$dir/echo.log" 2>&1 & record echo $!)

  # Certificates: a CA, the server (name and address), a client.
  (
    cd "$dir"
    openssl req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -days 30 -subj '/CN=Lab CA' \
      -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' 2>/dev/null
    openssl req -newkey rsa:3072 -nodes -keyout server.key -out server.csr -subj "/CN=$server_name" 2>/dev/null
    printf 'subjectAltName=DNS:%s,IP:%s\nextendedKeyUsage=serverAuth,1.3.6.1.5.5.7.3.17\nkeyUsage=digitalSignature,keyEncipherment\n' \
      "$server_name" "$server_ip" > server.ext
    openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 30 -extfile server.ext 2>/dev/null
    openssl req -newkey rsa:3072 -nodes -keyout client.key -out client.csr -subj '/CN=client@lab.test' 2>/dev/null
    printf 'subjectAltName=email:client@lab.test\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n' > client.ext
    openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out client.pem -days 30 -extfile client.ext 2>/dev/null
    cp ca.pem swanctl/x509ca/; cp server.pem swanctl/x509/; cp server.key swanctl/private/
    chmod 600 *.key swanctl/private/*
  )

  # strongSwan: IKEv2 (EAP, certificate, PSK) and the IKEv1 transport SA for L2TP.
  cat > "$dir/strongswan.conf" <<CONF
charon-systemd {
  journal { default = 1  ike = 2  cfg = 2  net = 1 }
}
charon {
  plugins {
    vici { socket = unix://$dir/charon.vici }
    kernel-libipsec { load = no }
    bypass-lan { load = no }
  }
}
CONF
  cat > "$dir/swanctl/swanctl.conf" <<CONF
connections {
  eap {
    version = 2
    local_addrs = $ike_addrs
    pools = pool-eap$(v6_pool eap)
    send_cert = always
    # The last proposals are what Windows' built-in IKEv2 client offers: it cannot be told to use more.
    proposals = aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha384-modp3072,aes128-sha1-modp1024,aes256-sha1-modp1024,aes256-sha256-modp1024,aes256-sha384-modp1024,3des-sha1-modp1024
    local {
      auth = pubkey
      certs = server.pem
      id = $server_name
    }
    remote {
      auth = eap-mschapv2
      eap_id = %any
    }
    children {
      eap {
        local_ts = $ike_ts
        esp_proposals = aes256-sha256,aes128-sha256,aes128-sha1,aes256gcm16,aes256-sha1,3des-sha1
      }
    }
  }
  cert {
    version = 2
    local_addrs = $ike_addrs
    pools = pool-cert$(v6_pool cert)
    send_cert = always
    proposals = aes256-sha256-modp2048,aes128-sha256-modp2048
    local {
      auth = pubkey
      certs = server.pem
      id = $server_name
    }
    remote {
      auth = pubkey
      cacerts = ca.pem
      id = client@lab.test
    }
    children {
      cert {
        local_ts = $ike_ts
        esp_proposals = aes256-sha256,aes128-sha256,aes256gcm16
      }
    }
  }
  psk {
    version = 2
    local_addrs = $ike_addrs
    pools = pool-psk$(v6_pool psk)
    proposals = aes256-sha256-modp2048,aes128-sha256-modp2048
    local {
      auth = psk
      id = $server_name
    }
    remote {
      auth = psk
      id = psk@lab.test
    }
    children {
      psk {
        local_ts = $ike_ts
        esp_proposals = aes256-sha256,aes128-sha256,aes256gcm16
      }
    }
  }
  l2tp {
    version = 1
    local_addrs = $ike_addrs
    proposals = aes256-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes128-sha1-modp1024,3des-sha1-modp1024
    local {
      auth = psk
      id = $server_ip
    }
    remote {
      auth = psk
    }
    children {
      l2tp {
        mode = transport
        local_ts = dynamic[udp/1701]
        remote_ts = 0.0.0.0/0[udp/1701]
        esp_proposals = aes256-sha256,aes256-sha1,aes128-sha1,3des-sha1
      }
    }
  }
}
pools {
  pool-eap {
    addrs = 10.201.0.0/26
    dns = 10.200.0.2
  }
  pool-cert {
    addrs = 10.201.0.64/26
    dns = 10.200.0.2
  }
  pool-psk {
    addrs = 10.201.0.128/26
    dns = 10.200.0.2
  }
  pool-eap6 {
    addrs = fdc0:201::100/120
    dns = fdc0:200::2
  }
  pool-cert6 {
    addrs = fdc0:201::200/120
    dns = fdc0:200::2
  }
  pool-psk6 {
    addrs = fdc0:201::300/120
    dns = fdc0:200::2
  }
}
secrets {
  eap-alice {
    id = $user
    secret = $password
  }
  ike-v2 {
    id = psk@lab.test
    secret = $psk
  }
  ike-l2tp {
    secret = $psk
  }
}
CONF
  (cd "$dir" && STRONGSWAN_CONF="$dir/strongswan.conf" SWANCTL_DIR="$dir/swanctl" \
    in_srv env STRONGSWAN_CONF="$dir/strongswan.conf" /usr/sbin/charon-systemd > "$dir/charon.log" 2>&1 < /dev/null & record charon $!)
  for _ in $(seq 50); do [[ -S $dir/charon.vici ]] && break; sleep 0.2; done
  [[ -S $dir/charon.vici ]] || failed charon 'charon did not start'
  in_srv env SWANCTL_DIR="$dir/swanctl" swanctl --load-all --uri "unix://$dir/charon.vici"

  # xl2tpd (behind the IKEv1 transport SA) and pptpd.
  printf '%s * %s *\n' "$user" "$password" > "$dir/chap-secrets"; chmod 600 "$dir/chap-secrets"
  cat > "$dir/options.ppp" <<CONF
name lab
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
ms-dns 10.200.0.2
nodefaultroute
lock
nobsdcomp
novj
novjccomp
nologfd
debug
logfile $dir/pppd.log
auth
CONF
  mppe 128
  # One instance per address, each with its own client range in 10.202.0.0/24.
  local first=100 name
  for address in $l2tp_addrs; do
    if [[ $address == "$server_ip" ]]; then name=xl2tpd; else name=xl2tpd-far; fi
    cat > "$dir/$name.conf" <<CONF
[global]
listen-addr = $address
port = 1701
auth file = $dir/chap-secrets
debug state = yes
debug tunnel = yes
[lns default]
ip range = 10.202.0.$first-10.202.0.$((first + 10))
local ip = 10.200.0.2
require authentication = yes
refuse pap = yes
refuse chap = yes
name = lab
pppoptfile = $dir/options.ppp
length bit = yes
CONF
    (in_srv xl2tpd -D -c "$dir/$name.conf" -C "$dir/$name-control" -p "$dir/$name-own.pid" > "$dir/$name.log" 2>&1 < /dev/null & record "$name" $!)
    first=$((first + 20))
  done
  cat > "$dir/pptpd.conf" <<CONF
option $dir/options.pptpd
localip 10.200.0.2
remoteip 10.203.0.100-110
pidfile $dir/pptpd-own.pid
CONF
  # pppd reads its secrets from /etc/ppp/chap-secrets.
  cp -a /etc/ppp/chap-secrets "$dir/chap-secrets.orig" 2>/dev/null || true
  cp "$dir/chap-secrets" /etc/ppp/chap-secrets
  (in_srv pptpd -f -c "$dir/pptpd.conf" -p "$dir/pptpd-own.pid" > "$dir/pptpd.log" 2>&1 < /dev/null & record pptpd $!)
  sstp_server
  if command -v ocserv >/dev/null; then anyconnect_servers; else echo 'no ocserv is installed: the lab has no AnyConnect server' >&2; fi
  sleep 1
  in_srv ss -lntup | sed 's/^/  server: /'
  # A WireGuard server (wireguard-tools installed): the client configuration is
  # $dir/wg-client.conf. Replies from the "inside" address need it as source.
  local wg_dns=10.200.0.2 wg_client=10.204.0.2/32 wg_allowed=0.0.0.0/0
  if [[ $mode == ns ]]; then wg_dns+=", fdc0:200::2" wg_client+=", fdc0:204::2/128" wg_allowed+=", ::/0"; fi
  if command -v wg >/dev/null; then
    wg genkey | tee "$dir/wg-server.key" | wg pubkey > "$dir/wg-server.pub"
    wg genkey | tee "$dir/wg-client.key" | wg pubkey > "$dir/wg-client.pub"
    in_srv ip link add wg0 type wireguard
    in_srv ip addr add 10.204.0.1/24 dev wg0
    in_srv wg set wg0 listen-port 51820 private-key "$dir/wg-server.key"
    wg_peer
    in_srv ip link set wg0 mtu 1420 up
    in_srv ip route replace 10.204.0.0/24 dev wg0 src 10.200.0.2
    [[ $mode != ns ]] || in_srv ip -6 route replace fdc0:204::/64 dev wg0 src fdc0:200::2
    cat > "$dir/wg-client.conf" <<WG
[Interface]
PrivateKey = $(cat "$dir/wg-client.key")
Address = $wg_client
DNS = $wg_dns
MTU = 1420

[Peer]
PublicKey = $(cat "$dir/wg-server.pub")
AllowedIPs = $wg_allowed
Endpoint = $server_ip:51820
PersistentKeepalive = 0
WG
  fi
  # An OpenVPN 2 server (openvpn installed) on UDP 1194, pool 10.205.0.0/24, in namespace mode
  # with IPv6 and a DNS domain. User $user signs in with the password; user $challenge_user gets a dynamic
  # (CRV1) challenge through deferred authentication, and only its answer signs in.
  if command -v openvpn >/dev/null; then
    cat > "$dir/openvpn-check.sh" <<CHECK
#!/bin/sh
name=\$(sed -n 1p "\$1"); pass=\$(sed -n 2p "\$1")
[ "\$name" = "$user" ] && [ "\$pass" = "$password" ] && exit 0
[ "\$name" = "$challenge_user" ] || exit 1
[ "\$pass" = "CRV1::lab-state::$challenge_code" ] && exit 0
[ "\$pass" = "$password" ] || exit 1
printf '%s' 'CRV1:R,E:lab-state:$(printf %s "$challenge_user" | base64):$challenge_prompt' > "\$auth_failed_reason_file"
printf 0 > "\$auth_control_file"
exit 2
CHECK
    chmod 755 "$dir/openvpn-check.sh"
    cat > "$dir/openvpn.conf" <<OVPN
dev ovpn0
dev-type tun
# Every address, IPv4 and IPv6; replies leave from the address that was asked.
proto udp6
multihome
port 1194
topology subnet
server 10.205.0.0 255.255.255.0
dh none
data-ciphers AES-256-GCM
auth SHA256
tls-version-min 1.2
verify-client-cert none
username-as-common-name
keepalive 5 30
push "dhcp-option DNS 10.200.0.2"
script-security 2
auth-user-pass-verify $dir/openvpn-check.sh via-file
tmp-dir $dir
ca $dir/ca.pem
cert $dir/server.pem
key $dir/server.key
log $dir/openvpn.log
verb 3
OVPN
    if [[ $mode == ns ]]; then
      # The obsolete tun-ipv6 flag older servers push is one MasterVPN refuses.
      install -d "$dir/openvpn-clients"; echo 'push-remove tun-ipv6' > "$dir/openvpn-clients/DEFAULT"
      cat >> "$dir/openvpn.conf" <<OVPN
server-ipv6 fdc0:205::/64
client-config-dir $dir/openvpn-clients
push "dhcp-option DNS6 fdc0:200::2"
push "dhcp-option DOMAIN corp.mastervpn.test"
OVPN
    fi
    (in_srv openvpn --config "$dir/openvpn.conf" >> "$dir/openvpn.log" 2>&1 < /dev/null & record openvpn $!)
    openvpn_ready openvpn
    in_srv ip route replace 10.205.0.0/24 dev ovpn0 src 10.200.0.2
    # Ahead of the route the address of ovpn0 brings (metric 256), which IPv6 keeps beside this one.
    [[ $mode != ns ]] || in_srv ip -6 route replace fdc0:205::/64 dev ovpn0 src fdc0:200::2 metric 100
    # The client's profile: the password or the challenge user signs in with it.
    printf 'client\ndev tun\nproto udp\nremote %s 1194\nnobind\nremote-cert-tls server\ntls-version-min 1.2\ndata-ciphers AES-256-GCM\nauth SHA256\nauth-user-pass\n<ca>\n%s\n</ca>\n' \
      "$server_ip" "$(cat "$dir/ca.pem")" > "$dir/openvpn-client.ovpn"
    if [[ $mode != ns ]]; then sign_in_server; fi
  fi
  servers_listen
  trap - EXIT
  echo "peer up: server $server_ip ($server_name) user $user; state in $dir"
}

# Whether the service itself has the port: another program that took it would answer there too.
holds_port() {
  local service=$1 place=$2 protocol=$3 port=$4 address=${5:-} pid sockets
  pid=$(recorded_pid "$service") || return 1
  sockets=$("$place" ss -Hlnp "--$protocol" "sport = :$port${address:+ and src $address}")
  for pid in "$pid" $(pgrep -P "$pid"); do
    [[ $sockets != *"pid=$pid,"* ]] || return 0
  done
  return 1
}

# Waits until every server that `up` started listens on its ports.
servers_listen() {
  local deadline=$((SECONDS + 60)) service place protocol port address
  while read -r service place protocol port address; do
    until holds_port "$service" "$place" "$protocol" "$port" "$address"; do
      if (( SECONDS >= deadline )) || ! recorded_pid "$service" > /dev/null; then
        failed "$service" "$service does not listen on $protocol port $port${address:+ of $address}"
      fi
      sleep 0.2
    done
  done < <(listeners)
}

# Each server's name (of its pid file and log), where it runs, protocol, port, and the address if it has one of its own.
listeners() {
  local port config
  echo inside in_srv tcp 8080 10.200.0.2
  printf 'dns in_srv %s 53\n' udp tcp
  echo echo in_net tcp 80 203.0.113.10
  if [[ $mode == ns ]]; then
    echo inside6 in_srv tcp 8080 '[fdc0:200::2]'
    echo echo in_net tcp 80 '[2001:db8:113::10]'
    printf 'network-dns in_net %s 53\n' udp tcp
  fi
  printf 'charon in_srv udp %s\n' 500 4500
  echo "xl2tpd in_srv udp 1701 $server_ip"
  echo "xl2tpd-far in_srv udp 1701 $far_ip"
  echo pptpd in_srv tcp 1723
  printf 'sstp in_srv tcp %s\n' 443 4431 4432 4433 4434
  if [[ -d $dir/ocserv ]]; then
    for config in "$dir"/ocserv/*.conf; do
      port=$(sed -n 's/^tcp-port = //p' "$config")
      echo "ocserv/$(basename "$config" .conf) in_srv tcp $port"
    done
    printf 'sso-vpn in_srv tcp %s\n' 4447 4448 4450 4452
    echo sso-page in_net tcp 443 203.0.113.10
  fi
  if [[ -f $dir/openvpn.conf ]]; then echo openvpn in_srv udp 1194; fi
  if [[ -f $dir/sign-in.pid ]]; then
    echo openvpn-sign-in in_srv udp 1195
    for port in 443 80; do printf "sign-in in_srv tcp $port %s\n" "$page_ip" "$other_ip"; done
  fi
}

# pptpd starts a pppd with these options for each call.
mppe() {
  local options=require-mppe-128
  case $1 in
  40) options=$'require-mppe-40\nnomppe-128' ;;
  none) options=nomppe ;;
  esac
  { cat "$dir/options.ppp"; echo "$options"; } > "$dir/options.pptpd"
}

# The WireGuard server knows the client afresh. A server remembers the newest handshake time and
# refuses older ones, so a client whose clock went back needs this.
wg_peer() {
  local allowed=10.204.0.2/32
  [[ $mode != ns ]] || allowed+=,fdc0:204::2/128
  in_srv wg set wg0 peer "$(cat "$dir/wg-client.pub")" remove
  in_srv wg set wg0 peer "$(cat "$dir/wg-client.pub")" allowed-ips "$allowed"
}

# Namespace mode: a NAT router between the client and both the servers' far address and the
# "internet". The client's default routes point at it with a metric that wins over the VM's own.
router() {
  [[ $mode == ns ]] || { echo 'the router needs namespace mode' >&2; exit 2; }
  if ip netns list | grep -qw rarouter; then
    ip netns del rarouter
    ip link del ru0 2>/dev/null || true
    ip link del rv0 2>/dev/null || true
    for family in -4 -6; do while ip $family route del default metric 50 2>/dev/null; do :; done; done
    ip -n rasrv link del rw1 2>/dev/null || true
    ip -n rainet link del rx1 2>/dev/null || true
    ip route replace 203.0.113.0/24 via 172.31.3.2
    ip route replace "$far_ip/32" via "$server_ip"
  fi
  [[ ${1:-} == on ]] || return 0
  ip netns add rarouter
  ip -n rarouter link set lo up
  ip link add ru0 type veth peer name ru1 netns rarouter
  ip link add rv0 type veth peer name rv1 netns rarouter
  ip -n rarouter link add rw0 type veth peer name rw1 netns rasrv
  ip -n rarouter link add rx0 type veth peer name rx1 netns rainet
  local link
  for link in ru1:5 rv1:6 rw0:7 rx0:8; do
    ip -n rarouter addr add "172.31.${link#*:}.1/24" dev "${link%:*}"
    ip -n rarouter -6 addr add "2001:db8:${link#*:}::1/64" dev "${link%:*}" nodad
    ip -n rarouter link set "${link%:*}" up
  done
  ip -n rasrv addr add 172.31.7.2/24 dev rw1; ip -n rasrv -6 addr add 2001:db8:7::2/64 dev rw1 nodad; ip -n rasrv link set rw1 up
  ip -n rainet addr add 172.31.8.2/24 dev rx1; ip -n rainet -6 addr add 2001:db8:8::2/64 dev rx1 nodad; ip -n rainet link set rx1 up
  ip -n rarouter route add "$far_ip/32" via 172.31.7.2; ip -n rarouter route add 203.0.113.0/24 via 172.31.8.2
  ip -n rarouter -6 route add "$far_ip6/128" via 2001:db8:7::2; ip -n rarouter -6 route add 2001:db8:113::/48 via 2001:db8:8::2
  local uplink
  for uplink in 5 6; do
    ip -n rasrv -6 route add "2001:db8:$uplink::/64" via 2001:db8:7::1
    ip -n rainet -6 route add "2001:db8:$uplink::/64" via 2001:db8:8::1
  done
  ip netns exec rarouter sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
    net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  ip netns exec rarouter nft -f - <<NFT
table ip router {
  chain post { type nat hook postrouting priority 100; oifname { "rw0", "rx0" } masquerade; }
}
NFT
  # GRE passes a NAT only with the kernel's PPTP helper.
  modprobe -a nf_conntrack_pptp nf_nat_pptp 2>/dev/null || true
  rm -f "$dir/router-no-pptp"
  ip netns exec rarouter nft -f - 2>/dev/null <<NFT || touch "$dir/router-no-pptp"
table ip router {
  ct helper pptp { type "pptp" protocol tcp; }
  chain helpers { type filter hook prerouting priority 0; ip daddr $far_ip tcp dport 1723 ct helper set "pptp"; }
}
NFT
  ip route del "$far_ip/32" 2>/dev/null || true
  ip route del 203.0.113.0/24 2>/dev/null || true
}

# The new uplink works before the old one goes, as when a computer changes networks. A family it
# lacks gets an unreachable default route, or the VM's own default route would carry it.
uplink() {
  local dev=ru0 other=rv0 net=5 family=$2 host=${3:-2}
  [[ $1 == a ]] || { dev=rv0 other=ru0 net=6; }
  ip link set "$dev" up
  ip addr flush dev "$dev" scope global
  if [[ $family == v6 || $family == none ]]; then
    ip route replace unreachable default metric 50
  else
    ip addr add "172.31.$net.$host/24" dev "$dev"
    ip route replace default via "172.31.$net.1" dev "$dev" metric 50
  fi
  while ip -6 route del default metric 50 2>/dev/null; do :; done
  if [[ $family == v4 || $family == none ]]; then
    ip -6 route add unreachable default metric 50
  else
    ip -6 addr add "2001:db8:$net::$host/64" dev "$dev" nodad
    ip -6 route add default via "2001:db8:$net::1" dev "$dev" metric 50
  fi
  ip link set "$other" down
  [[ $family != none ]] || ip link set "$dev" down
}

# The VPN servers stop answering: every packet of a VPN carrier (IKE, ESP, L2TP,
# PPTP and its GRE, SSTP, AnyConnect, OpenVPN, WireGuard) is dropped in both directions. Everything else
# still flows, so traffic that leaves a client outside its tunnel reaches the
# "internet" page and shows there as a direct exit.
outage() {
  in_srv nft delete table inet raoutage 2>/dev/null || true
  [[ ${1:-} == on ]] || return 0
  in_srv nft -f - <<NFT
table inet raoutage {
  chain in {
    type filter hook input priority -300;
    meta l4proto { esp, gre } drop
    udp dport { 443, 500, 4500, 1701, 1194, 51820 } drop
    tcp dport { 443, 1723, 4440-4452 } drop
  }
  chain out {
    type filter hook output priority -300;
    meta l4proto { esp, gre } drop
    udp sport { 443, 500, 4500, 1701, 1194, 51820 } drop
    tcp sport { 443, 1723, 4440-4452 } drop
  }
}
NFT
}

name() {
  # Replaced whole: the DNS servers read it at any time. The browser sign-in's page never moves.
  printf '%s %s\n' "$1" "$server_name" 203.0.113.10 login.lab.test > "$dir/hosts.new"
  if [[ $mode != ns ]]; then printf '%s %s\n' "$page_ip" "$page_name" "$other_ip" "$other_name" >> "$dir/hosts.new"; fi
  mv "$dir/hosts.new" "$dir/hosts"
}

# The servers see the client's IKE packets from another address, as they would
# behind a NAT router (the client still reaches the server at its own address).
# Both ends detect it and move IKE and ESP into UDP 4500. Old flows are
# forgotten so the rule applies to a client that reuses its ports.
nat() {
  in_srv nft delete table ip ranat 2>/dev/null || true
  if [[ ${1:-} == on ]]; then
    command -v conntrack >/dev/null || { echo 'conntrack (conntrack-tools) is needed to forget old flows' >&2; exit 1; }
    in_srv nft -f - <<NFT
table ip ranat {
  chain in {
    type nat hook input priority 100;
    ip saddr $client_ip udp dport { 500, 4500 } snat to $nat_ip
  }
}
NFT
  fi
  in_srv conntrack -F >/dev/null 2>&1 || true
}

# The server starts a rekey of the connection's CHILD_SA, and for IKEv2 of its
# IKE_SA too (an IKEv1 IKE_SA can only be replaced by signing in again).
rekey() {
  local name=${1:?connection name} uri="unix://$dir/charon.vici"
  in_srv swanctl --rekey --child "$name" --uri "$uri"
  [[ $name == l2tp ]] || in_srv swanctl --rekey --ike "$name" --uri "$uri"
}

spis() {
  # One listing, read from a variable: a second listing could show other SAs,
  # and a pipe into "grep -q" can end the listing early and fail the pipeline.
  local state
  state=$(in_srv ip xfrm state)
  { grep -o 'spi 0x[0-9a-f]*' <<<"$state" || true; } | sort | tr '\n' ' '
  # Whether the SAs are carried in UDP, as behind NAT.
  if grep -q espinudp <<<"$state"; then echo -n 'espinudp'; fi
  echo
}

# Ends every process of a server that `up` recorded, children first, and keeps in `running` whose each was
# and in `identities` which. By pid: a daemon may rewrite its command line, as ocserv does.
end_server() {
  local service=$1 pid
  pid=$(recorded_pid "$service") || return 0
  for pid in $(process_tree "$pid"); do
    identities[$pid]=$(identity "$pid")
    ! kill "$pid" 2>/dev/null || running[$pid]=${service%@*}
  done
}

# Waits until the processes in `running` are gone, and with them their ports; names those that stay.
servers_gone() {
  local deadline=$((SECONDS + 15)) pid gone=0
  for pid in "${!running[@]}"; do
    while [[ -n ${identities[$pid]} && $(identity "$pid") == "${identities[$pid]}" ]]; do
      if (( SECONDS >= deadline )); then
        echo "${running[$pid]} (pid $pid) still runs; its ports:" \
          "$(listeners | awk -v service="${running[$pid]}" '$1 == service { printf "%s %s ", $3, $4 }')" >&2
        # For the next `down`: its parent may be gone.
        echo "$pid ${identities[$pid]}" > "$dir/${running[$pid]}@$pid.pid"
        gone=1
        break
      fi
      sleep 0.2
    done
  done
  return "$gone"
}

down() {
  local file
  local -A running=() identities=()
  [[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
  outage off 2>/dev/null || true
  in_srv nft delete table ip ranat 2>/dev/null || true
  [[ $mode != ns ]] || router off 2>/dev/null || true
  for file in "$dir"/*.pid "$dir"/ocserv/*.pid; do
    file=${file#"$dir/"}
    end_server "${file%.pid}"
  done
  if [[ $mode != ns ]]; then
    # Services an earlier down left running (it once killed only the wrapping shell), known by this
    # directory in their command line or, for charon, its configuration.
    pkill -f "dns-fixture.py serve $dir/" 2>/dev/null || true
    pkill -f "$dir/echo.py" 2>/dev/null || true
    pkill -f "openvpn-sign-in-peer.py $dir serve" 2>/dev/null || true
    pkill -f "anyconnect-sso-peer.py $dir" 2>/dev/null || true
    pkill -f "http.server 8080 --bind 10.200.0.2 --directory $dir/www" 2>/dev/null || true
    for pid in $(pgrep -x charon-systemd); do
      tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -qx "STRONGSWAN_CONF=$dir/strongswan.conf" && kill "$pid" || true
    done
  fi
  if [[ $mode == ns ]]; then
    ip netns pids rasrv 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns pids rainet 2>/dev/null | xargs -r kill 2>/dev/null || true
    sleep 0.5
    ip netns pids rasrv 2>/dev/null | xargs -r kill -9 2>/dev/null || true
    ip netns del rasrv 2>/dev/null || true
    ip netns del rainet 2>/dev/null || true
    ip link del ra0 2>/dev/null || true
    ip link del rd0 2>/dev/null || true
    ip route del 203.0.113.0/24 2>/dev/null || true
  else
    ip link del wg0 2>/dev/null || true
    ip addr del 172.31.1.3/24 dev "$nic" 2>/dev/null || true
    sleep 0.5
    ip rule del priority 100 2>/dev/null || true
    ip route del 10.201.0.0/24 2>/dev/null || true
    ip addr del 10.200.0.2/32 dev lo 2>/dev/null || true
    ip addr del 203.0.113.10/32 dev lo 2>/dev/null || true
    ip addr del "$page_ip/32" dev lo 2>/dev/null || true
    ip addr del "$other_ip/32" dev lo 2>/dev/null || true
    ip addr del "$far_ip/32" dev lo 2>/dev/null || true
    ip addr del "$server_ip/24" dev "$nic" 2>/dev/null || true
    ip xfrm policy flush 2>/dev/null || true
    ip xfrm state flush 2>/dev/null || true
  fi
  if [[ -f $dir/chap-secrets.orig ]]; then cp "$dir/chap-secrets.orig" /etc/ppp/chap-secrets; fi
  # The state stays while a server does: another `down` needs its pid file.
  servers_gone || { echo "not all servers ended; $dir is kept: run down again" >&2; return 1; }
  rm -rf "$dir"
}

[[ $# == 0 || $1 == files ]] || python3 "$here/lab_machine.py" "${BASH_SOURCE[0]}" "$dir"
case ${1:-} in
up) up ;;
down) down ;;
files) files "${2:-}" ;;
compression)
  [[ $EUID -eq 0 && ${2:-} =~ ^(cstp|dtls|off)$ && -d $dir/sso ]] ||
    { echo "usage (as root, with ocserv installed): $0 compression cstp|dtls|off" >&2; exit 2; }
  compression "$2"
  ;;
hang-up) hang_up ;;
outage | nat | router)
  [[ $EUID -eq 0 && ${2:-} =~ ^(on|off)$ ]] || { echo "usage (as root): $0 $1 on|off" >&2; exit 2; }
  "$1" "$2"
  ;;
rekey) rekey "${2:-}" ;;
spis) spis ;;
ocserv)
  [[ $EUID -eq 0 && ${3:-} == restart ]] || { echo "usage (as root): $0 ocserv NAME restart" >&2; exit 2; }
  ocserv_restart "$2"
  ;;
uplink)
  [[ $EUID -eq 0 && ${2:-} =~ ^[ab]$ && ${3:-} =~ ^(v4|v6|dual|none)$ && ${4:-2} =~ ^[0-9]+$ ]] ||
    { echo "usage (as root): $0 uplink a|b v4|v6|dual|none [HOST]" >&2; exit 2; }
  uplink "$2" "$3" "${4:-2}"
  ;;
name)
  [[ $EUID -eq 0 && ${2:-} =~ ^[0-9.]+$ ]] || { echo "usage (as root): $0 name ADDRESS" >&2; exit 2; }
  name "$2"
  ;;
sign-in)
  [[ $EUID -eq 0 && ${2:-} =~ ^(expect|hold|approve|refuse|state)$ && ${3:-0} =~ ^[0-9]+$ ]] ||
    { echo "usage (as root): $0 sign-in expect SECONDS|hold SECONDS|approve|refuse|state" >&2; exit 2; }
  [[ -f $dir/sign-in.pid ]] || { echo 'no web sign-in server runs: it needs RA_MODE=vm and openvpn' >&2; exit 1; }
  python3 "$here/openvpn-sign-in-peer.py" "$dir" "${@:2}"
  ;;
wg-peer) wg_peer ;;
mppe)
  [[ $EUID -eq 0 && ${2:-} =~ ^(128|40|none)$ ]] || { echo "usage (as root): $0 mppe 128|40|none" >&2; exit 2; }
  mppe "$2"
  ;;
*) echo "usage: $0 up|down|outage on|off|nat on|off|rekey NAME|spis|name ADDRESS|sign-in ORDER|ocserv NAME restart|compression cstp|dtls|off|hang-up|files [chr]|router on|off|uplink a|b v4|v6|dual|none [HOST]|wg-peer|mppe 128|40|none" >&2; exit 2 ;;
esac
