#!/bin/bash
# Local IKEv2, L2TP/IPsec, PPTP and SSTP servers for qualifying the remote-access engine.
# Run as root in a disposable VM (mvpn-lab); it never touches the VM's own routes
# except 172.31.1.0/24, 203.0.113.0/24 and 198.18.0.2, and uses only documentation ranges.
#
#   remote-access-peer.sh up      start the servers (state in /var/tmp/ra-peer)
#   remote-access-peer.sh down    stop them and remove every namespace and link
#   remote-access-peer.sh outage on|off   the VPN servers go silent; the "internet" stays up
#   remote-access-peer.sh nat on|off      the servers see the client as behind a NAT router
#   remote-access-peer.sh rekey NAME      rekey connection NAME (eap, cert, psk, l2tp) from the server
#   remote-access-peer.sh spis            the SPIs of the servers' IPsec SAs, on one line
#
# RA_MODE=vm runs the servers directly on a dedicated server VM instead (no
# namespaces): RA_NIC (default enp0s8) is the lab network, address 172.31.1.2,
# for a client VM at 172.31.1.1. "internet" 203.0.113.10 and "inside" 10.200.0.2
# are addresses of the server itself, so a direct page shows exit=172.31.1.1
# and a page through a tunnel shows the client's address in a tunnel pool.
#
# Topology (client is the VM's main namespace):
#   main --ra0/ra1-- rasrv (VPN servers, 172.31.1.2; "inside": 10.200.0.2 HTTP+DNS)
#   main --rd0/rd1-- rainet ("internet": 203.0.113.10, replies exit=<source address>)
#   rasrv --rs0/rs1-- rainet (the servers NAT client pools to 172.31.4.1)
# A page fetched directly shows exit=172.31.3.1, through a tunnel exit=172.31.4.1.
set -euo pipefail

dir=/var/tmp/ra-peer
here=$(readlink -f -- "$(dirname -- "${BASH_SOURCE[0]}")")
server_ip=172.31.1.2
# An address of the server behind a router, which a full tunnel's own routes cover: the client must
# keep its carrier off the tunnel. In VM mode every server answers there, behind the client's
# default gateway (this VM); in namespace mode SSTP does.
far_ip=198.18.0.2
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

mode=${RA_MODE:-ns}
nic=${RA_NIC:-enp0s8}

# Where the servers listen: the far address too in VM mode. xl2tpd answers
# from the address the route picks, not the one asked, so each address gets
# its own xl2tpd: a reply from the wrong one misses the IPsec transport SA.
if [[ $mode == ns ]]; then ike_addrs=$server_ip; l2tp_addrs=$server_ip; pptp_bind="bind $server_ip"
else ike_addrs="$server_ip, $far_ip"; l2tp_addrs="$server_ip $far_ip"; pptp_bind=""; fi

in_srv() { if [[ $mode == ns ]]; then ip netns exec rasrv "$@"; else "$@"; fi; }
in_net() { if [[ $mode == ns ]]; then ip netns exec rainet "$@"; else "$@"; fi; }
# A recorded pid is the shell that ran in_srv or in_net in the background; the service is its child.
kill_tree() {
  local child
  for child in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$child"; done
  kill "$1" 2>/dev/null || true
}

# SSTP: sstp-peer.py on TCP 443, and on 4431 to 4434 the servers a
# client must refuse. Clients get addresses in 10.206.0.0/24. The certificates of the refused ones
# come from the same CA, so only what each is for can be the reason.
sstp_server() {
  local name san extra
  for name in other-name relay revocation; do
    san=$server_name extra=''
    [[ $name != other-name ]] || san=other.lab.test
    [[ $name != revocation ]] || extra='crlDistributionPoints=URI:http://crl.lab.test/lab.crl'
    openssl req -newkey rsa:3072 -nodes -keyout "$dir/$name.key" -out "$dir/$name.csr" -subj "/CN=$san" 2>/dev/null
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n%s\n' \
      "$san" "$extra" > "$dir/$name.ext"
    openssl x509 -req -in "$dir/$name.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial \
      -out "$dir/$name.pem" -days 30 -extfile "$dir/$name.ext" 2>/dev/null
    chmod 600 "$dir/$name.key"
  done
  (in_srv python3 "$here/sstp-peer.py" "$dir" "$dir/options.ppp" > "$dir/sstp.log" 2>&1 < /dev/null & echo $! > "$dir/sstp.pid")
}

up() {
  [[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
  [[ -e $dir ]] && { echo "already up ($dir exists); run down first" >&2; exit 1; }
  install -d -m 0755 "$dir" "$dir/swanctl/x509" "$dir/swanctl/x509ca" "$dir/swanctl/private" "$dir/www"
  modprobe ppp_mppe 2>/dev/null || true
  modprobe ppp_generic pppoe 2>/dev/null || true
  modprobe nf_conntrack_pptp nf_conntrack_proto_gre 2>/dev/null || true

  if [[ $mode != ns ]]; then
    ip addr add "$server_ip/24" dev "$nic"; ip link set "$nic" up
    # A second address for the client VM's default gateway: its "internet" route must not point at the VPN server itself.
    ip addr add 172.31.1.3/24 dev "$nic"
    ip addr add 10.200.0.2/32 dev lo
    ip addr add 203.0.113.10/32 dev lo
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
    in_srv sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    in_srv nft -f - <<NFT
table ip lab_nat {
  chain post { type nat hook postrouting priority 100; ip saddr { 10.201.0.0/24, 10.202.0.0/24, 10.203.0.0/24, 10.206.0.0/24 } oifname "rs0" masquerade; }
}
NFT

  fi

  # Services: "inside" page and DNS (rasrv), "internet" echo page (rainet).
  echo 'hello through remote access' > "$dir/www/index.txt"
  # A file large enough to need full-size packets for a while, and its checksum.
  head -c 8388608 /dev/urandom > "$dir/www/big.bin"
  sha256sum < "$dir/www/big.bin" | cut -d' ' -f1 > "$dir/www/big.sha256"
  (in_srv python3 -m http.server 8080 --bind 10.200.0.2 --directory "$dir/www" > "$dir/inside.log" 2>&1 & echo $! > "$dir/inside.pid")
  # In VM mode the Windows harness also asks the gateway address 172.31.1.3 directly (split DNS).
  also=(); [[ $mode == ns ]] || also=(--also 172.31.1.3)
  (cd "$here" && in_srv python3 dns-fixture.py serve "$dir/dns.ready" "${also[@]}" > "$dir/dns.log" 2>&1 & echo $! > "$dir/dns.pid")
  cat > "$dir/echo.py" <<'PY'
import http.server, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"exit={self.client_address[0]}\n".encode()
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("203.0.113.10", 80), H).serve_forever()
PY
  (in_net python3 "$dir/echo.py" > "$dir/echo.log" 2>&1 & echo $! > "$dir/echo.pid")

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
    pools = pool-eap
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
        local_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256,aes128-sha256,aes128-sha1,aes256gcm16,aes256-sha1,3des-sha1
      }
    }
  }
  cert {
    version = 2
    local_addrs = $ike_addrs
    pools = pool-cert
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
        local_ts = 0.0.0.0/0
        esp_proposals = aes256-sha256,aes128-sha256,aes256gcm16
      }
    }
  }
  psk {
    version = 2
    local_addrs = $ike_addrs
    pools = pool-psk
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
        local_ts = 0.0.0.0/0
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
    in_srv env STRONGSWAN_CONF="$dir/strongswan.conf" /usr/sbin/charon-systemd > "$dir/charon.out" 2>&1 < /dev/null & echo $! > "$dir/charon.pid")
  for _ in $(seq 50); do [[ -S $dir/charon.vici ]] && break; sleep 0.2; done
  [[ -S $dir/charon.vici ]] || { echo 'charon did not start'; cat "$dir/charon.out"; exit 1; }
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
  cat > "$dir/options.pptpd" <<CONF
$(cat "$dir/options.ppp")
require-mppe-128
CONF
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
    (in_srv xl2tpd -D -c "$dir/$name.conf" -C "$dir/$name-control" -p "$dir/$name.pid" > "$dir/$name.log" 2>&1 < /dev/null &)
    first=$((first + 20))
  done
  cat > "$dir/pptpd.conf" <<CONF
option $dir/options.pptpd
localip 10.200.0.2
remoteip 10.203.0.100-110
$pptp_bind
pidfile $dir/pptpd.pid
CONF
  # pppd reads its secrets from /etc/ppp/chap-secrets.
  cp -a /etc/ppp/chap-secrets "$dir/chap-secrets.orig" 2>/dev/null || true
  cp "$dir/chap-secrets" /etc/ppp/chap-secrets
  (in_srv pptpd -f -c "$dir/pptpd.conf" -p "$dir/pptpd.pid" > "$dir/pptpd.log" 2>&1 < /dev/null &)
  sstp_server
  sleep 1
  in_srv ss -lntup | sed 's/^/  server: /'
  # A WireGuard server for the Windows qualification (VM mode, wireguard-tools installed): the
  # client configuration is $dir/wg-client.conf. Replies from the "inside" address need it as source.
  if [[ $mode != ns ]] && command -v wg >/dev/null; then
    wg genkey | tee "$dir/wg-server.key" | wg pubkey > "$dir/wg-server.pub"
    wg genkey | tee "$dir/wg-client.key" | wg pubkey > "$dir/wg-client.pub"
    ip link add wg0 type wireguard
    ip addr add 10.204.0.1/24 dev wg0
    wg set wg0 listen-port 51820 private-key "$dir/wg-server.key" peer "$(cat "$dir/wg-client.pub")" allowed-ips 10.204.0.2/32
    ip link set wg0 mtu 1420 up
    ip route replace 10.204.0.0/24 dev wg0 src 10.200.0.2
    cat > "$dir/wg-client.conf" <<WG
[Interface]
PrivateKey = $(cat "$dir/wg-client.key")
Address = 10.204.0.2/32
DNS = 10.200.0.2
MTU = 1420

[Peer]
PublicKey = $(cat "$dir/wg-server.pub")
AllowedIPs = 0.0.0.0/0
Endpoint = $server_ip:51820
PersistentKeepalive = 0
WG
  fi
  # An OpenVPN 2 server for the Windows qualification (VM mode, openvpn installed) on UDP 1194,
  # pool 10.205.0.0/24. User $user signs in with the password; user $challenge_user gets a dynamic
  # (CRV1) challenge through deferred authentication, and only its answer signs in.
  if [[ $mode != ns ]] && command -v openvpn >/dev/null; then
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
writepid $dir/openvpn.pid
log $dir/openvpn.log
verb 3
OVPN
    openvpn --config "$dir/openvpn.conf" --daemon
    for _ in $(seq 30); do grep -q 'Initialization Sequence Completed' "$dir/openvpn.log" 2>/dev/null && break; sleep 1; done
    ip route replace 10.205.0.0/24 dev ovpn0 src 10.200.0.2
    # The client's profile: the password or the challenge user signs in with it.
    printf 'client\ndev tun\nproto udp\nremote %s 1194\nnobind\nremote-cert-tls server\ntls-version-min 1.2\ndata-ciphers AES-256-GCM\nauth SHA256\nauth-user-pass\n<ca>\n%s\n</ca>\n' \
      "$server_ip" "$(cat "$dir/ca.pem")" > "$dir/openvpn-client.ovpn"
  fi
  echo "peer up: server $server_ip ($server_name) user $user; state in $dir"
}

# The VPN servers stop answering: every packet of a VPN carrier (IKE, ESP, L2TP,
# PPTP and its GRE, SSTP, OpenVPN, WireGuard) is dropped in both directions. Everything else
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
    udp dport { 500, 4500, 1701, 1194, 51820 } drop
    tcp dport { 443, 1723 } drop
  }
  chain out {
    type filter hook output priority -300;
    meta l4proto { esp, gre } drop
    udp sport { 500, 4500, 1701, 1194, 51820 } drop
    tcp sport { 443, 1723 } drop
  }
}
NFT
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

down() {
  [[ $EUID -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
  outage off 2>/dev/null || true
  in_srv nft delete table ip ranat 2>/dev/null || true
  for name in inside dns echo charon sstp; do
    [[ -f $dir/$name.pid ]] && kill_tree "$(cat "$dir/$name.pid")"
  done
  if [[ $mode != ns ]]; then
    # Services an earlier down left running (it once killed only the wrapping shell), known by this
    # directory in their command line or, for charon, its configuration.
    pkill -f "dns-fixture.py serve $dir/" 2>/dev/null || true
    pkill -f "$dir/echo.py" 2>/dev/null || true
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
    pkill -f "$dir/xl2tpd" 2>/dev/null || true
    pkill -f "$dir/pptpd.conf" 2>/dev/null || true
    if [[ -f $dir/openvpn.pid ]]; then kill "$(cat "$dir/openvpn.pid")" 2>/dev/null || true; fi
    ip link del wg0 2>/dev/null || true
    ip addr del 172.31.1.3/24 dev "$nic" 2>/dev/null || true
    sleep 0.5
    ip rule del priority 100 2>/dev/null || true
    ip route del 10.201.0.0/24 2>/dev/null || true
    ip addr del 10.200.0.2/32 dev lo 2>/dev/null || true
    ip addr del 203.0.113.10/32 dev lo 2>/dev/null || true
    ip addr del "$far_ip/32" dev lo 2>/dev/null || true
    ip addr del "$server_ip/24" dev "$nic" 2>/dev/null || true
    ip xfrm policy flush 2>/dev/null || true
    ip xfrm state flush 2>/dev/null || true
  fi
  if [[ -f $dir/chap-secrets.orig ]]; then cp "$dir/chap-secrets.orig" /etc/ppp/chap-secrets; fi
  rm -rf "$dir"
}

case ${1:-} in
up) up ;;
down) down ;;
outage | nat)
  [[ $EUID -eq 0 && ${2:-} =~ ^(on|off)$ ]] || { echo "usage (as root): $0 $1 on|off" >&2; exit 2; }
  "$1" "$2"
  ;;
rekey) rekey "${2:-}" ;;
spis) spis ;;
*) echo "usage: $0 up|down|outage on|off|nat on|off|rekey NAME|spis" >&2; exit 2 ;;
esac
