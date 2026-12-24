# Sourced by the root lab launchers; disposable VM only. Two stages:
#   lab_outer_up/lab_outer_down: a network namespace with one veth that
#     reaches the internet only through NAT, so the VM's own routes, firewall
#     and resolver are never changed by a controller inside it.
#   lab_inner_up/lab_inner_down: run inside that namespace and a private mount
#     namespace; gives the controller its own /run, /etc, system bus and
#     systemd-resolved, with lan0 as the only uplink.
# A launcher without an uplink makes both namespaces itself and calls
# lab_private_up/lab_inner_down. Callers define fail() and run the inner stage
# through lab_enter.

lab_upstream_dns() {
  # The approved bootstrap lookup uses the VM's own upstream resolver.
  local upstream
  upstream=$(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1 || true)
  [[ -n $upstream ]] || fail 'Could not find an IPv4 upstream DNS server for the VM.'
  printf '%s\n' "$upstream"
}

lab_require_tools() {
  local tool
  for tool in unshare mount umount ip nft sysctl dbus-daemon busctl resolvectl "$@"; do
    command -v "$tool" >/dev/null || fail "Missing prerequisite: $tool"
  done
  [[ -x /usr/lib/systemd/systemd-resolved ]] || fail 'Missing prerequisite: systemd-resolved'
}

# lab_outer_up NAME HOST_VETH UPLINK_IP CLIENT_IP  (each address in one /30)
lab_outer_up() {
  lab_net=$1 lab_host_if=$2 lab_uplink=$3 lab_client=$4
  lab_table=${lab_net}_nat
  [[ ! -e /run/netns/$lab_net ]] || fail "A previous run left /run/netns/$lab_net; delete it with: ip netns del $lab_net"
  ! nft list table ip "$lab_table" >/dev/null 2>&1 || fail "A previous run left nft table ip $lab_table; delete it with: nft delete table ip $lab_table"
  lab_forwarding=$(sysctl -n net.ipv4.ip_forward)
  lab_outer_ready=true
  ip netns add "$lab_net"
  ip link add "$lab_host_if" type veth peer name lan0 netns "$lab_net"
  ip address add "$lab_uplink/30" dev "$lab_host_if"
  ip link set "$lab_host_if" up
  ip -n "$lab_net" address add "$lab_client/30" dev lan0
  ip -n "$lab_net" link set lo up
  ip -n "$lab_net" link set lan0 up
  ip -n "$lab_net" route add default via "$lab_uplink" dev lan0
  # NAT only the namespace's address; nothing else in the VM is forwarded.
  nft -f - <<NFT
table ip $lab_table {
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "$lab_host_if" ip saddr != $lab_client drop
  }
  chain postrouting {
    type nat hook postrouting priority 100; policy accept;
    ip saddr $lab_client oifname != "$lab_host_if" masquerade
  }
}
NFT
  sysctl -qw net.ipv4.ip_forward=1
}

lab_outer_down() {
  [[ ${lab_outer_ready:-} == true ]] || return 0
  ip netns del "$lab_net" >/dev/null 2>&1 || true
  nft delete table ip "$lab_table" >/dev/null 2>&1 || true
  sysctl -qw net.ipv4.ip_forward="$lab_forwarding" || true
  lab_outer_ready=
}

# lab_enter SCRIPT ARGS...: run SCRIPT in the namespace with a private mount namespace.
lab_enter() {
  ip netns exec "$lab_net" unshare --mount --propagation private --fork /bin/bash "$@"
}

lab_mount_owned() { mount "$@"; lab_mounts+=("${!#}"); }

# lab_private_up NAME: a private /run, /etc, system bus and systemd-resolved for
# the network namespace this runs in, whose lo must be up. Sets lab_workdir under
# /run. lab_inner_down undoes it.
lab_private_up() {
  local name=$1
  [[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]] || fail 'Network namespace isolation failed.'
  [[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]] || fail 'Mount namespace isolation failed.'
  lab_mounts=()
  mount --make-rprivate /
  mount -t tmpfs -o mode=0755,nosuid,nodev,noexec "$name" /run
  lab_workdir=$(mktemp -d "/run/$name.XXXXXX")
  mkdir -p /run/dbus /run/systemd
  chmod 0755 /run/dbus /run/systemd
  install -d -o systemd-resolve -g systemd-resolve -m 0755 /run/systemd/resolve
  touch /run/systemd/resolve/stub-resolv.conf /run/systemd/resolve/resolv.conf
  [[ -f /usr/lib/systemd/resolv.conf ]] || fail 'The VM needs the systemd static stub resolver configuration.'
  mkdir "$lab_workdir/etc-upper" "$lab_workdir/etc-work"
  # The merged /etc takes its root mode from the upper layer.
  chmod 0755 "$lab_workdir/etc-upper"
  lab_mount_owned -t overlay -o "lowerdir=/etc,upperdir=$lab_workdir/etc-upper,workdir=$lab_workdir/etc-work" mastervpn-etc /etc
  ln -sfn /usr/lib/systemd/resolv.conf /etc/resolv.conf
  mkdir "$lab_workdir/systemd" "$lab_workdir/empty"
  chmod 0755 "$lab_workdir/systemd" "$lab_workdir/empty"
  cat > "$lab_workdir/systemd/resolved.conf" <<'RESOLVED'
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
  chmod 0644 "$lab_workdir/systemd/resolved.conf"
  lab_mount_owned --bind "$lab_workdir/systemd" /etc/systemd
  local directory
  for directory in /usr/lib/systemd/resolved.conf.d /usr/local/lib/systemd/resolved.conf.d; do
    [[ ! -d $directory ]] || lab_mount_owned --bind "$lab_workdir/empty" "$directory"
  done
  cat > "$lab_workdir/bus.conf" <<'BUS'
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
  env -i PATH="$PATH" dbus-daemon --nofork --config-file="$lab_workdir/bus.conf" > "$lab_workdir/bus.log" 2>&1 &
  lab_bus_pid=$!
  for _ in {1..100}; do
    [[ -S /run/dbus/system_bus_socket ]] && break
    kill -0 "$lab_bus_pid" 2>/dev/null || fail 'The private bus failed to start.'
    sleep 0.1
  done
  [[ -S /run/dbus/system_bus_socket ]] || fail 'The private bus did not create its socket.'
  chmod 0666 /run/dbus/system_bus_socket
  env -i PATH="$PATH" SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=warning \
    /usr/lib/systemd/systemd-resolved > "$lab_workdir/resolved.log" 2>&1 &
  lab_resolver_pid=$!
  local ready=false
  for _ in {1..100}; do
    if timeout 1s busctl --system get-property org.freedesktop.resolve1 /org/freedesktop/resolve1 org.freedesktop.resolve1.Manager ResolvConfMode > "$lab_workdir/resolver.mode" 2>/dev/null; then
      [[ $(< "$lab_workdir/resolver.mode") == 's "static"' ]] || fail 'The private resolver did not recognize its stub configuration.'
      ready=true
      break
    fi
    kill -0 "$lab_resolver_pid" 2>/dev/null || fail 'The private resolver failed to start.'
    sleep 0.1
  done
  [[ $ready == true ]] || fail 'The private resolver did not become ready.'
}

# lab_inner_up NAME UPSTREAM_DNS: lab_private_up, with lan0 as the resolver's uplink.
lab_inner_up() {
  local name=$1 upstream=$2
  lab_private_up "$name"
  resolvectl dns lan0 "$upstream"
  resolvectl default-route lan0 yes
}

lab_inner_down() {
  local pid
  for pid in ${lab_resolver_pid:-} ${lab_bus_pid:-}; do
    kill -TERM "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  lab_resolver_pid= lab_bus_pid=
  local unmounted=true i
  for ((i=${#lab_mounts[@]}-1; i>=0; i--)); do
    umount -- "${lab_mounts[i]}" >/dev/null 2>&1 || unmounted=false
  done
  lab_mounts=()
  [[ $unmounted != true || -z ${lab_workdir:-} ]] || rm -rf -- "$lab_workdir"
}
