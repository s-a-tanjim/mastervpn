"""Servers and routers that are not ours, for remote-access-smoke.py on both platforms.

MikroTik CHR is a VPN server, OpenWrt a home router. This module holds what does not depend on
where they run: the pinned images, their configurations, and what each server cannot do.
independent-peer.py runs them in the lab, ../windows/router-vms.py makes VirtualBox VMs of them."""
import dataclasses
import hashlib
import ipaddress
from pathlib import Path
import re
import shutil
import subprocess
import urllib.request
import zipfile
import zlib


# Images.

@dataclasses.dataclass(frozen=True)
class Image:
    """A vendor's disk image. `sha256` is what the vendor publishes at `published`."""
    name: str
    url: str
    published: str
    sha256: str


CHR_VERSION, OPENWRT_VERSION = "7.25.3", "25.12.7"
CHR_FILES = f"https://download.mikrotik.com/routeros/{CHR_VERSION}/chr-{CHR_VERSION}.img.zip"
OPENWRT_FILES = f"https://downloads.openwrt.org/releases/{OPENWRT_VERSION}/targets/x86/64/"
IMAGES = {
    "chr": Image(f"chr-{CHR_VERSION}.img", CHR_FILES, f"{CHR_FILES}.sha256",
                 "ef2a64816834a4b178a7e21e2976377b3dd5c79dff4cba9d2e3deb3b0518b1d5"),
    "openwrt": Image(f"openwrt-{OPENWRT_VERSION}.img", f"{OPENWRT_FILES}openwrt-{OPENWRT_VERSION}-x86-64-generic-ext4-combined.img.gz",
                     f"{OPENWRT_FILES}sha256sums", "968ef1e1c9aaa312048a13f175c9fe98de758b304fffa08cb9e61e182fca4821"),
}


class Unavailable(Exception):
    """An image or a program this computer lacks."""


def verified(path, image):
    """`path` if it is exactly the file the vendor published."""
    if not re.fullmatch(r"[0-9a-f]{64}", image.sha256):
        raise Unavailable(f"no checksum is recorded for {image.name}: take it from {image.published}")
    with open(path, "rb") as file:
        found = hashlib.file_digest(file, "sha256").hexdigest()
    if found != image.sha256:
        raise Unavailable(f"{path} has the SHA-256 {found}, but {image.published} says {image.sha256}")
    return path


def unpack(packed, target):
    """The disk image inside a .zip or .gz file."""
    if packed.suffix == ".zip":
        with zipfile.ZipFile(packed) as archive, archive.open(archive.namelist()[0]) as source, open(target, "wb") as out:
            shutil.copyfileobj(source, out)
        return
    # OpenWrt appends a signature to the compressed image, which the gzip module refuses.
    stream = zlib.decompressobj(wbits=31)
    with open(packed, "rb") as source, open(target, "wb") as out:
        while not stream.eof and (data := source.read(1 << 20)):
            out.write(stream.decompress(data))
    if not stream.eof:
        raise Unavailable(f"{packed} is cut short")


def fetch_image(kind, cache):
    """The unpacked image, downloaded once into `cache` and checked before it is used."""
    image, packed = IMAGES[kind], Path(cache, IMAGES[kind].url.rsplit("/", 1)[1])
    disk = Path(cache, image.name)
    if not disk.exists():
        packed.parent.mkdir(parents=True, exist_ok=True)
        if not packed.exists():
            print(f"downloading {image.url}", flush=True)
            part = packed.with_name(packed.name + ".part")
            try:
                with urllib.request.urlopen(image.url, timeout=60) as source, open(part, "wb") as out:
                    shutil.copyfileobj(source, out)
            except OSError as error:
                raise Unavailable(f"could not download {image.url}: {error}") from error
            part.rename(packed)
        verified(packed, image)
        part = disk.with_name(disk.name + ".part")
        unpack(packed, part)
        part.rename(disk)
        packed.unlink()
    return disk


def second_partition(disk):
    """The byte offset of a disk image's second partition (MBR)."""
    with open(disk, "rb") as file:
        table = file.read(512)
    if table[510:] != b"\x55\xaa":
        raise Unavailable(f"{disk} has no partition table")
    return int.from_bytes(table[446 + 16 + 8:446 + 16 + 12], "little") * 512


def put_files(disk, files):
    """Writes {path: text} into the ext4 root of an OpenWrt image, as root's and for root only."""
    if not shutil.which("debugfs"):
        raise Unavailable("debugfs (e2fsprogs) is needed to configure the OpenWrt image")
    image = f"{disk}?offset={second_partition(disk)}"
    for path, text in files.items():
        source = Path(f"{disk}.file")
        source.write_text(text)
        commands = f"rm {path}\nwrite {source} {path}\nsif {path} mode 0100700\nsif {path} uid 0\nsif {path} gid 0\n"
        subprocess.run(["debugfs", "-w", "-f", "/dev/stdin", image], input=commands, text=True, capture_output=True, check=True)
        source.unlink()
        stored = subprocess.run(["debugfs", "-R", f"cat {path}", image], text=True, capture_output=True, check=True).stdout
        if stored != text:
            raise Unavailable(f"could not write {path} into {disk}")


# MikroTik CHR.

MACS = {name: f"52:54:00:4d:56:{number:02x}" for number, name in enumerate(("lab", "net", "inside", "far", "management"), 1)}


@dataclasses.dataclass(frozen=True)
class Site:
    """Where a CHR stands. `addresses` and `routes` are (address or network, interface or gateway)."""
    links: tuple
    addresses: tuple
    routes: tuple
    far: tuple          # Its own addresses behind a router.
    exit: str           # The interface whose address the clients' traffic leaves with.
    radius: str         # The RADIUS server.
    manager: str        # The one address that may sign in.
    carries_ipv6: bool


NAMESPACE_SITE = Site(
    links=("lab", "net", "inside", "far", "management"),
    addresses=(("172.31.1.2/24", "lab"), ("172.31.4.1/24", "net"), ("10.200.0.1/24", "inside"), ("172.31.7.2/24", "far"),
               ("2001:db8:4::1/64", "net"), ("fdc0:200::1/64", "inside"), ("2001:db8:7::2/64", "far")),
    routes=(("0.0.0.0/0", "172.31.4.2"), ("::/0", "2001:db8:4::2"), ("10.210.0.53/32", "10.200.0.2"),
            ("fdc0:210::53/128", "fdc0:200::2"), ("2001:db8:5::/64", "2001:db8:7::1"), ("2001:db8:6::/64", "2001:db8:7::1"),
            ("172.31.9.0/24", "172.31.7.1")),
    far=("198.18.0.2/32", "2001:db8:98::2/128"), exit="net", radius="10.200.0.2", manager="fe80::1", carries_ipv6=True)
VM_ADDRESS, VM_FAR = "172.31.1.7", "198.18.0.7"


def vm_site(manager):
    """Beside the server VM of the Windows lab, which stays the inside and the "internet"."""
    return Site(links=("lab",), addresses=((f"{VM_ADDRESS}/24", "lab"),), routes=(("0.0.0.0/0", "172.31.1.2"),),
                far=(f"{VM_FAR}/32",), exit="lab", radius="10.200.0.2", manager=manager, carries_ipv6=False)


def link_local(mac):
    """The address a network card gives itself (EUI-64)."""
    octets = bytes.fromhex(mac.replace(":", ""))
    return str(ipaddress.IPv6Address(b"\xfe\x80" + bytes(6) + bytes([octets[0] ^ 2]) + octets[1:3] + b"\xff\xfe" + octets[3:]))


def quoted(text):
    """A RouterOS string."""
    return '"' + re.sub(r'(["\\$?])', r"\\\1", text) + '"'


# Which IKEv2 sign-in is on: one at a time, so no client can match another one's.
IDENTITIES = {
    "ikev2-eap": "auth-method=eap-radius certificate=server my-id=fqdn:{name} remote-id=ignore",
    "ikev2-cert": "auth-method=digital-signature certificate=server my-id=fqdn:{name} remote-id=user-fqdn:client@lab.test",
    "ikev2-psk": "auth-method=pre-shared-key secret={psk} my-id=fqdn:{name} remote-id=user-fqdn:psk@lab.test",
}
# The carriers `outage` silences.
SILENCED = ("protocol=gre", "protocol=ipsec-esp", "protocol=udp {side}-port=500,1194,1701,4500,51820", "protocol=tcp {side}-port=443,1194,1723")


def routeros_script(site, name, user, password, psk, radius_secret, wireguard_key, wireguard_peer):
    """What makes a fresh CHR the lab's server: an .rsc to import, and then the commands that name a
    certificate, for `CERTIFICATE_UNKNOWN`. It expects ca, server and other-name as PEM files, and
    gives every protocol the lab's user, resolver and address ranges. Every name and value
    is in the CLI reference of its release: https://manual.mikrotik.com/docs/7.25/cli-reference/"""
    v6 = site.carries_ipv6
    script = [f'/interface/ethernet/set [find mac-address="{MACS[link].upper()}"] name={link}' for link in site.links]
    add, with_certificate = script.append, []
    add("/ip/dhcp-client/remove [find]")
    add("/interface/bridge/add name=servers protocol-mode=none")
    for address, link in (*site.addresses, *((address, "servers") for address in site.far)):
        add(f"/ipv6/address/add address={address} interface={link} advertise=no" if ":" in address
            else f"/ip/address/add address={address} interface={link}")
    for network, gateway in site.routes:
        add(f"/{'ipv6' if ':' in network else 'ip'}/route/add dst-address={network} gateway={gateway}")
    add("/ip/service/disable [find dynamic=no name!=ssh]")
    add("/system/logging/action/set [find name=memory] memory-lines=5000")
    for topic in ("sstp", "pptp", "l2tp", "ovpn", "ppp", "ipsec"):
        add(f"/system/logging/add topics={topic},debug,!packet")
    for file in ("ca", "server", "other-name"):
        add(f'/certificate/import file-name={file}.pem name={file} passphrase=""{" trusted=yes" if file == "ca" else ""}')
        if file != "ca":
            add(f'/certificate/import file-name={file}.key name={file} passphrase=""')

    # PPTP, L2TP, SSTP and OpenVPN share one PPP profile.
    add("/ip/pool/add name=ppp ranges=10.202.0.100-10.202.0.199")
    add("/ppp/profile/add name=lab local-address=10.202.0.1 remote-address=ppp dns-server=10.200.0.2 "
        "use-encryption=yes use-compression=no use-ipv6=no change-tcp-mss=yes")
    add(f"/ppp/secret/add name={quoted(user)} password={quoted(password)} service=any profile=lab")
    add("/interface/pptp-server/server/set enabled=yes authentication=mschap2 default-profile=lab")
    add(f"/interface/l2tp-server/server/set enabled=no use-ipsec=required ipsec-secret={quoted(psk)} authentication=mschap2 default-profile=lab")
    with_certificate.append("/interface/sstp-server/server/set enabled=yes port=443 certificate=server authentication=mschap2 "
        "tls-version=only-1.2 pfs=yes ciphers=aes256-gcm-sha384,aes256-sha default-profile=lab")
    for protocol in ("udp", "tcp"):
        with_certificate.append(f"/interface/ovpn-server/server/add name={protocol} protocol={protocol} port=1194 mode=ip netmask=24 certificate=server "
            "auth=sha256 cipher=aes256-gcm tls-version=only-1.2 require-client-certificate=no default-profile=lab disabled=no")

    # IKEv2, and the IKEv1 that L2TP's server makes from the default profile and proposal.
    add("/ip/ipsec/profile/set [find name=default] hash-algorithm=sha1 enc-algorithm=aes-256,aes-128,3des dh-group=modp2048,modp1024")
    add("/ip/ipsec/proposal/set [find name=default] auth-algorithm=sha256,sha1 enc-algorithm=aes-256-cbc,aes-128-cbc pfs-group=none")
    add("/ip/ipsec/profile/add name=ike2 hash-algorithm=sha256 enc-algorithm=aes-256,aes-128 dh-group=ecp256,modp2048,modp1024 dpd-interval=10s")
    add("/ip/ipsec/proposal/add name=ike2 auth-algorithm=sha256,sha1 enc-algorithm=aes-256-gcm,aes-256-cbc,aes-128-cbc pfs-group=none")
    add("/ip/pool/add name=ike2 ranges=10.201.0.10-10.201.0.99")
    add("/ip/ipsec/mode-config/add name=ike2 address-pool=ike2 address-prefix-length=32 system-dns=no static-dns=10.200.0.2")
    add("/ip/ipsec/policy/group/add name=ike2")
    add("/ip/ipsec/policy/add template=yes group=ike2 proposal=ike2 src-address=0.0.0.0/0 dst-address=10.201.0.0/24")
    for protocol, sign_in in IDENTITIES.items():
        for peer, address in ((protocol, "0.0.0.0/0"), *([(f"{protocol}-v6", "::/0")] if v6 else [])):
            add(f"/ip/ipsec/peer/add name={peer} address={address} exchange-mode=ike2 passive=yes profile=ike2 disabled=yes")
            (with_certificate.append if "certificate=" in sign_in else add)(
                f"/ip/ipsec/identity/add peer={peer} {sign_in.format(name=name, psk=quoted(psk))} generate-policy=port-strict "
                "mode-config=ike2 policy-template-group=ike2")
    add(f"/radius/add service=ipsec address={site.radius} secret={quoted(radius_secret)} timeout=3s")

    add(f"/interface/wireguard/add name=wireguard listen-port=51820 mtu=1420 private-key={quoted(wireguard_key)}")
    add(f"/interface/wireguard/peers/add interface=wireguard public-key={quoted(wireguard_peer)} "
        f"allowed-address=10.204.0.2/32{',fdc0:204::2/128' if v6 else ''}")
    add("/ip/address/add address=10.204.0.1/24 interface=wireguard")
    if v6:
        add("/ipv6/address/add address=fdc0:204::1/64 interface=wireguard advertise=no")

    for pool in ("10.201.0.0/24", "10.202.0.0/24", "10.204.0.0/24"):
        add(f"/ip/firewall/nat/add chain=srcnat src-address={pool} out-interface={site.exit} action=masquerade")
    if v6:
        add(f"/ipv6/firewall/nat/add chain=srcnat src-address=fdc0::/16 out-interface={site.exit} action=masquerade")
    for family in ("ip", "ipv6"):
        for chain, side in (("prerouting", "dst"), ("output", "src")):
            for carrier in SILENCED:
                add(f"/{family}/firewall/raw/add chain={chain} {carrier.format(side=side)} action=drop comment=outage disabled=yes")

    # SSH from the harness alone. Last, and never against the session that imports this script.
    add("/ip/firewall/filter/add chain=input protocol=tcp dst-port=22 action=drop")
    add("/ipv6/firewall/filter/add chain=input connection-state=established action=accept")
    add(f"/ipv6/firewall/filter/add chain=input protocol=tcp dst-port=22 src-address=!{site.manager}/128 action=drop")
    return "\n".join(script) + "\n", with_certificate


# RouterOS's answer to a command that names a certificate it imported a moment ago. The certificate is
# listed by then, with its key and as trusted, so only the command itself tells when it is usable.
CERTIFICATE_UNKNOWN = "input does not match any value of certificate"


def refusal(script, answer):
    """What RouterOS said about `script`, with the text of the line it names, without its secrets.
    An error in a command ends in a trace: first the line of `script`, then the one of the import."""
    said, lines = answer[max(answer.rfind("Script Error:"), 0):].strip()[-600:], script.splitlines()
    named = re.findall(r"\bline (\d+)", said)
    if not named or not 0 < int(named[0]) <= len(lines):
        return said
    line = re.sub(r'(secret|password|private-key)="(?:\\.|[^"\\])*"', r"\1=...", lines[int(named[0]) - 1])
    return f"{said}\n  line {named[0]}: {line}"


LOG_MARK = "lab case:"


def since_mark(log):
    """The lines of RouterOS's log since the last `select`."""
    return log[max(log.rfind(LOG_MARK), 0):]


def routeros_command(verb, argument=""):
    """The RouterOS commands behind independent-peer.py's verbs for a running CHR."""
    if verb == "outage":
        state = {"on": "enable", "off": "disable"}[argument]
        return "; ".join(f"/{family}/firewall/raw/{state} [find comment=outage]" for family in ("ip", "ipv6"))
    if verb == "select":
        # RouterOS has no command to rekey: for that case phase 2 lives 3 minutes.
        protocol, case = argument.split()
        return "; ".join([
            f"/ip/ipsec/proposal/set [find] lifetime={'3m' if case == 'rekey' else '30m'}", "/ip/ipsec/peer/disable [find dynamic=no]",
            *([f'/ip/ipsec/peer/enable [find name~"^{protocol}"]'] if protocol in IDENTITIES else []),
            f"/interface/l2tp-server/server/set enabled={'yes' if protocol == 'l2tp' else 'no'}",
            f'/log/info message="{LOG_MARK} {protocol} {case}"'])
    if verb == "spis":
        return (":foreach sa in=[/ip/ipsec/installed-sa/find] do={:put (\"spi \" . [/ip/ipsec/installed-sa/get $sa spi])}; "
                ":foreach peer in=[/ip/ipsec/active-peers/find] do={:put (\"natt \" . [/ip/ipsec/active-peers/get $peer natt-peer])}")
    if verb == "wg-peer":
        return "/interface/wireguard/peers/disable [find]; /interface/wireguard/peers/enable [find]"
    if verb == "certificate" and argument in ("server", "other-name"):
        return f"/interface/sstp-server/server/set certificate={argument}"
    if verb == "sstp-tls" and argument in ("only-1.2", "only-1.3"):
        return f"/interface/sstp-server/server/set tls-version={argument}"
    if verb == "mppe" and argument in ("128", "none"):
        return f"/ppp/profile/set [find name=lab] use-encryption={'yes' if argument == '128' else 'no'}"
    if verb == "sessions":
        return "/interface/sstp-server/print detail without-paging; /ppp/active/print detail without-paging"
    if verb == "log":
        return "/log/print without-paging"
    raise ValueError(f"RouterOS has no {verb} {argument}")


def spis(answer):
    """One line in the form of remote-access-peer.sh's: the SPIs, then `espinudp` if every peer's are in UDP."""
    lines = [line.split() for line in answer.splitlines() if line.strip()]
    found = sorted(line[1] for line in lines if line[0] == "spi" and len(line) > 1)
    traversal = [line[1:] == ["true"] for line in lines if line[0] == "natt"]
    return " ".join([*(f"spi {spi}" for spi in found), *(["espinudp"] if traversal and all(traversal) else [])])


def openvpn_profile(server, protocol, authority):
    """The client's side of the CHR's OpenVPN, which negotiates no cipher: the profile names it."""
    return (f"client\ndev tun\nproto {protocol}\nremote {server} 1194\nnobind\nremote-cert-tls server\ntls-version-min 1.2\n"
            f"cipher AES-256-GCM\ndata-ciphers AES-256-GCM\nauth SHA256\nauth-user-pass\n<ca>\n{authority.strip()}\n</ca>\n")


# OpenWrt.

OPENWRT_MACS = {name: f"52:54:00:4f:57:{number:02x}" for number, name in enumerate(("lan", "lan2", "wan", "management"), 1)}
# {interface: (IPv4 address, IPv6 address)}; the gateways are those of wan.
OPENWRT_NAMESPACE = {"lan": ("172.31.5.1", "2001:db8:5::1"), "lan2": ("172.31.6.1", "2001:db8:6::1"),
                     "wan": ("172.31.9.2", "2001:db8:9::2"), "management": (None, "fdc0:99::2")}
HAIRPIN_SERVER = "172.31.5.9"
OPENWRT_VM = {"lan": ("172.31.1.5", None), "wan": ("172.31.9.2", None)}


def openwrt_setup(interfaces):
    """The script OpenWrt runs once at its first boot (/etc/uci-defaults). It sets addresses only: the
    firewall, NAT and what they let through stay OpenWrt's defaults."""
    lines = ["#!/bin/sh",
             'nic() { for card in /sys/class/net/*; do [ -e "$card/device" ] && [ "$(cat "$card/address")" = "$1" ] && basename "$card"; done; }',
             "for section in lan wan wan6; do uci -q delete network.$section; done",
             "while uci -q delete network.@device[0]; do :; done"]
    for name, (ipv4, ipv6) in interfaces.items():
        lines += [f"uci set network.{name}=interface", f"uci set network.{name}.proto=static",
                  f'uci set network.{name}.device="$(nic {OPENWRT_MACS[name]})"']
        if ipv4:
            lines += [f"uci set network.{name}.ipaddr={ipv4}", f"uci set network.{name}.netmask=255.255.255.0"]
        if ipv6:
            lines.append(f"uci add_list network.{name}.ip6addr={ipv6}/64")
    lines += ["uci set network.wan.gateway=172.31.9.1"]
    if interfaces["wan"][1]:
        lines.append("uci set network.wan.ip6gw=2001:db8:9::1")
    if "lan2" in interfaces:
        lines.append("uci add_list firewall.@zone[0].network=lan2")
    if "management" in interfaces:
        lines += ["uci set firewall.management=zone", "uci set firewall.management.name=management",
                  "uci add_list firewall.management.network=management", "uci set firewall.management.input=ACCEPT",
                  "uci set firewall.management.output=ACCEPT", "uci set firewall.management.forward=REJECT"]
    # The client's addresses are the lab's business: OpenWrt hands out none.
    lines += ["uci set dhcp.lan.ignore=1", "uci set dhcp.lan.ra=disabled", "uci set dhcp.lan.dhcpv6=disabled",
              # LAN and WAN can be one Ethernet (OPENWRT_VM): each card answers for its own address alone.
              "echo net.ipv4.conf.all.arp_ignore=1 >> /etc/sysctl.conf", "uci set dropbear.@dropbear[0].PasswordAuth=off",
              "uci set dropbear.@dropbear[0].RootPasswordAuth=off", "uci commit", "exit 0", ""]
    return "\n".join(lines)


def openwrt_command(verb, argument):
    """The shell commands behind independent-peer.py's verbs for a running OpenWrt."""
    wan = '"$(uci get network.wan.device)"'
    if verb == "mss-clamping":
        return f"uci set firewall.@zone[1].mtu_fix={ {'on': 1, 'off': 0}[argument]}; uci commit firewall; fw4 -q reload"
    if verb == "wan-mtu":
        return f"ip link set dev {wan} mtu {int(argument)}"
    if verb == "udp-timeout":
        # For a flow with one direction, and with both if that differs.
        first, stream = (argument.split() * 2)[:2]
        return f"sysctl -w net.netfilter.nf_conntrack_udp_timeout={int(first)} net.netfilter.nf_conntrack_udp_timeout_stream={int(stream)}"
    if verb == "random-ports":
        # Another port for each new flow, as carrier-grade NATs do. A reload brings the default back.
        return "fw4 -q reload" + ("; nft insert rule inet fw4 srcnat_wan meta nfproto ipv4 masquerade fully-random" if argument == "on" else "")
    if verb == "hairpin":
        # Forwards the VPN's ports from OpenWrt's outer address to a server on the LAN, which the LAN reaches the same way.
        rule = {"name": "hairpin", "src": "wan", "dest": "lan", "proto": "tcp udp", "src_dport": "443-51820", "dest_ip": HAIRPIN_SERVER, "target": "DNAT"}
        change = "uci -q delete firewall.hairpin; " + ("uci set firewall.hairpin=redirect; " + "".join(
            f"uci set firewall.hairpin.{name}='{value}'; " for name, value in rule.items()) if argument == "on" else "")
        return change + "uci commit firewall; fw4 -q reload"
    if verb == "flows":
        return "cat /proc/net/nf_conntrack"
    raise ValueError(f"OpenWrt has no {verb}")


def nat_ports(flows, server):
    """The ports OpenWrt gave the client's UDP flows to `server`: the reply direction's destination."""
    return {int(ports[1]) for line in flows.splitlines() if " udp " in line and f"dst={server} " in line
            and len(ports := re.findall(r"dport=(\d+)", line)) == 2}


# What a server or router cannot do here. A case not named here is expected to pass.

OWN_SERVER = "a trick of our own server (sstp-peer.py)"
NO_OPENVPN_DNS = "RouterOS documents no DNS push for OpenVPN; the profile's resolver is typed in instead"
NO_OPENVPN_IPV6 = "RouterOS's IPv6 in OpenVPN is not set up here"
NO_IKEV2_IPV6 = f"RouterOS {CHR_VERSION} gives IKEv2 clients no IPv6 address or resolver"
# The tunnels that carry IPv6 from our own servers, but not from a CHR.
CHR_IPV4_ONLY = {"openvpn", *IDENTITIES}
CHR_TCP_CASES = {"connect", "full", "wrong-secret", "transfer", "server-down", "router-full", "small-path"}
NEEDS_OPENWRT = {"gre-through-nat", "hairpin", "small-path", "nat-rebind"}
LIMITS = {
    "peer": {"tls-versions": "it sets the TLS version of a RouterOS server"},
    "chr": {
        "relay": OWN_SERVER, "sha1-only": OWN_SERVER, "revocation": OWN_SERVER,
        "challenge": "RouterOS has no dynamic challenge",
        "weak-encryption": "RouterOS has no setting for MPPE with 40 bits alone",
        "far-server-v6": "the CHR of the Windows lab has no IPv6",
        "hairpin": "the CHR has no card on OpenWrt's LAN",
        "tls-versions": f"RouterOS {CHR_VERSION} has no TLS 1.3; every SSTP case here runs over TLS 1.2 alone",
        "ipv6-only": "a profile and a pushed route of our own servers",
        **{case: {"openvpn": NO_OPENVPN_DNS} for case in ("split-dns", "split-dns-full", "split-dns-map")},
        "split-dns-v6": {"openvpn": NO_OPENVPN_DNS, **dict.fromkeys(IDENTITIES, NO_IKEV2_IPV6)},
        **{case: {"openvpn": NO_OPENVPN_IPV6} for case in ("router-full-v6", "roam-to-v6")},
    },
    "openwrt": {
        "roam-same-link": "it changes the hardware address of the namespace router",
        "gateway-change": "it moves the address of the lab server's own gateway",
        **{case: {"pptp": "OpenWrt has no PPTP helper by default: gre-through-nat records what that does"}
           for case in ("router-full", "roam-uplink", "roam-out-of-reach", "link-down-3s", "link-down-30s", "link-down-75s",
                        "resume", "resume-changed", "resume-lockdown", "clock-jump", "suspend", "small-path")},
    },
}


def limit(server, router, protocol, case):
    """Why this case says nothing about this server or router, or None if it must pass."""
    if case in NEEDS_OPENWRT and router != "openwrt":
        return "for OpenWrt as the router"
    if protocol.startswith("anyconnect") and server == "chr":
        return "RouterOS has no AnyConnect server"
    if protocol == "openvpn-tcp" and case not in CHR_TCP_CASES:
        return "run over UDP; TCP repeats the traffic cases"
    for name in (server, router):
        reason = LIMITS.get(name, {}).get(case)
        if isinstance(reason, dict):
            reason = reason.get(protocol)
        if reason:
            return reason
    return None
