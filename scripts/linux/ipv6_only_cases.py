"""A tunnel that carries only IPv6 over an IPv4 uplink, for remote-access-smoke.py.

`lab` is that runner's module. Everything is selected, so IPv4 is blocked. The kernel
checks the sender of every IPv4 packet it receives against the session's routes
(rp_filter=2), the server's and the gateway's among them, and must still take them."""
import contextlib
import ipaddress
import json
from pathlib import Path
import socket
import time

import lab_capture

UPLINK = "rd0"
BLOCKED, FORWARDED = "203.0.113.10", "198.51.100.7"
CONF = Path("/proc/sys/net/ipv4")
RP_FILTER, IP_FORWARD = CONF / "conf/all/rp_filter", CONF / "ip_forward"
SERVER_LINK_RP_FILTER = CONF / "conf/ra0/rp_filter"


@contextlib.contextmanager
def setting(path, value):
    before = path.read_text()
    path.write_text(value)
    try:
        yield
    finally:
        path.write_text(before)


def source_filtered():
    """How many packets the kernel dropped for their sender's route: TcpExtIPReversePathFilter."""
    names, values = [line.split() for line in Path("/proc/net/netstat").read_text().splitlines() if line.startswith("TcpExt:")]
    return int(values[names.index("IPReversePathFilter")])


def profile(source):
    """The WireGuard profile without its IPv4: address, resolver and allowed networks."""
    lines = []
    for line in source.splitlines():
        name, separator, value = line.partition(" = ")
        if name in ("Address", "DNS", "AllowedIPs"):
            value = ", ".join(part for part in value.split(", ") if ":" in part)
        lines.append(name + separator + value)
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def server(lab, case):
    """The profile to connect with. The OpenVPN server assigns IPv4 all the same, but routes only
    IPv6: this user's file replaces the one for everybody."""
    if case == "wireguard":
        yield profile(lab.pem("wg-client.conf"))
        return
    clients = lab.PEER / "openvpn-clients"
    pushed = clients / lab.USER
    pushed.write_text((clients / "DEFAULT").read_text() + 'push "route-ipv6 ::/0"\n')
    try:
        yield None
    finally:
        pushed.unlink()


def counted(lab, name):
    """The packets one of the guard's named counters holds."""
    for row in lab.sh("nft", "list", "tables", "inet").splitlines():
        table = row.split()[-1]
        if table.startswith("pyxis_") and table != "pyxis_lockdown":
            listing = json.loads(lab.sh("nft", "-j", "list", "counters", "table", "inet", table, check=True))
            found = [entry["counter"]["packets"] for entry in listing["nftables"] if entry.get("counter", {}).get("name") == name]
            lab.expect(found, f"the guard has no counter {name}")
            return found[0]
    raise lab.Failure("the session has no guard")


def refused_quickly(lab):
    """A program's own IPv4 fails at once, so it can go on to IPv6."""
    lab.expect(lab.ends_at_once(lambda: socket.create_connection((BLOCKED, 80), 5), 1), "TCP to a blocked address did not fail within a second")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
        datagram.settimeout(2)
        datagram.connect((BLOCKED, 9))
        lab.expect(lab.ends_at_once(lambda: (datagram.send(b"blocked"), datagram.recv(100)), 1), "UDP to a blocked address did not fail within a second")


def forwarded(lab):
    """The neighbour sends to a blocked address through this computer."""
    route = ("ip", "-n", "rainet", "route")
    here = lab.NEIGHBOURS[4][1]
    lab.sh(*route, "replace", FORWARDED, "via", here, check=True)
    try:
        before = counted(lab, "uncarried_dropped")
        with setting(IP_FORWARD, "1"):
            echo = lab.sh("ip", "netns", "exec", "rainet", "ping", "-n", "-c", "3", "-i", "0.3", "-W", "1", FORWARDED)
        lab.expect("3 packets transmitted, 0 received" in echo, f"a forwarded packet was answered, or none was sent: {echo.strip()[-160:]}")
        lab.expect(counted(lab, "uncarried_dropped") >= before + 3, "the guard did not count the forwarded packets it should have dropped")
    finally:
        lab.sh(*route, "del", FORWARDED)


def case_ipv6_only(lab, case):
    if not Path(f"/sys/class/net/{UPLINK}").exists():
        raise lab.Skip("needs the servers in namespaces, which have IPv6")
    with setting(RP_FILTER, "2"), server(lab, case) as source:
        before = source_filtered()
        with lab.session(case, lab.everything(), source=source):
            tunnel, addresses = lab.tunnel_link()
            lab.expect(set(addresses) == ({6} if case == "wireguard" else {4, 6}), f"the tunnel's addresses are {addresses}")
            with lab_capture.Uplinks([tunnel, "ra0", UPLINK, lab.VM_CARD]) as wire:
                page = lab.fetch(lab.INTERNET6)
                lab.expect(page == lab.TUNNEL_EXIT6, f"IPv6 is not through the tunnel: {page!r}")
                refused_quickly(lab)
                lab.expect(counted(lab, "uncarried_refused") >= 2, "the guard did not count what it refused")
                echo = lab.sh("ping", "-n", "-c", "2", "-W", "1", "-I", UPLINK, BLOCKED)
                lab.expect("bytes from" not in echo, f"a ping bound to the uplink was answered: {echo.strip()[-160:]}")
                forwarded(lab)
                # The gateway's and the server's entries expire meanwhile, and are asked for again.
                lab.sh("ip", "neigh", "flush", "dev", "ra0")
                page = lab.fetch(lab.INTERNET6)
                lab.expect(page == lab.TUNNEL_EXIT6, f"IPv6 stopped after the neighbour entries went: {page!r}")
                time.sleep(1)
            inside = [packet for packet in wire.packets if packet.link == tunnel]
            lab.expect(any(":" in packet.destination for packet in inside), "the capture saw nothing in the tunnel, so it proves nothing")
            entered = [tuple(packet) for packet in inside if ":" not in packet.destination
                       and not ipaddress.ip_address(packet.destination).is_multicast]
            lab.expect(not entered, f"IPv4 went into the tunnel: {entered[:4]}")
            left = lab_capture.strays(set(wire.packets).difference(inside), lab.carriers(case, lab.SERVER), [lab.VM_LAN])
            lab.expect(not left, f"left outside the tunnel: {[tuple(packet) for packet in left[:4]]}")
        dropped = source_filtered() - before
        lab.expect(not dropped, f"the kernel dropped {dropped} packets for their sender's route")
    if case != "wireguard":
        return
    # Strict filtering would drop the server's replies: refused before anything is touched.
    # The kernel uses the larger value of "all" and the link's own, which is often 2.
    with setting(RP_FILTER, "1"), setting(SERVER_LINK_RP_FILTER, "1"):
        try:
            lab.connect(case, lab.everything(), source=profile(lab.pem("wg-client.conf")))
        except RuntimeError as refusal:
            print(f"    strict rp_filter: {refusal}")
        else:
            phase = lab.wait({"connected", "failed", "disconnected"})["phase"]
            lab.expect(phase != "connected", "connected with a strict rp_filter")
        lab.disconnect()
    lab.expect(not lab.leftovers(), f"left behind: {lab.leftovers()}")


CASES = {"ipv6-only": case_ipv6_only}
APPLIES = {"ipv6-only": {"wireguard", "openvpn"}}
