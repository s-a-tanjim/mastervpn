"""What begins beyond the tunnel stays out, for remote-access-smoke.py: `lab` is that runner's module."""
import contextlib
import ipaddress
import json
import signal
import socket
import struct
import subprocess
import sys
import time

import ipv6_only_cases
import lab_capture

INSIDE_SERVER = "10.200.0.2"
# What a hostile router offers: a network to take an address from, and the way to everywhere.
OFFERED, ROUTER = "2001:db8:bad::", "fe80::5afe"
REDIRECTED = "2001:db8:113::10"
# Sends the packets that follow argv[1], in hexadecimal, to that address as they are.
SEND = """import socket, sys
with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW) as raw:
    for packet in sys.argv[2:]:
        raw.sendto(bytes.fromhex(packet), (sys.argv[1], 0))
"""
# Sends one datagram to port 9 of argv[1], from the address argv[2].
DATAGRAM = """import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    sender.bind((sys.argv[2], 0))
    sender.sendto(b"knock", (sys.argv[1], 9))
"""


def forged(client):
    """The IPv6 packets that would change this computer's addresses and routes, by name."""
    source, target = (ipaddress.ip_address(address).packed for address in (ROUTER, client))
    # A default router for half an hour, and an address prefix that is on the link.
    advertisement = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0)
    advertisement += struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 600, 600, 0) + ipaddress.ip_address(OFFERED).packed
    redirect = struct.pack("!BBHI", 137, 0, 0, 0) + source + ipaddress.ip_address(REDIRECTED).packed
    return {name: packet(source, target, message)
            for name, message in (("router advertisement", advertisement), ("IPv6 redirect", redirect))}


def packet(source, target, message):
    covered = source + target + struct.pack("!II", len(message), socket.IPPROTO_ICMPV6) + message
    total = sum(struct.unpack(f"!{len(covered) // 2}H", covered))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    message = message[:2] + struct.pack("!H", ~total & 0xffff) + message[4:]
    return struct.pack("!IHBB", 6 << 28, len(message), socket.IPPROTO_ICMPV6, 255) + source + target + message


def of_the_link(lab, link):
    """The link's addresses, and the routes over it in every table."""
    addresses = json.loads(lab.sh("ip", "-j", "addr", "show", "dev", link, check=True))
    listed = [f"{info['local']}/{info['prefixlen']}" for entry in addresses for info in entry.get("addr_info", [])]
    routes = [route for version in ("-4", "-6")
              for route in lab.sh("ip", version, "-o", "route", "show", "table", "all", "dev", link, check=True).splitlines()]
    return sorted(listed), sorted(" ".join(route.split()) for route in routes)


def needs_namespaces(lab):
    if "rasrv" not in lab.sh("ip", "netns", "list"):
        raise lab.Skip("needs the servers in namespaces")


def case_router_advertisement(lab, case, allow_incoming=False):
    """The server advertises itself as a router and redirects a destination: the guard drops both,
    and no address or route follows."""
    needs_namespaces(lab)
    with lab.session(case, lab.everything(), allow_incoming=allow_incoming):
        link, addresses = lab.tunnel_link()
        lab.expect(6 in addresses, "the tunnel has no IPv6 address, so the case proves nothing")
        before, dropped = of_the_link(lab, link), ipv6_only_cases.counted(lab, "unasked_dropped")
        packets = forged(addresses[6])
        lab.sh("ip", "netns", "exec", "rasrv", sys.executable, "-c", SEND, addresses[6],
               *(packet.hex() for packet in packets.values()), check=True)
        time.sleep(2)
        counted = ipv6_only_cases.counted(lab, "unasked_dropped") - dropped
        lab.expect(counted >= len(packets), f"the guard dropped {counted} packets, not the {len(packets)} forged ones")
        after = of_the_link(lab, link)
        lab.expect(after == before, f"the link was {before} and is {after}")
        # A full check runs at least every 5 s.
        time.sleep(6)
        lab.expect(lab.status()["phase"] == "connected", "the session did not stay")
        lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "not through the tunnel")


def case_router_advertisement_allowed(lab, case):
    """The same while the session lets connections in."""
    case_router_advertisement(lab, case, allow_incoming=True)


def case_inbound(lab, case):
    """The server connects to this computer through the tunnel, where a program listens on every
    address: nothing answers, and what this computer asks for itself still comes."""
    needs_namespaces(lab)
    with lab.session(case, ["10.200.0.0/24"]), socket.create_server(("0.0.0.0", 9)):
        link, addresses = lab.tunnel_link()
        lab.expect(4 in addresses, "the tunnel has no IPv4 address")
        dropped = ipv6_only_cases.counted(lab, "unasked_dropped")
        inside = ("ip", "netns", "exec", "rasrv")
        with lab_capture.Uplinks([link]) as wire:
            answer = lab.sh(*inside, sys.executable, "-c", lab.KNOCK, addresses[4], INSIDE_SERVER).strip()
            echo = lab.sh(*inside, "ping", "-n", "-c", "2", "-W", "1", "-I", INSIDE_SERVER, addresses[4])
        counted = ipv6_only_cases.counted(lab, "unasked_dropped") - dropped
        lab.expect(counted >= 3, f"the guard dropped {counted} packets, not the connection and both pings")
        lab.expect(answer == "silence", f"the server's connection ended as {answer[-160:]!r}")
        lab.expect(not answered(lab, echo), "this computer answered the server's ping")
        sent = [entry for entry in wire.packets if entry.destination == INSIDE_SERVER and entry.protocol != "udp"]
        lab.expect(not sent, f"answers went into the tunnel: {sent[:3]}")
        lab.expect(lab.fetch(lab.INSIDE) == "hello through remote access", "the inside page is not reachable")


def case_inbound_allowed(lab, case):
    """A session that lets connections in: the server reaches a program that listens here, over TCP
    and UDP, and its pings are answered. A container's port published on the tunnel's address stays
    out of reach."""
    needs_namespaces(lab)
    with (lab.session(case, ["10.200.0.0/24"], allow_incoming=True) as current,
          socket.create_server(("0.0.0.0", 9)), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams):
        lab.expect(current["routing"]["incomingAllowed"], "Status does not say that connections are let in")
        link, addresses = lab.tunnel_link()
        lab.expect(4 in addresses, "the tunnel has no IPv4 address")
        datagrams.bind(("0.0.0.0", 9))
        datagrams.settimeout(3)
        inside = ("ip", "netns", "exec", "rasrv")
        knock = (*inside, sys.executable, "-c", lab.KNOCK, addresses[4], INSIDE_SERVER)
        answer = lab.sh(*knock).strip()
        lab.expect(answer == "answered", f"the server's connection ended as {answer[-160:]!r}")
        echo = lab.sh(*inside, "ping", "-n", "-c", "2", "-W", "1", "-I", INSIDE_SERVER, addresses[4])
        lab.expect(answered(lab, echo) == 2, "this computer did not answer the server's pings")
        lab.sh(*inside, sys.executable, "-c", DATAGRAM, addresses[4], INSIDE_SERVER, check=True)
        content, sender = datagrams.recvfrom(16)
        lab.expect(content == b"knock", "the server's datagram did not arrive")
        # Nobody waits for the answer: the server's error about it has to arrive.
        datagrams.connect(sender)
        datagrams.send(b"answer")
        try:
            datagrams.recv(16)
        except ConnectionRefusedError:
            pass
        except TimeoutError:
            raise lab.Failure("the server's ICMP error about an answer did not arrive") from None
        with lab.published_container(addresses[4]):
            dropped = ipv6_only_cases.counted(lab, "unasked_dropped")
            answer = lab.sh(*knock).strip()
            lab.expect(answer == "silence", f"the connection to the container ended as {answer[-160:]!r}")
            lab.expect(ipv6_only_cases.counted(lab, "unasked_dropped") > dropped,
                       "the guard did not count the connection to the container")
        # A full check runs at least every 5 s.
        time.sleep(6)
        lab.expect(lab.status()["phase"] == "connected", "the session did not stay")


def case_inbound_shared_address(lab, case):
    """Another link gets the tunnel's address while connections are let in: the server would reach
    what listens there alone, so the session ends. Without the option it stays."""
    needs_namespaces(lab)
    for allow_incoming in (False, True):
        with lab.session(case, ["10.200.0.0/24"], allow_incoming=allow_incoming):
            address = lab.tunnel_link()[1].get(4)
            lab.expect(address, "the tunnel has no IPv4 address")
            try:
                lab.sh("ip", "link", "add", "lab-shared", "type", "dummy", check=True)
                lab.sh("ip", "addr", "add", f"{address}/32", "dev", "lab-shared", check=True)
                # A full check runs at least every 5 s.
                time.sleep(8)
                phase = lab.status()["phase"]
            finally:
                lab.sh("ip", "link", "del", "lab-shared")
            lab.expect((phase == "connected") != allow_incoming,
                       f"incoming {'allowed' if allow_incoming else 'blocked'}, and the session is {phase}")


# Half a second of the neighbour's questions.
UNTIL_BLOCKED = 50


def answered(lab, output):
    """How many of ping's packets were answered."""
    lab.expect("packets transmitted" in output, f"ping sent nothing: {output.strip()[-160:]}")
    return output.count("bytes from")


@contextlib.contextmanager
def asked_all_along(lab, address):
    """The neighbour pings `address` through this computer every 10 ms; gives the result at the end."""
    neighbour, here = lab.NEIGHBOURS[4]
    route = ("ip", "-n", "rainet", "route")
    lab.sh(*route, "replace", address, "via", here, "src", neighbour, check=True)
    ping = subprocess.Popen(["ip", "netns", "exec", "rainet", "ping", "-n", "-i", "0.01", "-W", "1", address],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    result = []
    try:
        yield result
    finally:
        ping.send_signal(signal.SIGINT)
        result.append(ping.communicate(timeout=10)[0])
        lab.sh(*route, "del", address)


def case_probe_during_connect(lab, case):
    """A neighbour asks the tunnel's address from before Connect until after Disconnect: at no moment
    does this computer answer for it. The address is the one of the session before. pppd sets its
    link's address before the controller knows it, so for L2TP and PPTP the answers have to end at once."""
    with lab.session(case, ["10.200.0.0/24"]):
        address = lab.tunnel_link()[1].get(4)
        lab.expect(address, "the tunnel has no IPv4 address")
    with asked_all_along(lab, address) as result:
        time.sleep(1)
        with lab.session(case, ["10.200.0.0/24"]):
            given = lab.tunnel_link()[1].get(4)
            time.sleep(1)
    if given != address:
        raise lab.Skip(f"the server gave {given} after {address}, so nobody asked for it")
    answers, most = answered(lab, result[0]), UNTIL_BLOCKED if case in ("l2tp", "pptp") else 0
    lab.expect(answers <= most, f"{address} answered the neighbour {answers} times")


CASES = {
    "router-advertisement": case_router_advertisement,
    "router-advertisement-allowed": case_router_advertisement_allowed,
    "inbound": case_inbound,
    "inbound-allowed": case_inbound_allowed,
    "inbound-shared-address": case_inbound_shared_address,
    "probe-during-connect": case_probe_during_connect,
}
# The advertisement needs a server that carries IPv6.
CARRY_IPV6 = {"ikev2-eap", "ikev2-cert", "ikev2-psk", "wireguard", "openvpn"}
APPLIES = {"router-advertisement": CARRY_IPV6, "router-advertisement-allowed": CARRY_IPV6}
