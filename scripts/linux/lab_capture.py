"""What leaves the uplinks, for remote-access-smoke.py's cases. Needs root to capture.

Packets are read where the network card would get them: after the guard, so one the
guard dropped is never seen."""
import collections
import ipaddress
import select
import socket
import struct
import threading

# `port` is the destination port, or the type of an ICMPv6 message, or None in the later
# fragments of a packet. `name` is the name a DNS query asks for, "" otherwise.
Packet = collections.namedtuple("Packet", "link destination protocol port name")

NAME_PORTS = (53, 853, 5353, 5355)
PROTOCOLS = {6: "tcp", 17: "udp"}


def queried(message):
    """The name of a DNS query, "?" if it is none."""
    labels, cursor = [], 12
    try:
        while size := message[cursor]:
            labels.append(message[cursor + 1:cursor + 1 + size].decode("ascii"))
            cursor += 1 + size
    except (IndexError, UnicodeDecodeError):
        return "?"
    return ".".join(labels).lower() or "."


def parse(link, ethertype, data):
    """The packet in `data`, which begins with its IP header; None for anything but IP."""
    later = False
    if ethertype == 0x0800 and len(data) >= 20:
        protocol, address, start = data[9], data[16:20], (data[0] & 15) * 4
        later = bool(struct.unpack("!H", data[6:8])[0] & 0x1FFF)
    elif ethertype == 0x86DD and len(data) >= 40:
        protocol, address, start = data[6], data[24:40], 40
        while protocol in (0, 44, 60) and len(data) >= start + 8:
            # Hop-by-hop options, destination options and a fragment header.
            later = later or protocol == 44 and bool(struct.unpack("!H", data[start + 2:start + 4])[0] >> 3)
            protocol, start = data[start], start + (8 if protocol == 44 else (data[start + 1] + 1) * 8)
    else:
        return None
    port, name = None if later else 0, ""
    if not later and protocol in PROTOCOLS and len(data) >= start + 4:
        port = struct.unpack("!H", data[start + 2:start + 4])[0]
        if protocol == 17 and port in NAME_PORTS:
            name = queried(data[start + 8:])
    elif not later and protocol == 58 and len(data) > start:
        port = data[start]
    return Packet(link, str(ipaddress.ip_address(address)), PROTOCOLS.get(protocol, str(protocol)), port, name)


def strays(packets, carriers, ignored=()):
    """Packets that neither carry the VPN nor keep the link itself up. `carriers` holds
    (address, protocol, port); `ignored` networks are not looked at."""
    networks = [ipaddress.ip_network(network) for network in ignored]
    carried = {(address, protocol) for address, protocol, _ in carriers}
    found = []
    for packet in sorted(packets, key=str):
        address = ipaddress.ip_address(packet.destination)
        if any(address in network for network in networks if network.version == address.version):
            continue
        if (packet.destination, packet.protocol, packet.port) in carriers:
            continue
        if packet.port is None and (packet.destination, packet.protocol) in carried:
            continue
        # IGMP and ICMPv6 on the link, neighbour discovery, DHCP.
        if packet.protocol in ("2", "58") and (address.is_multicast or address.is_link_local):
            continue
        if packet.protocol == "58" and packet.port in (135, 136):
            continue
        if packet.protocol == "udp" and packet.port in (67, 547):
            continue
        found.append(packet)
    return found


class Uplinks:
    """Everything sent on `links` while the `with` block lasts, in `packets`."""

    def __init__(self, links):
        self.links, self.packets = links, set()
        self.sockets, self.done = [], threading.Event()

    def __enter__(self):
        for link in self.links:
            stream = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            self.sockets.append(stream)
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            stream.bind((link, 3))
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        self.reader.join(timeout=5)
        for stream in self.sockets:
            stream.close()

    def read(self):
        while not self.done.is_set():
            for stream in select.select(self.sockets, [], [], 0.3)[0]:
                try:
                    data, source = stream.recvfrom(512)
                except OSError:
                    continue  # "Network is down", once, when the link goes down.
                if source[2] == socket.PACKET_OUTGOING and (packet := parse(source[0], source[1], data)):
                    self.packets.add(packet)
