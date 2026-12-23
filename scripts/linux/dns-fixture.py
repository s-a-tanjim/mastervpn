#!/usr/bin/env python3
"""Synthetic DNS peer/probes for the VPN harnesses' isolated namespaces."""
import argparse
import asyncio
import ipaddress
import os
import re
from pathlib import Path
import socket
import struct
from dns_counters import Counts

NAME = "probe.mastervpn.test"
ADDRESSES = {1: "10.200.0.2", 28: "fdc0:200::2"}
ENDPOINT_NAME = "endpoint.mastervpn.test"
ENDPOINT_ADDRESSES = {1: "192.0.2.2", 28: "2001:db8:0::2"}
# Domain-rule probes: a server-side address reachable both directly and
# through the tunnel, and an unruled name whose address must stay untouched.
RULED_NAME = "ruled.mastervpn.test"
RULED_ADDRESSES = {1: "203.0.113.9", 28: "2001:db8:200::9"}
OTHER_NAME = "other.mastervpn.test"
OTHER_ADDRESSES = {1: "198.51.100.9"}
# Under the ruled name, so only a lookup (not connect-time priming) learns it.
DEEP_NAME = "deep.ruled.mastervpn.test"
DEEP_ADDRESSES = {1: "203.0.113.10", 28: "2001:db8:200::10"}
# A hostile answer for a direct-ruled name: the tunnel's own resolver.
HOSTILE_NAME = "hostile.mastervpn.test"
RECORDS = {NAME: ADDRESSES, ENDPOINT_NAME: ENDPOINT_ADDRESSES,
           RULED_NAME: RULED_ADDRESSES, OTHER_NAME: OTHER_ADDRESSES, HOSTILE_NAME: ADDRESSES,
           DEEP_NAME: DEEP_ADDRESSES}
# The endpoint under the controller's random label (`remote-random-hostname`).
PREFIXED_NAME = re.compile(r"[0-9a-f]{12}\." + re.escape(ENDPOINT_NAME))
PORTS = (53, 853, 5353, 5355)


def question(kind, name=NAME):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return labels + b"\0" + struct.pack("!HH", kind, 1)


def hosted(path, name):
    """The IPv4 address of `name` in the hosts file at `path`, by record type; None if it is not there."""
    lines = [line.split() for line in Path(path).read_text().splitlines()]
    return next(({1: address} for address, *known in lines if name in known), None)


def response(data, counts=None, names=None, hosts=None):
    """The answer to `data`, or None if it is no query. `names` is called with the name asked for,
    `hosts` with one that is not in RECORDS, for its addresses."""
    if len(data) < 17 or len(data) > 4096:
        return None
    ident, flags, count, _, _, _ = struct.unpack("!6H", data[:12])
    if flags & 0x8000 or count != 1:
        return None
    cursor, labels = 12, []
    while cursor < len(data):
        size = data[cursor]
        cursor += 1
        if size == 0:
            break
        if size > 63 or cursor + size > len(data):
            return None
        labels.append(data[cursor:cursor + size])
        cursor += size
    if cursor + 4 > len(data):
        return None
    kind, cls = struct.unpack("!HH", data[cursor:cursor + 4])
    query = data[12:cursor + 4]
    name = b".".join(labels).decode("ascii", errors="replace").lower()
    prefixed = PREFIXED_NAME.fullmatch(name) is not None
    if names is not None:
        names(name)
    if counts is not None:
        counts.record("probe" if name == NAME else "endpoint" if name == ENDPOINT_NAME else "prefixed" if prefixed else "other")
    addresses = ENDPOINT_ADDRESSES if prefixed else RECORDS.get(name) or (hosts(name) if hosts else None)
    answer = b""
    if addresses and cls == 1 and kind in addresses:
        address = ipaddress.ip_address(addresses[kind]).packed
        answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 0, len(address)) + address
    return struct.pack("!6H", ident, 0x8400 | (flags & 0x0100) | (0 if addresses else 3), 1, bool(answer), 0, 0) + query + answer


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, *observers):
        self.observers = observers

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        result = response(data, *self.observers)
        if result is not None:
            self.transport.sendto(result, address)


async def stream(reader, writer, *observers):
    try:
        size = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), 2))[0]
        if size > 4096:
            return
        result = response(await asyncio.wait_for(reader.readexactly(size), 2), *observers)
        if result is not None:
            writer.write(struct.pack("!H", len(result)) + result)
            await asyncio.wait_for(writer.drain(), 2)
    except (OSError, TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def serve(ready, counts_path=None, also=(), names_path=None, hosts_path=None):
    """Answers on every address. A UDP reply to the wildcard sockets leaves from the interface's
    primary address; each of `also` (a secondary address asked directly) gets its own port 53
    socket, so its replies come from the address that was asked. `names_path` gets one line per
    query: the address of `also` that was asked, or `any`, and the name. The names in the hosts file
    at `hosts_path`, which is read for each query, are answered too."""
    counts = Counts(counts_path) if counts_path else None
    loop = asyncio.get_running_loop()
    servers, transports = [], []
    listeners = [(socket.AF_INET, "0.0.0.0", port, kind) for port in PORTS for kind in [socket.SOCK_DGRAM, socket.SOCK_STREAM]]
    listeners += [(socket.AF_INET6, "::", port, kind) for port in PORTS for kind in [socket.SOCK_DGRAM, socket.SOCK_STREAM]]
    listeners += [(socket.AF_INET6 if ":" in address else socket.AF_INET, address, 53, socket.SOCK_DGRAM) for address in also]
    hosts = (lambda name: hosted(hosts_path, name)) if hosts_path else None
    log = open(names_path, "a", encoding="ascii", errors="replace", buffering=1) if names_path else None
    for family, host, port, kind in listeners:
        asked = host if host in also else "any"
        names = (lambda name, asked=asked: print(asked, name or ".", file=log)) if log else None
        sock = socket.socket(family, kind)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        if kind == socket.SOCK_DGRAM and also:
            # The wildcard and the specific socket share the port; the specific one wins.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.setblocking(False)
        if kind == socket.SOCK_STREAM:
            sock.listen(16)
            servers.append(await asyncio.start_server(lambda reader, writer, names=names: stream(reader, writer, counts, names, hosts), sock=sock))
        else:
            transport, _ = await loop.create_datagram_endpoint(lambda names=names: Datagram(counts, names, hosts), sock=sock)
            transports.append(transport)
    Path(ready).write_text("ready\n")
    await asyncio.Event().wait()


def probe(args):
    destination = ipaddress.ip_address(args.server)
    family = socket.AF_INET if destination.version == 4 else socket.AF_INET6
    kind = 1 if args.record == "A" else 28
    request = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question(kind)
    with socket.socket(family, socket.SOCK_STREAM if args.tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        if args.interface:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, args.interface.encode())
        try:
            sock.connect((str(destination), args.port))
            if args.tcp:
                sock.sendall(struct.pack("!H", len(request)) + request)
                reader = sock.makefile("rb")
                size = struct.unpack("!H", reader.read(2))[0]
                result = reader.read(size)
            else:
                sock.send(request)
                result = sock.recv(4096)
        except TimeoutError:
            assert args.blocked, "DNS query timed out unexpectedly"
            return
        except PermissionError:
            # A local nftables drop in the output hook fails send/connect with
            # EPERM before any packet leaves; the server counters still verify it.
            assert args.blocked, "DNS query was refused locally"
            return
        except ConnectionRefusedError:
            # The guard's output chain answers blocked DNS at once, UDP with
            # ICMP port unreachable and TCP with a reset; the fixture always
            # listens, so a refusal never comes from the server itself.
            assert args.blocked, "DNS query was refused"
            return
    assert not args.blocked, "Off-tunnel DNS escaped the traffic guard"
    validate_reply(result, request, kind)


def validate_reply(result, request, kind, addresses=ADDRESSES):
    assert 12 <= len(result) <= 4096 and result[:2] == request[:2]
    _, flags, questions, answers, _, _ = struct.unpack("!6H", result[:12])
    assert flags & 0x8000 and not flags & 0x020F and questions == 1 and 1 <= answers <= 16
    assert result[12:len(request)] == request[12:]
    cursor, found = len(request), []
    for _ in range(answers):
        while True:
            size = result[cursor]
            cursor += 1
            if size & 0xC0 == 0xC0:
                cursor += 1
                break
            assert size <= 63
            if size == 0:
                break
            cursor += size
        rrtype, cls, _, size = struct.unpack("!HHIH", result[cursor:cursor + 10])
        cursor += 10
        data = result[cursor:cursor + size]
        cursor += size
        assert len(data) == size
        if rrtype == kind and cls == 1:
            found.append(ipaddress.ip_address(data))
    assert ipaddress.ip_address(addresses[kind]) in found, "Unexpected synthetic DNS response"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    server = sub.add_parser("serve")
    server.add_argument("ready")
    server.add_argument("--counts")
    server.add_argument("--also", action="append", default=[], help="a secondary address to answer UDP from")
    server.add_argument("--names", help="a file that gets the address and name of each query")
    server.add_argument("--hosts", help="a hosts file with more IPv4 names, read for each query")
    query = sub.add_parser("query")
    query.add_argument("server")
    query.add_argument("--record", choices=["A", "AAAA"], default="A")
    query.add_argument("--port", type=int, choices=PORTS, default=53)
    query.add_argument("--tcp", action="store_true")
    query.add_argument("--blocked", action="store_true")
    query.add_argument("--interface", help="send on this link, whatever the routes say")
    sub.add_parser("self-test")
    args = parser.parse_args()
    if args.command == "serve":
        asyncio.run(serve(args.ready, args.counts, args.also, args.names, args.hosts))
    elif args.command == "query":
        probe(args)
    else:
        for name, addresses in [*RECORDS.items(), (f"0123456789ab.{ENDPOINT_NAME}", ENDPOINT_ADDRESSES)]:
            for kind in addresses:
                request = struct.pack("!6H", 42, 0x0100, 1, 0, 0, 0) + question(kind, name)
                answer = response(request)
                validate_reply(answer, request, kind, addresses)
                assert answer[:2] == request[:2] and answer.endswith(ipaddress.ip_address(addresses[kind]).packed)
                assert response(answer) is None
        for invalid in [b"", b"\0" * 12, b"\0" * 4097]:
            assert response(invalid) is None
        print("DNS fixture encoding checks passed; no sockets opened.")


if __name__ == "__main__":
    main()
