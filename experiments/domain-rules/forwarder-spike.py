#!/usr/bin/env python3
"""Throwaway DNS forwarder for the M7 spike; not product code.

usage: forwarder-spike.py LISTEN UPSTREAM TUNNEL_DEVICE RULED_SUFFIX

Relays UDP queries to UPSTREAM. For names under RULED_SUFFIX it installs a
host route through TUNNEL_DEVICE for each A answer *before* relaying the answer.
Queries that did not arrive on the loopback interface are refused, which is how
the product forwarder keeps tunnel peers from using it.
"""
import socket
import struct
import subprocess
import sys
import time

listen, upstream, device, ruled = sys.argv[1:5]
IP_PKTINFO = 8
LOOPBACK = socket.if_nametoindex("lo")


def qname(message: bytes) -> str:
    labels, offset = [], 12
    while message[offset]:
        length = message[offset]
        labels.append(message[offset + 1 : offset + 1 + length].decode())
        offset += 1 + length
    return ".".join(labels).lower()


def skip_name(message: bytes, offset: int) -> int:
    while True:
        length = message[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length


def a_records(message: bytes):
    _, _, questions, answers, _, _ = struct.unpack(">HHHHHH", message[:12])
    offset = 12
    for _ in range(questions):
        offset = skip_name(message, offset) + 4
    for _ in range(answers):
        offset = skip_name(message, offset)
        kind, _, _, length = struct.unpack(">HHIH", message[offset : offset + 10])
        offset += 10
        if kind == 1 and length == 4:
            yield socket.inet_ntoa(message[offset : offset + 4])
        offset += length


server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
server.bind((listen, 53))
print(f"listening on {listen}:53, loopback ifindex {LOOPBACK}", flush=True)
while True:
    data, ancillary, _, source = server.recvmsg(4096, socket.CMSG_SPACE(12))
    ifindex = None
    for level, kind, value in ancillary:
        if level == socket.IPPROTO_IP and kind == IP_PKTINFO:
            ifindex = struct.unpack("i4s4s", value[:12])[0]
    name = qname(data)
    try:
        arrived = socket.if_indextoname(ifindex)
    except OSError:
        arrived = "?"
    print(f"query {name!r} from {source[0]} arrived on ifindex {ifindex} ({arrived})", flush=True)
    if ifindex != LOOPBACK:
        print("  refused: not from this computer", flush=True)
        continue
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    relay.settimeout(2)
    relay.sendto(data, (upstream, 53))
    try:
        answer, _ = relay.recvfrom(4096)
    except socket.timeout:
        print("  upstream timeout", flush=True)
        continue
    if name == ruled or name.endswith("." + ruled):
        for address in a_records(answer):
            start = time.monotonic()
            subprocess.run(["ip", "route", "replace", f"{address}/32", "dev", device], check=True)
            print(f"  installed {address}/32 dev {device} in {(time.monotonic() - start) * 1000:.1f} ms, then relayed", flush=True)
    server.sendto(answer, source)
