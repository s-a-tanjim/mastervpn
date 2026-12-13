#!/usr/bin/env python3
"""Minimal authoritative fixture for the M7 spike: ruled.test and other.test."""
import socket
import struct
import sys

ANSWERS = {"ruled.test": "198.51.100.7", "other.test": "198.51.100.8"}

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((sys.argv[1], 53))
while True:
    data, source = server.recvfrom(4096)
    ident, flags, qdcount = struct.unpack(">HHH", data[:6])
    offset, labels = 12, []
    while data[offset]:
        labels.append(data[offset + 1 : offset + 1 + data[offset]].decode())
        offset += 1 + data[offset]
    question_end = offset + 5
    kind = struct.unpack(">H", data[offset + 1 : offset + 3])[0]
    name = ".".join(labels).lower()
    address = ANSWERS.get(name)
    answers = b""
    if address and kind == 1:
        answers = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    rcode = 0 if address else 3
    header = struct.pack(">HHHHHH", ident, 0x8180 | rcode, 1, 1 if answers else 0, 0, 0)
    server.sendto(header + data[12:question_end] + answers, source)
