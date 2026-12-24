#!/usr/bin/env python3
"""Tries addresses as the account it was started with, for anyconnect_cases.py.

    python reach.py tcp:ADDRESS:PORT|udp:ADDRESS:PORT ...

A TCP target is reached when it takes a connection, a UDP target, which must be a DNS server, when it
answers a query. It writes nothing: the exit status is STARTED plus a bit for each target reached, the
first one the lowest."""
import socket
import sys

STARTED, MOST = 0x100, 8
TIMEOUT = 4
QUERY = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05probe\x0amastervpn\x04test\x00\x00\x01\x00\x01"


def target(text):
    """(protocol, address, port)"""
    protocol, _, rest = text.partition(":")
    address, _, port = rest.rpartition(":")
    if protocol not in ("tcp", "udp"):
        raise ValueError(f"not a target: {text}")
    return protocol, address.strip("[]"), int(port)


def reached(protocol, address, port):
    kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
    try:
        with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, kind) as probe:
            probe.settimeout(TIMEOUT)
            probe.connect((address, port))
            if protocol == "udp":
                probe.send(QUERY)
                return probe.recv(512)[:2] == QUERY[:2]
            return True
    except OSError:
        return False


def outcome(status, targets):
    """What the exit status says: {target: reached}; None if the program did not run to its end."""
    if status is None or status >> 9 or not status & STARTED:
        return None
    return {name: bool(status >> bit & 1) for bit, name in enumerate(targets)}


def main(targets):
    if not 0 < len(targets) <= MOST:
        return 2
    return STARTED + sum(reached(*target(text)) << bit for bit, text in enumerate(targets))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
