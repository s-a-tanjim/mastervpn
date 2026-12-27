#!/usr/bin/env python3
"""Offline checks of how the lab reads captured packets; no network or root required."""
import ipaddress
import struct
import unittest

import lab_capture as capture

SERVER, OTHER = "198.18.0.2", "203.0.113.10"


def ipv4(destination, protocol, body, fragment=0):
    return (struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, fragment, 64, protocol, 0)
            + ipaddress.ip_address("172.31.5.2").packed + ipaddress.ip_address(destination).packed + body)


def ipv6(destination, protocol, body):
    return (struct.pack("!IHBB", 6 << 28, len(body), protocol, 64)
            + ipaddress.ip_address("2001:db8:5::2").packed + ipaddress.ip_address(destination).packed + body)


def ports(port, body=b""):
    return struct.pack("!HHHH", 40000, port, 8 + len(body), 0) + body


def query(name):
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!6H", 1, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", 1, 1)


class Reading(unittest.TestCase):
    def read(self, data, ethertype=0x0800):
        return tuple(capture.parse("ru0", ethertype, data))[1:]

    def test_addresses_protocols_and_ports(self):
        self.assertEqual(self.read(ipv4(SERVER, 17, ports(4500))), (SERVER, "udp", 4500, ""))
        self.assertEqual(self.read(ipv4(SERVER, 47, b"\0" * 8)), (SERVER, "47", 0, ""))
        self.assertEqual(self.read(ipv6("2001:db8::1", 6, ports(443)), 0x86DD), ("2001:db8::1", "tcp", 443, ""))
        self.assertEqual(self.read(ipv6("ff02::1:ff00:1", 58, b"\x87\0\0\0"), 0x86DD), ("ff02::1:ff00:1", "58", 135, ""))
        self.assertIsNone(capture.parse("ru0", 0x0806, b"\0" * 28))

    def test_the_name_of_a_lookup(self):
        for port in capture.NAME_PORTS:
            self.assertEqual(self.read(ipv4(OTHER, 17, ports(port, query("Printer.home.test"))))[-1], "printer.home.test")
        self.assertEqual(self.read(ipv4(OTHER, 17, ports(53, b"\0" * 5)))[-1], "?")
        self.assertEqual(self.read(ipv4(OTHER, 17, ports(4500, query("a.test"))))[-1], "")

    def test_a_later_fragment_has_no_port(self):
        self.assertEqual(self.read(ipv4(SERVER, 17, ports(53), fragment=185)), (SERVER, "udp", None, ""))
        self.assertEqual(self.read(ipv4(SERVER, 17, ports(4500), fragment=0x2000)), (SERVER, "udp", 4500, ""))
        header = struct.pack("!BBHI", 17, 0, 185 << 3, 7)
        self.assertEqual(self.read(ipv6("2001:db8::1", 44, header + ports(53)), 0x86DD), ("2001:db8::1", "udp", None, ""))
        header = struct.pack("!BBHI", 17, 0, 1, 7)
        self.assertEqual(self.read(ipv6("2001:db8::1", 44, header + ports(53)), 0x86DD), ("2001:db8::1", "udp", 53, "?"))


class Judging(unittest.TestCase):
    carriers = {(SERVER, "udp", 500), (SERVER, "udp", 4500)}

    def left(self, *packets, ignored=()):
        return capture.strays({capture.Packet("ru0", *packet) for packet in packets}, self.carriers, ignored)

    def test_the_carrier_and_the_link_are_no_leak(self):
        self.assertEqual(self.left(
            (SERVER, "udp", 4500, ""), (SERVER, "udp", None, ""), ("224.0.0.22", "2", 0, ""), ("ff02::16", "58", 143, ""),
            ("2001:db8:5::1", "58", 135, ""), ("255.255.255.255", "udp", 67, ""), ("ff02::1:2", "udp", 547, "")), [])

    def test_everything_else_is(self):
        for packet in [(SERVER, "50", 0, ""), (SERVER, "udp", 53, "a.test"), (SERVER, "tcp", 443, ""), (OTHER, "tcp", 80, ""),
                       (OTHER, "udp", None, ""), ("224.0.0.251", "udp", 5353, "a.local"), ("2001:db8:113::10", "58", 128, "")]:
            with self.subTest(packet=packet):
                self.assertEqual(len(self.left(packet)), 1)

    def test_an_ignored_network(self):
        self.assertEqual(self.left(("192.0.2.1", "tcp", 50000, ""), ignored=("192.0.2.0/24", "fd00::/8")), [])
        self.assertEqual(len(self.left(("198.51.100.1", "tcp", 50000, ""), ignored=("192.0.2.0/24",))), 1)


if __name__ == "__main__":
    unittest.main()
