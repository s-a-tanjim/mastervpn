#!/usr/bin/env python3
"""Offline checks of what remote-access-smoke.py's cases conclude from evidence; no root required."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from lab_capture import Packet
import router_cases
import split_dns_cases as split_dns

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
sys.modules["smoke"] = smoke
spec.loader.exec_module(smoke)

NETWORK = split_dns.NETWORK


class Lookups(unittest.TestCase):
    def test_who_was_asked(self):
        log = f"any {split_dns.RULED}\n{split_dns.INSIDE} {split_dns.RULED}\nany .\n"
        self.assertEqual(split_dns.asked(log, split_dns.VPN_SIDE),
                         {("vpn", split_dns.RULED), ("inside", split_dns.RULED), ("vpn", ".")})

    def test_a_lookup_anywhere_else_is_a_leak(self):
        fine = {Packet("rd0", NETWORK, "udp", 53, split_dns.OTHER), Packet("rd0", NETWORK, "tcp", 53, ""),
                Packet("ra0", smoke.SERVER, "udp", 4500, ""), Packet("rd0", "203.0.113.10", "tcp", 80, "")}
        self.assertEqual(split_dns.name_leaks(fine, {NETWORK}, {split_dns.RULED}), [])
        for leak in (Packet("rd0", NETWORK, "udp", 53, split_dns.RULED), Packet("ens3", "10.97.0.1", "udp", 53, split_dns.OTHER),
                     Packet("rd0", NETWORK, "tcp", 853, ""), Packet("rd0", "224.0.0.252", "udp", 5355, "printer")):
            with self.subTest(leak=leak):
                self.assertEqual(split_dns.name_leaks(fine | {leak}, {NETWORK}, {split_dns.RULED}), [leak])


class Profiles(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        peer = Path(directory.name)
        (peer / "wg-client.conf").write_text("[Interface]\nDNS = 10.200.0.2, fdc0:200::2\n[Peer]\nEndpoint = 172.31.1.2:51820\n")
        (peer / "openvpn-client.ovpn").write_text("client\nproto udp\nremote 172.31.1.2 1194\nnobind\n")
        for name in ("ca.pem", "client.pem", "client.key"):
            (peer / name).write_text("pem")
        patch = mock.patch.object(smoke, "PEER", peer)
        patch.start()
        self.addCleanup(patch.stop)

    def test_the_server_moves(self):
        self.assertIn("Endpoint = 198.18.0.2:51820", smoke.source_at("wireguard", smoke.FAR_SERVER))
        self.assertIn("Endpoint = [2001:db8:98::2]:51820", smoke.source_at("wireguard", smoke.FAR_SERVER6))
        self.assertIn("proto udp6\nremote 2001:db8:98::2 1194", smoke.source_at("openvpn", smoke.FAR_SERVER6))
        for case in ("ikev2-eap", "l2tp", "pptp"):
            self.assertIn(f'"server": "{smoke.FAR_SERVER}"', smoke.source_at(case, smoke.FAR_SERVER))
        # Dialled by name, as its certificate has it.
        self.assertIn(f'"server": "{smoke.NAME}"', smoke.source_at("sstp", smoke.FAR_SERVER))

    def test_only_wireguard_takes_its_dns_from_the_profile(self):
        self.assertIn("\nDNS = fdc0:200::2\n", split_dns.with_dns(smoke, "wireguard", "fdc0:200::2"))
        self.assertEqual(split_dns.with_dns(smoke, "openvpn", "fdc0:200::2"), smoke.PROFILES["openvpn"]()[0])


class Watching(unittest.TestCase):
    def watch(self, *events):
        history = [{"sequence": "9", "phase": "connected", "protection": "enforcing", "failure": None}]
        with mock.patch.object(smoke, "status", lambda: {"history": {"events": history}}):
            watch = router_cases.Watch(smoke)
            for number, event in enumerate(events, 10):
                history.append({"sequence": str(number), "failure": None, **event})
            watch.check()
            return [event["phase"] for event in watch.events()]

    def test_a_retry_is_fine(self):
        self.assertEqual(self.watch({"phase": "reconnecting", "protection": "blocking", "failure": "transport"},
                                    {"phase": "connected", "protection": "enforcing"}), ["reconnecting", "connected"])

    def test_a_dropped_guard_and_a_false_alarm_are_not(self):
        for event in ({"phase": "reconnecting", "protection": "off"},
                      {"phase": "failed", "protection": "blocking", "failure": "protectionLost"}):
            with self.subTest(event=event), self.assertRaises(smoke.Failure):
                self.watch(event)


if __name__ == "__main__":
    unittest.main()
