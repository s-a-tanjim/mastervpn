#!/usr/bin/env python3
"""Offline checks of what remote-access-smoke.py's cases conclude from evidence; no root required."""
import base64
import importlib.util
import json
from pathlib import Path
import ssl
import struct
import sys
import tempfile
import unittest
from unittest import mock

from lab_capture import Packet
import openconnect_cases
import router_cases
import split_dns_cases as split_dns



def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


smoke = load("smoke", "remote-access-smoke.py")
sso_peer = load("sso_peer", "anyconnect-sso-peer.py")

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
        for leak in (Packet("rd0", NETWORK, "udp", 53, split_dns.RULED), Packet("ens3", "192.0.2.1", "udp", 53, split_dns.OTHER),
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
        for case in ("sstp", "anyconnect"):
            self.assertIn(f'"server": "{smoke.NAME}"', smoke.source_at(case, smoke.FAR_SERVER))

    def test_only_wireguard_takes_its_dns_from_the_profile(self):
        self.assertIn("\nDNS = fdc0:200::2\n", split_dns.with_dns(smoke, "wireguard", "fdc0:200::2"))
        self.assertEqual(split_dns.with_dns(smoke, "openvpn", "fdc0:200::2"), smoke.PROFILES["openvpn"]()[0])


class OwnNetwork(unittest.TestCase):
    def network(self, routes, addresses=()):
        listings = {"route": routes, "addr": [{}, {"addr_info": [{"local": local, "prefixlen": size} for local, size in addresses]}]}
        with mock.patch.object(smoke, "sh", lambda *command, **_: json.dumps(listings[command[3]])):
            return smoke.vm_network()

    def test_the_preferred_default_route_names_it(self):
        routes = [{"gateway": "198.51.100.1", "dev": "ens4", "metric": 200}, {"gateway": "192.0.2.1", "dev": "ens3", "metric": 100}]
        self.assertEqual(self.network(routes, [("203.0.113.9", 24), ("192.0.2.42", 25)]), ("ens3", "192.0.2.0/25"))

    def test_an_unknown_network_is_an_error(self):
        for routes in ([], [{"dev": "tun0"}], [{"gateway": "192.0.2.1", "dev": "ens3"}]):
            with self.subTest(routes=routes), self.assertRaises(smoke.Failure):
                self.network(routes, [("203.0.113.9", 24)])


class Neighbour(unittest.TestCase):
    def test_the_tunnels_addresses(self):
        info = [{"local": "10.204.0.2", "scope": "global"}, {"local": "fdc0:204::2", "scope": "global"}, {"local": "fe80::2", "scope": "link"}]
        links = [{"ifname": "lo", "addr_info": []}, {"ifname": "mvp0123456789a", "addr_info": info}]
        with mock.patch.object(smoke, "sh", lambda *_, **__: json.dumps(links)):
            self.assertEqual(smoke.tunnel_link(), ("mvp0123456789a", {4: "10.204.0.2", 6: "fdc0:204::2"}))
        with mock.patch.object(smoke, "sh", lambda *_, **__: json.dumps(links[:1])), self.assertRaises(smoke.Failure):
            smoke.tunnel_link()

    def ask(self, echo, knock, solicit="silence"):
        commands = []

        def sh(*command, **_):
            commands.append(command)
            return echo if "ping" in command else {smoke.KNOCK: knock, smoke.SOLICIT: solicit}.get(command[6] if len(command) > 6 else "", "")

        with mock.patch.object(smoke, "sh", sh):
            answers = smoke.neighbour_asks("10.204.0.2")
        self.assertEqual(commands[-1][-2:], ("del", "10.204.0.2"))
        return answers

    def test_only_an_answer_counts(self):
        sent = "3 packets transmitted, 0 received"
        self.assertEqual(self.ask(sent, "silence\n"), set())
        self.assertEqual(self.ask(f"64 bytes from 10.204.0.2: ttl=64\n{sent}", "answered\n"), {"echo", "tcp"})
        self.assertEqual(self.ask(sent, "silence", "answered\n"), {"link"})
        for answers in (("connect: Network is unreachable", "silence"), (sent, "Traceback"), (sent, "silence", "Traceback")):
            with self.subTest(answers=answers), self.assertRaises(smoke.Failure):
                self.ask(*answers)

    def test_the_probes_are_valid(self):
        for probe in (smoke.KNOCK, smoke.SOLICIT):
            compile(probe, "probe", "exec")


class AppRules(unittest.TestCase):
    def test_the_engines_case_loads_this_runner(self):
        spec = importlib.util.spec_from_file_location("app_rules_smoke", Path(__file__).with_name("app-rules-smoke.py"))
        app_rules = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app_rules)
        self.addCleanup(sys.modules.pop, "remote_access_smoke", None)
        with mock.patch.object(Path, "read_text", return_value="pem"):
            requests = app_rules.engine_requests()
        self.assertLessEqual({"ikev2-eap", "l2tp", "pptp"}, set(requests))
        self.assertEqual(requests["pptp"]("direct", True)["configuration"]["appRules"], "direct")


class AnyConnect(unittest.TestCase):
    def test_the_code_of_the_moment(self):
        # RFC 6238, appendix B, cut to six digits.
        secret = b"12345678901234567890"
        self.assertEqual([openconnect_cases.one_time_code(now, secret) for now in (59, 1111111109, 20000000000)],
                         ["287082", "081804", "353130"])

    def test_what_a_client_hello_offers(self):
        for lowest, versions in ((ssl.TLSVersion.TLSv1_2, {0x0303, 0x0304}), (ssl.TLSVersion.TLSv1_3, {0x0304})):
            context = ssl.create_default_context()
            context.minimum_version = lowest
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            with self.assertRaises(ssl.SSLWantReadError):
                context.wrap_bio(incoming, outgoing, server_hostname="vpn.example.com").do_handshake()
            offered, ciphers, signatures = openconnect_cases.offered(outgoing.read()[5:])
            self.assertEqual(offered, versions)
            self.assertIn(0x1301, ciphers)
            self.assertIn(0x0804, signatures)

    def test_a_refusing_server_writes_down_each_sign_in(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "sso").mkdir()
            server, lab = sso_peer.Refusing(Path(directory)), mock.Mock(PEER=Path(directory))
            first = '<config-auth client="vpn" type="init"></config-auth>'
            answer = ('<config-auth client="vpn" type="auth-reply"><auth><note>123456</note><username>alice</username>'
                      '<password>secret</password></auth></config-auth>')
            self.assertIn(b'name="note"', server.form("extra", first))
            self.assertNotIn(b"<error>", server.form("cookie", first))
            self.assertEqual(openconnect_cases.submissions(lab), [])
            self.assertIn(b"<error>Cookie was rejected", server.form("cookie", answer))
            self.assertIsNone(server.form("silent", answer))
            fields = {"note": "123456", "username": "alice", "password": "secret"}
            self.assertEqual(openconnect_cases.submissions(lab), [{"path": path, "fields": fields} for path in ("cookie", "silent")])
            self.assertEqual(openconnect_cases.submissions(lab), [])

    def test_a_token_opens_with_the_attempts_key_alone_and_signs_in_once(self):
        try:
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        except ImportError:
            self.skipTest("python3-cryptography is not installed")
        client, other = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        public = client.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        blob, fields = sso_peer.sealed("token123", public)[2:], {}
        while blob:
            tag, size = struct.unpack(">HH", blob[:4])
            fields[tag], blob = blob[4:4 + size], blob[4 + size:]

        def opened(key):
            shared = key.exchange(ec.ECDH(), serialization.load_der_public_key(fields[1]))
            secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AC_ECIES").derive(shared)
            reader = Cipher(algorithms.AES(secret), modes.GCM(fields[4], fields[2], min_tag_length=12)).decryptor()
            return reader.update(fields[3]) + reader.finalize()

        self.assertEqual(opened(client), b"token123")
        with self.assertRaises(InvalidTag):
            opened(other)

        with tempfile.TemporaryDirectory() as directory:
            server = object.__new__(sso_peer.Server)
            server.shared, server.cookies = Path(directory), set()
            with mock.patch.object(sso_peer, "log"):
                body = '<config-auth type="init"><auth-method>single-sign-on-external-browser</auth-method>'
                form = server.form({"x-anyconnect-strap-dh-pubkey": base64.b64encode(public).decode()}, body)
                self.assertIn(b"https://login.lab.test/sign-in?id=", form)
                (server.shared / "1.token").write_text("token123")
                for token, accepted in (("wrong", False), ("token123", True), ("token123", False)):
                    answer = server.form({}, f"<auth><sso-token>{token}</sso-token></auth>")
                    self.assertEqual(b'id="success"' in answer, accepted)


class ServerName(unittest.TestCase):
    def test_a_nested_use_gives_back_the_name_and_only_the_outermost_the_resolver(self):
        calls = []
        with mock.patch.object(smoke, "peer", lambda *words: calls.append(words)), \
                mock.patch.object(smoke, "sh", lambda *words, **_: calls.append(words[1:]) or '[{"dev": "rd0"}]'), \
                self.assertRaises(smoke.Failure):
            with smoke.resolved(smoke.SERVER):
                with smoke.resolved(smoke.FAR_SERVER):
                    pass
                raise smoke.Failure("a case failed")
        names = [words[1] for words in calls if words[0] == "name"]
        self.assertEqual(names, [smoke.SERVER, smoke.FAR_SERVER, smoke.SERVER, smoke.SERVER])
        resolver = [words for words in calls if words[0] in ("dns", "domain", "revert")]
        self.assertEqual(resolver, [("dns", "rd0", smoke.NAME_SERVER), ("domain", "rd0", "~lab.test"), ("revert", "rd0")])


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
