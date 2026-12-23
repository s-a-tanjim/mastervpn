#!/usr/bin/env python3
"""Offline checks of what remote-access-smoke.py's cases conclude from evidence; no root required."""
import base64
import importlib.util
import ipaddress
import json
from pathlib import Path
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import app_leftovers
import hostile_network
import ipc_client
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
independent_peer = load("independent_peer", "independent-peer.py")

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


    def test_a_resolver_the_tunnel_carries_is_asked_on_the_uplink(self):
        for device, outside in (("rd0", False), ("mvpp0123456789a", True)):
            asked = []

            def sh(*command, **_):
                asked.append(command)
                return json.dumps([{"dev": device}]) if command[0] == "ip" else ""

            split_dns.expect_programs_blocked(mock.Mock(sh=sh), NETWORK)
            probes = [command for command in asked if "query" in command]
            with self.subTest(device=device):
                self.assertEqual(len(probes), 8)
                self.assertEqual({("--interface", split_dns.LINK) == command[-3:-1] or ("--interface", split_dns.LINK) == command[-2:]
                                  for command in probes}, {outside})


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


class Missing(unittest.TestCase):
    """What this computer lacks is a SKIP with the reason; anything else the controller refuses is not."""

    STATUS = {"supportedProtocols": ["WireGuard", "IKEv2"], "unavailableProtocols": [
        {"protocol": "AnyConnect", "reason": {"kind": "missingPackages", "packages": ["openconnect"]}},
        {"protocol": "SSTP", "reason": {"kind": "unsuitableHelper", "path": "/usr/sbin/pppd"}},
        {"protocol": "PPTP", "reason": {"kind": "untrustedHelper", "path": "/usr/sbin/pptp"}},
        {"protocol": "Fortinet", "reason": {"kind": "missingCapabilities", "capabilities": ["CAP_SETUID"]}}]}

    def test_a_program_this_computer_lacks(self):
        self.assertIsNone(ipc_client.missing(self.STATUS, "IKEv2"))
        self.assertEqual(ipc_client.missing(self.STATUS, "AnyConnect"), "AnyConnect needs openconnect")
        self.assertIn("/usr/sbin/pppd", ipc_client.missing(self.STATUS, "SSTP"))
        for protocol in ("PPTP", "Fortinet", "L2TP"):
            with self.subTest(protocol=protocol), self.assertRaises(RuntimeError):
                ipc_client.missing(self.STATUS, protocol)

    def test_each_profile_is_a_protocol_of_the_controller(self):
        names = {smoke.controllers_name(name) for name in smoke.PROFILES}
        self.assertEqual(names, {"WireGuard", "OpenVPN", "IKEv2", "L2TP", "PPTP", "SSTP", "AnyConnect"})

    def test_a_profile_without_its_server_or_its_program_is_skipped(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(smoke, "PEER", Path(directory)), \
                mock.patch.object(smoke, "controller", lambda: self.STATUS):
            for protocol in ("wireguard", "openvpn", "openvpn-tcp", "anyconnect", "anyconnect-dtls", "anyconnect-cert"):
                with self.subTest(protocol=protocol), self.assertRaisesRegex(smoke.Skip, f"has no {protocol}"):
                    smoke.needs(protocol)
            (Path(directory) / "wg-client.conf").touch()
            (Path(directory) / "ocserv").mkdir()
            smoke.needs("wireguard")
            smoke.needs("ikev2-psk")
            with self.assertRaisesRegex(smoke.Skip, "needs openconnect"):
                smoke.needs("anyconnect")

    def test_a_skipped_case_is_no_failure_and_does_not_run(self):
        ran = []
        with mock.patch.object(smoke, "status", lambda: {"phase": "disconnected"}), \
                mock.patch.object(smoke, "needs", side_effect=smoke.Skip("no program")), \
                mock.patch.dict(smoke.CASES, {"connect": ran.append}), mock.patch("builtins.print") as said:
            self.assertEqual(smoke.run(["ikev2-psk"], ["connect"]), 0)
        self.assertEqual(ran, [])
        said.assert_called_with("SKIP ikev2-psk/connect: no program", flush=True)

    def test_the_browser_sign_in_needs_its_library(self):
        with mock.patch.object(openconnect_cases.importlib.util, "find_spec", lambda _: None), \
                self.assertRaisesRegex(smoke.Skip, "python3-cryptography"):
            openconnect_cases.case_browser_sign_in(smoke, "anyconnect")

    def test_servers_that_are_not_ours_need_qemu(self):
        with mock.patch.object(independent_peer.shutil, "which", lambda program: program != "qemu-system-x86_64" or None), \
                mock.patch.object(independent_peer, "VM", False), \
                self.assertRaisesRegex(independent_peer.servers.Unavailable, "qemu-system-x86_64"):
            independent_peer.up("chr", "openwrt")


class Leftovers(unittest.TestCase):
    def listed(self, *result):
        with mock.patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], *result)):
            return app_leftovers.listed("-4", "route", "show", "table", 1)

    def test_a_table_that_is_not_there_is_empty_and_no_other_error_is(self):
        self.assertEqual(self.listed(2, "[", "Error: ipv4: FIB table does not exist.\nDump terminated\n"), [])
        self.assertEqual(self.listed(0, "", ""), [])
        self.assertEqual(self.listed(0, '[{"dst": "default"}]', ""), [{"dst": "default"}])
        with self.assertRaises(RuntimeError):
            self.listed(1, "", "Cannot open netlink socket")


class HostileNetwork(unittest.TestCase):
    def test_it_sends_once_its_link_local_address_is_its_own(self):
        global_address = {"local": "2001:db8:77::1", "scope": "global"}
        link_local = {"local": "fe80::1", "scope": "link"}
        for addresses, ready in (([], False), ([global_address], False), ([{**link_local, "tentative": True}], False),
                                 ([global_address, link_local], True)):
            with self.subTest(addresses=addresses):
                self.assertEqual(hostile_network.can_send([{}, {"addr_info": addresses}]), ready)


    def test_it_names_the_server_it_was_given(self):
        for kind in ("unique-local", "link-local"):
            with self.subTest(kind=kind):
                server = hostile_network.SERVERS[kind]
                message = hostile_network.advertisement(server, [("~", 600)])
                self.assertIn(ipaddress.ip_address(server).packed, message)
                self.assertTrue(message.endswith(b"\x01~\0" + bytes(5)))

    def test_it_waits_for_its_server_and_exactly_its_domains(self):
        for kind, dns in (("IPv4", "172.31.77.1"), ("unique-local", "fd00:db8:77::1"), ("link-local", "fe80::77%7")):
            shown = {"dns": f"Link 7 (ovh0): {dns}\n", "domain": "Link 7 (ovh0): ~. example.test\n"}
            network = hostile_network.HostileNetwork(lambda _, what, *__, shown=shown, **___: shown[what], kind)
            with self.subTest(kind=kind):
                network.wait_for({hostile_network.resolved_domain(name) for name in ("~", "example.test")})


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
    def test_the_exit_leaves_the_dns_port_to_the_networks_own_server(self):
        app_rules = load("app_rules_smoke", "app-rules-smoke.py")
        for dns in (True, False):
            bound = []
            made = mock.MagicMock()
            made.return_value.bind.side_effect = lambda address: bound.append(address[1])
            with mock.patch.object(app_rules.socket, "socket", made), mock.patch.object(app_rules.resource, "setrlimit"), \
                    mock.patch.object(app_rules.selectors, "DefaultSelector") as selector, mock.patch("builtins.print"):
                selector.return_value.select.side_effect = KeyboardInterrupt
                with self.assertRaises(KeyboardInterrupt):
                    app_rules.serve_exit("internet", dns)
            self.assertEqual(53 in bound, dns)
            self.assertLessEqual(set(app_rules.PORTS), set(bound))

    def test_the_engines_case_loads_this_runner(self):
        spec = importlib.util.spec_from_file_location("app_rules_smoke", Path(__file__).with_name("app-rules-smoke.py"))
        app_rules = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app_rules)
        self.addCleanup(sys.modules.pop, "remote_access_smoke", None)
        with mock.patch.object(Path, "read_text", return_value="pem"):
            requests = app_rules.engine_requests()
        self.assertEqual({*requests, "openvpn"}, set(app_rules.ENGINES))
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
