#!/usr/bin/env python3
"""Offline checks of what remote-access-smoke.py's cases conclude from evidence; no root required."""
import base64
import contextlib
import importlib.util
import io
import ipaddress
import itertools
import json
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import app_leftovers
import arrival_cases
import hostile_network
import ipc_client
import ipv6_only_cases as ipv6_only
from lab_capture import Packet
import lab_evidence
import openconnect_cases
import router_cases
import split_dns_cases as split_dns

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parent / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


smoke = load("smoke", "remote-access-smoke.py")
sso_peer = load("sso_peer", "anyconnect-sso-peer.py")
independent_peer = load("independent_peer", "independent-peer.py")
sign_in_peer = load("sign_in_peer", "openvpn-sign-in-peer.py")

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


    def test_the_networks_resolver_is_asked_on_no_link(self):
        fine = {Packet("mvpn0123456789a", "10.200.0.2", "udp", 53, split_dns.HOME), Packet("rd0", NETWORK, "tcp", 80, "")}
        self.assertEqual(split_dns.asks_of(fine, [NETWORK, split_dns.NETWORK6]), [])
        for leak in (Packet("mvpn0123456789a", NETWORK, "tcp", 53, ""), Packet("rd0", split_dns.NETWORK6, "udp", 853, "?")):
            with self.subTest(leak=leak):
                self.assertEqual(split_dns.asks_of(fine | {leak}, [NETWORK, split_dns.NETWORK6]), [leak])

    def restarted(self, answers, after):
        status = {"phase": "connected", "protection": "enforcing", "session": "a", "retryCount": 0, "failure": None}
        lab = mock.Mock(expect=smoke.expect, status=mock.Mock(side_effect=[status, {**status, **after}]))
        resolvers = mock.Mock(lookup=mock.Mock(side_effect=answers))
        clock = iter(range(0, 1000, 5))
        with mock.patch.object(split_dns.time, "sleep"), mock.patch.object(split_dns.time, "monotonic", lambda: next(clock)):
            split_dns.restart_resolver(lab, resolvers, "nas.example", "vpn", "198.51.100.77")

    def test_a_session_goes_on_after_the_resolver_restarted(self):
        answer = ("nas.example: 198.51.100.77", {("vpn", "nas.example")})
        self.restarted([("failed", set()), answer], {})
        for answers, after in (([("failed", set())] * 9, {}), ([("198.51.100.77", {("network", "nas.example")})], {}),
                               ([answer], {"phase": "failed"}), ([answer], {"session": "b"}), ([answer], {"retryCount": 1})):
            with self.subTest(after=after), self.assertRaises(smoke.Failure):
                self.restarted(answers, after)

    def test_the_resolver_runs_again_whatever_happened(self):
        lab = mock.Mock()
        with self.assertRaises(ValueError), split_dns.resolver_stopped(lab):
            raise ValueError
        self.assertEqual([call.args[1] for call in lab.sh.call_args_list], ["mask", "stop", "unmask", "start"])

    def test_a_host_is_known_for_a_while(self):
        with tempfile.TemporaryDirectory() as directory:
            hosts = Path(directory, "hosts")
            hosts.write_text("192.0.2.1 a.example\n")
            with split_dns.known_host(mock.Mock(PEER=Path(directory)), "198.51.100.77", "nas.example"):
                self.assertEqual(hosts.read_text(), "192.0.2.1 a.example\n198.51.100.77 nas.example\n")
            self.assertEqual(hosts.read_text(), "192.0.2.1 a.example\n")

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

    def test_an_ipv6_only_profile_keeps_its_server_and_nothing_else_of_ipv4(self):
        source = ("[Interface]\nAddress = 10.204.0.2/32, fdc0:204::2/128\nDNS = 10.200.0.2, fdc0:200::2\n"
                  "[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 172.31.1.2:51820\n")
        self.assertEqual(ipv6_only.profile(source), "[Interface]\nAddress = fdc0:204::2/128\nDNS = fdc0:200::2\n"
                                                    "[Peer]\nAllowedIPs = ::/0\nEndpoint = 172.31.1.2:51820\n")

    def test_the_way_to_the_ipv6_page_goes_even_after_a_failure(self):
        with mock.patch.object(smoke, "sh") as sh, self.assertRaises(smoke.Failure):
            with smoke.way_to_page6():
                raise smoke.Failure("the case failed")
        self.assertEqual([call.args[3] for call in sh.call_args_list], ["replace", "del"])
        self.assertEqual(*[call.args[4:] for call in sh.call_args_list])

    def test_the_openvpn_server_routes_only_ipv6_during_the_case(self):
        clients = smoke.PEER / "openvpn-clients"
        clients.mkdir()
        (clients / "DEFAULT").write_text("push-remove tun-ipv6\n")
        with ipv6_only.server(smoke, "openvpn"):
            self.assertEqual((clients / smoke.USER).read_text(), 'push-remove tun-ipv6\npush "route-ipv6 ::/0"\n')
        self.assertFalse((clients / smoke.USER).exists())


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

    def test_how_long_a_silent_server_is_shown_as_connected(self):
        def lab(*phases, protection="enforcing", retries=0):
            shown = [{"phase": phase, "failure": None, "protection": protection, "retryCount": retries} for phase in phases]
            return mock.Mock(status=mock.Mock(side_effect=shown), expect=expect)

        def expect(condition, message):
            if not condition:
                raise AssertionError(message)

        with mock.patch.object(openconnect_cases.time, "monotonic", mock.Mock(side_effect=itertools.count(step=10))), \
                mock.patch.object(openconnect_cases.time, "sleep"):
            self.assertEqual(openconnect_cases.reconnecting_after(lab("connected", "connected", "reconnecting"), 75), 30)
            self.assertIsNone(openconnect_cases.reconnecting_after(lab(*["connected"] * 7), 75))
            for wrong in (lab("failed"), lab("reconnecting", protection="blocking"), lab("reconnecting", retries=1)):
                with self.assertRaises(AssertionError):
                    openconnect_cases.reconnecting_after(wrong, 75)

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
            self.assertIsNone(server.form("mute", first))
            fields = {"note": "123456", "username": "alice", "password": "secret"}
            self.assertEqual(openconnect_cases.submissions(lab), [{"path": path, "fields": fields} for path in ("cookie", "silent")]
                             + [{"path": "mute", "fields": {}}])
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
            server.shared = Path(directory)
            with mock.patch.object(sso_peer, "log"):
                body = '<config-auth type="init"><auth-method>single-sign-on-external-browser</auth-method>'
                form = server.form({"x-anyconnect-strap-dh-pubkey": base64.b64encode(public).decode()}, body)
                self.assertIn(b"https://login.lab.test/sign-in?id=", form)
                (server.shared / "1.token").write_text("token123")
                for token, accepted in (("wrong", False), ("token123", True), ("token123", False)):
                    answer = server.form({}, f"<auth><sso-token>{token}</sso-token></auth>")
                    self.assertEqual(b'id="success"' in answer, accepted)


class PasswordPeer(unittest.TestCase):
    """anyconnect-sso-peer.py's server for a password, as a program, against a small client on loopback."""

    CLIENT, SERVER = "198.51.100.2", "198.51.100.1"
    FORM = ('<config-auth client="vpn" type="auth-reply"><auth><username>alice</username><password>{}</password></auth></config-auth>')

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                        "-keyout", self.directory / "server.key", "-out", self.directory / "server.pem", "-subj", "/CN=vpn.lab.test",
                        "-addext", "subjectAltName=DNS:vpn.lab.test"], check=True, capture_output=True)
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]
        self.start()
        self.addCleanup(self.stop)

    def start(self):
        self.peer = subprocess.Popen([sys.executable, "-B", HERE / "anyconnect-sso-peer.py", self.directory, "password", "127.0.0.1",
                                      str(self.port), self.CLIENT, self.SERVER], stdout=subprocess.PIPE, text=True)
        deadline = time.time() + 20
        while time.time() < deadline:
            with contextlib.suppress(ConnectionRefusedError), socket.create_connection(("127.0.0.1", self.port)):
                return
            time.sleep(0.05)
        self.fail("the peer does not listen")

    def stop(self):
        """Its log."""
        if self.peer.stdout.closed:
            return ""
        self.peer.kill()
        return self.peer.communicate()[0]

    def call(self):
        trust = ssl.create_default_context(cafile=self.directory / "server.pem")
        stream = trust.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=10), server_hostname="vpn.lab.test")
        self.addCleanup(stream.close)
        return stream, stream.makefile("rb")

    def ask(self, line, body="", **headers):
        """The answer's headers, its body and the connection."""
        stream, reader = self.call()
        fields = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
        stream.sendall(f"{line} HTTP/1.1\r\n{fields}Content-Length: {len(body)}\r\n\r\n{body}".encode())
        lines = []
        while text := reader.readline().decode().strip():
            lines.append(text)
        size = next((int(text.split(":")[1]) for text in lines if text.startswith("Content-Length:")), 0)
        return lines, reader.read(size).decode(), stream, reader

    def tunnel(self, cookie):
        lines, _, stream, reader = self.ask("CONNECT /CSCOSSLC/tunnel", Cookie=f"webvpn={cookie}")
        return lines, stream, reader

    def test_a_session_with_a_password(self):
        self.assertIn('type="password"', self.ask("POST /", "<config-auth type=\"init\"/>")[1])
        self.assertIn("Login failed.", self.ask("POST /", self.FORM.format("wrong"))[1])
        cookie = re.search("<session-token>(.*)</session-token>", self.ask("POST /", self.FORM.format("lab-password-1"))[1])[1]
        self.assertEqual([given["fields"]["password"] for given in openconnect_cases.submissions(mock.Mock(PEER=self.directory))],
                         ["wrong", "lab-password-1"])
        self.assertIn("401", self.tunnel("0" * 32)[0][0])

        lines, stream, reader = self.tunnel(cookie)
        self.assertIn(f"X-CSTP-Address: {self.CLIENT}", lines)
        self.assertFalse([line for line in lines if "Encoding" in line])
        ping = (bytes([0x45, 0, 0, 33, 0, 1, 0, 0, 64, 1, 0, 0]) + socket.inet_aton(self.CLIENT) + socket.inet_aton(self.SERVER)
                + b"\x08\0\0\0\0\x07\0\x01" + b"hello")
        # One to somebody else gets no answer.
        for packet in (ping[:16] + socket.inet_aton("203.0.113.9") + ping[20:], ping):
            stream.sendall(b"STF\x01" + struct.pack(">HBB", len(packet), 0, 0) + packet)
        head = reader.read(8)
        answer = reader.read(struct.unpack(">4xHBB", head)[0])
        self.assertEqual((head[6], answer[12:16], answer[16:20]), (0, ping[16:20], ping[12:16]))
        self.assertEqual((answer[20], answer[24:]), (0, ping[24:]))
        self.assertEqual(sso_peer.checksum(answer[20:]), 0)
        stream.sendall(b"STF\x01" + struct.pack(">HBB", 0, 5, 0))
        self.assertEqual(reader.read(), b"")
        self.assertIn("the client said goodbye", self.stop())

    def test_compression_at_a_reconnect_and_over_dtls(self):
        cookie = re.search("<session-token>(.*)</session-token>", self.ask("POST /", self.FORM.format("lab-password-1"))[1])[1]
        lines, stream, reader = self.tunnel(cookie)
        self.assertFalse([line for line in lines if "Encoding" in line])
        time.sleep(0.2)
        (self.directory / "sso/terms").write_text("X-CSTP-Content-Encoding: lzs\n")
        self.peer.send_signal(signal.SIGHUP)
        with contextlib.suppress(ssl.SSLError):
            self.assertEqual(reader.read(8), b"")
        self.assertIn("X-CSTP-Content-Encoding: lzs", self.tunnel(cookie)[0])
        (self.directory / "sso/terms").write_text("X-DTLS-Content-Encoding: lzs\n")
        self.assertIn("X-DTLS-Content-Encoding: lzs", self.tunnel(cookie)[0])
        (self.directory / "sso/terms").unlink()
        self.stop()
        self.start()
        lines = self.tunnel(cookie)[0]
        self.assertTrue("200" in lines[0] and not [line for line in lines if "Encoding" in line], lines)
        self.assertEqual(len(openconnect_cases.submissions(mock.Mock(PEER=self.directory))), 1)


class MacOs(unittest.TestCase):
    """What the macOS harnesses, which run in CI alone, conclude from evidence. The samples are written by hand, not recorded."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        with mock.patch.object(socket, "gethostbyname", side_effect=OSError), \
                mock.patch.object(tempfile, "mkdtemp", lambda **_: directory.name):
            cls.openvpn, cls.openconnect = (load(f"macos_{name}", f"../macos/{name}-smoke.py") for name in ("openvpn", "openconnect"))

    def test_the_helpers_processes(self):
        helper = f"{self.openconnect.HELPER}/openconnect-helper"
        listing = f"  UID   PID STAT COMMAND\n    0     1 Ss   /sbin/launchd\n  450   812 S    {helper}\n  450   813 Z    (openconnect-helper)\n"
        self.assertEqual(self.openconnect.of_user(listing, 450), {812: helper})
        self.assertEqual(self.openconnect.of_user(listing.replace(" S    /L", " T    /L"), 450), {812: helper})
        self.assertEqual(self.openconnect.of_user(listing, 451), {})

    def test_the_rules_for_the_helpers_user(self):
        first = "pass quick on lo0 all no state"
        permit = "pass out quick inet proto tcp from any to 198.18.204.1 port = 4452 user = 450 flags S/SA keep state"
        blocks = ["block drop out quick proto udp all user = 450", "block drop out quick proto tcp all user = 450"]
        last = ["pass out quick proto udp from any port = 68 to any port = 67 no state", "block drop out quick all"]
        for rules in ([first, permit, *blocks, *last], [line.replace("450", "_mastervpnoc") for line in (first, permit, *blocks, *last)]):
            self.assertIsNone(self.openconnect.user_rules_fault("\n".join(rules), 450))
        for wrong in ([permit, *last], [permit, blocks[0], *last], [permit, last[0], *blocks, last[1]], [last[0], permit, *blocks, last[1]],
                      [permit.replace("4452 ", "443 "), *blocks, *last], [permit, blocks[0], blocks[0], *last], [permit.replace(" user = 450", ""), *blocks]):
            with self.subTest(wrong=wrong):
                self.assertIsNotNone(self.openconnect.user_rules_fault("\n".join([first, *wrong]), 450))

    def test_the_probe_of_the_helpers_user(self):
        if not shutil.which("perl"):
            self.skipTest("perl is not installed")

        def ends(*target):
            return subprocess.run(["perl", "-e", self.openconnect.PROBE, *map(str, target)], capture_output=True).returncode
        with socket.create_server(("::1", 0), family=socket.AF_INET6) as listener:
            port = listener.getsockname()[1]
            self.assertEqual(ends("tcp", "::1", port), 0)
        self.assertEqual(ends("tcp", "::1", port), 1)
        self.assertEqual(ends("udp", "127.0.0.1", 9), 0)

    def test_whom_a_dns_entry_is_for(self):
        entry = ("<dictionary> {{\n  ServerAddresses : <array> {{\n    0 : 127.77.77.53\n  }}\n"
                 "  SupplementalMatchDomains : <array> {{\n    0 : {}\n  }}\n  SupplementalMatchDomainsNoSearch : 1\n}}")
        self.assertEqual(self.openvpn.match_domains(entry.format("example.com")), ["example.com"])
        self.assertEqual(self.openvpn.match_domains(entry.format("")), [""])
        self.assertEqual(self.openvpn.match_domains("  No such key"), [])

    def test_the_product_and_the_peer_agree(self):
        version = re.search(r"PROTOCOL_VERSION: u16 = (\d+)", (HERE.parents[1] / "crates/ipc/src/lib.rs").read_text())[1]
        self.assertIn(f'"protocolVersion": {version},', self.openvpn.OPEN_PAGE)
        self.assertEqual((self.openconnect.USERNAME, self.openconnect.PASSWORD), (sso_peer.USER, sso_peer.PASSWORD))

    def test_a_build_without_the_feature_is_a_skip_unless_it_is_expected(self):
        with mock.patch.dict("os.environ", MASTERVPN_EXPECT_PROTOCOLS="", MASTERVPN_EXPECT_FEATURES=""):
            self.openconnect.offered({"supportedProtocols": ["AnyConnect"]})
            with self.assertRaises(self.openconnect.Skip):
                self.openconnect.offered({"supportedProtocols": ["PPTP"]})
            # Listed with a reason: the helper this script installed was refused.
            with self.assertRaisesRegex(RuntimeError, "untrustedHelper"):
                self.openconnect.offered({"supportedProtocols": [], "unavailableProtocols": [{"protocol": "AnyConnect", "reason": {"kind": "untrustedHelper"}}]})
            with mock.patch.object(self.openvpn, "cli", lambda _: {"supportedFeatures": []}), mock.patch("builtins.print"):
                self.assertEqual(self.openvpn.web_sign_in(7, "Disabled"), 7)
        with mock.patch.dict("os.environ", MASTERVPN_EXPECT_PROTOCOLS="OpenVPN AnyConnect", MASTERVPN_EXPECT_FEATURES="webSignIn"):
            with self.assertRaises(RuntimeError):
                self.openconnect.offered({"supportedProtocols": ["PPTP"]})
            with mock.patch.object(self.openvpn, "cli", lambda _: {"supportedFeatures": []}), self.assertRaises(RuntimeError):
                self.openvpn.web_sign_in(7, "Disabled")


class ServerFiles(unittest.TestCase):
    def test_the_list_to_copy_is_complete(self):
        for more in ([], ["chr"]):
            listed = subprocess.run([HERE / "remote-access-peer.sh", "files", *more], capture_output=True, text=True, check=True).stdout.split()
            for name in listed:
                text = (HERE / name).read_text()
                needed = {f"{module}.py" for module in re.findall(r"^\s*(?:import|from) (\w+)", text, re.MULTILINE)}
                needed |= set(re.findall(r'\$here/([\w.-]+)', text))
                self.assertLessEqual({file for file in needed if (HERE / file).exists()}, set(listed), name)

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


class FullTunnel(unittest.TestCase):
    CARRIER = Packet("ru0", smoke.FAR_SERVER, "udp", 51820, "")
    LEAK = Packet("ru0", "2001:db8:113::10", "tcp", 80, "")

    def tunnel(self, exits, packets, failure=None):
        wire, traffic = mock.MagicMock(), mock.MagicMock(exits=set(exits))
        wire.__enter__.return_value.packets = set(packets)
        traffic.__enter__.return_value = traffic
        for entered in (wire, traffic):
            entered.__exit__.return_value = False
        with mock.patch.multiple(smoke, session=mock.MagicMock(), Traffic=lambda: traffic, source_at=mock.Mock(), VM_LAN="192.0.2.0/24"), \
                mock.patch.object(router_cases.lab_capture, "Uplinks", lambda _: wire), \
                router_cases.full_tunnel(smoke, "wireguard"):
            if failure:
                raise smoke.Failure(failure)

    def test_only_the_tunnel_was_used(self):
        self.tunnel({smoke.TUNNEL_EXIT, smoke.TUNNEL_EXIT6}, [self.CARRIER])

    def test_a_failure_says_what_the_exit_and_the_uplinks_saw(self):
        other = "exit=2001:db8:5::2"
        for exits, packets, failure, said in [
            ({other}, [self.CARRIER], None, ("another address", other, "nothing but the VPN")),
            ({other}, [self.CARRIER, self.LEAK], None, ("left on an uplink", other, "2001:db8:113::10")),
            ({smoke.TUNNEL_EXIT}, [self.CARRIER, self.LEAK], "wrong page", ("wrong page", smoke.TUNNEL_EXIT, "2001:db8:113::10")),
            (set(), [self.CARRIER], None, ("proves nothing", "no page")),
            ({smoke.TUNNEL_EXIT}, [], None, ("proves nothing", "no packet at all")),
        ]:
            with self.subTest(said=said), self.assertRaises(smoke.Failure) as raised:
                self.tunnel(exits, packets, failure)
            for part in said:
                self.assertIn(part, str(raised.exception))


class LargePackets(unittest.TestCase):
    """`large_packets` against a way that takes `limit` bytes and `names` an MTU for more."""

    def cross(self, limit, names=True, says=None, address="10.200.0.2"):
        header = 48 if ":" in address else 28

        def sh(command, *arguments, check=False):
            if command == "ip":
                return json.dumps([{"dev": "mvpt0"}] if "route" in arguments else [{"mtu": 1500}])
            size, whole = int(arguments[arguments.index("-s") + 1]) + header, "do" in arguments
            if not whole or size <= limit:
                return "2 received, 0% packet loss"
            if size > 1500:
                return "ping: local error: message too long, mtu=1500"
            said = f"Frag needed and DF set (mtu = {says or limit})\nping: local error: message too long\n" if names else ""
            return said + "0 received, 100% packet loss"
        with mock.patch.object(smoke, "sh", sh), mock.patch("builtins.print"):
            router_cases.large_packets(smoke, address)

    def test_the_way_takes_the_links_mtu_or_names_a_smaller_one(self):
        self.cross(1500)
        self.cross(1432)
        self.cross(1432, address="fdc0:200::2")

    def test_a_lost_packet_fails(self):
        for limit, names, says in ((1432, False, None), (1400, True, 1432), (900, True, None)):
            with self.subTest(limit=limit, names=names, says=says), self.assertRaises(smoke.Failure):
                self.cross(limit, names, says)


class WakeUp(unittest.TestCase):
    def asked(self, woke, test="[none] core processors platform devices freezer", state="freeze mem disk", returned=0):
        with tempfile.TemporaryDirectory() as directory:
            power = Path(directory)
            (power / "state").write_text(state)
            (power / "pm_test").write_text(test)

            def rtcwake(*_, **__):
                self.assertEqual((power / "pm_test").read_text(), "platform")
                if woke:
                    (power / "pm_wakeup_irq").write_text("8\n")
                return subprocess.CompletedProcess([], returned, "", "")
            with mock.patch.object(router_cases.shutil, "which", return_value="/usr/sbin/rtcwake"), \
                    mock.patch.object(router_cases.subprocess, "run", rtcwake), mock.patch("builtins.print"):
                reason = router_cases.wake_up(power)
            return reason, (power / "pm_test").read_text()

    def test_only_an_alarm_that_woke_the_test_proves_it(self):
        self.assertEqual(self.asked(woke=True), (None, "none"))
        self.assertIn("did not wake", self.asked(woke=False)[0])
        self.assertIn("failed", self.asked(woke=True, returned=1)[0])
        self.assertEqual(self.asked(woke=False)[1], "none")

    def test_nothing_is_tried_without_the_kernels_test(self):
        self.assertIn("no suspend test", self.asked(woke=True, test="[none] core")[0])
        self.assertIn("cannot suspend", self.asked(woke=True, state="disk")[0])


class HelperCapabilities(unittest.TestCase):
    CHARON = {"Name": "charon-systemd", "CapInh": "1000", "CapPrm": "1000", "CapEff": "1000", "CapBnd": "3400", "CapAmb": "0",
              "NoNewPrivs": "1", "Seccomp": "2"}

    def test_a_helper_may_hold_less_than_its_bounding_set_never_more(self):
        confined = load("app_rules_smoke", "app-rules-smoke.py").confined
        self.assertTrue(confined(self.CHARON))
        self.assertTrue(confined({**self.CHARON, "Name": "pppd", "CapInh": "0", "CapPrm": "3400", "CapEff": "3400"}))
        for name in ("pppd", "openconnect"):
            self.assertFalse(confined({**self.CHARON, "Name": name}), "Only charon may keep an inheritable set.")
        self.assertTrue(confined({**self.CHARON, "Name": "ip", "CapInh": "0", "CapBnd": "1000"}))
        for changed in ({"CapBnd": "1000"}, {"CapBnd": "1ffffffffff"}, {"CapPrm": "83560"}, {"CapInh": "100"}, {"CapAmb": "1000"},
                        {"CapEff": "3400"}, {"NoNewPrivs": "0"}, {"Seccomp": "0"}, {"Name": "nft"}):
            with self.subTest(changed=changed):
                self.assertFalse(confined({**self.CHARON, **changed}))


class Leak(unittest.TestCase):
    CLIENT, SERVER = "192.0.2.1", "192.0.2.2"
    TLS, DTLS = [("tcp", 4440)], [("tcp", 4440), ("udp", 443)]
    TCP_SOCKET = "tcp   ESTAB 0      0          192.0.2.1:40000    192.0.2.2:4440"
    UDP_SOCKET = "udp   ESTAB 0      0          192.0.2.1:50000    192.0.2.2:443"
    OTHERS = ["tcp   ESTAB 0      0          192.0.2.1:22       192.0.2.9:61000", "tcp   ESTAB 0      0      [2001:db8::1]:22   [2001:db8::9]:61000",
              "tcp   FIN-WAIT-1 0 1          192.0.2.1:40001    192.0.2.2:4440"]

    def packet(self, source, port, what, address=SERVER):
        return f"12:00:00.000001 IP {self.CLIENT}.{source} > {address}.{port}: {what}"

    def judge(self, lines, carriers=DTLS, sockets=(TCP_SOCKET, UDP_SOCKET)):
        return smoke.not_the_sessions(lines, [*sockets, *self.OTHERS], self.SERVER, carriers)

    def test_the_sessions_own_transport_passes(self):
        tcp, udp = self.packet(40000, 4440, "tcp 83"), self.packet(50000, 443, "UDP, length 83")
        self.assertEqual(self.judge([tcp, tcp], self.TLS, [self.TCP_SOCKET]), "")
        self.assertEqual(self.judge([udp, udp]), "", "DTLS carries everything, TCP is silent")
        self.assertEqual(self.judge([udp, tcp, udp]), "")
        self.assertEqual(self.judge([tcp], sockets=[self.TCP_SOCKET]), "", "DTLS did not come up")

    def test_anything_else_fails(self):
        tcp, udp = self.packet(40000, 4440, "tcp 83"), self.packet(50000, 443, "UDP, length 83")
        for name, lines, found in (
                ("a second connection", [udp, tcp, self.packet(40001, 4440, "tcp 0")], "own port"),
                ("a second connection while the session's is silent", [udp, self.packet(40001, 4440, "tcp 0")], "own port"),
                ("a second UDP port", [udp, self.packet(50001, 443, "UDP, length 5")], "own port"),
                ("a UDP port while DTLS is silent", [tcp, self.packet(50001, 443, "UDP, length 5")], "own port"),
                ("another port", [udp, self.packet(40001, 4431, "tcp 0")], "outside the tunnel"),
                ("TCP to the DTLS port", [udp, self.packet(50000, 443, "tcp 0")], "outside the tunnel"),
                ("another address", [udp, self.packet(50000, 443, "UDP, length 5", "192.0.2.3")], "outside the tunnel"),
                ("a ping", [udp, f"12:00:00.000001 IP {self.CLIENT} > 203.0.113.10: ICMP echo request, id 1, seq 1, length 64"], "outside the tunnel"),
                ("a ping of the server", [udp, f"12:00:00.000001 IP {self.CLIENT} > {self.SERVER}: ICMP echo request, id 1, seq 1, length 64"], "outside the tunnel"),
                ("IPv6", [udp, "12:00:00.000001 IP6 2001:db8::1.50000 > 2001:db8::2.443: UDP, length 5"], "outside the tunnel"),
                ("nothing", [], "proves nothing")):
            with self.subTest(name):
                self.assertIn(found, self.judge(lines))

    def test_a_profile_of_tls_alone_allows_no_udp(self):
        tcp, udp = self.packet(40000, 4440, "tcp 83"), self.packet(50000, 443, "UDP, length 83")
        self.assertIn("outside the tunnel", self.judge([tcp, udp], self.TLS))
        self.assertIn("own port", self.judge([tcp, self.packet(40001, 4440, "tcp 0")], self.TLS, [self.TCP_SOCKET]))

    def test_the_session_has_one_connection_and_one_udp_socket_at_most(self):
        second = self.TCP_SOCKET.replace("40000", "40001"), self.UDP_SOCKET.replace("50000", "50001")
        for sockets in ([self.UDP_SOCKET], [self.TCP_SOCKET, second[0]], [self.TCP_SOCKET, self.UDP_SOCKET, second[1]]):
            with self.subTest(sockets):
                self.assertIn("not one", self.judge([self.packet(50000, 443, "UDP, length 83")], sockets=sockets))


class PathMtuHints(unittest.TestCase):
    def test_the_networks_and_hints_exceed_what_a_check_reads(self):
        self.assertEqual(smoke.listed_exceptions(smoke.HINTED_NETWORKS, smoke.HINTED), (256, 10240))
        self.assertGreater(10240, smoke.INSPECTED)
        source = (Path(__file__).parents[2] / "crates/service/src/wireguard/routing.rs").read_text()
        self.assertIn(f"const MAX_INSPECTED: usize = {smoke.INSPECTED};", source)
        networks = [ipaddress.ip_network(network) for network in smoke.HINTED_NETWORKS]
        for address in smoke.HINTED:
            self.assertTrue(any(ipaddress.ip_address(address) in network for network in networks), address)

    def test_neighbouring_networks_are_one_route(self):
        # 255 of them join into a /17, a /18 and so on to a /24: 8 routes, and the inside network.
        neighbours = ["10.200.0.0/24", *(f"10.100.{number}.0/24" for number in range(255))]
        self.assertEqual(smoke.listed_exceptions(neighbours, smoke.HINTED), (9, 360))

    def test_each_message_quotes_the_senders_datagram(self):
        raw = mock.MagicMock()
        raw.__enter__.return_value = raw
        with mock.patch.object(sys, "argv", ["-c", "192.0.2.7", "198.51.100.1", "198.51.100.2"]), \
                mock.patch.object(socket, "socket", return_value=raw):
            exec(smoke.PATH_MTU_HINTS, {})
        sent = [call.args for call in raw.sendto.call_args_list]
        self.assertEqual([to for _, to in sent], [("192.0.2.7", 0)] * 2)
        for (message, _), address in zip(sent, ("198.51.100.1", "198.51.100.2")):
            self.assertEqual((message[0], message[1], int.from_bytes(message[6:8], "big")), (3, 4, 1000))
            self.assertEqual(sum(struct.unpack(">18H", message)) % 0xffff, 0)
            quoted = message[8:]
            self.assertEqual((quoted[0], quoted[9]), (0x45, socket.IPPROTO_UDP))
            self.assertEqual(struct.unpack(">HH", quoted[20:24]), (smoke.HINTED_FROM, smoke.HINTED_PORT))
            self.assertEqual((quoted[12:16], quoted[16:20]), (socket.inet_aton("192.0.2.7"), socket.inet_aton(address)))


    def test_the_sender_is_valid(self):
        compile(smoke.SENDER, "sender", "exec")


class Arrivals(unittest.TestCase):
    CLIENT, SERVER = "2001:db8:204::2", "fe80::5afe"

    def test_the_forged_messages_are_valid(self):
        packets = arrival_cases.forged(self.CLIENT)
        self.assertEqual(set(packets), {"router advertisement", "IPv6 redirect"})
        for (name, packet), kind in zip(packets.items(), (134, 137)):
            with self.subTest(name=name):
                source, target = (ipaddress.ip_address(address).packed for address in (self.SERVER, self.CLIENT))
                self.assertEqual((packet[0] >> 4, packet[6], packet[7]), (6, 58, 255))
                self.assertEqual((packet[8:24], packet[24:40]), (source, target))
                message = packet[40:]
                self.assertEqual((message[0], int.from_bytes(packet[4:6], "big")), (kind, len(message)))
                covered = source + target + struct.pack("!II", len(message), 58) + message
                self.assertEqual(sum(struct.unpack(f"!{len(covered) // 2}H", covered)) % 0xffff, 0)

    def test_the_advertisement_offers_a_default_route_and_a_network(self):
        message = arrival_cases.forged(self.CLIENT)["router advertisement"][40:]
        self.assertGreater(int.from_bytes(message[6:8], "big"), 0)
        self.assertIn(ipaddress.ip_address(arrival_cases.OFFERED).packed, message)

    def test_the_programs_sent_to_the_server_are_valid(self):
        for name in ("SEND", "DATAGRAM"):
            with self.subTest(name=name):
                compile(getattr(arrival_cases, name), name, "exec")

    def test_a_published_port_leads_to_the_container(self):
        rules = smoke.PUBLISHED.format(address="10.204.0.2", container=smoke.CONTAINER_ADDRESS)
        self.assertIn(f"ip daddr 10.204.0.2 tcp dport 9 dnat to {smoke.CONTAINER_ADDRESS}", rules)
        self.assertEqual(rules.count("{"), rules.count("}"))
        self.assertNotIn("{{", rules)

    def test_an_answered_probe_counts_and_one_never_sent_fails(self):
        sent = "PING 10.204.0.2\n400 packets transmitted, 0 received"
        self.assertEqual(arrival_cases.answered(smoke, sent), 0)
        self.assertEqual(arrival_cases.answered(smoke, f"64 bytes from 10.204.0.2: icmp_seq=9\n{sent}"), 1)
        with self.assertRaises(smoke.Failure):
            arrival_cases.answered(smoke, "connect: Network is unreachable")


class HostNetworkOriginals(unittest.TestCase):
    def test_clean_deletes_only_the_labs_own_originals(self):
        smoke_test = load("host_network_smoke", "host-network-smoke.py")
        own = {smoke_test.UUID: {"name": smoke_test.NAME}}
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory, "original.json")
            with mock.patch.object(smoke_test, "ORIGINAL", file), mock.patch.object(smoke_test, "run") as run:
                smoke_test.only_the_labs_originals()
                file.write_text(json.dumps({"connections": own}))
                smoke_test.only_the_labs_originals()
                for text, found in ((json.dumps({"connections": {**own, "1b2c": {"name": "Office"}}}), r"Office \(1b2c\)"),
                                    (json.dumps({"connections": {"1b2c": {"name": smoke_test.NAME}}}), "1b2c"),
                                    ("{", "cannot be read"), ("[]", "cannot be read")):
                    file.write_text(text)
                    with self.subTest(text=text), self.assertRaisesRegex(RuntimeError, found):
                        smoke_test.clean()
                    self.assertEqual(file.read_text(), text)
                run.assert_not_called()


class Controller(unittest.TestCase):
    """ipc_client.request against a socket that answers with `body`."""

    def ask(self, body, command="status", declared=None):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
            path = Path(directory, "control.sock")
            listener.bind(str(path))
            listener.listen(1)

            def serve():
                stream, _ = listener.accept()
                with stream, contextlib.suppress(OSError):
                    ipc_client.exact(stream, struct.unpack(">I", ipc_client.exact(stream, 4))[0])
                    stream.sendall(struct.pack(">I", declared or len(body)) + body)
            server = threading.Thread(target=serve)
            server.start()
            # The peer is this user, not root; the child cannot change its user either.
            with mock.patch.multiple(ipc_client, SOCKET=path), mock.patch.multiple(ipc_client.os, setgroups=mock.Mock(), setgid=mock.Mock(), setuid=mock.Mock()), \
                    mock.patch.object(ipc_client.struct, "unpack", side_effect=self.unpack):
                reply = ipc_client.request(0, {"type": command})
            server.join()
        return reply

    @staticmethod
    def unpack(form, data, real=struct.unpack):
        return (0, 0, 0) if form == "3i" else real(form, data)

    def answer(self, kind, data):
        return json.dumps({"protocolVersion": ipc_client.PROTOCOL_VERSION, "requestId": 19,
                           "result": {"Ok": {"type": kind, "data": data}}}).encode()

    def test_an_answer_is_read_up_to_the_controllers_own_limit(self):
        self.assertEqual(self.ask(self.answer("status", {"version": "1"})), {"response": {"Ok": {"version": "1"}}})
        self.assertIn("response", self.ask(self.answer("status", "a" * (ipc_client.MAX_REPLY - 200))))
        self.assertIn("response", self.ask(self.answer("logs", "a" * (ipc_client.MAX_LOGS - 200)), "logs"))

    def test_no_answer_says_why(self):
        for body, declared, why in ((b"", ipc_client.MAX_REPLY + 1, f"{ipc_client.MAX_REPLY + 1} bytes"), (b"{}", 3, "end of stream")):
            reply = self.ask(body, declared=declared)
            self.assertIn(why, reply["closed"])
            with self.assertRaisesRegex(RuntimeError, f"no response: .*{why}"):
                reply["response"]

    def test_the_limits_are_the_controllers(self):
        source = (Path(__file__).resolve().parents[2] / "crates/ipc/src/frame.rs").read_text()
        for name, size in (("MAX_REPLY_BYTES", ipc_client.MAX_REPLY), ("MAX_LOG_BYTES", ipc_client.MAX_LOGS)):
            self.assertIn(f"pub const {name}: usize = {size // 1024} * 1024;", source)


class IkeEndpoint(unittest.TestCase):
    LISTING = """mvpn: #1, {state}, IKEv2, 1a2b_i* 3c4d_r
  local  'psk@lab.test' @ {local}[39923] [10.201.0.136 2001:db8:201::308]
  remote 'vpn.lab.test' @ 2001:db8:98::2[4500]
"""
    LINKS = json.dumps([{"ifname": "ru0", "addr_info": [{"local": "2001:db8:5::2"}]},
                        {"ifname": "mvpi0123456789a", "addr_info": [{"local": "2001:db8:201::308"}]}])

    def check(self, listing):
        with tempfile.TemporaryDirectory() as root:
            socket_path = Path(root, "s1/charon.vici")
            socket_path.parent.mkdir()
            socket_path.touch()
            lab = mock.Mock(expect=smoke.expect, sh=lambda program, *_, check: listing if program == "swanctl" else self.LINKS)
            with mock.patch.object(router_cases, "CHARON_SOCKETS", Path(root)):
                router_cases.ike_leaves_by_the_uplink(lab)

    def test_only_an_established_sa_from_the_uplink_passes(self):
        self.check(self.LISTING.format(state="ESTABLISHED", local="2001:db8:5::2"))
        for state, local, why in (("ESTABLISHED", "2001:db8:201::308", "an address of .'mvpi"), ("ESTABLISHED", "2001:db8:5::9", "no link"),
                                  ("DELETING", "2001:db8:5::2", "charon's IKE_SAs")):
            with self.subTest(state=state, local=local), self.assertRaisesRegex(smoke.Failure, why):
                self.check(self.LISTING.format(state=state, local=local))
        with self.assertRaisesRegex(smoke.Failure, "none"):
            self.check("")


class RouterPath(unittest.TestCase):
    def wait(self, pages):
        """path_ready with these pages, each fetch taking 3 s."""
        clock = iter(range(0, 3000, 3))
        lab = mock.Mock(INTERNET="page", ROUTED_EXIT="exit=192.0.2.1", expect=smoke.expect, fetch=mock.Mock(side_effect=pages))
        with mock.patch.object(router_cases, "time", mock.Mock(monotonic=lambda: next(clock))):
            router_cases.path_ready(lab)
        return lab.fetch.call_count

    def test_it_waits_for_the_router_but_not_for_ever(self):
        self.assertEqual(self.wait(["exit=192.0.2.1"]), 1)
        self.assertEqual(self.wait(["ERR timed out", "exit=192.0.2.9", "exit=192.0.2.1"]), 3)
        with self.assertRaisesRegex(smoke.Failure, "within 60 s: the internet page is 'ERR timed out'"):
            self.wait(["ERR timed out"] * 100)


class Evidence(unittest.TestCase):
    def test_a_failure_leaves_the_state_of_every_side(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory, "server.log")
            log.write_text("the server said this")
            looked = []

            def look(command, namespace=None):
                looked.append((namespace, command))
                return "TcpExtArpFilter 3 0.0\nTcpExtOther  0 0.0"
            with mock.patch.multiple(lab_evidence, DIRECTORY=Path(directory, "logs"), look=look, time=mock.Mock(strftime=lambda _: "now")), \
                    mock.patch.object(lab_evidence.subprocess, "Popen", side_effect=OSError):
                text = lab_evidence.save("l2tp", [None, "rasrv"], ["a probe"], [log, Path(directory, "missing.log")]).read_text()
        self.assertIn((None, "a probe"), looked)
        for namespace in (None, "rasrv"):
            self.assertIn((namespace, "nft list ruleset"), looked)
        self.assertIn("the server said this", text)
        self.assertIn("ArpFilter", text)

    def test_evidence_that_cannot_be_saved_does_not_hide_the_failure(self):
        failure = smoke.Failure("the case failed")
        with mock.patch.multiple(smoke, leftovers=lambda: [], connect=mock.Mock(side_effect=failure), disconnect=mock.Mock()), \
                mock.patch.object(smoke.time, "sleep"), mock.patch.object(lab_evidence, "save", side_effect=LookupError("no evidence")), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as printed:
            with self.assertRaises(smoke.Failure) as raised, smoke.session("l2tp", []):
                pass
            smoke.disconnect.assert_called_once_with()
        self.assertIs(raised.exception, failure)
        self.assertIn("no evidence", printed.getvalue())

    def test_counters_at_zero_are_left_out(self):
        self.assertEqual(lab_evidence.interesting("#kernel\nTcpExtArpFilter  3  0.0\nTcpExtOther  0  0.0"), "#kernel\nTcpExtArpFilter  3  0.0")


class SignInPeer(unittest.TestCase):
    """openvpn-sign-in-peer.py with a management socket that this test answers."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory, self.commands = Path(directory.name), []
        (self.directory / "sign-in").mkdir()
        server = socket.create_server(str(self.directory / "sign-in/management.sock"), family=socket.AF_UNIX)
        self.addCleanup(server.close)
        self.sign_ins = sign_in_peer.SignIns(sign_in_peer.Management(self.directory / "sign-in/management.sock"))
        self.addCleanup(self.sign_ins.management.socket.close)
        self.server = server.accept()[0]
        self.addCleanup(self.server.close)
        control = sign_in_peer.listen(self.directory / "sign-in/control")
        self.addCleanup(control.close)
        self.assertEqual((self.directory / "sign-in/control").stat().st_mode & 0o777, 0o600)

        def attend():
            with contextlib.suppress(ConnectionError), contextlib.redirect_stdout(io.StringIO()):
                sign_in_peer.attend(self.sign_ins, control)

        thread = threading.Thread(target=attend)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown, socket.SHUT_RDWR)

    def takes(self, command, reply="SUCCESS: done"):
        """The peer sends this command, and gets a reply with an event before and after it."""
        self.server.settimeout(5)
        self.assertEqual(self.server.recv(4096).decode(), command + "\n")
        self.server.sendall(f">CLIENT:ENV,END\r\n{reply}\r\n>BYTECOUNT_CLI:4,1,1\r\n".encode())

    def order(self, *words):
        return sign_in_peer.ask(self.directory, words)

    def ordered(self, command, *words):
        """An order that makes the peer send this command."""
        result = []
        thread = threading.Thread(target=lambda: result.append(self.order(*words)))
        thread.start()
        self.takes(command)
        thread.join(5)
        return result[0]

    def test_a_client_is_held_and_let_in_or_refused(self):
        page = f'"WEB_AUTH::{sign_in_peer.URL}"'
        for word, command in (("approve", "client-auth-nt 4 1"), ("refuse", 'client-deny 4 1 "synthetic refusal"')):
            with self.subTest(word=word):
                self.assertEqual(self.order("expect", "90"), {"waiting": False, "arrivals": []})
                # In two pieces, as a stream may bring it.
                self.server.sendall(b">INFO:ready\r\n>CLIENT:CON")
                self.server.sendall(b"NECT,4,1\r\n>CLIENT:ENV,username=alice\r\n")
                self.takes(f"client-pending-auth 4 1 {page} 90")
                self.assertTrue(self.order("state")["waiting"])
                self.assertTrue(self.ordered(f"client-pending-auth 4 1 {page} 290", "hold", "290")["waiting"])
                self.assertFalse(self.ordered(command, word)["waiting"])
                self.assertEqual(self.order(word), {"error": "no client waits for a sign-in"})

    def test_a_client_that_left_waits_no_more(self):
        self.server.sendall(b">CLIENT:CONNECT,4,1\r\n")
        self.takes(f'client-pending-auth 4 1 "WEB_AUTH::{sign_in_peer.URL}" {sign_in_peer.SERVER_WAITS}')
        self.server.sendall(b">CLIENT:DISCONNECT,3\r\n")
        self.assertTrue(self.order("state")["waiting"])
        self.server.sendall(b">CLIENT:DISCONNECT,4\r\n")
        self.wait(lambda: not self.order("state")["waiting"])

    def test_a_refusal_of_the_servers_ends_nothing(self):
        self.server.sendall(b">CLIENT:CONNECT,4,1\r\n")
        self.takes(f'client-pending-auth 4 1 "WEB_AUTH::{sign_in_peer.URL}" {sign_in_peer.SERVER_WAITS}', "ERROR: unknown command")
        self.assertIn("waiting", self.order("state"))
        for words in (("expect", "soon"), ("expect",), ("dance",), ()):
            with self.subTest(words=words):
                self.assertIn("error", self.order(*words))

    def wait(self, true):
        for _ in range(50):
            if true():
                return
            time.sleep(0.1)
        self.fail("timed out")


if __name__ == "__main__":
    unittest.main()
