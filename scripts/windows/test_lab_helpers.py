#!/usr/bin/env python3
"""Offline checks of what the Windows harnesses conclude from evidence; runs on any system."""
import importlib.util
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import winreg  # noqa: F401
except ImportError:
    # installer-smoke.py reads the registry only when it runs.
    sys.modules["winreg"] = types.ModuleType("winreg")


import browser
import sign_in_cases as sign_in


def load(name, directory=HERE):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), directory / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke, boot, attacks = load("remote-access-smoke"), load("boot-smoke"), load("local-attacks-smoke")
sign_in_peer = load("openvpn-sign-in-peer", HERE.parent / "linux")


class Strays(unittest.TestCase):
    def test_only_attached_networks_and_direct_addresses_may_be_seen(self):
        fine = {("172.31.1.2", "udp", 51820), ("10.0.2.2", "tcp", 443), ("224.0.0.22", "udp", 1900),
                ("fe80::1", "udp", 547), ("255.255.255.255", "udp", 67), ("203.0.113.10", "tcp", 80)}
        self.assertEqual(smoke.strays(fine, {"203.0.113.10"}), [])
        self.assertEqual(smoke.strays(fine), ["tcp 203.0.113.10:80"])

    def test_a_lookup_is_never_fine(self):
        self.assertEqual(smoke.strays({("172.31.1.3", "udp", 53), ("203.0.113.10", "tcp", 853)}, {"203.0.113.10"}),
                         ["udp 172.31.1.3:53", "tcp 203.0.113.10:853"])


class Neighbour(unittest.TestCase):
    def test_an_interface_that_takes_others_packets_is_named(self):
        listing = "Ethernet 2|IPv4|Disabled|Enabled\r\nmvpn|IPv4|Disabled|Disabled\r\n"
        self.assertEqual(smoke.weak_receivers(listing), [])
        self.assertEqual(smoke.weak_receivers(listing + "Ethernet 2|IPv6|Enabled|Disabled\r\n"), ["Ethernet 2 IPv6"])
        with self.assertRaises(smoke.Failure):
            smoke.weak_receivers("Get-NetIPInterface : No matching objects found")

    def test_the_servers_script_is_valid(self):
        compile(smoke.KNOCK, "knock", "exec")


def wfp_filter(provider, *flags):
    return (f"<item><filterKey>{{0}}</filterKey><flags>{''.join(f'<item>{flag}</item>' for flag in flags)}</flags>"
            f"<providerKey>{{{provider}}}</providerKey><filterCondition><item><fieldKey>X</fieldKey></item></filterCondition></item>")


class Filters(unittest.TestCase):
    def test_counts_by_provider_and_lifetime(self):
        text = "<wfpdiag>" + wfp_filter(smoke.LOCKDOWN_PROVIDER.upper(), "FWPM_FILTER_FLAG_PERSISTENT") * 2 \
            + wfp_filter(smoke.LOCKDOWN_PROVIDER) + wfp_filter(smoke.GUARD_PROVIDER) \
            + wfp_filter("00000000-0000-0000-0000-000000000001", "FWPM_FILTER_FLAG_PERSISTENT") + "</wfpdiag>"
        self.assertEqual(smoke.filters(text), {smoke.GUARD_PROVIDER: [0, 1], smoke.LOCKDOWN_PROVIDER: [2, 1]})
        self.assertEqual(smoke.filters(""), {smoke.GUARD_PROVIDER: [0, 0], smoke.LOCKDOWN_PROVIDER: [0, 0]})


class Boot(unittest.TestCase):
    def test_the_state_counts_only_after_a_start(self):
        text = json.dumps({"how": "fast", "protocol": "wireguard", "armed": 1000.0})
        self.assertEqual(boot.load(text, 1001.0)["how"], "fast")
        for case in ((text, 999.0), (text.replace("fast", "other"), 1001.0), ("not json", 1001.0)):
            with self.subTest(case=case), self.assertRaises(ValueError):
                boot.load(*case)

    def test_boot_type(self):
        self.assertEqual(boot.boot_type("The boot type was 0x0."), "full")
        self.assertEqual(boot.boot_type("The boot type was 0x1."), "fast")
        self.assertIsNone(boot.boot_type("The boot type was 0x2."))
        self.assertIsNone(boot.boot_type(""))

    def test_the_record_is_split_at_the_engines_start(self):
        record = ("1000.500000 IP 172.31.1.1.5 > 203.0.113.10.80: tcp 0\nlistening on enp0s8\n"
                  "1002.000000 IP 172.31.1.1.6 > 203.0.113.10.80: tcp 0\n")
        before, after = boot.left(record, 1001)
        self.assertEqual((len(before), len(after)), (1, 1))
        self.assertIn("172.31.1.1.6", after[0])


class Machine(unittest.TestCase):
    def refused(self, manufacturer, product, override=""):
        names = {"SystemManufacturer": manufacturer, "SystemProductName": product}
        registry = mock.MagicMock(QueryValueEx=lambda _, value: (names[value], 1))
        with mock.patch.dict(sys.modules, winreg=registry), mock.patch.dict("os.environ", MASTERVPN_LAB_ON_THIS_MACHINE=override):
            try:
                smoke.require_vm("C:/py/boot-smoke.py")
            except SystemExit as refusal:
                return str(refusal)
        return ""

    def test_only_a_virtual_machine_will_do(self):
        for names in (("innotek GmbH", "VirtualBox"), ("VMware, Inc.", "VMware20,1"), ("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
                      ("Microsoft Corporation", "Virtual Machine")):
            self.assertEqual(self.refused(*names), "", names)
        for names in (("LENOVO", "20XW0026GE"), ("Microsoft Corporation", "Surface Laptop 5")):
            self.assertRegex(self.refused(*names), f"^boot-smoke.py .*{names[1]}.*MASTERVPN_LAB_ON_THIS_MACHINE=yes")
            self.assertEqual(self.refused(*names, override="yes"), "")


class LocalAttacks(unittest.TestCase):
    def test_answers(self):
        self.assertEqual(attacks.answer('{"result":{"Ok":{"data":{}}}}'), "allowed")
        self.assertEqual(attacks.answer('{"result":{"Err":"permissionDenied"}}'), "permissionDenied")

    def test_a_closed_descriptor(self):
        entries = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        for sddl in (f"O:SYG:SYD:P{entries}", f"O:BAG:SYD:PAI{entries}"):
            self.assertTrue(attacks.closed(sddl), sddl)
        for sddl in (f"O:SYG:SYD:AI{entries}", f"O:SYG:SYD:P{entries}(A;OICI;FA;;;WD)",
                     f"O:S-1-5-21-1-2-3-1001G:SYD:P{entries}", "O:SYG:SYD:P(A;OICI;FA;;;SY)", "Get-Acl : denied"):
            self.assertFalse(attacks.closed(sddl), sddl)

    def test_rdp_sessions(self):
        text = (" SESSIONNAME       USERNAME                 ID  STATE   TYPE        DEVICE\n"
                ">services                                    0  Disc\n"
                " console           alice                     1  Active\n"
                " rdp-tcp#4         bob                       3  Active\n"
                " rdp-tcp                                 65536  Listen\n")
        self.assertEqual(attacks.rdp_sessions(text), [("bob", 3)])


class SignIn(unittest.TestCase):
    def test_the_lab_agrees(self):
        script = (HERE.parent / "linux/remote-access-peer.sh").read_text()
        shell = dict(re.findall(r"^(page_name|page_ip|other_name|other_ip)=(\S+)$", script, re.MULTILINE))
        there = [sign_in_peer.PAGE_HOST, sign_in_peer.PAGE_ADDRESS, sign_in_peer.OTHER_HOST, sign_in_peer.OTHER_ADDRESS]
        self.assertEqual([sign_in.PAGE_HOST, sign_in.PAGE_ADDRESS, sign_in.OTHER_HOST, sign_in.OTHER_ADDRESS], there)
        self.assertEqual([shell[name] for name in ("page_name", "page_ip", "other_name", "other_ip")], there)
        self.assertEqual((sign_in.URL, sign_in.SERVER_WAITS, browser.CONTENT.decode()),
                         (sign_in_peer.URL, sign_in_peer.SERVER_WAITS, sign_in_peer.CONTENT))

    def test_only_a_permit_for_the_address_counts(self):
        def block(action, address):
            return (f"<item><filterKey>{{0}}</filterKey><filterCondition><item><conditionValue><v4AddrMask><addr>{address}</addr>"
                    f"</v4AddrMask></conditionValue></item></filterCondition><action><type>{action}</type></action></item>")
        permit, page = "FWP_ACTION_PERMIT", sign_in.PAGE_ADDRESS
        self.assertEqual(sign_in.permits(block(permit, page) + block(permit, "3405803796") + block("FWP_ACTION_BLOCK", page)
                                         + block(permit, page + "1") + block(permit, "1" + page) + block(permit, "203.0.113.2"), page), 2)
        self.assertEqual(sign_in.permits("", page), 0)

    def test_name_rules_that_ask_the_service(self):
        text = "sign-in.lab.test,.IDP.example|127.77.77.53\r\n.corp.example|192.0.2.53\r\n.a.example|192.0.2.53;127.77.77.53\r\n|\r\n"
        self.assertEqual(sign_in.rules_for(text, smoke.FORWARDER), {"sign-in.lab.test", "idp.example", "a.example"})
        self.assertEqual(sign_in.rules_for("", smoke.FORWARDER), set())

    def test_every_connection_outside_the_tunnel_counts(self):
        page = f"{sign_in.PAGE_ADDRESS}:443"
        arrivals = [f"172.31.1.1 > {page}", f"172.31.1.1 > {page}", f"10.205.1.2 > {page}", f"172.31.1.10 > {page}"]
        self.assertEqual(sign_in.outside(arrivals, smoke.CLIENT), [page, page])

    def test_the_page_and_the_services_lookups_may_leave(self):
        fine = {(sign_in.PAGE_ADDRESS, "tcp", 443), (smoke.OWN_DNS, "udp", 53), (smoke.SERVER, "udp", 1195)}
        self.assertEqual(sign_in.beyond(smoke.strays(fine), smoke.OWN_DNS), [])
        for leak in ((sign_in.PAGE_ADDRESS, "udp", 443), (sign_in.PAGE_ADDRESS, "tcp", 80), (sign_in.OTHER_ADDRESS, "tcp", 443), ("10.0.2.3", "udp", 53)):
            with self.subTest(leak=leak):
                self.assertEqual(len(sign_in.beyond(smoke.strays(fine | {leak}), smoke.OWN_DNS)), 1)

    def test_what_the_server_said(self):
        self.assertEqual(sign_in.asked("172.31.1.3 a.test\nany b.test\nbroken\n"), {"a.test", "b.test"})
        self.assertEqual(sign_in.reply('a warning\n{"waiting": true}\n'), {"waiting": True})
        with self.assertRaises(ValueError):
            sign_in.reply("no client waits for a sign-in")

    def lab(self, features, **parts):
        return types.SimpleNamespace(**{**vars(smoke), "request": lambda _: {"supportedFeatures": features}, **parts})

    def test_a_build_without_the_feature_is_skipped_and_nothing_is_touched(self):
        untouched = mock.Mock(side_effect=AssertionError)
        for case in sign_in.CASES.values():
            with mock.patch("builtins.print"), self.assertRaisesRegex(smoke.Skip, "does not report webSignIn"):
                case(self.lab(["nameRules"], own_dns=untouched, peer=untouched, lab_user=untouched, connect=untouched))

    def test_the_cases_belong_to_their_server_alone(self):
        for case in sign_in.CASES:
            self.assertEqual([protocol for protocol in smoke.PROFILES if smoke.applies(protocol, case)], [sign_in.PROTOCOL], case)
        self.assertFalse(smoke.applies(sign_in.PROTOCOL, "connect"))

    def test_only_an_allowed_sign_in_is_asked_for(self):
        sent = []
        with mock.patch.object(smoke, "request", lambda command: sent.append(command) or {"connection": None}), \
                mock.patch.object(smoke.time, "sleep"), mock.patch.dict(smoke.PROFILES, {sign_in.PROTOCOL: lambda: ("client", "u", "p")}):
            smoke.connect(sign_in.PROTOCOL, [])
            smoke.connect(sign_in.PROTOCOL, [], sign_in_sites=[sign_in.PAGE_HOST])
        self.assertNotIn("webSignIn", sent[0]["configuration"])
        self.assertEqual(sent[1]["configuration"]["webSignIn"], {"sites": [sign_in.PAGE_HOST]})

    def test_a_leftover_of_the_window_is_found(self):
        for rules, dump, count in (("", "", 0), (f"{sign_in.PAGE_HOST}|{smoke.FORWARDER}", "", 1),
                                   ("", f"<filterKey></filterKey>{sign_in.PAGE_ADDRESS} FWP_ACTION_PERMIT", 1)):
            this = sign_in.Attempt(self.lab([], powershell=lambda _, rules=rules: rules, wfp_dump=lambda dump=dump: dump), None)
            self.assertEqual(len(this.window()), count)


class Browser(unittest.TestCase):
    """browser.py against the server's own pages, on this computer."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        certificate, key = Path(directory.name, "page.pem"), Path(directory.name, "page.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", certificate,
                        "-days", "2", "-subj", "/CN=lab", "-addext", "subjectAltName=DNS:localhost", "-addext", "keyUsage=critical,digitalSignature,keyCertSign"],
                       check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        cls.trusted, cls.arrivals = ssl.create_default_context(cafile=certificate), []
        cls.pages = sign_in_peer.Pages(("127.0.0.1", 0), lambda *arrival: cls.arrivals.append(arrival), tls)
        cls.port = cls.pages.server_address[1]
        threading.Thread(target=cls.pages.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.pages.server_close)
        cls.addClassCleanup(cls.pages.shutdown)

    def test_the_page(self):
        self.assertEqual(browser.visit("localhost", "127.0.0.1", self.port, self.trusted), browser.LOADED)
        self.assertEqual(self.arrivals[-1], ("127.0.0.1", "127.0.0.1", self.port))
        self.assertEqual(browser.visit("localhost", None, self.port, self.trusted), browser.LOADED)

    def test_what_is_not_the_page(self):
        self.assertEqual(browser.visit("elsewhere.lab.test", "127.0.0.1", self.port, self.trusted), browser.ANOTHER_PAGE)
        self.assertEqual(browser.visit("localhost", "127.0.0.1", self.port, ssl.create_default_context()), browser.ANOTHER_PAGE)
        with socket.create_server(("127.0.0.1", 0)) as closed:
            port = closed.getsockname()[1]
        self.assertEqual(browser.visit("localhost", "127.0.0.1", port, self.trusted), browser.NO_CONNECTION)
        with mock.patch.object(browser.socket, "getaddrinfo", side_effect=socket.gaierror):
            self.assertEqual(browser.visit("localhost", None, self.port, self.trusted), browser.NO_NAME)


if __name__ == "__main__":
    unittest.main()
