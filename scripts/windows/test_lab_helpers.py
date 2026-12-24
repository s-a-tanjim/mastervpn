#!/usr/bin/env python3
"""Offline checks of what the Windows harnesses conclude from evidence; runs on any system."""
import importlib.util
import json
from pathlib import Path
import sys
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


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke, boot, attacks = load("remote-access-smoke"), load("boot-smoke"), load("local-attacks-smoke")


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


if __name__ == "__main__":
    unittest.main()
