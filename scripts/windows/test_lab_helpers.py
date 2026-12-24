#!/usr/bin/env python3
"""Offline checks of what the Windows harnesses conclude from evidence; runs on any system."""
import base64
import contextlib
import importlib.util
import io
import json
import os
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


import anyconnect_cases as anyconnect
import browser
import reach
import sign_in_cases as sign_in
import wfp


def load(name, directory=HERE):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), directory / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


smoke, boot, attacks = load("remote-access-smoke"), load("boot-smoke"), load("local-attacks-smoke")
installer = attacks.installer
sign_in_peer = load("openvpn-sign-in-peer", HERE.parent / "linux")
sso_peer = load("anyconnect-sso-peer", HERE.parent / "linux")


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


# A filter as Windows 11 lists it, recorded in the lab with `show filters`.
RECORDED = """
<item>
	<filterKey>{aa3a620d-2b59-4547-ad4f-c72c0626e914}</filterKey>
	<displayData>
		<name>MasterVPN block the tunnel's address on other interfaces</name>
		<description/>
	</displayData>
	<flags/>
	<providerKey>{d12e9fa5-9bd8-42c8-b567-4ee9fbb11994}</providerKey>
	<providerData/>
	<layerKey>FWPM_LAYER_INBOUND_IPPACKET_V4</layerKey>
	<subLayerKey>{a987ce89-b0f7-49af-bcde-f706308642cd}</subLayerKey>
	<weight>
		<type>FWP_UINT8</type>
		<uint8>14</uint8>
	</weight>
	<filterCondition numItems="1">
		<item>
			<fieldKey>FWPM_CONDITION_IP_LOCAL_ADDRESS</fieldKey>
			<matchType>FWP_MATCH_EQUAL</matchType>
			<conditionValue>
				<type>FWP_V4_ADDR_MASK</type>
				<v4AddrMask>
					<addr>10.204.0.2</addr>
					<mask>255.255.255.255</mask>
				</v4AddrMask>
			</conditionValue>
		</item>
	</filterCondition>
	<action>
		<type>FWP_ACTION_BLOCK</type>
		<filterType/>
	</action>
	<rawContext>0</rawContext>
	<reserved/>
	<filterId>736532</filterId>
	<effectiveWeight>
		<type>FWP_UINT64</type>
		<uint64>16285016253645586432</uint64>
	</effectiveWeight>
</item>
"""


def wfp_filter(name="MasterVPN test", provider=wfp.GUARD, layer="FWPM_LAYER_ALE_AUTH_CONNECT_V4", action="FWP_ACTION_BLOCK",
               flags=(), number=7, matches=""):
    return (f"<item><filterKey>{{0}}</filterKey><displayData><name>{name}</name><description/></displayData>"
            f"<flags>{''.join(f'<item>{flag}</item>' for flag in flags)}</flags><providerKey>{{{provider}}}</providerKey>"
            f"<layerKey>{layer}</layerKey><filterCondition numItems=\"1\"><item><fieldKey>X</fieldKey><conditionValue>{matches}"
            f"</conditionValue></item></filterCondition><action><type>{action}</type></action><filterId>{number}</filterId></item>")


def wfp_state(*filters):
    """What `netsh wfp show state` writes. What is around the filters is written by hand after
    Microsoft's documentation, not recorded: providers, sublayers, and the filters inside their layers."""
    return ('\ufeff<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<wfpstate><timeStamp>2026-12-24T03:00:00.000Z</timeStamp>'
            f"<providers numItems=\"2\">{''.join(f'<item><providerKey>{{{key}}}</providerKey></item>' for key in (wfp.GUARD, wfp.LOCKDOWN))}</providers>"
            f"<subLayers numItems=\"1\"><item><subLayerKey>{{1}}</subLayerKey><providerKey>{{{wfp.GUARD}}}</providerKey></item></subLayers>"
            "<layers numItems=\"1\"><item><layer><layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey></layer><callouts numItems=\"0\"/>"
            f"<filters>{''.join(filters)}</filters></item></layers></wfpstate>")


class Filters(unittest.TestCase):
    STRANGER = wfp_filter("Boot Time Filter", "00000000-0000-0000-0000-000000000001", flags=["FWPM_FILTER_FLAG_PERSISTENT"])

    def test_a_recorded_filter(self):
        one, = wfp.parse(wfp_state(RECORDED))
        self.assertEqual(one[:6], ("MasterVPN block the tunnel's address on other interfaces", wfp.GUARD, "FWPM_LAYER_INBOUND_IPPACKET_V4",
                                   "FWP_ACTION_BLOCK", False, 736532))
        self.assertIn("10.204.0.2", one.conditions)

    def test_counts_by_provider_and_lifetime(self):
        persistent = ["FWPM_FILTER_FLAG_PERSISTENT", "FWPM_FILTER_FLAG_INDEXED"]
        text = wfp_state(*[wfp_filter(provider=wfp.LOCKDOWN.upper(), flags=persistent)] * 2, wfp_filter(provider=wfp.LOCKDOWN), RECORDED, self.STRANGER)
        self.assertEqual(wfp.counts(wfp.parse(text)), {wfp.GUARD: [0, 1], wfp.LOCKDOWN: [2, 1]})
        # The provider alone, which stays when its filters are gone, is none.
        self.assertEqual(wfp.counts(wfp.parse(wfp_state(self.STRANGER))), {wfp.GUARD: [0, 0], wfp.LOCKDOWN: [0, 0]})

    def test_what_is_not_understood_is_no_absence(self):
        for text, said in (("", "not XML"), ("<wfpstate><layers>", "not XML"), (wfp_state(), "listed no filters"),
                           (wfp_state(wfp_filter(number="")), "not understood"), (wfp_state(wfp_filter(layer="")), "not understood")):
            with self.subTest(said=said), self.assertRaisesRegex(ValueError, said):
                wfp.parse(text)
        self.assertEqual(len(wfp.parse(wfp_state(self.STRANGER.replace("Boot", "\x01Boot")))), 1)

    def test_only_a_permit_for_the_address_counts(self):
        permit, page = "FWP_ACTION_PERMIT", sign_in.PAGE_ADDRESS
        filters = [wfp_filter(action=action, matches=address) for action, address in (
            (permit, page), (permit, "3405803796"), ("FWP_ACTION_BLOCK", page), (permit, page + "1"), (permit, "1" + page), (permit, "203.0.113.2"))]
        self.assertEqual(wfp.permits(wfp.parse(wfp_state(*filters)), page), 2)

    def test_the_list_is_the_whole_one(self):
        asked = []

        def netsh(*command, **_):
            asked.append(command)
            Path(command[-1].removeprefix("file=")).write_bytes(wfp_state(RECORDED).encode(encoding))
            return 0, ""
        for encoding in ("utf-8", "utf-16"):
            with tempfile.TemporaryDirectory() as directory, mock.patch.object(smoke, "run_status", netsh):
                self.assertEqual(len(smoke.filters(Path(directory, "wfp.xml"))), 1)
        self.assertEqual({command[:4] for command in asked}, {("netsh", "wfp", "show", "state")})

    def test_the_block_of_windows_own_lookups(self):
        both = [wfp_filter(smoke.DNS_CLIENT_BLOCK, layer=f"FWPM_LAYER_ALE_AUTH_CONNECT_{family}") for family in ("V6", "V4")]
        with mock.patch.object(smoke, "filters", lambda: wfp.parse(wfp_state(*both, RECORDED))):
            smoke.dns_client_blocked()
            both.pop()
            with self.assertRaisesRegex(smoke.Failure, "found .*V6"):
                smoke.dns_client_blocked()
        self.assertIn(f'"{smoke.DNS_CLIENT_BLOCK}"', (HERE.parents[1] / "crates/service/src/windows/wfp.rs").read_text())


class WayOut(unittest.TestCase):
    """What a failed case ends with, so that the VM stays reachable."""

    def ends(self, **broken):
        ran = []

        def step(name):
            def run(*_):
                ran.append(name)
                if name in broken:
                    raise broken[name]
            return run
        steps = {name: step(name) for name in ("release", "halt", "restore_networking", "unblock")}
        with mock.patch.multiple(smoke, run=step("start"), **steps), contextlib.redirect_stdout(io.StringIO()):
            return ran, smoke.open_network()

    def test_the_service_opens_the_network(self):
        self.assertEqual(self.ends(), (["release"], []))

    def test_without_the_service_every_step_runs(self):
        ran, problems = self.ends(release=OSError("no pipe"), halt=smoke.Failure("did not stop"), restore_networking=smoke.Failure("exit 1"))
        self.assertEqual(ran, ["release", "halt", "restore_networking", "unblock", "start"])
        self.assertEqual(problems, ["did not stop", "exit 1"])

    def test_only_our_own_filters_are_deleted(self):
        listed = wfp.parse(wfp_state(wfp_filter(number=7), Filters.STRANGER, wfp_filter(provider=wfp.LOCKDOWN, number=9)))
        with mock.patch.object(smoke, "filters", lambda: listed), mock.patch.object(wfp, "delete", return_value=[]) as delete, mock.patch("builtins.print"):
            smoke.unblock()
            delete.assert_called_once_with([7, 9])
            delete.return_value = [0x80320001]
            with self.assertRaisesRegex(smoke.Failure, "filters that stay"):
                smoke.unblock()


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

    def test_the_labs_route_must_win(self):
        # Written by hand: the harness's own format, with metrics of the lab's VM.
        lab, other = ("Ethernet 2", "172.31.1.3"), ("Ethernet", "10.0.2.2")
        found = boot.default_routes("Ethernet|10.0.2.2|0|25\r\nEthernet 2|172.31.1.3|1|5\r\n\r\nGet-NetRoute : nothing\r\n")
        self.assertEqual(found, {other: (0, 25), lab: (1, 5)})
        self.assertTrue(boot.wins(found, lab))
        self.assertFalse(boot.wins(found, other))
        self.assertFalse(boot.wins({**found, lab: (256, 5)}, lab))
        self.assertFalse(boot.wins({**found, lab: (20, 5)}, lab))
        self.assertFalse(boot.wins({other: (0, 25)}, lab))
        self.assertEqual(boot.default_routes("Ethernet 2|172.31.1.3|1|"), {lab: (1, 0)})

    def test_the_route_is_put_back_as_it_was(self):
        lab = (smoke.LAB_CARD, smoke.LAB_GATEWAY)
        stores = {"ActiveStore": {lab: (0, 5)}, "PersistentStore": {}}
        before = json.dumps({store: str(value) for store, value in stores.items()})

        def route(*command):
            for held in stores.values():
                if command[1] == "delete":
                    held.pop(lab, None)
                elif command[1] == "-p":
                    held[lab] = (1, 5)
            return 0, ""

        def powershell(script):
            if made := re.search(r"-RouteMetric (\d+) -PolicyStore (\w+)", script):
                stores[made[2]][lab] = (int(made[1]), 5)
            return "7"
        with tempfile.TemporaryDirectory() as directory, mock.patch.multiple(boot, ROUTE=Path(directory, "route.json"), powershell=powershell,
                                                                             routes=lambda store: dict(stores[store])), \
                mock.patch.object(boot.smoke, "run_status", route):
            boot.keep_route()
            self.assertEqual([held[lab] for held in stores.values()], [(1, 5)] * 2)
            boot.keep_route()
            boot.put_route_back()
            self.assertEqual(json.dumps({store: str(value) for store, value in stores.items()}), before)
            self.assertFalse(boot.ROUTE.exists())

    def test_a_recovered_session_is_what_the_product_says(self):
        found = {"phase": "failed", "protection": "degraded", "failure": "cleanupIncomplete", "cleanupRequired": True, "retryCount": 0}
        smoke.recovered(found)
        for wrong in ({"protection": "blocking"}, {"failure": None}, {"cleanupRequired": False}, {"phase": "disconnected"}):
            with self.subTest(wrong=wrong), self.assertRaises(smoke.Failure):
                smoke.recovered({**found, **wrong})
        product = (HERE.parents[1] / "crates/core/src/connection/mod.rs").read_text().split("pub fn recover(", 1)[1].split("\n    }\n", 1)[0]
        for part in ("ConnectionPhase::Failed", "ProtectionState::Degraded", "cleanup_required: true", "FailureCode::CleanupIncomplete"):
            self.assertIn(part, product)


class Installer(unittest.TestCase):
    def test_what_a_package_offers(self):
        def status(offered, **reasons):
            return {"supportedProtocols": sorted(offered), "unavailableProtocols": [{"protocol": name, "reason": reason} for name, reason in reasons.items()]}
        everything = installer.OFFERED | installer.HELPED
        self.assertIsNone(installer.offer_fault(status(installer.OFFERED), False))
        self.assertIsNone(installer.offer_fault(status(everything), True))
        self.assertRegex(installer.offer_fault(status(installer.OFFERED - {"OpenVPN"}, OpenVPN="engineNotLoaded"), False),
                         r"lacks OpenVPN \(engineNotLoaded\), and offers besides nothing")
        self.assertRegex(installer.offer_fault(status(installer.OFFERED), True), r"with the .* lacks AnyConnect \(no reason given\), Fortinet")
        self.assertRegex(installer.offer_fault(status(everything), False), "without the .* lacks nothing, and offers besides AnyConnect, Fortinet")

    def test_the_service_agrees(self):
        service = (HERE.parents[1] / "crates/service/src/windows/service.rs").read_text()
        offered = set(re.findall(r"Protocol::(\w+)", re.search(r"available: vec!\[(.*?)\]", service, re.DOTALL)[1]))
        self.assertEqual(offered | {"WireGuard", "OpenVPN"}, installer.OFFERED)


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

    def test_without_qwinsta_the_case_is_skipped(self):
        with mock.patch.object(attacks.shutil, "which", return_value=None), self.assertRaisesRegex(attacks.Skip, "no qwinsta"):
            attacks.case_pipe_rdp()

    @contextlib.contextmanager
    def lab(self, **changed):
        """The data directory in a directory of this test's, and a service that only notes what is asked of it."""
        off = {"connection": {"phase": "disconnected"}, "lockdown": {"enabled": False}}
        with tempfile.TemporaryDirectory() as directory:
            data = Path(directory, "MasterVPN")
            data.mkdir()
            (data / "lockdown.json").write_text("ours")
            asked = []
            stand_ins = {"DATA": data, "SAVED": Path(directory, "saved"), "TARGET": Path(directory, "target"),
                         "stop_service": lambda: asked.append("stop"), "unblock": lambda: asked.append("unblock"),
                         "start_service": lambda: asked.append("start") or off, "descriptor": lambda path: "O:SY",
                         "is_link": os.path.islink, **changed}
            with mock.patch.multiple(attacks, **stand_ins), mock.patch.object(attacks.smoke, "request", return_value=off), \
                    mock.patch.object(attacks.installer, "service", return_value={"running": True}), \
                    mock.patch.object(attacks.tokens, "past_access_lists", contextlib.nullcontext), \
                    mock.patch.object(attacks.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
                yield data, asked

    def test_after_a_failed_case_the_directory_is_back_and_the_network_open(self):
        with self.lab() as (data, asked):
            with self.assertRaisesRegex(attacks.Failure, "the case"), attacks.without_data():
                self.assertFalse(data.exists())
                data.mkdir()
                attacks.fill(data)
                aside = data.with_name("MasterVPN.untrusted-1")
                aside.mkdir()
                (aside / "MasterVPN").write_text("planted")
                raise attacks.Failure("the case")
            self.assertEqual([path.name for path in data.parent.iterdir()], ["MasterVPN"])
            self.assertEqual((data / "lockdown.json").read_text(), "ours")
            self.assertEqual(asked, ["stop", "stop", "unblock", "start"])

    def test_the_network_opens_even_if_the_directory_cannot_be_put_back(self):
        def refuse(*_):
            raise PermissionError("held")
        with self.lab(rename=refuse) as (_, asked):
            with self.assertRaisesRegex(attacks.Failure, "cleaning up: held"), attacks.without_data():
                pass
            self.assertEqual(asked[-2:], ["unblock", "start"])

    def test_a_refusal_must_be_for_want_of_access(self):
        def missing():
            raise FileNotFoundError("gone")

        def denied():
            raise PermissionError("denied")
        with mock.patch.object(attacks.tokens, "acting_as", contextlib.nullcontext), contextlib.redirect_stdout(io.StringIO()):
            attacks.refused_to(None, "delete it", denied)
            for action, said in ((missing, "another reason"), (lambda: None, "could delete it")):
                with self.assertRaisesRegex(attacks.Failure, said):
                    attacks.refused_to(None, "delete it", action)


class SignIn(unittest.TestCase):
    def test_the_lab_agrees(self):
        script = (HERE.parent / "linux/remote-access-peer.sh").read_text()
        shell = dict(re.findall(r"^(page_name|page_ip|other_name|other_ip)=(\S+)$", script, re.MULTILINE))
        there = [sign_in_peer.PAGE_HOST, sign_in_peer.PAGE_ADDRESS, sign_in_peer.OTHER_HOST, sign_in_peer.OTHER_ADDRESS]
        self.assertEqual([sign_in.PAGE_HOST, sign_in.PAGE_ADDRESS, sign_in.OTHER_HOST, sign_in.OTHER_ADDRESS], there)
        self.assertEqual([shell[name] for name in ("page_name", "page_ip", "other_name", "other_ip")], there)
        self.assertEqual((sign_in.URL, sign_in.SERVER_WAITS, browser.CONTENT.decode()),
                         (sign_in_peer.URL, sign_in_peer.SERVER_WAITS, sign_in_peer.CONTENT))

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
        passes = wfp.parse(wfp_state(wfp_filter(action="FWP_ACTION_PERMIT", matches=sign_in.PAGE_ADDRESS)))
        for rules, filters, count in (("", [], 0), (f"{sign_in.PAGE_HOST}|{smoke.FORWARDER}", [], 1), ("", passes, 1)):
            this = sign_in.Attempt(self.lab([], powershell=lambda _, rules=rules: rules, filters=lambda filters=filters: filters), None)
            self.assertEqual(len(this.window()), count)


# Written by hand after Microsoft's documentation and other filters' listings, not recorded on a computer.
SC_RUNNING = """
SERVICE_NAME: MasterVPNOpenConnect
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)
        PID                : 4242
        FLAGS              :
"""
SC_MISSING = "[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n"
SC_PRIVILEGES = """[SC] QueryServiceConfig2 SUCCESS

SERVICE_NAME: MasterVPNOpenConnect
        PRIVILEGES       : SeChangeNotifyPrivilege
                         : SeImpersonatePrivilege
"""
MITIGATIONS = """DynamicCode.BlockDynamicCode=ON
DynamicCode.AllowThreadsToOptOut=OFF
ImageLoad.BlockRemoteImageLoads=ON
ImageLoad.BlockLowLabelImageLoads=ON
ImageLoad.PreferSystem32=ON
ExtensionPoint.DisableExtensionPoints=ON
ChildProcess.DisallowChildProcessCreation=OFF
"""


class AnyConnect(unittest.TestCase):
    def test_the_lab_agrees(self):
        script = (HERE.parent / "linux/remote-access-peer.sh").read_text()
        numbers = dict(re.findall(r"^  ocserv_config (\S+) (\d+) ", script, re.MULTILINE))
        for name, port in (("main", anyconnect.MAIN), ("certificate", anyconnect.CERTIFICATE), ("split", anyconnect.SPLIT),
                           ("hostile", anyconnect.HOSTILE), ("other-name", anyconnect.OTHER_NAME), ("groups", anyconnect.GROUPS)):
            self.assertEqual(4440 + int(numbers[name]), port, name)
        self.assertEqual((anyconnect.SSO, anyconnect.REFUSING, anyconnect.PASSWORDS),
                         (sso_peer.PORT, sso_peer.REFUSING_PORT, sso_peer.PASSWORD_PORT))
        self.assertEqual((anyconnect.PASSWORDS_INSIDE, anyconnect.LOGIN, anyconnect.LOGIN_ADDRESS),
                         (sso_peer.PASSWORD_TUNNEL[1], sso_peer.PAGE_HOST, sso_peer.PAGE_ADDRESS))
        self.assertEqual((smoke.USER, smoke.PASSWORD), (sso_peer.USER, sso_peer.PASSWORD))
        self.assertIn(f":{browser.CALLBACK_PORT}/", sso_peer.CALLBACK)
        self.assertIn(smoke.SERVER, anyconnect.ECHO)
        compile(anyconnect.ECHO, "echo", "exec")

    def test_the_product_agrees(self):
        crates = HERE.parents[1] / "crates/service/src"
        plan, engine, guard = (crates / name for name in ("remote_access_windows/openconnect.rs", "windows/openconnect.rs", "windows/wfp.rs"))
        for file, texts in ((plan, (anyconnect.HELPER_SID, "has other privileges")), (engine, (f'"{anyconnect.ADAPTER}"', "The OpenConnect helper ended: ")),
                            (guard, (anyconnect.BLOCK, anyconnect.PERMIT))):
            for text in texts:
                self.assertIn(text, file.read_text())

    def test_a_profile(self):
        with mock.patch.object(smoke, "pem", lambda name: name):
            document = json.loads(anyconnect.anyconnect(smoke, anyconnect.REFUSING, mtu=1300, path="mute", caCertificates=None))
            self.assertEqual((document["protocol"], document["server"], document["mtu"]), ("AnyConnect", smoke.NAME, 1300))
            self.assertEqual(document["openconnect"], {"port": 4450, "signIn": "password", "path": "mute"})
            document = json.loads(smoke.PROFILES["anyconnect-cert"]()[0])
            self.assertEqual(document["openconnect"], {"port": 4442, "signIn": "certificate", "caCertificates": ["ca.pem"],
                                                       "clientCertificate": "client.pem", "clientKey": "client.key"})

    def test_which_cases_a_protocol_gets(self):
        for case in (*anyconnect.CASES, "connect", "full", "neighbour", "service-crash", "wrong-secret", "permit"):
            self.assertTrue(smoke.applies("anyconnect", case), case)
        self.assertEqual([case for case in smoke.CASES if smoke.applies("anyconnect-cert", case)], ["connect", "full"])
        for case in anyconnect.CASES:
            self.assertEqual([protocol for protocol in smoke.PROFILES if smoke.applies(protocol, case)], ["anyconnect"], case)

    def test_a_service_without_the_protocol_is_skipped(self):
        offered = {"supportedProtocols": ["WireGuard"], "unavailableProtocols": [{"protocol": "AnyConnect", "reason": {"kind": "notInBuild"}}]}
        with mock.patch.object(smoke, "request", lambda _: offered):
            with self.assertRaisesRegex(smoke.Skip, "does not offer AnyConnect.*notInBuild"):
                smoke.needs("anyconnect")
            smoke.needs("wireguard")
        self.assertIn("no reason given", anyconnect.lacks({"supportedProtocols": []}))
        self.assertIsNone(anyconnect.lacks({"supportedProtocols": ["AnyConnect"]}))

    def test_what_sc_says(self):
        self.assertEqual(anyconnect.service_state(SC_RUNNING), ("RUNNING", 4242))
        self.assertEqual(anyconnect.service_state(SC_RUNNING.replace("4  RUNNING", "1  STOPPED").replace("4242", "0")), ("STOPPED", 0))
        self.assertEqual(anyconnect.service_state(SC_MISSING), ("MISSING", 0))
        with self.assertRaises(ValueError):
            anyconnect.service_state("TIMEOUT after 30s: sc queryex")
        self.assertEqual(anyconnect.privileges(SC_PRIVILEGES), [anyconnect.PRIVILEGE, anyconnect.UNWANTED])
        for text, left in ((SC_RUNNING, 1), (SC_MISSING, 0)):
            self.assertEqual(len(anyconnect.leftovers(types.SimpleNamespace(run=lambda *_, text=text: text))), left)

    def test_mitigations(self):
        self.assertEqual(anyconnect.mitigation_faults(MITIGATIONS), [])
        self.assertEqual(anyconnect.mitigation_faults(MITIGATIONS.replace("PreferSystem32=ON", "PreferSystem32=NOTSET")),
                         ["ImageLoad.PreferSystem32 is NOTSET, expected ON"])
        self.assertEqual(anyconnect.mitigation_faults(MITIGATIONS.replace("ProcessCreation=OFF", "ProcessCreation=ON")),
                         ["ChildProcess.DisallowChildProcessCreation is ON, expected not ON"])
        self.assertIn("not listed (of DynamicCode: ['AllowThreadsToOptOut'])",
                      anyconnect.mitigation_faults(MITIGATIONS.split("\n", 1)[1])[0])
        self.assertEqual(len(anyconnect.mitigation_faults("Get-ProcessMitigation : not recognized")), len(anyconnect.MITIGATIONS))

    def test_filters_by_name(self):
        name = anyconnect.BLOCK
        for written in (name, name.replace("'", "&apos;")):
            blocks = [wfp_filter(written, layer=layer) for layer in sorted(anyconnect.LAYERS)]
            found = wfp.parse(wfp_state(*blocks, wfp_filter(anyconnect.PERMIT, action="FWP_ACTION_PERMIT")))
            self.assertEqual({one.layer for one in wfp.named(found, name)}, anyconnect.LAYERS)
            self.assertEqual([one.action for one in wfp.named(found, anyconnect.PERMIT)], ["FWP_ACTION_PERMIT"])

    def test_what_went_to_the_server(self):
        seen = {(smoke.SERVER, "tcp", 4440), (smoke.SERVER, "tcp", 22), (smoke.SERVER, "udp", 443), ("198.51.100.1", "tcp", 80)}
        self.assertEqual(anyconnect.to_the_server(seen, smoke.SERVER), {("tcp", 4440), ("udp", 443)})

    def test_the_servers_count(self):
        given = [{"path": "cookie", "fields": {"password": "secret"}}]
        lab = types.SimpleNamespace(server=lambda _: "\n".join(map(json.dumps, given)), expect=smoke.expect)
        with mock.patch("builtins.print"):
            anyconnect.expect_one(lab, "cookie", password="secret")
            for wrong in ({"password": "other"}, {"user": "alice"}):
                with self.assertRaises(smoke.Failure):
                    anyconnect.expect_one(lab, "cookie", **wrong)
            given *= 2
            anyconnect.expect_one(lab, "dropped", 2)
            with self.assertRaisesRegex(smoke.Failure, "saw 2 sign-ins, expected 1"):
                anyconnect.expect_one(lab, "cookie")
            given.clear()
            with self.assertRaisesRegex(smoke.Failure, "saw 0"):
                anyconnect.expect_one(lab, "cookie")

    def test_the_log_since(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(anyconnect, "LOG", Path(directory, "service.log")):
            self.assertEqual(anyconnect.log_size(), 0)
            anyconnect.LOG.write_text("before\n")
            size = anyconnect.log_size()
            anyconnect.LOG.write_text("before\nafter\n")
            self.assertEqual(anyconnect.log_since(size), "after\n")
            anyconnect.LOG.write_text("new\n")
            self.assertEqual(anyconnect.log_since(size), "new\n")

    def test_an_altered_install_is_restored_when_the_case_fails(self):
        ran, given = [], [anyconnect.PRIVILEGE]

        def run(*command, **_):
            ran.append(command)
            if command[1] == "privs":
                given[:] = command[3].split("/")
            return 0, " ".join(given)
        lab = types.SimpleNamespace(run_status=run, run=lambda *command: run(*command)[1], expect=smoke.expect,
                                    refused_with=mock.Mock(side_effect=smoke.Failure("connected")))
        with self.assertRaisesRegex(smoke.Failure, "connected"):
            anyconnect.case_altered_install(lab, "anyconnect")
        self.assertIn(("sc", "privs", anyconnect.HELPER, f"{anyconnect.PRIVILEGE}/{anyconnect.UNWANTED}"), ran)
        self.assertEqual(given, [anyconnect.PRIVILEGE])


class Reach(unittest.TestCase):
    def test_what_is_reached(self):
        echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with echo, socket.create_server(("127.0.0.1", 0)) as listener:
            echo.bind(("127.0.0.1", 0))
            threading.Thread(target=lambda: echo.sendto(*echo.recvfrom(512)), daemon=True).start()
            with socket.create_server(("127.0.0.1", 0)) as closed:
                nobody = closed.getsockname()[1]
            targets = [f"tcp:127.0.0.1:{listener.getsockname()[1]}", f"tcp:127.0.0.1:{nobody}", f"udp:127.0.0.1:{echo.getsockname()[1]}",
                       f"udp:127.0.0.1:{nobody}"]
            self.assertEqual(reach.outcome(reach.main(targets), targets), dict(zip(targets, (True, False, True, False))))

    def test_a_program_that_did_not_run_proves_nothing(self):
        # Python's own error, a wrong use, a missing DLL, stopped after the time.
        for status in (0, 1, 2, 0xC0000142, None):
            self.assertIsNone(reach.outcome(status, ["tcp:127.0.0.1:1"]))
        self.assertEqual(reach.main([]), 2)
        self.assertEqual(reach.target("tcp:[::1]:29786"), ("tcp", "::1", 29786))


class Harness(unittest.TestCase):
    def test_what_ssh_remarks_is_no_answer(self):
        script = "import sys; print('1766600000'); print('Warning: Permanently added', file=sys.stderr); sys.exit(int(sys.argv[1]))"
        with mock.patch.object(smoke, "SSH", [sys.executable, "-c", script]):
            self.assertEqual(smoke.server("0").strip(), "1766600000")
            with self.assertRaisesRegex(RuntimeError, "Permanently added"):
                smoke.server("3")

    def test_the_files_beside_it(self):
        listed = subprocess.run([sys.executable, HERE / "remote-access-smoke.py", "--files"], capture_output=True, text=True, check=True).stdout.split()
        names = {Path(path).name for path in listed}
        for path in map(Path, listed):
            needed = {f"{module}.py" for module in re.findall(r"^\s*(?:import|from) (\w+)", path.read_text(), re.MULTILINE)}
            self.assertLessEqual({name for name in needed if any((HERE.parent / place / name).exists() for place in ("windows", "linux"))}, names, path)
        with tempfile.TemporaryDirectory() as directory:
            for path in map(Path, listed):
                if path.name != "reach.py":
                    Path(directory, path.name).write_bytes(path.read_bytes())
            command = [sys.executable, Path(directory, "remote-access-smoke.py"), "--list"]
            done = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(done.returncode, 1)
            self.assertRegex(done.stderr, "lacks reach.py: copy every file")
            Path(directory, "reach.py").write_bytes((HERE / "reach.py").read_bytes())
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)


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


class BrowserSignIn(unittest.TestCase):
    """browser.py --sign-in against the lab's own page, and a listener in the place of the VPN client's."""

    def test_the_page_sends_the_browser_on(self):
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ec
        except ImportError:
            self.skipTest("python3-cryptography is not installed")
        asked = []

        class Listener(sso_peer.http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                asked.append((self.path, self.headers["Host"]))
                self.send_response(302)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *_):
                pass

        with tempfile.TemporaryDirectory() as folder:
            certificate, key = Path(folder, "login.pem"), Path(folder, "login.key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", certificate,
                            "-days", "2", "-subj", "/CN=lab", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
            public = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            Path(folder, "0123456789abcdef.key").write_text(base64.b64encode(public).decode())
            with mock.patch.object(sso_peer.Page, "shared", Path(folder)):
                pages = sso_peer.PageServer(("127.0.0.1", 0), sso_peer.Page)
                pages.socket = sso_peer.context(Path(folder), "login").wrap_socket(pages.socket, server_side=True)
                client = sso_peer.PageServer(("127.0.0.1", 0), Listener)
                for one in (pages, client):
                    threading.Thread(target=one.serve_forever, daemon=True).start()
                trusted = ssl.create_default_context(cafile=certificate)
                trusted.verify_flags &= ~ssl.VERIFY_X509_STRICT
                try:
                    with mock.patch.object(browser, "CALLBACK", "127.0.0.1"):
                        def sign_in_at(number, port):
                            return browser.sign_in(f"https://localhost/sign-in?id={number}", pages.server_port, trusted, port)
                        self.assertEqual(sign_in_at("0123456789abcdef", client.server_port), browser.LOADED)
                        self.assertEqual(sign_in_at("0" * 16, client.server_port), browser.NO_REDIRECT)
                        client.shutdown()
                        client.server_close()
                        self.assertEqual(sign_in_at("0123456789abcdef", client.server_port), browser.NOT_TAKEN)
                finally:
                    pages.shutdown()
                    pages.server_close()
        path, host = asked[0]
        self.assertTrue(path.startswith("/api/sso/") and host == "localhost:29786", asked)


if __name__ == "__main__":
    unittest.main()
