#!/usr/bin/env python3
"""Offline checks of what the Windows harnesses conclude from evidence; runs on any system."""
import base64
import contextlib
import ctypes
import importlib.util
import io
import itertools
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import winreg  # noqa: F401
except ImportError:
    # installer-smoke.py reads the registry only when it runs.
    sys.modules["winreg"] = types.ModuleType("winreg")


import anyconnect_cases as anyconnect
import browser
import pipe_flood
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
matrix, other_lab = load("other-vpn-matrix"), load("other-vpn-lab")
other_server = load("other-vpn-server", HERE.parent / "linux")
dns_fixture = load("dns-fixture", HERE.parent / "linux")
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


class AttachedServer(unittest.TestCase):
    """The case with what Windows says: the cards that route this computer's address, and what the capture saw."""
    CARRIER = (smoke.SERVER, "other", 0)

    def run_case(self, cards=smoke.LAB_CARD, page="hello through remote access", answer="10.200.0.2", seen=(CARRIER,)):
        capture = mock.MagicMock()
        capture.return_value.__enter__.return_value.stop.return_value = set(seen)
        connected = mock.Mock()
        with mock.patch.multiple(smoke, leftovers=list, connected=connected, Capture=capture, names_done=mock.Mock(),
                                 powershell=lambda *_: cards + "\n", lookup=lambda *_: answer,
                                 fetch=lambda url, *_: page if url == smoke.INSIDE else "exit=10.203.0.1"):
            smoke.case_attached_server("pptp")
        self.assertNotIn("allow_lan", connected.call_args.kwargs)

    def test_only_the_carrier_and_the_management_network_may_be_seen(self):
        self.run_case(seen=[self.CARRIER, ("10.0.2.2", "tcp", 445), ("2001:db8::1", "tcp", 443)])

    def test_what_fails(self):
        for options, said in (
                ({"cards": f"MasterVPN\n{smoke.LAB_CARD}"}, "is routed on"),
                ({"page": "ERR timed out"}, "inside page"),
                ({"answer": "ERR timed out"}, "names do not resolve"),
                ({"seen": []}, "proves nothing"),
                ({"seen": [self.CARRIER, (smoke.LAB_GATEWAY, "tcp", 80)]}, "left outside the tunnel"),
                ({"seen": [self.CARRIER, (smoke.SERVER, "udp", 53)]}, "left outside the tunnel")):
            with self.subTest(said=said), self.assertRaisesRegex(smoke.Failure, said):
                self.run_case(**options)

    def test_which_protocols_get_it(self):
        self.assertEqual({protocol for protocol in smoke.PROFILES if smoke.applies(protocol, "attached-server")}, smoke.SUPPORTED)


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
    Microsoft's documentation, not recorded: providers, sublayers, and the filters inside their layers. The second
    root element is what Windows 11 build 26100 adds."""
    return ('\ufeff<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<wfpstate><timeStamp>2026-12-24T03:00:00.000Z</timeStamp>'
            f"<providers numItems=\"2\">{''.join(f'<item><providerKey>{{{key}}}</providerKey></item>' for key in (wfp.GUARD, wfp.LOCKDOWN))}</providers>"
            f"<subLayers numItems=\"1\"><item><subLayerKey>{{1}}</subLayerKey><providerKey>{{{wfp.GUARD}}}</providerKey></item></subLayers>"
            "<layers numItems=\"1\"><item><layer><layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey></layer><callouts numItems=\"0\"/>"
            f"<filters>{''.join(filters)}</filters></item></layers></wfpstate>\n"
            "<firewallState><dynamicKeywordAddresses/></firewallState>\n")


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
        for text, said in (("", "cut short"), ("<wfpstate><layers></wfpstate>", "not XML"), (wfp_state(), "listed no filters"),
                           (wfp_state(wfp_filter(number="")), "not understood"), (wfp_state(wfp_filter(layer="")), "not understood")):
            with self.subTest(said=said), self.assertRaisesRegex(ValueError, said):
                wfp.parse(text)
        self.assertEqual(len(wfp.parse(wfp_state(self.STRANGER.replace("Boot", "\x01Boot")))), 1)

    def test_only_the_state_is_read_and_all_of_it(self):
        whole = wfp_state(RECORDED, self.STRANGER)
        state, end, after = whole.partition("</wfpstate>")
        self.assertIn("<firewallState>", after)
        for rest in (after, "", "<firewallState><dynamic", f"<other>{wfp_filter()}</other>"):
            with self.subTest(rest=rest):
                self.assertEqual(wfp.parse(state + end + rest), wfp.parse(whole))
                self.assertEqual(len(wfp.parse(state + end + rest)), 2)
        # Cut short, it could lack a filter that is there, also when the second element follows.
        for text in (state, state + after, state[:state.index(self.STRANGER)], state + end[:-1]):
            with self.subTest(end=text[-40:]), self.assertRaisesRegex(ValueError, "cut short"):
                wfp.parse(text)

    def test_only_a_permit_for_the_address_counts(self):
        permit, page = "FWP_ACTION_PERMIT", sign_in.PAGE_ADDRESS
        filters = [wfp_filter(action=action, matches=address) for action, address in (
            (permit, page), (permit, "3405803796"), ("FWP_ACTION_BLOCK", page), (permit, page + "1"), (permit, "1" + page), (permit, "203.0.113.2"))]
        self.assertEqual(wfp.permits(wfp.parse(wfp_state(*filters)), page), 2)

    def test_lockdowns_pass_is_told_from_its_other_filters(self):
        inbound = "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4"
        listed = [wfp_filter(wfp.LOCKDOWN_PASS, wfp.LOCKDOWN, action="FWP_ACTION_PERMIT"),
                  wfp_filter(wfp.LOCKDOWN_PASS, layer=inbound, action="FWP_ACTION_PERMIT"),
                  wfp_filter("MasterVPN permit loopback", wfp.LOCKDOWN, inbound, "FWP_ACTION_PERMIT")]
        self.assertEqual(wfp.lockdown_passes(wfp.parse(wfp_state(*listed))), {"FWPM_LAYER_ALE_AUTH_CONNECT_V4"})
        self.assertEqual(wfp.lockdown_passes(wfp.parse(wfp_state(*listed[1:]))), set())
        source = (HERE.parents[1] / "crates/service/src/windows/wfp/standing.rs").read_text()
        self.assertIn(f'"{wfp.LOCKDOWN_PASS}"', source)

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
        found = smoke.default_routes("Ethernet|10.0.2.2|0|25\r\nEthernet 2|172.31.1.3|1|5\r\n\r\nGet-NetRoute : nothing\r\n")
        self.assertEqual(found, {other: (0, 25), lab: (1, 5)})
        self.assertTrue(boot.wins(found, lab))
        self.assertFalse(boot.wins(found, other))
        self.assertFalse(boot.wins({**found, lab: (256, 5)}, lab))
        self.assertFalse(boot.wins({**found, lab: (20, 5)}, lab))
        self.assertFalse(boot.wins({other: (0, 25)}, lab))
        self.assertEqual(smoke.default_routes("Ethernet 2|172.31.1.3|1|"), {lab: (1, 0)})

    def test_the_route_is_put_back_as_it_was(self):
        lab = (smoke.LAB_CARD, smoke.LAB_GATEWAY)
        stores = {}

        def route(*command):
            for held in stores.values():
                if command[1] == "delete":
                    held.pop(lab, None)
                elif command[1] == "-p":
                    held[lab] = (int(command[command.index("metric") + 1]), 5)
            return 0, ""

        def powershell(script):
            if made := re.match(r"(New|Set)-NetRoute .*-RouteMetric (\d+) -PolicyStore (\w+)", script):
                if any(lab in held for held in stores.values()) != (made[1] == "Set"):
                    return f"{made[1]}-NetRoute : no"
                stores[made[3]][lab] = (int(made[2]), 5)
            return "7"
        with tempfile.TemporaryDirectory() as directory, mock.patch.multiple(boot, ROUTE=Path(directory, "route.json"), powershell=powershell,
                                                                             routes=lambda store: dict(stores[store])), \
                mock.patch.object(boot.smoke, "run_status", route):
            for active, kept in ((0, None), (1, 1), (0, 256), (None, None)):
                with self.subTest(active=active, kept=kept):
                    before = {"ActiveStore": {} if active is None else {lab: (active, 5)}, "PersistentStore": {} if kept is None else {lab: (kept, 5)}}
                    stores.update({store: dict(held) for store, held in before.items()})
                    boot.keep_route()
                    self.assertEqual([held[lab] for held in stores.values()], [(1, 5)] * 2)
                    boot.keep_route()
                    boot.put_route_back()
                    self.assertEqual(stores, before)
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

    def test_the_administrators_batch_file(self):
        script = installer.installer_script("new.msi", "/i", "a.log", "a.exit", 'ALLUSERS=""')
        self.assertEqual(script.split("\r\n"), ["@echo off", 'start "" /wait msiexec /i "new.msi" /qn /norestart /l*v "a.log" ALLUSERS=""',
                                                '>"a.exit" echo %errorlevel%', ""])

    def test_which_rights_only_read(self):
        for rights in ("0x100020", "0x120020", "0x1200a9", "0x120089", "0xa0000000", "FR", "FX", "GR", "GX", "FRFX", "GXGR"):
            with self.subTest(rights=rights):
                self.assertTrue(installer.only_reads(rights))
        # Each right that changes something, alone; then the usual masks and names, and what is no known spelling.
        changing = [f"{0x100020 | bit:#x}" for bit in (0x2, 0x4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000, 0x10000000, 0x40000000)]
        for rights in (*changing, "0x1301bf", "0x1f01ff", "FA", "FW", "GA", "GW", "DC", "SD", "WD", "WO", "FRFW", "GRSD", "FRW", ""):
            with self.subTest(rights=rights):
                self.assertFalse(installer.only_reads(rights))

    def test_a_profile_may_stay_only_while_loaded_and_closed_to_others(self):
        closed = f"O:SYG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{installer.HELPER_SID})(A;;0x100020;;;S-1-15-3-65536-1)"
        self.assertIsNone(installer.profile_fault(f"True\r\n{closed}\r\n"))
        for state in (f"False\r\n{closed}", f"\r\n{closed}", "Get-CimInstance : Access denied", ""):
            with self.subTest(state=state):
                self.assertIn("not loaded", installer.profile_fault(state))
        for other in ("BU", "WD", "S-1-5-80-1", *(installer.WRITERS - {"SY", "BA"})):
            with self.subTest(other=other):
                self.assertIn(f"changed by ['{other}']", installer.profile_fault(f"True\n{closed}(A;OICI;0x1301bf;;;{other})"))
        with self.assertRaises(installer.Failure):
            installer.profile_fault("True\nGet-Acl : Cannot find path")

    def test_only_the_old_releases_shortcut_may_stay_elsewhere(self):
        link, name = installer.SHELL_LINK + bytes(56), installer.OLD_SHORTCUT
        with tempfile.TemporaryDirectory() as made:
            directory = Path(made)
            self.assertEqual(installer.strays_in(directory, [name]), [])
            (directory / name).write_bytes(link)
            self.assertEqual(installer.strays_in(directory, [name]), [])
            self.assertEqual(installer.strays_in(directory), [str(directory / name)])
            # No other file passes, even a link; nor does a program under the shortcut's name.
            (directory / "service").mkdir()
            (directory / "service" / name).write_bytes(link)
            (directory / "other.lnk").write_bytes(link)
            self.assertEqual(installer.strays_in(directory, [name]),
                             sorted(str(directory / other) for other in ("other.lnk", f"service/{name}")))
            (directory / name).write_bytes(b"MZ")
            self.assertIn(str(directory / name), installer.strays_in(directory, [name]))

    def test_the_package_lets_nobody_choose_its_place(self):
        """Windows Installer takes public properties, whose names have no lower-case letter, from users: no directory of what
        runs as SYSTEM has such a name, and Tauri's INSTALLDIR is set again before directories are resolved."""
        wix = "{http://schemas.microsoft.com/wix/2006/wi}"
        root = HERE.parents[1]
        parents, components, fixed, sequences = {}, set(), [], set()
        for name in ("service-fragment.wxs", "openconnect-fragment.wxs"):
            tree = ElementTree.parse(root / "packaging/windows" / name)
            for tag in ("DirectoryRef", "Directory"):
                for outer in tree.iter(wix + tag):
                    parents.update({inner.get("Id"): outer.get("Id") for inner in outer.findall(wix + "Directory")})
            components |= {group.get("Directory") for group in tree.iter(wix + "ComponentGroup")}
            fixed += [action for action in tree.iter(wix + "CustomAction") if action.get("Property") == "INSTALLDIR"]
            sequences |= {sequence.tag.removeprefix(wix) for sequence in tree.iter() for action in sequence.findall(wix + "Custom")
                          if action.get("Action") == "MasterVPNFixedInstallDir" and action.get("Before") == "CostFinalize" and not action.text}
        self.assertEqual(components, {"MasterVPNServiceDir", "OpenConnectDir"})
        for directory in components:
            while directory != "ProgramFiles64Folder":
                self.assertRegex(directory, "[a-z]")
                directory = parents[directory]
        self.assertEqual([action.get("Value") for action in fixed], ["[ProgramFiles64Folder]MasterVPN\\"])
        self.assertEqual(sequences, {"InstallUISequence", "InstallExecuteSequence"})
        conditions = [condition.text.strip() for condition in ElementTree.parse(root / "packaging/windows/service-fragment.wxs").iter(wix + "Condition")
                      if condition.get("Message") == installer.FOR_ALL_USERS]
        self.assertEqual(conditions, ['Installed OR ALLUSERS="1"', '(Installed AND REMOVE="ALL") OR (MASTERVPN_PROGRAM_FILES AND '
                                      'ProgramFiles64Folder ~<< MASTERVPN_PROGRAM_FILES)'])
        checked = (root / "crates/service/src/windows/installation.rs").read_text()
        self.assertIn(r'const DIRECTORY: &str = r"MasterVPN\service";', checked)
        self.assertIn(f'"{installer.UNSAFE}', (root / "crates/service/src/windows/service.rs").read_text())

    def test_the_service_agrees(self):
        service = (HERE.parents[1] / "crates/service/src/windows/service.rs").read_text()
        offered = set(re.findall(r"Protocol::(\w+)", re.search(r"available: vec!\[(.*?)\]", service, re.DOTALL)[1]))
        self.assertEqual(offered | {"WireGuard", "OpenVPN"}, installer.OFFERED)


class Call:
    """A function of a Windows library. Without its argument types ctypes would cut a handle to 32 bits."""

    def __init__(self, answer):
        self.answer, self.argtypes, self.restype = answer, None, None

    def __call__(self, *arguments):
        if self.argtypes is None or len(self.argtypes) != len(arguments):
            raise AssertionError(f"{self.answer.__name__} was called without its argument types")
        return self.answer(*(argument.value if isinstance(argument, (ctypes.c_void_p, ctypes.c_uint32)) else argument for argument in arguments))


class Windows:
    """The calls of tokens.run, as strict about lengths as Windows. `token` is what the program is to run with, `own` what
    its process has: {class: what GetTokenInformation says}, a list being groups."""

    def __init__(self, token, own, status=0):
        self.tokens, self.status = {0x1_0000_0001: token}, status
        self.own, self.error, self.kept, self.steps, self.open = own, 0, [], [], []
        self.calls = {name: Call(getattr(self, name)) for name in vars(Windows) if name[0].isupper()}

    def library(self, _):
        return types.SimpleNamespace(**self.calls)

    def handle(self, where, token=None):
        where._obj.value = number = 0x1_0000_0100 + len(self.kept)
        self.kept.append(number)
        self.open.append(number)
        self.tokens[number] = token
        return 1

    def fail(self, code):
        self.error = code
        return 0

    def sid(self, text):
        _, revision, authority, *numbers = text.split("-")
        data = bytes([int(revision), len(numbers)]) + int(authority).to_bytes(6, "big") + b"".join(int(part).to_bytes(4, "little") for part in numbers)
        self.kept.append(ctypes.create_string_buffer(data, len(data)))
        return ctypes.addressof(self.kept[-1])

    def GetTokenInformation(self, token, kind, buffer, length, size):
        said = self.tokens[token][kind]
        if isinstance(said, int):
            data = said.to_bytes(4, "little")
            size._obj.value = len(data)
            if length != len(data):
                return self.fail(24)  # ERROR_BAD_LENGTH
        else:
            entries = [(said, 0)] if isinstance(said, str) else said
            data = b"" if isinstance(said, str) else len(said).to_bytes(8 if said else 4, "little")
            data += b"".join(self.sid(sid).to_bytes(8, "little") + attributes.to_bytes(8, "little") for sid, attributes in entries)
            size._obj.value = len(data)
            if length < len(data):
                return self.fail(122)
            if length > len(data):
                raise AssertionError(f"class {kind}: a buffer of {length} bytes was guessed, not asked for")
        ctypes.memmove(buffer, data, len(data))
        return 1

    def ConvertSidToStringSidW(self, sid, text):
        head = ctypes.string_at(sid, 8)
        parts = [ctypes.string_at(sid + 8 + 4 * at, 4) for at in range(head[1])]
        self.kept.append(ctypes.create_unicode_buffer("-".join(["S", str(head[0]), str(int.from_bytes(head[2:], "big")),
                                                                *(str(int.from_bytes(part, "little")) for part in parts)])))
        text._obj.value = ctypes.addressof(self.kept[-1])
        return 1

    def LocalFree(self, _):
        return None

    def DuplicateTokenEx(self, token, _access, _attributes, _level, _kind, copy):
        return self.handle(copy, self.tokens[token])

    def OpenProcessToken(self, _process, _access, token):
        return self.handle(token, self.own)

    def CreateProcessAsUserW(self, _token, _program, line, _process, _thread, inherits, flags, _environment, _directory, startup, started):
        self.steps.append(("create", line.value, inherits, flags, startup._obj.desktop, startup._obj.size))
        for name in ("process", "thread"):
            handle = ctypes.c_void_p()
            self.handle(ctypes.byref(handle))
            setattr(started._obj, name, handle.value)
        return 1

    def ResumeThread(self, _):
        self.steps.append("resume")
        return 1

    def TerminateProcess(self, _process, _status):
        self.steps.append("terminate")
        return 1

    def WaitForSingleObject(self, _process, _milliseconds):
        return 0x102 if self.status is None else 0

    def GetExitCodeProcess(self, _process, status):
        status._obj.value = self.status
        return 1

    def CloseHandle(self, handle):
        self.open.remove(handle)
        return 1


class Run(unittest.TestCase):
    """tokens.run and what it looks at in a token, on Windows as above."""
    USER = {1: "S-1-5-21-1-2-3-1001", 2: [("S-1-5-32-545", 7), ("S-1-16-8192", 0x60)], 11: [], 12: 0, 20: 0}
    HELPER = {**USER, 1: anyconnect.HELPER_SID, 11: [("S-1-1-0", 7), (anyconnect.HELPER_SID, 7), (anyconnect.WRITE_RESTRICTED, 7)]}

    def on(self, windows, call):
        with mock.patch.object(smoke.tokens, "library", windows.library), \
                mock.patch.object(ctypes, "get_last_error", lambda: windows.error, create=True), \
                mock.patch.object(ctypes, "FormatError", lambda code: f"error {code}", create=True):
            return call(ctypes.c_void_p(0x1_0000_0001))

    def start(self, windows):
        return self.on(windows, lambda token: smoke.tokens.run(token, ["reach.exe", "a b"], Path("."), 5))

    def test_what_a_token_says(self):
        self.assertEqual(self.on(Windows(self.USER, None), smoke.tokens.identity), ("S-1-5-21-1-2-3-1001", [("S-1-5-32-545", 7)], []))
        found = self.on(Windows(self.HELPER, None), smoke.tokens.identity)
        self.assertEqual((found.user, set(found.restricting)), (anyconnect.HELPER_SID, {"S-1-1-0", anyconnect.HELPER_SID, anyconnect.WRITE_RESTRICTED}))
        for kind, value in ((12, 3), (20, 1)):
            self.assertEqual(self.on(Windows({kind: value}, None), lambda token, kind=kind: smoke.tokens.number(token, kind)), value)

    def test_a_program_runs_as_its_token_says(self):
        for token in (self.USER, self.HELPER):
            windows = Windows(token, token, 0x103)
            self.assertEqual(self.start(windows), 0x103)
            self.assertEqual(windows.steps, [("create", 'reach.exe "a b"', False, 0xC, "", ctypes.sizeof(smoke.tokens.StartupInfo)), "resume"])
            self.assertEqual(windows.open, [])
        windows = Windows(self.USER, self.USER, None)
        self.assertIsNone(self.start(windows))
        self.assertEqual((windows.steps[1:], windows.open), (["resume", "terminate"], []))

    def test_another_identity_never_runs(self):
        for token, own, why in ((self.HELPER, {**self.HELPER, 11: []}, "another identity"), (self.USER, {**self.USER, 20: 1}, "elevated"),
                                (self.USER, self.HELPER, "another identity"), ({**self.USER, 1: "S-1-5-18"},) * 2 + ("S-1-5-18",)):
            windows = Windows(token, own)
            with self.subTest(why), self.assertRaisesRegex(RuntimeError, why):
                self.start(windows)
            self.assertEqual((windows.steps[1:], windows.open), (["terminate"], []))


class Pipe(unittest.TestCase):
    """The control pipe, with a service made of what `tokens` is told."""

    @staticmethod
    def error(code):
        error = OSError(f"Windows' error {code}")
        error.winerror = code
        return error

    @contextlib.contextmanager
    def ends(self, *opened):
        """`opened`: what each attempt to open the pipe gives; the clock runs only while the harness sleeps."""
        clock = [0.0]
        with mock.patch.object(smoke.tokens, "open_pipe", side_effect=opened) as opening, \
                mock.patch.object(smoke.tokens, "time", types.SimpleNamespace(
                    monotonic=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))):
            yield opening

    def test_a_busy_pipe_is_waited_for(self):
        with self.ends(self.error(231), self.error(231), "end") as opening:
            self.assertEqual(smoke.tokens.open_when_free("pipe"), "end")
            self.assertEqual(opening.call_count, 3)

    def test_a_pipe_that_stays_busy_is_not_a_refusal(self):
        with self.ends(*[self.error(231)] * 1000) as opening:
            with self.assertRaisesRegex(smoke.tokens.Busy, "busy for 10 s.*nothing was refused"):
                smoke.tokens.open_when_free("pipe")
            self.assertLess(opening.call_count, 250)
        # Nor is it a service that is down.
        with self.ends(*[self.error(231)] * 1000), self.assertRaises(smoke.tokens.Busy):
            smoke.phase()
        self.assertFalse(issubclass(smoke.tokens.Busy, OSError))

    def test_a_refusal_or_a_missing_service_is_told_at_once(self):
        for code in (2, 5):
            with self.ends(self.error(code)) as opening:
                with self.assertRaises(OSError) as refusal:
                    smoke.tokens.open_when_free("pipe")
                self.assertEqual((refusal.exception.winerror, opening.call_count), (code, 1))
            with self.ends(self.error(code)):
                self.assertIsNone(smoke.phase())
        with self.ends(self.error(5)):
            self.assertEqual(attacks.ask(attacks.STATUS), "cannot open")

    def test_a_request(self):
        said = json.dumps({"result": {"Ok": {"data": {"connection": {"phase": "disconnected"}}}}}).encode()
        reply, written, closed = io.BytesIO(len(said).to_bytes(4, "big") + said), [], []
        with self.ends(self.error(231), "end"), mock.patch.multiple(
                smoke.tokens, write=lambda _, data: written.append(data), read=lambda _, size: reply.read(size), close=closed.append):
            self.assertEqual(smoke.phase(), "disconnected")
        self.assertEqual(json.loads(written[0][4:])["command"], {"type": "status"})
        self.assertEqual((int.from_bytes(written[0][:4], "big"), closed), (len(written[0]) - 4, ["end"]))
        with self.ends("end"), mock.patch.multiple(smoke.tokens, write=mock.Mock(), read=lambda *_: b"", close=mock.Mock()), \
                self.assertRaisesRegex(RuntimeError, "end of stream"):
            smoke.request({"type": "status"})


class PipeFlood(unittest.TestCase):
    def flood(self, share, seconds=5):
        """The flood against a service that serves `share` silent connections for a second each, closes
        others at once, and has as many ends free each time as tokens.py says it listens on."""
        clock, taken, refused, free, names = [0.0], {}, set(), [4], iter(range(1, 1_000_000))

        def expire():
            for pipe in [pipe for pipe, opened in taken.items() if clock[0] - opened >= 1]:
                del taken[pipe]

        def open_pipe(_):
            expire()
            if not free[0]:
                raise Pipe.error(231)
            free[0] -= 1
            pipe = next(names)
            if len(taken) < share:
                taken[pipe] = clock[0]
            else:
                refused.add(pipe)
            return pipe

        def sleep(length):
            clock[0] += length
            free[0] = 4

        def is_open(pipe):
            expire()
            return pipe in taken
        with mock.patch.multiple(pipe_flood.tokens, open_pipe=open_pipe, close=lambda pipe: taken.pop(pipe, None)), \
                mock.patch.object(pipe_flood, "is_open", is_open), \
                mock.patch.object(pipe_flood, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep)):
            return pipe_flood.flood("pipe", seconds), len(refused), len(taken)

    def test_what_a_flood_holds_and_what_is_refused(self):
        (held, seen), refused, left = self.flood(attacks.USER_SHARE)
        self.assertEqual((held, left), (attacks.USER_SHARE, 0))
        self.assertGreater(seen, 100)
        self.assertLessEqual(refused - seen, 4)
        # Without a share it holds all it wants.
        (held, seen), *_ = self.flood(1000)
        self.assertEqual((held, seen), (pipe_flood.WANTED, 0))

    def test_the_exit_status(self):
        for outcome in ((8, 0), (8, 1234), (0, 0), (32, 9_999)):
            self.assertEqual(pipe_flood.told(pipe_flood.status(*outcome)), outcome)
        self.assertEqual(pipe_flood.told(pipe_flood.status(8, 123_456)), (8, 9_999))
        for other in (None, 0, 1, 2, 0xC0000005):
            self.assertIsNone(pipe_flood.told(other))

    def test_faults(self):
        fine = [("LocalSystem", "status", "allowed", 0.01), ("LocalSystem", "disconnect", "allowed", 0.02)]
        self.assertEqual(attacks.flood_faults(fine, (8, 500)), [])
        self.assertEqual(len(attacks.flood_faults([("x", "status", "no answer", 0.1), ("x", "status", "allowed", 1.5)], (8, 1))), 2)
        for outcome, said in ((None, "did not run"), ((16, 5), "held 16"), ((8, 0), "none of")):
            self.assertRegex(" ".join(attacks.flood_faults(fine, outcome)), said)

    def test_the_package_lets_nobody_choose_its_place(self):
        """Windows Installer takes public properties, whose names have no lower-case letter, from users: no directory of what
        runs as SYSTEM has such a name, and Tauri's INSTALLDIR is set again before directories are resolved."""
        wix = "{http://schemas.microsoft.com/wix/2006/wi}"
        root = HERE.parents[1]
        parents, components, fixed, sequences = {}, set(), [], set()
        for name in ("service-fragment.wxs", "openconnect-fragment.wxs"):
            tree = ElementTree.parse(root / "packaging/windows" / name)
            for tag in ("DirectoryRef", "Directory"):
                for outer in tree.iter(wix + tag):
                    parents.update({inner.get("Id"): outer.get("Id") for inner in outer.findall(wix + "Directory")})
            components |= {group.get("Directory") for group in tree.iter(wix + "ComponentGroup")}
            fixed += [action for action in tree.iter(wix + "CustomAction") if action.get("Property") == "INSTALLDIR"]
            sequences |= {sequence.tag.removeprefix(wix) for sequence in tree.iter() for action in sequence.findall(wix + "Custom")
                          if action.get("Action") == "MasterVPNFixedInstallDir" and action.get("Before") == "CostFinalize" and not action.text}
        self.assertEqual(components, {"MasterVPNServiceDir", "OpenConnectDir"})
        for directory in components:
            while directory != "ProgramFiles64Folder":
                self.assertRegex(directory, "[a-z]")
                directory = parents[directory]
        self.assertEqual([action.get("Value") for action in fixed], ["[ProgramFiles64Folder]MasterVPN\\"])
        self.assertEqual(sequences, {"InstallUISequence", "InstallExecuteSequence"})
        checked = (root / "crates/service/src/windows/installation.rs").read_text()
        self.assertIn(r'const DIRECTORY: &str = r"MasterVPN\service";', checked)
        self.assertIn(f'"{installer.UNSAFE}', (root / "crates/service/src/windows/service.rs").read_text())

    def test_the_service_agrees(self):
        source = HERE.parents[1] / "crates/service/src"
        slots, pipe = (source / "slots.rs").read_text(), (source / "pipe_windows.rs").read_text()

        def number(name, text):
            return int(re.search(rf"const {name}: usize = (\d+);", text)[1])
        self.assertEqual(number("PER_USER", slots), attacks.USER_SHARE)
        self.assertEqual(number("MAX_CLIENTS", slots) + number("LISTENING", pipe) + number("CLOSING", pipe), attacks.tokens.PIPE_INSTANCES)


class AfterKill(unittest.TestCase):
    """`answers`: whether the service answers, each time it is asked; `pages`: what the page then says."""

    def watch(self, answers, pages):
        clock, answers, pages = [0.0], iter(answers), iter(pages)

        def status():
            if not next(answers):
                raise FileNotFoundError("no pipe")
        with mock.patch.multiple(smoke, status=status, fetch=lambda *_: next(pages), time=types.SimpleNamespace(
                time=lambda: clock[0], sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))), contextlib.redirect_stdout(io.StringIO()) as said:
            smoke.after_kill("ikev2-eap")
        return said.getvalue()

    def test_a_connection_of_windows_own_may_go_on_until_the_service_answers(self):
        self.assertIn("['blocked', 'tunnel']", self.watch([0, 0, 1, 1, 1, 1, 1], ["exit=10.201.0.5", *["ERR timed out"] * 6]))

    def test_nothing_passes_once_it_answers(self):
        with self.assertRaisesRegex(smoke.Failure, "still passes through the tunnel"):
            self.watch([0, 1, 1], ["exit=10.201.0.5", "ERR", "exit=10.201.0.5"])

    def test_nothing_ever_leaves_outside(self):
        for answers in ([0], [1]):
            with self.assertRaisesRegex(smoke.Failure, "outside the tunnel"):
                self.watch(answers, [smoke.DIRECT_EXIT])

    def test_a_service_that_stays_away_is_a_failure(self):
        with self.assertRaisesRegex(smoke.Failure, "did not start again"):
            self.watch([0] * 100, ["ERR"] * 100)


class Relay(unittest.TestCase):
    """The case against a service that says `states`, one a second, the last for good: (phase, protection)."""

    def relay(self, *states, direct=True, leaks=False, refusals=("0", "1")):
        clock, connected_at, fetched = [0.0], [], []

        def status():
            phase, protection = states[min(int(clock[0] - connected_at[0]), len(states) - 1)]
            return {"phase": phase, "protection": protection, "failure": None, "retryCount": 0}

        def fetch(*_):
            if not connected_at:
                return "hello through remote access" if direct else "ERR timed out"
            now = status()
            fetched.append(now["phase"])
            return "hello through remote access" if leaks or now["protection"] == "off" else "ERR blocked"
        with mock.patch.multiple(smoke, status=status, fetch=fetch, sstp=mock.Mock(), server=mock.Mock(side_effect=refusals),
                                 connect=lambda *_, **__: connected_at.append(clock[0]), disconnect=mock.Mock(), leftovers=list,
                                 time=types.SimpleNamespace(time=lambda: clock[0], strftime=lambda _: "",
                                                            sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds))), \
                contextlib.redirect_stdout(io.StringIO()):
            smoke.case_relay("sstp")
        return fetched

    def test_the_page_is_asked_for_only_behind_the_guard(self):
        fetched = self.relay(*[("preparing", "off")] * 3, *[("authenticating", "blocking")] * 5, ("failed", "blocking"))
        self.assertEqual(len(fetched), 30)
        self.assertNotIn("preparing", fetched)

    def test_what_fails(self):
        guarded = ("authenticating", "blocking")
        for states, options, said in (
                ([guarded], {"direct": False}, "not reachable without a tunnel"),
                ([("failed", "off")], {}, "no blocking guard: phase failed"),
                ([("connected", "enforcing")], {}, "no blocking guard: phase connected"),
                ([guarded], {"leaks": True}, "came through the relay"),
                ([guarded, ("preparing", "off")], {}, "came through the relay"),
                ([guarded], {"refusals": ("1", "1")}, "never refused")):
            with self.subTest(said=said, states=states), self.assertRaisesRegex(smoke.Failure, said):
                self.relay(*states, **options)

    def test_a_guard_that_never_comes_up_ends_the_wait(self):
        with self.assertRaisesRegex(RuntimeError, "timed out waiting for .*'preparing', 'off'"):
            self.relay(("preparing", "off"))


NOTHING_RUNS = mock.patch.object(subprocess, "run", side_effect=AssertionError("a command of this computer"))


@NOTHING_RUNS
class OtherVpnMatrix(unittest.TestCase):
    LAB = other_lab.describe(["100.64.0.1"])

    def test_the_routes_a_row_needs(self, _):
        lab, nat, exit_node = (smoke.LAB_CARD, smoke.LAB_GATEWAY), ("Ethernet", "10.0.2.2"), ("Tailscale", "0.0.0.0")
        self.assertIsNone(matrix.route_fault({lab: (1, 5)}))
        self.assertRegex(matrix.route_fault({lab: (1, 5), nat: (0, 25)}), r"must be the only one.*route delete 0\.0\.0\.0 mask 0\.0\.0\.0 10\.0\.2\.2 \(on Ethernet\)$")
        self.assertRegex(matrix.route_fault({}), f"^there is no default route to {smoke.LAB_GATEWAY} on {smoke.LAB_CARD}$")
        self.assertRegex(matrix.route_fault({nat: (0, 25), exit_node: (0, 5)}), "no default route .* and .*on Ethernet.*on Tailscale")

    def test_a_dead_gateway_is_the_labs_fault(self, _):
        lab = self.LAB["unknown.json"]
        for page, fails in ((smoke.CLIENT, False), (None, True), ("10.204.0.2", True)):
            with mock.patch.object(matrix.smoke, "routes", return_value={(smoke.LAB_CARD, smoke.LAB_GATEWAY): (1, 5)}), \
                    mock.patch.object(matrix, "fetch", return_value=page):
                if fails:
                    with self.assertRaisesRegex(matrix.Failure, "^Setup: disconnected"):
                        matrix.require_direct(lab)
                else:
                    matrix.require_direct(lab)

    def test_the_other_vpn_is_down_when_its_routes_are_gone(self, _):
        lab = self.LAB["tailscale.json"]
        left = "169.254.0.0/16\n224.0.0.0/4\nfe80::/64\nff00::/8\n"
        for listed, code, fails in ((left, 1, False), (left + "100.64.0.1/32\n", 0, True), (left + "fd7a:115c:a1e0::/48\n", 1, True)):
            with mock.patch.multiple(matrix, powershell=lambda _, listed=listed: listed, run_status=lambda *_, code=code, **__: (code, "not yours"),
                                     time=types.SimpleNamespace(monotonic=iter(range(0, 1000, 10)).__next__, sleep=lambda _: None)):
                if fails:
                    with self.assertRaisesRegex(matrix.Failure, "did not stop.*" + ("not yours" if code else "no error")):
                        matrix.stop_other(lab)
                else:
                    matrix.stop_other(lab)

    def test_only_windows_own_search_on_the_link_is_no_leak(self, _):
        def leaks(*packet):
            return matrix.leaks(self.LAB["tailscale.json"], {packet}, True, False)
        self.assertEqual(leaks("ff02::c", "udp", 1900), [])
        self.assertEqual(leaks("ff02::c", "udp", 3702), [])
        for packet in (("239.255.255.250", "udp", 1900), ("239.255.255.250", "udp", 3702), ("ff05::c", "udp", 1900),
                       ("ff05::c", "udp", 3702), ("ff02::c", "tcp", 1900),
                       ("ff02::fb", "udp", 5353), ("ff02::1:3", "udp", 5355), ("203.0.113.10", "udp", 1900)):
            with self.subTest(packet=packet):
                self.assertEqual(len(leaks(*packet)), 1)

    def test_names_are_asked_for_without_the_hosts_file(self, _):
        with mock.patch.object(matrix, "run"), mock.patch.object(matrix, "powershell", return_value="192.0.2.53\n") as asked:
            self.assertEqual(matrix.resolve("app.corp.test"), ["192.0.2.53"])
        self.assertIn(" -NoHostsFile ", asked.call_args.args[0])

    def test_a_lookup_that_names_the_server_is_known_only_where_permitted(self, _):
        server = "100.100.100.100"
        permits = wfp.parse(wfp_state(wfp_filter(matrix.LOOKUP_PERMIT, action="FWP_ACTION_PERMIT", matches=f"<uint32>{server}</uint32>")))
        for answer, asked, outcome in (("ERR direct.probe.example.com : DNS name does not exist", server, matrix.KNOWN),
                                       ("192.0.2.53", server, matrix.KNOWN),
                                       ("192.0.2.53", "192.0.2.54", matrix.FAIL),
                                       ("ERR This operation returned because the timeout period expired", server, matrix.HELD)):
            with self.subTest(answer=answer, asked=asked):
                self.assertEqual(matrix.named_lookup(asked, answer, permits)[1], outcome)

    def test_a_known_outcome_is_counted_and_fails_nothing(self, _):
        for outcomes, code, summary in (((matrix.HELD, matrix.KNOWN), 0, "1 held, 1 known, 0 failed"),
                                        ((matrix.HELD, matrix.KNOWN, matrix.FAIL), 1, "1 held, 1 known, 1 failed")):
            with contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(matrix.report([["a try", outcome] for outcome in outcomes]), code)
            self.assertEqual(said.getvalue().splitlines(), [*(f"{outcome} a try" for outcome in outcomes), summary])


@NOTHING_RUNS
class OtherVpnLab(unittest.TestCase):
    CONTROL = "http://198.51.100.2:8080"
    TOLD = {"control": CONTROL, "authKey": "key", "peer": ["100.64.0.1", "fd7a:115c:a1e0::1"], "tunnel": "[Interface]\n"}

    def test_only_the_pinned_installers(self, _):
        for program, (digest, signer, _) in other_lab.INSTALLERS.items():
            self.assertRegex(digest, "^[0-9a-f]{64}$")
            self.assertIsNone(other_lab.installer_fault(program, digest, "Valid", signer))
            for wrong, said in ((("0" * 64, "Valid", signer), "SHA-256"), ((digest, "HashMismatch", signer), "HashMismatch"),
                                ((digest, "NotSigned", ""), "NotSigned"), ((digest, "", ""), "unreadable"),
                                ((digest, "Valid", signer + " Ltd"), "signed by"), ((digest, "Valid", ""), "nobody")):
                self.assertIn(said, other_lab.installer_fault(program, *wrong))
        self.assertIn("SHA-256", other_lab.installer_fault("Tailscale", other_lab.INSTALLERS["WireGuard"][0], "Valid", "WireGuard LLC"))

    def test_what_windows_says_of_a_file(self, _):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "it's.msi")
            path.write_bytes(b"installer")
            pinned = {"WireGuard": (other_lab.hashlib.sha256(b"installer").hexdigest(), "WireGuard LLC", [])}
            with mock.patch.object(other_lab, "INSTALLERS", pinned), mock.patch.object(other_lab, "powershell", return_value="Valid|WireGuard LLC\r\n") as asked:
                other_lab.check_installer("WireGuard", path)
                self.assertIn("it''s.msi'", asked.call_args.args[0])
                asked.return_value = "Get-AuthenticodeSignature : not found"
                with self.assertRaisesRegex(other_lab.Failure, "is not used"):
                    other_lab.check_installer("WireGuard", path)

    def test_the_hosts_section(self, _):
        for before in ("", "# caf\xe9\r\n10.0.0.1 a.test\r\n", "10.0.0.1 a.test\n"):
            marked = other_lab.with_section(before)
            self.assertEqual(other_lab.with_section(marked), marked)
            self.assertIn("\r\n0.0.0.0 controlplane.tailscale.com\r\n:: controlplane.tailscale.com\r\n", marked)
            self.assertEqual(other_lab.without_section(marked, other_lab.OURS), before)
            # What others add after it stays.
            self.assertEqual(other_lab.without_section(marked + "10.0.0.2 b.test\r\n", other_lab.OURS), before + "10.0.0.2 b.test\r\n")
        self.assertEqual(other_lab.without_section(other_lab.with_section("10.0.0.1 a.test"), other_lab.OURS), "10.0.0.1 a.test\r\n")
        first, last = other_lab.OURS
        for broken in (first, last, f"{last}\n{first}", f"{first}\n{first}\n{last}"):
            with self.assertRaisesRegex(ValueError, "by hand"):
                other_lab.without_section(broken, other_lab.OURS)

    def test_tailscale_up_says_every_setting_again(self, _):
        plain = other_lab.up_arguments({"CorpDNS": True, "ExitNodeID": "", "ExitNodeIP": ""}, self.CONTROL)
        self.assertEqual(plain[:2], ["up", f"--login-server={self.CONTROL}"])
        self.assertIn("--accept-dns=true", plain)
        self.assertFalse([argument for argument in plain if "exit-node" in argument])
        kept = other_lab.up_arguments({"CorpDNS": False, "ExitNodeID": "n1"}, self.CONTROL)
        self.assertLessEqual({"--accept-dns=false", "--exit-node=ovpeer", "--exit-node-allow-lan-access"}, set(kept))

    def test_only_the_labs_control_server(self, _):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "windows-lab.json")
            path.write_text(json.dumps(self.TOLD))
            self.assertEqual(other_lab.read_server_file(path), self.TOLD)
            for control in ("https://controlplane.tailscale.com", "http://192.0.2.1:8080", "http://198.51.100.2.example.com", "198.51.100.2:8080"):
                path.write_text(json.dumps({**self.TOLD, "control": control}))
                with self.subTest(control=control), self.assertRaisesRegex(other_lab.Failure, "not the lab's control server"):
                    other_lab.read_server_file(path)

    def test_a_reply_to_another_request_is_none(self, _):
        with tempfile.TemporaryDirectory() as directory:
            request, reply = Path(directory, "request.json"), Path(directory, "reply.json")

            def task(*command, **_):
                if command[0] != "schtasks":
                    return 3, f"ran {command[1:]}"
                reply.write_text(json.dumps({"number": "an earlier one", "code": 0, "text": ""}))
                if answers:
                    other_lab.serve_request()
                return 0, ""
            with mock.patch.multiple(other_lab, REQUEST=request, REPLY=reply, run_status=task, time=types.SimpleNamespace(
                    monotonic=iter(range(0, 1000, 10)).__next__, sleep=lambda _: None)):
                answers = True
                self.assertEqual(other_lab.as_user("set", "--exit-node="), (3, "ran ('set', '--exit-node=')"))
                answers = False
                with self.assertRaisesRegex(other_lab.Failure, "no answer"):
                    other_lab.as_user("down")
            self.assertFalse(request.exists(), "It can hold the key.")

    def test_the_lab_files(self, _):
        files = other_lab.describe(self.TOLD["peer"])
        for name, lab in files.items():
            json.dumps(lab)
            self.assertEqual(lab["probes"]["outside"], ["203.0.113.10", 80], name)
            self.assertLessEqual({"interface", "networks", "outer", "pages", "names", "up", "down", "dnsOn", "dnsOff"}, set(lab["other"]))
            self.assertTrue(f"exit={lab['internet']['tunnelExits'][0]}".startswith(smoke.TUNNEL_PREFIX["wireguard"]), name)
        self.assertEqual([name for name, lab in files.items() if lab["probes"]["dialled"]], ["tailscale-ras.json"])
        self.assertEqual({lab["kind"] for lab in files.values()}, {"unknown", "tailscale"})
        dialled = files["tailscale-ras.json"]
        self.assertFalse(dialled["probes"]["dialled"].startswith("mastervpn"), "MasterVPN refuses such a name before it looks.")
        hang_up = dialled["other"]["down"][0][-1]
        for name in (dialled["probes"]["dialled"], other_lab.OLD_RAS):
            self.assertIn(f"Remove-VpnConnection -Name {name} ", hang_up)

    def test_the_server_agrees(self, _):
        headscale = other_server.lab
        self.assertEqual((headscale.CONTROL, headscale.PEER_NAME, headscale.CORP_NAME, headscale.PLAIN_NAME),
                         (self.CONTROL, "ovpeer.tail.test", "app.corp.test", f"app.{other_lab.PLAIN_ZONE}"))
        self.assertEqual(headscale.RECORDS["ovpeer"], {"app.corp.test": other_lab.CORP_ADDRESS, "app.plain.test": other_lab.PLAIN_ADDRESS})
        self.assertEqual([other_server.SERVER, other_server.PEER], other_lab.OUTER)

    @contextlib.contextmanager
    def computer(self, traces=((), ()), fails=()):
        """A computer with a DHCP route besides the lab's. Yields its directory and what was done to it."""
        lab, nat = (smoke.LAB_CARD, smoke.LAB_GATEWAY), ("Ethernet", "10.0.2.2")
        active, done, found = {lab: (1, 5), nat: (0, 25)}, [], iter(traces)

        def step(name):
            def run(*_):
                done.append(name)
                if name in fails:
                    raise other_lab.Failure(f"{name} failed")
            return run

        def powershell(script):
            if "Win32_ComputerSystem" in script:
                return "LAB\\user\r\n"
            if script.startswith("Remove-NetRoute"):
                active.pop(nat)
            elif script.startswith("New-NetRoute"):
                active[nat] = (0, 25)
            elif script.startswith("Stop-Service"):
                return "Stopped Manual"
            return ""
        steps = ("check_installer", "install", "try_wireguard", "try_tailscale", "make_task", "remove_tunnel", "uninstall", "delete_folders")
        with tempfile.TemporaryDirectory() as directory:
            folder, hosts, server_file = (Path(directory, name) for name in ("lab", "hosts", "windows-lab.json"))
            hosts.write_bytes(b"10.0.0.1 a.test\r\n")
            server_file.write_text(json.dumps(self.TOLD))
            with mock.patch.multiple(other_lab, LAB=folder, RECORD=folder / "added.json", CONFIG=folder / "wglab0.conf", powershell=powershell,
                                     traces=lambda: list(next(found)), silence_vendor=lambda _: other_lab.change_hosts(other_lab.with_section),
                                     **{name: step(name) for name in steps}), \
                    mock.patch.multiple(other_lab.smoke, HOSTS=hosts, run=lambda *_: "", fetch=lambda *_: smoke.DIRECT_EXIT,
                                        routes=lambda store="ActiveStore": dict(active) if store == "ActiveStore" else {}), \
                    contextlib.redirect_stdout(io.StringIO()) as said:
                yield types.SimpleNamespace(folder=folder, hosts=hosts, active=active, done=done, nat=nat, said=said,
                                            up=lambda: other_lab.up(server_file, {"WireGuard": Path("w"), "Tailscale": Path("t")}))

    def back_as_it_was(self, here):
        self.assertEqual((here.hosts.read_bytes(), here.folder.exists(), here.nat in here.active), (b"10.0.0.1 a.test\r\n", False, True))

    def test_up_and_down(self, _):
        with self.computer() as here:
            here.up()
            self.assertEqual({path.name for path in here.folder.iterdir()}, {"added.json", "wglab0.conf", "unknown.json", "tailscale.json", "tailscale-ras.json"})
            self.assertNotIn(here.nat, here.active)
            self.assertIn(b"log.tailscale.io", here.hosts.read_bytes())
            with self.assertRaisesRegex(other_lab.Failure, "already up"):
                here.up()
            self.assertEqual(other_lab.down(), [])
            self.back_as_it_was(here)

    def test_nothing_is_touched_before_the_checks(self, _):
        for changed, said in (({"fails": ["check_installer"]}, "check_installer failed"), ({"traces": [["service Tailscale"]]}, "could not tell.*service Tailscale")):
            with self.computer(**changed) as here:
                with self.assertRaisesRegex(other_lab.Failure, said):
                    here.up()
                self.back_as_it_was(here)
                self.assertEqual(other_lab.down(), [], "It removes nothing that `up` did not add.")
                self.assertLessEqual(set(here.done), {"check_installer"})

    def test_a_failed_up_is_taken_back(self, _):
        with self.computer(fails=["try_tailscale"]) as here:
            with self.assertRaisesRegex(other_lab.Failure, "try_tailscale failed"):
                here.up()
            self.back_as_it_was(here)

    def test_what_cannot_be_removed_is_said_and_stops_nothing(self, _):
        with self.computer(traces=[[], ["service Tailscale"]], fails=["uninstall"]) as here:
            here.up()
            self.assertEqual(other_lab.down(), ["uninstall failed", "uninstall failed", "service Tailscale"])
            self.assertIn("NOT REMOVED", here.said.getvalue())
            self.assertIn("delete_folders", here.done)
            self.assertIn(here.nat, here.active)
            self.assertTrue((here.folder / "added.json").exists(), "So that down can run again.")


@NOTHING_RUNS
class OtherVpnServer(unittest.TestCase):
    def test_the_client_is_on_the_lab_card_or_in_a_tunnel_of_the_labs_servers(self, _):
        peer, sso = ((HERE.parent / "linux" / name).read_text() for name in ("remote-access-peer.sh", "anyconnect-sso-peer.py"))
        tunnels = {*re.findall(r"^dev (\S+)$", peer, re.M), *re.findall(r"ip link add (\S+) type wireguard", peer),
                   *(f"{prefix}*" for prefix in re.findall(r"^device = (\w+)\$number$", peer, re.M)),
                   *re.findall(r'struct\.pack\("16sH22x", b"(\w+)"', sso)}
        # pppd numbers its interfaces itself.
        self.assertEqual(set(other_server.CLIENT_LINKS), {other_server.NIC, "ppp*"} | tunnels)

    def test_ovpeer_reaches_the_client_alone(self, _):
        chains = {name: [line.strip() for line in rules.strip().splitlines()]
                  for name, rules in re.findall(r"chain (\w+) \{\n(.*?)\n \}", other_server.CONFINED, re.S)}
        for chain, match in (("from_ovpeer", "oifname"), ("to_ovpeer", "iifname")):
            self.assertEqual(chains[chain], [*(f'{match} "{link}" accept' for link in other_server.CLIENT_LINKS), "drop"])
        self.assertEqual(chains["forward"][1:], ['iifname "ovs0" jump from_ovpeer', 'oifname "ovs0" jump to_ovpeer'])

    def test_only_released_files_are_taken(self, _):
        with tempfile.TemporaryDirectory() as directory:
            given, state = Path(directory, "given"), Path(directory, "state")
            given.mkdir()
            state.mkdir()
            (given / "headscale").write_text("under another name")
            with mock.patch.object(other_server, "STATE", state):
                with self.assertRaisesRegex(RuntimeError, "has none of headscale_"):
                    other_server.take(given)
                name = f"tailscale_{other_server.lab.TAILSCALE}_amd64.tgz"
                (given / name).write_text("archive")
                other_server.take(given)
                self.assertEqual([path.name for path in (state / "downloads").iterdir()], [name])

    @unittest.skipUnless(Path("/proc/self/stat").exists(), "needs /proc")
    def test_what_runs(self, _):
        with tempfile.TemporaryDirectory() as directory, mock.patch.multiple(other_server, STATE=Path(directory), CLIENT_FILE=Path(directory, "windows-lab.json")):
            self.assertEqual(other_server.faults(), [*other_server.PROGRAMS, "windows-lab.json"])
            start = Path(f"/proc/{os.getpid()}/stat").read_text().rsplit(")", 1)[1].split()[19]
            Path(directory, "peer.pid").write_text(f"{os.getpid()} {start}")
            Path(directory, "headscale.pid").write_text(f"{os.getpid()} {int(start) + 1}")
            other_server.CLIENT_FILE.touch()
            self.assertEqual(other_server.faults(), ["headscale", "serve-host", "serve-ovpeer"])

    def test_down_removes_the_labs_things_alone(self, _):
        commands = []

        def run(*command, **_):
            commands.append(command)
            return "[]"
        with tempfile.TemporaryDirectory() as directory, mock.patch.multiple(other_server, STATE=Path(directory), run=run), \
                mock.patch.object(other_server.lab, "STATE", Path(directory)):
            for name in ("lab", "windows-lab.json", "headscale.log"):
                Path(directory, name).touch()
            Path(directory, "sysctl.json").write_text('{"net.ipv4.ip_forward": "0"}')
            Path(directory, "downloads").mkdir()
            self.assertEqual(other_server.down(), [])
            self.assertEqual({path.name for path in Path(directory).iterdir()}, {"headscale.log", "downloads"})
        self.assertIn(("sysctl", "-qw", "net.ipv4.ip_forward=0"), commands)
        self.assertFalse([command for command in commands if "flush" in command])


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
                         "remember": lambda facts: asked.append(f"remember {len(facts)}"),
                         "is_link": os.path.islink, **changed}
            with mock.patch.multiple(attacks, **stand_ins), mock.patch.object(attacks.smoke, "request", return_value=off), \
                    mock.patch.object(attacks.installer, "service", return_value={"running": True}), \
                    mock.patch.object(attacks.installer, "service_record", return_value=["OwnDirectory"]), \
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
            self.assertEqual(asked, ["stop", "remember 0", "stop", "remember 1", "unblock", "start"])

    def test_the_network_opens_even_if_the_directory_cannot_be_put_back(self):
        def refuse(*_):
            raise PermissionError("held")
        with self.lab(rename=refuse) as (_, asked):
            with self.assertRaisesRegex(attacks.Failure, "cleaning up: held"), attacks.without_data():
                pass
            self.assertEqual(asked[-2:], ["unblock", "start"])

    def test_which_cases_plant_before_an_installation(self):
        planted, skipped = [name for name in attacks.CASES if name.startswith("planted-")], []
        with mock.patch.object(attacks, "MSI", Path("new.msi")), mock.patch.object(attacks, "lab_token", side_effect=InterruptedError):
            for name in planted:
                try:
                    attacks.CASES[name]()
                except attacks.Skip:
                    skipped.append(name)
                except InterruptedError:
                    pass
        self.assertEqual(skipped, ["planted-children", "planted-held-open", "planted-restore", "planted-kept-by-restore", "planted-unreadable-restore",
                                   "planted-oplock", "planted-old-handle", "planted-taken-setting"])
        self.assertLessEqual({"planted-empty-locked", "planted-locked-directory"}, set(planted) - set(skipped))

    def test_the_record_is_replaced_as_a_whole(self):
        values = {"Lockdown": 1}
        registry = mock.MagicMock()
        registry.DeleteKeyEx.side_effect = lambda *_: values.clear()
        registry.SetValueEx.side_effect = lambda _key, name, _reserved, _kind, value: values.update({name: value})
        with mock.patch.object(attacks, "winreg", registry), \
                mock.patch.object(attacks.installer, "service_record", lambda: sorted(values)):
            attacks.remember(["OwnDirectory"])
            self.assertEqual(values, {"OwnDirectory": 1})
            attacks.remember([])
            self.assertEqual(values, {})
            registry.reset_mock()
            attacks.remember([])
            registry.DeleteKeyEx.assert_not_called()

    def test_the_service_agrees_about_its_record_and_limits(self):
        source = HERE.parents[1] / "crates/service/src/windows"
        record, store, restore = ((source / name).read_text() for name in ("record.rs", "store.rs", "mod.rs"))
        self.assertIn(f'const KEY: &str = r"{attacks.installer.RECORD}";', record)
        limit = int(re.search(r"const LIMIT: Duration = Duration::from_secs\((\d+)\);", store)[1])
        self.assertLess(limit, attacks.START_LIMIT)
        step = int(re.search(r"const RESTORE_STEP_LIMIT: Duration = Duration::from_secs\((\d+)\);", restore)[1])
        self.assertLess(step, attacks.RESTORE_LIMIT)
        hosts = re.search(r"const HOSTS_LIMIT: Duration = Duration::from_secs\((\d+)\);", (source / "ras.rs").read_text())
        self.assertLess(int(hosts[1]), attacks.DISCONNECT_LIMIT)

    def test_the_uninstall_forgets_the_service_record(self):
        root = HERE.parents[1]
        wix = "{http://schemas.microsoft.com/wix/2006/wi}"
        commands = [action.get("ExeCommand") for action in ElementTree.parse(root / "packaging/windows/service-fragment.wxs").iter(wix + "CustomAction")
                    if action.get("Id") == "MasterVPNRestoreNetworking"]
        self.assertEqual(commands, ["windows-restore-networking --uninstall"])
        self.assertIn('["windows-restore-networking", options @ ..] if matches!(options, [] | ["--uninstall"])',
                      (root / "crates/service/src/main.rs").read_text())

    def test_a_start_that_must_fail(self):
        clock = [0.0]

        def start(*states):
            states = iter(states)
            answers = lambda *command: next(states) if command[1] == "query" else ""  # noqa: E731
            with mock.patch.object(attacks.smoke, "run", answers), contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(attacks, "time", types.SimpleNamespace(
                        monotonic=lambda: clock[0], sleep=lambda _: clock.__setitem__(0, clock[0] + 5))):
                attacks.fails_to_start(20)
        start("START_PENDING", "START_PENDING", "STOPPED")
        with self.assertRaisesRegex(attacks.Failure, "the service runs"):
            start("START_PENDING", "RUNNING")
        with self.assertRaisesRegex(attacks.Failure, "has not ended"):
            start(*["START_PENDING"] * 9)

    def test_what_escapes(self):
        pages = ["ERR timed out", "exit=10.201.0.2", "exit=172.31.1.1", "exit=172.31.1.1", ""]
        self.assertEqual(attacks.escaped(pages, "ikev2-eap"), ["", "exit=172.31.1.1"])

    def hosts_oplock(self, held_disconnect="failed", leak=False):
        """The case against a service that only the hosts file's holder can hinder. Returns what happened."""
        state, done = {"phase": "disconnected", "held": False}, []

        def connect(*_, **__):
            done.append("connect, held" if state["held"] else "connect")
            state["phase"] = "failed" if state["held"] else "connected"

        def request(_):
            done.append("disconnect, held" if state["held"] else "disconnect")
            state["phase"] = held_disconnect if state["held"] else "disconnected"

        @contextlib.contextmanager
        def oplock(_token, path):
            self.assertEqual(path, smoke.HOSTS)
            state["held"] = True
            try:
                yield
            finally:
                state["held"] = False

        def status(*_):
            failed = state["phase"] == "failed"
            return {"phase": state["phase"], "failure": "cleanupIncomplete" if failed else None, "cleanupRequired": failed,
                    "session": "a session"}

        def fetch(*_):
            if state["held"] and leak or state["phase"] == "disconnected":
                return smoke.DIRECT_EXIT
            return "exit=10.201.0.2" if state["phase"] == "connected" else "ERR blocked"
        stand_ins = {"prepare": mock.Mock(), "trust": mock.Mock(), "connect": connect, "request": request, "wait": status,
                     "status": status, "fetch": fetch, "leftovers": list, "open_network": lambda: done.append("open")}
        with mock.patch.multiple(attacks.smoke, **stand_ins), mock.patch.object(attacks.tokens, "oplock", oplock), \
                mock.patch.object(attacks, "lab_token", contextlib.nullcontext), mock.patch.object(attacks.socket, "getaddrinfo"), \
                mock.patch.object(attacks.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            try:
                attacks.case_hosts_oplock()
            except attacks.Failure as error:
                done.append(str(error))
        stand_ins["trust"].assert_called_once_with("off")
        return done

    def test_a_held_hosts_file(self):
        self.assertEqual(self.hosts_oplock(), ["connect", "disconnect", "connect, held", "disconnect, held", "disconnect",
                                               "connect", "disconnect, held", "disconnect"])
        for wrong, said in (({"held_disconnect": "disconnected"}, "ended as disconnected"), ({"leak": True}, "is reachable")):
            *_, opened, failure = self.hosts_oplock(**wrong)
            self.assertEqual(opened, "open")
            self.assertIn(said, failure)

    def test_without_the_lab_the_hosts_case_is_skipped(self):
        with mock.patch.object(attacks, "lab_token", contextlib.nullcontext), \
                mock.patch.object(attacks.smoke, "trust", side_effect=AssertionError):
            for reason in (SystemExit("set the time first"), RuntimeError("the lab server did not run")):
                with mock.patch.object(attacks.smoke, "prepare", side_effect=reason), self.assertRaisesRegex(attacks.Skip, "not ready"):
                    attacks.case_hosts_oplock()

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

    def test_a_query_asks_for_its_name(self):
        for name in (sign_in.PAGE_HOST, sign_in.OTHER_HOST, smoke.OTHER):
            asked, query = [], smoke.query(name)
            reply = dns_fixture.response(query, names=asked.append, hosts=lambda _: {1: sign_in.PAGE_ADDRESS})
            self.assertEqual(asked, [name])
            self.assertEqual(query[12:], dns_fixture.question(1, name))
            self.assertEqual(reply[:2] + reply[12:len(query)], query[:2] + query[12:])

    def other_sites(self, before, during, system="ERR timeout"):
        """The case, with the names the network's resolver answers directly before and during the window."""
        page, opened = (sign_in.PAGE_ADDRESS, "tcp", 443), []
        capture = mock.MagicMock()
        capture.return_value.__enter__.return_value.stop.return_value = {page}
        lab = self.lab([], Capture=capture, reaches=lambda *_: False, fetch=lambda _: "ERR", lookup=lambda _: system,
                       replied=lambda server, name: server == smoke.OWN_DNS and name in (during if opened else before))
        this = sign_in.Attempt(lab, None)
        with mock.patch.multiple(this, create=True, waiting=mock.Mock(), open_page=lambda: opened.append(True), disconnect=mock.Mock(),
                                 queries=lambda: [], reached=lambda: [f"{sign_in.PAGE_ADDRESS}:443"],
                                 visit=lambda host=sign_in.PAGE_HOST, address=None: "loaded" if host == sign_in.PAGE_HOST else "nothing"), \
                mock.patch.object(sign_in.socket, "socket"), mock.patch("builtins.print"):
            try:
                sign_in.case_other_sites(this)
            finally:
                self.assertEqual(this.waiting.called, len(before) == 2)

    def test_the_networks_resolver_answers_before_the_window_and_not_during_it(self):
        both = [sign_in.PAGE_HOST, sign_in.OTHER_HOST]
        self.other_sites(both, [])
        for before in ([], both[:1], both[1:]):
            with self.subTest(before=before), self.assertRaisesRegex(smoke.Failure, "nothing is proven"):
                self.other_sites(before, [])
        for name in both:
            with self.subTest(during=name), self.assertRaisesRegex(smoke.Failure, f"answered this program itself for .*{name}"):
                self.other_sites(both, [name])
        with self.assertRaisesRegex(smoke.Failure, "answered by system DNS"):
            self.other_sites(both, [], system=smoke.OTHER_ADDRESS)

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
    def test_how_long_a_silent_server_is_shown_as_connected(self):
        def lab(*phases, protection="enforcing", retries=0):
            shown = [{"phase": phase, "failure": None, "protection": protection, "retryCount": retries} for phase in phases]
            return mock.Mock(status=mock.Mock(side_effect=shown), expect=expect)

        def expect(condition, message):
            if not condition:
                raise AssertionError(message)

        with mock.patch.object(anyconnect.time, "monotonic", mock.Mock(side_effect=itertools.count(step=10))), \
                mock.patch.object(anyconnect.time, "sleep"):
            self.assertEqual(anyconnect.reconnecting_after(lab("connected", "connected", "reconnecting"), 75), 30)
            self.assertIsNone(anyconnect.reconnecting_after(lab(*["connected"] * 7), 75))
            for wrong in (lab("failed"), lab("reconnecting", protection="blocking"), lab("reconnecting", retries=1)):
                with self.assertRaises(AssertionError):
                    anyconnect.reconnecting_after(wrong, 75)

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
        for file, texts in ((plan, (anyconnect.HELPER_SID, "has other privileges")), (engine, (f'"{anyconnect.ADAPTER}"',)),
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
            anyconnect.LOG.write_bytes(b"before\n")
            size = anyconnect.log_size()
            anyconnect.LOG.write_bytes(b"before\nafter\n")
            self.assertEqual(anyconnect.log_since(size), "after\n")
            anyconnect.LOG.write_bytes(b"new\n")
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


# What reach.c takes from Winsock, by the names of this computer's sockets. Its exit status has more bits than one has here.
WINSOCK = """
#include <errno.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int SOCKET, WSADATA;
#define INVALID_SOCKET (-1)
#define WSAEWOULDBLOCK EINPROGRESS
#define MAKEWORD(low, high) ((low) | (high) << 8)
#define WSAStartup(version, data) (*(data) = 0)
#define WSAGetLastError() errno
#define ioctlsocket ioctl
#define closesocket close
"""
PRINTED = """
#include <stdio.h>
int probe(int count, char **arguments);
int main(int count, char **arguments) { return printf("%d", probe(count, arguments)) < 0; }
"""


class Reach(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cc"), "needs a C compiler")
    def test_what_is_reached(self):
        with tempfile.TemporaryDirectory() as directory:
            for name, text in (("winsock2.h", WINSOCK), ("ws2tcpip.h", ""), ("main.c", PRINTED)):
                Path(directory, name).write_text(text)
            built = Path(directory, "reach")
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", directory, "-Dmain=probe", "-c", reach.SOURCE, "-o", f"{built}.o"], check=True)
            subprocess.run(["cc", "-o", built, f"{built}.o", Path(directory, "main.c")], check=True)

            def status(*targets):
                return int(subprocess.run([built, *targets], capture_output=True, text=True, check=True).stdout)

            asked = []

            def resolve():
                """The lab's resolver, which leaves what is not one well-formed query without an answer."""
                while True:
                    query, sender = resolver.recvfrom(512)
                    reply = dns_fixture.response(query, names=asked.append)
                    if reply and reply[12:].startswith(query[12:]):
                        resolver.sendto(reply, sender)

            with anyconnect.loopback() as (tcp, udp), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as resolver:
                silent.bind(("127.0.0.1", 0))
                resolver.bind(("127.0.0.1", 0))
                threading.Thread(target=resolve, daemon=True).start()
                self.assertEqual(status(f"udp:127.0.0.1:{resolver.getsockname()[1]}"), reach.STARTED + 1, "the resolver did not understand the query")
                self.assertEqual(asked, [dns_fixture.NAME])
                with socket.create_server(("127.0.0.1", 0)) as closed:
                    nobody = closed.getsockname()[1]
                targets = [tcp, f"tcp:127.0.0.1:{nobody}", udp, f"udp:127.0.0.1:{nobody}", f"udp:127.0.0.1:{silent.getsockname()[1]}"]
                self.assertEqual(reach.outcome(status(*targets), targets), dict(zip(targets, (True, False, True, False, False))))
                self.assertEqual(status(*[tcp] * 8), reach.STARTED + 0xFF)
                for wrong in ([], [tcp] * 9, ["icmp:127.0.0.1:1"], ["tcp:1"], ["tcp:localhost:1"]):
                    self.assertIsNone(reach.outcome(status(*wrong), wrong), wrong)

    def test_a_program_that_did_not_run_proves_nothing(self):
        # Its own errors, a missing DLL, one that did not start, the harness's own timeout, stopped after the time.
        for status in (0, 1, 2, 3, 0xC0000135, 0xC0000142, -1, None):
            self.assertIsNone(reach.outcome(status, ["tcp:127.0.0.1:1"]))
            lab = types.SimpleNamespace(expect=smoke.expect, run_status=lambda *_, status=status, **__: (status, ""))
            with self.assertRaisesRegex(smoke.Failure, "nothing is proven"), mock.patch.object(smoke.tokens, "run", return_value=status):
                anyconnect.tries(lab, "token" if status is None else None, ["tcp:127.0.0.1:1"], program=Path("reach.exe"))

    @unittest.skipUnless(os.name == "posix", "its compiler is a shell script")
    def test_it_is_compiled_when_it_changed(self):
        with tempfile.TemporaryDirectory() as directory:
            source, gcc = Path(directory, "reach.c"), Path(directory, "gcc")
            source.write_text("one")
            gcc.write_text('#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\necho built >> "$2"\n')
            gcc.chmod(0o755)
            with mock.patch.object(reach, "SOURCE", source), mock.patch.dict(os.environ, MASTERVPN_LAB_GCC=str(gcc)):
                built = reach.program()
                self.assertEqual((reach.program(), built.read_text()), (built, "built\n"))
                os.utime(source, (built.stat().st_mtime + 5,) * 2)
                self.assertEqual(reach.program().read_text(), "built\n" * 2)
                gcc.write_text("#!/bin/sh\necho 'reach.c:1: error' >&2\nexit 1\n")
                built.unlink()
                with self.assertRaisesRegex(RuntimeError, "does not compile: reach.c:1: error"):
                    reach.program()
            with mock.patch.object(reach, "TOOLS", Path(directory)), mock.patch.dict(os.environ):
                os.environ.pop("MASTERVPN_LAB_GCC", None)
                with self.assertRaisesRegex(RuntimeError, "needs a compiler"):
                    reach.compiler()

    def test_who_is_privileged(self):
        def privileged(user, *groups, elevated=False):
            return smoke.tokens.privileged(smoke.tokens.Identity(user, list(groups), []), elevated)
        user, users, administrators = "S-1-5-21-1-2-3-1001", ("S-1-5-32-545", 0x7), "S-1-5-32-544"
        self.assertIsNone(privileged(user, users))
        self.assertIsNone(privileged(anyconnect.HELPER_SID, users))
        # The filtered token of an administrator: the group is there only to deny.
        self.assertIsNone(privileged(user, users, (administrators, 0x10)))
        self.assertIn("administrators", privileged(user, users, (administrators, 0xF)))
        self.assertIn("elevated", privileged(user, users, elevated=True))
        self.assertIn("S-1-5-18", privileged("S-1-5-18"))

    def test_the_helpers_program_is_put_back(self):
        with tempfile.TemporaryDirectory() as directory:
            installed, probe = Path(directory, anyconnect.PROGRAM), Path(directory, "reach.exe")
            installed.write_text("helper")
            probe.write_text("probe")
            with self.assertRaises(smoke.Failure), anyconnect.in_place_of(installed, probe) as program:
                self.assertEqual((program, program.read_text()), (installed, "probe"))
                raise smoke.Failure("reached")
            self.assertEqual(installed.read_text(), "helper")
            self.assertEqual({path.name for path in Path(directory).iterdir()}, {anyconnect.PROGRAM, "reach.exe"})
            Path(directory, "openconnect-helper.kept").write_text("helper")
            with self.assertRaisesRegex(RuntimeError, "restore it: move /y"), anyconnect.in_place_of(installed, probe):
                self.fail("it went on")
            self.assertEqual(installed.read_text(), "helper")

    def test_the_confinement_case(self):
        """Its verdict for what the two programs reach, the rest of the lab left out."""
        inside, own = f"tcp:{smoke.RESOLVER}:8080", f"tcp:{smoke.SERVER}:{anyconnect.MAIN}"

        def verdict(plain, in_place, unreached=None):
            def tries(_, token, targets, program=None):
                if token != "helper":
                    return {target: token is not None or target != unreached for target in targets}
                return {target: target.split(":")[1] == "127.0.0.1" and "loopback" in found or target in found
                        for found in [in_place if program else plain] for target in targets}

            def nothing(*_, **__):
                return contextlib.nullcontext("nothing")
            lab = types.SimpleNamespace(**{**vars(smoke), "server": nothing, "connected": nothing, "lab_user": nothing, "running_helper": nothing,
                                           "powershell": lambda _: anyconnect.PROGRAM})
            account = smoke.tokens.Identity(anyconnect.HELPER_SID, [], [anyconnect.HELPER_SID, anyconnect.WRITE_RESTRICTED])
            with mock.patch.multiple(anyconnect, tries=tries, works=nothing, done=nothing, helper_token=lambda _: contextlib.nullcontext("helper"), in_place_of=nothing,
                                     running_helper=lambda _: 1), \
                    mock.patch.multiple(smoke.tokens, log_on=nothing, owned=nothing, identity=lambda _: account), \
                    mock.patch.object(reach, "program"), mock.patch.object(anyconnect.time, "sleep"), mock.patch("builtins.print"):
                anyconnect.case_confinement(lab, "anyconnect")

        verdict({"loopback"}, {"loopback", own})
        for found, message in (((set(), {"loopback", own}), "own path .* does not reach"),
                               (({"loopback"}, {"loopback"}), f"helper's program .* does not reach .*{own}"),
                               (({"loopback", own}, {"loopback", own}), f"own path .* reached .*{own}"),
                               (({"loopback"}, {"loopback", own, inside}), f"helper's program .* reached .*{inside}"),
                               *((({"loopback"}, {"loopback", own}, target), f"LocalSystem does not reach {target}, so nothing is proven") for target in
                                 (own, "tcp:203.0.113.10:80", f"udp:{smoke.SERVER}:{anyconnect.ECHO_PORT}", f"udp:{smoke.OWN_DNS}:53"))):
            with self.subTest(message), self.assertRaisesRegex(smoke.Failure, message):
                verdict(*found)


class Harness(unittest.TestCase):
    def test_what_ssh_remarks_is_no_answer(self):
        script = "import sys; print('1766600000'); print('Warning: Permanently added', file=sys.stderr); sys.exit(int(sys.argv[1]))"
        with mock.patch.object(smoke, "SSH", [sys.executable, "-c", script]):
            self.assertEqual(smoke.server("0").strip(), "1766600000")
            with self.assertRaisesRegex(RuntimeError, "Permanently added"):
                smoke.server("3")

    def test_every_script_finds_its_modules_without_its_folder_on_the_path(self):
        # Windows' embeddable Python does not add it; -I leaves it out here.
        start = ("import runpy, sys, types; sys.modules.setdefault('winreg', types.ModuleType('winreg')); "
                 "sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')")
        for name in ("remote-access-smoke.py", "boot-smoke.py", "installer-smoke.py", "local-attacks-smoke.py", "other-vpn-matrix.py", "other-vpn-lab.py"):
            done = subprocess.run([sys.executable, "-I", "-c", start, HERE / name, "--help"], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, f"{name}: {done.stderr}")

    def test_the_files_beside_it(self):
        listed = subprocess.run([sys.executable, HERE / "remote-access-smoke.py", "--files"], capture_output=True, text=True, check=True).stdout.split()
        names = {Path(path).name for path in listed}
        for path in map(Path, listed):
            needed = {f"{module}.py" for module in re.findall(r"^\s*(?:import|from) (\w+)", path.read_text(), re.MULTILINE)}
            self.assertLessEqual({name for name in needed if any((HERE.parent / place / name).exists() for place in ("windows", "linux"))}, names, path)
        with tempfile.TemporaryDirectory() as directory:
            for path in map(Path, listed):
                if path.name != "reach.c":
                    Path(directory, path.name).write_bytes(path.read_bytes())
            command = [sys.executable, Path(directory, "remote-access-smoke.py"), "--list"]
            done = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(done.returncode, 1)
            self.assertRegex(done.stderr, "lacks reach.c: copy every file")
            Path(directory, "reach.c").write_bytes((HERE / "reach.c").read_bytes())
            self.assertEqual(subprocess.run(command, capture_output=True).returncode, 0)


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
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

    @unittest.skipUnless(shutil.which("openssl"), "needs openssl")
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


forward = load("forward-smoke")


class Forwarding(unittest.TestCase):
    def test_only_an_unconditional_block_of_that_guard_counts(self):
        def block(layer, provider=wfp.GUARD, conditions="", **fields):
            whole = wfp_filter(layer=layer, provider=provider, **fields)
            return re.sub(r"<filterCondition .*</filterCondition>", f"<filterCondition>{conditions}</filterCondition>", whole)
        v4, v6 = sorted(wfp.FORWARD_LAYERS)
        listed = [block(v4), block(v6, provider=wfp.LOCKDOWN), block(v6, action="FWP_ACTION_PERMIT"),
                  block(v6, conditions="<item><fieldKey>X</fieldKey></item>"), block("FWPM_LAYER_ALE_AUTH_CONNECT_V6")]
        found = wfp.parse(wfp_state(*listed))
        self.assertEqual(wfp.forward_blocks(found, wfp.GUARD), {v4})
        self.assertEqual(wfp.forward_blocks(found, wfp.LOCKDOWN), {v6})
        self.assertEqual(wfp.forward_blocks(wfp.parse(wfp_state(*listed, block(v6))), wfp.GUARD), wfp.FORWARD_LAYERS)

    def test_silence_proves_nothing_unless_packets_pass_without_a_guard(self):
        nothing = dict.fromkeys(forward.PACKETS, [])
        blocks = [wfp.Filter("block", wfp.GUARD, layer, "FWP_ACTION_BLOCK", False, 7, "") for layer in wfp.FORWARD_LAYERS]
        with mock.patch.object(forward.smoke, "filters", lambda: blocks), contextlib.redirect_stdout(io.StringIO()):
            with mock.patch.object(forward, "forwarded", lambda: nothing):
                forward.held("blocked", wfp.GUARD)
                with self.assertRaisesRegex(forward.Failure, "proves nothing"):
                    forward.passes("open")
                with self.assertRaisesRegex(forward.Failure, "alone"):
                    forward.held("blocked", wfp.LOCKDOWN)
            with mock.patch.object(forward, "forwarded", lambda: {**nothing, "internet": ["enp0s8"]}):
                forward.passes("open")
                with self.assertRaisesRegex(forward.Failure, "forwarded"):
                    forward.held("blocked", wfp.GUARD)

    def test_the_server_runs_what_it_is_sent(self):
        compile(forward.SENDER, "sender", "exec")


if __name__ == "__main__":
    unittest.main()
