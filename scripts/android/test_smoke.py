#!/usr/bin/env python3
"""Offline checks of the Android smoke test: what it reads from a device, what it refuses, what it puts
back, and a rehearsal against fake_adb.py, a stand-in for the server and one for the app's window. None of
it shows that a real device prints or does the same."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import device
from device import Refused
from host_side import Listener, PeerError, WireGuardPeer, free_udp_port
import smoke
from webview import PageError

FIXTURES = HERE.parents[1] / "tests/fixtures/android"
# Counts in the file that fake_adb.py writes; the file is there while it runs.
PEER = """#!/usr/bin/env python3
import json, pathlib, sys
file = pathlib.Path(__file__).with_name("peer.json")
file.write_text("{}")
pathlib.Path(sys.argv[1], "client.conf").write_text("PrivateKey = secret")
print("ready", flush=True)
for _ in sys.stdin:
    counts = json.loads(file.read_text())
    print(json.dumps([{"to": key.split()[0], "protocol": int(key.split()[1]), "packets": n} for key, n in counts.items()]), flush=True)
file.unlink()
"""


def fixture(name):
    return (FIXTURES / name).read_text()


class Readers(unittest.TestCase):
    def test_the_vpn_among_the_networks(self):
        # Android 10 tells neither the address nor the MTU.
        for name, addresses, mtu in (("full", {"198.51.100.2/32"}, 1380), ("android10", set(), 0)):
            [vpn] = device.vpn_networks(fixture(f"connectivity-{name}.txt"))
            self.assertEqual((vpn.interface, vpn.addresses, vpn.dns, vpn.mtu), ("tun0", addresses, ("198.51.100.1",), mtu))
            self.assertEqual((vpn.carried, vpn.refused), ({"0.0.0.0/0", "198.51.100.2/32"}, {"::/0"}))
        [vpn] = device.vpn_networks(fixture("connectivity-names.txt"))
        self.assertEqual((vpn.dns, vpn.carried, vpn.refused), (("198.18.0.1",), {"198.18.0.0/15", "198.51.100.1/32"}, set()))

    def test_no_vpn_and_a_vpn_told_twice(self):
        self.assertEqual(device.vpn_networks(fixture("connectivity-none.txt")), [])
        self.assertEqual(device.vpn_networks(""), [])
        self.assertEqual(len(device.vpn_networks(fixture("connectivity-full.txt") * 2)), 1)

    def test_lists_may_be_empty(self):
        text = fixture("connectivity-full.txt").replace("[ /198.51.100.1 ]", "[ ]").replace("[ 198.51.100.2/32 ]", "[]")
        [vpn] = device.vpn_networks(text)
        self.assertEqual((vpn.dns, vpn.addresses), ((), set()))

    def test_devices(self):
        text = "* daemon not running; starting now at tcp:5037\nList of devices attached\nemulator-5554\tdevice\nR5\tno permissions (user in no group)\n\n"
        self.assertEqual(device.attached(text), {"emulator-5554": "device", "R5": "no permissions (user in no group)"})
        self.assertEqual(device.attached("List of devices attached\n\n"), {})

    def test_the_consent(self):
        for text, mode in (("No operations.\nDefault mode: ignore\n", "default"), ("ACTIVATE_VPN: allow; time=+1h2m ago\n", "allow"),
                           ("Uid mode: ACTIVATE_VPN: ignore\n", "default"), ("ACTIVATE_VPN: ignore\n", "ignore")):
            self.assertEqual(device.consent_mode(text), mode, text)

    def test_permissions(self):
        asks = "    requested permissions:\n      android.permission.INTERNET\n      a.b.C\n"
        self.assertIs(device.is_granted(asks + "      a.b.C: granted=true, flags=[]\n", "a.b.C"), True)
        self.assertIs(device.is_granted(asks + "      a.b.C: granted=false\n", "a.b.C"), False)
        self.assertIs(device.is_granted(asks, "a.b.C"), False)
        self.assertIsNone(device.is_granted(asks, "a.b"))

    def test_pings(self):
        for text, count in (("3 packets transmitted, 3 received, 0% packet loss", 3), ("3 packets transmitted, 0 received, +3 errors, 100% packet loss", 0),
                            ("3 packets transmitted, 2 packets received", 2), ("ping: unknown host x", 0)):
            self.assertEqual(device.answered(text), count, text)
        self.assertEqual(device.pinged_address("PING peer.smoke.example (198.18.0.2) 56(84) bytes of data."), "198.18.0.2")
        self.assertIsNone(device.pinged_address("ping: unknown host peer.smoke.example"))

    def test_the_button_of_the_vpn_dialog(self):
        xml = fixture("vpn-dialog.xml")
        self.assertEqual(device.button_centre(xml, "android:id/button3", device.VPN_DIALOGS), (210, 1563))
        self.assertIsNone(device.button_centre(xml, "android:id/button3", "com.android.settings"))
        self.assertIsNone(device.button_centre("", "android:id/button3", device.VPN_DIALOGS))

    def test_devtools_sockets(self):
        text = "0: 00000002 0 00010000 1 1 38177 @webview_devtools_remote_4242\n0: 2 0 0 1 1 1 @webview_devtools_remote_42420\n0: 2 0 0 1 1 1 @chrome_devtools_remote\n"
        self.assertEqual(device.devtools_sockets(text), {4242, 42420})


class Undoing(unittest.TestCase):
    def test_the_last_change_first_and_all_of_them(self):
        done, undo = [], device.Undo()
        undo.add("one", lambda: done.append(1))
        undo.add("two", lambda: 1 / 0)
        undo.add("three", lambda: done.append(3))
        self.assertEqual(undo.run(), ["two: division by zero"])
        self.assertEqual((done, undo.run()), ([3, 1], []))


class HostSide(unittest.TestCase):
    def test_the_listener_tells_what_came(self):
        listener = Listener("127.0.0.1")
        self.addCleanup(listener.close)
        with socket.create_connection(("127.0.0.1", listener.port), timeout=5) as connection:
            connection.sendall(b"knock\n")
            self.assertEqual(connection.recv(16), b"heard\n")
        self.assertEqual((listener.take(), listener.take()), (["knock"], []))

    @unittest.skipUnless(smoke.PEER.exists(), "The example smoke_peer is not built")
    def test_the_real_server_comes_back_as_the_same_and_ends_by_itself(self):
        with tempfile.TemporaryDirectory() as folder:
            peer = WireGuardPeer(smoke.PEER, folder, free_udp_port(), "10.0.2.2:51820")
            peer.start()
            self.addCleanup(peer.stop)
            profile, process = peer.profile(), peer.process
            self.assertIn("Endpoint = 10.0.2.2:51820", profile)
            self.assertEqual(peer.arrived(), {})
            for file in Path(folder).iterdir():
                self.assertEqual(file.stat().st_mode & 0o777, 0o600, file)
            peer.stop()
            self.assertEqual(process.returncode, 0)
            peer.start()
            self.assertEqual(peer.profile(), profile)

    def test_a_server_that_does_not_start_or_ends_is_told(self):
        with self.assertRaisesRegex(PeerError, "did not start"):
            WireGuardPeer("/bin/true", "/nonexistent", 1, "x").start()


class FakeApp:
    """The app's window and controller: sessions are what fake_adb.py says of the VPN."""
    lab, wrong = None, None

    def __init__(self, page):
        self.page, self.failure, self.gone, self.profiles = page, None, 0, []

    def wait_drawn(self):
        return "Overview"

    def import_profile(self, text, name):
        assert text == "PrivateKey = secret"
        self.profiles.append(name)
        return name

    def delete_profile(self, profile):
        assert not self.page.close.called, "The page is closed"
        self.lab.change(deleted=profile)

    def has_routing_map(self):
        return self.lab.state().get("map", False)

    def route_name(self, name):
        self.lab.change(map=self.wrong != "forgets the map")

    def remove_routing_map(self):
        assert not self.page.close.called, "The page is closed"
        self.lab.change(map=False)

    def connect(self, name, traffic="profile"):
        if traffic == "map" and self.lab.state()["settings"].get("private_dns_mode") == "hostname":
            self.failure = "privateDns"
        else:
            self.lab.change(vpn="names" if traffic == "map" else "full")

    def disconnect(self):
        if self.wrong != "stays connected":
            self.lab.change(vpn=None)

    def clear_failure(self):
        self.failure = None

    def end_session(self):
        self.lab.change(vpn=None)

    def status(self):
        vpn, there = self.lab.state()["vpn"], (self.lab.folder / "peer.json").exists()
        phase = "failed" if self.failure else "disconnected" if not vpn else "connected" if there else "reconnecting"
        protection = {"failed": "off", "disconnected": "off", "connected": "enforcing", "reconnecting": "blocking"}[phase]
        if phase == "reconnecting" and self.wrong == "opens up":
            protection = "off"
        return {"phase": phase, "protection": protection, "failure": self.failure, "session": {"id": "1"} if vpn or self.failure else None,
                "history": {"events": [{"phase": phase, "failure": "peerUnreachable"}]}}

    def wait_phase(self, phases, timeout, watch=lambda status: None):
        for _ in range(3):
            status = self.status()
            if status["phase"] in phases:
                return status
            watch(status)
        raise PageError(f"Still {status['phase']}.")

    def wait_shown(self, phase, protection):
        assert self.status()["protection"] == protection


class Lab:
    """A directory with a fake adb, a stand-in for the server and an APK."""

    def __init__(self, folder):
        self.folder, self.adb = Path(folder), Path(folder, "adb")
        shutil.copy(HERE / "fake_adb.py", self.adb)
        self.adb.chmod(0o755)
        self.peer, self.apk = self.folder / "peer", self.folder / "app.apk"
        self.peer.write_text(PEER)
        self.peer.chmod(0o755)
        with zipfile.ZipFile(self.apk, "w") as apk:
            apk.writestr("lib/x86_64/libapp.so", "")
        self.initial = {"fixtures": str(FIXTURES), "devices": {"emulator-5554": "device"}, "emulator": "1", "sdk": "34", "abis": "x86_64,arm64-v8a",
                        "dialogs": True, "installed": False, "granted": False, "consent": None, "settings": {}, "forwards": 0, "forward_seconds": 0, "running": False,
                        "vpn": None, "dialog": False, "ipv6": True, "leak": None, "refuses_install": False, "calls": [], "unknown": []}
        self.write(self.initial)

    def state(self):
        return json.loads((self.folder / "device.json").read_text())

    def write(self, state):
        (self.folder / "device.json").write_text(json.dumps(state))

    def change(self, **changes):
        self.write(self.state() | changes)

    def arguments(self, *more):
        return ["--adb", str(self.adb), "--peer", str(self.peer), "--apk", str(self.apk), "--output", str(self.folder / "evidence"), *more]


class WithLab(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.lab = Lab(folder.name)
        handler = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
        self.addCleanup(signal.signal, signal.SIGINT, handler[1])
        self.addCleanup(signal.signal, signal.SIGTERM, handler[0])

    def smoke(self, *more, wrong=None):
        """The exit status and what was printed."""
        def new_page(port):
            return mock.Mock(evaluate=lambda function: "visible" if "visibility" in function else "page", screenshot=lambda: b"PNG")

        times = {"STEADY_SECONDS": 0, "GONE_SECONDS": 0.5}
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out), mock.patch.multiple(smoke, PhoneApp=FakeApp, **times), \
                mock.patch.multiple(FakeApp, lab=self.lab, wrong=wrong), mock.patch.object(smoke.Smoke, "find_page", side_effect=new_page):
            code = smoke.main(self.lab.arguments(*more))
        return code, out.getvalue()


class Refusals(WithLab):
    def refused(self, why, *more, **changes):
        self.lab.write(self.lab.initial | changes)
        code, out = self.smoke(*more)
        self.assertEqual(code, 2, out)
        self.assertRegex(out, why)
        self.assertEqual(self.lab.state() | {"calls": []}, self.lab.initial | changes, "Something was changed")

    def test_the_devices(self):
        self.refused("No device is attached", devices={})
        self.refused("2 devices are attached", devices={"a": "device", "b": "device"})
        self.refused("c is not attached", "--serial", "c")
        self.refused("is unauthorized", devices={"a": "unauthorized"})
        self.refused("over the network", devices={"192.0.2.7:5555": "device"})

    def test_what_the_device_is(self):
        self.refused("API level 28", sdk="28")
        self.refused("for x86_64, the device runs arm64-v8a, armeabi-v7a.*--target aarch64", abis="arm64-v8a,armeabi-v7a")
        self.refused("for x86_64, the device runs armeabi-v7a, armeabi.*--target armv7", abis="armeabi-v7a,armeabi")
        self.refused("no com.android.vpndialogs", dialogs=False)
        self.refused("A VPN is up", vpn="full")
        self.refused("always-on VPN", settings={"always_on_vpn_app": "org.example.vpn"})
        self.refused("A phone needs --host-address", emulator="")
        self.refused("takes an IPv4 address", "--host-address", "here")

    def test_what_is_missing_on_this_computer(self):
        self.refused("There is no .*missing.apk", "--apk", "missing.apk")
        self.refused("There is no .*missing-peer.*cargo build", "--peer", "missing-peer")
        self.refused("not an APK", "--apk", str(self.lab.peer))
        self.refused("There is no adb at", "--adb", "/nonexistent/adb")

    def test_adb_is_found_on_the_path_or_in_the_sdk(self):
        sdk = self.lab.folder / "sdk"
        (sdk / "platform-tools").mkdir(parents=True)
        shutil.copy(self.lab.adb, sdk / "platform-tools/adb")
        with mock.patch.dict(os.environ, PATH=str(self.lab.folder)):
            self.assertEqual(device.find_adb(None, str(sdk)), str(self.lab.adb))
        with mock.patch.dict(os.environ, PATH="/nonexistent"):
            self.assertEqual(device.find_adb(None, str(sdk)), str(sdk / "platform-tools/adb"))
            with self.assertRaisesRegex(Refused, "adb was not found"):
                device.find_adb(None, None)


class Rehearsal(WithLab):
    def assert_restored(self, **but):
        """Everything as before, and nothing sent that the fake device does not know."""
        expected = self.lab.initial | but
        self.assertEqual({key: value for key, value in self.lab.state().items() if key in expected} | {"calls": []}, expected)
        self.assertFalse((self.lab.folder / "peer.json").exists(), "The server still runs")

    def test_every_check_passes_and_the_device_is_as_before(self):
        code, out = self.smoke("--names", "--private-dns")
        self.assertEqual(code, 0, out)
        self.assertNotIn("SKIP", out)
        self.assertNotIn("secret", out)
        self.assertIn("a session with a name is refused", out)
        self.assert_restored()

    def test_an_app_that_was_there_keeps_its_place(self):
        self.lab.initial |= {"installed": True, "consent": "ignore", "granted": True}
        self.lab.write(self.lab.initial)
        code, out = self.smoke("--names")
        self.assertEqual(code, 0, out)
        self.assert_restored()
        self.assertTrue(self.lab.state()["deleted"].startswith("Smoke test "))
        self.assertIs(self.lab.state()["map"], False)

    def test_keep_leaves_the_app_without_the_profile(self):
        code, out = self.smoke("--keep")
        self.assertEqual(code, 0, out)
        self.assert_restored(installed=True)
        self.assertIn("deleted", self.lab.state())

    def test_private_dns_of_the_user_is_respected_and_ipv6_may_be_missing(self):
        self.lab.initial |= {"ipv6": False, "settings": {"private_dns_mode": "hostname", "private_dns_specifier": "dns.example"}}
        self.lab.write(self.lab.initial)
        code, out = self.smoke("--names", "--private-dns")
        self.assertEqual((code, out.count("[SKIP]")), (0, 2), out)
        self.assert_restored()

    def failing(self, why, *more, wrong=None, **changes):
        self.lab.initial |= changes
        self.lab.write(self.lab.initial)
        code, out = self.smoke(*more, wrong=wrong)
        self.assertEqual(code, 1, out)
        self.assertRegex(out, r"\[FAIL\] .*" + why)
        self.assertNotIn("Every check passed", out)
        self.assert_restored()
        evidence = {file.name for file in (self.lab.folder / "evidence").iterdir()}
        self.assertIn("smoke.log", evidence)
        return evidence

    def test_a_leak_in_the_full_tunnel_fails(self):
        evidence = self.failing("does not leave outside the tunnel", leak="always")
        self.assertLessEqual({"screen.png", "page.png", "page.txt", "status.json", "logcat.txt", "crash.txt", "vpn.txt"}, evidence)

    def test_a_leak_while_the_server_is_gone_fails(self):
        self.failing("left outside", leak="server gone")

    def test_protection_that_goes_off_between_attempts_fails(self):
        self.failing("protection is off", wrong="opens up")

    def test_a_session_that_does_not_end_fails(self):
        self.failing("Still connected", wrong="stays connected")

    def test_a_map_that_is_lost_with_the_process_fails(self):
        self.failing("still there after the app's process ended", "--names", wrong="forgets the map")

    def test_a_refused_installation_is_told(self):
        self.failing("INSTALL_FAILED_INSUFFICIENT_STORAGE", refuses_install=True)


class Interrupted(WithLab):
    def test_sigterm_cleans_up(self):
        """In a process of its own, at the point where it waits for the page that the fake device does not have."""
        self.terminate_after_forward()

    def test_sigterm_before_adb_told_the_port_cleans_up(self):
        self.lab.initial |= {"forward_seconds": 1}
        self.lab.write(self.lab.initial)
        self.terminate_after_forward()

    def terminate_after_forward(self):
        process = subprocess.Popen([sys.executable, str(HERE / "smoke.py"), *self.lab.arguments()], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        deadline = time.monotonic() + 20
        while not (self.lab.folder / "device.json").read_text().count("forward tcp:0") and time.monotonic() < deadline:
            time.sleep(0.05)
        process.terminate()
        out, _ = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 1, out)
        self.assertIn("[FAIL] KeyboardInterrupt", out)
        self.assertEqual(self.lab.state() | {"calls": []}, self.lab.initial)


if __name__ == "__main__":
    unittest.main()
