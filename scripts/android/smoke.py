#!/usr/bin/env python3
"""End-to-end smoke test of the Android app on an emulator, or a phone over USB, that is already running.

    scripts/android/build.sh --debug --apk --target x86_64
    cargo build -p pyxis-service --features mobile --example smoke_peer --locked
    python3 scripts/android/smoke.py

It installs the debug APK, starts the app, imports a WireGuard profile through its window and connects
to a server on this computer, which needs no root. It checks what the app says, what Android says of the
VPN, and what arrives at the server and outside the tunnel: while connected, while the server is gone,
after it is back, after Disconnect and after the system took the VPN away.

It has passed on an emulator with Android 14 and on a phone with Android 10. Its parts are tested without one
(test_smoke.py, test_webview.py).

It never creates, starts or stops an emulator. On the device it changes these, and puts them back:
the app (an installed one is replaced and stays, with its data; otherwise it is removed unless --keep is
given), its VPN consent and notification permission, a profile and with --names or --private-dns a
routing map in it, an adb forward, and with --private-dns the device's Private DNS. It also turns the
screen on. An adb server that adb started for this keeps running.

A phone cannot use the emulator's way to this computer (10.0.2.2), and `adb reverse` carries no UDP. It
needs --host-address: this computer's address in a network that both are in, with its firewall open for
the ports that the test prints.

Exit status: 0 only if every check passed, 1 after a failed one, 2 if the device, the APK or the call
is not one it can run with."""
import argparse
import contextlib
import functools
import ipaddress
import os
from pathlib import Path
import secrets
import shlex
import signal
import sys
import tempfile
import time
import traceback

import device
from device import DeviceError, PACKAGE, Refused
from host_side import ICMP, TCP, Listener, PeerError, WireGuardPeer, free_udp_port
from phone_app import PhoneApp
from webview import Page, PageError

ROOT = Path(__file__).resolve().parents[2]
APKS = ROOT / "apps/desktop/src-tauri/gen/android/app/build/outputs/apk"
APK = APKS / "universal/debug/app-universal-debug.apk"
PEER = ROOT / "target/debug/examples/smoke_peer"
# How an emulator reaches this computer's loopback, by Android's documentation and by QEMU's (slirp).
EMULATOR_HOST, EMULATOR_HOST_V6 = "10.0.2.2", "fec0::2"
# Of crates/service/examples/smoke_peer/peer.rs.
CLIENT, SERVER, NAMED, NAME, MTU = "198.51.100.2/32", "198.51.100.1", "198.51.100.9", "peer.smoke.example", 1380
# Of docs/android.md: the resolver of a session with names, and the range of what it answers.
RESOLVER, RANGE = "198.18.0.1", ipaddress.ip_network("198.18.0.0/15")
PRIVATE_DNS = (("global", "private_dns_specifier"), ("global", "private_dns_mode"))
STEADY_SECONDS = 5
# gotatun gives a silent server up about 107 s after traffic began to go unanswered.
LOSS_SECONDS = 300
# How long the retries are watched before the server returns.
GONE_SECONDS = 20
RECOVERY_SECONDS = 120
DIALOG_ATTEMPTS = 7


class Failed(Exception):
    """A check did not hold."""


class Smoke:
    def __init__(self, arguments, adb, sdk, emulator):
        self.arguments, self.adb, self.sdk, self.emulator = arguments, adb, sdk, emulator
        self.undo, self.lines = device.Undo(), []
        self.page = self.port = self.app = self.pid = self.peer = self.profile = None
        # Whether the app is still there after the test.
        self.stays = True
        self.name = f"Smoke test {secrets.token_hex(3)}"
        self.host = arguments.host_address or EMULATOR_HOST

    def say(self, text):
        self.lines.append(f"{time.strftime('%H:%M:%S')} {text}")
        print(text, flush=True)

    def check(self, what, holds, found=""):
        if not holds:
            raise Failed(f"{what}{f': {found}' if found != '' else ''}")
        self.say(f"[ok] {what}")

    def skip(self, what, why):
        self.say(f"[SKIP] {what}: {why}")

    def run(self):
        self.install()
        self.open_app()
        self.serve()
        self.import_profile()
        self.connect()
        self.lose_server()
        self.disconnect()
        self.revoke()
        if self.arguments.names or self.arguments.private_dns:
            self.with_names()

    # The app.

    def install(self):
        before = self.is_installed()
        if self.arguments.installed and not before:
            raise Refused("The app is not installed: leave --installed out.")
        self.stays = before or self.arguments.keep
        if not self.stays:
            self.undo.add("uninstall the app", self.uninstall)
        if not self.arguments.installed:
            self.adb.run("install", "-r", str(self.arguments.apk), timeout=300)
        if before:
            self.say("The app was installed already: it stays, with its data.")
        self.undo.add("stop the app", lambda: self.adb.shell(f"am force-stop {PACKAGE}"))
        # Here, although no page is open yet: what is undone through the window comes before it.
        self.undo.add("leave the page", self.detach)
        dump = self.adb.shell(f"dumpsys package {PACKAGE}")
        if self.sdk >= 33:
            # Android's question would cover the window at the first Connect.
            self.grant(dump, device.NOTIFICATIONS)
        if self.sdk >= 37 and self.grant(dump, device.LOCAL_NETWORK) is None:
            raise Refused("Android 17 keeps an app that targets it from the network the device is in unless it asks for "
                          "ACCESS_LOCAL_NETWORK, which this one does not. The server of this test is there: use Android 16 or earlier.")
        mode = device.consent_mode(self.adb.shell(f"appops get {PACKAGE} {device.CONSENT}"))
        self.undo.add("restore the VPN consent", lambda: self.adb.shell(f"appops set {PACKAGE} {device.CONSENT} {mode}"))
        self.adb.shell(f"appops set {PACKAGE} {device.CONSENT} allow")
        self.say(f"Installed. WebView: {device.webview_version(self.adb.shell('dumpsys webviewupdate'))}.")

    def uninstall(self):
        """Nothing to do if the installation was refused."""
        if self.is_installed():
            self.adb.run("uninstall", PACKAGE, timeout=60)

    def is_installed(self):
        """An error if the device does not answer, which is no "no"."""
        return self.adb.shell(f"pm path {PACKAGE} || true").startswith("package:")

    def grant(self, dump, permission):
        """Whether the app had it before; None if it does not ask for it."""
        had = device.is_granted(dump, permission)
        if had is False:
            self.undo.add(f"revoke {permission}", lambda: self.adb.shell(f"pm revoke {PACKAGE} {permission}"))
            self.adb.shell(f"pm grant {PACKAGE} {permission}")
        return had

    def wake(self):
        """The window hears nothing while the screen is off. A key counts as use, so no setting is changed."""
        self.adb.shell("input keyevent KEYCODE_WAKEUP")

    def open_app(self):
        self.wake()
        self.adb.shell("wm dismiss-keyguard", check=False)
        self.adb.shell(f"am force-stop {PACKAGE}")
        self.started = self.adb.shell("date '+%m-%d %H:%M:%S.000'").strip()
        self.adb.shell(f"am start -W -n {PACKAGE}/.MainActivity", timeout=60)
        self.pid = self.wait_for("the app's process", self.running)
        self.attach()
        self.app = PhoneApp(self.page)
        title = self.app.wait_drawn()
        self.check("The window shows the app, and its controller answers", title == "Overview", title)
        if self.page.evaluate("() => document.visibilityState") != "visible":
            raise Failed("The app is not on the screen: unlock the device")
        time.sleep(STEADY_SECONDS)
        self.same_process("start")

    def running(self):
        pids = self.adb.shell(f"pidof {PACKAGE}", check=False).split()
        return int(pids[0]) if pids else None

    def same_process(self, after):
        self.check(f"The app's process is the same after {after}", self.running() == self.pid)

    def attach(self):
        """Debug builds of wry allow debugging their WebView; its DevTools listen on a socket of the device."""
        try:
            self.wait_for("DevTools of the WebView", lambda: self.pid in device.devtools_sockets(self.adb.shell("cat /proc/net/unix", check=False)))
        except Failed as error:
            raise Failed(f"{error}. Is this a debug build, and does the app still run?") from None
        with interruption_held():
            self.port = int(self.adb.run("forward", "tcp:0", f"localabstract:webview_devtools_remote_{self.pid}").strip())
        self.page = self.wait_for("the app's page", functools.partial(self.find_page, self.port))

    def detach(self):
        if self.page:
            self.page.close()
        if self.port:
            self.adb.run("forward", "--remove", f"tcp:{self.port}")
        self.page = self.port = None

    @staticmethod
    def find_page(port):
        try:
            return Page.attach(port, lambda page: "tauri.localhost" in page.get("url", ""))
        except (OSError, PageError):
            return None

    @staticmethod
    def wait_for(what, ready, seconds=30):
        deadline = time.monotonic() + seconds
        while True:
            found = ready()
            if found:
                return found
            if time.monotonic() > deadline:
                raise Failed(f"Waited {seconds} s for {what}")
            time.sleep(0.5)

    # This computer.

    def serve(self):
        folder = tempfile.TemporaryDirectory(prefix="pyxis-smoke-peer-")
        self.undo.add("delete the server's keys", folder.cleanup)
        port = free_udp_port()
        self.peer = WireGuardPeer(self.arguments.peer, folder.name, port, f"{self.host}:{port}")
        self.undo.add("stop the server", self.peer.stop)
        self.peer.start()
        self.outside = Listener(self.arguments.host_address or "127.0.0.1")
        self.undo.add("stop the listener", self.outside.close)
        self.say(f"WireGuard server on UDP port {port}, listener on TCP port {self.outside.port}; the device finds both at {self.host}.")
        self.check("Without the VPN the device reaches this computer", self.reaches_outside())
        self.outside_v6 = self.serve_v6()

    def serve_v6(self):
        """A listener that the device reaches over IPv6, if there is a way."""
        if not self.emulator:
            return None
        try:
            listener = Listener("::1", self.outside.port)
        except OSError:
            return None
        if self.knock(EMULATOR_HOST_V6, listener):
            self.undo.add("stop the IPv6 listener", listener.close)
            return listener
        listener.close()
        return None

    def knock(self, address, listener):
        """Whether a TCP connection from the device arrives at the listener."""
        self.try_connection(address, listener.port)
        return bool(listener.take())

    def try_connection(self, address, port):
        # The shell's own user is under the VPN like every app's.
        self.adb.shell(f"echo knock | timeout 8 nc -w 3 {address} {port}", check=False, timeout=20)

    def reaches_outside(self):
        return self.knock(self.host, self.outside)

    def ping(self, address, count=3):
        return self.adb.shell(f"ping -c {count} -W 2 {shlex.quote(address)}", check=False, timeout=30)

    # The session.

    def import_profile(self):
        self.profile = self.app.import_profile(self.peer.profile(), self.name)
        if self.stays:
            self.undo.add("delete the profile", self.delete_profile)
        self.check("The pasted profile is saved", True)

    def delete_profile(self):
        self.app.end_session()
        self.wait_for("the end of the session", lambda: self.app.status()["session"] is None)
        self.app.delete_profile(self.profile)

    def vpns(self):
        return device.vpn_networks(self.adb.shell("dumpsys connectivity"))

    def wait_connected(self, traffic="profile"):
        self.app.connect(self.name, traffic)
        self.app.wait_phase(("connected",), 60)
        self.app.wait_shown("connected", "enforcing")

    def connect(self):
        self.wait_connected()
        self.check("The app is connected, with protection on", True)
        found = self.vpns()
        self.check("Android has one VPN", len(found) == 1, found)
        [vpn] = found
        # Android 10 can leave the address and the MTU out here ("MTU: 0"); the interface below tells them always.
        self.check("Its DNS server is the profile's", vpn.dns == (SERVER,), vpn)
        self.check("Android tells no other address or MTU", vpn.addresses <= {CLIENT} and vpn.mtu in (0, MTU), vpn)
        # Android can also list a route to the VPN's own address.
        self.check("It carries all IPv4 and makes IPv6 unreachable", vpn.carried - {CLIENT} == {"0.0.0.0/0"} and "::/0" in vpn.refused, vpn)
        shown = self.adb.shell(f"ip addr show dev {vpn.interface}")
        self.check("Its interface has the profile's IPv4 address alone", device.interface_addresses(shown) == {CLIENT}, shown)
        self.check("Its interface has the profile's MTU", device.interface_mtu(shown) == MTU, shown)
        self.passes_traffic()
        self.keeps_traffic_in()
        self.same_process("the first connection")

    def passes_traffic(self):
        before = self.peer.arrived().get((SERVER, ICMP), 0)
        told = self.ping(SERVER)
        self.check("The server's address in the tunnel answers the device", device.answered(told) > 0, told)
        self.check("The requests came through the tunnel", self.peer.arrived().get((SERVER, ICMP), 0) > before)

    def keeps_traffic_in(self):
        """This computer's own address is one that a leak would reach."""
        self.check("A connection to this computer does not leave outside the tunnel", not self.reaches_outside())
        arrived = self.peer.arrived()
        self.check("It went into the tunnel instead", arrived.get((self.host, TCP), 0) > 0, arrived)
        if self.outside_v6:
            self.check("IPv6, which the session blocks, does not leave the device", not self.knock(EMULATOR_HOST_V6, self.outside_v6))
        else:
            self.try_connection(EMULATOR_HOST_V6, self.outside.port)
            self.skip("IPv6 outside the tunnel", "without the VPN the device did not reach this computer over IPv6 either")
        blocked = [to for to, _ in self.peer.arrived() if ":" in to]
        self.check("Blocked IPv6 does not reach the server", not blocked, blocked)

    def lose_server(self):
        self.outside.take()
        self.peer.stop()
        self.say(f"The server is stopped. The app notices once traffic goes unanswered, in up to {LOSS_SECONDS} s.")
        # Each attempt goes through these phases, "reconnecting" for a second or so.
        status = self.app.wait_phase(("reconnecting", "preparing", "authenticating"), LOSS_SECONDS, self.push_against)
        reasons = [event["failure"] for event in status["history"]["events"] if event["phase"] == "reconnecting"]
        self.check("The app says that it lost the server and tries again", "peerUnreachable" in reasons, status)
        until = time.monotonic() + GONE_SECONDS
        while time.monotonic() < until:
            status = self.app.status()
            self.check_blocked(status)
            self.push_against(status)
        self.check("Between the attempts nothing left outside", not self.outside.take())
        self.check("Android still has the VPN", len(self.vpns()) == 1)
        self.peer.start()
        self.app.wait_phase(("connected",), RECOVERY_SECONDS, self.check_blocked)
        self.app.wait_shown("connected", "enforcing")
        self.check("The app connected again by itself", True)
        self.passes_traffic()
        self.same_process("the loss of the server")

    def push_against(self, status):
        """Traffic that must not get out, and that WireGuard needs to notice the loss."""
        self.wake()
        self.ping(SERVER, count=1)
        if self.reaches_outside():
            raise Failed(f"While {status['phase']} a connection left outside the tunnel")

    @staticmethod
    def check_blocked(status):
        # "degraded" is what it is called for the moment in which an attempt is taken down.
        if status["protection"] == "off":
            raise Failed(f"While {status['phase']} the app says that protection is off")

    def disconnect(self):
        self.app.disconnect()
        self.gone("Disconnect")

    def gone(self, after):
        status = self.app.wait_phase(("disconnected",), 30)
        self.app.wait_shown("disconnected", "off")
        self.check(f"The app shows no session after {after}", status["session"] is None)
        self.wait_for("the end of Android's VPN", lambda: not self.vpns(), 10)
        self.check(f"Android has no VPN after {after}", True)
        self.check(f"The device reaches this computer again after {after}", self.reaches_outside())

    def revoke(self):
        """What a user does in the system: the dialog of the running VPN, and its button that disconnects."""
        self.wait_connected()
        for attempt in range(DIALOG_ATTEMPTS):
            opened = self.adb.shell(f"am start -W -n {device.VPN_DIALOGS}/.ManageDialog 2>&1")
            if "Error" in opened or "Exception" in opened:
                raise Failed(f"The system's VPN dialog did not open: {opened.strip()}")
            self.press_disconnect(attempt)
            with contextlib.suppress(Failed):
                self.wait_for("the end of Android's VPN", lambda: not self.vpns(), 5)
                break
        else:
            raise Failed("The button of the system's VPN dialog could not be pressed")
        self.gone("the system ended the VPN")
        self.same_process("the system ended the VPN")

    def press_disconnect(self, attempt):
        """By its place on the screen, which uiautomator tells only of a dialog that holds still, and this one
        counts seconds; after that by keys. A wrong key closes the dialog or opens the app, and ends no VPN."""
        if attempt == 0:
            file = "/data/local/tmp/pyxis-smoke.xml"
            told = self.adb.shell(f"uiautomator dump {file} >/dev/null 2>&1 && cat {file}; rm -f {file}", check=False)
            # The neutral one of an AlertDialog's three buttons.
            place = device.button_centre(told, "android:id/button3", device.VPN_DIALOGS)
            if place:
                self.adb.shell("input tap {} {}".format(*place))
        else:
            self.adb.shell("; ".join(["input keyevent KEYCODE_TAB"] * attempt + ["input keyevent KEYCODE_ENTER"]))

    # A session with a name.

    def with_names(self):
        if device.setting(self.adb, "global", "private_dns_mode") == "hostname":
            return self.skip("--names, --private-dns", "the device has a Private DNS provider, which such sessions refuse")
        if self.app.has_routing_map():
            return self.skip("--names, --private-dns", "the app has a routing map of its user's")
        self.app.route_name(NAME)
        if self.stays:
            self.undo.add("remove the routing map", lambda: self.app.remove_routing_map())
        # As when the user swipes the app away: the WebView itself has not written the map to disk yet.
        self.adb.shell(f"am force-stop {PACKAGE}")
        self.detach()
        self.open_app()
        self.check("The routing map is still there after the app's process ended", self.app.has_routing_map())
        if self.arguments.names:
            self.resolve_name()
        if self.arguments.private_dns:
            self.refuse_private_dns()

    def resolve_name(self):
        self.wait_connected("map")
        found = self.vpns()
        self.check("The VPN's only DNS server is the app's resolver", [vpn.dns for vpn in found] == [(RESOLVER,)], found)
        self.check("It carries the range for names and not everything", str(RANGE) in found[0].carried and "0.0.0.0/0" not in found[0].carried, found)
        before = self.peer.arrived().get((NAMED, ICMP), 0)
        told = self.ping(NAME)
        address = device.pinged_address(told)
        self.check("The name leads to an address of the range", address and ipaddress.ip_address(address) in RANGE, told)
        self.check("That address answers", device.answered(told) > 0, told)
        self.check("The requests came to the real address", self.peer.arrived().get((NAMED, ICMP), 0) > before)
        self.check("What is not on the map stays outside", self.reaches_outside())
        self.app.disconnect()
        self.gone("the session with a name")

    def refuse_private_dns(self):
        for namespace, name in PRIVATE_DNS:
            value = device.setting(self.adb, namespace, name)
            self.undo.add(f"restore {name}", functools.partial(device.restore_setting, self.adb, namespace, name, value))
        # Nobody has this name, so nothing is asked of a provider. The mode comes second: it takes effect at once.
        for (namespace, name), value in zip(PRIVATE_DNS, ("dns.example", "hostname")):
            device.restore_setting(self.adb, namespace, name, value)
        time.sleep(STEADY_SECONDS)
        self.app.connect(self.name, "map")
        status = self.wait_for("the refusal", lambda: self.settled(self.app.status()))
        self.check("With a Private DNS provider a session with a name is refused",
                   (status["phase"], status["failure"], status["protection"]) == ("failed", "privateDns", "off"), status)
        self.app.clear_failure()
        self.app.wait_phase(("disconnected",), 30)

    @staticmethod
    def settled(status):
        return status if status["phase"] in ("failed", "connected") else None

    # The end.

    def save_evidence(self, folder):
        """What tells why a check failed. None of it holds a key."""
        folder.mkdir(parents=True, exist_ok=True)
        # The app hides itself from screenshots (FLAG_SECURE), so its own page is drawn too.
        attempts = {
            "screen.png": lambda: self.adb.run("exec-out", "screencap", "-p", binary=True),
            "page.png": lambda: self.page.screenshot(),
            "page.txt": lambda: self.page.evaluate("() => document.body.innerText").encode(),
            "status.json": lambda: self.page.evaluate("async () => JSON.stringify(await window.__TAURI_INTERNALS__.invoke('runtime_status'))").encode(),
            "logcat.txt": lambda: self.adb.run("logcat", "-d", f"--pid={self.pid}", binary=True),
            "crash.txt": lambda: self.adb.shell(f"logcat -d -b crash -T {shlex.quote(self.started)}", binary=True),
            "vpn.txt": lambda: "\n".join(map(str, self.vpns())).encode(),
        }
        for name, take in attempts.items():
            if name in ("page.png", "page.txt", "status.json") and self.page is None:
                continue
            try:
                (folder / name).write_bytes(take())
            except Exception as error:  # noqa: BLE001 - each of them may be what broke
                self.say(f"No {name}: {error}")

    def write_log(self, folder):
        (folder / "smoke.log").write_text("\n".join(self.lines) + "\n")


def parse(arguments):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apk", type=Path, default=APK, help="the debug APK (default: where scripts/android/build.sh leaves it)")
    parser.add_argument("--peer", type=Path, default=PEER, help="the built example smoke_peer (default: under target/debug)")
    parser.add_argument("--adb", help="the adb program (default: the one on PATH or under ANDROID_HOME)")
    parser.add_argument("--serial", help="the device, if more than one is attached")
    parser.add_argument("--host-address", help="for a phone: this computer's address in its network")
    parser.add_argument("--names", action="store_true", help="also route one name through the tunnel")
    parser.add_argument("--private-dns", action="store_true", help="also check that a Private DNS provider refuses such a session; "
                        "sets one for the whole device and puts the setting back")
    parser.add_argument("--installed", action="store_true", help="test the app that is on the device and install none, "
                        "for a phone that asks its user about each installation")
    parser.add_argument("--keep", action="store_true", help="leave the app installed")
    parser.add_argument("--output", type=Path, help="where to leave evidence of a failure (default: a new directory for temporary files)")
    return parser.parse_args(arguments)


def prepare(arguments):
    """Everything that can be refused before anything is changed."""
    for path, what in ((arguments.apk, "Build the APK with scripts/android/build.sh --debug --apk --target x86_64, or name one with --apk."),
                       (arguments.peer, "Build it with cargo build -p pyxis-service --features mobile --example smoke_peer --locked.")):
        if not path.is_file():
            raise Refused(f"There is no {path}. {what}")
    program = device.find_adb(arguments.adb, os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT"))
    adb = device.Adb(program)
    adb.serial = device.choose(device.attached(adb.run("devices")), arguments.serial)
    emulator = device.is_emulator(adb)
    if arguments.host_address:
        try:
            ipaddress.IPv4Address(arguments.host_address)
        except ValueError:
            raise Refused("--host-address takes an IPv4 address.") from None
    elif not emulator:
        raise Refused("A phone needs --host-address: this computer's address in a network that both are in.")
    return adb, device.require_fit(adb, arguments.apk), emulator


def interrupted(*_):
    raise KeyboardInterrupt


@contextlib.contextmanager
def interruption_held():
    """An interruption waits until the block has ended, so that what the block makes is known to the cleanup."""
    held = []
    before = {number: signal.signal(number, lambda *_: held.append(True)) for number in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
        if held:
            raise KeyboardInterrupt


def main(arguments=None):
    arguments = parse(arguments)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        smoke = Smoke(arguments, *prepare(arguments))
    except (Refused, DeviceError) as error:
        print(error, file=sys.stderr)
        return 2
    code, folder = 1, None
    try:
        smoke.run()
        code = 0
    except Refused as error:
        smoke.say(str(error))
        code = 2
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - also for a mistake of the test's own the evidence counts
        smoke.say(f"[FAIL] {str(error) or type(error).__name__}")
        if not isinstance(error, (Failed, DeviceError, PageError, PeerError, OSError, KeyboardInterrupt)):
            traceback.print_exc()
        folder = arguments.output or Path(tempfile.mkdtemp(prefix="pyxis-smoke-"))
        # A second Ctrl+C gives the evidence up, not the cleanup.
        with contextlib.suppress(KeyboardInterrupt):
            smoke.save_evidence(folder)
    finally:
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, signal.SIG_IGN)
        for problem in smoke.undo.run():
            smoke.say(f"[FAIL] Not undone: {problem}")
            code = code or 1
    if folder:
        smoke.write_log(folder)
        smoke.say(f"Evidence: {folder}")
    if code == 0:
        smoke.say("Every check passed.")
    return code


if __name__ == "__main__":
    sys.exit(main())
