"""The Android device of smoke.py: adb, what its answers mean, and undoing what was changed.

The readers were written from Android's source (LinkProperties, RouteInfo, NetworkAgentInfo and AppOpsService
of Android 10, 14 and later), and have read an emulator with Android 14 and a phone with Android 10."""
from dataclasses import dataclass
import re
import shlex
import shutil
import subprocess
from xml.etree import ElementTree
import zipfile

PACKAGE = "app.pyxis.mobile"
CONSENT = "ACTIVATE_VPN"
# Shows the running VPN with a button that disconnects it; Android's own notification opens it.
VPN_DIALOGS = "com.android.vpndialogs"
NOTIFICATIONS = "android.permission.POST_NOTIFICATIONS"
LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"
OLDEST_SDK = 29
# The targets of build.sh by what the device calls its processor, the best first.
TARGETS = {"x86_64": "x86_64", "arm64-v8a": "aarch64", "armeabi-v7a": "armv7"}


class Refused(Exception):
    """The device or the call is not one that the test can run with."""


class DeviceError(Exception):
    """adb or a command on the device failed."""


class Adb:
    def __init__(self, program, serial=None):
        self.program, self.serial = str(program), serial

    def run(self, *arguments, timeout=30, check=True, binary=False):
        """The output of an adb command; with `check`, only of one that succeeded."""
        command = [self.program, *(["-s", self.serial] if self.serial else []), *arguments]
        try:
            done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise DeviceError(f"adb {arguments[0]} did not end within {timeout} s.") from None
        if check and done.returncode:
            told = (done.stderr or done.stdout).decode(errors="replace").strip()
            raise DeviceError(f"adb {' '.join(arguments)[:200]}: {told or f'exit status {done.returncode}'}")
        return done.stdout if binary else done.stdout.decode(errors="replace").replace("\r\n", "\n")

    def shell(self, command, **options):
        return self.run("shell", command, **options)

    def property(self, name):
        return self.shell(f"getprop {name}").strip()


def find_adb(given, sdk):
    """The adb to use: the one given, the one on PATH or the one of the SDK."""
    for candidate in filter(None, [given] if given else ["adb", sdk and f"{sdk}/platform-tools/adb"]):
        found = shutil.which(candidate)
        if found:
            return found
    raise Refused(f"There is no adb at {given}." if given else
                  "adb was not found. Install the Android SDK's platform-tools, and put them on PATH or set ANDROID_HOME.")


def attached(text):
    """`adb devices`: the state of each serial."""
    lines = text.split("List of devices attached", 1)[-1].splitlines()
    return {words[0]: " ".join(words[1:]) for words in (line.split() for line in lines) if len(words) > 1}


def choose(devices, serial=None):
    if serial:
        if serial not in devices:
            raise Refused(f"{serial} is not attached.")
    elif len(devices) != 1:
        raise Refused(f"{len(devices)} devices are attached ({', '.join(sorted(devices))}). Choose one with --serial."
                      if devices else "No device is attached. Start an emulator, or attach a phone with USB debugging.")
    serial = serial or next(iter(devices))
    # adb runs as the shell's user, whose traffic a VPN takes too.
    if ":" in serial or "._adb-tls-" in serial:
        raise Refused(f"{serial} is attached over the network, which the VPN would cut off. Use USB or an emulator.")
    if devices[serial] != "device":
        raise Refused(f"{serial} is {devices[serial]}, not ready: unlock it, allow USB debugging and wait until it has started.")
    return serial


def is_emulator(adb):
    return adb.property("ro.kernel.qemu") == "1" or adb.property("ro.boot.qemu") == "1"


def apk_abis(path):
    try:
        with zipfile.ZipFile(path) as apk:
            names = apk.namelist()
    except (OSError, zipfile.BadZipFile) as error:
        raise Refused(f"{path} is not an APK that can be read: {error}") from None
    return {name.split("/")[1] for name in names if re.fullmatch(r"lib/[^/]+/[^/]+\.so", name)}


def require_fit(adb, apk):
    """Refuses a device that the APK, or this test, cannot run on. Returns its SDK version."""
    if adb.property("sys.boot_completed") != "1":
        raise Refused("The device has not finished starting.")
    sdk = int(adb.property("ro.build.version.sdk") or 0)
    if sdk < OLDEST_SDK:
        raise Refused(f"The device has API level {sdk}. Pyxis needs {OLDEST_SDK} (Android 10) or later.")
    abis, runs = apk_abis(apk), adb.property("ro.product.cpu.abilist").split(",")
    if not abis.intersection(runs):
        target = next((name for abi, name in TARGETS.items() if abi in runs), "aarch64")
        raise Refused(f"The APK is for {', '.join(sorted(abis)) or 'no processor'}, the device runs {', '.join(runs)}. "
                      "Build it with scripts/android/build.sh --debug --apk --target " + target)
    if "package:" not in adb.shell(f"pm path {VPN_DIALOGS}", check=False):
        raise Refused(f"The device has no {VPN_DIALOGS}, which ends a VPN from the system's side. "
                      "Use a full emulator image, not an automated test device (ATD).")
    if vpn_networks(adb.shell("dumpsys connectivity")):
        raise Refused("A VPN is up on the device. End it first: the test would take its place.")
    if setting(adb, "secure", "always_on_vpn_app"):
        raise Refused("The device has an always-on VPN. Turn it off in the system's settings first.")
    return sdk


@dataclass(frozen=True)
class VpnNetwork:
    interface: str
    addresses: frozenset
    dns: tuple
    mtu: int
    # The networks that enter the VPN, and those that it makes unreachable.
    carried: frozenset
    refused: frozenset


def vpn_networks(dump):
    """The VPNs among the networks of `dumpsys connectivity`. Each is told more than once."""
    found = {}
    for line in dump.splitlines():
        number = re.search(r"network\{(\d+)\}", line)
        if "NetworkAgentInfo{" not in line or not number or not re.search(r"Transports: [A-Z_|]*\bVPN\b", line):
            continue
        link = re.search(r"lp\{\{(.*?)\}\}", line)
        if not link or "InterfaceName: " not in link[1]:
            continue
        found[number[1]] = read_link(link[1])
    return list(found.values())


def read_link(text):
    def items(name):
        listed = re.search(name + r": \[ ?(.*?) ?\]", text)
        return [item.strip() for item in listed[1].split(",") if item.strip()] if listed else []
    routes = [(route.split()[0], route.split()[1]) for route in items("Routes")]
    return VpnNetwork(interface=re.search(r"InterfaceName: (\S+)", text)[1], addresses=frozenset(items("LinkAddresses")),
                      # Java writes an address without a name as "/192.0.2.1".
                      dns=tuple(address.rpartition("/")[2] for address in items("DnsAddresses")),
                      mtu=int(re.search(r"MTU: (\d+)", text)[1]),
                      carried=frozenset(network for network, kind in routes if kind == "->"),
                      refused=frozenset(network for network, kind in routes if kind == "unreachable"))


def interface_addresses(text):
    """`ip addr show`: the IPv4 addresses, each with its prefix length."""
    return {address if "/" in address else f"{address}/32" for address in re.findall(r"\binet (\S+)", text)}


def interface_mtu(text):
    """`ip addr show`, as Android refuses the shell `ip link show`."""
    found = re.search(r"\bmtu (\d+)", text)
    return int(found[1]) if found else None


def consent_mode(text):
    """`appops get PACKAGE ACTIVATE_VPN`: the package's own mode, "default" where it has none."""
    found = re.search(rf"^{CONSENT}: (\w+)", text, re.MULTILINE)
    return found[1] if found else "default"


def is_granted(dump, permission):
    """`dumpsys package PACKAGE`: whether a runtime permission is granted; None if the app does not ask for it."""
    found = re.search(rf"{re.escape(permission)}: granted=(true|false)", dump)
    return found[1] == "true" if found else (False if re.search(rf"^\s+{re.escape(permission)}\s*$", dump, re.MULTILINE) else None)


def answered(text):
    """`ping -c`: how many replies came."""
    found = re.search(r"\d+ packets transmitted, (\d+) (?:packets )?received", text)
    return int(found[1]) if found else 0


def pinged_address(text):
    """The address that ping found for the name."""
    found = re.search(r"^PING \S+ \(([0-9.]+)\)", text, re.MULTILINE)
    return found[1] if found else None


def button_centre(xml, identifier, package):
    """Where to tap a view of `uiautomator dump`; None if the dump failed or has no such view."""
    if "</hierarchy>" not in xml:
        return None
    for node in ElementTree.fromstring(xml[xml.index("<"):xml.rindex(">") + 1]).iter("node"):
        if node.get("resource-id") == identifier and node.get("package") == package:
            left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
            return (left + right) // 2, (top + bottom) // 2
    return None


def devtools_sockets(text):
    """`/proc/net/unix`: the processes whose WebView can be debugged."""
    return {int(pid) for pid in re.findall(r"@webview_devtools_remote_(\d+)$", text, re.MULTILINE)}


def webview_version(dump):
    found = re.search(r"Current WebView package \(name, version\): \((.+)\)", dump)
    return found[1] if found else "unknown"


def setting(adb, namespace, name):
    """A setting of the device, None where it has none."""
    value = adb.shell(f"settings get {namespace} {name}").strip()
    return None if value in ("", "null") else value


def restore_setting(adb, namespace, name, value):
    adb.shell(f"settings delete {namespace} {name}" if value is None else f"settings put {namespace} {name} {shlex.quote(value)}")


class Undo:
    """What is to be put back, the last change first. A step that fails does not keep the others from running."""

    def __init__(self):
        self.steps = []

    def add(self, what, step):
        self.steps.append((what, step))

    def run(self):
        """What could not be undone, with the reason."""
        failed = []
        while self.steps:
            what, step = self.steps.pop()
            try:
                step()
            except Exception as error:  # noqa: BLE001 - whatever it was, the rest is still to be undone
                failed.append(f"{what}: {error}")
        return failed
