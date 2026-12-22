#!/usr/bin/env python3
"""Native desktop-to-tunnel checks, called only by wireguard-smoke.sh.

The linux-lab desktop runs as an ordinary user under Xvfb, driven through
tauri-driver and WebKitWebDriver, against serve-lab and the harness's real
WireGuard peer. Every UI claim is checked against the controller and kernel.
"""
import base64
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request

from ipc_client import request

SOCKET = Path("/run/mastervpn/control.sock")
JOURNAL = Path("/run/mastervpn-wireguard-lab/device.json")
DRIVER = "http://127.0.0.1:4444"
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"
PROTECTED = ("10.200.0.2", "fdc0:200::2")
PROFILE_NAME = "Office"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Lab:
    def __init__(self, service, desktop, driver, profile, uid):
        self.service, self.desktop, self.driver, self.uid = service, desktop, driver, uid
        self.user = pwd.getpwuid(uid)
        self.artifacts = Path(os.environ["MASTERVPN_DESKTOP_ARTIFACTS"]) if os.environ.get("MASTERVPN_DESKTOP_ARTIFACTS") else None
        self.root = Path("/run/mastervpn-desktop")
        self.profile_source = profile
        self.processes = {}
        self.session = None

    # Processes -------------------------------------------------------------
    def prepare(self):
        # Xvfb and WebKit use /tmp; keep them in this namespace's private tmpfs.
        subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=1777,nosuid,nodev", "mastervpn-desktop-tmp", "/tmp"], check=True)
        Path("/run/user").mkdir(mode=0o755, exist_ok=True)
        os.chmod("/run/user", 0o755)
        for path, mode in ((self.root, 0o700), (Path(f"/run/user/{self.uid}"), 0o700)):
            path.mkdir(exist_ok=True)
            os.chown(path, self.uid, self.user.pw_gid)
            os.chmod(path, mode)
        self.profile = self.root / f"{PROFILE_NAME}.conf"
        self.profile.write_bytes(self.profile_source.read_bytes())
        os.chown(self.profile, self.uid, self.user.pw_gid)
        os.chmod(self.profile, 0o600)
        self.env = {
            "PATH": "/usr/bin:/bin", "HOME": str(self.root), "XDG_RUNTIME_DIR": f"/run/user/{self.uid}",
            "XDG_DATA_HOME": str(self.root / "data"), "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_CACHE_HOME": str(self.root / "cache"), "DISPLAY": ":99", "LANG": "C.UTF-8",
            "NO_AT_BRIDGE": "1", "WEBKIT_DISABLE_COMPOSITING_MODE": "1",
        }

    def as_user(self, name, args):
        log = (self.root / f"{name}.log").open("wb")
        process = subprocess.Popen(args, user=self.uid, group=self.user.pw_gid, extra_groups=[], env=self.env,
                                   stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        self.processes[name] = process
        return process

    def start_controller(self):
        process = subprocess.Popen([self.service, "serve-lab", "--allow-uid", str(self.uid)],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.processes["controller"] = process
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            require(process.poll() is None, "Lab controller exited before listening.")
            if SOCKET.is_socket() and "Ok" in request(self.uid, {"type": "status"}).get("response", {}):
                return
            time.sleep(0.05)
        raise RuntimeError("Lab controller did not listen.")

    def kill_controller(self):
        process = self.processes.pop("controller")
        process.send_signal(signal.SIGKILL)
        process.wait(timeout=30)
        # Deliberate administrator action after reaping this exact process.
        SOCKET.unlink()

    def start_desktop(self):
        self.as_user("xvfb", ["Xvfb", ":99", "-screen", "0", "1280x900x24", "-nolisten", "tcp"])
        deadline = time.monotonic() + 10
        while not Path("/tmp/.X11-unix/X99").exists():
            require(time.monotonic() < deadline and self.processes["xvfb"].poll() is None, "Xvfb did not start.")
            time.sleep(0.05)
        self.as_user("driver", ["dbus-run-session", "--", self.driver, "--port", "4444",
                                "--native-driver", "/usr/bin/WebKitWebDriver"])
        deadline = time.monotonic() + 20
        while True:
            require(self.processes["driver"].poll() is None, "tauri-driver exited.")
            try:
                if self.call("GET", "/status").get("ready") is not None:
                    break
            except (OSError, RuntimeError):
                require(time.monotonic() < deadline, "tauri-driver did not listen.")
                time.sleep(0.1)
        created = self.call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "tauri:options": {"application": str(self.desktop)}}}})
        self.session = created["sessionId"]

    def stop(self):
        if self.session:
            try:
                self.call("DELETE", f"/session/{self.session}")
            except (OSError, RuntimeError):
                pass
            self.session = None
        controller = self.processes.pop("controller", None)
        for name, process in reversed(list(self.processes.items())):
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
        if controller is not None and controller.poll() is None:
            controller.send_signal(signal.SIGTERM)
            controller.wait(timeout=30)
            require(controller.returncode == 0, "Controller failed during graceful shutdown.")
        subprocess.run(["umount", "/tmp"], check=False)

    def keep(self, label):
        if not self.artifacts:
            return
        self.artifacts.mkdir(parents=True, exist_ok=True)
        if self.session:
            try:
                image = self.call("GET", f"/session/{self.session}/screenshot")
                (self.artifacts / f"{label}.png").write_bytes(base64.b64decode(image))
            except (OSError, RuntimeError, ValueError):
                pass
        for log in self.root.glob("*.log"):
            (self.artifacts / log.name).write_bytes(log.read_bytes())

    # WebDriver -------------------------------------------------------------
    def call(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        message = urllib.request.Request(DRIVER + path, data=data, method=method,
                                         headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(message, timeout=60) as response:
                return json.loads(response.read() or b"{}").get("value")
        except urllib.error.HTTPError as error:
            detail = json.loads(error.read() or b"{}").get("value", {})
            raise RuntimeError(f"WebDriver {path}: {detail.get('error')}: {detail.get('message')}") from None

    def script(self, source, *args):
        return self.call("POST", f"/session/{self.session}/execute/sync", {"script": source, "args": list(args)})

    def find(self, xpath, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            found = self.call("POST", f"/session/{self.session}/elements", {"using": "xpath", "value": xpath})
            if found:
                return found[0][ELEMENT]
            require(time.monotonic() < deadline, f"UI element did not appear: {xpath}")
            time.sleep(0.2)

    def click(self, xpath, timeout=30):
        deadline = time.monotonic() + timeout
        while True:
            element = self.find(xpath, max(1, deadline - time.monotonic()))
            enabled = self.call("GET", f"/session/{self.session}/element/{element}/enabled")
            if enabled:
                self.call("POST", f"/session/{self.session}/element/{element}/click", {})
                return
            require(time.monotonic() < deadline, f"UI control stayed disabled: {xpath}")
            time.sleep(0.2)

    def wait_text(self, text, timeout=60, present=True):
        deadline = time.monotonic() + timeout
        while self.script("return document.body.innerText.includes(arguments[0]);", text) != present:
            require(time.monotonic() < deadline, f"UI text {'did not appear' if present else 'remained'}: {text}")
            time.sleep(0.2)

    # Ground truth ----------------------------------------------------------
    def status(self):
        response = request(self.uid, {"type": "status"}).get("response", {})
        require("Ok" in response, "Authorized controller status failed.")
        return response["Ok"]["connection"]

    def owned_links(self):
        links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
        return [link for link in links if link.get("ifalias", "").startswith("mastervpn:")]

    def guard_tables(self):
        rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"], timeout=5))
        return sorted((item["table"]["name"], item["table"]["family"]) for item in rules["nftables"]
                      if "table" in item and item["table"]["name"].startswith("mvpn_"))

    def require_tunnel(self):
        snapshot = self.status()
        require(snapshot["phase"] == "connected" and snapshot["protection"] == "enforcing",
                "The UI reported protection the controller did not confirm.")
        links = self.owned_links()
        require(len(links) == 1 and links[0]["ifname"].startswith("mvpn"), "No single owned WireGuard link.")
        names, families = zip(*self.guard_tables() or [("", "")])
        require(len(set(names)) == 1 and families == ("arp", "inet"), "No single owned traffic guard.")
        for address in PROTECTED:
            route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", address], timeout=5))
            require(route[0]["dev"] == links[0]["ifname"], "A protected destination bypasses the tunnel.")
            result = subprocess.run(["ping", "-c", "2", "-W", "2", address], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10)
            require(result.returncode == 0, "Protected traffic did not cross the tunnel.")
        return snapshot

    def require_clean(self):
        snapshot = self.status()
        require(snapshot["phase"] == "disconnected" and snapshot["protection"] == "off"
                and not snapshot["cleanupRequired"] and snapshot["session"] is None, "Controller kept a session.")
        require(not self.owned_links() and not self.guard_tables() and not JOURNAL.exists(),
                "Networking resources remained after the UI reported protection off.")

    # Scenario --------------------------------------------------------------
    def connect(self):
        self.click("//main//button[normalize-space()='Connect']")
        # Modal renders a native <dialog>, whose dialog role is implicit.
        dialog = f"//dialog[@open and .//h2[normalize-space()='Connect {PROFILE_NAME}']]"
        self.click(dialog + "//button[normalize-space()='Connect']")
        self.wait_text("Traffic protection is active")
        return self.require_tunnel()

    def run(self):
        self.prepare()
        self.start_controller()
        self.start_desktop()
        self.keep("01-started")

        # Import a session-only profile through the real file input and native preview.
        self.click("//button[normalize-space()='Add a connection']")
        chooser = self.find("//input[@type='file' and @aria-label='Choose VPN configuration']")
        self.script("arguments[0].classList.remove('visually-hidden');", {ELEMENT: chooser})
        self.call("POST", f"/session/{self.session}/element/{chooser}/value", {"text": str(self.profile)})
        # Find the control by its visible label and role, not its styling.
        keychain = self.find("//label[.//*[normalize-space()='Keep this profile in my system keychain']]"
                             "//*[@role='checkbox' or @type='checkbox']")
        if self.script("return arguments[0].checked === true"
                       " || arguments[0].getAttribute('aria-checked') === 'true';", {ELEMENT: keychain}):
            self.call("POST", f"/session/{self.session}/element/{keychain}/click", {})
        self.wait_text("Session only. The profile is removed when you quit the app.")
        self.click("//button[normalize-space()='Save connection']")
        self.wait_text(PROFILE_NAME)
        self.keep("02-imported")

        # Connect, verify the kernel tunnel, then disconnect and verify cleanup.
        first = self.connect()
        self.keep("03-connected")
        self.click("//main//button[normalize-space()='Disconnect']")
        self.wait_text("Traffic protection is off")
        self.require_clean()
        self.keep("04-disconnected")

        # Kill the controller while connected: the UI must stop claiming active
        # protection, and Restore networking must clean up after a restart.
        second = self.connect()
        require(second["session"]["id"] != first["session"]["id"], "Reconnect reused a session.")
        self.kill_controller()
        require(JOURNAL.exists() and self.owned_links() and self.guard_tables(), "SIGKILL discarded retained protection.")
        self.wait_text("Traffic protection is active", timeout=30, present=False)
        self.keep("05-controller-lost")
        self.start_controller()
        recovered = self.status()
        require(recovered["phase"] == "failed" and recovered["cleanupRequired"]
                and recovered["session"]["id"] == second["session"]["id"], "Restart did not restore recovery ownership.")
        self.click("//main//button[normalize-space()='Restore networking']", timeout=60)
        self.wait_text("Traffic protection is off")
        self.require_clean()
        self.keep("06-restored")


def main():
    require(len(sys.argv) == 5, "Use the root VM harness: wireguard-smoke.sh with MASTERVPN_DESKTOP.")
    service, desktop, driver, profile = (Path(value) for value in sys.argv[1:])
    require(os.geteuid() == 0, "Run only through the root VM harness.")
    for namespace in ("net", "mnt"):
        require(os.readlink(f"/proc/self/ns/{namespace}") != os.readlink(f"/proc/1/ns/{namespace}"),
                "Refusing to test outside isolated namespaces.")
    uid = int(os.environ.get("MASTERVPN_DESKTOP_UID", "1000"))
    require(0 < uid < 65534, "The desktop must run as an ordinary user.")
    lab = Lab(service, desktop, driver, profile, uid)
    try:
        lab.run()
    except BaseException:
        lab.keep("failure")
        raise
    finally:
        lab.stop()
    print("PASS: native desktop import, connect, verified tunnel traffic, disconnect cleanup, "
          "controller loss and Restore networking recovery.")


if __name__ == "__main__":
    main()
