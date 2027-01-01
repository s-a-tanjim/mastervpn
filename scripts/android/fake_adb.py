#!/usr/bin/env python3
"""An adb with one emulated device, for test_smoke.py. The device is `device.json` beside this file: what
is installed, granted and set, which VPN is up, and what is wrong with it. Commands that the test does not
know are kept in it, so that the smoke test can send nothing unnoticed."""
import json
from pathlib import Path
import re
import shlex
import socket
import sys
import time

HERE = Path(__file__).resolve().parent
STATE = HERE / "device.json"
FIXTURES = Path(json.loads(STATE.read_text())["fixtures"])
PACKAGE, NOTIFICATIONS = "app.pyxis.mobile", "android.permission.POST_NOTIFICATIONS"


def main(arguments):
    state = json.loads(STATE.read_text())
    state["calls"].append(" ".join(arguments))
    if arguments[:1] == ["-s"]:
        arguments = arguments[2:]
    try:
        answer = shell(state, arguments[1]) if arguments[0] == "shell" else command(state, arguments)
    finally:
        STATE.write_text(json.dumps(state))
    if arguments[:2] == ["forward", "tcp:0"]:
        time.sleep(state["forward_seconds"])
    if answer is None:
        return 1
    sys.stdout.write(answer)
    return 0


def command(state, arguments):
    match arguments:
        case ["devices"]:
            return "* daemon started successfully\nList of devices attached\n" + "".join(f"{name}\t{is_}\n" for name, is_ in state["devices"].items()) + "\n"
        case ["install", "-r", _]:
            if state["refuses_install"]:
                sys.stderr.write("adb: failed to install: Failure [INSTALL_FAILED_INSUFFICIENT_STORAGE]\n")
                return None
            state["installed"] = True
            return "Performing Streamed Install\nSuccess\n"
        case ["uninstall", _]:
            state.update(installed=False, granted=False, consent=None)
            return "Success\n"
        case ["forward", "tcp:0", _]:
            state["forwards"] += 1
            return "40001\n"
        case ["forward", "--remove", "tcp:40001"]:
            state["forwards"] -= 1
            return ""
        case ["exec-out", "screencap", "-p"]:
            return "PNG"
        case ["logcat", "-d", _]:
            return "log\n"
    state["unknown"].append(" ".join(arguments))
    return None


def shell(state, line):
    words = shlex.split(line)
    properties = {"ro.kernel.qemu": state["emulator"], "sys.boot_completed": "1", "ro.build.version.sdk": state["sdk"],
                  "ro.product.cpu.abilist": state["abis"]}
    match words:
        case ["getprop", name]:
            return properties.get(name, "") + "\n"
        case ["pm", "path", name, *otherwise]:
            there = state["installed"] if name == PACKAGE else state["dialogs"]
            if not there and otherwise:
                return ""
            return f"package:/data/app/{name}/base.apk\n" if there else None
        case ["dumpsys", "connectivity"]:
            return (FIXTURES / f"connectivity-{state['vpn'] or 'none'}.txt").read_text()
        case ["dumpsys", "package", _]:
            return f"    runtime permissions:\n      {NOTIFICATIONS}: granted={str(state['granted']).lower()}, flags=[ USER_SENSITIVE_WHEN_GRANTED]\n"
        case ["dumpsys", "webviewupdate"]:
            return "  Current WebView package (name, version): (com.google.android.webview, 113.0.5672.136)\n"
        case ["pm", ("grant" | "revoke") as verb, _, _]:
            state["granted"] = verb == "grant"
            return ""
        case ["appops", "get", *_]:
            return f"ACTIVATE_VPN: {state['consent']}; time=+1m ago\n" if state["consent"] else "No operations.\nDefault mode: ignore\n"
        case ["appops", "set", _, _, mode]:
            state["consent"] = None if mode == "default" else mode
            return ""
        case ["settings", "get", _, name]:
            return state["settings"].get(name, "null") + "\n"
        case ["settings", "put", _, name, value]:
            state["settings"][name] = value
            return ""
        case ["settings", "delete", _, name]:
            state["settings"].pop(name, None)
            return "Deleted 1 rows\n"
        case ["pidof", _]:
            return "4242\n" if state["running"] else None
        case ["am", "start", *_] if "vpndialogs" in line:
            state["dialog"] = True
            return "Status: ok\n"
        case ["am", "start", *_]:
            state["running"] = True
            return "Status: ok\n"
        case ["am", "force-stop", _]:
            state["running"], state["vpn"] = False, None
            return ""
        case ["cat", "/proc/net/unix"]:
            return "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 38177 @webview_devtools_remote_4242\n"
        case ["date", _]:
            return "12-25 10:00:00.000\n"
        case ["ip", "addr", "show", "dev", "tun0"]:
            return ("9: tun0: <POINTOPOINT,UP,LOWER_UP> mtu 1380 qdisc pfifo_fast state UNKNOWN group default qlen 500\n    link/none\n"
                    "    inet 198.51.100.2/32 scope global tun0\n       valid_lft forever preferred_lft forever\n")
        case ["input", "keyevent", "KEYCODE_WAKEUP"] | ["wm", "dismiss-keyguard"]:
            return ""
        case ["input", "tap", "210", "1563"]:
            state["vpn"], state["dialog"] = None if state["dialog"] else state["vpn"], False
            return ""
        case ["ping", "-c", count, "-W", _, to]:
            return ping(state, int(count), to)
        case ["logcat", "-d", *_]:
            return "crash\n"
    if line.startswith("uiautomator dump"):
        return (FIXTURES / "vpn-dialog.xml").read_text() if state["dialog"] else ""
    if knock := re.fullmatch(r"echo knock \| timeout 8 nc -w 3 (\S+) (\d+)", line):
        connect(state, knock[1], int(knock[2]))
        return ""
    state["unknown"].append(line)
    return None


def ping(state, count, to):
    names = state["vpn"] == "names"
    address = "198.18.0.2" if names and to == "peer.smoke.example" else to
    real = "198.51.100.9" if names else to
    answered = count if state["vpn"] and tunnelled(state, real, 1, count) else 0
    return f"PING {to} ({address}) 56(84) bytes of data.\n\n{count} packets transmitted, {answered} received, 0% packet loss, time 2002ms\n"


def connect(state, address, port):
    """Outside the VPN, 10.0.2.2 is this computer's loopback."""
    if state["vpn"] == "full" and ":" not in address:
        tunnelled(state, address, 6, 1)
        if state["leak"] != "always" and not (state["leak"] == "server gone" and not (HERE / "peer.json").exists()):
            return
    if ":" in address and (state["vpn"] == "full" or not state["ipv6"]):
        return
    with socket.create_connection(("::1" if ":" in address else "127.0.0.1", port), timeout=5) as connection:
        connection.sendall(b"knock\n")
        connection.recv(16)


def tunnelled(state, to, protocol, packets):
    """Whether the server of the test, whose file is there while it runs, got them."""
    file = HERE / "peer.json"
    if not file.exists():
        return False
    counts = json.loads(file.read_text())
    counts[f"{to} {protocol}"] = counts.get(f"{to} {protocol}", 0) + packets
    file.write_text(json.dumps(counts))
    return True


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
