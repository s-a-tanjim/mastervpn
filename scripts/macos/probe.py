#!/usr/bin/env python3
"""Probe which privileged macOS operations the MasterVPN daemon needs actually
work on this machine. Run with sudo on a disposable macOS machine (a hosted CI
runner); it creates a utun device, a route, a pf anchor and a DNS entry, and
removes them again. Every step is recorded and none stops the others."""
import fcntl, json, os, platform, socket, struct, subprocess, sys, tempfile

# A reserved documentation domain that really serves pages, looked up at start,
# before any guard exists. Unresolvable: an unroutable address skips the leak checks.
try:
    INTERNET_PROBE = socket.gethostbyname("example.com")
except OSError:
    INTERNET_PROBE = "192.0.2.1"

results = []


def run(argv, input=None, timeout=20):
    try:
        done = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout)
        return done.returncode, (done.stdout + done.stderr).strip()
    except Exception as error:  # noqa: BLE001 - a probe reports everything
        return -1, repr(error)


def step(name):
    def wrap(function):
        try:
            detail = function()
            results.append({"step": name, "ok": True, "detail": detail})
        except Exception as error:  # noqa: BLE001
            results.append({"step": name, "ok": False, "detail": repr(error)})
        return function
    return wrap


@step("host")
def _():
    return {"mac": platform.mac_ver()[0], "machine": platform.machine(), "uid": os.geteuid()}


utun = {}


@step("create a utun device")
def _():
    CTLIOCGINFO = 0xC0644E03
    UTUN_OPT_IFNAME = 2
    sock = socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
    info = fcntl.ioctl(sock.fileno(), CTLIOCGINFO, struct.pack("I96s", 0, b"com.apple.net.utun_control"))
    sock.connect((struct.unpack("I96s", info)[0], 0))
    name = sock.getsockopt(socket.SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 32).split(b"\0")[0].decode()
    utun["sock"], utun["name"] = sock, name
    return name


@step("address the utun and bring it up")
def _():
    code, out = run(["ifconfig", utun["name"], "inet", "198.51.100.1", "198.51.100.2", "up"])
    assert code == 0, out
    return run(["ifconfig", utun["name"]])[1]


@step("add and delete a route through the utun")
def _():
    code, out = run(["route", "-n", "add", "-net", "203.0.113.0/24", "-interface", utun["name"]])
    assert code == 0, out
    shown = run(["netstat", "-rn", "-f", "inet"])[1]
    deleted = run(["route", "-n", "delete", "-net", "203.0.113.0/24"])
    assert "203.0.113" in shown, shown
    assert deleted[0] == 0, deleted
    return "route added, listed and deleted"


@step("load, read and flush a pf anchor")
def _():
    anchor = "mastervpn-probe"
    rules = "block drop out quick inet to 203.0.113.0/24\n"
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
        handle.write(rules)
    enabled = run(["pfctl", "-E"])
    token = next((line.split()[-1] for line in enabled[1].splitlines() if "Token" in line), None)
    loaded = run(["pfctl", "-a", anchor, "-f", handle.name])
    listed = run(["pfctl", "-a", anchor, "-sr"])
    flushed = run(["pfctl", "-a", anchor, "-F", "all"])
    if token:
        run(["pfctl", "-X", token])
    os.unlink(handle.name)
    assert loaded[0] == 0, loaded
    assert "203.0.113.0/24" in listed[1], listed
    return {"enable": enabled[1][:200], "listed": listed[1], "flushed": flushed[0]}


def reachable(host, port, wait=4):
    try:
        socket.create_connection((host, port), timeout=wait).close()
        return True
    except OSError:
        return False


@step("pf anchor under com.apple blocks an outbound connection")
def _():
    # The default main ruleset evaluates `anchor "com.apple/*"`, so an anchor
    # below it needs no change to /etc/pf.conf. A custom top-level anchor is
    # not evaluated unless the main ruleset names it.
    nested, top = "com.apple/250.mastervpn-probe", "mastervpn-probe-top"
    target = INTERNET_PROBE
    before = reachable(target, 80)
    outcome = {"reachable_before": before}
    with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as handle:
        handle.write(f"block drop out quick inet proto tcp to {target}\n")
    enabled = run(["pfctl", "-E"])
    token = next((line.split()[-1] for line in enabled[1].splitlines() if "Token" in line), None)
    try:
        for name in (nested, top):
            loaded = run(["pfctl", "-a", name, "-f", handle.name])
            outcome[name] = {"loaded": loaded[0] == 0, "reachable_while_loaded": reachable(target, 80)}
            run(["pfctl", "-a", name, "-F", "all"])
        outcome["reachable_after_flush"] = reachable(target, 80)
    finally:
        if token:
            run(["pfctl", "-X", token])
        os.unlink(handle.name)
    return outcome


@step("set and remove a DNS entry with scutil")
def _():
    key = "State:/Network/Service/mastervpn-probe/DNS"
    script = f"d.init\nd.add ServerAddresses * 198.51.100.53\nd.add SupplementalMatchDomains * 0 ''\nset {key}\n"
    code, out = run(["scutil"], input=script)
    assert code == 0, out
    dns = run(["scutil", "--dns"])[1]
    run(["scutil"], input=f"remove {key}\n")
    assert "198.51.100.53" in dns, dns[:400]
    return "nameserver visible in scutil --dns"


@step("read network interfaces and the default route")
def _():
    return {"default": run(["route", "-n", "get", "default"])[1][:300], "ifaces": run(["ifconfig", "-l"])[1]}


if utun.get("sock"):
    utun["sock"].close()
print(json.dumps(results, indent=2))
failed = [item["step"] for item in results if not item["ok"]]
print("FAILED STEPS:", failed or "none", file=sys.stderr)
