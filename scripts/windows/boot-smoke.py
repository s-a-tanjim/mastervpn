#!/usr/bin/env python3
"""What stays blocked on Windows when the service or the computer stops: crash, restart, Fast Startup.

Run as LocalSystem in the VM of remote-access-smoke.py, with its lab server up, the controller
installed and nothing connected. The lab arguments are that script's.

    python boot-smoke.py crash [--protocol wireguard]
    python boot-smoke.py arm restart|fast|reset [--protocol wireguard]
    python boot-smoke.py after-boot       # once the VM runs again
    python boot-smoke.py clean            # after a failure

`crash` needs one run. The others need two, with the host between them: `arm` turns lockdown on,
connects a full tunnel, kills the service so that a failed session holds its guard, writes
C:\\py\\boot-state.json and shuts down. It also makes the lab's default route a persistent one that
wins, without which the lab server would see nothing after the boot whatever left; `after-boot` and
`clean` put the route back as it was.

    restart  Windows restarts by itself.
    fast     A shutdown as from the Start menu (shutdown /s /hybrid). Start the VM from the host
             when it is off: VBoxManage startvm win-test --type headless
    reset    `arm` ends with the computer still running. Cut its power from the host:
             VBoxManage controlvm win-test reset

The lab server records what reaches it from this computer all the while. Prints PASS, FAIL or SKIP.
After a failure the run ends the session and lockdown, without the service if need be, so the VM stays
reachable: run it as a scheduled task, which goes on when lockdown cuts SSH.
Needs remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import datetime
import importlib.util
import json
import re
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
Failure, Skip, expect, powershell = smoke.Failure, smoke.Skip, smoke.expect, smoke.powershell
GUARD, LOCKDOWN, own_filters = smoke.GUARD_PROVIDER, smoke.LOCKDOWN_PROVIDER, smoke.own_filters

STATE = Path(r"C:\py\boot-state.json")
# The lab's default route as it was before `arm`.
ROUTE = Path(r"C:\py\boot-route.json")
RECORD = "/run/ra-boot.txt"
# Kernel-Boot's event 27 says how Windows started.
BOOT_TYPES = {0: "full", 1: "fast"}


def boot_type(message):
    """"full" or "fast", from Kernel-Boot's "The boot type was 0x1."; None if it says neither."""
    found = re.search(r"0x([0-9a-f]+)", message, re.IGNORECASE)
    return BOOT_TYPES.get(int(found.group(1), 16)) if found else None


def left(record, since):
    """(before, after): what tcpdump -tt saw this computer send beyond the lab network, split at the
    time `since`."""
    before, after = [], []
    for line in record.splitlines():
        stamp = re.match(r"(\d+\.\d+) (.*)", line)
        if stamp:
            (before if float(stamp.group(1)) < since else after).append(stamp.group(2)[:120])
    return before, after


def load(text, booted):
    """The state `arm` wrote, if the computer started since; `booted` is that time."""
    state = json.loads(text)
    if state["how"] not in ("restart", "fast", "reset"):
        raise ValueError(f"unknown kind of shutdown {state['how']!r}")
    if booted <= state["armed"]:
        raise ValueError("the computer has not been started since `arm`")
    return state


def default_routes(text):
    """{(card, gateway): (route metric, interface metric)} of `CARD|GATEWAY|METRIC|METRIC` lines."""
    found = {}
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[2].isdigit():
            found[parts[0], parts[1]] = int(parts[2]), int(parts[3] or 0)
    return found


def wins(routes, route):
    """Whether Windows prefers `route` to every other default route: the lowest sum of metrics."""
    return route in routes and all(sum(routes[route]) < sum(metrics) for other, metrics in routes.items() if other != route)


def lab_route():
    return smoke.LAB_CARD, smoke.LAB_GATEWAY


def routes(store):
    return default_routes(powershell(f"Get-NetRoute -DestinationPrefix 0.0.0.0/0 -PolicyStore {store} -ErrorAction SilentlyContinue | "
                                     "ForEach-Object { \"$($_.InterfaceAlias)|$($_.NextHop)|$($_.RouteMetric)|$($_.InterfaceMetric)\" }"))


def route_command(action, *more):
    card, gateway = lab_route()
    index = powershell(f"(Get-NetAdapter -Name '{card}').ifIndex").strip()
    expect(index.isdigit(), f"no adapter {card!r}: {index[:200]}")
    return smoke.run_status("route", *action, "0.0.0.0", "mask", "0.0.0.0", gateway, *more, "if", index)


def keep_route():
    """Makes the lab's default route persistent, with a metric that wins after the boot too."""
    route = lab_route()
    if not ROUTE.exists():
        was = {store: routes(store).get(route, (None,))[0] for store in ("ActiveStore", "PersistentStore")}
        ROUTE.write_text(json.dumps(was))
    # A route that is there already cannot be added.
    route_command(["delete"])
    # New-NetRoute's persistent route comes back with metric 256.
    code, text = route_command(["-p", "add"], "metric", "1")
    active, kept = routes("ActiveStore"), routes("PersistentStore")
    expect(code == 0 and route in kept, f"the lab's default route is not persistent: {text.strip()[:200]}; persistent: {kept}")
    expect(wins(active, route), f"the default route of {route[0]} does not win, so the lab server would see nothing: {active}")


def put_route_back():
    if not ROUTE.exists():
        return
    (card, gateway), was = lab_route(), json.loads(ROUTE.read_text())
    route_command(["delete"])
    for store, metric in was.items():
        if metric is not None:
            powershell(f"New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '{card}' -NextHop {gateway} "
                       f"-RouteMetric {metric} -PolicyStore {store} | Out-Null")
    now = {store: routes(store).get((card, gateway), (None,))[0] for store in was}
    expect(now == was, f"the metrics of the lab's default route were {was} and are {now}")
    ROUTE.unlink()


def controller():
    return smoke.request({"type": "status"})


def answering(timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            return controller()
        except (OSError, RuntimeError):
            time.sleep(1)
    raise Failure("the service does not answer on its pipe")


def lockdown(enabled):
    # The attached networks stay reachable: the harness needs the lab server.
    smoke.request({"type": "setLockdown", "enabled": enabled, "allowLan": True})


def blocked(what):
    page = smoke.fetch(smoke.INTERNET, 4)
    expect(page.startswith("ERR"), f"{what}: the internet page is reachable: {page!r}")


def kill_service():
    smoke.run("taskkill", "/F", "/PID", str(smoke.service_pid()))


def failed_session(protocol):
    """Lockdown on, and a session whose service was killed: its guard holds, and the restarted
    service offers it to Disconnect."""
    expect(not smoke.leftovers(), f"dirty before start: {smoke.leftovers()}")
    lockdown(True)
    blocked("lockdown without a session")
    smoke.connected(protocol, smoke.everything_but_lan(), allow_lan=True)
    page = smoke.fetch(smoke.INTERNET)
    expect(page.startswith(smoke.TUNNEL_PREFIX[protocol]), f"not through the tunnel: {page!r}")
    kill_service()
    found = own_filters()
    expect(sum(found[GUARD]) and found[LOCKDOWN][0], f"filters right after the kill: {found}")
    for _ in range(5):
        page = smoke.fetch(smoke.INTERNET, 2)
        expect(page.startswith(("ERR", smoke.TUNNEL_PREFIX[protocol])), f"traffic left after the kill: {page!r}")
    now = answering()
    smoke.recovered(now["connection"])
    expect(now["lockdown"]["enforced"], "lockdown is not enforced after the kill")
    found = own_filters()
    expect(sum(found[GUARD]) and found[LOCKDOWN][0], f"filters once the service runs again: {found}")
    # A RAS connection outlives the service.
    page = smoke.fetch(smoke.INTERNET, 4)
    expect(page.startswith(("ERR", smoke.TUNNEL_PREFIX[protocol])), f"traffic left once the service runs again: {page!r}")
    print(f"    after the kill: the session is offered to Disconnect; filters (persistent, other): {found}")


def finish():
    """Disconnect, with lockdown still on, and then lockdown off."""
    if smoke.status()["phase"] != "disconnected":
        final = smoke.disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    blocked("lockdown after Disconnect")
    found = own_filters()
    expect(not sum(found[GUARD]) and found[LOCKDOWN][0], f"filters after Disconnect: {found}")
    lockdown(False)
    found = own_filters()
    expect(not sum(found[GUARD] + found[LOCKDOWN]), f"filters with lockdown off: {found}")
    expect(not smoke.leftovers(), f"left behind: {smoke.leftovers()}")
    expect(smoke.fetch(smoke.INTERNET) == smoke.DIRECT_EXIT, "the direct path did not return")


def crash(protocol):
    failed_session(protocol)
    finish()


def server_offset():
    """The lab server's clock minus this computer's."""
    asked = time.time()
    return float(smoke.server("date +%s.%N").strip()) - (asked + time.time()) / 2


def arm(how, protocol):
    if how == "fast":
        code, text = smoke.run_status("powercfg", "/hibernate", "on")
        if code:
            raise Skip(f"this VM cannot hibernate, so Windows has no Fast Startup here: {text.strip()[:200]}")
        smoke.run("reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                  "/v", "HiberbootEnabled", "/t", "REG_DWORD", "/d", "1", "/f")
    keep_route()
    failed_session(protocol)
    # Everything this computer sends beyond the lab network; lockdown lets nothing of it through.
    smoke.server("sudo systemctl stop ra-boot 2>/dev/null; sudo systemd-run --quiet --unit=ra-boot sh -c "
                 "\"timeout 3600 tcpdump -tt -nn -l -i enp0s8 'src host 172.31.1.1 and not dst net 172.31.1.0/24 "
                 f"and not multicast and not broadcast' > {RECORD} 2>/dev/null\"")
    time.sleep(2)
    recording("before the shutdown")
    STATE.write_text(json.dumps({"how": how, "protocol": protocol, "armed": time.time()}))
    print(f"ARMED {how}. After the boot: boot-smoke.py after-boot", flush=True)
    if how == "reset":
        # What the disk has not got yet would be lost, this script's state with it.
        powershell("Write-VolumeCache C")
    else:
        smoke.run("shutdown", *(["/s", "/hybrid"] if how == "fast" else ["/r"]), "/t", "5")


def recording(when):
    state = smoke.server("systemctl is-active ra-boot", check=False).strip()
    expect(state == "active", f"the lab server does not record {when} ({state or 'no answer'}), so nothing is proven")


def unix_time(moment):
    """Seconds since 1970 of a PowerShell expression that gives a DateTime."""
    text = powershell(f"([DateTimeOffset]({moment})).ToUnixTimeMilliseconds()").strip()
    expect(text.lstrip("-").isdigit(), f"no time for {moment}: {text[:200]}")
    return int(text) / 1000


def after_boot():
    now = answering()
    event = "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-Boot'; Id=27} -MaxEvents 1"
    state = load(STATE.read_text(), unix_time(f"({event}).TimeCreated"))
    how, started = state["how"], boot_type(powershell(f"({event}).Message"))
    print(f"    {how}: Windows made a {started} start at {datetime.datetime.now():%H:%M:%S}")
    found, connection = own_filters(), now["connection"]
    print(f"    filters (persistent, other): {found}; session: {connection['phase']}, {connection['protection']}")
    expect(now["lockdown"]["enabled"] and now["lockdown"]["enforced"], f"lockdown after the boot: {now['lockdown']}")
    expect(found[LOCKDOWN][0], "lockdown's persistent filters are gone")
    blocked("after the boot")
    if how == "fast" and started != "fast":
        finish()
        raise Skip("Windows made a full start instead of a fast one; lockdown held")
    if sum(found[GUARD]):
        # The kernel, and the filtering engine in session 0, went on where they were.
        expect(how == "fast", "the session's filters survived a full start")
        smoke.recovered(connection)
    else:
        expect((connection["phase"], connection["protection"]) == ("disconnected", "off"),
               f"the guard is gone, but the session is {connection['phase']}, {connection['protection']}")
        expect(not found[LOCKDOWN][1], "lockdown's pass for a session is open without a session")
    active = routes("ActiveStore")
    expect(wins(active, lab_route()), f"after the boot the default route of {smoke.LAB_CARD} does not win, so the lab server saw nothing: {active}")
    recording("after the boot")
    # The engine enforces lockdown from its own start; nothing is claimed for the time before.
    engine = unix_time("(Get-Process -Id (Get-CimInstance Win32_Service -Filter \"Name='BFE'\").ProcessId).StartTime")
    record = smoke.server(f"sudo systemctl stop ra-boot 2>/dev/null; cat {RECORD}")
    before, after = left(record, engine + server_offset() + 1)
    print(f"    sent beyond the lab network before the filtering engine started: {len(before)} packets {before[:3]}")
    expect(not after, f"left after the filtering engine had started: {after[:4]}")
    finish()


def clean():
    """Each step runs whatever became of the one before."""
    problems = smoke.open_network()
    for step in (lambda: smoke.server("sudo systemctl stop ra-boot 2>/dev/null; true", check=False), put_route_back,
                 lambda: STATE.unlink(missing_ok=True)):
        try:
            step()
        except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
            problems.append(str(error))
    expect(not problems, f"not cleaned up: {'; '.join(problems)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("phase", choices=("crash", "arm", "after-boot", "clean"))
    parser.add_argument("how", nargs="?", choices=("restart", "fast", "reset"))
    parser.add_argument("--protocol", default="wireguard", choices=sorted(smoke.SUPPORTED))
    smoke.lab_arguments(parser)
    args = parser.parse_args()
    smoke.require_vm(__file__)
    if (args.phase == "arm") != bool(args.how):
        parser.error("`arm` takes restart, fast or reset; the other phases take nothing")
    if args.phase in ("crash", "arm"):
        smoke.prepare(args)
    else:
        # Lockdown blocks the page `prepare` asks for.
        smoke.use_lab(args)
    label = f"{args.phase}{f'-{args.how}' if args.how else ''}"
    result = 1
    try:
        {"crash": lambda: crash(args.protocol), "arm": lambda: arm(args.how, args.protocol),
         "after-boot": after_boot, "clean": clean}[args.phase]()
        # An armed computer has proven nothing yet.
        if args.phase != "arm":
            print(f"PASS {label}", flush=True)
        result = 0
    except Skip as reason:
        print(f"SKIP {label}: {reason}", flush=True)
        result = 0
    except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
        print(f"FAIL {label}: {error}", flush=True)
    finally:
        if args.phase != "arm" or result:
            try:
                clean()
            except Failure as error:
                print(f"    {error}", flush=True)
            if args.phase != "arm":
                smoke.trust("off")
    return result


if __name__ == "__main__":
    sys.exit(main())
