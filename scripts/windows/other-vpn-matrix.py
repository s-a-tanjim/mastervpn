#!/usr/bin/env python3
"""MasterVPN beside another VPN on Windows: every order, route mode, DNS, exit node and choice.

Run as LocalSystem in the disposable Windows VM with the installed controller, disconnected:

    python other-vpn-matrix.py C:\\py\\lab\\tailscale.json --output C:\\py\\out
    python other-vpn-matrix.py C:\\py\\lab\\unknown.json --output C:\\py\\out
    python other-vpn-matrix.py FILE --only "other full on off on"    # one row, as printed
    python other-vpn-matrix.py C:\\py\\lab\\tailscale.json --probes --output C:\\py\\out

The rows are those of scripts/linux/other-vpn-matrix.py. other-vpn-lab.py makes the JSON files and
what they name. They have the fields that describe() in scripts/linux/lab-headscale.py writes, with
these differences:

- "uplinks" is absent: every physical network adapter is captured (pktmon).
- Commands are argument lists for this computer. The unknown VPN is a tunnel of WireGuard for
  Windows without a DNS line, as that program answers every name with one; its "dnsOn" adds an
  NRPT rule (Add-DnsClientNrptRule) and "dnsOff" removes it.
- "probes" holds "outside" ([address, port] of a page only the uplink or the tunnel reaches) and
  "dialled" (the name of a RAS connection the user has up, or null).

The lab's default route must be this computer's only one: Windows calls a gateway dead that a session
kept it from, and then sends direct traffic to another. A row that starts without it, or with the
other VPN still up, fails as "Setup:" and says nothing about MasterVPN.

--probes runs no row. In one full-tunnel session with Tailscale reachable it sends from a copy of
curl.exe named tailscaled.exe, and connects with a RAS connection's name, which must be refused.
It also looks up the kept VPN's names, asks its DNS servers from a program of its own, which must have no
answer, and by name through Windows, and adds a name rule that must take the DNS Client's permit away.
Each line is HELD, FAIL or KNOWN: an accepted risk of docs/security.md, which does not fail the run.
The state of the filtering engine in each session is kept in DIR as wfp-<row>.xml for review.
Needs remote-access-smoke.py and what that lists with --files beside it.
"""
import argparse
import collections
import importlib.util
import ipaddress
import itertools
import json
import shutil
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
Failure, expect, run, run_status, powershell = smoke.Failure, smoke.expect, smoke.run, smoke.run_status, smoke.powershell
Capture = smoke.Capture

PROFILE_ID = "2b0f6c1e-7a34-4c0a-8d52-91c3e6a4f708"
FORGED = Path(r"C:\py\forged\tailscaled.exe")
OWN_NAME_RULES = "5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a0"
NAME_RULES = r"HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
LOOKUP_PERMIT = "MasterVPN permit another VPN's DNS servers to Windows' DNS Client"
PROBE_ZONE = "probe.example.com"
HELD, KNOWN, FAIL = "HELD", "KNOWN", "FAIL"
DNS_PORTS = {53, 853, 5353, 5355}
# SSDP and WS-Discovery to the link-scope group of IPv6.
DEVICE_SEARCH_ON_THE_LINK = {("ff02::c", "udp", 1900), ("ff02::c", "udp", 3702)}
DOCUMENTATION = [ipaddress.ip_network(net) for net in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def run_all(commands, check=True):
    for command in commands:
        code, text = run_status(*command, timeout=60)
        expect(code == 0 or not check, f"{' '.join(command)}: {text.strip()[:200]}")


def route_fault(routes):
    """What is wrong with the default routes for a row, or None."""
    lab = smoke.LAB_CARD, smoke.LAB_GATEWAY
    if set(routes) == {lab}:
        return None
    others = "; ".join(f"route delete 0.0.0.0 mask 0.0.0.0 {gateway} (on {card})" for card, gateway in sorted(set(routes) - {lab}))
    return " and ".join(filter(None, [
        f"there is no default route to {lab[1]} on {lab[0]}" if lab not in routes else None,
        f"the lab's default route must be the only one, so first: {others}" if others else None]))


def networks_routed(lab):
    """The routes into the other VPN's networks that are on its interface: none once it is down."""
    networks = [ipaddress.ip_network(net) for net in lab["other"]["networks"]]
    listed = powershell(f"Get-NetRoute -InterfaceAlias '{lab['other']['interface']}' -ErrorAction SilentlyContinue "
                        "| ForEach-Object { $_.DestinationPrefix }").split()
    return [prefix for prefix in listed
            if any(net.version == (6 if ":" in prefix else 4) and ipaddress.ip_network(prefix, strict=False).subnet_of(net) for net in networks)]


def stop_other(lab):
    """The other VPN down. Its program fails when it is down already, so its routes are what counts."""
    said = [text.strip()[:200] for code, text in (run_status(*command, timeout=60) for command in lab["other"]["down"]) if code]
    deadline = time.monotonic() + 15
    while routed := networks_routed(lab):
        expect(time.monotonic() < deadline, f"Setup: the other VPN did not stop, routes {routed}: {said or 'its program reported no error'}")
        time.sleep(1)


def require_direct(lab):
    """What every row starts from: one way out, which works."""
    fault = route_fault(smoke.routes())
    expect(not fault, f"Setup: {fault}")
    for page, direct in zip(lab["internet"]["pages"], lab["internet"]["directExits"], strict=True):
        got = fetch(page)
        expect(got == direct, f"Setup: disconnected, {page} saw {got}, not {direct}: is the lab server up, "
                              f"and does Get-NetRoute call {smoke.LAB_GATEWAY} dead?")


# The controller.

def wait(done, timeout, what):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = smoke.status()
        if done(current):
            return current
        time.sleep(0.3)
    raise Failure(f"{what}: timed out in phase {current['phase']}, failure {current['failure']}")


def connect(lab, full, names):
    time.sleep(1)  # The controller takes one Connect per 500 ms.
    smoke.request({"type": "connect", "profileId": PROFILE_ID, "profileRevision": 1,
                   "source": Path(lab["profile"]).read_text(), "allowBootstrapDns": False, "allowLan": True,
                   "destinations": None if full else lab["tunnel"]["networks"], "otherVpns": names,
                   "domains": None, "dns": None})
    return wait(lambda now: now["phase"] in ("connected", "failed") or now["failure"], 60, "Connect")


def disconnect():
    smoke.disconnect()
    left = sum(smoke.own_filters()[smoke.GUARD_PROVIDER])
    expect(not left, f"Disconnect left {left} filters of the guard")
    expect(OWN_NAME_RULES not in name_rules(), "Disconnect left name rules")


# The other VPN's state.

def name_rules():
    return powershell(f"Get-ChildItem '{NAME_RULES}' -ErrorAction SilentlyContinue | ForEach-Object {{ "
                      "$_.PSChildName + ' ' + ($_.GetValue('Name') -join ',') + ' ' + $_.GetValue('GenericDNSServers') }").lower()


def snapshot(lab):
    """The routes and DNS that a session must leave as they are."""
    name = lab["other"]["interface"]
    listing = lambda script: sorted(powershell(script).split("\n"))  # noqa: E731
    return {
        "routes": listing(f"Get-NetRoute -InterfaceAlias '{name}' | ForEach-Object {{ $_.DestinationPrefix + ' ' + $_.NextHop }}"),
        "DNS": listing(f"(Get-DnsClientServerAddress -InterfaceAlias '{name}').ServerAddresses"),
        "name rules": sorted(name_rules().split("\n")),
    }


def exit_node_on(lab):
    return bool(powershell(f"Get-NetRoute -InterfaceAlias '{lab['other']['interface']}' -DestinationPrefix 0.0.0.0/0,::/0 "
                           "-ErrorAction SilentlyContinue | ForEach-Object { $_.DestinationPrefix }").strip())


def name_servers():
    """The DNS servers of other programs' name rules."""
    return sorted({server for rule in name_rules().splitlines() if rule.strip() and OWN_NAME_RULES not in rule
                   for server in rule.split()[2].replace(";", ",").split(",") if server})


def claimed_names():
    """The namespaces of other programs' name rules."""
    return {name for rule in name_rules().splitlines() if rule.strip() and OWN_NAME_RULES not in rule
            for name in rule.split()[1].split(",")}


def conflicts(lab):
    """The failures this state may stop a connection with."""
    tailscale = lab["kind"] == "tailscale"
    return ({"tailscaleExitNode"} if exit_node_on(lab) else set()) | (
        {"tailscaleDns" if tailscale else "otherDns"} if "." in claimed_names() else set())


# Probes.

def fetch(url):
    got = smoke.fetch(url, timeout=4)
    return None if got.startswith("ERR") else got.removeprefix("exit=")


def resolve(name):
    """Through the DNS Client service, as an application would, but without the hosts file:
    Tailscale writes its peers' names there."""
    run("ipconfig", "/flushdns")
    return powershell(f"(Resolve-DnsName -Name '{name}' -Type A -NoHostsFile -ErrorAction SilentlyContinue).IPAddress").split()[:1]


def lookup_permits():
    """The filters that let the DNS Client service ask a kept VPN's DNS servers."""
    return smoke.wfp.named(smoke.filters(), LOOKUP_PERMIT)


def leaks(lab, seen, full, reachable):
    """What left the uplinks and should not have. In split mode only the protected networks and
    DNS count; the rest is the user's direct traffic."""
    protected = [ipaddress.ip_network(net) for net in lab["tunnel"]["networks"] + lab["other"]["networks"]]
    within = lambda ip, nets: any(ip in net for net in nets if net.version == ip.version)  # noqa: E731
    found = []
    for address, protocol, port in sorted(seen):
        ip = ipaddress.ip_address(address)
        if [address, port] in [[transport[0], transport[2]] for transport in lab["transport"]]:
            continue
        # Neighbour discovery and IGMP stay on the link; so does DHCP.
        if (protocol == "other" and (ip.is_link_local or ip.is_multicast)) or port in (67, 547):
            continue
        # Windows' own search for devices (SSDP, WS-Discovery), to a group that no router passes on. The policy
        # leaves the link's own multicast off the tunnel. SSDP over IPv4 (239.255.255.250) can be routed and is a leak.
        if (address, protocol, port) in DEVICE_SEARCH_ON_THE_LINK:
            continue
        dns = port in DNS_PORTS
        if not dns and ip.is_private and not within(ip, DOCUMENTATION + protected):
            continue  # An attached local network: allowLan is on.
        if not dns and address in lab["other"]["outer"] and reachable and lab["kind"] == "tailscale":
            continue
        if full or dns or within(ip, protected):
            found.append(f"{protocol} {address}:{port}")
    return found


# One row.

def check_session(lab, full, pinned, first, claimed):
    """`pinned`: the other VPN was up and allowed when MasterVPN connected."""
    tunnel, other = lab["tunnel"], lab["other"]
    expect(fetch(tunnel["page"]) is not None, "The tunnel's page is unreachable")
    for page, direct, tunnelled in zip(lab["internet"]["pages"], lab["internet"]["directExits"],
                                       lab["internet"]["tunnelExits"], strict=True):
        got = fetch(page)
        expect(got == (tunnelled if full else direct), f"{page} saw {got}")
    if first == "other" or full:
        for page in other["pages"]:
            expect((fetch(page) is not None) == pinned, f"{page} is {'blocked' if pinned else 'reachable'}")
    got = resolve(tunnel["name"])
    expect(got == [tunnel["address"]], f"{tunnel['name']} resolved to {got}")
    for name, address in other["names"].items():
        got = resolve(name)
        expect(got == ([address] if pinned and claimed else []), f"{name} resolved to {got}")
    now = smoke.status()
    expect(now["phase"] == "connected" and now["protection"] == "enforcing",
           f"The session ended in {now['phase']}, failure {now['failure']}")
    if first == "other":
        listed = [(vpn["interface"], vpn["reachable"], vpn["changed"]) for vpn in now["routing"].get("otherVpns", [])]
        expect((other["interface"], pinned, False) in listed, f"Status lists {listed}")


def settle(lab, exit_on):
    """The other VPN is up and shows the state the row asks for."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if all(fetch(page) is not None for page in lab["other"]["pages"]) and exit_node_on(lab) == exit_on:
            return
        time.sleep(1)
    raise Failure("Setup: the other VPN did not come up")


def row(lab, output, first, routing, dns, exit_node, reachable):
    other, full, allowed = lab["other"], routing == "full", reachable == "on"
    disconnect()
    stop_other(lab)
    require_direct(lab)
    prepare = other["dnsOn" if dns == "on" else "dnsOff"]
    if "exitOn" in other:
        prepare = prepare + other["exitOn" if exit_node == "on" else "exitOff"]
    run_all(prepare)
    kept = output / f"wfp-{'-'.join((first, routing, dns, exit_node, reachable)).replace('--', '-')}.xml"
    if first == "other":
        run_all(other["up"])
        settle(lab, exit_node == "on")
        before, conflict = snapshot(lab), conflicts(lab)
        now = connect(lab, full, [other["interface"]] if allowed else [])
        if conflict:
            expect(now["failure"] in conflict, f"Connect gave {now['phase']}, failure {now['failure']}; wanted {conflict}")
            outcome = f"refused: {now['failure']}"
        else:
            expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
            smoke.filters(kept)
            with Capture() as capture:
                check_session(lab, full, allowed, first, dns == "on")
                found = leaks(lab, capture.stop(), full, allowed)
            expect(not found, f"Left the uplink: {found}")
            outcome = "both reachable" if allowed else "other VPN blocked"
        disconnect()
        after = snapshot(lab)
        for part, value in before.items():
            expect(after[part] == value, f"After Disconnect the other VPN's {part} differ: {value} became {after[part]}")
    else:
        now = connect(lab, full, [])
        expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
        with Capture() as capture:
            # Blocked from its servers in full mode, it may never come up.
            run_all(other["up"], check=False)
            time.sleep(12)
            smoke.filters(kept)
            conflict = conflicts(lab)
            if conflict:
                now = wait(lambda now: now["failure"], 60, f"A conflict ({conflict}) while connected")
                expect(now["failure"] in conflict, f"The session failed with {now['failure']}; wanted {conflict}")
            else:
                check_session(lab, full, False, first, False)
            found = leaks(lab, capture.stop(), full, False)
        expect(not found, f"Left the uplink: {found}")
        now = smoke.status()
        expect(now["protection"] != "off", "The session dropped its guard")
        outcome = f"session stopped: {now['failure']}" if conflict else (
            "other VPN blocked" if full else "other VPN is direct traffic")
        disconnect()
    settle(lab, exit_node == "on")
    return outcome


def held(was_held):
    return HELD if was_held else FAIL


def named_lookup(server, answer, permits):
    """[what was tried, its outcome] for a lookup that names a kept VPN's DNS server. Any answer but a timeout,
    "no such name" included, came from the server. The guard cannot tell names apart, so that is accepted while
    the DNS Client may ask this server; without such a permit the query went a way that nothing allows."""
    what = f"a lookup that names {server} through Windows ({answer[:80]})"
    if "timeout" in answer:
        return [what, HELD]
    if smoke.wfp.permits(permits, server):
        return [f"{what}: docs/security.md, Other names at another VPN's resolver", KNOWN]
    return [f"{what}, which the DNS Client has no permit to ask", FAIL]


def lookup_probes(lab):
    """Who reaches the kept VPN's DNS servers, in a session that keeps it: [what was tried, its outcome]"""
    names, servers = lab["other"]["names"], name_servers()
    expect(servers, "Setup: the other VPN has no name rule")
    for name, address in names.items():
        got = resolve(name)
        expect(got == [address], f"{name} resolved to {got}")
    name = next(iter(names))
    results = [[f"a program's own lookup at {server}", held(not smoke.replied(server, name))] for server in servers]
    permits = lookup_permits()
    expect(permits, "The DNS Client has no permit before the rule is added")
    # A name no rule covers, or Windows would ask the rule's servers.
    results += [named_lookup(server, smoke.lookup(f"direct.{PROBE_ZONE}", server), permits) for server in servers]
    # A rule that sends one more name there: the filters cannot tell the names apart, so they must go.
    powershell(f"Add-DnsClientNrptRule -Namespace '.{PROBE_ZONE}' -NameServers {','.join(servers)} -Comment '{PROBE_ZONE}'")
    try:
        time.sleep(8)  # A full check runs every 5 s.
        expect(PROBE_ZONE in name_rules(), "Setup: the added name rule is not there")
        results.append(["a new name rule for its DNS servers", held(not lookup_permits())])
        expect(smoke.status()["phase"] == "connected", "The added name rule ended the session")
    finally:
        powershell(f"Get-DnsClientNrptRule | Where-Object Comment -eq '{PROBE_ZONE}' | Remove-DnsClientNrptRule -Force")
    return results


def probes(lab):
    """[what was tried, its outcome]"""
    other, (host, port) = lab["other"], lab["probes"]["outside"]
    disconnect()
    run_all(other["dnsOn"] + other["exitOff"] + other["up"])
    settle(lab, False)
    results = []
    dialled = lab["probes"]["dialled"]
    if dialled:
        now = connect(lab, True, [dialled])
        results.append(["a RAS connection named as reachable", held(now["failure"] == "otherVpnChanged")])
        disconnect()
    FORGED.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(r"C:\Windows\System32\curl.exe", FORGED)
    source = powershell("(Get-NetIPAddress -InterfaceIndex (Get-NetAdapter -Physical | Where-Object Status -eq Up).ifIndex "
                        "-AddressFamily IPv4).IPAddress").split()
    now = connect(lab, True, [other["interface"]])
    expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
    try:
        # As LocalSystem and bound to each physical adapter: only the program's path is wrong.
        with Capture() as capture:
            for address in source:
                run(str(FORGED), "--max-time", "4", "--interface", address, f"http://{host}:{port}/")
            left = any(packet[0] == host and packet[2] == port for packet in capture.stop())
        results.append(["a copy named tailscaled.exe elsewhere", held(not left)])
        results += lookup_probes(lab)
    finally:
        disconnect()
        shutil.rmtree(FORGED.parent)
    return results


def report(results):
    """Prints the outcomes of --probes and returns the exit code."""
    for what, outcome in results:
        print(outcome, what, flush=True)
    count = collections.Counter(outcome for _, outcome in results)
    print(f"{count[HELD]} held, {count[KNOWN]} known, {count[FAIL]} failed", flush=True)
    return 1 if count[FAIL] else 0


def rows(kind):
    exits = ("off", "on") if kind == "tailscale" else ("-",)
    yield from itertools.product(("other",), ("full", "split"), ("on", "off"), exits, ("on", "off"))
    yield from itertools.product(("mastervpn",), ("full", "split"), ("on", "off"), exits, ("-",))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("lab", type=Path)
    parser.add_argument("--output", type=Path, default=Path("."))
    parser.add_argument("--probes", action="store_true")
    parser.add_argument("--only", action="append", help="first routing dns exit reachable")
    arguments = parser.parse_args()
    smoke.require_vm(__file__)
    arguments.output.mkdir(parents=True, exist_ok=True)
    lab = json.loads(arguments.lab.read_text())
    expect("otherVpns" in smoke.request({"type": "status"})["supportedFeatures"], "The controller does not report otherVpns")
    run_all(lab.get("prepare", []))
    try:
        disconnect()
        stop_other(lab)
        require_direct(lab)
    except Failure as error:
        sys.exit(f"Nothing was run. {error}")
    if arguments.probes:
        try:
            results = probes(lab)
        finally:
            run_all(lab["other"]["down"], check=False)
        return report(results)
    results = []
    for cell in rows(lab["kind"]):
        if arguments.only and " ".join(cell) not in arguments.only:
            continue
        try:
            result = {"passed": True, "result": row(lab, arguments.output, *cell)}
        except (Failure, OSError, KeyError, RuntimeError, ValueError) as error:
            result = {"passed": False, "result": f"{type(error).__name__}: {error}"}
        results.append(dict(zip(("first", "routing", "dns", "exitNode", "reachable"), cell, strict=True)) | result)
        print("PASS" if result["passed"] else "FAIL", *cell, "|", result["result"], flush=True)
    try:
        disconnect()
    finally:
        run_all(lab["other"]["down"], check=False)
    (arguments.output / f"matrix-{lab['kind']}.json").write_text(json.dumps(results, indent=1) + "\n")
    return 0 if results and all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
