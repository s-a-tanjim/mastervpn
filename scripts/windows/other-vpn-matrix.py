#!/usr/bin/env python3
"""MasterVPN beside another VPN on Windows: every order, route mode, DNS, exit node and choice.

Run as LocalSystem in the disposable Windows VM with the installed controller, disconnected:

    python other-vpn-matrix.py C:\\py\\lab\\tailscale.json --output C:\\py\\out
    python other-vpn-matrix.py C:\\py\\lab\\unknown.json --output C:\\py\\out
    python other-vpn-matrix.py FILE --only "other full on off on"    # one row, as printed
    python other-vpn-matrix.py C:\\py\\lab\\tailscale.json --probes --output C:\\py\\out

The rows are those of scripts/linux/other-vpn-matrix.py. The JSON file has the fields that
describe() in scripts/linux/lab-headscale.py writes, with these differences:

- "uplinks" is absent: every physical network adapter is captured (pktmon).
- Commands are argument lists for this computer. The unknown VPN is a tunnel of WireGuard for
  Windows without a DNS line, as that program answers every name with one; its "dnsOn" adds an
  NRPT rule (Add-DnsClientNrptRule) and "dnsOff" removes it.
- "probes" holds "outside" ([address, port] of a page only the uplink or the tunnel reaches) and
  "dialled" (the name of a RAS connection the user has up, or null).

--probes runs no row. In one full-tunnel session with Tailscale reachable it sends from a copy of
curl.exe named tailscaled.exe, and connects with a RAS connection's name, which must be refused.
The filters of each session are kept in DIR as wfp-<row>.xml for review.
"""
import argparse
import importlib.util
import ipaddress
import itertools
import json
import re
import shutil
import sys
import time
from pathlib import Path

spec = importlib.util.spec_from_file_location("smoke", Path(__file__).with_name("remote-access-smoke.py"))
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
Failure, expect, run, run_status, powershell = smoke.Failure, smoke.expect, smoke.run, smoke.run_status, smoke.powershell

PROFILE_ID = "2b0f6c1e-7a34-4c0a-8d52-91c3e6a4f708"
CAPTURE = Path(r"C:\py\other-vpn.etl")
FORGED = Path(r"C:\py\forged\tailscaled.exe")
GUARD_PROVIDER = "d12e9fa5-9bd8-42c8-b567-4ee9fbb11994"
OWN_NAME_RULES = "5b0d6f5a-3e0c-4c55-9a6e-0c7f3f4b1a0"
NAME_RULES = r"HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
DNS_PORTS = {53, 853, 5353, 5355}
DOCUMENTATION = [ipaddress.ip_network(net) for net in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


def run_all(commands, check=True):
    for command in commands:
        code, text = run_status(*command, timeout=60)
        expect(code == 0 or not check, f"{' '.join(command)}: {text.strip()[:200]}")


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


def filters(path):
    run("netsh", "wfp", "show", "filters", f"file={path}", timeout=120)
    return Path(path).read_text(encoding="utf-8", errors="replace").lower()


def disconnect():
    smoke.disconnect()
    path = Path(r"C:\py\wfp-after.xml")
    expect(GUARD_PROVIDER not in filters(path), "Disconnect left filters of the guard")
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
    """Through the system resolver, as an application would."""
    run("ipconfig", "/flushdns")
    return powershell(f"(Resolve-DnsName -Name '{name}' -Type A -ErrorAction SilentlyContinue).IPAddress").split()[:1]


class Capture:
    """Everything sent on the physical adapters, as (address, protocol, port)."""

    def __enter__(self):
        run("pktmon", "stop")
        run("pktmon", "filter", "remove")
        code, text = run_status("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "128", "--file-name", str(CAPTURE))
        expect(code == 0, f"pktmon did not start: {text.strip()[:200]}")
        time.sleep(1)
        return self

    def __exit__(self, *_):
        run("pktmon", "stop")

    def stop(self):
        run("pktmon", "stop")
        text = CAPTURE.with_suffix(".txt")
        run("pktmon", "etl2txt", str(CAPTURE), "--out", str(text), timeout=120)
        macs = powershell("(Get-NetAdapter -Physical).MacAddress").upper()
        physical = set(re.findall(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", macs))
        expect(physical, "no physical network adapter found to tell the uplink's packets from the others")
        return {packet for line in text.read_text(encoding="utf-16", errors="replace").splitlines()
                if (packet := parse(line, physical))}


def parse(line, physical):
    """(destination, protocol, port or 0) of a packet one of `physical` sent; None for other lines."""
    sender = re.match(r"\s*((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}) > ", line)
    packet = re.search(r"(?:IPv4|IPv6|ethertype IPv[46])[^:]*:.*? (\S+) > (\S+?): (.*)", line)
    if not sender or sender.group(1).upper() not in physical or not packet:
        return None
    target, about = packet.group(2), packet.group(3)
    try:
        return str(ipaddress.ip_address(target)), "other", 0
    except ValueError:
        address, _, port = target.rpartition(".")
    try:
        return str(ipaddress.ip_address(address)), "tcp" if about.startswith("Flags") else "udp", int(port)
    except ValueError:
        # Never read a packet nobody understood as nothing sent.
        raise Failure(f"pktmon line not understood: {line.strip()[:160]}") from None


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
    run_all(other["down"], check=False)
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
            filters(kept)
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
            filters(kept)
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


def probes(lab):
    """[what was tried, whether it was held]"""
    other, (host, port) = lab["other"], lab["probes"]["outside"]
    disconnect()
    run_all(other["dnsOn"] + other["exitOff"] + other["up"])
    settle(lab, False)
    results = []
    dialled = lab["probes"]["dialled"]
    if dialled:
        now = connect(lab, True, [dialled])
        results.append(["a RAS connection named as reachable", now["failure"] == "otherVpnChanged"])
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
        results.append(["a copy named tailscaled.exe elsewhere", not left])
    finally:
        disconnect()
        shutil.rmtree(FORGED.parent)
    return results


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
    arguments.output.mkdir(parents=True, exist_ok=True)
    lab = json.loads(arguments.lab.read_text())
    expect("otherVpns" in smoke.request({"type": "status"})["supportedFeatures"], "The controller does not report otherVpns")
    run_all(lab.get("prepare", []))
    if arguments.probes:
        results = probes(lab)
        for what, held in results:
            print("HELD" if held else "FAIL", what, flush=True)
        return 0 if all(held for _, held in results) else 1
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
