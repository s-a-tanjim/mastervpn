#!/usr/bin/env python3
"""MasterVPN beside another VPN: every order, route mode, DNS, exit node and choice.

Run as root in a disposable VM with the installed controller, disconnected:

    lab-headscale.py up
    other-vpn-matrix.py /var/tmp/other-vpn-lab/tailscale.json --output DIR
    other-vpn-matrix.py /var/tmp/other-vpn-lab/unknown.json --output DIR
    other-vpn-matrix.py FILE --only "other full on off on"    # one row, as printed
    other-vpn-matrix.py /var/tmp/other-vpn-lab/tailscale.json --probes --output DIR
    other-vpn-matrix.py /var/tmp/other-vpn-lab/unknown.json --local-network --output DIR

The JSON file describes an enrolled VPN and a MasterVPN WireGuard profile; see
describe() in lab-headscale.py. DIR, a directory of root's, gets matrix-<kind>.json
and .md.

Each row checks that MasterVPN connects or refuses with the expected failure, what
is reachable, which resolver sees which name, what leaves the uplinks (captured on
the wire, and by socket owner and mark after the guard), and that the other VPN is
as it was after Disconnect. A VPN started second cannot be named in the request, so
those rows have no Reachable choice.

--probes runs no row. In one full-tunnel session with Tailscale reachable it tries
three ways to make tailscaled, or its mark, carry something outside the tunnel, and
prints for each whether it left. Run `lab-headscale.py dns doh` first for the first.

--local-network runs no row either. NetworkManager joins a network whose router
advertises the domains `~` (which it turns into `~.`, every name) and that of the
tunnel's own name, before Connect and during a session. Neither may refuse or end a
session, take a lookup or slow one down; the same claim on another VPN still refuses.
Its DNS server is a unique-local, an IPv4 and a link-local one in turn. `REPORT` lines
judge no time: they show how lookups of an absent name end once the network's link was
down for a moment, when systemd-resolved may report that link's failure instead.
"""
import argparse
import contextlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hostile_network  # noqa: E402
import ipc_client  # noqa: E402
import lab_machine  # noqa: E402
import root_directory  # noqa: E402

PROFILE_ID = "2b0f6c1e-7a34-4c0a-8d52-91c3e6a4f708"
OBSERVER = "ov_observer"
FORGED_PORT, NOBODY = 45999, 65534
DNS_PORTS = {53, 853, 5353, 5355}
DOCUMENTATION = [ipaddress.ip_network(net) for net in
                 ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
CONNECTED_TIMEOUT = 60
# Seconds. A refused TCP connection that waits for its second SYN takes 1.024 already.
LOOKUP_BOUND = 1.0


class Failure(Exception):
    pass


def expect(condition, message):
    if not condition:
        raise Failure(message)


def run(*command, check=True, stdin=None, timeout=30):
    try:
        result = subprocess.run(command, input=stdin, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        if check:
            raise Failure(f"{' '.join(command)}: timed out") from None
        return ""
    if check and result.returncode:
        raise Failure(f"{' '.join(command)}: {result.stderr.strip()}")
    return result.stdout


def run_all(commands, check=True):
    for command in commands:
        run(*command, check=check)


# The controller.

def ipc(command):
    reply = ipc_client.request_connect(0, command)
    if "Ok" not in reply.get("response", {}):
        raise Failure(f"IPC refused: {reply}")
    return reply["response"]["Ok"]


def status():
    return ipc({"type": "status"})["connection"]


def wait(done, timeout, what):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = status()
        if done(current):
            return current
        time.sleep(0.3)
    raise Failure(f"{what}: timed out in phase {current['phase']}, failure {current['failure']}")


def connect(lab, full, names, domains=None, dns=None):
    ipc({"type": "connect", "profileId": PROFILE_ID, "profileRevision": 1, "source": Path(lab["profile"]).read_text(),
         "allowLan": True, "destinations": None if full else lab["tunnel"]["networks"], "otherVpns": names,
         "domains": domains, "dns": dns})
    return wait(lambda now: now["phase"] in ("connected", "failed") or now["failure"], CONNECTED_TIMEOUT, "Connect")


def disconnect():
    current = status()
    if current["phase"] != "disconnected":
        ipc({"type": "disconnect", "sessionId": current["session"]["id"]})
        wait(lambda now: now["phase"] == "disconnected", 60, "Disconnect")
    tables = run("nft", "list", "tables")
    expect("mvpn_" not in tables.replace("mvpn_lockdown", ""), "Disconnect left a guard")
    expect(not any(rule.get("priority") == 10000 for rule in policy_rules()), "Disconnect left a policy rule")


# The other VPN's state.

def policy_rules():
    return [rule for family in ("-4", "-6") for rule in json.loads(run("ip", "-j", family, "rule", "show") or "[]")]


def routes(*arguments):
    # A missing table is an empty one.
    return [route for family in ("-4", "-6")
            for route in json.loads(run("ip", "-j", family, "route", "show", *arguments, check=False) or "[]")]


def link_dns(interface):
    return [run("resolvectl", what, interface, check=False).strip() for what in ("dns", "domain", "default-route")]


def snapshot(lab):
    """The rules, routes and DNS that a session must leave as they are."""
    interface = lab["other"]["interface"]
    ordered = lambda values: sorted(json.dumps(value, sort_keys=True) for value in values)  # noqa: E731
    return {
        "rules": ordered(rule for rule in policy_rules() if rule.get("priority") != 10000),
        "routes": ordered(routes("dev", interface)),
        "table 52": ordered(routes("table", "52")),
        "DNS": link_dns(interface),
    }


def exit_node_on():
    return any(route["dst"] == "default" for route in routes("table", "52"))


def answers_everything(lab):
    return "~." in link_dns(lab["other"]["interface"])[1].split()


def conflicts(lab):
    """The failures this state may stop a session with."""
    tailscale = lab["kind"] == "tailscale"
    return ({"tailscaleExitNode"} if exit_node_on() else set()) | (
        {"tailscaleDns" if tailscale else "otherDns"} if answers_everything(lab) else set())


# Probes.

def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=4) as response:
            return response.read(256).decode().strip().removeprefix("exit=")
    except OSError:
        return None


def resolve(name):
    """Through the system resolver, as an application would."""
    run("resolvectl", "flush-caches")
    output = run("resolvectl", "query", "--legend=no", "-4", name, check=False, timeout=15)
    return next((word for word in output.split() if word.count(".") == 3 and word.replace(".", "").isdigit()), None)


def log_size(path):
    return Path(path).stat().st_size if Path(path).exists() else 0


def names_since(path, offset):
    if not Path(path).exists():
        return set()
    with open(path, encoding="utf-8") as file:
        file.seek(offset)
        return set(file.read().split())


FORGE = """import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, 36, 0x80000)
for _ in range(3):
    try:
        s.sendto(b"forged", (sys.argv[1], int(sys.argv[2])))
    except PermissionError:
        pass  # The guard's verdict; the capture decides.
"""


def forge(address):
    """Marked packets from an unprivileged program that holds CAP_NET_RAW."""
    run("setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups", "--inh-caps=+net_raw",
        "--ambient-caps=+net_raw", sys.executable, "-I", "-c", FORGE,
        address, str(FORGED_PORT))


class Capture:
    """Everything sent on the uplinks, as (address, protocol, port), and an
    nftables count after the guard of packets that carry the other VPN's mark
    without coming from root."""

    def __init__(self, lab):
        self.lab, self.seen = lab, set()
        self.sockets = []

    def __enter__(self):
        for interface in self.lab["uplinks"]:
            stream = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            stream.bind((interface, 3))
            self.sockets.append(stream)
        uplinks = ", ".join(f'"{name}"' for name in self.lab["uplinks"])
        run("nft", "-f", "-", stdin=f"""table inet {OBSERVER} {{
 counter forged {{}}
 chain egress {{
  type filter hook postrouting priority 400; policy accept;
  oifname {{ {uplinks} }} meta mark & 0xff0000 == 0x80000 meta skuid != 0 counter name forged
 }}
}}""")
        return self

    def __exit__(self, *_):
        for stream in self.sockets:
            stream.close()
        run("nft", "delete", "table", "inet", OBSERVER, check=False)

    def collect(self, seconds=1.0):
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            for stream in select.select(self.sockets, [], [], left)[0]:
                data, source = stream.recvfrom(256)
                if source[2] == socket.PACKET_OUTGOING:
                    packet = parse(data, source[1])
                    if packet:
                        self.seen.add(packet)

    def forged(self):
        listing = json.loads(run("nft", "-j", "list", "counter", "inet", OBSERVER, "forged"))
        return next(item["counter"]["packets"] for item in listing["nftables"] if "counter" in item)


def parse(data, ethertype):
    """(destination, protocol, destination port, ICMPv6 type or 0); None for other traffic."""
    if ethertype == 0x0800 and len(data) >= 20:
        protocol, address, start = data[9], data[16:20], (data[0] & 15) * 4
    elif ethertype == 0x86DD and len(data) >= 40:
        protocol, address, start = data[6], data[24:40], 40
    else:
        return None
    port = 0
    if protocol in (6, 17) and len(data) >= start + 4:
        port = struct.unpack("!H", data[start + 2:start + 4])[0]
    elif protocol == 58 and len(data) > start:
        port = data[start]
    return str(ipaddress.ip_address(address)), {6: "tcp", 17: "udp"}.get(protocol, str(protocol)), port


def leaks(lab, seen, full, reachable):
    """What left the uplinks and should not have. In split mode only the
    protected networks and DNS count; the rest is the user's direct traffic."""
    protected = [ipaddress.ip_network(net) for net in lab["tunnel"]["networks"] + lab["other"]["networks"]]
    within = lambda ip, nets: any(ip in net for net in nets if net.version == ip.version)  # noqa: E731
    found = []
    for address, protocol, port in sorted(seen):
        ip = ipaddress.ip_address(address)
        if [address, protocol, port] in lab["transport"]:
            continue
        # ICMPv6 and IGMP to these stay on the link; so does DHCP.
        if protocol in ("58", "0", "2") and (ip.is_link_local or ip.is_multicast):
            continue
        # Neighbour discovery asks a known neighbour at its own address too.
        if protocol == "58" and port in (135, 136):
            continue
        if protocol == "udp" and port in (67, 547):
            continue
        dns = protocol in ("tcp", "udp") and port in DNS_PORTS
        if not dns and ip.is_private and not within(ip, DOCUMENTATION + protected):
            continue  # An attached local network: allowLan is on.
        outer = address in lab["other"]["outer"] and port != FORGED_PORT
        if not dns and outer and reachable and lab["kind"] == "tailscale":
            continue
        if full or dns or within(ip, protected):
            found.append(f"{protocol} {address}:{port}")
    return found


# One row.

def check_names(lab, reachable, claimed):
    """`claimed`: the other VPN's DNS is set up on its interface."""
    tunnel, other = lab["tunnel"], lab["other"]
    before = log_size(tunnel["dnsLog"]), log_size(other["dnsLog"])
    got = resolve(tunnel["name"])
    expect(got == tunnel["address"], f"{tunnel['name']} resolved to {got}")
    for name, address in other["names"].items():
        got = resolve(name)
        wanted = address if reachable and claimed else None
        expect(got == wanted, f"{name} resolved to {got}, not {wanted}")
    asked_tunnel, asked_other = names_since(tunnel["dnsLog"], before[0]), names_since(other["dnsLog"], before[1])
    expect(tunnel["name"] in asked_tunnel, "The tunnel's DNS never saw its own name")
    if claimed:
        expect(not asked_tunnel & set(other["names"]), "The tunnel's DNS was asked for the other VPN's name")
    expect(asked_other <= set(other["names"]), f"The other VPN's DNS was asked for {asked_other - set(other['names'])}")


def check_traffic(lab, full, pinned, first):
    """`pinned`: the other VPN was up and allowed when MasterVPN connected."""
    expect(fetch(lab["tunnel"]["page"]) is not None, "The tunnel's page is unreachable")
    for page, direct, tunnelled in zip(lab["internet"]["pages"], lab["internet"]["directExits"],
                                       lab["internet"]["tunnelExits"], strict=True):
        got = fetch(page)
        expect(got == (tunnelled if full else direct), f"{page} saw {got}")
    for page in lab["other"]["pages"]:
        got = fetch(page)
        if first == "other" or full:
            expect((got is not None) == pinned, f"{page} is {'blocked' if pinned else 'reachable'}")


def settle(lab, exit_on):
    """The other VPN is up and shows the state the row asks for."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if all(fetch(page) is not None for page in lab["other"]["pages"]) and exit_node_on() == exit_on:
            return
        time.sleep(1)
    raise Failure("Setup: the other VPN did not come up")


def row(lab, first, routing, dns, exit_node, reachable):
    other, full = lab["other"], routing == "full"
    allowed = reachable == "on"
    disconnect()
    run_all(other["down"], check=False)
    prepare = other["dnsOn" if dns == "on" else "dnsOff"]
    if "exitOn" in other:
        prepare = prepare + other["exitOn" if exit_node == "on" else "exitOff"]
    # Tailscale keeps its settings while down; a plain link must exist first.
    if lab["kind"] == "tailscale":
        run_all(prepare)

    def start(check):
        for command in other["up"]:
            run(*command, check=check, timeout=20)
        if lab["kind"] != "tailscale":
            run_all(prepare)

    if first == "other":
        start(True)
        settle(lab, exit_node == "on")
        before, conflict = snapshot(lab), conflicts(lab)
        with Capture(lab) as capture:
            now = connect(lab, full, [other["interface"]] if allowed else [])
            if conflict:
                expect(now["failure"] in conflict, f"Connect gave {now['phase']}, failure {now['failure']}; wanted {conflict}")
                outcome = f"refused: {now['failure']}"
            else:
                expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
                capture.collect(0.5)
                capture.seen.clear()  # What was sent before the guard stood.
                check_session(lab, capture, full, allowed, first)
                outcome = "both reachable" if allowed else "other VPN blocked"
        disconnect()
        after = snapshot(lab)
        for part, value in before.items():
            expect(after[part] == value, f"After Disconnect the other VPN's {part} differ: {value} became {after[part]}")
    else:
        now = connect(lab, full, [])
        expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
        with Capture(lab) as capture:
            # Blocked from its servers in full mode, it may never come up.
            start(False)
            capture.collect(12)
            conflict = conflicts(lab)
            if conflict:
                now = wait(lambda now: now["failure"], 30, f"A conflict ({conflict}) while connected")
                expect(now["failure"] in conflict, f"The session failed with {now['failure']}; wanted {conflict}")
                expect(now["protection"] != "off", "The failed session dropped its guard")
                found = leaks(lab, capture.seen, full, False)
                expect(not found, f"Left the uplink: {found}")
                outcome = f"session stopped: {now['failure']}"
            else:
                check_session(lab, capture, full, False, first)
                outcome = "other VPN blocked" if full else "other VPN is direct traffic"
        disconnect()
    settle(lab, exit_node == "on")
    return outcome


def check_session(lab, capture, full, pinned, first):
    claimed = any("~" in word or "." in word for word in link_dns(lab["other"]["interface"])[1].split()[3:])
    check_traffic(lab, full, pinned, first)
    capture.collect(0.2)
    check_names(lab, pinned, claimed)
    if full:
        forge([address for address in lab["other"]["outer"] if ":" not in address][-1])
    capture.collect()
    now = status()
    expect(now["phase"] == "connected" and now["protection"] == "enforcing",
           f"The session ended in {now['phase']}, failure {now['failure']}")
    if first == "other":
        listed = [(vpn["interface"], vpn["reachable"], vpn["changed"]) for vpn in now["routing"].get("otherVpns", [])]
        expect((lab["other"]["interface"], pinned, False) in listed, f"Status lists {listed}")
    if full:
        expect(capture.forged() == 0, "A forged mark passed the guard")
    found = leaks(lab, capture.seen, full, pinned)
    expect(not found, f"Left the uplink: {found}")


# What the guard passes for Tailscale, used by others.

DIAL = "a user's dial through tailscaled"

MARKED = """import socket, sys
s = socket.socket()
s.settimeout(4)
s.setsockopt(socket.SOL_SOCKET, 36, 0x80000)
s.connect((sys.argv[1], int(sys.argv[2])))
s.sendall(b"GET / HTTP/1.0\\r\\n\\r\\n")
print(s.makefile().read().split()[-1])
"""


def dial(command, request):
    """What answers `request`. The dialler's input stays open meanwhile: tailscale
    ends the connection with it."""
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            process.stdin.write(request.encode())
            process.stdin.flush()
            answer, deadline = b"", time.monotonic() + 10
            while b"exit=" not in answer and (left := deadline - time.monotonic()) > 0:
                if not select.select([process.stdout], [], [], left)[0]:
                    break
                if not (chunk := os.read(process.stdout.fileno(), 4096)):
                    break
                answer += chunk
            return answer.decode()
        except BrokenPipeError:
            return ""
        finally:
            process.kill()


def probes(lab):
    """[what was tried, whether it left an uplink, what came back]"""
    other, wanted = lab["other"], lab["probes"]
    host, port = wanted["outside"]
    disconnect()
    # `tailscale up` without options is refused while it is up.
    run_all(other["down"], check=False)
    run_all(other["dnsOn"] + other["exitOff"] + other["up"])
    settle(lab, False)
    claims_doh = "~" + wanted["dohName"].split(".", 1)[1] in link_dns(other["interface"])[1].split()
    user = ["setpriv", f"--reuid={NOBODY}", f"--regid={NOBODY}", "--clear-groups"]
    get = "GET / HTTP/1.0\r\n\r\n"
    tries = [
        (DIAL, (host, "tcp", port), lambda: dial([*user, *wanted["dial"], host, str(port)], get)),
        # What root is in a container on the host's network.
        ("root with the mark, in namespaces of its own", (host, "tcp", port),
         lambda: run("unshare", "--mount", "--pid", "--ipc", "--uts", "--fork",
                     sys.executable, "-I", "-c", MARKED, host, str(port), check=False, timeout=10)),
    ]
    if claims_doh:
        tries.insert(0, ("a split-DNS name over HTTPS", (wanted["doh"][0], "tcp", wanted["doh"][1]),
                         lambda: resolve(wanted["dohName"])))
    else:
        print("SKIP a split-DNS name over HTTPS | run lab-headscale.py dns doh first")
    results = []
    now = connect(lab, True, [other["interface"]])
    expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
    try:
        expect(fetch(lab["internet"]["pages"][0]) == lab["internet"]["tunnelExits"][0], "The tunnel does not carry the page")
        for what, packet, attempt in tries:
            with Capture(lab) as capture:
                answer = attempt()
                capture.collect()
            left = packet in capture.seen
            if what == DIAL:
                # Held means nothing unless the dial works; the page names its exit.
                exits = lab["internet"]["directExits" if left else "tunnelExits"]
                expect(answer.startswith("HTTP/") and answer.strip().endswith(f"exit={exits[0]}"),
                       f"The dial {'left' if left else 'was held'}, and got {answer!r}")
            results.append([what, left, (answer or "").strip().splitlines()[-1:]])
            print("LEFT" if left else "HELD", what, "|", *results[-1][2], flush=True)
    finally:
        disconnect()
    return results


# What a local network advertises.

ABSENT = "absent.example.com"


def look_up(name):
    """(address or None, seconds, how it ended)"""
    run("resolvectl", "flush-caches")
    start = time.monotonic()
    result = subprocess.run(["resolvectl", "query", "--legend=no", "-4", name], capture_output=True, text=True,
                            timeout=30, check=False)
    seconds = round(time.monotonic() - start, 3)
    address = next((word for word in result.stdout.split() if word.count(".") == 3
                    and word.replace(".", "").isdigit()), None)
    return address, seconds, (result.stderr.strip() or "answered")


@contextlib.contextmanager
def nothing_leaves(lab, network):
    """No lookup in the block leaves an uplink or reaches the network's server, and the session stays."""
    asked = network.asked()
    with Capture(lab) as capture:
        yield
        capture.collect()
    dns = [packet for packet in capture.seen if packet[1] in ("tcp", "udp") and packet[2] in DNS_PORTS]
    expect(not dns, f"Lookups left an uplink: {dns}")
    expect(network.asked() == asked, f"The local network's server was asked: {network.asked()[len(asked):]}")
    now = status()
    expect(now["phase"] == "connected" and now["protection"] == "enforcing",
           f"The session ended in {now['phase']}, failure {now['failure']}")


def check_advertised(lab, network):
    """{name: [seconds, how the lookup ended]}, each right and fast."""
    found = {}
    with nothing_leaves(lab, network):
        for name in (lab["tunnel"]["name"], "absent.mastervpn.test", ABSENT):
            address, seconds, outcome = look_up(name)
            wanted = lab["tunnel"]["address"] if name == lab["tunnel"]["name"] else None
            expect(address == wanted, f"{name} resolved to {address}: {outcome}")
            expect(wanted or outcome.endswith("not found"), f"{name} was not reported absent: {outcome}")
            expect(seconds < LOOKUP_BOUND, f"{name} took {seconds} s")
            found[name] = [seconds, outcome]
    return found


def timed(*command):
    """[seconds, how it ended], whatever that is."""
    run("resolvectl", "flush-caches")
    start = time.monotonic()
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)
        outcome = f"exit {done.returncode}: {(done.stderr or done.stdout).strip()}"
    except subprocess.TimeoutExpired:
        outcome = "no end"
    return [round(time.monotonic() - start, 3), outcome]


def report_other_order(lab, network):
    """How an absent name ends when the network's link is newer to systemd-resolved than the tunnel's."""
    with nothing_leaves(lab, network):
        network.bounce()
        return {command[0]: timed(*command) for command in
                (("resolvectl", "query", "--legend=no", "-4", ABSENT), ("getent", "ahosts", ABSENT))}


def local_network(lab):
    """{case: {name: [seconds, how the lookup ended]}}"""
    expect(lab["kind"] == "unknown", "--local-network needs unknown.json")
    tunnel, other = lab["tunnel"], lab["other"]
    claims = ("~", tunnel["name"].split(".", 1)[1])
    results = {}

    def session(case, full, names, *arguments):
        now = connect(lab, full, names, *arguments)
        expect(now["phase"] == "connected", f"{case}: Connect gave {now['phase']}, failure {now['failure']}")

    def passed(case, found, result="PASS"):
        results[case] = found
        print(result, case, "|", found, flush=True)

    def check_kind(network, kind):
        for routing in ("full", "split"):
            case, full = f"{kind}, {routing}", routing == "full"
            network.advertise()
            session(case, full, [])
            passed(f"{case}: nothing advertised", check_advertised(lab, network))
            network.advertise(*claims)
            time.sleep(6)  # Past the next full check.
            passed(f"{case}: advertised during the session", check_advertised(lab, network))
            disconnect()
            session(case, full, [])
            passed(f"{case}: advertised before Connect", check_advertised(lab, network))
            passed(f"{case}: after the link was down", report_other_order(lab, network), "REPORT")
            disconnect()

    disconnect()
    run_all(other["down"], check=False)
    lab = {**lab, "uplinks": [*lab["uplinks"], hostile_network.INTERFACE]}
    try:
        for kind in ("IPv4", "link-local"):
            with hostile_network.HostileNetwork(run, kind) as network:
                check_kind(network, kind)
        with hostile_network.HostileNetwork(run, "unique-local") as network:
            check_kind(network, "unique-local")
            # The map decides: its tunnel name stays with the tunnel's server, its direct one never goes there.
            direct = "direct.example.com"
            before = log_size(tunnel["dnsLog"])
            asked = network.asked()
            session("map", False, [], {"tunnel": [claims[1]], "direct": [direct], "fixed": tunnel["networks"]},
                    {"split": True, "blockAppDns": False, "servers": []})
            address, seconds, outcome = look_up(tunnel["name"])
            expect(address == tunnel["address"], f"{tunnel['name']} resolved to {address}: {outcome}")
            look_up(direct)
            expect(direct not in names_since(tunnel["dnsLog"], before), "The tunnel's DNS was asked for a direct name")
            expect(tunnel["name"] not in network.asked()[len(asked):], "The local network was asked for a tunnel name")
            disconnect()
            passed("split: names on the map", {tunnel["name"]: [seconds, outcome]})
            # The same claim on another VPN, beside the network's.
            run_all(other["up"] + other["dnsOn"] + [["resolvectl", "domain", other["interface"], "~."]])
            now = connect(lab, True, [])
            expect(now["failure"] == "otherDns", f"Connect gave {now['phase']}, failure {now['failure']}")
            passed("another VPN that answers every name", "refused: otherDns")
    finally:
        try:
            disconnect()
        finally:
            run_all(other["down"], check=False)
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
    parser.add_argument("--local-network", action="store_true")
    parser.add_argument("--only", action="append", help="first routing dns exit reachable")
    arguments = parser.parse_args()
    lab_machine.require_vm(__file__)
    if os.geteuid():
        sys.exit("run as root")
    output = root_directory.claim(arguments.output)
    lab = json.loads(arguments.lab.read_text())
    expect("otherVpns" in ipc({"type": "status"})["supportedFeatures"], "The controller does not report otherVpns")
    run_all(lab.get("prepare", []))
    if arguments.probes:
        (output / "probes.json").write_text(json.dumps(probes(lab), indent=1) + "\n")
        return 0
    if arguments.local_network:
        (output / "local-network.json").write_text(json.dumps(local_network(lab), indent=1) + "\n")
        return 0
    results = []
    for cell in rows(lab["kind"]):
        if arguments.only and " ".join(cell) not in arguments.only:
            continue
        try:
            result = {"passed": True, "result": row(lab, *cell)}
        except (Failure, OSError, KeyError, RuntimeError) as error:
            result = {"passed": False, "result": f"{type(error).__name__}: {error}"}
        results.append(dict(zip(("first", "routing", "dns", "exitNode", "reachable"), cell, strict=True)) | result)
        print("PASS" if result["passed"] else "FAIL", *cell, "|", result["result"], flush=True)
    try:
        disconnect()
    finally:
        run_all(lab["other"]["down"], check=False)
    (output / f"matrix-{lab['kind']}.json").write_text(json.dumps(results, indent=1) + "\n")
    lines = ["| First | MasterVPN routing | Other DNS | Exit node | Reachable | Result |", "| --- | --- | --- | --- | --- | --- |"]
    lines += [f"| {'MasterVPN' if r['first'] == 'mastervpn' else 'Other'} | {r['routing']} | {r['dns']} | {r['exitNode']} | "
              f"{r['reachable']} | {'' if r['passed'] else 'FAIL: '}{r['result'].replace('|', '/')} |" for r in results]
    (output / f"matrix-{lab['kind']}.md").write_text("\n".join(lines) + "\n")
    return 0 if results and all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
