#!/usr/bin/env python3
"""Domain rules and exclude-mode leak checks, called only by wireguard-smoke.sh.

Runs the lab controller in the client namespace with the harness's own
systemd-resolved and the peer's synthetic DNS (dns-fixture.py)."""
import importlib.util
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
from ipc_client import request_connect  # noqa: E402

spec = importlib.util.spec_from_file_location("controller_smoke", here / "network-controller-smoke.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)
require, accepted, wait_phase, start, stop = (smoke.require, smoke.accepted, smoke.wait_phase,
                                              smoke.start, smoke.stop)

RULED = "ruled.mastervpn.test"
OTHER = "other.mastervpn.test"
HOSTILE = "hostile.mastervpn.test"
DEEP = "deep.ruled.mastervpn.test"
DEEP4, DEEP6 = "203.0.113.10", "2001:db8:200::10"
RULED4, RULED6, OTHER4 = "203.0.113.9", "2001:db8:200::9", "198.51.100.9"
PROBE = "probe.mastervpn.test"
TUNNEL_DNS = ["10.200.0.2/32", "fdc0:200::2/128"]
# Resolvers of the map: asked on the uplink, through the tunnel, and on the
# uplink where nobody answers.
HOME, OFFICE, DOWN = "192.0.2.53", "203.0.113.53", "192.0.2.54"


def output_device(address):
    route = json.loads(subprocess.check_output(["ip", "-j", "route", "get", address], timeout=5))
    require(len(route) == 1, "Unexpected route lookup.")
    return route[0].get("dev"), route[0].get("type", "unicast")


def resolve(name):
    """Through the system resolver, as an application would."""
    try:
        return {record[4][0] for record in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)}
    except socket.gaierror as error:
        return error


def reachable(address, device=None):
    command = ["ping", "-c", "1", "-W", "2", address]
    if device:
        command[1:1] = ["-I", device]
    return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=5).returncode == 0


def owned_sets(table):
    document = json.loads(subprocess.check_output(["nft", "-j", "list", "table", "inet", table], timeout=5))
    sets = {}
    for item in document["nftables"]:
        if "set" in item:
            elements = item["set"].get("elem", [])
            sets[item["set"]["name"]] = sorted(str(element) for element in elements)
    return sets


def start_logged(binary):
    """network-controller-smoke's start(), keeping the controller's stderr."""
    process = subprocess.Popen([binary, "serve-lab", "--allow-uid", str(smoke.OWNER)],
                               stdout=subprocess.DEVNULL, stderr=LOG.open("ab"))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        require(process.poll() is None, "Lab controller exited before listening.")
        if smoke.SOCKET.is_socket() and "Ok" in smoke.request(smoke.OWNER, {"type": "status"}).get("response", {}):
            return process
        time.sleep(0.02)
    process.terminate()
    raise RuntimeError("Lab controller did not listen.")


def connect(base, destinations, domains, label, dns=None):
    command = {**base, "destinations": destinations, "domains": domains}
    if dns is not None:
        command["dns"] = dns
    reply = request_connect(smoke.OWNER, command)
    require("Ok" in reply.get("response", {}), f"{label}: Connect was refused: {reply}")
    try:
        connected = wait_phase(PROCESS, "connected")
    except RuntimeError:
        status = accepted({"type": "status"})
        print(f"{label}: phase {status['phase']}, failure {status.get('failure')}", file=sys.stderr)
        print(LOG.read_text()[-4000:], file=sys.stderr)
        raise
    require(connected["protection"] == "enforcing", f"{label}: connected without protection.")
    record = json.loads(smoke.JOURNAL.read_text())
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
    interface = next(link["ifname"] for link in links if link["ifindex"] == record["interfaceIndex"])
    table = "mvpn_" + record["deviceId"].replace("-", "")
    return connected, record, interface, table


def observe_uplink(addresses):
    """Count packets to `addresses` leaving on lan0 after the guard."""
    rules = "\n".join(f'  oifname "lan0" {"ip6" if ":" in a else "ip"} daddr {a} counter name escaped'
                      for a in addresses)
    subprocess.run(["nft", "-f", "-"], check=True, timeout=5, text=True, input=f"""
table inet domain_observer {{
 counter escaped {{}}
 chain egress {{
  type filter hook postrouting priority 400; policy accept;
{rules}
 }}
}}""")


def escaped():
    document = json.loads(subprocess.check_output(
        ["nft", "-j", "list", "counter", "inet", "domain_observer", "escaped"], timeout=5))
    return next(item["counter"]["packets"] for item in document["nftables"] if "counter" in item)


def wait_activity(key, minimum):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        activity = accepted({"type": "status"})["routing"]["domains"]
        if activity[key] >= minimum:
            return activity
        time.sleep(0.1)
    raise RuntimeError(f"Domain activity never reached {key} >= {minimum}.")


def owned_routes(address):
    """Routes for `address` in any table but the system's own."""
    family = "-6" if ":" in address else "-4"
    routes = json.loads(subprocess.check_output(["ip", "-j", family, "route", "show", "table", "all"], timeout=5))
    return [route for route in routes
            if route.get("dst") == address and route.get("table") not in (None, "main", "local")]


def interface_of(record):
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], timeout=5))
    return next(link["ifname"] for link in links if link["ifindex"] == record["interfaceIndex"])


def disconnect(connected, table):
    accepted({"type": "disconnect", "sessionId": connected["session"]["id"]})
    done = wait_phase(PROCESS, "disconnected")
    require(done["protection"] == "off" and not smoke.JOURNAL.exists(), "Incomplete cleanup.")
    rules = json.loads(subprocess.check_output(["nft", "-j", "list", "ruleset"], timeout=5))
    require(not any(item["table"]["name"] == table for item in rules["nftables"] if "table" in item),
            "Guard remained after disconnect.")
    # Learned throw/host routes went with the owned table.
    for address in (RULED4, RULED6):
        require(output_device(address)[0] == "lan0", "Learned route survived disconnect.")
    time.sleep(0.55)


def tunnel_names(base):
    # Only the resolver's network and one name use the tunnel; all else direct.
    connected, record, interface, table = connect(
        base, TUNNEL_DNS, {"tunnel": [RULED], "direct": [], "fixed": TUNNEL_DNS}, "tunnel names")
    require(connected["routing"]["domains"]["patterns"] == 1, "Missing domain activity.")
    # Connect-time priming resolves the exact name and learns its addresses.
    wait_activity("tunnelAddresses", 2)
    require(record["guard"]["domains"]["rules"]["tunnel"] == [RULED]
            and RULED4 not in json.dumps(record), "Journal must hold rules, never addresses.")
    # A subdomain is learned only by its lookup. Until then it leaves directly;
    # after it, the very first packet takes the tunnel.
    require(output_device(DEEP4)[0] == "lan0", "Unlooked-up subdomain was tunneled.")
    observe_uplink([DEEP4, DEEP6])
    require({DEEP4, DEEP6} <= resolve(DEEP), "Ruled subdomain did not resolve.")
    for address in (DEEP4, DEEP6):
        require(reachable(address), f"{address} unreachable after its lookup.")
        require(output_device(address)[0] == interface, f"{address} was not routed through the tunnel.")
    require(escaped() == 0, "A first packet to a ruled subdomain left on the uplink.")
    subprocess.run(["nft", "delete", "table", "inet", "domain_observer"], check=True, timeout=5)
    found = resolve(RULED)
    require({RULED4, RULED6} <= found, f"Ruled name did not resolve: {found}")
    for address in (RULED4, RULED6):
        require(output_device(address)[0] == interface, f"{address} was not routed through the tunnel.")
        require(reachable(address), f"{address} unreachable through the tunnel.")
        # A socket bound to the uplink skips policy routing; the guard drops it.
        require(not reachable(address, "lan0"), f"{address} leaked through the uplink.")
    sets = owned_sets(table)
    require(sets["domain_tunnel4"] == sorted([RULED4, DEEP4]) and sets["domain_tunnel6"] == sorted([RULED6, DEEP6]),
            f"Learned tunnel addresses missing from the guard: {sets}")
    other = resolve(OTHER)
    require(OTHER4 in other and not owned_routes(OTHER4)
            and OTHER4 not in json.dumps(owned_sets(table)), "Unruled name changed routing.")
    # Firefox's canary says: do not switch to built-in DoH.
    require(isinstance(resolve("use-application-dns.net"), socket.gaierror), "Canary was answered.")
    smoke.check_dns_blocked()
    snapshot = accepted({"type": "status"})
    require(snapshot["routing"]["domains"]["tunnelAddresses"] == 4, "Activity did not count addresses.")
    # Tunnel loss: learned addresses stay protected while the guarded retry
    # rebuilds the tunnel, then their routes come back without a new lookup.
    subprocess.run(["ip", "link", "del", interface], check=True, timeout=5)
    require(not reachable(RULED4, "lan0"), "Learned address leaked after tunnel loss.")
    require(owned_sets(table)["domain_tunnel4"] == sorted([RULED4, DEEP4]), "Tunnel loss dropped learned addresses.")
    wait_phase(PROCESS, "connected", 1)
    record = json.loads(smoke.JOURNAL.read_text())
    require(RULED4 not in json.dumps(record), "Retry journaled learned addresses.")
    retried = interface_of(record)
    for address in (RULED4, RULED6):
        require(output_device(address)[0] == retried, f"{address} lost its route after retry.")
        require(reachable(address), f"{address} unreachable after retry.")
    disconnect(connected, table)


def direct_names(base):
    # Everything through the tunnel except one name.
    connected, record, interface, table = connect(
        base, ["0.0.0.0/0", "::/0"],
        {"tunnel": [], "direct": [RULED, HOSTILE], "fixed": ["0.0.0.0/0", "::/0"] + TUNNEL_DNS},
        "direct names")
    wait_activity("directAddresses", 2)
    require(output_device(DEEP4)[0] == interface, "Unlearned address left the tunnel.")
    require(not reachable(DEEP4, "lan0"), "Unlearned address could leave on the uplink.")
    require({RULED4, RULED6} <= resolve(RULED), "Direct-ruled name did not resolve.")
    require({DEEP4, DEEP6} <= resolve(DEEP), "Direct-ruled subdomain did not resolve.")
    for address in (RULED4, RULED6, DEEP4, DEEP6):
        require(output_device(address)[0] == "lan0", f"{address} was not sent direct.")
        require(reachable(address), f"{address} unreachable directly.")
    sets = owned_sets(table)
    require(sets["domain_direct4"] == sorted([RULED4, DEEP4]) and sets["domain_direct6"] == sorted([RULED6, DEEP6]),
            f"Learned direct addresses missing from the guard: {sets}")
    # A hostile answer cannot pull a hand-wired tunnel network (here the
    # tunnel's own resolver) out of the tunnel.
    require({"10.200.0.2", "fdc0:200::2"} <= resolve(HOSTILE), "Hostile name did not resolve.")
    for address in ("10.200.0.2", "fdc0:200::2"):
        require(output_device(address)[0] == interface, f"Hostile answer moved {address} off the tunnel.")
        require(not reachable(address, "lan0"), f"Hostile answer opened {address} on the uplink.")
    sets = owned_sets(table)
    require(sets["domain_direct4"] == sorted([RULED4, DEEP4]) and sets["domain_direct6"] == sorted([RULED6, DEEP6]),
            f"Hostile answer reached the guard: {sets}")
    smoke.check_dns_blocked()
    # Crash recovery: SIGKILL, restart, Disconnect; every owned object goes.
    global PROCESS
    stop(PROCESS, hard=True)
    PROCESS = start_logged(BINARY)
    recovered = accepted({"type": "status"})
    require(recovered["phase"] == "failed" and recovered["cleanupRequired"], "Crash was not reported.")
    # Protected traffic stays blocked; direct-ruled addresses were meant to
    # leave directly and the retained guard still lists them.
    require(not reachable("10.200.0.2", "lan0"), "Crash released protection.")
    disconnect(connected, table)
    for address in (RULED4, RULED6, "10.200.0.2"):
        require(not owned_routes(address), f"Recovery left a route for {address}.")


def observe_lookups(interface):
    """Count DNS after the guard, on both links, per server and exit.

    The controller's latency probe is no lookup: `. NS` over UDP to the VPN's
    server through the tunnel. The question follows 8 bytes of UDP and 12 of
    DNS header: the root's empty name, then type 2."""
    ways = {"home": ("lan0", [HOME]), "office": (interface, [OFFICE]), "down": ("lan0", [DOWN]),
            "vpn": (interface, ["10.200.0.2", "fdc0:200::2"])}
    counters = "\n".join(f" counter {name} {{}}" for name in [*ways, "astray"])
    probe = "\n".join(
        f'  oifname "{interface}" {"ip6" if ":" in server else "ip"} daddr {server} udp dport 53 @th,160,24 0x2 accept'
        for server in ways["vpn"][1])
    rules = "\n".join(
        f'  oifname "{device}" {"ip6" if ":" in server else "ip"} daddr {server} meta l4proto {{ tcp, udp }}'
        f" th dport 53 counter name {name} accept"
        for name, (device, servers) in ways.items() for server in servers)
    subprocess.run(["nft", "-f", "-"], check=True, timeout=5, text=True, input=f"""
table inet lookup_observer {{
{counters}
 chain egress {{
  type filter hook postrouting priority 400; policy accept;
{probe}
{rules}
  oifname != "lo" meta l4proto {{ tcp, udp }} th dport 53 counter name astray
 }}
}}""")


def forget_lookups():
    subprocess.run(["nft", "delete", "table", "inet", "lookup_observer"], check=True, timeout=5)


def asked(name):
    """What resolving `name` returned, and the servers that were asked for it."""
    subprocess.run(["nft", "reset", "counters", "table", "inet", "lookup_observer"], check=True, timeout=5,
                   stdout=subprocess.DEVNULL)
    found = resolve(name)
    document = json.loads(subprocess.check_output(
        ["nft", "-j", "list", "counters", "table", "inet", "lookup_observer"], timeout=5))
    return found, {item["counter"]["name"] for item in document["nftables"]
                   if "counter" in item and item["counter"]["packets"] > 0}


def expect_asked(name, servers, addresses):
    found, seen = asked(name)
    require(seen == servers, f"{name} was asked at {sorted(seen)}, not {sorted(servers)}.")
    if addresses is None:
        require(isinstance(found, socket.gaierror), f"{name} resolved: {found}")
    else:
        require(not isinstance(found, socket.gaierror) and addresses <= found, f"{name} resolved to {found}.")


def forge(server, mark):
    """An unprivileged program that sets the forwarder's mark itself."""
    code = ("import socket,sys\n"
            "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "s.setsockopt(socket.SOL_SOCKET,36,int(sys.argv[2]))\n"
            "s.settimeout(1)\n"
            "try: s.connect((sys.argv[1],53)); s.send(b'x'*20)\n"
            "except PermissionError: pass\n")
    subprocess.run(["setpriv", "--reuid", str(smoke.OWNER), "--clear-groups", "--inh-caps", "+net_raw",
                    "--ambient-caps", "+net_raw", sys.executable, "-c", code, server, str(mark)],
                   check=True, timeout=10)


def lookup_count(key):
    document = json.loads(subprocess.check_output(
        ["nft", "-j", "list", "counter", "inet", "lookup_observer", key], timeout=5))
    return next(item["counter"]["packets"] for item in document["nftables"] if "counter" in item)


def added_resolvers(base):
    # Traffic: one name through the tunnel, all else direct. Lookups: a tunnel
    # name at a direct resolver, a direct name at a tunnel one, a blocked
    # subdomain, and a name whose resolver never answers.
    def dns(fallback):
        return {"split": True, "blockAppDns": True, "servers": [],
                "resolvers": [{"id": "home", "addresses": [HOME], "exit": "direct"},
                              {"id": "office", "addresses": [OFFICE], "exit": "tunnel"},
                              {"id": "down", "addresses": [DOWN], "exit": "direct"}],
                "assignments": [{"resolver": "home", "patterns": [RULED]},
                                {"resolver": "office", "patterns": [OTHER]},
                                {"resolver": "blocked", "patterns": [DEEP]},
                                {"resolver": "down", "patterns": [HOSTILE]}],
                "fallback": fallback}

    domains = {"tunnel": [RULED], "direct": [OTHER], "fixed": TUNNEL_DNS}
    connected, record, interface, table = connect(base, TUNNEL_DNS, domains, "added resolvers", dns(None))
    require({HOME, DOWN} <= set(owned_sets(table)["direct_dns4"]), "Direct resolvers missing from the guard.")
    require(output_device(OFFICE)[0] == interface, "The tunnel resolver has no route into the tunnel.")
    observe_lookups(interface)
    expect_asked(RULED, {"home"}, {RULED4, RULED6})
    # The answer came from outside the tunnel; its traffic still goes inside.
    for address in (RULED4, RULED6):
        require(output_device(address)[0] == interface and reachable(address), f"{address} was not tunneled.")
        require(not reachable(address, "lan0"), f"{address} leaked through the uplink.")
    expect_asked(OTHER, {"office"}, {OTHER4})
    require(OTHER4 not in owned_sets(table)["domain_tunnel4"], "The resolver's exit moved its answer.")
    expect_asked(DEEP, set(), None)
    # Nobody answers, and nobody else is asked.
    expect_asked(HOSTILE, {"down"}, None)
    # Follows its traffic: this network has no resolver, so the VPN's is asked.
    expect_asked(PROBE, {"vpn"}, {"10.200.0.2"})
    activity = accepted({"type": "status"})["routing"]["dns"]
    counts = {entry["id"]: entry for entry in activity["added"]}
    require(counts["home"]["answered"] > 0 and counts["office"]["answered"] > 0 and counts["down"]["failed"] > 0
            and activity["blocked"] > 0, f"Lookups were not counted: {activity}")
    require("mastervpn.test" not in json.dumps(activity), "Status names a lookup.")
    # The passes are the forwarder's alone: neither root nor a program that
    # sets the same mark gets through.
    mark = int(owned_routes(OFFICE)[0]["table"])
    before = lookup_count("home")
    fixture = str(here / "dns-fixture.py")
    for extra in ([], ["--tcp"]):
        subprocess.run([sys.executable, fixture, "query", HOME, "--blocked", *extra], check=True, timeout=10)
    forge(HOME, mark)
    require(lookup_count("home") == before, "A program reached the direct resolver.")
    # Tunnel loss: the retry rebuilds routes and passes from the journal.
    forget_lookups()
    subprocess.run(["ip", "link", "del", interface], check=True, timeout=5)
    require(not reachable(OFFICE, "lan0"), "The tunnel resolver was reachable on the uplink.")
    wait_phase(PROCESS, "connected", 1)
    interface = interface_of(json.loads(smoke.JOURNAL.read_text()))
    observe_lookups(interface)
    expect_asked(RULED, {"home"}, {RULED4, RULED6})
    expect_asked(OTHER, {"office"}, {OTHER4})
    forget_lookups()
    disconnect(connected, table)
    require(not owned_routes(OFFICE), "The tunnel resolver's route survived disconnect.")

    # Everything else, at a resolver of its own and then at none.
    for fallback, servers, addresses in (("office", {"office"}, {"10.200.0.2"}), ("blocked", set(), None)):
        connected, record, interface, table = connect(base, TUNNEL_DNS, domains, f"fallback {fallback}", dns(fallback))
        observe_lookups(interface)
        expect_asked(PROBE, servers, addresses)
        expect_asked(RULED, {"home"}, {RULED4, RULED6})
        forget_lookups()
        disconnect(connected, table)

    # A resolver on the wrong side of the tunnel is refused, not repaired.
    for exit, address in (("direct", "10.200.0.2"), ("tunnel", "127.0.0.53")):
        choice = dns("home")
        choice["resolvers"][0] = {"id": "home", "addresses": [address], "exit": exit}
        refused = request_connect(smoke.OWNER,
                                  {**base, "destinations": TUNNEL_DNS, "domains": domains, "dns": choice})
        require(refused.get("response") != {"Err": "rateLimited"}, "The controller never took the request.")
        if "Ok" in refused.get("response", {}):
            failed = wait_phase(PROCESS, "failed")
            require(failed["protection"] != "enforcing", f"{address} was accepted as a {exit} resolver.")
            accepted({"type": "disconnect", "sessionId": failed["session"]["id"]})
            wait_phase(PROCESS, "disconnected")


def exclude_networks(base):
    # The desktop compiles "everything except 203.0.113.9" into these prefixes.
    carved = [str(net) for net in ipaddress.ip_network("0.0.0.0/0").address_exclude(
        ipaddress.ip_network(RULED4 + "/32"))]
    carved = sorted(carved, key=lambda text: ipaddress.ip_network(text))
    connected, record, interface, table = connect(base, carved + ["::/0"], None, "exclude")
    require(connected["routing"]["mode"] == "exceptSelected", f"Exclude mode reported as {connected['routing']}.")
    require(output_device(RULED4)[0] == "lan0" and reachable(RULED4), "Excluded network not direct.")
    require(output_device("10.200.0.2")[0] == interface and reachable("10.200.0.2"), "Tunnel lost.")
    require(output_device(RULED6)[0] == interface, "IPv6 left the tunnel in exclude mode.")
    require(not reachable("10.200.0.2", "lan0"), "Protected address leaked through the uplink.")
    smoke.check_dns_blocked()
    disconnect(connected, table)


def main(binary, profile_path):
    global PROCESS, BINARY
    BINARY = binary
    require(smoke.os.geteuid() == 0, "Run only through the root VM harness.")
    for namespace in ("net", "mnt"):
        require(smoke.os.readlink(f"/proc/self/ns/{namespace}") != smoke.os.readlink(f"/proc/1/ns/{namespace}"),
                "Refusing to test outside isolated namespaces.")
    source = Path(profile_path).read_text()
    base = {"type": "connect", "profileId": smoke.PROFILE, "profileRevision": 1, "source": source}
    PROCESS = start_logged(binary)
    try:
        for scenario in (tunnel_names, direct_names, added_resolvers, exclude_networks):
            try:
                scenario(base)
            except BaseException:
                print(f"{scenario.__name__} failed; controller log:", file=sys.stderr)
                print(LOG.read_text()[-4000:] if LOG.exists() else "(none)", file=sys.stderr)
                raise
            print(f"ok: {scenario.__name__}", flush=True)
        stop(PROCESS)
        PROCESS = None
        print("PASS: domain rules (tunnel and direct names, guard sets, canary, DNS blocking), added resolvers and exclude mode.")
    finally:
        if PROCESS is not None and PROCESS.poll() is None:
            PROCESS.terminate()
            PROCESS.wait(timeout=30)


PROCESS = None
BINARY = None
LOG = Path("/run/mastervpn-domain-controller.log")

if __name__ == "__main__":
    require(len(sys.argv) == 3, "Invoke through wireguard-smoke.sh with binary and profile paths.")
    main(sys.argv[1], sys.argv[2])
