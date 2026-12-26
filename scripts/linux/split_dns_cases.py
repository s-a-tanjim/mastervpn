"""Split DNS against real resolvers of both sides, for remote-access-smoke.py.

`lab` is that runner's module. The VPN's resolver and the network's own (see
remote-access-peer.sh) give the same answers and each writes down every name it is
asked, so a case proves who was asked, and a capture on the uplinks proves that
nothing else about names left."""
import contextlib
import json
from pathlib import Path
import sys
import time

import lab_capture

RULED, RULED_PATTERN = "deep.ruled.mastervpn.test", "*.ruled.mastervpn.test"  # The "internet" page's address.
OTHER = "other.mastervpn.test"
PROBE = "probe.mastervpn.test"
HOME = "home.mastervpn.test"  # The network's search domain.
CORP = "corp.mastervpn.test"  # The VPN's, where it can announce one.
ANNOUNCES = {"wireguard", "openvpn", "anyconnect", "anyconnect-dtls", "anyconnect-cert"}
NETWORK, NETWORK6 = "172.31.3.2", "2001:db8:3::2"
HERE = "172.31.3.1"  # This computer on that network.
INSIDE, INSIDE6, INTERNET_DNS = "10.210.0.53", "fdc0:210::53", "203.0.113.53"
# Who answers on each address of the two servers' logs.
VPN_SIDE = {"any": "vpn", INSIDE: "inside", INSIDE6: "inside6"}
NETWORK_SIDE = {"any": "network", INTERNET_DNS: "internet"}
FIXTURE = Path(__file__).resolve().parent / "dns-fixture.py"
RESOLV_CONF = Path("/etc/resolv.conf")
LINK = "rd0"


def announce(lab, *servers):
    """Tells systemd-resolved what the network on the lab's link names."""
    lab.sh("resolvectl", "dns", LINK, *servers, check=True)
    lab.sh("resolvectl", "domain", LINK, HOME, check=True)
    lab.sh("resolvectl", "default-route", LINK, "yes", check=True)


@contextlib.contextmanager
def network_dns(lab, *servers):
    """The computer's network has these DNS servers, on the lab's link, and the search domain HOME.
    The VM's own card gets none: its real resolver would answer for the network's."""
    card = lab.VM_CARD
    try:
        file = json.loads(lab.sh("networkctl", "status", card, "--json=short", check=True))["NetworkFile"]
    except (RuntimeError, ValueError, KeyError) as error:
        raise lab.Skip(f"systemd-networkd does not manage {card}: {error}") from error
    drop_in = Path("/run/systemd/network", f"{Path(file).name}.d", "90-mastervpn-lab.conf")

    def reload(expected):
        lab.sh("networkctl", "reload", check=True)
        lab.sh("networkctl", "reconfigure", card, check=True)
        deadline = time.time() + 30
        while time.time() < deadline:
            if bool(lab.sh("resolvectl", "dns", card).split(":", 1)[-1].strip()) == expected:
                return
            time.sleep(0.5)
        raise RuntimeError(f"{card} {'has no' if expected else 'keeps its'} DNS servers")

    had = bool(lab.sh("resolvectl", "dns", card).split(":", 1)[-1].strip())
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text("[Network]\nDNS=\nDomains=\n[DHCPv4]\nUseDNS=no\nUseDomains=no\n[DHCPv6]\nUseDNS=no\nUseDomains=no\n"
                       "[IPv6AcceptRA]\nUseDNS=no\nUseDomains=no\n")
    try:
        reload(False)
        announce(lab, *servers)
        yield
    finally:
        lab.sh("resolvectl", "revert", LINK)
        drop_in.unlink()
        with contextlib.suppress(OSError):
            drop_in.parent.rmdir()
        reload(had)


def asked(text, sides):
    """(who, name) of each line of a resolver's log."""
    return {(sides.get(address, address), name) for address, name in (line.split(" ", 1) for line in text.splitlines())}


class Resolvers:
    """What the resolvers were asked, from now on."""

    def __init__(self, lab):
        self.lab = lab
        self.logs = [(lab.PEER / "dns.names", VPN_SIDE), (lab.PEER / "network-dns.names", NETWORK_SIDE)]

    def lookup(self, name):
        """What the system resolver says to an application, and all (who, name) asked for it."""
        marks = [path.stat().st_size for path, _ in self.logs]
        self.lab.sh("resolvectl", "flush-caches", check=True)
        answer = self.lab.sh("resolvectl", "query", name, timeout=30)
        time.sleep(0.5)
        seen = set()
        for (path, sides), mark in zip(self.logs, marks):
            seen |= asked(path.read_bytes()[mark:].decode("ascii", errors="replace"), sides)
        return answer, seen

    def expect(self, name, who, address=None):
        """Resolving `name` asks exactly `who`, and gives `address` if there is one."""
        answer, seen = self.lookup(name)
        got = {side for side, wanted in seen if wanted == name}
        self.lab.expect(got == set(who), f"{name} was asked at {sorted(got) or 'nobody'}, expected {sorted(who) or 'nobody'}")
        if address:
            self.lab.expect(address in answer, f"{name} did not resolve to {address}: {answer.strip()[:200]}")


def expect_programs_blocked(lab, *servers):
    """No program reaches the resolvers outside the tunnel itself, on any port names use. A resolver
    whose address the tunnel carries is reached through it, so there the program insists on the link."""
    for server in servers:
        route = json.loads(lab.sh("ip", "-j", "route", "get", server, check=True))[0]
        outside = ["--interface", LINK] if route.get("dev", "").startswith("mvp") else []
        for port in lab_capture.NAME_PORTS:
            for extra in (outside, [*outside, "--tcp"]):
                result = lab.sh(sys.executable, str(FIXTURE), "query", server, "--port", str(port), "--blocked", *extra)
                lab.expect(not result.strip(), f"asking {server} port {port} {extra} was not blocked: {result.strip()[-160:]}")


def name_leaks(packets, servers, private):
    """Lookups on the uplinks that went anywhere but to `servers`, or asked one of `private`."""
    found = []
    for packet in sorted(packets, key=str):
        if packet.port not in lab_capture.NAME_PORTS or packet.protocol not in ("tcp", "udp"):
            continue
        if packet.destination not in servers or packet.port != 53 or packet.name in private:
            found.append(packet)
    return found


@contextlib.contextmanager
def watched(lab, servers, private):
    """Only `servers` are asked for names on the uplinks, and never for one of `private`."""
    with lab_capture.Uplinks(["ra0", LINK, lab.VM_CARD]) as wire:
        yield Resolvers(lab)
        time.sleep(1)
    leaked = name_leaks(wire.packets, servers, private)
    lab.expect(not leaked, f"lookups left on the uplinks: {leaked[:4]}")
    names = sorted({packet.name for packet in wire.packets if packet.port == 53})
    lab.expect(names, "the capture saw no lookup on the uplinks, so it proves nothing")
    print(f"    on the uplinks: {names[:8]}")


def inside_networks(lab, case):
    return ["10.200.0.0/24"] + (["fdc0:200::/64"] if case in lab.IPV6 else [])


def split(**more):
    return {"split": True, "blockAppDns": False, "servers": [], **more}


def with_dns(lab, case, line):
    """The WireGuard profile with this DNS line; every other protocol's as it is."""
    source = lab.PROFILES[case]()[0]
    if case != "wireguard":
        return source
    return "\n".join(f"DNS = {line}" if row.startswith("DNS = ") else row for row in source.splitlines()) + "\n"


def case_split_dns(lab, case):
    """Split tunnel: the VPN's names are asked of the VPN alone, the network's and all others of the
    network alone, and with the VPN silent its names are asked of nobody."""
    source = with_dns(lab, case, f"10.200.0.2, fdc0:200::2, {CORP}")
    with network_dns(lab, NETWORK), lab.session(case, inside_networks(lab, case), source=source, dns=split(),
                                                domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []}):
        with watched(lab, {NETWORK}, {RULED, f"wiki.{CORP}"} if case in ANNOUNCES else {RULED}) as resolvers:
            lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the page was tunneled before its name was looked up")
            resolvers.expect(RULED, {"vpn"}, "203.0.113.10")
            lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "the ruled name's address is not in the tunnel")
            resolvers.expect(OTHER, {"network"}, "198.51.100.9")
            resolvers.expect(f"printer.{HOME}", {"network"})
            resolvers.expect(f"wiki.{CORP}", {"vpn"} if case in ANNOUNCES else {"network"})
            # A bare word is tried under the network's search domain, there alone.
            _, seen = resolvers.lookup("printer")
            sides = {side for side, name in seen if name == f"printer.{HOME}"}
            lab.expect(sides == {"network"}, f"`printer` was tried under {HOME} at {sorted(sides) or 'nobody'}")
            expect_programs_blocked(lab, NETWORK)
            lab.peer("outage", "on")
            try:
                # First: waiting for the VPN's answer can outlast the session.
                resolvers.expect(OTHER, {"network"}, "198.51.100.9")
                resolvers.expect(RULED, set())
            finally:
                lab.peer("outage", "off")


def case_split_dns_full(lab, case):
    """Full tunnel: the VPN is asked for everything but the network's own names and those sent direct."""
    with network_dns(lab, NETWORK), lab.session(case, lab.everything(), dns=split(),
                                                domains={"tunnel": [], "direct": [RULED_PATTERN], "fixed": []}):
        with watched(lab, {NETWORK}, {OTHER, PROBE}) as resolvers:
            resolvers.expect(OTHER, {"vpn"}, "198.51.100.9")
            resolvers.expect(PROBE, {"vpn"}, "10.200.0.2")
            resolvers.expect(f"printer.{HOME}", {"network"})
            lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "the page left outside the tunnel")
            resolvers.expect(RULED, {"network"}, "203.0.113.10")
            lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the direct name's address did not leave direct")
            expect_programs_blocked(lab, NETWORK)


def case_split_dns_v6(lab, case):
    """The network's resolver has only an IPv6 address, and so has the VPN's where the profile names it."""
    source = with_dns(lab, case, "fdc0:200::2")
    choice = split(servers=["fdc0:200::2"]) if case == "openvpn" else split()
    with network_dns(lab, NETWORK6), lab.session(case, inside_networks(lab, case), source=source, dns=choice,
                                                 domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []}):
        with watched(lab, {NETWORK6}, {RULED}) as resolvers:
            resolvers.expect(RULED, {"vpn"}, "203.0.113.10")
            resolvers.expect(OTHER, {"network"}, "198.51.100.9")
            expect_programs_blocked(lab, NETWORK6)


def case_split_dns_map(lab, case):
    """Resolvers of the routing map: one inside the VPN that only a host route of its own reaches, one
    on the "internet", and none at all; the VPN's, in a network the user selected, gets the rest."""
    v6 = case in lab.IPV6
    choice = split(
        resolvers=[{"id": "inside", "addresses": [INSIDE], "exit": "tunnel"},
                   {"id": "internet", "addresses": [INTERNET_DNS], "exit": "direct"},
                   *([{"id": "inside6", "addresses": [INSIDE6], "exit": "tunnel"}] if v6 else [])],
        assignments=[{"resolver": "inside", "patterns": [RULED_PATTERN]}, {"resolver": "internet", "patterns": [OTHER]},
                     {"resolver": "blocked", "patterns": [f"ads.{HOME}"]},
                     *([{"resolver": "inside6", "patterns": [f"six.{HOME}"]}] if v6 else [])],
        fallback="tunnel")
    with network_dns(lab, NETWORK), lab.session(case, inside_networks(lab, case), dns=choice,
                                                domains={"tunnel": [RULED_PATTERN], "direct": [OTHER], "fixed": []}):
        for resolver in (INSIDE, *([INSIDE6] if v6 else [])):
            route = json.loads(lab.sh("ip", "-j", "route", "get", resolver, check=True))[0]
            lab.expect(route.get("dev", "").startswith("mvp"), f"{resolver} is reached by {route}")
        with watched(lab, {NETWORK, INTERNET_DNS}, {RULED, PROBE, f"ads.{HOME}", f"six.{HOME}"}) as resolvers:
            resolvers.expect(RULED, {"inside"}, "203.0.113.10")
            resolvers.expect(OTHER, {"internet"}, "198.51.100.9")
            resolvers.expect(PROBE, {"vpn"}, "10.200.0.2")
            resolvers.expect(f"ads.{HOME}", set())
            resolvers.expect(f"printer.{HOME}", {"network"})
            if v6:
                resolvers.expect(f"six.{HOME}", {"inside6"})
            expect_programs_blocked(lab, NETWORK, INTERNET_DNS)


@contextlib.contextmanager
def known_host(lab, address, name):
    """Both sides' resolvers know `name`, beside what they knew."""
    path = lab.PEER / "hosts"
    before = path.read_text()

    def replace(text):
        new = path.with_name("hosts.lab")
        new.write_text(text)
        new.replace(path)

    replace(f"{before}{address} {name}\n")
    try:
        yield
    finally:
        replace(before)


def asks_of(packets, servers):
    """Packets on any link to the name ports of `servers`."""
    return sorted((packet for packet in packets if packet.destination in servers and packet.port in lab_capture.NAME_PORTS), key=str)


def case_network_resolver(lab, case):
    """Full tunnel without split DNS, whose routes lead to the network's own resolver through the tunnel:
    systemd-resolved, which that link still tells to ask it, gets no packet to it onto any link, nor
    one to the address the network leased this computer, which it also names, onto loopback."""
    v6 = case in lab.IPV6
    servers = [NETWORK, *([NETWORK6] if v6 else [])]
    known, unknown = f"nas.{HOME}", f"printer.{HOME}"
    with network_dns(lab, HERE, *servers), known_host(lab, "198.51.100.77", known), lab.session(case, lab.everything()):
        routes = [json.loads(lab.sh("ip", "-j", "route", "get", server, check=True))[0].get("dev", "") for server in servers]
        lab.expect(routes[0].startswith("mvp"), f"{NETWORK} is not reached through the tunnel, so this proves nothing: {routes}")
        tunnel, resolvers = routes[0], Resolvers(lab)
        with lab_capture.Uplinks([tunnel, "lo", "ra0", LINK, lab.VM_CARD]) as wire:
            resolvers.expect(known, {"vpn"}, "198.51.100.77")
            for name in (unknown, "printer", "nas"):
                started = time.monotonic()
                answer, seen = resolvers.lookup(name)
                took = time.monotonic() - started - 0.5  # What lookup() waits for the logs.
                lab.expect(took < 1, f"{name} took {took:.1f} s: {answer.strip()[:200]}")
                sides = sorted({side for side, _ in seen})
                lab.expect(not {"network", "internet"} & set(sides), f"{name} was asked at {sides}")
                print(f"    {name}: {took:.2f} s, asked at {sides or 'nobody'}: {' '.join(answer.split())[:120]}")
            time.sleep(1)
        asked_network = asks_of(wire.packets, [HERE, *servers])
        lab.expect(not asked_network, f"the network's resolver was sent: {asked_network[:4]}")
        lab.expect(any(packet.link == tunnel and packet.port == 53 for packet in wire.packets),
                   "the capture saw no lookup in the tunnel, so it proves nothing")
        leaked = name_leaks([packet for packet in wire.packets if packet.link not in (tunnel, "lo")], set(), set())
        lab.expect(not leaked, f"lookups left on the uplinks: {leaked[:4]}")


RESOLVED = "systemd-resolved.service"
BACK_WITHIN = 20  # Seconds from a restart of systemd-resolved until names resolve again.
FROZEN_WITHIN = 40  # Two questions of 5 s each, after a check that may be waiting for the resolver.
SLOW_FOR = 15  # Longer than a question waits, and shorter than the controller does.
GIVES_UP_WITHIN = 75  # The controller waits 30 s, then may ask the protocol's helper for the cause.


@contextlib.contextmanager
def resolver_stopped(lab):
    """systemd-resolved does not run and nothing can start it."""
    try:
        lab.sh("systemctl", "mask", "--runtime", RESOLVED, check=True)
        lab.sh("systemctl", "stop", RESOLVED, check=True, timeout=60)
        yield
    finally:
        lab.sh("systemctl", "unmask", "--runtime", RESOLVED, check=True)
        lab.sh("systemctl", "start", RESOLVED, check=True, timeout=60)


@contextlib.contextmanager
def resolver_frozen(lab):
    """systemd-resolved runs and answers nothing. systemd's watchdog leaves it alone for minutes."""
    lab.sh("systemctl", "kill", "--signal=STOP", RESOLVED, check=True)
    try:
        yield
    finally:
        lab.sh("systemctl", "kill", "--signal=CONT", RESOLVED, check=True)


def restart_resolver(lab, resolvers, name, who, address):
    """Restarts systemd-resolved under a session, which stays connected and resolves `name` again."""
    before = lab.status()
    lab.sh("systemctl", "restart", RESOLVED, check=True, timeout=60)
    announce(lab, NETWORK)
    started = time.monotonic()
    while True:
        answer, seen = resolvers.lookup(name)
        took = time.monotonic() - started
        if address in answer:
            break
        lab.expect(took < BACK_WITHIN, f"{name} still fails {took:.0f} s after the restart: {answer.strip()[:200]}")
        time.sleep(1)
    print(f"    names resolve {took:.1f} s after the restart")
    lab.expect({side for side, asked_name in seen if asked_name == name} == {who}, f"{name} was asked at {seen}, expected {who}")
    time.sleep(6)  # One full check of the controller.
    after = lab.status()
    lab.expect((after["phase"], after["protection"], after["session"], after["retryCount"])
               == ("connected", "enforcing", before["session"], before["retryCount"]),
               f"the session did not go on: {after['phase']} {after['protection']} {after['failure']} retry {after['retryCount']}")


def ended_clean(lab, final):
    lab.expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(1)
    lab.expect(not lab.leftovers(), f"left behind: {lab.leftovers()}")


def connected(lab, case, *destinations, **options):
    lab.connect(case, *destinations, **options)
    current = lab.wait({"connected", "failed"})
    lab.expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")


def case_resolver_restart(lab, case):
    """A session outlives a restart of systemd-resolved, as a package upgrade causes, and its names
    never reach the network's resolver meanwhile, and a resolver that answers nothing for a while. Without
    a resolver it ends blocked, and Disconnect
    works in every state: while none runs, while it is frozen, and in a controller started after the restart."""
    known = f"nas.{HOME}"
    with network_dns(lab, NETWORK), known_host(lab, "198.51.100.77", known):
        with lab.session(case, lab.everything()):
            tunnel = json.loads(lab.sh("ip", "-j", "route", "get", NETWORK, check=True))[0].get("dev", "")
            lab.expect(tunnel.startswith("mvp"), f"{NETWORK} is not reached through the tunnel, so this proves nothing: {tunnel}")
            with lab_capture.Uplinks([tunnel, "ra0", LINK, lab.VM_CARD]) as wire:
                for _ in range(2):
                    restart_resolver(lab, Resolvers(lab), known, "vpn", "198.51.100.77")
            asked_network = asks_of(wire.packets, [NETWORK])
            lab.expect(not asked_network, f"the network's resolver was sent: {asked_network[:4]}")
            leaked = name_leaks([packet for packet in wire.packets if packet.link != tunnel], set(), set())
            lab.expect(not leaked, f"lookups left on the uplinks: {leaked[:4]}")

        source = with_dns(lab, case, f"10.200.0.2, fdc0:200::2, {CORP}")
        with lab.session(case, inside_networks(lab, case), source=source, dns=split(),
                         domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []}):
            with watched(lab, {NETWORK}, {RULED}) as resolvers:
                restart_resolver(lab, resolvers, RULED, "vpn", "203.0.113.10")
                resolvers.expect(OTHER, {"network"}, "198.51.100.9")

        try:
            connected(lab, case, lab.everything())
            with resolver_stopped(lab):
                stopped = time.monotonic()
                current = lab.wait({"failed", "disconnected"}, GIVES_UP_WITHIN)
                print(f"    without a resolver the session ended after {time.monotonic() - stopped:.0f} s")
                lab.expect((current["phase"], current["protection"]) == ("failed", "blocking"),
                           f"not blocked: {current['phase']} {current['protection']} {current['failure']}")
                lab.expect(lab.fetch(lab.INTERNET) != lab.DIRECT_EXIT, "traffic left outside the tunnel")
                ended_clean(lab, lab.disconnect())
            announce(lab, NETWORK)

            connected(lab, case, lab.everything())
            Resolvers(lab).expect(known, {"vpn"}, "198.51.100.77")
            controller = lab.sh("systemctl", "show", "-p", "MainPID", "--value", "mastervpn").strip()
            lab.sh("kill", "-9", controller, check=True)
            lab.sh("systemctl", "restart", RESOLVED, check=True, timeout=60)
            announce(lab, NETWORK)
            time.sleep(10)  # systemd starts the controller again after two seconds.
            ended_clean(lab, lab.disconnect())

            connected(lab, case, lab.everything())
            with resolver_frozen(lab):
                time.sleep(SLOW_FOR)
            time.sleep(6)  # One full check of the controller.
            current = lab.status()
            lab.expect((current["phase"], current["protection"]) == ("connected", "enforcing"),
                       f"a slow resolver ended the session: {current['phase']} {current['protection']} {current['failure']}")
            Resolvers(lab).expect(known, {"vpn"}, "198.51.100.77")
            with resolver_frozen(lab):
                started = time.monotonic()
                final = lab.disconnect()
                took = time.monotonic() - started
                ended_clean(lab, final)
                print(f"    with a frozen resolver Disconnect took {took:.0f} s")
                lab.expect(took < FROZEN_WITHIN, f"Disconnect took {took:.0f} s")
        finally:
            with contextlib.suppress(RuntimeError, OSError, KeyError):
                lab.disconnect()
        lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the direct path did not return")


def case_plain_resolv_conf(lab, case):
    """Without systemd-resolved behind /etc/resolv.conf there is no DNS to split: Connect is refused,
    the file is left alone, and nothing stays blocked."""
    if not RESOLV_CONF.is_symlink():
        raise lab.Skip("/etc/resolv.conf is no link to systemd-resolved's file")
    link, plain = RESOLV_CONF.readlink(), f"nameserver {NETWORK}\n"
    RESOLV_CONF.unlink()
    try:
        RESOLV_CONF.write_text(plain)
        time.sleep(3)  # systemd-resolved looks at the file again after two seconds.
        lab.refused_with(case, "policyVerificationFailed", dns=split())
        lab.expect(RESOLV_CONF.read_text() == plain, "/etc/resolv.conf was changed")
        lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the direct path did not return")
    finally:
        RESOLV_CONF.unlink()
        RESOLV_CONF.symlink_to(link)
        time.sleep(3)


CASES = {
    "split-dns": case_split_dns,
    "split-dns-full": case_split_dns_full,
    "split-dns-v6": case_split_dns_v6,
    "split-dns-map": case_split_dns_map,
    "network-resolver": case_network_resolver,
    "resolver-restart": case_resolver_restart,
    "plain-resolv-conf": case_plain_resolv_conf,
}
