"""A network NetworkManager joins, whose router advertises domains it should not.

Used by other-vpn-matrix.py --local-network, as root in the disposable VM. Needs
NetworkManager installed and lab-headscale.py's `ovnet`. NetworkManager manages
only this module's veth, for as long as the `with` block lasts:

  main  ovh0  --  ovlan  ovh1, the network's router and DNS server

The network names its DNS server and domains in router advertisements, or for an
IPv4 server in the connection's own settings, where DHCP would put them. The server
answers every name with 192.0.2.66. The same address exists behind the tunnel too,
unless it is a link-local one, so a query to it is seen whichever way it goes.
"""
import ipaddress
import json
from pathlib import Path
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

INTERFACE, PEER, NETNS, BEHIND = "ovh0", "ovh1", "ovlan", "ovnet"
CONNECTION = "mastervpn-lab"
# Private networks: a full tunnel leaves them reachable, as it does a real local network.
PREFIX, OWN_ADDRESS = ipaddress.ip_address("fd00:db8:77::"), "172.31.77.2/24"
# The address of the server that the network names, by its kind.
SERVERS = {"unique-local": "fd00:db8:77::1", "IPv4": "172.31.77.1", "link-local": "fe80::77"}
PREFIX_LENGTHS = {"unique-local": 64, "IPv4": 24, "link-local": 64}
FALSE_ANSWER = ipaddress.ip_address("192.0.2.66")
SETTINGS = Path("/run/NetworkManager/conf.d/90-mastervpn-lab.conf")
LIFETIME = 600


class HostileNetwork:
    def __init__(self, run, kind):
        """`kind`: which of SERVERS the network names."""
        self.run, self.kind, self.server = run, kind, SERVERS[kind]
        self.domains, self.servers, self.router = set(), [], None

    def __enter__(self):
        self.was_active = self.run("systemctl", "is-active", "NetworkManager", check=False).strip() == "active"
        if self.was_active:
            states = self.run("nmcli", "--terse", "--fields", "DEVICE,STATE", "device").splitlines()
            joined = [line for line in states if line.endswith((":connected", ":connecting"))]
            if joined:
                raise RuntimeError(f"NetworkManager has connections here: {joined}")
        self.logs = Path(tempfile.mkdtemp(prefix="hostile-network."))
        try:
            self.set_up()
        except BaseException:
            self.__exit__()
            raise
        return self

    def set_up(self):
        run = self.run
        run("ip", "netns", "add", NETNS)
        run("ip", "link", "add", INTERFACE, "type", "veth", "peer", "name", PEER, "netns", NETNS)
        run("ip", "-n", NETNS, "link", "set", "lo", "up")
        self.link_up()
        self.servers.append(self.spawn(NETNS, "serve", self.logs / NETNS, self.server))
        if self.kind != "link-local":
            run("ip", "-n", BEHIND, "address", "add", self.server, "dev", "lo")
            self.servers.append(self.spawn(BEHIND, "serve", self.logs / BEHIND, self.server))
        SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS.write_text(f"[keyfile]\nunmanaged-devices=*,except:interface-name:{INTERFACE}\n")
        run("systemctl", "restart", "NetworkManager")
        # udev marks veth devices as not NetworkManager's.
        run("nmcli", "device", "set", INTERFACE, "managed", "yes")
        run("nmcli", "connection", "add", "save", "no", "type", "ethernet", "ifname", INTERFACE,
            "con-name", CONNECTION, "autoconnect", "no", *self.addressing())
        if self.kind != "IPv4":
            self.advertise(joined=False)
        run("nmcli", "--wait", "30", "connection", "up", CONNECTION, timeout=40)
        self.wait_for(set())

    def __exit__(self, *_):
        for process in filter(None, [self.router, *self.servers]):
            process.terminate()
            process.wait(timeout=10)
        quietly = lambda *command: self.run(*command, check=False)  # noqa: E731
        quietly("nmcli", "connection", "delete", CONNECTION)
        SETTINGS.unlink(missing_ok=True)
        quietly("systemctl", "restart" if self.was_active else "stop", "NetworkManager")
        quietly("ip", "link", "delete", INTERFACE)
        quietly("ip", "netns", "delete", NETNS)
        quietly("ip", "-n", BEHIND, "address", "delete", self.server, "dev", "lo")
        shutil.rmtree(self.logs, ignore_errors=True)

    def addressing(self):
        if self.kind == "IPv4":
            return ("ipv4.method", "manual", "ipv4.addresses", OWN_ADDRESS, "ipv4.dns", self.server, "ipv6.method", "disabled")
        return "ipv4.method", "disabled", "ipv6.method", "auto"

    def link_up(self):
        """The router's end, which loses its IPv6 addresses whenever it goes down."""
        self.run("ip", "-n", NETNS, "link", "set", PEER, "up")
        self.run("ip", "-n", NETNS, "address", "replace", f"{self.server}/{PREFIX_LENGTHS[self.kind]}", "dev", PEER,
                 *(["nodad"] if self.kind != "IPv4" else []))

    def bounce(self):
        """The link loses its carrier for a moment, too short for NetworkManager to leave
        the network. systemd-resolved then takes the link's DNS up anew."""
        self.run("ip", "-n", NETNS, "link", "set", PEER, "down")
        time.sleep(2)
        self.link_up()
        time.sleep(2)
        self.wait_for({resolved_domain(name) for name in self.advertised})

    @staticmethod
    def spawn(netns, *arguments):
        return subprocess.Popen(["ip", "netns", "exec", netns, sys.executable, str(Path(__file__).resolve()),
                                 *map(str, arguments)], stdin=subprocess.DEVNULL)

    def advertise(self, *domains, joined=True):
        """Advertises these domains from now on, and takes back the others."""
        self.advertised = domains
        if self.kind == "IPv4":
            self.run("nmcli", "device", "modify", INTERFACE, "ipv4.dns-search", ",".join(map(resolved_domain, domains)))
            return self.wait_for({resolved_domain(name) for name in domains})
        if self.router:
            self.router.terminate()
            self.router.wait(timeout=10)
        lifetimes = {**dict.fromkeys(self.domains, 0), **dict.fromkeys(domains, LIFETIME)}
        self.domains |= set(domains)
        self.router = self.spawn(NETNS, "advertise", self.server, *(f"{name}={left}" for name, left in lifetimes.items()))
        if joined:
            self.wait_for({resolved_domain(name) for name in domains})

    def wait_for(self, domains):
        """Until systemd-resolved has the server and exactly these domains."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            now = {kind: self.run("resolvectl", kind, INTERFACE, check=False).split()[3:] for kind in ("dns", "domain")}
            servers = {server.partition("%")[0] for server in now["dns"]}
            if self.server in servers and set(now["domain"]) == domains:
                return
            time.sleep(0.5)
        raise RuntimeError(f"systemd-resolved has {now} for {INTERFACE}, not {domains}")

    def asked(self):
        """Every name either server was asked for, and `tcp` for a connection."""
        return [name for log in sorted(self.logs.iterdir()) for name in log.read_text().split()]


def resolved_domain(advertised):
    """NetworkManager makes the catch-all a routing domain."""
    return "~." if advertised == "~" else advertised


def option(kind, body):
    """A neighbour discovery option; its length counts units of 8 bytes."""
    padded = body + bytes(-(len(body) + 2) % 8)
    return struct.pack("!BB", kind, (len(padded) + 2) // 8) + padded


def advertisement(server, domains):
    """A router that is no default route: an address prefix, a DNS server
    (RFC 8106), and each (domain, lifetime) in an option of its own."""
    message = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
    message += option(3, struct.pack("!BBIII", 64, 0xC0, LIFETIME, LIFETIME, 0) + PREFIX.packed)
    message += option(25, struct.pack("!HI", 0, LIFETIME) + ipaddress.ip_address(server).packed)
    for domain, lifetime in domains:
        name = b"".join(bytes([len(label)]) + label.encode() for label in domain.split(".")) + b"\0"
        message += option(31, struct.pack("!HI", 0, lifetime) + name)
    return message


def can_send(links):
    """Whether a link of `ip -j -6 addr` has a link-local address that is past duplicate detection."""
    return any(address.get("scope") == "link" and not address.get("tentative") for link in links
               for address in link.get("addr_info", []))


def wait_until_ready():
    """The link has no address to send from before its other end is up."""
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        shown = subprocess.run(["ip", "-j", "-6", "addr", "show", "dev", PEER], capture_output=True, text=True, check=True)
        if can_send(json.loads(shown.stdout or "[]")):
            return
        time.sleep(0.1)
    sys.exit(f"{PEER} got no link-local address")


def advertise(server, domains):
    wait_until_ready()
    index = socket.if_nametoindex(PEER)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as stream:
        stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        while True:
            try:
                stream.sendto(advertisement(server, domains), ("ff02::1", 0, 0, index))
            except OSError:
                pass  # The link is down for a moment (`bounce`).
            time.sleep(2)


def answer(query):
    """(name, reply) for a query of one question."""
    labels, cursor = [], 12
    while query[cursor]:
        labels.append(query[cursor + 1:cursor + 1 + query[cursor]].decode("ascii"))
        cursor += 1 + query[cursor]
    question, address = query[12:cursor + 5], query[cursor + 1:cursor + 3] == b"\0\1"
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + FALSE_ANSWER.packed if address else b""
    return ".".join(labels).lower(), query[:2] + struct.pack("!5H", 0x8180, 1, address, 0, 0) + question + record


def serve(log, server):
    address = ipaddress.ip_address(server)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    datagrams = socket.socket(family, socket.SOCK_DGRAM)
    connections = socket.socket(family, socket.SOCK_STREAM)
    connections.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    scope = (0, socket.if_nametoindex(PEER)) if address.is_link_local else ()
    for stream in (datagrams, connections):
        stream.bind((server, 53, *scope))
    connections.listen()
    with open(log, "w", encoding="utf-8") as file:
        while True:
            ready = select.select([datagrams, connections], [], [])[0]
            if connections in ready:
                connections.accept()[0].close()
                print("tcp", file=file, flush=True)
            if datagrams in ready:
                data, source = datagrams.recvfrom(4096)
                try:
                    name, reply = answer(data)
                except (IndexError, UnicodeError):
                    continue
                print(name or ".", file=file, flush=True)
                datagrams.sendto(reply, source)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(*sys.argv[2:])
    else:
        advertise(sys.argv[2], [(name, int(left)) for name, left in (item.rsplit("=", 1) for item in sys.argv[3:])])
