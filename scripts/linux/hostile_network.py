"""A network NetworkManager joins, whose router advertises domains it should not.

Used by other-vpn-matrix.py --local-network, as root in the disposable VM. Needs
NetworkManager installed and lab-headscale.py's `ovnet`. NetworkManager manages
only this module's veth, for as long as the `with` block lasts:

  main  ovh0, addressed by router advertisements  --  ovlan  ovh1 2001:db8:77::1

The advertised DNS server answers every name with 192.0.2.66. The same address
exists behind the tunnel too, so a query to it is seen whichever way it goes.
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
PREFIX, SERVER = ipaddress.ip_address("2001:db8:77::"), ipaddress.ip_address("2001:db8:77::1")
FALSE_ANSWER = ipaddress.ip_address("192.0.2.66")
SETTINGS = Path("/run/NetworkManager/conf.d/90-mastervpn-lab.conf")
LIFETIME = 600


class HostileNetwork:
    def __init__(self, run):
        self.run, self.domains, self.servers, self.router = run, set(), [], None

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
        run("ip", "-n", NETNS, "address", "add", f"{SERVER}/64", "dev", PEER, "nodad")
        run("ip", "-n", NETNS, "link", "set", PEER, "up")
        run("ip", "-n", BEHIND, "address", "add", f"{SERVER}/128", "dev", "lo", "nodad")
        for netns in (NETNS, BEHIND):
            self.servers.append(self.spawn(netns, "serve", self.logs / netns))
        SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS.write_text(f"[keyfile]\nunmanaged-devices=*,except:interface-name:{INTERFACE}\n")
        run("systemctl", "restart", "NetworkManager")
        # udev marks veth devices as not NetworkManager's.
        run("nmcli", "device", "set", INTERFACE, "managed", "yes")
        run("nmcli", "connection", "add", "save", "no", "type", "ethernet", "ifname", INTERFACE,
            "con-name", CONNECTION, "autoconnect", "no", "ipv4.method", "disabled", "ipv6.method", "auto")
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
        quietly("ip", "-n", BEHIND, "address", "delete", f"{SERVER}/128", "dev", "lo")
        shutil.rmtree(self.logs, ignore_errors=True)

    @staticmethod
    def spawn(netns, *arguments):
        return subprocess.Popen(["ip", "netns", "exec", netns, sys.executable, str(Path(__file__).resolve()),
                                 *map(str, arguments)], stdin=subprocess.DEVNULL)

    def advertise(self, *domains, joined=True):
        """Advertises these domains from now on, and takes back the others."""
        if self.router:
            self.router.terminate()
            self.router.wait(timeout=10)
        lifetimes = {**dict.fromkeys(self.domains, 0), **dict.fromkeys(domains, LIFETIME)}
        self.domains |= set(domains)
        self.router = self.spawn(NETNS, "advertise", *(f"{name}={left}" for name, left in lifetimes.items()))
        if joined:
            self.wait_for({"~." if name == "~" else name for name in domains})

    def wait_for(self, domains):
        """Until systemd-resolved has the server and exactly these domains."""
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            now = {kind: self.run("resolvectl", kind, INTERFACE, check=False).split()[3:] for kind in ("dns", "domain")}
            if str(SERVER) in now["dns"] and set(now["domain"]) == domains:
                return
            time.sleep(0.5)
        raise RuntimeError(f"systemd-resolved has {now} for {INTERFACE}, not {domains}")

    def asked(self):
        """Every name either server was asked for, and `tcp` for a connection."""
        return [name for log in sorted(self.logs.iterdir()) for name in log.read_text().split()]


def option(kind, body):
    """A neighbour discovery option; its length counts units of 8 bytes."""
    padded = body + bytes(-(len(body) + 2) % 8)
    return struct.pack("!BB", kind, (len(padded) + 2) // 8) + padded


def advertisement(domains):
    """A router that is no default route: an address prefix, a DNS server
    (RFC 8106), and each (domain, lifetime) in an option of its own."""
    message = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
    message += option(3, struct.pack("!BBIII", 64, 0xC0, LIFETIME, LIFETIME, 0) + PREFIX.packed)
    message += option(25, struct.pack("!HI", 0, LIFETIME) + SERVER.packed)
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


def advertise(domains):
    wait_until_ready()
    index = socket.if_nametoindex(PEER)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as stream:
        stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        while True:
            stream.sendto(advertisement(domains), ("ff02::1", 0, 0, index))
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


def serve(log):
    datagrams = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    connections = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    connections.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for stream in (datagrams, connections):
        stream.bind((str(SERVER), 53))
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
        serve(sys.argv[2])
    else:
        advertise([(name, int(left)) for name, left in (item.rsplit("=", 1) for item in sys.argv[2:])])
