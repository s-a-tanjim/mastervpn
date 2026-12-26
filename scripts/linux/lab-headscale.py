#!/usr/bin/env python3
"""A tailnet, a WireGuard server and an "internet" for other-vpn-matrix.py.

Run as root in a disposable VM that runs no tailscaled of its own:

    lab-headscale.py up [--firewall MODE]  start everything, state in /var/tmp/other-vpn-lab;
                                           MODE is how the client's Tailscale writes its
                                           firewall rules: iptables (default) or nftables
    lab-headscale.py dns split|override    the tailnet's DNS answers its own names, or every name
    lab-headscale.py dns doh               as split, and doh.test at a DNS over HTTPS server outside
                                           the tailnet, for other-vpn-matrix.py --probes
    lab-headscale.py down                  stop everything and remove what was added

No account and no real coordination server: headscale runs here, its relay map
names only the lab, and marked Tailscale packets to anywhere else are dropped
(`nft list table inet ov_lab` counts them). `up` downloads headscale and
Tailscale, pinned by version and checksum, unless they are in the state folder.

Topology (documentation ranges, so nothing counts as a local network):
  main, the client: tailscaled, MasterVPN; ovc0 198.51.100.1
    --ovc0/ovc1-- ovnet  198.51.100.2: headscale, STUN, the WireGuard server
                         (10.200.0.2: page and DNS), and the "internet" 203.0.113.10
    --ovs0/ovs1-- ovpeer 198.51.100.6: the second tailnet node, with the subnet
                         192.0.2.0/25 (page and DNS on 192.0.2.53) and an exit node;
                         also the plain WireGuard peer for wglab0 (192.0.2.129)
A page answers exit=<the address the request came from>.
"""
import hashlib
import http.server
import ipaddress
import json
import os
from pathlib import Path
import platform
import signal
import socket
import struct
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request

import lab_machine
import root_directory

STATE = Path("/var/tmp/other-vpn-lab")
HEADSCALE, TAILSCALE = "0.29.8", "1.106.6"
DOWNLOADS = {
    "amd64": {
        f"https://github.com/juanfont/headscale/releases/download/v{HEADSCALE}/headscale_{HEADSCALE}_linux_amd64":
            "4f55dc066924bdc234a4b300c7330df4fbd89d42ba180176b6335d4a3c19759b",
        f"https://pkgs.tailscale.com/stable/tailscale_{TAILSCALE}_amd64.tgz":
            "c5913f5e0ffe507759df6bdc318c6668b808dd798dd48ccdb085403c3b702eb7",
    },
    "arm64": {
        f"https://github.com/juanfont/headscale/releases/download/v{HEADSCALE}/headscale_{HEADSCALE}_linux_arm64":
            "0b02e6f23e0fc3cbe679f9fd3abf9933f6c579e1cb7fca94e2d921d15948b755",
        f"https://pkgs.tailscale.com/stable/tailscale_{TAILSCALE}_arm64.tgz":
            "76acc25127c51ea02241030e996e986144d8b9e1097140bba84bd37853ed0c28",
    },
}
CONTROL = "http://198.51.100.2:8080"
SUBNET = "192.0.2.0/25"
TUNNEL_NAME, PEER_NAME, CORP_NAME, PLAIN_NAME = (
    "probe.mastervpn.test", "ovpeer.tail.test", "app.corp.test", "app.plain.test")
# Only asked for in `dns doh`. Nothing listens there: the attempt is what counts.
OUTSIDE, DOH_NAME = "203.0.113.10", "app.doh.test"
CLIENT_SOCKET = STATE / "client.sock"
# YAML by hand: headscale wants the region's key as a number, which JSON has not.
# Nothing answers as a relay; the network check needs only STUN.
DERP_MAP = """regions:
  900:
    regionid: 900
    regioncode: lab
    regionname: Lab
    nodes:
      - name: lab
        regionid: 900
        hostname: derp.lab.test
        ipv4: 198.51.100.2
        stunport: 3478
        stunonly: false
        derpport: 8443
"""


def run(*command, stdin=None, check=True, timeout=60):
    result = subprocess.run([str(part) for part in command], input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(map(str, command))}: {result.stderr.strip()}")
    return result.stdout.strip()


def spawn(name, *command, netns=None, environment=None):
    """A background program; `down` stops it by its recorded process group."""
    # Without the system bus: a tailscaled in a namespace would set the DNS of
    # whichever link of the VM has its interface's index.
    prefix = ["ip", "netns", "exec", netns, "sh", "-ec", 'mount -t tmpfs tmpfs /run/dbus; exec "$@"', "sh"] if netns else []
    with (STATE / f"{name}.log").open("ab") as log:
        process = subprocess.Popen(prefix + [str(part) for part in command], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, env={**os.environ, **(environment or {})},
                                   start_new_session=True)
    start = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    (STATE / f"{name}.pid").write_text(f"{process.pid} {start}")


def stop(name):
    record = STATE / f"{name}.pid"
    if not record.exists():
        return
    pid, start = record.read_text().split()
    try:
        current = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except OSError:
        current = None
    if current == start:
        os.killpg(int(pid), signal.SIGTERM)
        deadline = time.monotonic() + 15
        while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
            # Ours to reap when `up` failed half-way; init's otherwise.
            try:
                os.waitpid(int(pid), os.WNOHANG)
            except ChildProcessError:
                pass
            time.sleep(0.1)
    record.unlink()


def until(what, probe, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            result = probe()
            if result:
                return result
        except (OSError, RuntimeError, ValueError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"Timed out: {what}. Logs are in {STATE}.")


def download():
    machine = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
    for url, expected in DOWNLOADS[machine].items():
        path = STATE / "downloads" / url.rsplit("/", 1)[1]
        path.parent.mkdir(exist_ok=True)
        if not path.exists():
            with urllib.request.urlopen(url, timeout=120) as response:
                path.write_bytes(response.read())
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            path.unlink()
            raise RuntimeError(f"Wrong checksum: {url}")
        if path.suffix == ".tgz":
            with tarfile.open(path) as archive:
                for member in archive.getmembers():
                    if member.isfile() and member.name.rsplit("/", 1)[-1] in ("tailscale", "tailscaled"):
                        install(archive.extractfile(member).read(), member.name.rsplit("/", 1)[-1])
        else:
            install(path.read_bytes(), "headscale")


def install(content, name):
    (STATE / name).write_bytes(content)
    (STATE / name).chmod(0o755)


def client(*arguments, check=True):
    return run(STATE / "tailscale", f"--socket={CLIENT_SOCKET}", *arguments, check=check, timeout=90)


def peer(*arguments):
    return run(STATE / "tailscale", f"--socket={STATE}/peer.sock", *arguments, timeout=90)


def headscale(*arguments):
    return run(STATE / "headscale", "-c", STATE / "headscale.json", *arguments)


def write_config(mode):
    override = mode == "override"
    split = {"corp.test": ["192.0.2.53"]}
    if mode == "doh":
        split["doh.test"] = [f"https://{OUTSIDE}/dns-query"]
    config = {
        "server_url": CONTROL, "listen_addr": "198.51.100.2:8080", "metrics_listen_addr": "",
        "grpc_listen_addr": "127.0.0.1:0", "unix_socket": f"{STATE}/headscale.sock", "unix_socket_permission": "0700",
        "noise": {"private_key_path": f"{STATE}/noise.key"},
        "prefixes": {"v4": "100.64.0.0/10", "v6": "fd7a:115c:a1e0::/48", "allocation": "sequential"},
        "derp": {"server": {"enabled": False}, "urls": [], "paths": [f"{STATE}/derp.yaml"], "auto_update_enabled": False},
        "disable_check_updates": True, "logtail": {"enabled": False},
        "database": {"type": "sqlite", "sqlite": {"path": f"{STATE}/headscale.db"}},
        "policy": {"mode": "file", "path": f"{STATE}/policy.json"},
        "dns": {"magic_dns": True, "base_domain": "tail.test", "override_local_dns": override,
                "nameservers": {"global": ["192.0.2.53"] if override else [], "split": split}},
    }
    # JSON is YAML too.
    (STATE / "headscale.json").write_text(json.dumps(config))
    (STATE / "derp.yaml").write_text(DERP_MAP)
    (STATE / "policy.json").write_text(json.dumps({
        "acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}],
        "autoApprovers": {"routes": {SUBNET: ["lab@"]}, "exitNode": ["lab@"]}}))


def start_headscale():
    spawn("headscale", STATE / "headscale", "-c", STATE / "headscale.json", "serve", netns="ovnet")
    until("headscale", lambda: headscale("users", "list", "-o", "json"))


def network():
    for name in ("ovnet", "ovpeer"):
        run("ip", "netns", "add", name)
        run("ip", "-n", name, "link", "set", "lo", "up")
        for setting in ("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
                        "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.default.rp_filter=0"):
            run("ip", "netns", "exec", name, "sysctl", "-qw", setting)
    run("ip", "link", "add", "ovc0", "type", "veth", "peer", "name", "ovc1", "netns", "ovnet")
    run("ip", "-n", "ovnet", "link", "add", "ovs0", "type", "veth", "peer", "name", "ovs1", "netns", "ovpeer")
    for netns, link, addresses in (
            (None, "ovc0", ["198.51.100.1/30", "2001:db8:5::1/64"]),
            ("ovnet", "ovc1", ["198.51.100.2/30", "2001:db8:5::2/64"]),
            ("ovnet", "ovs0", ["198.51.100.5/30", "2001:db8:6::5/64"]),
            ("ovpeer", "ovs1", ["198.51.100.6/30", "2001:db8:6::6/64"]),
            ("ovnet", "lo", ["10.200.0.2/32", "fdc0:200::2/128", "203.0.113.10/32", "2001:db8:113::10/128"]),
            ("ovpeer", "lo", ["192.0.2.53/32", "192.0.2.129/32"])):
        at = ["ip", "-n", netns] if netns else ["ip"]
        for address in addresses:
            run(*at, "address", "add", address, "dev", link, *(["nodad"] if ":" in address else []))
        run(*at, "link", "set", link, "up")
    run("ip", "route", "add", "198.51.100.4/30", "via", "198.51.100.2")
    run("ip", "route", "add", "203.0.113.0/24", "via", "198.51.100.2")
    run("ip", "-6", "route", "add", "2001:db8:6::/64", "via", "2001:db8:5::2")
    run("ip", "-6", "route", "add", "2001:db8:113::/64", "via", "2001:db8:5::2")
    run("ip", "-n", "ovpeer", "route", "add", "default", "via", "198.51.100.5")
    run("ip", "-n", "ovpeer", "-6", "route", "add", "default", "via", "2001:db8:6::5")
    run("nft", "-f", "-", stdin="""table inet ov_lab {
 counter outside {}
 chain egress {
  type filter hook output priority 200; policy accept;
  oifname { "lo", "ovc0" } accept
  meta mark & 0xff0000 == 0x80000 counter name outside drop
 }
}""")


def wireguard():
    """MasterVPN's server in ovnet, and a plain WireGuard pair, wglab0, as an unknown VPN."""
    keys = {}
    for name in ("server", "client", "plain-server", "plain-client"):
        private = run("wg", "genkey")
        keys[name] = (private, run("wg", "pubkey", stdin=private))
    run("ip", "-n", "ovnet", "link", "add", "ovwg", "type", "wireguard")
    run("ip", "netns", "exec", "ovnet", "wg", "setconf", "ovwg", "/dev/stdin", stdin=f"""[Interface]
PrivateKey = {keys['server'][0]}
ListenPort = 51820
[Peer]
PublicKey = {keys['client'][1]}
AllowedIPs = 10.200.0.1/32, fdc0:200::1/128
""")
    run("ip", "-n", "ovnet", "link", "set", "ovwg", "up")
    run("ip", "-n", "ovnet", "route", "add", "10.200.0.1/32", "dev", "ovwg", "src", "10.200.0.2")
    run("ip", "-n", "ovnet", "-6", "route", "add", "fdc0:200::1/128", "dev", "ovwg", "src", "fdc0:200::2")
    run("ip", "-n", "ovpeer", "link", "add", "ovplain", "type", "wireguard")
    run("ip", "netns", "exec", "ovpeer", "wg", "setconf", "ovplain", "/dev/stdin", stdin=f"""[Interface]
PrivateKey = {keys['plain-server'][0]}
ListenPort = 51821
[Peer]
PublicKey = {keys['plain-client'][1]}
AllowedIPs = 192.0.2.130/32
""")
    run("ip", "-n", "ovpeer", "link", "set", "ovplain", "up")
    run("ip", "-n", "ovpeer", "route", "add", "192.0.2.130/32", "dev", "ovplain", "src", "192.0.2.129")
    write_private("profile.conf", f"""[Interface]
PrivateKey = {keys['client'][0]}
Address = 10.200.0.1/32, fdc0:200::1/128
DNS = 10.200.0.2
[Peer]
PublicKey = {keys['server'][1]}
Endpoint = 198.51.100.2:51820
AllowedIPs = 0.0.0.0/0, ::/0
""")
    write_private("plain.conf", f"""[Interface]
PrivateKey = {keys['plain-client'][0]}
[Peer]
PublicKey = {keys['plain-server'][1]}
Endpoint = 198.51.100.6:51821
AllowedIPs = 192.0.2.128/25
PersistentKeepalive = 5
""")


def write_private(name, text):
    descriptor = os.open(STATE / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as file:
        file.write(text)


def start_tailscaled(name):
    environment = {"TS_NO_LOGS_NO_SUPPORT": "true"}
    if name == "client":
        environment["TS_DEBUG_FIREWALL_MODE"] = (STATE / "firewall-mode").read_text()
    spawn(name, STATE / "tailscaled", f"--statedir={STATE / name}", f"--socket={STATE / name}.sock",
          "--tun=tailscale0", "--no-logs-no-support", netns="ovpeer" if name == "peer" else None,
          environment=environment)
    until(f"{name} tailscaled", (STATE / f"{name}.sock").exists)


def tailnet():
    start_headscale()
    headscale("users", "create", "lab")
    user = json.loads(headscale("users", "list", "-o", "json"))[0]["id"]
    key = headscale("preauthkeys", "create", "--user", user, "--reusable", "--expiration", "24h").splitlines()[-1]
    for name in ("peer", "client"):
        (STATE / name).mkdir(mode=0o700)
        start_tailscaled(name)
    peer("up", f"--login-server={CONTROL}", f"--authkey={key}", "--hostname=ovpeer", "--accept-dns=false",
         f"--advertise-routes={SUBNET}", "--advertise-exit-node", "--timeout=60s")
    client("up", f"--login-server={CONTROL}", f"--authkey={key}", "--hostname=ovclient", "--accept-routes",
           "--accept-dns=true", "--timeout=60s")
    addresses = [peer("ip", "-4"), peer("ip", "-6")]
    until("the tailnet", lambda: client("ping", "--c=1", "--timeout=3s", "ovpeer"))
    until("the subnet route", lambda: SUBNET in run("ip", "route", "show", "table", "52"))
    return addresses


def dns(mode):
    """New DNS settings for the tailnet, once the client's resolver has them."""
    # A running tailscaled does not come back to a restarted headscale.
    for name in ("client", "peer", "headscale"):
        stop(name)
    write_config(mode)
    start_headscale()
    for name in ("peer", "client"):
        start_tailscaled(name)
    # The matrix leaves its last row's settings behind.
    client("set", "--accept-dns=true", "--exit-node=")
    client("up")

    def applied():
        domains = run("resolvectl", "domain", "tailscale0").split()[3:]
        return {"split": "~corp.test", "override": "~.", "doh": "~doh.test"}[mode] in domains

    until("the new DNS settings", applied)
    until("the tailnet", lambda: client("ping", "--c=1", "--timeout=3s", "ovpeer"))


def tailscale_tables():
    """The nftables tables Tailscale may create on the client, in either
    firewall mode, as {(family, table): {chain: its number of rules}}."""
    tables = {}
    for item in json.loads(run("nft", "-j", "list", "ruleset"))["nftables"]:
        (kind, value), = item.items()
        key = (value.get("family"), value["name"] if kind == "table" else value.get("table"))
        if key[0] not in ("ip", "ip6") or key[1] not in ("filter", "nat", "mangle"):
            continue
        chains = tables.setdefault(key, {})
        if kind == "chain":
            chains.setdefault(value["name"], 0)
        elif kind == "rule":
            chains[value["chain"]] = chains.get(value["chain"], 0) + 1
    return tables


def remove_tailscale_tables():
    """What was not there before `up`, unless something has rules in it now."""
    record = STATE / "tables.json"
    if not record.exists():
        return
    before = {(family, table): chains for family, table, chains in json.loads(record.read_text())}
    for (family, table), chains in tailscale_tables().items():
        known = before.get((family, table))
        added = [chain for chain in chains if chain not in (known or [])]
        used = [chain for chain in added if chains[chain]]
        if used:
            print(f"left {family} {table}: rules in {', '.join(used)}", file=sys.stderr)
        elif known is None:
            run("nft", "delete", "table", family, table)
        else:
            for chain in added:
                run("nft", "delete", "chain", family, table, chain)


def describe(peer_addresses):
    """What other-vpn-matrix.py needs to know, for both kinds of other VPN."""
    tailscale = [str(STATE / "tailscale"), f"--socket={CLIENT_SOCKET}"]
    peer4, peer6 = peer_addresses
    common = {
        "profile": str(STATE / "profile.conf"),
        "uplinks": sorted({"ovc0", *(route["dev"] for route in json.loads(run("ip", "-j", "route", "show", "default")))}),
        "transport": [["198.51.100.2", "udp", 51820]],
        "tunnel": {"networks": ["10.200.0.0/24"], "page": "http://10.200.0.2:8000/", "name": TUNNEL_NAME,
                   "address": "10.200.0.2", "dnsLog": str(STATE / "dns-ovnet.log")},
        "internet": {"pages": ["http://203.0.113.10:8000/", "http://[2001:db8:113::10]:8000/"],
                     "directExits": ["198.51.100.1", "2001:db8:5::1"],
                     "tunnelExits": ["10.200.0.1", "fdc0:200::1"]},
    }
    resolve = ["resolvectl"]
    tail = {
        **common, "kind": "tailscale",
        "probes": {"outside": [OUTSIDE, 8000], "dohName": DOH_NAME, "doh": [OUTSIDE, 443], "dial": tailscale + ["nc"]},
        "other": {
            "interface": "tailscale0", "networks": ["100.64.0.0/10", SUBNET, "fd7a:115c:a1e0::/48"],
            "outer": ["198.51.100.2", "198.51.100.6", "2001:db8:6::6"],
            "pages": [f"http://{peer4}:8000/", f"http://[{peer6}]:8000/", "http://192.0.2.53:8000/"],
            "names": {PEER_NAME: peer4, CORP_NAME: "192.0.2.53"}, "dnsLog": str(STATE / "dns-ovpeer.log"),
            "up": [tailscale + ["up"]], "down": [tailscale + ["down"]],
            "dnsOn": [tailscale + ["set", "--accept-dns=true"]], "dnsOff": [tailscale + ["set", "--accept-dns=false"]],
            "exitOn": [tailscale + ["set", "--exit-node=ovpeer", "--exit-node-allow-lan-access"]],
            "exitOff": [tailscale + ["set", "--exit-node="]]}}
    link = ["ip", "link"]
    plain = {
        **common, "kind": "unknown", "prepare": [tailscale + ["down"]],
        "other": {
            "interface": "wglab0", "networks": ["192.0.2.128/25"], "outer": ["198.51.100.6"],
            "pages": ["http://192.0.2.129:8000/"], "names": {PLAIN_NAME: "192.0.2.129"},
            "dnsLog": str(STATE / "dns-ovpeer.log"),
            "up": [link + ["add", "wglab0", "type", "wireguard"], ["wg", "setconf", "wglab0", str(STATE / "plain.conf")],
                   ["ip", "address", "add", "192.0.2.130/25", "dev", "wglab0"], link + ["set", "wglab0", "up"]],
            "down": [link + ["delete", "wglab0"]],
            "dnsOn": [resolve + ["dns", "wglab0", "192.0.2.129"], resolve + ["domain", "wglab0", "~plain.test"],
                      resolve + ["default-route", "wglab0", "false"]],
            "dnsOff": [resolve + ["revert", "wglab0"]]}}
    (STATE / "tailscale.json").write_text(json.dumps(tail, indent=1))
    (STATE / "unknown.json").write_text(json.dumps(plain, indent=1))


def up(firewall):
    if STATE.joinpath("lab").exists():
        sys.exit("already up; run down first")
    if Path("/sys/class/net/tailscale0").exists() or Path("/sys/class/net/ovc0").exists():
        sys.exit("tailscale0 or ovc0 exists: this VM is in use")
    root_directory.claim(STATE)
    (STATE / "lab").touch()
    (STATE / "firewall-mode").write_text(firewall)
    (STATE / "tables.json").write_text(json.dumps([[*key, list(chains)] for key, chains in tailscale_tables().items()]))
    try:
        download()
        network()
        wireguard()
        write_config("split")
        for netns in ("ovnet", "ovpeer"):
            spawn(f"serve-{netns}", sys.executable, Path(__file__).resolve(), "serve", netns, netns=netns)
        describe(tailnet())
    except BaseException:
        down()
        raise
    print(f"up: {STATE}/tailscale.json, {STATE}/unknown.json")


def down():
    if (STATE / "client.pid").exists():
        client("down", check=False)
    for name in ("client", "peer", "headscale", "serve-ovnet", "serve-ovpeer"):
        stop(name)
    for command in (["ip", "link", "delete", "wglab0"], ["ip", "link", "delete", "tailscale0"],
                    ["ip", "link", "delete", "ovc0"],
                    ["ip", "netns", "delete", "ovnet"], ["ip", "netns", "delete", "ovpeer"],
                    ["nft", "delete", "table", "inet", "ov_lab"]):
        run(*command, check=False)
    remove_tailscale_tables()
    if STATE.exists():
        for path in STATE.iterdir():
            if path.name in ("client", "peer"):
                run("rm", "-r", "--", path)
            elif path.is_socket() or (path.is_file() and path.suffix != ".log"):
                path.unlink()


# The servers inside the namespaces.

RECORDS = {
    "ovnet": {TUNNEL_NAME: "10.200.0.2"},
    "ovpeer": {CORP_NAME: "192.0.2.53", PLAIN_NAME: "192.0.2.129"},
}


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"exit={self.client_address[0].removeprefix('::ffff:')}\n".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class DualStack(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def answer(data, records, log):
    labels, cursor = [], 12
    while data[cursor]:
        labels.append(data[cursor + 1:cursor + 1 + data[cursor]].decode("ascii"))
        cursor += 1 + data[cursor]
    query, (kind,) = data[12:cursor + 5], struct.unpack("!H", data[cursor + 1:cursor + 3])
    name = ".".join(labels).lower()
    print(name, file=log, flush=True)
    address = records.get(name) if kind == 1 else None
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + ipaddress.ip_address(address).packed if address else b""
    code = 0 if name in records or not name else 3
    return data[:2] + struct.pack("!5H", 0x8580 | code, 1, bool(address), 0, 0) + query + record


def serve_dns(address, records, log):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.bind((address, 53))
        while True:
            data, source = stream.recvfrom(4096)
            try:
                stream.sendto(answer(data, records, log), source)
            except (IndexError, UnicodeError, struct.error):
                pass


def serve_stun(address):
    """Answers binding requests (RFC 5389): without one tailscaled rebinds its sockets all the time."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.bind((address, 3478))
        while True:
            data, source = stream.recvfrom(2048)
            if len(data) < 20 or data[:2] != b"\x00\x01":
                continue
            cookie = data[4:8]
            port = source[1] ^ int.from_bytes(cookie[:2])
            host = bytes(a ^ b for a, b in zip(socket.inet_aton(source[0]), cookie, strict=True))
            mapped = struct.pack("!HHBBH", 0x0020, 8, 0, 1, port) + host
            stream.sendto(struct.pack("!HH", 0x0101, len(mapped)) + data[4:20] + mapped, source)


def serve(netns):
    log = (STATE / f"dns-{netns}.log").open("a")
    for address in {"ovnet": ["10.200.0.2"], "ovpeer": ["192.0.2.53", "192.0.2.129"]}[netns]:
        threading.Thread(target=serve_dns, args=(address, RECORDS[netns], log), daemon=True).start()
    if netns == "ovnet":
        threading.Thread(target=serve_stun, args=("198.51.100.2",), daemon=True).start()
    DualStack(("::", 8000), Page).serve_forever()


def main():
    arguments = sys.argv[1:]
    if arguments == ["up"]:
        arguments += ["--firewall", "iptables"]
    if arguments not in (["up", "--firewall", "iptables"], ["up", "--firewall", "nftables"], ["down"],
                         ["dns", "split"], ["dns", "override"], ["dns", "doh"], ["serve", "ovnet"], ["serve", "ovpeer"]):
        sys.exit(__doc__)
    lab_machine.require_vm(__file__)
    if os.geteuid():
        sys.exit("run as root")
    root_directory.claim(STATE, create=False)
    if arguments[0] == "up":
        up(arguments[2])
    elif arguments[0] == "down":
        down()
    elif arguments[0] == "dns":
        dns(arguments[1])
    else:
        serve(arguments[1])


if __name__ == "__main__":
    main()
