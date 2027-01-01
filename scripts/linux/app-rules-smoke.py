#!/usr/bin/env python3
"""Apps with an exit of their own, against the installed controller.

Run as root in a disposable VM with the installed controller, disconnected and
with lockdown off, and no other VPN:

    app-rules-smoke.py run [CASE ...] [--desktop-tests BINARY] [--service-tests BINARY] --output DIR
    app-rules-smoke.py list
    app-rules-smoke.py clean            # after a crash

DIR, a directory of root's, gets app-rules.json. The BINARYs are the unit test programs
of the desktop and of the controller, built in the VM: an ignored test of the first opens
an app through the user's systemd, two of the second try as a helper to call bpf(2) and
to write the memory of the process that started it.
`docs/development.md` has the commands.

Two exits in namespaces, a veth link ("uplink") and Pyxis's WireGuard server
behind it ("tunnel"), hold the same documentation addresses. A server answers with
its exit's name and the source address it saw; packet sockets show what left on
which link. Apps are services of two users' own systemd managers. The cases `engines`
and `sign_in` use the servers of remote-access-peer.sh in place of these exits.
"""
import argparse
import collections
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import resource
import select
import selectors
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import app_leftovers  # noqa: E402
import ipc_client  # noqa: E402
import lab_machine  # noqa: E402
import root_directory  # noqa: E402

UNIT = "pyxis.service"
PROFILE_ID = "7c1f3f52-0c7e-4a53-9f0b-0d6a51c2ce11"
UPLINK, UPLINK_PEER, WG_PEER = "aruplink", "aruplink1", "arwg"
# Another VPN of this computer, over the local network.
OTHER, OTHER_PEER, OTHER_PORT = "arother", "arotherpeer", 51821
OTHER_ADDRESS, OTHER_FAR = "10.215.0.1", "10.215.0.2"
HERE = Path(__file__).resolve().parent
PEER_SCRIPT = HERE / "remote-access-peer.sh"
SPACES = {"uplink": "aruplink", "tunnel": "artunnel"}
OWNER, STRANGER = USERS = ("appsmoke1", "appsmoke2")
WORK, PROGRAM = Path("/run/app-rules-smoke"), Path("/usr/local/lib/app-rules-smoke")
POLKIT = Path("/etc/polkit-1/rules.d/49-app-rules-smoke.rules")
RULE = """polkit.addRule(function (action, subject) {
  if (action.id == "app.pyxis.network-control" && subject.user.indexOf("appsmoke") == 0) {
    return polkit.Result.YES;
  }
});
"""
CGROUPS = Path("/sys/fs/cgroup")
DIRECT, TUNNEL_ONLY = "pyxis-direct.slice", "pyxis-tunnel.slice"
# crates/core/src/app_rules.rs
MARKS = {DIRECT: 0x6E000001, TUNNEL_ONLY: 0x6E000002}
# What a helper keeps (wireguard/process.rs): NET_ADMIN, and an engine NET_BIND_SERVICE and NET_RAW too.
TOOLS, TOOL_CAPABILITIES = {"nft", "ip", "wg"}, 1 << 12
ENGINE_CAPABILITIES = 1 << 10 | 1 << 12 | 1 << 13
# What the unit gives the controller (docs/linux-controller.md), by number.
CONTROLLER_CAPABILITIES = {"cap_kill": 5, "cap_setgid": 6, "cap_setuid": 7, "cap_setpcap": 8, "cap_net_bind_service": 10,
                           "cap_net_admin": 12, "cap_net_raw": 13, "cap_sys_ptrace": 19, "cap_bpf": 39}
SESSION_LINKS = ("pyxn", "pyxt", "pyxi", "pyxp")

# "The Internet": WIDE is what only a full tunnel carries, NARROW what a split one does too.
WIDE = {4: "198.51.100.7", 6: "2001:db8:100::7"}
NARROW = {4: "203.0.113.7", 6: "2001:db8:200::7"}
ROUTED = {4: ["198.51.100.0/24", "203.0.113.0/24"], 6: ["2001:db8:100::/48", "2001:db8:200::/48"]}
SPLIT = ["203.0.113.0/24", "2001:db8:200::/48"]
# A network this computer is attached to, which "Allow local network" leaves reachable.
LOCAL, LOCAL_SOURCE = {4: "10.213.7.2"}, "10.213.7.1"
# This host's address on each exit, and the far end's.
SOURCE = {"uplink": {4: "192.0.2.1", 6: "2001:db8:5::1"}, "tunnel": {4: "10.200.0.1", 6: "fdc0:200::1"}}
FAR = {"uplink": {4: "192.0.2.2", 6: "2001:db8:5::2"}, "tunnel": {4: "10.200.0.2", 6: "fdc0:200::2"}}
WG_PORT = 51820
NAME, PORTS = "app.pyxis.test", range(7000, 7400)


class Failure(RuntimeError):
    pass


def expect(condition, message):
    if not condition:
        raise Failure(message)


def run(*command, check=True, stdin=None, timeout=60):
    result = subprocess.run([str(part) for part in command], input=stdin, capture_output=True, text=True,
                            timeout=timeout)
    if check and result.returncode:
        raise Failure(f"{' '.join(map(str, command))}: {(result.stderr or result.stdout).strip()}")
    return result.stdout.strip()


def wait(done, seconds, what):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        found = done()
        if found:
            return found
        time.sleep(0.2)
    raise Failure(f"{what}: not within {seconds} s")


# The exits' servers.

def dns_answer(query, address):
    end = 12
    while query[end]:
        end += 1 + query[end]
    question = query[12:end + 5]
    is_a = question[-4:-2] == b"\0\x01"
    header = query[:2] + struct.pack(">HHHHH", 0x8580, 1, int(is_a), 0, 0)
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 4) + socket.inet_aton(address) if is_a else b""
    return header + question + record


def serve_exit(name, dns):
    resource.setrlimit(resource.RLIMIT_NOFILE, (8192, 8192))
    chooser = selectors.DefaultSelector()
    for port in ((53, *PORTS) if dns else PORTS):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            server = socket.socket(socket.AF_INET6, kind)
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            if kind == socket.SOCK_STREAM:
                # Small, so that a slow reader leaves the client with unsent data.
                server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            else:
                server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            server.bind(("::", port))
            if kind == socket.SOCK_STREAM:
                server.listen(16)
            chooser.register(server, selectors.EVENT_READ, (kind, port))

    def report(peer):
        return json.dumps({"exit": name, "source": peer[0].removeprefix("::ffff:")}).encode() + b"\n"

    def converse(stream, peer, port):
        total = 0
        with stream, contextlib.suppress(OSError):
            stream.sendall(report(peer))
            while chunk := stream.recv(65536):
                if not total and chunk.startswith(b"slow"):
                    time.sleep(1)
                if chunk == b"ping\n":
                    stream.sendall(report(peer))
                total += len(chunk)
            print(json.dumps({"port": port, "bytes": total}), flush=True)

    print(json.dumps({"ready": name}), flush=True)
    while True:
        for key, _ in chooser.select():
            kind, port = key.data
            if kind == socket.SOCK_STREAM:
                stream, peer = key.fileobj.accept()
                threading.Thread(target=converse, args=(stream, peer, port), daemon=True).start()
                continue
            with contextlib.suppress(OSError, IndexError):
                data, info, _, peer = key.fileobj.recvmsg(4096, 128)
                reply = dns_answer(data, NARROW[4]) if port == 53 else report(peer)
                key.fileobj.sendmsg([reply], info, 0, peer)


# One app: a JSON command per line of stdin.

class Application:
    def __init__(self):
        self.sockets = {}

    @staticmethod
    def create(kind, host, mark=None, link=None):
        made = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                             socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)
        made.settimeout(1.5)
        if mark is not None:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        if link is not None:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode())
        return made

    @staticmethod
    def exchange(made, kind, host, port):
        made.connect((host, port))
        if kind == "udp":
            made.send(b"who\n")
        return json.loads(made.recv(4096))

    def where(self):
        return {"pid": os.getpid(), "cgroup": Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")}

    def mark(self):
        with self.create("udp", "127.0.0.1") as made:
            return {"mark": made.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)}

    def probe(self, kind, host, port, mark=None, link=None):
        with self.create(kind, host, mark, link) as made:
            return self.exchange(made, kind, host, port)

    def open(self, host, port):
        self.sockets[port] = made = self.create("tcp", host)
        return self.exchange(made, "tcp", host, port)

    def ask(self, port):
        self.sockets[port].sendall(b"ping\n")
        return json.loads(self.sockets[port].recv(4096))

    def bulk(self, host, port):
        """Writes until the buffers are full and closes: the kernel sends the rest without a file."""
        made = self.create("tcp", host)
        made.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        self.exchange(made, "tcp", host, port)
        made.sendall(b"slow\n")
        made.setblocking(False)
        sent = 5
        with contextlib.suppress(BlockingIOError):
            while sent < 4 << 20:
                sent += made.send(b"y" * 65536)
        made.close()
        return {"written": sent}

    def resolve(self, name):
        return {"address": socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]}

    def join(self, cgroup):
        (CGROUPS / cgroup / "cgroup.procs").write_text(str(os.getpid()))
        return {}


def serve_application():
    application = Application()
    for line in sys.stdin:
        command = json.loads(line)
        try:
            answer = getattr(application, command.pop("do"))(**command)
        except (OSError, ValueError) as error:
            answer = {"error": "timeout" if isinstance(error, TimeoutError) else str(error)}
        print(json.dumps(answer), flush=True)


# The users and their apps.

def uid(user):
    return pwd.getpwnam(user).pw_uid


def user_command(user, command, extra=()):
    entry = pwd.getpwnam(user)
    runtime = f"/run/user/{entry.pw_uid}"
    return ["setpriv", f"--reuid={entry.pw_uid}", f"--regid={entry.pw_gid}", "--init-groups", *extra,
            "env", "-i", "--chdir=/", f"HOME={entry.pw_dir}", f"USER={user}", f"LOGNAME={user}",
            "PATH=/usr/bin:/bin", f"XDG_RUNTIME_DIR={runtime}", f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus",
            "LC_ALL=C.UTF-8", *map(str, command)]


def as_user(user, *command, **options):
    return run(*user_command(user, command), **options)


def slice_path(user, name):
    return f"user.slice/user-{uid(user)}.slice/user@{uid(user)}.service/pyxis.slice/{name}"


def start_slices(user=OWNER):
    as_user(user, "systemctl", "--user", "start", DIRECT, TUNNEL_ONLY)
    wait(lambda: all((CGROUPS / slice_path(user, name)).exists() for name in MARKS), 5, "The slices")


def stop_slices(user=OWNER):
    as_user(user, "systemctl", "--user", "stop", "pyxis.slice")
    wait(lambda: not (CGROUPS / slice_path(user, DIRECT)).exists(), 5, "The end of the slices")


def start_manager(user):
    run("systemctl", "start", f"user@{uid(user)}.service")
    wait(lambda: Path(f"/run/user/{uid(user)}/bus").exists(), 15, f"The user manager of {user}")


LIVE = []


class App:
    """`serve_application`: a unit of `user`'s own manager, or `command`."""

    def __init__(self, user=OWNER, slice=None, options=(), command=None):
        if command is None:
            command = user_command(user, ["systemd-run", "--user", "--quiet", "--collect", *(options or ["--pipe", "--wait"]),
                                          *([f"--slice={slice}"] if slice else [])])
        self.process = subprocess.Popen([*command, sys.executable, "-I", str(PROGRAM / "app-rules-smoke.py"), "application"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        LIVE.append(self)
        where = self("where")
        self.pid, self.cgroup = where["pid"], where["cgroup"]

    def __call__(self, do, **fields):
        try:
            self.process.stdin.write(json.dumps({"do": do, **fields}) + "\n")
            self.process.stdin.flush()
        except OSError:
            raise Failure(f"An app ended: {self.process.stderr.read().strip()}") from None
        expect(select.select([self.process.stdout], [], [], 20)[0], f"An app did not answer {do}")
        line = self.process.stdout.readline()
        expect(line, "An app ended")
        return json.loads(line)

    def close(self):
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(5)
        if self in LIVE:
            LIVE.remove(self)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# The controller.

def ipc(command, user=OWNER):
    reply = ipc_client.request_connect(uid(user), command)
    return reply.get("response", reply)


def accepted(command, user=OWNER):
    reply = ipc(command, user)
    expect("Ok" in reply, f"{command['type']} was refused: {reply}")
    return reply["Ok"]


def status():
    return accepted({"type": "status"})


def connection():
    return status()["connection"]


def request(mode, full=True, profile="dual", lan=True, others=()):
    return {"type": "connect", "profileId": PROFILE_ID, "profileRevision": 1,
            "source": (WORK / f"{profile}.conf").read_text(), "allowLan": lan,
            "destinations": None if full else SPLIT if profile == "dual" else SPLIT[:1],
            "otherVpns": list(others), "domains": None, "dns": None, "appRules": mode}


def connect(mode, **options):
    establish(request(mode, **options), mode)


def establish(command, mode):
    disconnect()
    accepted(command)
    connected(mode)


def connected(mode):
    now = wait(lambda: (now := connection())["phase"] in ("connected", "failed") and now or now["failure"] and now,
               60, "Connect")
    expect(now["phase"] == "connected", f"Connect gave {now['phase']}, failure {now['failure']}")
    expect(status()["appRules"] == (mode and {"mode": mode, "attached": True}), f"Status says {status()['appRules']}")
    WIRES.links["tunnel"] = next(link["ifname"] for link in json.loads(run("ip", "-j", "link", "show"))
                                 if link["ifname"].startswith(SESSION_LINKS))
    time.sleep(0.3)  # The packet socket follows the new link.


def disconnect():
    now = connection()
    if now["phase"] != "disconnected":
        accepted({"type": "disconnect", "sessionId": now["session"]["id"]})
        wait(lambda: connection()["phase"] == "disconnected", 60, "Disconnect")
    WIRES.links.pop("tunnel", None)


def leftovers():
    """What a session with app rules made, and Disconnect must have removed."""
    found = [f"table {line}" for line in run("nft", "list", "tables").splitlines()
             if " pyxis_" in line and not line.endswith(" pyxis_lockdown")]
    found += [f"link {link['ifname']}" for link in json.loads(run("ip", "-j", "link", "show"))
              if link["ifname"].startswith("pyx")]
    return found + app_leftovers.found()


# Evidence.

class Wires:
    """Every probe packet that left this host, by link."""

    def __init__(self):
        self.seen = collections.deque(maxlen=20000)
        # "other" is a link no probe should use, but where a case says so.
        self.links = {"uplink": UPLINK}
        for exit in ("uplink", "tunnel", "other"):
            threading.Thread(target=self.watch, args=(exit,), daemon=True).start()

    def watch(self, exit):
        while True:
            link = self.links.get(exit)
            if link is None:
                time.sleep(0.05)
                continue
            with contextlib.suppress(OSError), socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as tap:
                tap.bind((link, 3))
                tap.settimeout(0.5)
                while self.links.get(exit) == link:
                    with contextlib.suppress(TimeoutError):
                        data, address = tap.recvfrom(200)
                        packet = parse(data) if address[2] == socket.PACKET_OUTGOING else None
                        if packet:
                            self.seen.append((exit, *packet))
            time.sleep(0.05)

    def left(self, host, port):
        """{exit: source addresses} of the packets of one probe."""
        time.sleep(0.15)
        found = {}
        for exit, source, destination, number in list(self.seen):
            if (destination, number) == (host, port):
                found.setdefault(exit, set()).add(source)
        return {exit: sorted(sources) for exit, sources in found.items()}


def parse(data):
    """(source, destination, destination port) of a TCP or UDP packet."""
    if len(data) >= 24 and data[0] >> 4 == 4 and data[9] in (6, 17):
        start, family, source, destination = (data[0] & 15) * 4, socket.AF_INET, data[12:16], data[16:20]
    elif len(data) >= 44 and data[0] >> 4 == 6 and data[6] in (6, 17):
        start, family, source, destination = 40, socket.AF_INET6, data[8:24], data[24:40]
    else:
        return None
    return (socket.inet_ntop(family, source), socket.inet_ntop(family, destination),
            struct.unpack(">H", data[start + 2:start + 4])[0])


WIRES, EXITS, NUMBERS, ROWS = None, {}, iter(PORTS), []


def port():
    """One no other probe uses."""
    number = next(NUMBERS, None)
    expect(number, "Out of probe ports")
    return number


def row(question, passed, evidence):
    verdict = passed if isinstance(passed, str) else "PASS" if passed else "FAIL"
    ROWS.append({"row": question, "verdict": verdict, "evidence": " ".join(str(evidence).split())})
    print(f"{verdict:<5} {question:<44} {ROWS[-1]['evidence']}", flush=True)


def probe(app, host, kind="tcp", **fields):
    """(answer, what left where) of one fresh socket."""
    number = port()
    answer = app("probe", kind=kind, host=host, port=number, **fields)
    return answer, WIRES.left(host, number)


def took(result, exit, source):
    """Answered through `exit`, from its address, and nothing left elsewhere."""
    answer, left = result
    return answer.get("exit") == exit and left == {exit: [source]}


def show(result):
    answer, left = result
    said = answer.get("error") or f"{answer['exit']} saw {answer['source']}"
    return f"{said}; left {left or 'nowhere'}"


def uses(question, app, exit, hosts=WIDE, kinds=("tcp", "udp")):
    for family, host in hosts.items():
        for kind in kinds:
            result = probe(app, host, kind)
            row(f"{question} {kind}{family}", took(result, exit, SOURCE[exit][family]), show(result))


def blocked(question, app, hosts=WIDE, kinds=("tcp", "udp")):
    """No answer, and nothing left by the uplink."""
    for family, host in hosts.items():
        for kind in kinds:
            result = probe(app, host, kind)
            row(f"{question} {kind}{family}", "exit" not in result[0] and "uplink" not in result[1], show(result))


def held(question, app, hosts=WIDE, kinds=("tcp", "udp")):
    """Nothing left by the uplink; the tunnel may still carry it."""
    for family, host in hosts.items():
        for kind in kinds:
            result = probe(app, host, kind)
            row(f"{question} {kind}{family}", "uplink" not in result[1], show(result))


# The cases.

def case_full():
    """direct apps while everything else uses the tunnel"""
    connect("direct")
    with App() as plain, App(slice=DIRECT) as direct, App(slice=TUNNEL_ONLY) as other_mode:
        uses("full.others-use-the-tunnel", plain, "tunnel")
        uses("full.direct-app", direct, "uplink")
        uses("full.direct-app.tunnelled-network", direct, "uplink", NARROW)
        uses("full.tunnel-slice-is-not-in-use", other_mode, "tunnel", kinds=("tcp",))
        for kind in ("tcp", "udp"):
            answer = direct("probe", kind=kind, host=WIDE[4], port=53)
            left = WIRES.left(WIDE[4], 53)
            row(f"full.direct-app.own-dns-refused {kind}", "error" in answer and not left, f"{answer}; left {left or 'nowhere'}")
        found = direct("resolve", name=NAME)
        row("full.dns-follows-the-map", found.get("address") == NARROW[4], f"{NAME}: {found}")

        number = port()
        written = direct("bulk", host=WIDE[4], port=number).get("written")
        arrived = wait_for(lambda: EXITS["uplink"].ended.get(number), 10)
        row("full.data-after-close", written and written == arrived, f"{written} bytes written, {arrived} arrived")

        # A socket keeps the exit it was made with.
        number = port()
        plain("open", host=WIDE[4], port=number)
        moved = plain("join", cgroup=direct.cgroup)
        kept, fresh = plain("ask", port=number), probe(plain, WIDE[4])
        row("full.open-connection-stays", kept.get("exit") == "tunnel" and "uplink" not in WIRES.left(WIDE[4], number),
            f"moved into the slice {moved}: {kept}")
        row("full.moved-app-is-direct", took(fresh, "uplink", SOURCE["uplink"][4]), show(fresh))
    disconnect()
    found = leftovers()
    row("full.disconnect-removes-everything", not found, found or "no table, link, rule, route or program")


def wait_for(done, seconds):
    with contextlib.suppress(Failure):
        return wait(done, seconds, "")


def case_split():
    """tunnel-only apps while everything else goes direct"""
    connect("tunnelOnly", full=False)
    with App() as plain, App(slice=TUNNEL_ONLY) as tunnelled:
        uses("split.others-go-direct", plain, "uplink")
        uses("split.others.tunnelled-network", plain, "tunnel", NARROW)
        uses("split.tunnel-only-app", tunnelled, "tunnel")
        uses("split.tunnel-only-app.tunnelled-network", tunnelled, "tunnel", NARROW)
        result = probe(tunnelled, LOCAL[4])
        row("split.local-network-allowed", took(result, "uplink", LOCAL_SOURCE), show(result))
        # The tunnel stops answering while the uplink works: nothing falls back to it.
        server = ["ip", "-n", SPACES["tunnel"]]
        run(*server, "link", "set", WG_PEER, "down")
        try:
            blocked("split.dead-tunnel", tunnelled)
        finally:
            run(*server, "link", "set", WG_PEER, "up")
            # Lost with the link, unlike the IPv4 address.
            run(*server, "address", "replace", f"{FAR['tunnel'][6]}/64", "dev", WG_PEER, "nodad")
    connect("tunnelOnly", full=False, lan=False)
    with App(slice=TUNNEL_ONLY) as tunnelled:
        result = probe(tunnelled, LOCAL[4])
        row("split.local-network-not-allowed", "uplink" not in result[1], show(result))
    disconnect()
    found = leftovers()
    row("split.disconnect-removes-everything", not found, found or "no table, link, rule, route or program")
    with App(slice=TUNNEL_ONLY) as former:
        uses("split.after-disconnect-goes-direct", former, "uplink", kinds=("tcp",))


def case_split_direct():
    """direct apps while the tunnel takes some networks"""
    connect("direct", full=False)
    with App() as plain, App(slice=DIRECT) as direct:
        uses("split-direct.others.tunnelled-network", plain, "tunnel", NARROW)
        uses("split-direct.others-go-direct", plain, "uplink")
        uses("split-direct.direct-app.tunnelled-network", direct, "uplink", NARROW)
        uses("split-direct.direct-app", direct, "uplink")
    disconnect()


def case_ipv4_tunnel():
    """a tunnel without IPv6"""
    six = {6: WIDE[6]}
    connect("direct", profile="ipv4")
    with App() as plain, App(slice=DIRECT) as direct:
        uses("ipv4.direct-app", direct, "uplink", six)
        blocked("ipv4.others", plain, six)
    connect("tunnelOnly", full=False, profile="ipv4")
    with App(slice=TUNNEL_ONLY) as tunnelled:
        blocked("ipv4.tunnel-only-app", tunnelled, six)
        uses("ipv4.tunnel-only-app.v4", tunnelled, "tunnel", {4: WIDE[4]})
    disconnect()


def case_users():
    """what other users and forged marks get"""
    stop_slices(STRANGER)
    refused = ipc(request("direct"), STRANGER)
    row("users.no-slice-no-connect", refused == {"Err": "appSliceMissing"}, refused)
    start_slices(STRANGER)
    connect("direct")
    refused = ipc({"type": "ensureAppRules"}, STRANGER)
    row("users.ensure-is-the-owners", refused == {"Err": "appRulesOtherUser"}, refused)
    with App(STRANGER, DIRECT) as stranger:
        uses("users.same-slice-of-another-user", stranger, "tunnel", kinds=("tcp",))
        with App(slice=DIRECT) as direct:
            answer = stranger("join", cgroup=direct.cgroup)
        row("users.another-user-cannot-join", "error" in answer, answer)
    capable = ("--inh-caps=+net_raw", "--ambient-caps=+net_raw")
    with App(command=user_command(STRANGER, [], capable)) as forger:
        for name, mark in MARKS.items():
            for kind in ("tcp", "udp"):
                result = probe(forger, WIDE[4], kind, mark=mark)
                row(f"users.forged-{name.split('-')[1].split('.')[0]}-mark {kind}4", "uplink" not in result[1], show(result))
    with App(command=user_command(OWNER, [], capable)) as own:
        result = probe(own, WIDE[4], mark=MARKS[DIRECT])
        row("users.own-forged-mark", "INFO", f"accepted: the user may join the slice anyway; {show(result)}")
    disconnect()


def case_recreated():
    """a slice made anew, and a new login"""
    for mode, name, options in (("direct", DIRECT, {}), ("tunnelOnly", TUNNEL_ONLY, {"full": False})):
        connect(mode, **options)
        exit = "uplink" if mode == "direct" else "tunnel"
        for how in ("slice", "login"):
            what = f"recreated.{mode}.{how}"
            stop_slices()
            if how == "login":
                run("systemctl", "stop", f"user@{uid(OWNER)}.service")
                start_manager(OWNER)
            gone = status()["appRules"]
            row(f"{what}.gone-is-reported", gone == {"mode": mode, "attached": False}, gone)
            start_slices()
            accepted({"type": "ensureAppRules"})
            row(f"{what}.ensure-attaches", status()["appRules"]["attached"], status()["appRules"])
            with App(slice=name) as app:
                uses(f"{what}.app-after-ensure", app, exit, kinds=("tcp",))
        # Without the desktop, the controller's own round finds it.
        stop_slices()
        start_slices()
        began = time.monotonic()
        found = wait_for(lambda: status()["appRules"]["attached"], 30)
        row(f"recreated.{mode}.found-by-itself", bool(found), f"after {time.monotonic() - began:.1f} s")
        row(f"recreated.{mode}.session-goes-on", connection()["phase"] == "connected", connection()["phase"])
    disconnect()


def case_crash():
    """the controller is killed during a session"""
    for mode, name, options in (("direct", DIRECT, {}), ("tunnelOnly", TUNNEL_ONLY, {"full": False})):
        connect(mode, **options)
        before = run("systemctl", "show", "--property=MainPID", "--value", UNIT)
        with App(slice=name) as app, App() as plain:
            run("systemctl", "kill", "--signal=KILL", UNIT)
            with App(slice=name) as fresh:
                mark = fresh("mark")["mark"]
                row(f"crash.{mode}.new-apps-stay-marked", mark == MARKS[name], f"{mark:#x}")
            # The tunnel is the kernel's and outlives the controller.
            watched = plain if mode == "direct" else app
            held(f"crash.{mode}.while-it-is-gone", watched, kinds=("tcp",))
            wait(lambda: run("systemctl", "show", "--property=MainPID", "--value", UNIT) not in ("0", before)
                 and "Ok" in ipc({"type": "status"}), 30, "The restarted controller")
            now = connection()
            row(f"crash.{mode}.session-needs-cleanup", now["phase"] == "failed" and now["cleanupRequired"],
                f"{now['phase']}, cleanup required: {now['cleanupRequired']}")
            held(f"crash.{mode}.after-restart", watched)
        disconnect()
        found = leftovers()
        row(f"crash.{mode}.disconnect-removes-everything", not found, found or "no table, link, rule, route or program")


def case_lockdown():
    """lockdown with and without a session"""
    accepted({"type": "setLockdown", "enabled": True, "allowLan": True})
    try:
        with App(slice=DIRECT) as direct, App(slice=TUNNEL_ONLY) as tunnelled:
            blocked("lockdown.no-session.direct-app", direct)
            blocked("lockdown.no-session.tunnel-only-app", tunnelled)
        connect("direct")
        with App(slice=DIRECT) as direct, App() as plain:
            uses("lockdown.session.direct-app", direct, "uplink")
            uses("lockdown.session.others", plain, "tunnel", kinds=("tcp",))
            disconnect()
            blocked("lockdown.after-disconnect.direct-app", direct)
    finally:
        accepted({"type": "setLockdown", "enabled": False, "allowLan": True})


# Tailscale's own policy rules (RECOGNISED_RULES in crates/core/src/other_vpn.rs).
TAILSCALE = [["priority", "5210", "fwmark", "0x80000/0xff0000", "lookup", "main"],
             ["priority", "5230", "fwmark", "0x80000/0xff0000", "lookup", "default"],
             ["priority", "5250", "fwmark", "0x80000/0xff0000", "unreachable"], ["priority", "5270", "lookup", "52"]]


def case_routing():
    """other software's rules, and reverse path filtering"""
    for family in ("-4", "-6"):
        for rule in TAILSCALE:
            run("ip", family, "rule", "add", *rule)
    try:
        connect("direct")
        with App(slice=DIRECT) as direct, App() as plain:
            uses("routing.beside-tailscale-rules.direct-app", direct, "uplink")
            uses("routing.beside-tailscale-rules.others", plain, "tunnel", kinds=("tcp",))
        disconnect()
    finally:
        remove_tailscale_rules()
    # A rule taken away is noticed, not worked around.
    connect("direct")
    run("ip", "-4", "rule", "del", "priority", "9990")
    now = wait_for(lambda: (now := connection())["phase"] != "connected" and now, 30)
    restored = [rule for rule in json.loads(run("ip", "-j", "-4", "rule", "show")) if rule["priority"] == 9990]
    row("routing.missing-rule-is-noticed", bool(now or restored),
        f"{now['phase']}, failure {now['failure']}" if now else f"rule put back: {bool(restored)}")
    disconnect()
    # The kernel takes the higher of an interface's value and that of "all".
    settings = {Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter"): value for name, value in (("all", "0"), (UPLINK, "1"))}
    before = {path: path.read_text() for path in settings}
    for path, value in settings.items():
        path.write_text(value)
    try:
        reply = ipc(request("direct"))
        now = wait_for(lambda: (now := connection())["failure"] and now, 30) if "Ok" in reply else None
        row("routing.strict-rp-filter-is-refused", "Err" in reply or bool(now), now["failure"] if now else reply)
    finally:
        for path, value in before.items():
            path.write_text(value)
        disconnect()


def case_unknown_vpn():
    """beside a VPN of this computer that Pyxis does not know"""
    keys = {name: run("wg", "genkey") for name in ("host", "peer")}
    public = {name: run("wg", "pubkey", stdin=key) for name, key in keys.items()}
    space = SPACES["uplink"]
    try:
        run("ip", "link", "add", OTHER, "type", "wireguard")
        run("wg", "set", OTHER, "private-key", "/dev/stdin", "peer", public["peer"], "allowed-ips", f"{OTHER_FAR}/32",
            "endpoint", f"{LOCAL[4]}:{OTHER_PORT}", stdin=keys["host"])
        run("ip", "address", "add", f"{OTHER_ADDRESS}/24", "dev", OTHER)
        run("ip", "link", "set", OTHER, "up")
        run("ip", "-n", space, "link", "add", OTHER_PEER, "type", "wireguard")
        run("ip", "netns", "exec", space, "wg", "set", OTHER_PEER, "listen-port", OTHER_PORT, "private-key", "/dev/stdin",
            "peer", public["host"], "allowed-ips", f"{OTHER_ADDRESS}/32", stdin=keys["peer"])
        run("ip", "-n", space, "address", "add", f"{OTHER_FAR}/24", "dev", OTHER_PEER)
        run("ip", "-n", space, "link", "set", OTHER_PEER, "up")
        WIRES.links["other"] = OTHER

        connect("direct", others=[OTHER])
        with App(slice=DIRECT) as direct, App() as plain:
            uses("unknown-vpn.reachable.direct-app", direct, "uplink", {4: WIDE[4]})
            uses("unknown-vpn.reachable.others", plain, "tunnel", {4: WIDE[4]})
            for who, app in (("others", plain), ("direct-app", direct)):
                result = probe(app, OTHER_FAR)
                row(f"unknown-vpn.reachable.{who}.its-network",
                    "exit" in result[0] and result[1] == {"other": [OTHER_ADDRESS]}, show(result))
        connect("direct")
        with App(slice=DIRECT) as direct:
            uses("unknown-vpn.blocked.direct-app", direct, "uplink", {4: WIDE[4]})
            result = probe(direct, OTHER_FAR)
            row("unknown-vpn.blocked.direct-app.its-network", "exit" not in result[0] and not result[1], show(result))
        connect("tunnelOnly", full=False, others=[OTHER])
        with App(slice=TUNNEL_ONLY) as tunnelled:
            uses("unknown-vpn.tunnel-only-app", tunnelled, "tunnel", {4: WIDE[4]})
            result = probe(tunnelled, OTHER_FAR)
            row("unknown-vpn.tunnel-only-app.its-network", set(result[1]) <= {"tunnel"}, show(result))
            # Bound to that VPN's interface no route decides: only the guard can stop it.
            result = probe(tunnelled, OTHER_FAR, link=OTHER)
            row("unknown-vpn.tunnel-only-app.its-interface", "exit" not in result[0] and not result[1], show(result))
        disconnect()
    finally:
        WIRES.links.pop("other", None)
        run("ip", "link", "del", OTHER, check=False)
        run("ip", "-n", space, "link", "del", OTHER_PEER, check=False)


# The servers of remote-access-peer.sh: "the Internet" behind them, and who it sees.
PEER_INTERNET, PEER_UPLINK, PEER_CARRIER = "203.0.113.10", "rd0", "ra0"
PEER_SEES = {"uplink": "172.31.3.1", "tunnel": "172.31.4.1"}
PEER_INSIDE = "10.200.0.0/24"
PEER_STATE = Path("/var/tmp/ra-peer")


def peer(action):
    # Its servers keep the output open, so a pipe would never end.
    with (WORK / "peer.log").open("a") as log:
        done = subprocess.run(["bash", PEER_SCRIPT, action], stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=180)
    expect(done.returncode == 0, f"{PEER_SCRIPT.name} {action}: {(WORK / 'peer.log').read_text()[-400:]}")


# The profiles of remote-access-smoke.py, and what the controller calls their protocols.
ENGINES = {"ikev2-eap": "IKEv2", "l2tp": "L2TP", "pptp": "PPTP", "openvpn": "OpenVPN"}


def engine_requests():
    """{engine: request(mode, full)}"""
    spec = importlib.util.spec_from_file_location("remote_access_smoke", HERE / "remote-access-smoke.py")
    remote = importlib.util.module_from_spec(spec)
    # It looks itself up there while it loads.
    sys.modules[spec.name] = remote
    spec.loader.exec_module(remote)

    def command(kind, source, user, password, extra):
        return lambda mode, full: {
            "type": kind, "profileId": PROFILE_ID, "profileRevision": 1,
            "configuration": {"source": source, "allowLan": True, "username": user, "password": password,
                              "destinations": ["0.0.0.0/0"] if full else [PEER_INSIDE], "appRules": mode, **extra}}

    found = {name: command("connectRemoteAccess", *remote.PROFILES[name](), {"allowLegacyCrypto": True})
             for name in ENGINES if name != "openvpn"}
    client = remote.PEER / "openvpn-client.ovpn"
    if client.exists():
        found["openvpn"] = command("connectOpenVpn", client.read_text(), remote.USER, remote.PASSWORD, {"remote": 0})
    return found


def engine_uses(question, app, exit):
    for kind in ("tcp", "udp"):
        result = answer, left = probe(app, PEER_INTERNET, kind)
        passed = answer.get("source") == PEER_SEES[exit] and set(left) == {exit}
        if exit == "uplink":
            passed = passed and left == {exit: [PEER_SEES[exit]]}
        row(f"{question} {kind}4", passed, show(result))


def credentials(pid):
    """Its capability sets, seccomp filters and the like, from the kernel."""
    lines = Path(f"/proc/{pid}/status").read_text().splitlines()
    return {name: value.strip() for name, value in (line.split(":", 1) for line in lines)}


def confined(held):
    """Whether a helper is bounded by exactly what its role keeps. It may give up more itself, as
    charon does. That leaves charon's inheritable set filled, which passes nothing on by itself; every
    other helper's is empty."""
    sets = {kind: int(held[kind], 16) for kind in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")}
    kept = TOOL_CAPABILITIES if held["Name"] in TOOLS else ENGINE_CAPABILITIES
    return (sets["CapBnd"] == kept and not sets["CapAmb"] and not sets["CapEff"] & ~sets["CapPrm"]
            and not sets["CapPrm"] & ~kept and not sets["CapInh"] & ~(kept if held["Name"] == "charon-systemd" else 0)
            and held["NoNewPrivs"] == "1" and held["Seccomp"] == "2")


def helpers_are_confined(question):
    """Every process of the unit but the controller has one filter more than it, and none of the
    capabilities that are the controller's alone."""
    main, group = (run("systemctl", "show", f"--property={name}", "--value", UNIT) for name in ("MainPID", "ControlGroup"))
    helpers = [pid for pid in Path(f"{CGROUPS}{group}/cgroup.procs").read_text().split() if pid != main]
    found = {f"{(held := credentials(pid))['Name']} {pid}": held for pid in helpers}
    own = int(credentials(main)["Seccomp_filters"])
    filters = {name: int(held["Seccomp_filters"]) for name, held in found.items()}
    row(f"{question}.filtered", bool(found) and all(count == own + 1 for count in filters.values()), f"controller {own}; {filters}")
    for name, held in found.items():
        row(f"{question}.{name.split()[0]}.capabilities", confined(held),
            {kind: hex(int(held[kind], 16)) for kind in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")})


@contextlib.contextmanager
def peer_servers():
    """The servers of remote-access-peer.sh in place of this script's exits."""
    route = ["203.0.113.0/24", "via", FAR["uplink"][4], "dev", UPLINK]
    expect(not PEER_STATE.exists(), f"{PEER_SCRIPT.name} is up already; run its down first")
    (WORK / "peer").touch()
    run("ip", "route", "del", *route)
    try:
        peer("up")
        # That network has a DNS server of its own, on the same port.
        Exit("internet", "rainet", "--no-dns")
        WIRES.links |= {"uplink": PEER_UPLINK, "other": PEER_CARRIER}
        yield
    finally:
        with contextlib.suppress(Failure):
            disconnect()
        WIRES.links["uplink"] = UPLINK
        WIRES.links.pop("other", None)
        if server := EXITS.pop("internet", None):
            server.process.kill()
        peer("down")
        (WORK / "peer").unlink()
        run("ip", "route", "add", *route)


def case_engines():
    """OpenVPN, IKEv2, L2TP and PPTP, against remote-access-peer.sh"""
    with peer_servers():
        engines = engine_requests()
        if "openvpn" not in engines:
            row("engines.openvpn", "SKIP", "needs the package openvpn")
        for name, command in engines.items():
            if lacks := ipc_client.missing(status(), ENGINES[name]):
                row(f"engines.{name}", "SKIP", lacks)
                continue
            establish(command("direct", True), "direct")
            if name != "openvpn":
                helpers_are_confined(f"engines.{name}.helpers")
            capable = ("--inh-caps=+net_raw", "--ambient-caps=+net_raw")
            with App() as plain, App(slice=DIRECT) as direct, App(command=user_command(STRANGER, [], capable)) as forger:
                engine_uses(f"engines.{name}.full.others", plain, "tunnel")
                engine_uses(f"engines.{name}.full.direct-app", direct, "uplink")
                for kind in ("tcp", "udp"):
                    result = probe(forger, PEER_INTERNET, kind, mark=MARKS[DIRECT])
                    row(f"engines.{name}.full.forged-direct-mark {kind}4", set(result[1]) <= {"tunnel"}, show(result))
            establish(command("tunnelOnly", False), "tunnelOnly")
            with App() as plain, App(slice=TUNNEL_ONLY) as tunnelled:
                engine_uses(f"engines.{name}.split.others", plain, "uplink")
                engine_uses(f"engines.{name}.split.tunnel-only-app", tunnelled, "tunnel")
            disconnect()
            found = leftovers()
            row(f"engines.{name}.disconnect-removes-everything", not found, found or "no table, link, rule, route or program")


SIGN_IN_PAGE = "signin.pyxis.test"


def sign_in_server():
    """A second OpenVPN server beside the peer's, which holds its clients for a web sign-in."""
    from openvpn_sign_in_cases import Management

    path = PEER_STATE / "sign-in.sock"
    own = ("auth-user-pass-verify", "script-security", "tmp-dir", "server-ipv6", "client-config-dir", "push ")
    lines = [line for line in (PEER_STATE / "openvpn.conf").read_text().splitlines() if not line.startswith(own)]
    config = "\n".join([*lines, f"management {path} unix", "management-client-auth", 'push "dhcp-option DNS 10.200.0.2"', ""])
    for old, new in (("dev ovpn0", "dev ovpn1"), ("port 1194", "port 1195"), ("server 10.205.0.0", "server 10.205.1.0"),
                     ("openvpn.log", "sign-in.log")):
        expect(old in config, f"{PEER_SCRIPT.name} no longer writes {old!r}")
        config = config.replace(old, new)
    (PEER_STATE / "sign-in.conf").write_text(config)
    inside = ["ip", "netns", "exec", "rasrv"]
    run(*inside, "openvpn", "--config", PEER_STATE / "sign-in.conf", "--daemon")
    wait(lambda: path.exists() and "Initialization Sequence Completed" in (PEER_STATE / "sign-in.log").read_text(), 30,
         "The sign-in server")
    run(*inside, "ip", "route", "replace", "10.205.1.0/24", "dev", "ovpn1", "src", "10.200.0.2")
    return Management(path)


def case_sign_in():
    """an open web sign-in window lets no app out that is set apart"""
    with peer_servers():
        engines = engine_requests()
        if "openvpn" not in engines:
            row("sign-in", "SKIP", "needs the package openvpn")
            return
        with sign_in_server() as server:
            for mode, name in (("direct", DIRECT), ("tunnelOnly", TUNNEL_ONLY)):
                command = engines["openvpn"](mode, mode == "direct")
                configuration = command["configuration"]
                configuration["source"] = configuration["source"].replace(" 1194\n", " 1195\n")
                configuration["webSignIn"] = {"sites": [SIGN_IN_PAGE]}
                disconnect()
                session = accepted(command)["connection"]["session"]["id"]
                client = server.client()
                server.hold(client, f"WEB_AUTH::https://{SIGN_IN_PAGE}/start", 120)
                wait(lambda: connection().get("webSignIn"), 30, "The sign-in")
                with App(slice=name) as app:
                    for state in ("waiting", "open"):
                        if state == "open":
                            opening = {"type": "openSignIn", "sessionId": session, "host": SIGN_IN_PAGE, "approve": False}
                            # Also authorized by polkit, but it is not this user's session.
                            reply = ipc(opening, STRANGER)
                            row(f"sign-in.{mode}.another-user-cannot-open-it",
                                "Ok" not in reply and not connection()["webSignIn"]["open"], reply)
                            reply = ipc(opening)
                            expect("Ok" in reply and connection()["webSignIn"]["open"], f"The window did not open: {reply}")
                        for kind in ("tcp", "udp"):
                            result = probe(app, PEER_INTERNET, kind)
                            row(f"sign-in.{mode}.{state} {kind}4", "exit" not in result[0] and not result[1], show(result))
                    server.approve(client)
                    connected(mode)
                    engine_uses(f"sign-in.{mode}.connected", app, "uplink" if mode == "direct" else "tunnel")
        disconnect()
        found = leftovers()
        row("sign-in.disconnect-removes-everything", not found, found or "no table, link, rule, route or program")


def case_helpers():
    """bpf(2) and the controller's memory are the controller's alone"""
    connect("direct")
    for question, test in (("cannot-load-a-program", "app_rules::tests::a_helper_cannot_load_the_program"),
                           ("cannot-write-the-controllers-memory", "process::tests::a_helper_cannot_write_its_parents_memory")):
        if SERVICE_TESTS:
            said = run(SERVICE_TESTS, "--ignored", "--exact", "--nocapture", f"wireguard::{test}", check=False)
            row(f"helpers.{question}", "test result: ok. 1 passed" in said, said.splitlines()[-1:] or "no output")
        else:
            row(f"helpers.{question}", "SKIP", "needs --service-tests")
    # The controller still can: a slice made anew needs the program attached again.
    stop_slices()
    start_slices()
    accepted({"type": "ensureAppRules"})
    row("helpers.controller-still-attaches", status()["appRules"]["attached"], status()["appRules"])
    with App(slice=DIRECT) as direct:
        uses("helpers.direct-app-after-that", direct, "uplink", kinds=("tcp",))
    disconnect()


def case_launchers():
    """Flatpak's and Snap's scopes, and the desktop's own way to open an app"""
    connect("direct")
    settings = Path(pwd.getpwnam(OWNER).pw_dir) / ".config/systemd/user"
    # Neither launcher names a slice for the scope it makes (measured in experiments/app-rules).
    for kind, prefix in (("flatpak", "app-flatpak-org.example.Smoke-"), ("snap", "snap.smoke.smoke-")):
        def scope():
            return App(options=["--scope", f"--unit={prefix}{port()}.scope"])
        with scope() as app:
            uses(f"launchers.{kind}.without-drop-in", app, "tunnel", kinds=("tcp",))
        drop_in = settings / f"{prefix}.scope.d"
        as_user(OWNER, "mkdir", "-p", drop_in)
        as_user(OWNER, "tee", drop_in / "pyxis.conf", stdin=f"[Scope]\nSlice={DIRECT}\n")
        as_user(OWNER, "systemctl", "--user", "daemon-reload")
        with scope() as app:
            row(f"launchers.{kind}.drop-in-names-the-slice", DIRECT in app.cgroup, app.cgroup)
            uses(f"launchers.{kind}.with-drop-in", app, "uplink", kinds=("tcp",))
        as_user(OWNER, "rm", "-r", drop_in)
        as_user(OWNER, "systemctl", "--user", "daemon-reload")
    if DESKTOP_TESTS:
        shutil.copyfile(DESKTOP_TESTS, PROGRAM / "desktop-tests")
        (PROGRAM / "desktop-tests").chmod(0o755)
        said = as_user(OWNER, PROGRAM / "desktop-tests", "--ignored", "--exact", "--nocapture",
                       "apps::linux::tests::opens_an_app_in_its_slice", check=False, timeout=60)
        row("launchers.desktop-opens-an-app", "1 passed" in said, said.splitlines()[-1:] or "no output")
    else:
        row("launchers.desktop-opens-an-app", "SKIP", "needs --desktop-tests")
    disconnect()


def case_sandbox():
    """the unit still runs in its sandbox"""
    shown = run("systemctl", "show", UNIT, "--property=CapabilityBoundingSet,NoNewPrivileges,ProtectSystem,"
                "ProtectControlGroups,RestrictNamespaces,LockPersonality,SystemCallFilter")
    settings = dict(line.split("=", 1) for line in shown.splitlines())
    held = set(settings["CapabilityBoundingSet"].split())
    row("sandbox.capabilities", held == set(CONTROLLER_CAPABILITIES), " ".join(sorted(held)))
    # systemd can take one that the unit lists, so ask the kernel what the controller has.
    controller = credentials(run("systemctl", "show", "--property=MainPID", "--value", UNIT))
    wanted = sum(1 << number for number in CONTROLLER_CAPABILITIES.values())
    for kind in ("CapEff", "CapPrm", "CapBnd"):
        row(f"sandbox.controller-{kind}", int(controller[kind], 16) == wanted, f"{controller[kind]}, wanted {wanted:016x}")
    row("sandbox.settings", all(settings[name] == wanted for name, wanted in (
        ("NoNewPrivileges", "yes"), ("ProtectSystem", "strict"), ("ProtectControlGroups", "yes"),
        ("RestrictNamespaces", "yes"), ("LockPersonality", "yes"))), {k: v for k, v in settings.items() if len(v) < 40})
    row("sandbox.bpf-loads-in-it", "appRules" in status()["supportedFeatures"], "the controller reports appRules")
    # Compare with the released package's, as `systemd-analyze security` says it there.
    row("sandbox.exposure", "INFO", run("systemd-analyze", "security", "--no-pager", UNIT, check=False).splitlines()[-1:])


CASES = {name.removeprefix("case_"): value for name, value in list(globals().items()) if name.startswith("case_")}
DESKTOP_TESTS = SERVICE_TESTS = None


# Setting up and cleaning.

class Exit:
    """An exit's servers, and how much each ended connection carried."""

    def __init__(self, name, space, *options):
        self.ended = {}
        self.process = subprocess.Popen(["ip", "netns", "exec", space, sys.executable, "-I",
                                         str(PROGRAM / "app-rules-smoke.py"), "exit", name, *options], stdout=subprocess.PIPE, text=True)
        EXITS[name] = self
        expect(select.select([self.process.stdout], [], [], 20)[0] and "ready" in self.process.stdout.readline(),
               f"The servers behind the {name} did not start")
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            report = json.loads(line)
            self.ended[report["port"]] = report["bytes"]


def preflight():
    expect(os.geteuid() == 0, "Run as root in a disposable VM.")
    missing = [name for name in ("nft", "ip", "wg", "systemd-run", "loginctl", "setpriv", "useradd") if not shutil.which(name)]
    expect(not missing, f"Missing: {', '.join(missing)}")
    now = ipc_client.request(0, {"type": "status"}).get("response", {}).get("Ok")
    expect(now, f"{UNIT} does not answer.")
    expect("appRules" in now["supportedFeatures"], f"The controller cannot set apps apart: journalctl -u {UNIT}")
    expect(now["connection"]["phase"] == "disconnected", "Disconnect first.")
    expect(not (now["lockdown"] or {}).get("enabled"), "Turn lockdown off first.")
    for user in USERS:
        expect(subprocess.run(["id", user], capture_output=True).returncode, f"The user {user} exists; `clean` is due.")
    for family in ("-4", "-6"):
        rules = [rule["priority"] for rule in json.loads(run("ip", "-j", family, "rule", "show"))]
        expect(set(rules) <= {0, 32766, 32767}, f"Another program's policy rules are here: {rules}")


def set_up():
    global WIRES
    WORK.mkdir(mode=0o700)
    PROGRAM.mkdir(parents=True, exist_ok=True)
    for name in ("app-rules-smoke.py", "app_leftovers.py", "ipc_client.py", "lab_machine.py", "root_directory.py"):
        shutil.copyfile(HERE / name, PROGRAM / name)
        (PROGRAM / name).chmod(0o644)
    PROGRAM.chmod(0o755)

    uplink, tunnel = SPACES["uplink"], SPACES["tunnel"]
    for space in SPACES.values():
        run("ip", "netns", "add", space)
        run("ip", "-n", space, "link", "set", "lo", "up")
        for address in (*WIDE.values(), *NARROW.values()):
            run("ip", "-n", space, "address", "add", address, "dev", "lo", *(["nodad"] if ":" in address else []))
    run("ip", "link", "add", UPLINK, "type", "veth", "peer", "name", UPLINK_PEER, "netns", uplink)
    # The server's encrypted socket stays in the namespace its device was made in.
    run("ip", "-n", uplink, "link", "add", WG_PEER, "type", "wireguard")
    run("ip", "-n", uplink, "link", "set", WG_PEER, "netns", tunnel)
    keys = {name: run("wg", "genkey") for name in ("host", "peer")}
    public = {name: run("wg", "pubkey", stdin=key) for name, key in keys.items()}
    run("ip", "netns", "exec", tunnel, "wg", "set", WG_PEER, "listen-port", WG_PORT, "private-key", "/dev/stdin", "peer",
        public["host"], "allowed-ips", f"{SOURCE['tunnel'][4]}/32,{SOURCE['tunnel'][6]}/128", stdin=keys["peer"])
    for family, length in ((4, 24), (6, 64)):
        options = ["nodad"] if family == 6 else []
        run("ip", "address", "add", f"{SOURCE['uplink'][family]}/{length}", "dev", UPLINK, *options)
        for exit, link in (("uplink", UPLINK_PEER), ("tunnel", WG_PEER)):
            run("ip", "-n", SPACES[exit], "address", "add", f"{FAR[exit][family]}/{length}", "dev", link, *options)
    run("ip", "address", "add", f"{LOCAL_SOURCE}/24", "dev", UPLINK)
    run("ip", "-n", uplink, "address", "add", f"{LOCAL[4]}/24", "dev", UPLINK_PEER)
    run("ip", "link", "set", UPLINK, "up")
    run("ip", "-n", uplink, "link", "set", UPLINK_PEER, "up")
    run("ip", "-n", tunnel, "link", "set", WG_PEER, "up")
    # Split mode sends the local network's address through the tunnel only if the product is wrong.
    run("ip", "-n", tunnel, "address", "add", f"{LOCAL[4]}/32", "dev", "lo")
    for family, networks in ROUTED.items():
        for network in networks:
            run("ip", f"-{family}", "route", "add", network, "via", FAR["uplink"][family], "dev", UPLINK)
    four, six = f"{SOURCE['tunnel'][4]}/32", f"{SOURCE['tunnel'][6]}/128"
    for name, addresses, allowed in (("dual", f"{four}, {six}", "0.0.0.0/0, ::/0"), ("ipv4", four, "0.0.0.0/0")):
        path = WORK / f"{name}.conf"
        path.touch(mode=0o600)
        path.write_text(f"[Interface]\nPrivateKey = {keys['host']}\nAddress = {addresses}\n"
                        f"DNS = {FAR['tunnel'][4]}\n[Peer]\nPublicKey = {public['peer']}\n"
                        f"Endpoint = {FAR['uplink'][4]}:{WG_PORT}\nAllowedIPs = {allowed}\n")
    POLKIT.write_text(RULE)
    for user in USERS:
        run("useradd", "--create-home", "--shell", "/bin/bash", user)
        run("loginctl", "enable-linger", user)
        start_manager(user)
        start_slices(user)
    for name, space in SPACES.items():
        Exit(name, space)
    WIRES = Wires()
    wait(lambda: "Ok" in ipc({"type": "ensureAppRules"}), 10, "polkit's rule for the users of this test")


def remove_tailscale_rules():
    for family in ("-4", "-6"):
        for rule in TAILSCALE:
            run("ip", family, "rule", "del", *rule, check=False)


def clean():
    """Every step runs whatever became of the ones before it."""
    for app in list(LIVE):
        app.close()
    now = ipc_client.request(0, {"type": "status"}).get("response", {}).get("Ok")
    if now and now["connection"]["session"]:
        ipc_client.request(0, {"type": "disconnect", "sessionId": now["connection"]["session"]["id"]})
        time.sleep(3)
    if now and (now["lockdown"] or {}).get("enabled"):
        ipc_client.request(0, {"type": "setLockdown", "enabled": False, "allowLan": True})
    for server in EXITS.values():
        server.process.kill()
    remove_tailscale_rules()
    if (WORK / "peer").exists():
        peer("down")
    run("ip", "link", "del", OTHER, check=False)
    POLKIT.unlink(missing_ok=True)
    for user in USERS:
        if subprocess.run(["id", user], capture_output=True).returncode == 0:
            identity = uid(user)
            run("loginctl", "disable-linger", user, check=False)
            run("systemctl", "stop", f"user@{identity}.service", check=False)
            run("pkill", "-KILL", "-u", identity, check=False)
            time.sleep(0.5)
            run("userdel", "--remove", user, check=False)
    run("ip", "link", "del", UPLINK, check=False)
    for space in SPACES.values():
        run("ip", "netns", "del", space, check=False)
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(PROGRAM, ignore_errors=True)


def main():
    global DESKTOP_TESTS, SERVICE_TESTS
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    running = commands.add_parser("run")
    running.add_argument("cases", nargs="*", metavar="CASE")
    running.add_argument("--output", type=Path, required=True)
    running.add_argument("--desktop-tests", type=Path)
    running.add_argument("--service-tests", type=Path)
    commands.add_parser("list")
    commands.add_parser("clean")
    # The harness's own processes.
    commands.add_parser("application")
    serving = commands.add_parser("exit")
    serving.add_argument("name")
    serving.add_argument("--no-dns", action="store_true")
    options = parser.parse_args()
    if options.command == "application":
        return serve_application()
    if options.command == "exit":
        return serve_exit(options.name, not options.no_dns)
    if options.command == "list":
        print("\n".join(f"{name:<12} {case.__doc__}" for name, case in CASES.items()))
        return 0
    lab_machine.require_vm(__file__)
    if options.command == "clean":
        expect(os.geteuid() == 0, "Run as root in a disposable VM.")
        clean()
        return 0

    if unknown := set(options.cases) - set(CASES):
        parser.error(f"unknown case: {', '.join(sorted(unknown))}")
    DESKTOP_TESTS, SERVICE_TESTS = options.desktop_tests, options.service_tests
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    preflight()
    output = root_directory.claim(options.output)
    broken = []
    try:
        set_up()
        for name in options.cases or CASES:
            print(f"# {name}: {CASES[name].__doc__}", flush=True)
            try:
                CASES[name]()
            except (Failure, OSError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
                broken.append(name)
                row(name, "ERROR", f"{type(error).__name__}: {error}")
            for app in list(LIVE):
                app.close()
            with contextlib.suppress(Failure):
                start_manager(OWNER)
                start_slices()
                disconnect()
    finally:
        clean()
    (output / "app-rules.json").write_text(json.dumps(ROWS, indent=1) + "\n")
    counts = collections.Counter(result["verdict"] for result in ROWS)
    print("# " + ", ".join(f"{count} {verdict}" for verdict, count in sorted(counts.items())))
    return 1 if counts["FAIL"] or broken else 0


if __name__ == "__main__":
    sys.exit(main())
