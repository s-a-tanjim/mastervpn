#!/usr/bin/env python3
"""Spike for per-app routing on Linux; not product code. See README.md.

Run as root in a disposable VM only, with no MasterVPN session and no other VPN:

    spike.py run [SECTION ...]   # all sections, or the named ones
    spike.py list                # the sections
    spike.py clean               # after a crash; harmless at any time

One line per question: PASS, FAIL or INFO, with its evidence. FAIL is an answer.
The exit status is 0 when every question was answered and 2 when the harness broke.

The VM's own traffic is never touched: every drop, route and policy lookup of the
stand-in guard is limited to four documentation networks, which here are "the
Internet". Both exits, a plain link and a WireGuard tunnel, hold the same server
addresses in namespaces of their own, and each answers with its name and the
source address it saw. What left on which link is read from packet sockets.
"""
import argparse
import collections
import contextlib
import ctypes
import errno
import json
import os
from pathlib import Path
import platform
import pwd
import re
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

# The host's links to the two exits, and the exits' namespaces.
UPLINK, UPLINK_PEER, WG, WG_PEER = "arsup0", "arsup1", "arswg0", "arswg1"
SPACES = {"uplink": "arsuplink", "tunnel": "arstunnel"}
WG_PORT = 51999
USERS = ("apprules1", "apprules2")
WORK = Path("/run/app-rules-spike")
SAVED = WORK / "sysctl.json"
PROGRAM = Path("/usr/local/lib/app-rules-spike/spike.py")
CGROUPS = Path("/sys/fs/cgroup")
TABLE, LOCKDOWN, PROBE = "mvpn_appspike", "mvpn_lockdown_spike", "mvpn_appspike_probe"

# "The Internet": WIDE is what only a full tunnel carries, NARROW what a split one does too.
WIDE = {4: "198.51.100.0/24", 6: "2001:db8:100::/48"}
NARROW = {4: "203.0.113.0/24", 6: "2001:db8:200::/48"}
WIDE_HOST = {4: "198.51.100.7", 6: "2001:db8:100::7"}
NARROW_HOST = {4: "203.0.113.7", 6: "2001:db8:200::7"}
# This host's address on each exit, and the far end's.
SOURCE = {"uplink": {4: "10.213.1.1", 6: "fd37:213:1::1"}, "tunnel": {4: "10.213.9.2", 6: "fd37:213:9::2"}}
FAR = {"uplink": {4: "10.213.1.2", 6: "fd37:213:1::2"}, "tunnel": {4: "10.213.9.1", 6: "fd37:213:9::1"}}

# As crates/core/src/other_vpn.rs: a session's table and mark are 0x6d and 24 bits.
SESSION = 0x6D5A17E1
PROTOCOL = 253
# Proposed: a high byte of their own.
DIRECT, TUNNELLED = 0x6E000001, 0x6E000002


def policy_rule(priority, *words):
    return [*words, "priority", str(priority), "protocol", str(PROTOCOL)]


SESSION_RULE = policy_rule(10000, "not", "fwmark", f"{SESSION:#x}/0xffffffff", "lookup", str(SESSION))
APP_RULES = [policy_rule(9990, "fwmark", f"{DIRECT:#x}/0xffffffff", "lookup", "main"),
             policy_rule(9991, "fwmark", f"{DIRECT:#x}/0xffffffff", "unreachable"),
             policy_rule(9992, "fwmark", f"{TUNNELLED:#x}/0xffffffff", "lookup", str(TUNNELLED))]
# Tailscale's own (RECOGNISED_RULES in other_vpn.rs), but for our protocol number.
TAILSCALE = [policy_rule(5210, "fwmark", "0x80000/0xff0000", "lookup", "main"),
             policy_rule(5230, "fwmark", "0x80000/0xff0000", "lookup", "default"),
             policy_rule(5250, "fwmark", "0x80000/0xff0000", "unreachable"), policy_rule(5270, "lookup", "52")]

PORTS = range(7000, 7400)
KINDS = ("tcp", "udp", "udp-unconnected", "ping", "raw")
DOMAIN = "app-rules.test"


class HarnessError(RuntimeError):
    pass


def run(*command, check=True, stdin=None, timeout=60):
    result = subprocess.run([str(part) for part in command], input=stdin, capture_output=True, text=True,
                            timeout=timeout)
    if check and result.returncode:
        raise HarnessError(f"{' '.join(map(str, command))}: {(result.stderr or result.stdout).strip()}")
    return result


def out(*command, **options):
    return run(*command, **options).stdout.strip()


def wait(done, seconds, what):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        found = done()
        if found:
            return found
        time.sleep(0.1)
    raise HarnessError(f"{what}: not within {seconds} s")


# ---------------------------------------------------------------- pure helpers

def level_of(path):
    """The nft `level` of a cgroup path relative to /sys/fs/cgroup."""
    return len([part for part in path.split("/") if part])


def slice_path(name):
    """Where systemd puts a slice: every dash in its name is a parent slice."""
    stem = name.removesuffix(".slice")
    parts = stem.split("-")
    return "/".join("-".join(parts[:end]) + ".slice" for end in range(1, len(parts) + 1))


def manager_path(uid):
    return f"user.slice/user-{uid}.slice/user@{uid}.service"


def user_slice(uid, name):
    return f"{manager_path(uid)}/{slice_path(name)}"


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def parse_packet(data):
    """(protocol, source, destination, port, length, tcp flags) of an IP packet.
    The port is the destination's; for ICMP, `length` is what tells probes apart."""
    if len(data) < 20:
        return None
    if data[0] >> 4 == 4:
        header, protocol = (data[0] & 15) * 4, data[9]
        source, destination = socket.inet_ntop(socket.AF_INET, data[12:16]), socket.inet_ntop(socket.AF_INET, data[16:20])
        length = struct.unpack(">H", data[2:4])[0] - header
    elif data[0] >> 4 == 6 and len(data) >= 40:
        header, protocol = 40, data[6]
        source, destination = socket.inet_ntop(socket.AF_INET6, data[8:24]), socket.inet_ntop(socket.AF_INET6, data[24:40])
        length = struct.unpack(">H", data[4:6])[0]
    else:
        return None
    body = data[header:]
    port = struct.unpack(">H", body[2:4])[0] if protocol in (6, 17) and len(body) >= 4 else 0
    flags = body[13] if protocol == 6 and len(body) > 13 else 0
    return protocol, source, destination, port, length, flags


def mark_program(mark):
    """cgroup/sock_create: ctx->mark = mark; return 1."""
    def instruction(code, registers=0, offset=0, value=0):
        return struct.pack("<BBhi", code, registers, offset, value)
    return b"".join((instruction(0xB4, 2, 0, mark),      # w2 = mark
                     instruction(0x63, 0x21, 16),        # *(u32 *)(r1 + offsetof(bpf_sock, mark)) = w2
                     instruction(0xB7, 0, 0, 1),         # r0 = 1
                     instruction(0x95)))                 # exit


def dns_answer(query, address):
    """An A answer with `address`; no data for other types."""
    end = 12
    while query[end]:
        end += 1 + query[end]
    question = query[12:end + 5]
    is_a = question[-4:-2] == b"\0\x01"
    header = query[:2] + struct.pack(">HHHHH", 0x8580, 1, int(is_a), 0, 0)
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 1, 4) + socket.inet_aton(address) if is_a else b""
    return header + question + record


# ---------------------------------------------------------------- the exits' servers

def serve_exit(name):
    """Answers on every probe port with this exit's name and the source it saw."""
    resource.setrlimit(resource.RLIMIT_NOFILE, (8192, 8192))
    chooser = selectors.DefaultSelector()
    for port in PORTS:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            server = socket.socket(socket.AF_INET6, kind)
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            if kind == socket.SOCK_STREAM:
                # Small, so that a "slow" reader leaves the client with unsent data.
                server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
            else:
                server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
            server.bind(("::", port))
            if kind == socket.SOCK_STREAM:
                server.listen(16)
            chooser.register(server, selectors.EVENT_READ, kind)
    names = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    names.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    names.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    names.bind(("::", 53))
    chooser.register(names, selectors.EVENT_READ, "dns")
    answer = NARROW_HOST[4] if name == "tunnel" else WIDE_HOST[4]

    def report(peer):
        return json.dumps({"exit": name, "source": peer[0].removeprefix("::ffff:")}).encode() + b"\n"

    def converse(stream, peer):
        total = 0
        with stream, contextlib.suppress(OSError):
            port = stream.getsockname()[1]
            stream.sendall(report(peer))
            while chunk := stream.recv(65536):
                if not total and chunk.startswith(b"slow"):
                    time.sleep(1)
                if chunk == b"ping\n":
                    stream.sendall(b"pong\n")
                if chunk == b"late\n":
                    time.sleep(0.5)
                    stream.sendall(b"late\n")
                total += len(chunk)
            print(json.dumps({"port": port, "bytes": total}), flush=True)

    print(json.dumps({"ready": name}), flush=True)
    while True:
        for key, _ in chooser.select():
            if key.data == socket.SOCK_STREAM:
                stream, peer = key.fileobj.accept()
                threading.Thread(target=converse, args=(stream, peer), daemon=True).start()
                continue
            with contextlib.suppress(OSError, IndexError):
                data, info, _, peer = key.fileobj.recvmsg(4096, 128)
                reply = dns_answer(data, answer) if key.data == "dns" else report(peer)
                key.fileobj.sendmsg([reply], info, 0, peer)


# ---------------------------------------------------------------- one application

class Application:
    """What a tested app does, one JSON command per line of stdin."""

    def __init__(self):
        self.sockets = {}

    @staticmethod
    def family(host):
        return socket.AF_INET6 if ":" in host else socket.AF_INET

    def create(self, kind, family, mark=None):
        family = socket.AF_INET6 if family == 6 else socket.AF_INET
        icmp = socket.IPPROTO_ICMP if family == socket.AF_INET else socket.IPPROTO_ICMPV6
        if kind == "tcp":
            made = socket.socket(family, socket.SOCK_STREAM)
        elif kind.startswith("udp"):
            made = socket.socket(family, socket.SOCK_DGRAM)
        else:
            made = socket.socket(family, socket.SOCK_RAW if kind == "raw" else socket.SOCK_DGRAM, icmp)
        made.settimeout(1.5)
        if mark is not None:
            made.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        return made

    @staticmethod
    def exchange(made, kind, host, port):
        """First contact on a fresh socket. `port` is the payload size for ICMP."""
        if kind in ("ping", "raw"):
            request = bytes([8 if ":" not in host else 128, 0, 0, 0]) + struct.pack(">HH", 4242, 1) + b"x" * port
            if kind == "raw" and ":" not in host:
                request = request[:2] + struct.pack(">H", checksum(request)) + request[4:]
            made.sendto(request, (host, 0))
            deadline = time.monotonic() + 1.5
            while time.monotonic() < deadline:
                data = made.recv(65536)
                if data.endswith(b"x" * port) and data[-port - 8] in (0, 129):
                    return {"replied": True}
            raise TimeoutError
        if kind == "udp-unconnected":
            made.sendto(b"who\n", (host, port))
            return json.loads(made.recvfrom(4096)[0])
        made.connect((host, port))
        local = made.getsockname()[0]
        if kind == "udp":
            made.send(b"who\n")
        return {**json.loads(made.recv(4096)), "local": local}

    def where(self):
        return {"pid": os.getpid(), "cgroup": Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")}

    def probe(self, kind, family, host, port, mark=None):
        with self.create(kind, family, mark) as made:
            return self.exchange(made, kind, host, port)

    def make(self, name, kind, family):
        self.sockets[name] = made = self.create(kind, family)
        return {"mark": made.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)}

    def use(self, name, kind, host, port):
        return self.exchange(self.sockets[name], kind, host, port)

    def ask(self, name):
        self.sockets[name].sendall(b"ping\n")
        return {"answer": self.sockets[name].recv(4096).decode().strip()}

    def child_use(self, name, kind, host, port):
        made = self.sockets[name]
        made.set_inheritable(True)
        result = subprocess.run([sys.executable, "-I", __file__, "child", str(made.fileno()), kind, host, str(port)],
                                pass_fds=[made.fileno()], capture_output=True, text=True, timeout=10)
        return json.loads(result.stdout)

    def give(self, name, path):
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(5)
            stream.connect(path)
            socket.send_fds(stream, [b"x"], [self.sockets[name].fileno()])
        return {}

    def take_start(self, path):
        self.listener = socket.socket(socket.AF_UNIX)
        self.listener.settimeout(5)
        self.listener.bind(path)
        self.listener.listen(1)
        os.chmod(path, 0o666)
        return {}

    def take(self, name):
        stream, _ = self.listener.accept()
        with stream:
            _, descriptors, _, _ = socket.recv_fds(stream, 1, 1)
        self.sockets[name] = socket.socket(fileno=descriptors[0])
        self.sockets[name].settimeout(1.5)
        return {}

    def listen(self, port):
        server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        server.bind(("::", port))
        server.listen(4)

        def answer():
            while True:
                stream, _ = server.accept()
                with stream, contextlib.suppress(OSError):
                    stream.sendall(b"hello\n")
        threading.Thread(target=answer, daemon=True).start()
        return {}

    def bulk(self, host, port):
        """Writes until the buffers are full and closes: the kernel sends the rest without a file."""
        made = self.create("tcp", 6 if ":" in host else 4)
        made.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        made.connect((host, port))
        made.recv(4096)
        made.sendall(b"slow\n")
        made.setblocking(False)
        sent = 5
        with contextlib.suppress(BlockingIOError):
            while sent < 4 << 20:
                sent += made.send(b"y" * 65536)
        made.close()
        return {"written": sent}

    def late(self, host, port):
        """Closes before the server's last data arrives, so the kernel answers it with a RST."""
        made = self.create("tcp", 6 if ":" in host else 4)
        made.connect((host, port))
        made.recv(4096)
        made.sendall(b"late\n")
        time.sleep(0.1)
        made.close()
        return {}

    def burst(self, name, count):
        for _ in range(count):
            self.sockets[name].send(b"x\n")
        return {}

    def resolve(self, name):
        found = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)
        return {"address": found[0][4][0]}

    def write(self, path, text):
        with open(path, "w") as target:
            target.write(text)
        return {}

    def mkdir(self, path):
        os.mkdir(path)
        return {}


def failure(error):
    if isinstance(error, TimeoutError):
        return {"error": "timeout"}
    return {"error": errno.errorcode.get(error.errno, str(error)) if isinstance(error, OSError) else str(error)}


def serve_application():
    application = Application()
    for line in sys.stdin:
        command = json.loads(line)
        try:
            answer = getattr(application, command.pop("do"))(**command)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            answer = failure(error)
        print(json.dumps(answer), flush=True)


def child(descriptor, kind, host, port):
    with socket.socket(fileno=int(descriptor)) as made:
        made.settimeout(1.5)
        try:
            answer = Application.exchange(made, kind, host, int(port))
        except (OSError, ValueError) as error:
            answer = failure(error)
    print(json.dumps(answer))


def dial(source, host, port):
    """From an exit's namespace to a listener of this host."""
    with socket.socket(Application.family(host), socket.SOCK_STREAM) as stream:
        stream.settimeout(2)
        stream.bind((source, 0))
        try:
            stream.connect((host, int(port)))
            print(stream.recv(100).decode().strip())
        except OSError as error:
            print(failure(error)["error"])


# ---------------------------------------------------------------- bpf(2)

BPF_CALL = {"x86_64": 321, "aarch64": 280}.get(platform.machine())
BPF_PROG_LOAD, BPF_PROG_ATTACH, BPF_PROG_DETACH = 5, 8, 9
CGROUP_SOCK, SOCK_CREATE = 9, 2


def bpf(command, attributes):
    libc = ctypes.CDLL(None, use_errno=True)
    buffer = ctypes.create_string_buffer(attributes, len(attributes))
    result = libc.syscall(BPF_CALL, command, buffer, len(attributes))
    if result < 0:
        raise OSError(ctypes.get_errno(), f"bpf({command}): {os.strerror(ctypes.get_errno())}")
    return result


def load_mark_program(mark):
    code = ctypes.create_string_buffer(mark_program(mark), 32)
    license_text = ctypes.create_string_buffer(b"GPL")
    return bpf(BPF_PROG_LOAD, struct.pack("<IIQQIIQII16sII", CGROUP_SOCK, 4, ctypes.addressof(code),
                                          ctypes.addressof(license_text), 0, 0, 0, 0, 0, b"app_rules", 0, SOCK_CREATE))


def with_directory(path, action):
    descriptor = os.open(CGROUPS / path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return action(descriptor)
    finally:
        os.close(descriptor)


# ---------------------------------------------------------------- users and their processes

def user_command(user, command, extra=()):
    entry = pwd.getpwnam(user)
    runtime = f"/run/user/{entry.pw_uid}"
    return ["setpriv", f"--reuid={entry.pw_uid}", f"--regid={entry.pw_gid}", "--init-groups", *extra,
            "env", "-i", "--chdir=/", f"HOME={entry.pw_dir}", f"USER={user}", f"LOGNAME={user}",
            "PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/snap/bin", f"XDG_RUNTIME_DIR={runtime}",
            f"DBUS_SESSION_BUS_ADDRESS=unix:path={runtime}/bus", "LC_ALL=C.UTF-8", *command]


def as_user(user, *command, **options):
    return run(*user_command(user, command), **options)


def systemd_run(*options):
    return ["systemd-run", "--user", "--quiet", "--collect", "--pipe", "--wait", *options]


class App:
    """`serve_application` somewhere: by default a service of `user`'s own manager."""

    def __init__(self, user=USERS[0], slice=None, unit=None, wrapper=(), command=None, preexec=None):
        program = [*wrapper, sys.executable, "-I", str(PROGRAM), "application"]
        if command is None:
            options = ([f"--slice={slice}"] if slice else []) + ([f"--unit={unit}"] if unit else [])
            command = user_command(user, systemd_run(*options, *program))
        else:
            command = [*command, *program]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, preexec_fn=preexec)
        LIVE.append(self)
        where = self("where", patience=20)
        self.pid, self.cgroup = where["pid"], where["cgroup"]

    def __call__(self, do, patience=15, **fields):
        try:
            self.process.stdin.write(json.dumps({"do": do, **fields}) + "\n")
            self.process.stdin.flush()
        except OSError:
            raise HarnessError(f"An app ended: {self.process.stderr.read().strip()}") from None
        if not select.select([self.process.stdout], [], [], patience)[0]:
            raise HarnessError(f"An app did not answer {do}")
        line = self.process.stdout.readline()
        if not line:
            raise HarnessError(f"An app ended: {self.process.stderr.read().strip()}")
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


LIVE = []


def root_app(cgroup):
    """An app of root's inside `cgroup`: only root may open raw sockets."""
    def join():
        (CGROUPS / cgroup / "cgroup.procs").write_text(str(os.getpid()))
    return App(command=[], preexec=join)


def uid(user=USERS[0]):
    return pwd.getpwnam(user).pw_uid


DIRECT_SLICE, TUNNEL_SLICE = "mastervpn-direct.slice", "mastervpn-tunnel.slice"


def direct_path(user=USERS[0]):
    return user_slice(uid(user), DIRECT_SLICE)


def tunnel_path(user=USERS[0]):
    return user_slice(uid(user), TUNNEL_SLICE)


def cgroup_id(path):
    try:
        return (CGROUPS / path).stat().st_ino
    except FileNotFoundError:
        return None


def start_slices(user=USERS[0]):
    as_user(user, "systemctl", "--user", "start", DIRECT_SLICE, TUNNEL_SLICE)
    wait(lambda: cgroup_id(direct_path(user)) and cgroup_id(tunnel_path(user)), 5, "The slices")


def start_manager(user):
    run("systemctl", "start", f"user@{uid(user)}.service")
    wait(lambda: Path(f"/run/user/{uid(user)}/bus").exists(), 15, f"The user manager of {user}")


# ---------------------------------------------------------------- the stand-in session

class Stand:
    """The product's guard and routing, reduced to the test networks.

    Rule order and priorities: crates/service/src/wireguard/firewall.rs (`objects`,
    `local_dns`, `mark_helpers`), firewall/standing.rs and routing.rs (`apply`).
    Differences: the drops match the test networks instead of a whole family, so
    that the VM stays reachable, and comments and counters of traffic are left out.
    """

    def __init__(self):
        self.programs = []

    def attach(self, path, mark):
        # Without flags a cgroup holds one program: it outlives this process, a second attach
        # replaces it, and it can be detached without its descriptor.
        program = load_mark_program(mark)
        try:
            with_directory(path, lambda directory: bpf(
                BPF_PROG_ATTACH, struct.pack("<IIIII", directory, program, SOCK_CREATE, 0, 0)))
        finally:
            os.close(program)
        self.programs.append(path)

    def detach(self):
        for path in self.programs:
            # The cgroup may be gone, and the program with it.
            with contextlib.suppress(OSError):
                with_directory(path, lambda directory: bpf(
                    BPF_PROG_DETACH, struct.pack("<IIIII", directory, 0, SOCK_CREATE, 0, 0)))
        self.programs = []

    @staticmethod
    def text(mode, how, up, nat, auth, tailscale, apps, user_id, blocked6):
        """The session's table. `how`: "nft" marks packets, "bpf" sockets, None has no app rules.
        `auth` is how the guard knows a direct app's packet: by cgroup, or by the socket's user."""
        protected = {family: [NARROW[family]] + ([WIDE[family]] if mode == "full" else []) for family in (4, 6)}
        lines = [f"table inet {TABLE} {{"]
        for family, kind in ((4, "ipv4_addr"), (6, "ipv6_addr")):
            for name, values in ((f"protected{family}", protected[family]), (f"test{family}", [WIDE[family], NARROW[family]])):
                lines.append(f"  set {name} {{ type {kind}; flags interval; elements = {{ {', '.join(values)} }}; }}")
        dns = [f"{ip} daddr @test{family} {protocol} dport {{ 53, 853, 5353, 5355 }}"
               for family, ip in ((4, "ip"), (6, "ip6")) for protocol in ("udp", "tcp")]
        marks = [(path, mark) for path, mark in zip(apps, (DIRECT, TUNNELLED)) if path]

        if how == "nft" or how and auth == "cgroup":
            lines += ["  chain mark_apps {", "    type route hook output priority -150; policy accept;",
                      '    oifname "lo" accept']
            for path, mark in marks:
                match = f'socket cgroupv2 level {level_of(path)} "{path}"'
                lines.append(f"    {match} meta mark {'set ' if how == 'nft' else ''}{mark:#x} accept")
            if auth == "cgroup":
                # Any holder of CAP_NET_RAW can set a mark; only the slices' sockets may keep these.
                lines.append(f"    meta mark {{ {DIRECT:#x}, {TUNNELLED:#x} }} counter drop")
            lines.append("  }")
        elif auth == "user+flow":
            lines += ["  chain mark_apps {", "    type filter hook output priority -150; policy accept;",
                      f"    meta mark {DIRECT:#x} meta skuid {user_id} ct mark set {DIRECT:#x}", "  }"]
        if how == "nft" and nat:
            lines += ["  chain source {", "    type nat hook postrouting priority srcnat; policy accept;",
                      f'    meta mark {{ {DIRECT:#x}, {TUNNELLED:#x} }} oifname != "lo" masquerade', "  }"]

        lines += ["  chain egress {", "    type filter hook postrouting priority 300; policy accept;",
                  '    oifname "lo" accept',
                  f"    meta mark {SESSION:#x} ip daddr {FAR['uplink'][4]} udp dport {WG_PORT} accept"]
        lines += [f"    ip6 hoplimit 255 icmpv6 type {kind} accept" for kind in (133, 135, 136)]
        if up:
            if how:
                lines.append(f"    meta mark {DIRECT:#x} oif {WG} counter drop")
            lines.append(f"    oif {WG} accept")
        lines += [f"    {match} drop" for match in dns]
        if tailscale:
            lines += [f"    meta l4proto {protocol} meta mark & 0xff0000 == 0x80000 meta skuid 0 accept"
                      for protocol in ("udp", "tcp")]
        if how:
            allowed = {"cgroup": "", "user": f" meta skuid {user_id}", "user+flow": f" ct mark {DIRECT:#x}",
                       "none": None}[auth]
            if allowed is not None:
                lines.append(f"    meta mark {DIRECT:#x}{allowed} accept")
            lines.append(f"    ip daddr @test4 meta mark {TUNNELLED:#x} drop")
            lines.append(f"    ip6 daddr @test6 meta mark {TUNNELLED:#x} drop")
        lines += ["    ip daddr @protected4 counter drop", "    ip6 daddr @protected6 counter drop"]
        if blocked6:
            lines.append("    ip6 daddr @test6 counter drop")
        lines += ["  }", "  chain local_dns {", "    type filter hook output priority 300; policy accept;",
                  '    oifname "lo" accept']
        if up:
            lines.append(f"    oif {WG} accept")
        lines += [f"    {match} reject with icmpx port-unreachable" for match in dns]
        return "\n".join([*lines, "  }", "}"]) + "\n"

    def apply(self, mode="full", how=None, up=True, nat=True, auth="cgroup", tailscale=False, apps=None,
              blocked6=False, user=USERS[0]):
        """Replaces the whole session; its app paths must exist."""
        self.clear()
        apps = apps or ((direct_path(user), tunnel_path(user)) if how else (None, None))
        for family in (4, 6):
            networks = [NARROW[family]] + ([WIDE[family]] if mode == "full" else [])
            kind, link = (["unreachable"], []) if family == 6 and blocked6 else ([], ["dev", WG])
            for network in networks if up else ():
                run("ip", f"-{family}", "route", "add", *kind, network, *link, "table", SESSION, "proto", PROTOCOL,
                    "metric", 100)
            if how:
                if up:
                    run("ip", f"-{family}", "route", "add", "default", "dev", WG, "table", TUNNELLED, "metric", 100)
                run("ip", f"-{family}", "route", "add", "unreachable", "default", "table", TUNNELLED, "metric", 9999)
            rules = [*(APP_RULES if how else ()), *([SESSION_RULE] if up else ()), *(TAILSCALE if tailscale else ())]
            for rule in rules:
                run("ip", f"-{family}", "rule", "add", *rule)
        run("nft", "-f", "-", stdin=self.text(mode, how, up, nat, auth, tailscale, apps, uid(user), blocked6))
        if how == "bpf":
            for path, mark in zip(apps, (DIRECT, TUNNELLED)):
                self.attach(path, mark)

    def lockdown(self, session):
        """firewall/standing.rs, with its last drop limited to the test networks."""
        lines = [f"table inet {LOCKDOWN} {{", "  chain egress {",
                 "    type filter hook postrouting priority 310; policy accept;"]
        if session:
            lines.append("    accept")
        lines += ['    oifname "lo" accept', "    meta mark 0x6d000000 meta skuid 0 udp dport 53 accept",
                  f"    ip daddr {{ {WIDE[4]}, {NARROW[4]} }} counter drop",
                  f"    ip6 daddr {{ {WIDE[6]}, {NARROW[6]} }} counter drop", "  }", "}"]
        run("nft", "-f", "-", stdin="\n".join(lines) + "\n")

    def clear(self):
        self.detach()
        clear_session()


def clear_session():
    for name in (TABLE, LOCKDOWN, PROBE):
        run("nft", "delete", "table", "inet", name, check=False)
    for family in (4, 6):
        # Named in full, so that no rule of anyone else's can go.
        for rule in (SESSION_RULE, *APP_RULES, *TAILSCALE):
            run("ip", f"-{family}", "rule", "del", *rule, check=False)
        for table in (SESSION, TUNNELLED):
            run("ip", f"-{family}", "route", "flush", "table", table, check=False)


STAND = Stand()


# ---------------------------------------------------------------- evidence

class Wires:
    """Every probe packet that left this host, by link."""

    def __init__(self):
        self.seen = collections.deque(maxlen=20000)
        for name, link in (("uplink", UPLINK), ("tunnel", WG)):
            threading.Thread(target=self.watch, args=(name, link), daemon=True).start()

    def watch(self, name, link):
        while True:
            try:
                with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3)) as tap:
                    tap.bind((link, 3))
                    while True:
                        data, address = tap.recvfrom(200)
                        packet = parse_packet(data) if address[2] == socket.PACKET_OUTGOING else None
                        if packet and packet[2] in {*WIDE_HOST.values(), *NARROW_HOST.values()}:
                            self.seen.append((name, *packet))
            except OSError:
                time.sleep(0.1)

    def left(self, kind, number):
        """{link: sorted source addresses} of the packets of one probe."""
        time.sleep(0.15)
        found = {}
        for link, protocol, source, _, port, length, _ in list(self.seen):
            wanted = protocol in (1, 58) and length == number + 8 if kind in ("ping", "raw") else port == number
            if wanted:
                found.setdefault(link, set()).add(source)
        return {link: sorted(sources) for link, sources in found.items()}

    def resets(self, number):
        return sorted({(link, source) for link, protocol, source, _, port, _, flags in list(self.seen)
                       if protocol == 6 and port == number and flags & 4})


WIRES = None
NUMBERS = iter(PORTS)
ROWS = []


def number():
    """A port no other probe uses; also the size of an ICMP payload."""
    try:
        return next(NUMBERS)
    except StopIteration:
        raise HarnessError("Out of probe ports") from None


def row(question, verdict, evidence):
    if isinstance(verdict, bool):
        verdict = "PASS" if verdict else "FAIL"
    ROWS.append((question, verdict))
    print(f"{verdict:<5} {question:<34} {' '.join(str(evidence).split())}", flush=True)


def probe(app, kind="tcp", family=4, hosts=WIDE_HOST, **fields):
    """(answer, what left where) of one fresh socket."""
    port = number()
    # ICMP sizes stay below the MTU of the tunnel.
    port -= 6900 if kind in ("ping", "raw") else 0
    answer = app("probe", kind=kind, family=family, host=hosts[family], port=port, **fields)
    return answer, WIRES.left(kind, port)


def took(result, exit, family):
    """The probe was answered through `exit`, from its address, and nothing left elsewhere."""
    answer, left = result
    return "error" not in answer and answer.get("exit", exit) == exit and left == {exit: [SOURCE[exit][family]]}


def show(result):
    answer, left = result
    said = answer.get("error") or (f"{answer['exit']} saw {answer['source']}" if "exit" in answer else "answered")
    return f"{said}; left {left or 'nowhere'}"


def each_family(question, app, exit, kind="tcp", hosts=WIDE_HOST, **fields):
    for family in (4, 6):
        result = probe(app, kind, family, hosts, **fields)
        row(f"{question} v{family}", took(result, exit, family), show(result))


# ---------------------------------------------------------------- the questions

def section_floor():
    """i: versions, and how support can be detected."""
    distribution = re.search(r'PRETTY_NAME="(.*)"', Path("/etc/os-release").read_text())
    row("i.versions", "INFO", f"{distribution[1] if distribution else '?'}; kernel {platform.release()}; "
        f"{out('nft', '--version')}; {out('systemctl', '--version').splitlines()[0]}")

    def rules(chain, level=1):
        return (f"table inet {PROBE} {{\n chain c {{\n  type {chain}; policy accept;\n"
                f'  socket cgroupv2 level {level} "user.slice" meta mark set 0x1 accept\n }}\n}}\n')
    before = out("nft", "list", "ruleset")
    output = run("nft", "-c", "-f", "-", stdin=rules("route hook output priority -150"), check=False)
    row("i.check-accepts", output.returncode == 0, output.stderr or "nft --check takes the route-chain rule")
    later = run("nft", "-c", "-f", "-", stdin=rules("filter hook postrouting priority 300"), check=False)
    row("i.check-asks-the-kernel", later.returncode != 0,
        f"the same rule in postrouting: {later.stderr.splitlines()[0] if later.stderr else 'accepted'}")
    row("i.check-changes-nothing", before == out("nft", "list", "ruleset"), "the ruleset before and after")

    def document(*expressions):
        chain = {"family": "inet", "table": PROBE, "name": "c", "type": "route", "hook": "output", "prio": -150,
                 "policy": "accept"}
        return json.dumps({"nftables": [{"add": {"table": {"family": "inet", "name": PROBE}}}, {"add": {"chain": chain}},
                                        {"add": {"rule": {"family": "inet", "table": PROBE, "chain": "c",
                                                          "expr": expressions}}}]})

    def equal(left, right):
        return {"match": {"op": "==", "left": left, "right": right}}
    written = run("nft", "-j", "-c", "-f", "-", check=False,
                  stdin=document(equal({"socket": {"key": "cgroupv2", "level": 1}}, "user.slice")))
    row("i.json-writes-the-match", written.returncode == 0, written.stderr or "accepted")
    written = run("nft", "-j", "-c", "-f", "-", check=False, stdin=document(
        equal({"meta": {"key": "mark"}}, DIRECT), equal({"meta": {"key": "skuid"}}, 1000), equal({"ct": {"key": "mark"}}, 0),
        {"mangle": {"key": {"ct": {"key": "mark"}}, "value": DIRECT}}))
    row("i.json-writes-the-flow-mark", written.returncode == 0, written.stderr or "accepted")
    run("nft", "-f", "-", stdin=rules("route hook output priority -150"))
    listed = json.loads(out("nft", "-j", "list", "table", "inet", PROBE))
    run("nft", "delete", "table", "inet", PROBE)
    expressions = [item["rule"]["expr"] for item in listed["nftables"] if "rule" in item][0]
    row("i.json-lists-the-level", "level" in json.dumps(expressions), json.dumps(expressions[0]))
    try:
        os.close(load_mark_program(DIRECT))
        row("i.bpf-loads", True, "a cgroup/sock_create program that sets the mark loads")
    except OSError as error:
        row("i.bpf-loads", False, error)


def section_reroute():
    """a: does a matched app's traffic leave by the other exit, with a usable address?"""
    with App() as plain, App(slice=DIRECT_SLICE) as direct, root_app(slice_leaf()) as raw:
        STAND.apply()
        each_family("control.plain-app-uses-tunnel", plain, "tunnel")
        for name, options in (("nft-without-nat", {"how": "nft", "nat": False}), ("nft", {"how": "nft"}),
                              ("bpf", {"how": "bpf"})):
            STAND.apply(**options)
            for kind in KINDS if name != "nft-without-nat" else ("tcp", "udp"):
                each_family(f"a.{name}.{kind}", raw if kind == "raw" else direct, "uplink", kind)
            each_family(f"a.{name}.others-keep-tunnel", plain, "tunnel")


def slice_leaf():
    """A cgroup in the direct slice that outlives the apps in it."""
    path = f"{direct_path()}/harness"
    if not (CGROUPS / path).exists():
        as_user(USERS[0], "mkdir", str(CGROUPS / path))
    return path


def section_binding():
    """b: what a rule is bound to, and what happens when that is gone."""
    path, name = direct_path(), DIRECT_SLICE

    def stop():
        as_user(USERS[0], "systemctl", "--user", "stop", "mastervpn.slice")
        shutil.rmtree(CGROUPS / path, ignore_errors=True)
        wait(lambda: cgroup_id(path) is None, 5, "The end of the slice")

    STAND.clear()
    stop()
    text = STAND.text("full", "nft", True, True, "cgroup", False, (path, None), uid(), False)
    early = run("nft", "-c", "-f", "-", stdin=text, check=False)
    row("b.loads-before-slice-exists", early.returncode == 0, early.stderr or "accepted")

    with App(slice=name):
        first = cgroup_id(path)
    time.sleep(1)
    row("b.slice-outlives-its-last-app", cgroup_id(path) == first, f"id {first}, then {cgroup_id(path)}")
    start_slices()

    for how in ("nft", "bpf"):
        start_slices()
        STAND.apply(how=how)
        old = cgroup_id(path)
        with App(slice=name) as app:
            result = probe(app)
            row(f"b.{how}.fresh-rule-matches", took(result, "uplink", 4), show(result))
        listed_before = out("nft", "list", "chain", "inet", TABLE, "mark_apps")
        stop()
        start_slices()
        with App(slice=name) as app:
            result = probe(app)
            row(f"b.{how}.recreated-slice-not-direct", took(result, "tunnel", 4),
                f"id {old} became {cgroup_id(path)}; {show(result)}")
        listed = out("nft", "list", "chain", "inet", TABLE, "mark_apps")
        found = [line.strip() for line in listed.splitlines() if "socket" in line]
        row(f"b.{how}.stale-rule-is-visible", listed != listed_before, found[0] if found else "no rule")
        STAND.apply(how=how)
        with App(slice=name) as app:
            result = probe(app)
            row(f"b.{how}.reload-matches-again", took(result, "uplink", 4), show(result))

        old = cgroup_id(path)
        run("systemctl", "stop", f"user@{uid()}.service")
        start_manager(USERS[0])
        start_slices()
        with App(slice=name) as app:
            result = probe(app)
            row(f"b.{how}.new-login-not-direct", took(result, "tunnel", 4),
                f"id {old} became {cgroup_id(path)}; {show(result)}")

        # The other direction: a tunnel-only app whose slice is no longer the one matched.
        STAND.apply(mode="split", how=how)
        stop()
        start_slices()
        with App(slice=TUNNEL_SLICE) as app:
            result = probe(app)
            row(f"b.{how}.recreated-tunnel-only-slice", "uplink" not in result[1], show(result))

    STAND.apply(how="nft")
    with App() as outside, App(slice=name) as inside:
        inside("make", name="kept", kind="tcp", family=4)
        pass_socket(inside, outside, "kept")
        inside.close()
        stop()
        port = number()
        result = outside("use", name="kept", kind="tcp", host=WIDE_HOST[4], port=port), WIRES.left("tcp", port)
        row("b.socket-of-a-removed-slice", "INFO", f"its creator's slice is gone, the rule is not: {show(result)}")
    start_slices()

    base = CGROUPS / "app-rules-spike"
    ids = set()
    base.mkdir()
    try:
        for _ in range(3000):
            leaf = base / "leaf"
            leaf.mkdir()
            ids.add(leaf.stat().st_ino)
            leaf.rmdir()
    finally:
        base.rmdir()
    row("b.ids-are-not-reused", len(ids) == 3000, f"{len(ids)} ids for 3000 cgroups made and removed in turn")


def section_levels():
    """c: what a match at the slice's level includes."""
    row("c.slice-path", "INFO", f"{DIRECT_SLICE} is {direct_path()}, level {level_of(direct_path())}")
    start_manager(USERS[1])
    start_slices(USERS[1])
    delegated = f"{manager_path(uid())}/app.slice/lookalike"
    twin = f"{delegated}/{slice_path(DIRECT_SLICE)}"
    as_user(USERS[0], "mkdir", "-p", str(CGROUPS / twin))
    for how in ("nft", "bpf"):
        STAND.apply(how=how)
        inside = {"service": {"slice": DIRECT_SLICE}, "nested-slice": {"slice": "mastervpn-direct-deeper.slice"},
                  "scope": {"wrapper": ["systemd-run", "--user", "--scope", "--quiet", f"--slice={DIRECT_SLICE}"]}}
        outside = {"common-prefix": {"slice": "mastervpn-directory.slice"}, "parent-slice": {"slice": "mastervpn.slice"},
                   "other-user": {"user": USERS[1], "slice": DIRECT_SLICE}}
        for name, options in inside.items():
            with App(**options) as app:
                result = probe(app)
                row(f"c.{how}.includes-{name}", took(result, "uplink", 4), f"{app.cgroup}: {show(result)}")
        for name, options in outside.items():
            with App(**options) as app:
                result = probe(app)
                row(f"c.{how}.excludes-{name}", took(result, "tunnel", 4), f"{app.cgroup}: {show(result)}")
        with App() as app:
            app("write", path=str(CGROUPS / twin / "cgroup.procs"), text=str(app.pid))
            result = probe(app)
            row(f"c.{how}.excludes-same-tail", took(result, "tunnel", 4), f"{app('where')['cgroup']}: {show(result)}")
    for directory in [CGROUPS / twin, *(CGROUPS / twin).parents]:
        if directory == CGROUPS / delegated:
            directory.rmdir()
            break
        directory.rmdir()


def pass_socket(giver, taker, name):
    path = WORK / "open" / f"{name}-{time.monotonic_ns()}.sock"
    taker("take_start", path=str(path))
    giver("give", name=name, path=str(path))
    taker("take", name=name)


def section_sockets():
    """d: sockets that were there first, moved processes, and passed sockets."""
    def used(app, name, do="use"):
        port = number()
        return app(do, name=name, kind="tcp", host=WIDE_HOST[4], port=port), WIRES.left("tcp", port)

    for how in ("nft", "bpf"):
        STAND.apply(how=how)
        leaf = slice_leaf()
        with App() as mover:
            mover("make", name="old", kind="tcp", family=4)
            answer = mover("write", path=str(CGROUPS / leaf / "cgroup.procs"), text=str(mover.pid))
            row(f"d.{how}.process-can-move-in", not answer.get("error") and mover("where")["cgroup"] == leaf,
                answer.get("error") or mover("where")["cgroup"])
            result = used(mover, "old")
            row(f"d.{how}.socket-from-before-the-move", "INFO", show(result))
            result = probe(mover)
            row(f"d.{how}.socket-from-after-the-move", took(result, "uplink", 4), show(result))
        with App(slice=DIRECT_SLICE) as inside, App() as outside:
            inside("make", name="inherited", kind="tcp", family=4)
            result = used(inside, "inherited", "child_use")
            row(f"d.{how}.inherited-over-exec", took(result, "uplink", 4), show(result))
            inside("make", name="passed-out", kind="tcp", family=4)
            pass_socket(inside, outside, "passed-out")
            row(f"d.{how}.passed-out-of-the-slice", "INFO", show(used(outside, "passed-out")))
            outside("make", name="passed-in", kind="tcp", family=4)
            pass_socket(outside, inside, "passed-in")
            row(f"d.{how}.passed-into-the-slice", "INFO", show(used(inside, "passed-in")))

        # An app that was in the slice before its rule: the connection exists, through the tunnel.
        STAND.apply()
        with App(slice=DIRECT_SLICE) as early:
            early("make", name="open", kind="tcp", family=4)
            port = number()
            first = early("use", name="open", kind="tcp", host=WIDE_HOST[4], port=port)
            STAND.apply(how=how)
            later = early("ask", name="open")
            left = WIRES.left("tcp", port)
            strays = set(left.get("uplink", [])) - {SOURCE["uplink"][4]}
            row(f"d.{how}.open-connection-stays-put", later.get("answer") == "pong" and "uplink" not in left,
                f"opened through {first.get('exit')}; after the rule: {later}; left {left}")
            row(f"d.{how}.no-tunnel-address-on-uplink", not strays, f"left {left}")


def section_trust():
    """e: who can get matched."""
    STAND.apply(how="nft")
    start_manager(USERS[1])
    leaf = slice_leaf()
    with App(user=USERS[1]) as stranger:
        for name, answer in (
                ("make-a-cgroup-in-it", stranger("mkdir", path=str(CGROUPS / direct_path() / "stranger"))),
                ("move-itself-in", stranger("write", path=str(CGROUPS / leaf / "cgroup.procs"), text=str(stranger.pid)))):
            row(f"e.other-user-cannot-{name}", answer.get("error") in ("EACCES", "EPERM"), answer or "it could")
        with App() as victim:
            answer = stranger("write", path=str(CGROUPS / leaf / "cgroup.procs"), text=str(victim.pid))
            row("e.other-user-cannot-move-others", answer.get("error") in ("EACCES", "EPERM"), answer or "it could")
    row("e.slice-owner", "INFO", f"owner uid {(CGROUPS / direct_path()).stat().st_uid}; user is {uid()}; "
        f"cgroup2 options {[line.split()[3] for line in Path('/proc/mounts').read_text().splitlines() if ' cgroup2 ' in line]}")

    # Another user's program with CAP_NET_RAW, as `ping` and `mtr-packet` have by file capability.
    capable = user_command(USERS[1], [], extra=("--inh-caps=+net_raw", "--ambient-caps=+net_raw"))
    for how, auth in (("nft", "cgroup"), ("bpf", "cgroup"), ("bpf", "user"), ("bpf", "user+flow")):
        STAND.apply(how=how, auth=auth)
        with App(command=capable) as forger:
            for kind in ("tcp", "udp"):
                result = probe(forger, kind, mark=DIRECT)
                row(f"e.{how}.{auth}.forged-mark-{kind}", "uplink" not in result[1] and "error" in result[0], show(result))
    if shutil.which("ping"):
        size = number() - 6900
        said = run(*user_command(USERS[1], ["ping", "-c1", "-W1", "-s", str(size), "-m", str(DIRECT), WIDE_HOST[4]]),
                   check=False)
        warned = "failed to set mark" in said.stdout + said.stderr
        row("e.ping-can-set-the-mark", "INFO", f"{'no' if warned else 'yes'}; left {WIRES.left('ping', size)}")

    for how in ("nft", "bpf"):
        STAND.apply(how=how)
        sandboxes = {"unshare": ["unshare", "--user", "--map-root-user", "--cgroup"],
                     "bwrap": ["bwrap", "--dev-bind", "/", "/", "--unshare-user", "--unshare-cgroup", "--unshare-pid",
                               "--proc", "/proc"]}
        for name, wrapper in sandboxes.items():
            if not shutil.which(name):
                row(f"e.{how}.{name}-in-the-slice", "INFO", f"{name} is not installed")
                continue
            try:
                with App(slice=DIRECT_SLICE, wrapper=wrapper) as app:
                    result = probe(app)
                    row(f"e.{how}.{name}-in-the-slice-stays", took(result, "uplink", 4), f"sees cgroup {app.cgroup!r}: {show(result)}")
            except HarnessError as error:
                row(f"e.{how}.{name}-in-the-slice-stays", "INFO", f"no user namespace here: {error}")
            try:
                with App(wrapper=wrapper) as app:
                    result = probe(app, mark=DIRECT)
                    row(f"e.{how}.{name}-outside-cannot-mark", result[0].get("error") == "EPERM", show(result))
            except HarnessError as error:
                row(f"e.{how}.{name}-outside-cannot-mark", "INFO", f"no user namespace here: {error}")


def section_guard():
    """g: the guard and routing as they are today."""
    with App(slice=DIRECT_SLICE) as direct, App(slice=TUNNEL_SLICE) as tunnelled, App() as plain:
        for how in ("nft", "bpf"):
            STAND.apply(how=how, auth="none")
            for family in (4, 6):
                result = probe(direct, family=family)
                row(f"g.{how}.guard-drops-without-accept v{family}", not result[1] and "error" in result[0], show(result))

            STAND.apply(how=how, blocked6=True)
            result = probe(direct, family=6)
            row(f"g.{how}.v6-when-tunnel-has-none", took(result, "uplink", 6), show(result))
            result = probe(plain, family=6)
            row(f"g.{how}.v6-of-others-stays-blocked", not result[1], show(result))

            STAND.apply(how=how)
            for kind in ("tcp", "udp"):
                answer = direct("probe", kind=kind, family=4, host=WIDE_HOST[4], port=53)
                row(f"g.{how}.own-dns-refused-{kind}", "error" in answer and not WIRES.left(kind, 53),
                    f"{answer}; left {WIRES.left(kind, 53) or 'nowhere'}")
            row(f"g.{how}.lookup-by-mark v4", "INFO", out("ip", "route", "get", WIDE_HOST[4], "mark", f"{DIRECT:#x}"))
            each_family(f"g.{how}.direct-app-to-split-net", direct, "uplink", hosts=NARROW_HOST)

            STAND.apply(mode="split", how=how)
            each_family(f"g.{how}.split.plain-app-direct", plain, "uplink")
            each_family(f"g.{how}.split.tunnel-only-app", tunnelled, "tunnel")
            each_family(f"g.{how}.split.tunnel-only-udp", tunnelled, "tunnel", "udp-unconnected")
            each_family(f"g.{how}.split.direct-app", direct, "uplink", hosts=NARROW_HOST)
            narrowed = f"{NARROW[4]},{NARROW[6]}"
            run("wg", "set", WG, "peer", PEER_KEY[0], "allowed-ips", narrowed)
            result = probe(tunnelled)
            run("wg", "set", WG, "peer", PEER_KEY[0], "allowed-ips", ALLOWED)
            row(f"g.{how}.split.outside-allowed-ips", "uplink" not in result[1], show(result))
            STAND.apply(mode="split", how=how, up=False)
            result = probe(tunnelled)
            row(f"g.{how}.split.tunnel-only-without-tunnel", not result[1], show(result))
            result = probe(direct)
            row(f"g.{how}.direct-while-tunnel-is-down", took(result, "uplink", 4), show(result))

        # Packets without the app's own open socket behind them: data still unsent when it closed,
        # answers to an incoming connection, and resets. Which of them does each way of matching miss?
        for how, auth in (("nft", "cgroup"), ("nft", "user"), ("bpf", "cgroup"), ("bpf", "user"), ("bpf", "user+flow")):
            STAND.apply(how=how, auth=auth)
            port = number()
            sent = direct("bulk", host=WIDE_HOST[4], port=port)
            wanted = sent.get("written")
            try:
                got = wait(lambda: EXITS["uplink"].bytes_on(port), 8, "The end of the transfer")
            except HarnessError:
                got = "no end"
            row(f"g.{how}.{auth}.data-after-close", got == wanted, f"wrote {wanted}, the server got {got}")

            port = number()
            direct("listen", port=port + 1000)
            came = out("ip", "netns", "exec", SPACES["uplink"], sys.executable, "-I", str(PROGRAM), "dial",
                       WIDE_HOST[4], SOURCE["uplink"][4], port + 1000, check=False)
            row(f"g.{how}.{auth}.inbound-to-a-direct-app", came == "hello", came)
            port = number()
            direct("late", host=WIDE_HOST[4], port=port)
            time.sleep(1)
            row(f"g.{how}.{auth}.reset-without-a-socket", "INFO", f"RST left as {WIRES.resets(port) or 'nothing'}")

        STAND.apply(how="nft")
        previous = {name: Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").read_text().strip() for name in ("all", UPLINK)}
        try:
            for value in ("2", "1"):
                for name in previous:
                    Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text("0" if name == "all" else value)
                for how in ("nft", "bpf"):
                    STAND.apply(how=how)
                    row(f"g.{how}.rp_filter-{value}", "INFO", show(probe(direct)))
        finally:
            for name, value in previous.items():
                Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text(value)

        main = out("ip", "-6", "route", "show", WIDE[6]).split()
        run("ip", "-6", "route", "del", WIDE[6])
        try:
            with_rule = run("ip", "-6", "route", "get", WIDE_HOST[6], "mark", f"{DIRECT:#x}", check=False)
            run("ip", "-6", "rule", "del", "priority", 9991)
            without = run("ip", "-6", "route", "get", WIDE_HOST[6], "mark", f"{DIRECT:#x}", check=False)
            row("g.no-route-does-not-mean-tunnel", with_rule.returncode != 0 and WG not in with_rule.stdout,
                f"with the unreachable rule: {(with_rule.stderr or with_rule.stdout).strip()}; "
                f"without it: {(without.stdout or without.stderr).strip()}")
        finally:
            run("ip", "-6", "route", "add", *main)

        section_dns(direct)


def section_dns(direct):
    resolved = out("systemctl", "show", "--property=MainPID,ControlGroup", "systemd-resolved", check=False)
    if "MainPID=0" in resolved or not resolved or not shutil.which("resolvectl"):
        row("g.dns-follows-the-map", "INFO", "systemd-resolved does not run here")
        return
    STAND.apply(how="nft")
    run("resolvectl", "dns", WG, WIDE_HOST[4])
    run("resolvectl", "domain", WG, f"~{DOMAIN}")
    try:
        found = direct("resolve", name=f"direct.{DOMAIN}")
        row("g.dns-follows-the-map", found.get("address") == NARROW_HOST[4],
            f"a direct app's name was answered {found} ({NARROW_HOST[4]} is the tunnel's resolver); "
            f"the sender is {resolved.replace(chr(10), ' ')}, not the app")
        if "address" in found:
            row("g.then-connects-direct", "INFO", show(probe(direct, hosts=NARROW_HOST)))
    finally:
        run("resolvectl", "revert", WG, check=False)


def section_lockdown():
    """h: lockdown, and marks of other software."""
    with App(slice=DIRECT_SLICE) as direct:
        for how in ("nft", "bpf"):
            STAND.apply(how=how)
            programs, STAND.programs = STAND.programs, []
            clear_session()
            STAND.lockdown(session=False)
            for family in (4, 6):
                result = probe(direct, family=family)
                row(f"h.{how}.lockdown-without-session v{family}", not result[1] and "error" in result[0], show(result))
            STAND.programs = programs
            STAND.apply(how=how)
            STAND.lockdown(session=True)
            each_family(f"h.{how}.lockdown-with-session", direct, "uplink")
            STAND.apply(how=how, tailscale=True)
            each_family(f"h.{how}.beside-tailscale-rules", direct, "uplink")
            with App() as plain:
                each_family(f"h.{how}.tailscale-rules-others", plain, "tunnel")
    known = {"Tailscale bypass": (0x80000, 0xFF0000), "Tailscale subnet": (0x40000, 0xFF0000),
             "wg-quick": (0xCA6C, 0xFFFFFFFF), "Mullvad": (0x6D6F6C65, 0xFFFFFFFF),
             "kube-proxy masquerade": (0x4000, 0x4000), "kube-proxy drop": (0x8000, 0x8000),
             "MasterVPN session": (0x6D000000, 0xFF000000)}
    hits = [f"{name} takes {mark:#x}" for name, (value, mask) in known.items() for mark in (DIRECT, TUNNELLED)
            if mark & mask == value]
    row("h.marks-do-not-collide", not hits, "; ".join(hits) or f"{DIRECT:#x}, {TUNNELLED:#x} against {', '.join(known)}")


def section_cost():
    """j: which packets are routed twice."""
    tracing = next((path for path in (Path("/sys/kernel/tracing"), Path("/sys/kernel/debug/tracing"))
                    if (path / "events/fib/fib_table_lookup").exists()), None)
    if tracing is None:
        row("j.second-lookup", "INFO", "no fib tracepoint in this kernel")
        return
    instance = tracing / "instances/app-rules-spike"
    instance.mkdir(exist_ok=True)
    try:
        with App(slice=DIRECT_SLICE) as direct, App() as plain:
            for how in ("nft", "bpf"):
                STAND.apply(how=how)
                for name, app in (("matched", direct), ("other", plain)):
                    app("make", name="burst", kind="udp", family=4)
                    app("use", name="burst", kind="udp", host=WIDE_HOST[4], port=number())
                    (instance / "trace").write_text("")
                    (instance / "events/fib/fib_table_lookup/enable").write_text("1")
                    app("burst", name="burst", count=50)
                    (instance / "events/fib/fib_table_lookup/enable").write_text("0")
                    # Lookups for sending have no input interface, or loopback's; the exits' for receiving have theirs.
                    lookups = [line for line in (instance / "trace").read_text().splitlines()
                               if re.search(rf" iif [01] .*-> {re.escape(WIDE_HOST[4])}/", line)]
                    row(f"j.{how}.lookups-of-{name}-packets", "INFO", f"{len(lookups)} table lookups for 50 datagrams")
    finally:
        instance.rmdir()


# ---------------------------------------------------------------- Flatpak, Snap, containers

APP_ID, RUNTIME_ID, SNAP = "org.example.AppRulesSpike", "org.example.AppRulesRuntime", "app-rules-spike"


def launch_script(connect):
    """Two connections three seconds apart, so that a move in between shows. $1 is the port, $2 a marker."""
    return f"sleep 1; {connect}; sleep 3; {connect}; sleep 2; : $2"


def busybox_tree(root):
    """A /usr with nothing but a static busybox."""
    source = shutil.which("busybox")
    if not source or "dynamic" in run("file", "-L", source, check=False).stdout:
        raise HarnessError("needs busybox-static and file")
    (root / "usr/bin").mkdir(parents=True)
    shutil.copy(source, root / "usr/bin/busybox")
    for name in ("sh", "sleep", "nc", "timeout", "cat", "touch"):
        (root / "usr/bin" / name).symlink_to("busybox")
    # flatpak asks the runtime's ldconfig for a cache; an empty one will do.
    (root / "usr/bin/ldconfig").write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do [ "$1" = -C ] && touch "$2"; shift; done\n')
    (root / "usr/bin/ldconfig").chmod(0o755)


def make_flatpak():
    """A real Flatpak app and runtime made here, so nothing is downloaded."""
    user, home = USERS[0], Path(pwd.getpwnam(USERS[0]).pw_dir) / "flatpak-spike"
    architecture = out("flatpak", "--default-arch")
    runtime, app = home / "runtime", home / "app"
    home.mkdir()
    busybox_tree(runtime)
    (runtime / "files").mkdir()  # Flatpak 1.14 wants it even with --runtime.
    reference = f"{RUNTIME_ID}/{architecture}/1"
    (runtime / "metadata").write_text(f"[Runtime]\nname={RUNTIME_ID}\nruntime={reference}\nsdk={reference}\n")
    (app / "files/bin").mkdir(parents=True)
    (app / "export").mkdir()
    connect = f"timeout 4 nc {WIDE_HOST[4]} $1 </dev/null"
    (app / "files/bin/probe").write_text("#!/bin/sh\n" + launch_script(connect) + "\n")
    (app / "files/bin/probe").chmod(0o755)
    (app / "metadata").write_text(f"[Application]\nname={APP_ID}\nruntime={reference}\nsdk={reference}\ncommand=probe\n\n"
                                  "[Context]\nshared=network;\n")
    run("chown", "-R", f"{user}:", home)
    as_user(user, "flatpak", "build-export", "--runtime", home / "repo", runtime, "1")
    as_user(user, "flatpak", "build-export", home / "repo", app, "1")
    as_user(user, "flatpak", "--user", "remote-add", "--no-gpg-verify", "spike", home / "repo")
    as_user(user, "flatpak", "--user", "install", "-y", "--noninteractive", "spike", APP_ID, timeout=120)
    return lambda port, marker: ["flatpak", "run", APP_ID, str(port), marker]


def make_snap(download):
    """A real Snap made here; only its base may need a download."""
    bases = [line.split()[0] for line in out("snap", "list", check=False).splitlines()[1:]]
    base = next((name for name in ("core24", "core22", "core20", "core18") if name in bases), None)
    if base is None:
        if not download:
            raise HarnessError("no base snap is installed; run with --download-base (core24, about 70 MB), or: "
                               "snap install core24")
        base = "core24"
        run("snap", "install", base, timeout=600)
    source = WORK / "snap"
    (source / "meta").mkdir(parents=True)
    (source / "bin").mkdir()
    connect = f"(exec 3<>/dev/tcp/{WIDE_HOST[4]}/$1 && head -n1 <&3)"
    (source / "bin/probe").write_text("#!/bin/bash\n" + launch_script(connect) + "\n")
    (source / "meta/snap.yaml").write_text(
        f"name: {SNAP}\nversion: '1'\nsummary: Spike\ndescription: Spike\nbase: {base}\nconfinement: strict\n"
        "grade: stable\napps:\n  probe:\n    command: bin/probe\n    plugs: [network]\n")
    run("chmod", "-R", "a+rX", source)
    (source / "bin/probe").chmod(0o755)
    run("snap", "pack", source, WORK, timeout=120)
    run("snap", "install", "--dangerous", next(WORK.glob(f"{SNAP}_*.snap")), timeout=300)
    return lambda port, marker: ["snap", "run", f"{SNAP}.probe", str(port), marker]


def processes_with(marker, names):
    found = []
    for directory in Path("/proc").iterdir():
        if directory.name.isdigit():
            with contextlib.suppress(OSError):
                if marker in (directory / "cmdline").read_text() and (directory / "comm").read_text().strip() in names:
                    found.append((int(directory.name), (directory / "cgroup").read_text().strip().removeprefix("0::/")))
    return found


def launched(prefix, command, meanwhile=None):
    """Runs one launcher: (the app's cgroup, exit names of both connections, notes)."""
    port, marker = number(), f"marker{time.monotonic_ns()}"
    process = subprocess.Popen(user_command(USERS[0], [*prefix, *command(port, marker)]), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        found = wait(lambda: processes_with(marker, ("sh", "bash", "busybox", "probe")) or process.poll() is not None,
                     30, "The launched app")
        note = ""
        if found is not True and meanwhile:
            time.sleep(1.8)  # Its first connection is made after one second.
            note = meanwhile([pid for pid, _ in found])
        output, errors = process.communicate(timeout=40)
    finally:
        if process.poll() is None:
            process.kill()
    if found is True:
        raise HarnessError(f"it ended at once: {errors.strip()[-300:]}")
    exits = re.findall(r'"exit": "(\w+)"', output)
    return found[0][1], exits, note or errors.strip()[-200:]


def attach(pids):
    """The desktop asking the user's manager to move a started app into a delegated unit in our slice."""
    said = as_user(USERS[0], "busctl", "--user", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                   "org.freedesktop.systemd1.Manager", "AttachProcessesToUnit", "ssau", "app-rules-holder.service", "/",
                   len(pids), *pids, check=False)
    time.sleep(0.3)
    now = {Path(f"/proc/{pid}/cgroup").read_text().strip().split("/")[-1] for pid in pids if Path(f"/proc/{pid}").exists()}
    return said.stderr.strip() or f"moved to {sorted(now)}"


def section_launchers(download=False):
    """f: apps that leave the slice by themselves."""
    user = USERS[0]
    STAND.apply(how="nft")
    in_slice = systemd_run(f"--slice={DIRECT_SLICE}")
    as_user(user, "systemd-run", "--user", "--quiet", "--collect", "--unit=app-rules-holder", f"--slice={DIRECT_SLICE}",
            "--property=Delegate=yes", "sleep", "3600")
    runtime = Path(f"/run/user/{uid()}/systemd/user")
    makers = {"flatpak": (make_flatpak, f"app-flatpak-{APP_ID}-", "4242"),
              "snap": (lambda: make_snap(download), f"snap.{SNAP}.probe-", "4706fe54-7802-4808-aa7e-ae8b567239e0")}
    for name, (make, unit_prefix, suffix) in makers.items():
        if not shutil.which(name):
            row(f"f.{name}", "INFO", f"{name} is not installed; see README for the manual check")
            continue
        try:
            command = make()
        except (HarnessError, OSError, subprocess.TimeoutExpired) as error:
            row(f"f.{name}", "INFO", f"no test app: {error}")
            continue
        own_scope = systemd_run("systemd-run", "--user", "--scope", "--quiet", f"--slice={DIRECT_SLICE}",
                                f"--unit={unit_prefix}{suffix}.scope")
        attempts = {"started-in-the-slice": (in_slice, None), "own-scope-of-its-name": (own_scope, None),
                    "attached-after-start": (in_slice, attach)}
        for attempt, (prefix, meanwhile) in attempts.items():
            launcher_row(f"f.{name}.{attempt}", prefix, command, meanwhile)
        # A drop-in for every unit whose name begins like the app's scopes (systemd.unit(5)).
        drop_in = runtime / f"{unit_prefix}.scope.d"
        as_user(user, "mkdir", "-p", drop_in)
        as_user(user, "tee", drop_in / "50-app-rules.conf", stdin=f"[Scope]\nSlice={DIRECT_SLICE}\n")
        as_user(user, "systemctl", "--user", "daemon-reload")
        launcher_row(f"f.{name}.slice-by-drop-in", systemd_run(), command, None)
        as_user(user, "rm", "-r", drop_in)
        as_user(user, "systemctl", "--user", "daemon-reload")
    podman_row(in_slice)

    # The controller's own way: a set of scope ids that it fills as scopes appear.
    with App(wrapper=["systemd-run", "--user", "--scope", "--quiet", "--slice=app.slice", "--unit=app-rules-any.scope"]) as app:
        path = app.cgroup
        STAND.apply(how="nft")
        run("nft", "-f", "-", stdin=f"table inet {TABLE} {{\n set scopes {{ type cgroupsv2; }}\n}}\n"
            f"insert rule inet {TABLE} mark_apps socket cgroupv2 level {level_of(path)} @scopes meta mark set {DIRECT:#x} accept\n")
        before = probe(app)
        run("nft", "add", "element", "inet", TABLE, "scopes", f'{{ "{path}" }}')
        after = probe(app)
        row("f.scope-ids-in-a-set", took(before, "tunnel", 4) and took(after, "uplink", 4),
            f"{path}: before {show(before)}; after {show(after)}")


def launcher_row(question, prefix, command, meanwhile, exit="uplink"):
    try:
        cgroup, exits, note = launched(prefix, command, meanwhile)
    except (HarnessError, subprocess.TimeoutExpired) as error:
        row(question, "INFO", f"did not run: {error}")
        return
    row(question, exits[-1:] == [exit],
        f"{'in' if direct_path() in cgroup else 'NOT in'} the slice: {cgroup}; connections left by {exits}; {note}")


def network_helpers(_):
    """Where the process runs whose sockets carry a private-network container's traffic."""
    found = []
    for directory in Path("/proc").iterdir():
        if directory.name.isdigit():
            with contextlib.suppress(OSError):
                name = (directory / "comm").read_text().strip()
                if name.startswith(("slirp4netns", "pasta")):
                    found.append(f"{name} {(directory / 'cgroup').read_text().strip().removeprefix('0::/')}")
    return f"network helper: {found or 'none'}"


def podman_row(prefix):
    if not shutil.which("podman"):
        row("f.podman", "INFO", "podman is not installed; see README for the manual check")
        return
    root = Path(pwd.getpwnam(USERS[0]).pw_dir) / "podman-spike"
    try:
        busybox_tree(root)
        (root / "bin").symlink_to("usr/bin")
        run("chown", "-Rh", f"{USERS[0]}:", root)
        connect = f"timeout 4 nc {WIDE_HOST[4]} $1 </dev/null"
        # Podman moves the container to a scope of its own. With a private network the traffic is that of a
        # helper podman starts, which stays where podman was started: that place decides, not the container's.
        for name, network, start, exit in (("host", "host", prefix, "uplink"), ("private", "private", prefix, "uplink"),
                                           ("private-outside", "private", systemd_run(), "tunnel")):
            launcher_row(f"f.podman.network-{name}", start, lambda port, marker: [
                "podman", "run", "--rm", f"--network={network}", "--rootfs", str(root), "/bin/sh", "-c",
                launch_script(connect), "sh", str(port), marker], network_helpers, exit)
    except (HarnessError, OSError) as error:
        row("f.podman", "INFO", f"no test container: {error}")


SECTIONS = {"floor": section_floor, "reroute": section_reroute, "binding": section_binding, "levels": section_levels,
            "sockets": section_sockets, "trust": section_trust, "guard": section_guard, "lockdown": section_lockdown,
            "cost": section_cost, "launchers": section_launchers}


# ---------------------------------------------------------------- setting up and cleaning

class Exit:
    """An exit's servers, and what they say about ended connections."""

    def __init__(self, name):
        self.ended = {}
        self.process = subprocess.Popen(["ip", "netns", "exec", SPACES[name], sys.executable, "-I", str(PROGRAM), "exit", name],
                                        stdout=subprocess.PIPE, text=True)
        if not select.select([self.process.stdout], [], [], 20)[0] or "ready" not in self.process.stdout.readline():
            raise HarnessError(f"The servers behind the {name} did not start")
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            report = json.loads(line)
            self.ended[report["port"]] = report["bytes"]

    def bytes_on(self, port):
        return self.ended.get(port)


EXITS = {}
PEER_KEY = []
ALLOWED = ",".join([*WIDE.values(), *NARROW.values(), "10.213.9.0/24", "fd37:213:9::/64"])


def preflight():
    def require(condition, message):
        if not condition:
            raise HarnessError(message)
    require(os.geteuid() == 0, "Run as root in a disposable VM.")
    require(run("systemd-detect-virt", "--vm", "--quiet", check=False).returncode == 0, "This is not a virtual machine.")
    missing = [name for name in ("nft", "ip", "wg", "systemd-run", "loginctl", "setpriv", "busctl", "useradd",
                                  "ping")
               if not shutil.which(name)]
    require(not missing, f"Missing: {', '.join(missing)} (packages in README.md)")
    require(BPF_CALL, f"No bpf(2) number for {platform.machine()}")
    require(out("stat", "-fc", "%T", CGROUPS) == "cgroup2fs", "This VM does not use the unified cgroup hierarchy.")
    tables = out("nft", "list", "tables")
    require("mvpn_" not in tables, f"A MasterVPN guard is here (disconnect, lockdown off), or `clean` is due: {tables}")
    for family in (4, 6):
        for line in out("ip", f"-{family}", "rule", "show").splitlines():
            require(int(line.split(":")[0]) in (0, 220, 32766, 32767), f"An unknown policy rule is here: {line}")
        for network in (WIDE[family], NARROW[family]):
            require(not out("ip", f"-{family}", "route", "show", "root", network, "table", "all"),
                    f"The VM has routes inside {network}, or `clean` is due.")
    for user in USERS:
        require(run("id", user, check=False).returncode != 0, f"The user {user} exists; `clean` is due.")


def set_up():
    global WIRES
    WORK.mkdir(mode=0o755)
    (WORK / "open").mkdir()
    (WORK / "open").chmod(0o1777)
    PROGRAM.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path(__file__).resolve(), PROGRAM)
    PROGRAM.parent.chmod(0o755)
    PROGRAM.chmod(0o644)

    for space in SPACES.values():
        run("ip", "netns", "add", space)
        run("ip", "-n", space, "link", "set", "lo", "up")
        for address in (*WIDE_HOST.values(), *NARROW_HOST.values()):
            run("ip", "-n", space, "address", "add", f"{address}/{128 if ':' in address else 32}", "dev", "lo",
                *(["nodad"] if ":" in address else []))
    uplink, tunnel = SPACES["uplink"], SPACES["tunnel"]
    run("ip", "link", "add", UPLINK, "type", "veth", "peer", "name", UPLINK_PEER, "netns", uplink)
    # The peer's encrypted socket stays in the namespace the device was made in.
    run("ip", "-n", uplink, "link", "add", WG_PEER, "type", "wireguard")
    run("ip", "-n", uplink, "link", "set", WG_PEER, "netns", tunnel)
    run("ip", "link", "add", WG, "type", "wireguard")
    keys = {name: out("wg", "genkey") for name in ("host", "peer")}
    public = {name: out("wg", "pubkey", stdin=key) for name, key in keys.items()}
    PEER_KEY[:] = [public["peer"]]
    run("wg", "set", WG, "fwmark", f"{SESSION:#x}", "private-key", "/dev/stdin", "peer", public["peer"], "endpoint",
        f"{FAR['uplink'][4]}:{WG_PORT}", "allowed-ips", ALLOWED, "persistent-keepalive", 5, stdin=keys["host"])
    run("ip", "netns", "exec", tunnel, "wg", "set", WG_PEER, "listen-port", WG_PORT, "private-key", "/dev/stdin", "peer",
        public["host"], "allowed-ips", f"{SOURCE['tunnel'][4]}/32,{SOURCE['tunnel'][6]}/128", stdin=keys["peer"])
    for exit, link, peer in (("uplink", UPLINK, UPLINK_PEER), ("tunnel", WG, WG_PEER)):
        for family, length in ((4, 24), (6, 64)):
            options = ["nodad"] if family == 6 else []
            # As the product: the tunnel's own addresses add no route.
            unrouted = ["noprefixroute"] if exit == "tunnel" else []
            run("ip", "address", "add", f"{SOURCE[exit][family]}/{length}", "dev", link, *options, *unrouted)
            run("ip", "-n", SPACES[exit], "address", "add", f"{FAR[exit][family]}/{length}", "dev", peer, *options)
        run("ip", "link", "set", link, "up")
        run("ip", "-n", SPACES[exit], "link", "set", peer, "up")
    for family in (4, 6):
        for network in (WIDE[family], NARROW[family]):
            run("ip", f"-{family}", "route", "add", network, "via", FAR["uplink"][family], "dev", UPLINK)

    # routing.rs refuses strict reverse path filtering, so no session runs with it.
    saved = {}
    for name in ("all", UPLINK, WG):
        path = Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter")
        if name == "all":
            saved[str(path)] = path.read_text().strip()
        if path.read_text().strip() == "1":
            path.write_text("2")
    SAVED.write_text(json.dumps(saved))

    for user in USERS:
        run("useradd", "--create-home", "--shell", "/bin/bash", user)
        run("loginctl", "enable-linger", user)
        start_manager(user)
    start_slices()
    for name in SPACES:
        EXITS[name] = Exit(name)
    WIRES = Wires()
    wait(lambda: run("ping", "-c1", "-W1", "-I", WG, FAR["tunnel"][4], check=False).returncode == 0, 20, "The tunnel")


def clean():
    """Every step runs whatever became of the ones before it."""
    for app in list(LIVE):
        app.close()
    STAND.clear()
    for server in EXITS.values():
        server.process.kill()
    if SAVED.exists():
        for path, value in json.loads(SAVED.read_text()).items():
            Path(path).write_text(value)
    if shutil.which("snap") and run("snap", "list", SNAP, check=False).returncode == 0:
        run("snap", "remove", "--purge", SNAP, check=False, timeout=120)
    for user in USERS:
        if run("id", user, check=False).returncode == 0:
            identity = uid(user)
            run("loginctl", "disable-linger", user, check=False)
            run("systemctl", "stop", f"user@{identity}.service", check=False)
            run("loginctl", "terminate-user", user, check=False)
            run("pkill", "-KILL", "-u", str(identity), check=False)
            time.sleep(0.5)
            run("userdel", "--remove", user, check=False)
    for link in (WG, UPLINK):
        run("ip", "link", "del", link, check=False)
    for space in SPACES.values():
        run("ip", "netns", "del", space, check=False)
    for instance in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        with contextlib.suppress(OSError):
            os.rmdir(f"{instance}/instances/app-rules-spike")
    for directory in ("app-rules-spike/leaf", "app-rules-spike"):
        with contextlib.suppress(OSError):
            (CGROUPS / directory).rmdir()
    shutil.rmtree(WORK, ignore_errors=True)
    shutil.rmtree(PROGRAM.parent, ignore_errors=True)
    leftovers = [name for name in (UPLINK, WG) if Path(f"/sys/class/net/{name}").exists()]
    leftovers += [user for user in USERS if run("id", user, check=False).returncode == 0]
    leftovers += [line for line in run("nft", "list", "tables", check=False).stdout.splitlines() if "mvpn_appspike" in line]
    return leftovers


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    running = commands.add_parser("run")
    running.add_argument("sections", nargs="*", metavar="SECTION")
    running.add_argument("--download-base", action="store_true", help="let the Snap check install a base snap")
    commands.add_parser("list")
    commands.add_parser("clean")
    # The harness's own processes.
    commands.add_parser("application")
    commands.add_parser("exit").add_argument("name")
    commands.add_parser("child").add_argument("values", nargs=4)
    commands.add_parser("dial").add_argument("values", nargs=3)
    options = parser.parse_args()
    if options.command == "application":
        return serve_application()
    if options.command == "exit":
        return serve_exit(options.name)
    if options.command == "child":
        return child(*options.values)
    if options.command == "dial":
        return dial(*options.values)
    if options.command == "list":
        print("\n".join(f"{name:<10} {section.__doc__}" for name, section in SECTIONS.items()))
        return 0
    if options.command == "clean":
        if os.geteuid() != 0:
            print("Run as root.", file=sys.stderr)
            return 2
        leftovers = clean()
        print(f"left behind: {leftovers}" if leftovers else "clean")
        return 2 if leftovers else 0

    if unknown := set(options.sections) - set(SECTIONS):
        parser.error(f"unknown section: {', '.join(sorted(unknown))}")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(2))
    broken = []
    try:
        preflight()
    except HarnessError as error:
        print(f"ERROR preflight: {error}")
        return 2
    try:
        set_up()
        for name in options.sections or SECTIONS:
            print(f"# {name}: {SECTIONS[name].__doc__}", flush=True)
            try:
                start_manager(USERS[0])
                start_slices()
                if name == "launchers":
                    section_launchers(options.download_base)
                else:
                    SECTIONS[name]()
            except Exception as error:  # The other sections still have answers to give.
                broken.append(name)
                print(f"ERROR {name}: {type(error).__name__}: {error}", flush=True)
            for app in list(LIVE):
                app.close()
    except (HarnessError, OSError, subprocess.SubprocessError) as error:
        broken.append("setup")
        print(f"ERROR setup: {type(error).__name__}: {error}", flush=True)
    finally:
        leftovers = clean()
        if leftovers:
            broken.append("cleanup")
            print(f"ERROR cleanup left {leftovers}", flush=True)
    counts = collections.Counter(verdict for _, verdict in ROWS)
    print(f"# {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['INFO']} INFO"
          + (f"; harness errors in: {', '.join(broken)}" if broken else ""))
    return 2 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
