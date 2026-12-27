#!/usr/bin/env python3
"""End-to-end AnyConnect smoke test of the macOS LaunchDaemon on a disposable Mac.

Run from the repository root as an ordinary user with passwordless sudo (a
hosted CI runner), after:

    cargo build -p mastervpn-service --bins --locked
    ./packaging/macos/build-openconnect.sh        # target/openconnect-stage

It changes the machine's real routes, DNS and pf rules, adds the user
_mastervpnoc with the package's own postinstall script, and puts everything
back; do not run it on a Mac you use. scripts/linux/anyconnect-sso-peer.py
stands in for a server, as an ordinary program on an lo0 alias (profiles refuse
loopback servers). It takes a password and answers pings to its tunnel address
itself, so a ping is a real round trip through the helper. Addresses are in
198.18.0.0/15, a range reserved for tests.

Cases: connect with everything selected, the helper's process and user, the
guard's rules for that user, a blocked leak, a restart of the server, a clean
disconnect; with one network selected, what that user reaches and a server
that falls silent; SIGKILL of the
daemon with a running and with a stopped helper, and with a process of that
user that outlives it; a wrong password; and compression that the server forces.

The guard passes all of lo0, so this server is in reach of every program here.
That another user's program does not reach a real server's port shows only in
the rule, which names the user.

Without a built helper, or in a build without the feature, this is a SKIP,
unless MASTERVPN_EXPECT_PROTOCOLS names AnyConnect.
"""
import json, os, pathlib, re, shutil, signal, socket, subprocess, sys, tempfile, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
BUILT_SERVICE = TARGET / "mastervpn-service"
STAGE = ROOT / "target/openconnect-stage"
POSTINSTALL = ROOT / "packaging/macos/openconnect-scripts/postinstall"
PEER = ROOT / "scripts/linux/anyconnect-sso-peer.py"
HELPER = pathlib.Path("/Library/PrivilegedHelperTools/mastervpn-openconnect")
HELPER_USER = "_mastervpnoc"
ANCHOR = "com.apple/250.mastervpn"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
SERVICE_LOG = "/Library/Logs/MasterVPN/service.log"
SERVER, PORT = "198.18.204.1", 4452
ASSIGNED, PEER_TUNNEL, TUNNEL_NETWORK = "198.18.205.2", "198.18.205.1", "198.18.205.0/24"
# The helper finds a server dead 60 to 75 s after its last packet; with some room.
SILENCE_LIMIT = 90
EVERYTHING = ["0.0.0.0/0", "::/0"]
# A reserved documentation domain that really serves pages, looked up at start,
# before any guard exists. Unresolvable: an unroutable address skips the leak checks.
try:
    INTERNET_PROBE = socket.gethostbyname("example.com")
except OSError:
    INTERNET_PROBE = "192.0.2.1"
# As in the peer.
USERNAME, PASSWORD = "alice", "lab-password-1"
PROFILE_ID = str(uuid.uuid4())
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mastervpn-openconnect-smoke-"))
INSTALL = pathlib.Path("/private/var/tmp") / f"mastervpn-openconnect-smoke-{uuid.uuid4().hex[:8]}"
SERVICE = INSTALL / "mastervpn-service"
# Ends with 0 if a TCP connection is made, or the system takes a UDP datagram,
# which it also does with one that pf then drops. Perl comes with macOS where
# every user can run it, unlike the runner's Python.
PROBE = """use strict; use Socket qw(:all);
my ($kind, $address, $port) = @ARGV;
my $family = $address =~ /:/ ? AF_INET6 : AF_INET;
my $to = inet_pton($family, $address);
$to = $family == AF_INET ? pack_sockaddr_in($port, $to) : pack_sockaddr_in6($port, $to);
alarm 5;
socket(my $probe, $family, $kind eq 'tcp' ? SOCK_STREAM : SOCK_DGRAM, 0) or exit 2;
connect($probe, $to) or exit 1;
exit 0 if $kind eq 'tcp';
defined(send($probe, 'probe', 0)) or exit 1;
"""
# That datagram as pf counts it: the IPv4 header, the UDP header and the text.
PROBE_DATAGRAM = 20 + 8 + len("probe")
report = []
daemon = daemon_pid = peer = None
aliased = helper_installed = user_created = False


class Skip(Exception):
    """This build lacks the feature."""


def note(name, detail="ok"):
    report.append((name, detail))
    print(f"[ok] {name}: {detail}", flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sh(*argv, stdin=None, check=True, timeout=30):
    done = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and done.returncode != 0:
        raise RuntimeError(f"{argv}: {done.stderr.strip() or done.stdout.strip()}")
    return (done.stdout + done.stderr).strip()


def sudo(*argv, **kw):
    return sh("sudo", "-n", *argv, **kw)


def cli(*args, stdin=None, check=True):
    out = sudo(str(SERVICE), *args, stdin=stdin, check=check)
    return json.loads(out) if out.startswith("{") else out


def snapshot():
    status = cli("status")
    return status.get("connection", status)


def settled(phases):
    state = snapshot()
    return state if state["phase"] in phases else None


def wait_for(predicate, what, seconds=60, pause=1):
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = predicate()
        if found:
            return found
        time.sleep(pause)
    raise RuntimeError(f"Timed out waiting for {what}.")


def reachable(host, port, bind=None, wait=4):
    try:
        with socket.socket() as probe:
            probe.settimeout(wait)
            if bind:
                probe.bind((bind, 0))
            probe.connect((host, port))
        return True
    except OSError:
        return False


def physical_address():
    route = sh("route", "-n", "get", "default")
    interface = next(l.split(":")[1].strip() for l in route.splitlines() if l.strip().startswith("interface:"))
    for line in sh("ifconfig", interface).splitlines():
        words = line.split()
        if words[:1] == ["inet"]:
            return interface, words[1]
    raise RuntimeError("No IPv4 address on the default interface.")


def interface_for(address):
    out = sh("route", "-n", "get", address, check=False)
    return next((l.split(":")[1].strip() for l in out.splitlines() if l.strip().startswith("interface:")), None)


def anchor_rules():
    done = subprocess.run(["sudo", "-n", "pfctl", "-a", ANCHOR, "-sr"], capture_output=True, text=True, timeout=30)
    return done.stdout.strip()


def pf_state():
    line = next((l for l in sudo("pfctl", "-s", "info", check=False).splitlines() if l.startswith("Status:")), "Status: ?")
    words = line.split()
    return words[1] if len(words) > 1 else "?"


# What the evidence says.

def of_user(listing, uid):
    """{pid: command} of a user's processes in `ps -axo uid,pid,stat,command`, without those that have
    ended and only wait to be collected."""
    found = {}
    for line in listing.splitlines()[1:]:
        owner, pid, state, command = line.split(None, 3)
        if int(owner) == uid and not state.startswith("Z"):
            found[int(pid)] = command
    return found


def user_rules_fault(rules, uid):
    """What is wrong with the rules for the helper's user, or None: its pass to the server, straight
    after it the block of all its other TCP and UDP, and no other rule of that user. pfctl may write
    the user's number or its name."""
    lines = [" ".join(line.split()) for line in rules.splitlines()]
    own = [number for number, line in enumerate(lines) if re.search(rf"\buser (?:= )?(?:{uid}|{HELPER_USER})\b", line)]
    if len(own) != 3 or own[2] - own[0] != 2:
        return f"expected a pass and two blocks in a row, found {[lines[number] for number in own]}"
    permit, *blocks = (lines[number] for number in own)
    if not re.match(rf"pass out quick inet proto tcp from any to {re.escape(SERVER)} port (?:= )?{PORT} ", permit):
        return f"not a pass to the server's port alone: {permit}"
    if sorted(match[1] for line in blocks if (match := re.match(r"block drop out quick proto (tcp|udp) (?:all|from any to any) ", line))) \
            != ["tcp", "udp"]:
        return f"not blocks of all TCP and all UDP: {blocks}"
    others = [line for line in lines[:own[0]] if line.startswith("pass") and not line.startswith("pass quick on lo0 all")]
    return f"passes ahead of the helper's rules: {others}" if others else None


def dropped_of_user(listing, uid):
    """{protocol: (packets, bytes)} that the blocks of the helper's user have dropped, from `pfctl -vsr`."""
    lines = [" ".join(line.split()) for line in listing.splitlines()]
    dropped = {}
    for rule, counters in zip(lines, lines[1:]):
        block = re.match(rf"block drop out quick proto (tcp|udp) (?:all|from any to any) user (?:= )?(?:{uid}|{HELPER_USER})$", rule)
        counted = re.search(r"Packets: (\d+) +Bytes: (\d+)", counters)
        if block and counted:
            dropped[block[1]] = int(counted[1]), int(counted[2])
    require(dropped.keys() == {"tcp", "udp"}, f"No counters of the blocks for {HELPER_USER}:\n{listing}")
    return dropped


# The server.

def certificates():
    """An ephemeral CA and the server's certificate; nothing is added to a trust store."""
    def openssl(*args):
        sh("openssl", *args, timeout=60)
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256")
    openssl("req", "-x509", *key, "-days", "2", "-subj", "/CN=MasterVPN ephemeral CI CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(WORK / "ca.key"), "-out", str(WORK / "ca.pem"))
    openssl("req", "-new", *key, "-subj", "/CN=mastervpn-ci-server", "-keyout", str(WORK / "server.key"), "-out", str(WORK / "server.csr"))
    (WORK / "server.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                                     f"extendedKeyUsage=serverAuth\nsubjectAltName=IP:{SERVER}\n")
    openssl("x509", "-req", "-in", str(WORK / "server.csr"), "-CA", str(WORK / "ca.pem"), "-CAkey", str(WORK / "ca.key"),
            "-set_serial", "10", "-days", "2", "-sha256", "-extfile", str(WORK / "server.ext"), "-out", str(WORK / "server.pem"))


def start_peer():
    global peer, aliased
    if not aliased:
        sudo("ifconfig", "lo0", "alias", f"{SERVER}/32")
        aliased = True
    log = open(WORK / "peer.log", "ab")
    peer = subprocess.Popen([sys.executable, str(PEER), str(WORK), "password", SERVER, str(PORT), ASSIGNED, PEER_TUNNEL],
                            stdout=log, stderr=log)

    def listens():
        require(peer.poll() is None, f"The peer ended:\n{peer_log()}")
        return reachable(SERVER, PORT, wait=1)

    wait_for(listens, "the AnyConnect peer to listen", 20)


def stop_peer():
    global peer
    if peer is not None and peer.poll() is None:
        peer.kill()
        peer.wait(10)
    peer = None


def peer_log():
    log = WORK / "peer.log"
    return log.read_text(errors="replace") if log.exists() else ""


def sign_ins():
    """The passwords the peer was sent since the last look."""
    file = WORK / "sso/submitted"
    lines = file.read_text().splitlines() if file.exists() else []
    file.unlink(missing_ok=True)
    return [json.loads(line)["fields"].get("password") for line in lines]


# The controller.

def connect(destinations, password=PASSWORD):
    source = json.dumps({"format": "mastervpn-remote-access", "version": 1, "protocol": "AnyConnect", "server": SERVER,
                         "dnsServers": [], "mtu": None, "legacyCrypto": False,
                         "openconnect": {"port": PORT, "signIn": "password", "caCertificates": [(WORK / "ca.pem").read_text()]}})
    request = {"source": source, "allowBootstrapDns": False, "allowLegacyCrypto": False, "allowLan": False,
               "destinations": destinations, "domains": None, "dns": None, "username": USERNAME, "password": password}
    cli("connect-remote-access", "--profile-id", PROFILE_ID, "--revision", "1", stdin=json.dumps(request))


def start_daemon():
    global daemon, daemon_pid
    pid_file = WORK / f"daemon-{time.time_ns()}.pid"
    log = open(WORK / "daemon.log", "ab")
    daemon = subprocess.Popen(["sudo", "-n", "sh", "-c", f"echo $$ > {pid_file}; exec {SERVICE} macos-service"],
                              stdout=log, stderr=log)

    def answers():
        if daemon.poll() is not None:
            raise RuntimeError("The daemon exited during start.")
        try:
            return pid_file.exists() and cli("status")
        except RuntimeError:
            return False

    wait_for(answers, "the controller to answer", 30)
    daemon_pid = int(pid_file.read_text())
    return daemon_pid


def stop_daemon(pid, sig):
    sudo("kill", f"-{sig}", str(pid), check=False)
    wait_for(lambda: daemon.poll() is not None, "the daemon to exit", 20)


def install():
    sudo("install", "-d", "-o", "root", "-g", "wheel", "-m", "755", str(INSTALL))
    sudo("install", "-o", "root", "-g", "wheel", "-m", "755", str(BUILT_SERVICE), str(SERVICE))


def install_helper():
    """The helper's files and its user, as the package installs them; returns the user's number."""
    global helper_installed, user_created
    require(not HELPER.exists(), f"{HELPER} exists: this is no disposable Mac.")
    user_created = not sh("dscl", ".", "-read", f"/Users/{HELPER_USER}", "UniqueID", check=False).startswith("UniqueID:")
    helper_installed = True
    sudo("install", "-d", "-o", "root", "-g", "wheel", "-m", "755", str(HELPER.parent))
    sudo("ditto", str(STAGE), str(HELPER))
    sudo("sh", str(POSTINSTALL), "package", str(HELPER), "/")
    return int(sh("id", "-u", HELPER_USER))


def remove_helper():
    if helper_installed:
        sudo("rm", "-rf", str(HELPER), check=False)
        if user_created:
            for record in ("Users", "Groups"):
                sudo("dscl", ".", "-delete", f"/{record}/{HELPER_USER}", check=False)


def helpers(uid):
    return of_user(sh("ps", "-axo", "uid,pid,stat,command"), uid)


def the_helper(uid, cycle):
    found = helpers(uid)
    require(len(found) == 1 and all(command.startswith(str(HELPER)) for command in found.values()),
            f"{cycle}: expected one helper of UID {uid}, found {found}")
    return next(iter(found))


def pings(count=3):
    out = sh("ping", "-c", str(count), "-t", "10", PEER_TUNNEL, check=False, timeout=20)
    return f"{count} packets received" in out


def connected(cycle):
    state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 90)
    require(state["phase"] == "connected",
            f"{cycle}: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
    require(state["protection"] == "enforcing", f"{cycle}: protection {state['protection']}")
    return state


def disconnect(session, baseline_state, cycle, uid):
    cli("disconnect", "--session", session)
    state = wait_for(lambda: settled(("disconnected",)), "disconnect", 30)
    require(state["protection"] == "off" and not state["cleanupRequired"], f"{cycle} after disconnect: {state}")
    wait_for(lambda: not helpers(uid), f"every process of {HELPER_USER} to end", 4, 0.2)
    require(not anchor_rules(), f"{cycle}: the pf anchor still holds rules.")
    require(pf_state() == baseline_state, f"{cycle}: pf is {pf_state()}, was {baseline_state}.")
    require("No such key" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False), f"{cycle}: the DNS entry remains.")
    require(f"inet {ASSIGNED} " not in sh("ifconfig", "-a"), f"{cycle}: a utun still holds {ASSIGNED}.")
    note(f"{cycle}: disconnect", "protection off; helper, utun, rules, DNS and routes gone, pf restored")


def checks(cycle, uid, local, leak_before):
    """A session with everything selected."""
    tunnel = interface_for(PEER_TUNNEL)
    require(tunnel and tunnel.startswith("utun"), f"{cycle}: {PEER_TUNNEL} leaves by {tunnel}, not a utun.")
    require(f"inet {ASSIGNED} " in sh("ifconfig", tunnel), f"{cycle}: {tunnel} lacks {ASSIGNED}.")
    pid = the_helper(uid, cycle)
    note(f"{cycle}: helper", f"process {pid} of UID {uid} alone; {tunnel} holds {ASSIGNED}")
    rules = anchor_rules()
    require("block drop out quick all" in rules and f"on {tunnel}" in rules, f"{cycle}: guard rules:\n{rules}")
    fault = user_rules_fault(rules, uid)
    require(not fault, f"{cycle}: {fault}\n{rules}")
    note(f"{cycle}: pf guard", f"{HELPER_USER} may reach {SERVER} port {PORT}; all its other TCP and UDP is dropped straight after")
    published = sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False)
    require(PEER_TUNNEL in published, f"{cycle}: {PEER_TUNNEL} is not published:\n{published}")
    note(f"{cycle}: dns", f"{PEER_TUNNEL} published")
    require(pings(), f"{cycle}: no answer to three pings through the tunnel.")
    note(f"{cycle}: data", "3 echo replies from the peer through the helper")

    def counted():
        traffic = snapshot().get("statistics") or {}
        return min(int(traffic.get(way, 0)) for way in ("receivedBytes", "sentBytes")) >= 3 * 84

    wait_for(counted, f"{cycle}: both byte counters to hold the three pings", 20)
    if leak_before:
        require(not reachable(INTERNET_PROBE, 80, bind=local), f"{cycle}: a connection bypassed the tunnel and the guard.")
        note(f"{cycle}: leak attempt", "a connection bound to the physical interface was blocked")


def server_restart(uid):
    """The server is away for a few seconds and still knows the cookie."""
    pid = the_helper(uid, "server restart")
    stop_peer()
    time.sleep(3)
    start_peer()
    wait_for(lambda: pings(1), "a ping after the server's restart", 60)
    require(the_helper(uid, "server restart") == pid, "server restart: another helper process carries the session.")
    given = sign_ins()
    require(given == [PASSWORD], f"server restart: the server was sent {len(given)} sign-ins, expected 1.")
    note("server restart", f"process {pid} came back with its cookie; one sign-in in all")


def server_silent(uid):
    """The server stops for longer than dead peer detection takes, with its connections open."""
    pid = the_helper(uid, "silent server")
    sign_ins()
    peer.send_signal(signal.SIGSTOP)
    began = time.monotonic()
    try:
        state = wait_for(lambda: settled(("reconnecting", "failed")), "the silent server to be noticed", SILENCE_LIMIT)
        waited = time.monotonic() - began
    finally:
        peer.send_signal(signal.SIGCONT)
    require(state["phase"] == "reconnecting" and state["protection"] == "enforcing" and state["retryCount"] == 0,
            f"silent server: {state['phase']} failure={state.get('failure')} protection={state['protection']} retry={state['retryCount']}")
    connected("silent server")
    require(pings(1), "silent server: no answer to a ping after it went on.")
    require(the_helper(uid, "silent server") == pid, "silent server: another helper process carries the session.")
    given = sign_ins()
    require(not given, f"silent server: the server was sent {len(given)} more sign-ins.")
    note("silent server", f"reconnecting after {waited:.0f} s; process {pid} came back with its cookie")


def sends(user, kind, address, port):
    """Whether a program of `user`'s, or of ours, connects, or hands its datagram to the system."""
    program = ["/usr/bin/perl", "-e", PROBE, kind, address, str(port)]
    return subprocess.run([*(["sudo", "-n", "-u", user] if user else []), *program], capture_output=True, cwd="/", timeout=30).returncode == 0


def newly_dropped(uid, user, kind, address, port):
    """Whether the attempt succeeded, and the packets and bytes that the block of the helper's user dropped of it."""
    def now():
        return dropped_of_user(sudo("pfctl", "-a", ANCHOR, "-vsr"), uid)[kind]
    before = now()
    succeeded = sends(user, kind, address, port)
    return succeeded, tuple(after - earlier for after, earlier in zip(now(), before))


def confinement(uid, leak_before):
    """With one network selected, all else is open to other users, and closed to the helper's."""
    with socket.create_server(("::1", 0), family=socket.AF_INET6) as listener:
        require(sends(HELPER_USER, "tcp", "::1", listener.getsockname()[1]),
                f"confinement: {HELPER_USER} does not reach [::1], so nothing it fails to reach proves anything.")
    if not leak_before:
        note("confinement", f"SKIPPED: {INTERNET_PROBE} is not reachable from this runner")
        return
    for kind, port in (("tcp", 80), ("udp", 9)):
        succeeded, dropped = newly_dropped(uid, None, kind, INTERNET_PROBE, port)
        require(succeeded and dropped == (0, 0), f"confinement: an ordinary user gets no {kind} to {INTERNET_PROBE} either: "
                f"success {succeeded}, (packets, bytes) dropped {dropped}.")
    connected_out, dropped = newly_dropped(uid, HELPER_USER, "tcp", INTERNET_PROBE, 80)
    require(not connected_out and dropped[0] > 0, f"confinement: {HELPER_USER} and tcp to {INTERNET_PROBE} port 80: "
            f"connected {connected_out}, (packets, bytes) dropped {dropped}.")
    # Only the rule tells what became of a datagram. All of it, and nothing else, must be there.
    for address in (INTERNET_PROBE, PEER_TUNNEL):
        _, dropped = newly_dropped(uid, HELPER_USER, "udp", address, 9)
        require(dropped == (1, PROBE_DATAGRAM), f"confinement: {HELPER_USER} sent one datagram of {PROBE_DATAGRAM} bytes to {address} port 9, "
                f"and (packets, bytes) dropped are {dropped}.")
    note("confinement", f"as {HELPER_USER}: [::1] reached; TCP and UDP outside the selection and UDP into the tunnel dropped by its rules, "
         "which drop nothing of another user's")


def after_kill(pid, uid, baseline_state, cycle, stopped):
    """The daemon is killed. A helper that runs ends by itself. A stopped one cannot see its channel close, but
    macOS hangs up a stopped process group whose parent has gone. So another process of the user stands in for a
    helper that stays, which the next daemon must end."""
    connect(EVERYTHING)
    session = connected(cycle)["session"]["id"]
    helper = the_helper(uid, cycle)
    if stopped:
        sudo("kill", "-STOP", str(helper))
    stop_daemon(pid, "KILL")
    if stopped:
        time.sleep(3)
        helper_stayed = helper in helpers(uid)
        subprocess.Popen(["sudo", "-n", "-u", HELPER_USER, "/bin/sleep", "300"], cwd="/",
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for(lambda: any("sleep" in command for command in helpers(uid).values()), f"{cycle}: the stand-in to run", 5, 0.2)
    else:
        wait_for(lambda: not helpers(uid), f"{cycle}: the helper to end after its daemon", 5, 0.2)
    require("block drop out quick all" in anchor_rules(), f"{cycle}: the guard went with the daemon.")
    pid = start_daemon()
    require(not helpers(uid), f"{cycle}: the new daemon answers, and {helpers(uid)} still runs.")
    state = snapshot()
    require(state["cleanupRequired"] and state["phase"] == "failed" and state.get("failure") == "cleanupIncomplete"
            and state["session"]["id"] == session, f"{cycle}: after the restart: {state}")
    require("block drop out quick all" in anchor_rules(), f"{cycle}: the new daemon dropped the guard before Disconnect.")
    if stopped:
        ended = f"helper {helper} {'stayed' if helper_stayed else 'ended by itself'}; once the next daemon answered, no process of {HELPER_USER} was left"
    else:
        ended = f"helper {helper} ended without the next daemon"
    note(cycle, f"{ended}; the guard held")
    disconnect(session, baseline_state, cycle, uid)
    return pid


def refused(cycle, failure, password, baseline_state, uid):
    """An attempt that ends for good after one sign-in."""
    sign_ins()
    connect([TUNNEL_NETWORK], password)
    state = wait_for(lambda: settled(("failed", "disconnected", "connected")), "a refusal", 90)
    require(state.get("failure") == failure, f"{cycle}: {state['phase']} failure={state.get('failure')}, expected {failure}")
    given = sign_ins()
    require(given == [password], f"{cycle}: the server was sent {len(given)} sign-ins, expected 1.")
    note(cycle, f"{failure} after one sign-in")
    if state["phase"] != "disconnected":
        disconnect(state["session"]["id"], baseline_state, cycle, uid)


def missing(what):
    """Skips, or fails where AnyConnect is expected."""
    require("AnyConnect" not in os.environ.get("MASTERVPN_EXPECT_PROTOCOLS", "").split(), f"AnyConnect is expected, but {what}.")
    raise Skip(what)


def offered(status):
    """Returns if the daemon offers AnyConnect."""
    if "AnyConnect" in status.get("supportedProtocols", []):
        return
    reason = next((entry["reason"] for entry in status.get("unavailableProtocols", []) if entry["protocol"] == "AnyConnect"), None)
    # With the helper installed, a build that has the feature has no reason not to offer it.
    require(reason is None, f"The controller does not offer AnyConnect: {reason}")
    missing("this build does not offer AnyConnect")


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(BUILT_SERVICE.exists(), "Build with: cargo build -p mastervpn-service --bins")
    if not (STAGE / "openconnect-helper").exists():
        missing("the helper is not built (./packaging/macos/build-openconnect.sh)")
    baseline_state = pf_state()
    interface, local = physical_address()
    leak_before = reachable(INTERNET_PROBE, 80, bind=local)
    note("baseline", f"{interface} {local}; pf {baseline_state}; outbound reachable before: {leak_before}")
    install()
    uid = install_helper()
    pid = start_daemon()
    offered(cli("status"))
    note("serve", f"the daemon offers AnyConnect; {HELPER_USER} is UID {uid}")
    certificates()
    start_peer()
    note("peer", f"AnyConnect on {SERVER}:{PORT}")

    connect(EVERYTHING)
    session = connected("connect")["session"]["id"]
    checks("connect", uid, local, leak_before)
    server_restart(uid)
    disconnect(session, baseline_state, "connect", uid)
    require("the client said goodbye" in peer_log(), "connect: the server saw no logout.")
    note("logout", "the server saw it")

    connect([TUNNEL_NETWORK])
    session = connected("one network")["session"]["id"]
    require(pings(), "one network: no answer to three pings through the tunnel.")
    confinement(uid, leak_before)
    # Here, where this computer keeps its own network while the server is silent.
    server_silent(uid)
    disconnect(session, baseline_state, "one network", uid)

    pid = after_kill(pid, uid, baseline_state, "sigkill", stopped=False)
    pid = after_kill(pid, uid, baseline_state, "sigkill, helper stopped", stopped=True)

    refused("wrong password", "authenticationRejected", "wrong-password", baseline_state, uid)
    (WORK / "sso/terms").write_text("X-CSTP-Content-Encoding: lzs\n")
    refused("forced compression", "unsupportedConfiguration", PASSWORD, baseline_state, uid)
    require("the server switched on compression" in sudo("tail", "-n", "40", SERVICE_LOG), "forced compression: the log does not say so.")

    stop_daemon(pid, "TERM")
    note("shutdown", "SIGTERM")


def restore():
    """Always puts the machine back. Only the processes this script started."""
    if daemon is not None and daemon.poll() is None and daemon_pid:
        sudo("kill", "-TERM", str(daemon_pid), check=False)
        time.sleep(2)
    if SERVICE.exists():
        sudo(str(SERVICE), "macos-restore-networking", check=False)
    stop_peer()
    if aliased:
        sudo("ifconfig", "lo0", "-alias", SERVER, check=False)
    remove_helper()
    sudo("rm", "-rf", str(INSTALL), check=False)


def run():
    try:
        main()
        code = 0
    except Skip as reason:
        note("SKIPPED", str(reason))
        code = 0
    except Exception as error:  # noqa: BLE001
        print(f"[FAILED] {error}", file=sys.stderr, flush=True)
        print(f"--- pf ---\n{sudo('pfctl', '-a', ANCHOR, '-vsr', check=False)}\n--- processes ---\n"
              f"{sh('ps', '-axo', 'uid,pgid,pid,stat,command', check=False)[-3000:]}", flush=True)
        code = 1
    finally:
        restore()
    for name in ("daemon.log", "peer.log"):
        log = WORK / name
        if log.exists():
            print(f"--- {name} ---\n" + log.read_text(errors="replace")[-4000:], flush=True)
    print("--- service.log ---\n" + sudo("tail", "-n", "80", SERVICE_LOG, check=False), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write("| step | result |\n| --- | --- |\n")
            for name, detail in report:
                out.write(f"| {name} | {detail.splitlines()[0] if detail else ''} |\n")
            if code:
                out.write("| **FAILED** | see the log |\n")
    shutil.rmtree(WORK, ignore_errors=True)
    return code


if __name__ == "__main__":
    sys.exit(run())
