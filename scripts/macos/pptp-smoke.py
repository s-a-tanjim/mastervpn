#!/usr/bin/env python3
"""End-to-end PPTP smoke test of the macOS LaunchDaemon on a disposable Mac.

Run from the repository root as an ordinary user with passwordless sudo (a
hosted CI runner), after:

    cargo build -p mastervpn-service --bins --locked
    cargo build -p mastervpn-pptp --example pptp_peer --features test-peer --locked

It changes the machine's real routes, DNS and pf rules, and puts them back; do
not run it on a Mac you use. The crate's own test peer stands in for a server:
it listens on an lo0 alias (profiles refuse loopback servers) and answers
pings to its tunnel address itself, so a ping is a real round trip through
MPPE and GRE. Addresses are in 198.18.0.0/15, a range reserved for tests.

Cases: connect, the utun and its routes, the guard passing only TCP 1723 and
GRE to the server, DNS from IPCP and a replacement server instead, a ping
through the tunnel, a blocked leak, SIGKILL recovery, a clean disconnect and
a wrong password.
"""
import json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
BUILT_SERVICE = TARGET / "mastervpn-service"
PEER = TARGET / "examples" / "pptp_peer"
ANCHOR = "com.apple/250.mastervpn"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
SERVER = "198.18.202.1"
PEER_TUNNEL, ASSIGNED, PEER_DNS = "198.18.201.1", "198.18.201.2", "198.18.201.53"
# A replacement server the user chose in place of the one from IPCP.
REPLACEMENT_DNS = "198.18.201.54"
# A reserved documentation domain that really serves pages, looked up at start,
# before any guard exists. Unresolvable: an unroutable address skips the leak checks.
try:
    INTERNET_PROBE = socket.gethostbyname("example.com")
except OSError:
    INTERNET_PROBE = "192.0.2.1"
USERNAME, PASSWORD = "mastervpn-ci-user", "ephemeral-ci-password"
PROFILE_ID = str(uuid.uuid4())
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mastervpn-pptp-smoke-"))
INSTALL = pathlib.Path("/private/var/tmp") / f"mastervpn-pptp-smoke-{uuid.uuid4().hex[:8]}"
SERVICE = INSTALL / "mastervpn-service"
report = []
daemon = daemon_pid = peer = None
aliased = False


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


def wait_for(predicate, what, seconds=60):
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = predicate()
        if found:
            return found
        time.sleep(1)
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


def guards_address(rules, tunnel, address):
    """Packets for the tunnel's address are dropped on every other link, and
    the tunnel's states are bound to it, so none lets such a packet past."""
    lines = [" ".join(line.split()) for line in rules.splitlines()]
    return (any(line.startswith(f"block drop in quick on ! {tunnel} ") and line.endswith(f" to {address}")
                for line in lines)
            and any(line.startswith(f"pass out quick on {tunnel} all ") and "if-bound" in line for line in lines))


def anchor_rules():
    done = subprocess.run(["sudo", "-n", "pfctl", "-a", ANCHOR, "-sr"], capture_output=True, text=True, timeout=30)
    return done.stdout.strip()


def pf_state():
    line = next((l for l in sudo("pfctl", "-s", "info", check=False).splitlines() if l.startswith("Status:")), "Status: ?")
    words = line.split()
    return words[1] if len(words) > 1 else "?"


def start_peer():
    """The test peer on an lo0 alias, as root for its raw GRE socket."""
    global peer, aliased
    sudo("ifconfig", "lo0", "alias", f"{SERVER}/32")
    aliased = True
    log = open(WORK / "peer.log", "ab")
    peer = subprocess.Popen(["sudo", "-n", str(PEER), SERVER, USERNAME, PASSWORD, PEER_TUNNEL, ASSIGNED, PEER_DNS],
                            stdout=log, stderr=log)
    wait_for(lambda: "listening" in (WORK / "peer.log").read_text(errors="replace"), "the PPTP peer to listen", 20)


def stop_peer():
    global peer, aliased
    if peer is not None and peer.poll() is None:
        sudo("kill", "-TERM", str(peer.pid), check=False)
        try:
            peer.wait(10)
        except subprocess.TimeoutExpired:
            pass
    peer = None
    if aliased:
        sudo("ifconfig", "lo0", "-alias", SERVER, check=False)
        aliased = False


def connect(password=PASSWORD, dns=None):
    source = json.dumps({"format": "mastervpn-remote-access", "version": 1, "protocol": "PPTP", "server": SERVER,
                         "dnsServers": [], "mtu": None, "legacyCrypto": False})
    request = {"source": source, "allowBootstrapDns": False, "allowLegacyCrypto": True, "allowLan": False,
               "destinations": ["0.0.0.0/0", "::/0"], "domains": None, "dns": dns,
               "username": USERNAME, "password": password}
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


def connected(cycle):
    state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 90)
    require(state["phase"] == "connected",
            f"{cycle}: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
    require(state["protection"] == "enforcing", f"{cycle}: protection {state['protection']}")
    return state


def disconnect(session, baseline_state, cycle):
    cli("disconnect", "--session", session)
    state = wait_for(lambda: settled(("disconnected",)), "disconnect", 30)
    require(state["protection"] == "off" and not state["cleanupRequired"], f"{cycle} after disconnect: {state}")
    require(not anchor_rules(), f"{cycle}: the pf anchor still holds rules.")
    require(pf_state() == baseline_state, f"{cycle}: pf is {pf_state()}, was {baseline_state}.")
    require("No such key" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False), f"{cycle}: the DNS entry remains.")
    require(not (interface_for(PEER_TUNNEL) or "").startswith("utun"), f"{cycle}: a tunnel route remains.")
    note(f"{cycle}: disconnect", "protection off, rules, DNS and routes removed, pf restored")


def checks(cycle, local, leak_before, resolver=PEER_DNS):
    tunnel = interface_for(PEER_TUNNEL)
    require(tunnel and tunnel.startswith("utun"), f"{cycle}: {PEER_TUNNEL} leaves by {tunnel}, not a utun.")
    require(f"inet {ASSIGNED} " in sh("ifconfig", tunnel), f"{cycle}: {tunnel} lacks {ASSIGNED}.")
    note(f"{cycle}: link", f"{tunnel} holds {ASSIGNED}; the selection routes through it")
    rules = anchor_rules()
    require("block drop out quick all" in rules and f"on {tunnel}" in rules, f"{cycle}: guard rules:\n{rules}")
    require(any("proto tcp" in r and SERVER in r and "1723" in r for r in rules.splitlines()),
            f"{cycle}: the guard does not pass TCP 1723 to the server:\n{rules}")
    require(any("proto gre" in r and SERVER in r for r in rules.splitlines()),
            f"{cycle}: the guard does not pass GRE to the server:\n{rules}")
    require(guards_address(rules, tunnel, ASSIGNED), f"{cycle}: no rule keeps other links from {ASSIGNED}:\n{rules}")
    note(f"{cycle}: pf guard", f"{len(rules.splitlines())} rules, TCP 1723 and GRE to {SERVER}")
    published = sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False)
    require(resolver in published, f"{cycle}: {resolver} is not published:\n{published}")
    other = PEER_DNS if resolver != PEER_DNS else REPLACEMENT_DNS
    require(other not in published, f"{cycle}: {other} is published too:\n{published}")
    note(f"{cycle}: dns", f"{resolver} published")
    ping = sh("ping", "-c", "3", "-t", "10", PEER_TUNNEL, check=False, timeout=20)
    require(" 0.0% packet loss" in ping or "3 packets received" in ping, f"{cycle}: ping through the tunnel:\n{ping}")
    note(f"{cycle}: data", "3 echo replies from the peer through MPPE and GRE")
    if leak_before:
        require(not reachable(INTERNET_PROBE, 80, bind=local), f"{cycle}: a connection bypassed the tunnel and the guard.")
        note(f"{cycle}: leak attempt", "a connection bound to the physical interface was blocked")


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(BUILT_SERVICE.exists(), "Build with: cargo build -p mastervpn-service --bins")
    require(PEER.exists(), "Build with: cargo build -p mastervpn-pptp --example pptp_peer --features test-peer")
    baseline_state = pf_state()
    interface, local = physical_address()
    leak_before = reachable(INTERNET_PROBE, 80, bind=local)
    note("baseline", f"{interface} {local}; pf {baseline_state}; outbound reachable before: {leak_before}")
    install()
    start_peer()
    note("peer", f"PPTP on {SERVER}:1723")

    pid = start_daemon()
    status = cli("status")
    require("PPTP" in status.get("supportedProtocols", []), f"Protocols: {status.get('supportedProtocols')}")
    require("dnsServers" in status.get("supportedFeatures", []), f"Features: {status.get('supportedFeatures')}")
    note("serve", "the daemon offers PPTP and replacement DNS servers")

    connect()
    state = connected("connect")
    session = state["session"]["id"]
    checks("connect", local, leak_before)

    stop_daemon(pid, "KILL")
    require("block drop out quick all" in anchor_rules(), "SIGKILL discarded the guard.")
    if leak_before:
        require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic leaked after the daemon was killed.")
    note("sigkill", "the guard survives and still blocks")
    pid = start_daemon()
    state = snapshot()
    require(state["cleanupRequired"] and state["phase"] == "failed" and state.get("failure") == "cleanupIncomplete",
            f"After restart: {state}")
    require(state["session"]["id"] == session, "The restarted daemon lost the session identity.")
    note("recovery", "the restarted daemon offers the retained PPTP session")
    disconnect(session, baseline_state, "recovery")

    # Again, with a replacement for the server's DNS.
    connect(dns={"split": False, "blockAppDns": False, "servers": [REPLACEMENT_DNS]})
    state = connected("reconnect")
    checks("reconnect", local, leak_before, resolver=REPLACEMENT_DNS)
    disconnect(state["session"]["id"], baseline_state, "reconnect")

    connect(password="wrong-password")
    state = wait_for(lambda: settled(("failed", "disconnected", "reconnecting")), "a refusal", 90)
    require(state.get("failure") == "authenticationRejected", f"wrong password: {state}")
    note("wrong password", "authenticationRejected")
    if state["phase"] != "disconnected":
        disconnect(state["session"]["id"], baseline_state, "wrong password")

    stop_daemon(pid, "TERM")
    note("shutdown", "SIGTERM")


try:
    main()
    code = 0
except Exception as error:  # noqa: BLE001
    print(f"[FAILED] {error}", file=sys.stderr, flush=True)
    code = 1
finally:
    # Always put the machine back. Only the processes this script started.
    if daemon is not None and daemon.poll() is None and daemon_pid:
        sudo("kill", "-TERM", str(daemon_pid), check=False)
        time.sleep(2)
    if SERVICE.exists():
        sudo(str(SERVICE), "macos-restore-networking", check=False)
    stop_peer()
    sudo("rm", "-rf", str(INSTALL), check=False)
    for name in ("daemon.log", "peer.log"):
        log = WORK / name
        if log.exists():
            print(f"--- {name} ---\n" + log.read_text(errors="replace")[-4000:], flush=True)
    print("--- service.log ---\n" + sudo("tail", "-n", "80", "/Library/Logs/MasterVPN/service.log", check=False), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write("| step | result |\n| --- | --- |\n")
            for name, detail in report:
                out.write(f"| {name} | {detail.splitlines()[0] if detail else ''} |\n")
            if code:
                out.write("| **FAILED** | see the log |\n")
    shutil.rmtree(WORK, ignore_errors=True)
sys.exit(code)
