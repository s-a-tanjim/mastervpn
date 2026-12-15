#!/usr/bin/env python3
"""End-to-end smoke test of the macOS LaunchDaemon on a disposable Mac.

Run from the repository root after `cargo build -p mastervpn-service --bins --examples`,
as an ordinary user with passwordless sudo (a hosted CI runner). It changes the
machine's real routes, DNS and pf rules, and puts them back; do not run it on a
Mac you use. A local WireGuard peer on 127.0.0.1 stands in for a server, so no
packet leaves the machine except the leak attempts, which must be blocked.

It proves that the mechanisms work on a real macOS kernel: utun creation,
routes, the pf anchor, scutil DNS, the Unix socket, SIGKILL recovery and
cleanup. It does not prove anything about sleep and wake, Wi-Fi changes,
Gatekeeper, upgrades or a reboot.
"""
import json, os, pathlib, signal, socket, subprocess, sys, tempfile, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
SERVICE, PEER = TARGET / "mastervpn-service", TARGET / "examples" / "macos_peer"
SOCKET = pathlib.Path("/var/run/mastervpn/control.sock")
ANCHOR = "com.apple/250.mastervpn"
# A public, always-reachable host is needed because documentation ranges are unroutable.
INTERNET_PROBE = "1.1.1.1"
ROUTE_PROBE = "8.8.8.8"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mastervpn-smoke-"))
report = []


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


def session_active():
    """The installer's check: 0 idle, 1 a session holds networking, else unknown."""
    return subprocess.run(["sudo", "-n", str(SERVICE), "macos-session-active"],
                          capture_output=True, timeout=30).returncode


def snapshot():
    status = cli("status")
    return status.get("connection", status)


def settled(phases):
    state = snapshot()
    return state if state["phase"] in phases else None


def wait_for(predicate, what, seconds=60):
    deadline, last = time.time() + seconds, None
    while time.time() < deadline:
        last = predicate()
        if last:
            return last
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
    # The address of the interface that carries the default route.
    gateway = sh("route", "-n", "get", "default")
    interface = next(l.split(":")[1].strip() for l in gateway.splitlines() if l.strip().startswith("interface:"))
    for line in sh("ifconfig", interface).splitlines():
        words = line.split()
        if words[:1] == ["inet"]:
            return interface, words[1]
    raise RuntimeError("No IPv4 address on the default interface.")


def anchor_rules():
    """The anchor's rules as pf lists them. stdout only: pfctl writes notices
    (such as missing ALTQ support) to stderr even for an empty anchor."""
    done = subprocess.run(["sudo", "-n", "pfctl", "-a", ANCHOR, "-sr"],
                          capture_output=True, text=True, timeout=30)
    return done.stdout.strip()


def pf_state():
    """Enabled or Disabled. The status line also carries how long pf has been
    in that state once it has changed since boot, so it is not compared whole."""
    words = pf_status().split()
    return words[1] if len(words) > 1 else "?"


def pf_status():
    return next((l for l in sudo("pfctl", "-s", "info", check=False).splitlines() if l.startswith("Status:")), "Status: ?")


def tunnel_packets_out(interface):
    """Packets the host has sent into the tunnel: the first (link) row of netstat."""
    rows = sh("netstat", "-I", interface, "-b", "-n").splitlines()[1:]
    return int(rows[0].split()[-5])


def interface_for(address):
    out = sh("route", "-n", "get", address, check=False)
    return next((l.split(":")[1].strip() for l in out.splitlines() if l.strip().startswith("interface:")), None)


def dns_published():
    return "No such key" not in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False) \
        and "198.51.100.1" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False)


daemon = None
daemon_pid = None
peer = None


def start_daemon():
    global daemon, daemon_pid
    # A fresh PID file and a real answer: after SIGKILL the old socket file and
    # PID file are still there, and say nothing about the new process.
    pid_file = WORK / f"daemon-{time.time_ns()}.pid"
    log = open(WORK / "daemon.log", "ab")
    daemon = subprocess.Popen(
        ["sudo", "-n", "sh", "-c", f'echo $$ > {pid_file}; exec {SERVICE} macos-service'],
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


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(SERVICE.exists() and PEER.exists(), "Build with: cargo build -p mastervpn-service --bins --examples")
    baseline_pf = pf_status()
    baseline_state = pf_state()
    baseline_dns = sh("scutil", "--dns")
    interface, local = physical_address()
    leak_before = reachable(INTERNET_PROBE, 80, bind=local)
    note("baseline", f"{interface} {local}; pf {baseline_pf}; outbound reachable before: {leak_before}")

    global peer
    profile = WORK / "client.conf"
    peer = subprocess.Popen([str(PEER), "51820", str(profile)], stdout=subprocess.PIPE, text=True)
    require(peer.stdout.readline().strip() == "ready", "The test peer did not start.")
    note("peer", "WireGuard peer listening on 127.0.0.1:51820")

    pid = start_daemon()
    state = snapshot()
    require(state["phase"] == "disconnected" and state["protection"] == "off", f"Initial state: {state}")
    status = cli("status")
    require("WireGuard" in status.get("supportedProtocols", []), f"Protocols: {status.get('supportedProtocols')}")
    note("serve", "the daemon answers status over the Unix socket")
    require(session_active() == 0, "The installer check reports a session before any connect.")
    # An ordinary user may read Status. Whether the runner's shell counts as
    # the console session is recorded, not required: a hosted runner may have none.
    sh(str(SERVICE), "status")
    console = sudo("scutil", stdin="show State:/Users/ConsoleUser\nquit\n", check=False)
    attempt = sh(str(SERVICE), "disconnect", "--session", str(uuid.uuid4()), check=False)
    note("ordinary user", "status allowed; a disconnect was "
         + ("refused" if "permission" in attempt.lower() else f"answered: {attempt[:120]}"))
    print("--- console sessions ---\n" + console[:1500], flush=True)

    profile_id = str(uuid.uuid4())
    for cycle in ("connect", "reconnect"):
        out = cli("connect", "--profile-id", profile_id, "--revision", "1", stdin=profile.read_text())
        session = (out.get("connection", out)["session"] or {}).get("id")
        state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 90)
        require(state["phase"] == "connected", f"{cycle}: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
        require(state["protection"] == "enforcing", f"{cycle}: protection {state['protection']}")
        session = state["session"]["id"]
        stats = state.get("statistics") or {}
        note(f"{cycle}: connected", f"handshake {stats.get('handshake')}")

        tunnel = interface_for(ROUTE_PROBE)
        require(tunnel and tunnel.startswith("utun"), f"Internet traffic leaves by {tunnel}, not a utun.")
        note(f"{cycle}: routes", f"{ROUTE_PROBE} via {tunnel}")
        rules = anchor_rules()
        require("block drop out quick all" in rules and f"on {tunnel}" in rules, f"Guard rules:\n{rules}")
        note(f"{cycle}: pf guard", f"{len(rules.splitlines())} rules; {pf_status()}")
        print(f"--- {cycle}: guard rules ---\n{rules}", flush=True)
        # With no local networks passed, pfctl's optimizer drops the off-tunnel
        # DNS block as a subset of the final block; the leak check covers it.
        require(session_active() == 1, "The installer check does not see the connected session.")
        # A sibling anchor sorting before ours that passes with quick would win.
        siblings = [line.strip() for line in sudo("pfctl", "-a", "com.apple", "-sA", check=False).splitlines()
                    if line.strip().startswith("com.apple/") and line.strip() != ANCHOR]
        passing = [name for name in siblings
                   if any("pass" in rule and "quick" in rule
                          for rule in sudo("pfctl", "-a", name, "-sr", check=False).splitlines())]
        note(f"{cycle}: other com.apple anchors", f"{len(siblings)}; quick pass rules in: {', '.join(passing) or 'none'}")
        require(dns_published(), "The tunnel DNS entry is not published.")
        dns = sh("scutil", "--dns")
        first = dns.split("resolver #2")[0]
        note(f"{cycle}: dns", "tunnel resolver is #1" if "198.51.100.1" in first else "published, but NOT resolver #1")
        print(dns[:1500], flush=True)
        # A name lookup should go to the tunnel's resolver, through the tunnel.
        before = tunnel_packets_out(tunnel)
        try:
            sh("dscacheutil", "-q", "host", "-a", "name", "dns-probe.invalid", check=False, timeout=25)
        except subprocess.TimeoutExpired:
            pass
        sent = tunnel_packets_out(tunnel) - before
        note(f"{cycle}: dns via tunnel", f"{sent} packets went into {tunnel} during a lookup" if sent > 0
             else "NO packets went into the tunnel during a lookup")
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "A connection bypassed the tunnel and the guard.")
            note(f"{cycle}: leak attempt", "a connection bound to the physical interface was blocked")

        if cycle == "connect":
            # SIGKILL keeps protection and the journal; a restart offers the session back.
            stop_daemon(pid, "KILL")
            require("block drop out quick all" in anchor_rules(), "SIGKILL discarded the guard.")
            if leak_before:
                require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic leaked after the daemon was killed.")
            require(session_active() == 1, "The installer check does not see the retained guard.")
            note("sigkill", "the guard survives and still blocks")
            pid = start_daemon()
            state = snapshot()
            require(state["cleanupRequired"] and state["phase"] == "failed" and state["protection"] == "degraded"
                    and state.get("failure") == "cleanupIncomplete", f"After restart: {state}")
            require(state["session"]["id"] == session, "The restarted daemon lost the session identity.")
            note("recovery", "the restarted daemon offers the retained session")

        cli("disconnect", "--session", session)
        state = wait_for(lambda: settled(("disconnected",)), "disconnect", 30)
        require(state["protection"] == "off" and not state["cleanupRequired"], f"After disconnect: {state}")
        left = anchor_rules()
        require(not left, f"The pf anchor still holds rules:\n{left}")
        require(pf_state() == baseline_state, f"pf is {pf_status()}, was {baseline_pf}.")
        require("No such key" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False), "The DNS entry remains.")
        require(sh("scutil", "--dns").count("198.51.100.1") == 0, "The tunnel resolver remains.")
        require(not (interface_for(ROUTE_PROBE) or "").startswith("utun"), "A tunnel route remains.")
        require(session_active() == 0, "The installer check still reports a session after disconnect.")
        note(f"{cycle}: disconnect", "protection off, rules/DNS/routes removed, pf restored")
        if leak_before:
            require(reachable(INTERNET_PROBE, 80, bind=local), "Connectivity did not return after disconnect.")

    stop_daemon(pid, "TERM")
    require(not SOCKET.exists(), "The socket was left behind.")
    note("shutdown", "SIGTERM removes the socket")


try:
    main()
    code = 0
except Exception as error:  # noqa: BLE001
    print(f"[FAILED] {error}", file=sys.stderr, flush=True)
    code = 1
finally:
    # Always put the machine back, whatever failed above.
    # Only the processes this script started, by PID.
    if daemon is not None and daemon.poll() is None and daemon_pid:
        sudo("kill", "-TERM", str(daemon_pid), check=False)
        time.sleep(2)
    sudo(str(SERVICE), "macos-restore-networking", check=False)
    if peer is not None and peer.poll() is None:
        peer.terminate()
    log = WORK / "daemon.log"
    if log.exists():
        print("--- daemon output ---\n" + log.read_text()[-4000:], flush=True)
    service_log = "/Library/Logs/MasterVPN/service.log"
    print("--- service.log ---\n" + sudo("tail", "-n", "80" if code else "30", service_log, check=False), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write("| step | result |\n| --- | --- |\n")
            for name, detail in report:
                out.write(f"| {name} | {detail} |\n")
            if code:
                out.write("| **FAILED** | see the log |\n")
sys.exit(code)
