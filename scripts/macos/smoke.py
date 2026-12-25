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
LOCKDOWN_ANCHOR = "com.apple/251.mastervpn.lockdown"
# A reserved documentation domain that really serves pages, looked up at start,
# before any guard exists. Unresolvable: an unroutable address skips the leak checks.
try:
    INTERNET_PROBE = socket.gethostbyname("example.com")
except OSError:
    INTERNET_PROBE = "192.0.2.1"
# Only looked up in the routing table, never sent to.
ROUTE_PROBE = "203.0.113.7"
# The client addresses in the test peer's profile (crates/service/examples).
CLIENT_V4, CLIENT_V6 = "198.51.100.2", "2001:db8::2"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
# The DNS forwarder's lo0 alias, and what the peer's DNS server answers.
FORWARDER = "127.77.77.53"
PEER_ANSWER = "198.18.77.1"
# Routed by the test itself, as another program would.
FOREIGN_HOST = "198.18.77.9"
STATE = "/Library/Application Support/MasterVPN"
DNS_LOG = None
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


def anchor_rules(anchor=ANCHOR):
    """The anchor's rules as pf lists them. stdout only: pfctl writes notices
    (such as missing ALTQ support) to stderr even for an empty anchor."""
    done = subprocess.run(["sudo", "-n", "pfctl", "-a", anchor, "-sr"],
                          capture_output=True, text=True, timeout=30)
    return done.stdout.strip()


def guards_address(rules, tunnel, address):
    """Packets for the tunnel's address are dropped on every other link, and
    the tunnel's states are bound to it, so none lets such a packet past."""
    lines = [" ".join(line.split()) for line in rules.splitlines()]
    return (any(line.startswith(f"block drop in quick on ! {tunnel} ") and line.endswith(f" to {address}")
                for line in lines)
            and any(line.startswith(f"pass out quick on {tunnel} all ") and "if-bound" in line for line in lines))


def dropped_for(tunnel, address):
    """Packets the anchor's rule for the tunnel's address has dropped."""
    lines = sudo("pfctl", "-a", ANCHOR, "-vsr", check=False).splitlines()
    for rule, counters in zip(lines, lines[1:]):
        if f"block drop in quick on ! {tunnel} " in rule and rule.rstrip().endswith(f" to {address}"):
            words = counters.split()
            return int(words[words.index("Packets:") + 1])
    raise RuntimeError(f"No counters for {address}:\n" + "\n".join(lines))


def connects(family, address):
    """Whether a TCP connection to a listener of ours on the address is made."""
    with socket.socket(family) as listener, socket.socket(family) as probe:
        listener.bind((address, 0))
        listener.listen()
        probe.settimeout(4)
        try:
            probe.connect(listener.getsockname()[:2])
            return True
        except OSError:
            return False


def datagrams_into(tunnel, family, address, count):
    """How many packets went into the tunnel while `count` datagrams were sent
    to the address, and the first error of sending. `count` is to be far above
    what else this Mac sends meanwhile."""
    before, error = tunnel_packets_out(tunnel), None
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        for _ in range(count):
            try:
                probe.sendto(b"mastervpn-ci", (address, 9))
            except OSError as refused:
                error = error or refused
    deadline = time.time() + 3
    while (sent := tunnel_packets_out(tunnel) - before) < count and time.time() < deadline:
        time.sleep(0.2)
    return sent, error


def print_address_facts(cycle, tunnel, flag, address):
    """What decides why the Mac's own packets to the address went nowhere."""
    states = [line for line in sudo("pfctl", "-ss", check=False).splitlines() if address in line]
    for what, text in ((f"route to {address}", sh("route", "-n", "get", flag, address, check=False)),
                       (f"ifconfig {tunnel}", sh("ifconfig", tunnel, check=False)),
                       (f"packets of {tunnel}", sh("netstat", "-I", tunnel, "-b", "-n", check=False)),
                       ("guard counters", sudo("pfctl", "-a", ANCHOR, "-vsr", check=False)),
                       (f"pf states of {address}", "\n".join(states) or "none")):
        print(f"--- {cycle}: {what} ---\n{text}", flush=True)


def own_address(cycle, tunnel, rules):
    """The guard keeps other links from the tunnel's addresses and leaves the
    Mac's own traffic to them alone. XNU hands that traffic to the utun, IPv6
    too although its route names lo0 (nd6_output_list sends on the address's
    interface), and only the peer could return it. So it must arrive or go
    into the tunnel, and the address's rule must not have dropped any."""
    datagrams = 50
    for address, family, flag in ((CLIENT_V4, socket.AF_INET, "-inet"), (CLIENT_V6, socket.AF_INET6, "-inet6")):
        require(guards_address(rules, tunnel, address), f"{cycle}: no rule keeps other links from {address}:\n{rules}")
        route = sh("route", "-n", "get", flag, address, check=False)
        via = next((l.split(":")[1].strip() for l in route.splitlines() if l.strip().startswith("interface:")), None)
        reached = connects(family, address)
        sent, error = (0, None) if reached else datagrams_into(tunnel, family, address, datagrams)
        outcome = "reached" if reached else f"NOT reached; {sent} packets went into {tunnel} for {datagrams} datagrams"
        if error:
            outcome += f"; sending failed: {error}"
        dropped = dropped_for(tunnel, address)
        if dropped or not (reached or sent >= datagrams):
            print_address_facts(cycle, tunnel, flag, address)
        require(dropped == 0, f"{cycle}: the guard dropped {dropped} of this Mac's own packets to {address} (route via {via}): {outcome}.")
        require(reached or sent >= datagrams, f"{cycle}: this Mac's own packets to {address} are lost (route via {via}): {outcome}.")
        held = next((line.strip() for line in sh("ifconfig", tunnel).splitlines() if address in line.split()), "not listed")
        note(f"{cycle}: own address", f"{address}, route via {via}: {outcome}; the guard dropped none; ifconfig: {held}")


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
    # With -b the last columns are Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll.
    return int(rows[0].split()[-4])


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


def peer_asked(name):
    return DNS_LOG.exists() and name in DNS_LOG.read_text().split()


def lookup(name):
    """Addresses the system resolver returns for `name`, through mDNSResponder."""
    try:
        out = sh("dscacheutil", "-q", "host", "-a", "name", name, check=False, timeout=25)
    except subprocess.TimeoutExpired:
        return []
    return [line.split(":", 1)[1].strip() for line in out.splitlines() if line.startswith("ip_address:")]


def own_resolver():
    """This Mac's own first DNS server, as scutil lists it, not ours."""
    for line in sh("scutil", "--dns").splitlines():
        if line.strip().startswith("nameserver["):
            server = line.split(":", 1)[1].strip()
            if server not in (FORWARDER, "198.51.100.1"):
                return server
    return None


def table(name):
    # pfctl also prints ALTQ notices; only the addresses count.
    out = subprocess.run(["sudo", "-n", "pfctl", "-a", ANCHOR, "-t", name, "-T", "show"],
                         capture_output=True, text=True, timeout=30).stdout
    return out.split()


def host_route(address):
    """The interface of a host route to `address`, if there is one."""
    for line in sh("netstat", "-rn", "-f", "inet").splitlines():
        words = line.split()
        if len(words) >= 4 and words[0] == address and "H" in words[2]:
            return words[3]
    return None


def retry_keeps_learned_routes(session):
    """A silent peer ends the attempt; the guarded retry inside the session
    must route the addresses learned before it again (the kernel removed the
    old utun's routes). Takes about four minutes: the handshake must expire."""
    os.kill(peer.pid, signal.SIGSTOP)
    try:
        deadline = time.time() + 330
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            while snapshot()["phase"] != "reconnecting":
                require(time.time() < deadline, f"No retry after the peer went silent: {snapshot()}")
                # Traffic waiting for a handshake is what marks the peer lost.
                probe.sendto(b"mastervpn-ci", ("198.51.100.7", 9))
                time.sleep(2)
    finally:
        os.kill(peer.pid, signal.SIGCONT)
    note("names: retry", "the silent peer ended the attempt; retrying in the same session")
    state = wait_for(lambda: settled(("connected", "failed", "disconnected")), "the retry to connect", 120)
    require(state["phase"] == "connected" and state["session"]["id"] == session,
            f"After the retry: {state['phase']} failure={state.get('failure')}")
    require(PEER_ANSWER in table("mvpn_tunnel"), f"mvpn_tunnel after the retry: {table('mvpn_tunnel')}")
    via = host_route(PEER_ANSWER)
    require(via and via.startswith("utun"), f"After the retry {PEER_ANSWER} leaves by {via}")
    note("names: retry", f"reconnected; the learned {PEER_ANSWER} is routed via {via} again")


def names_cycle(profile_id, profile, local, leak_before):
    """Split DNS, blocking app DNS and a tunnel rule: the forwarder is the
    tunnel's DNS, the VPN's names and ruled names go to the peer, other names
    to this Mac's own server, and DNS-over-HTTPS hosts get no answer."""
    features = cli("status").get("supportedFeatures", [])
    require(all(feature in features for feature in ("nameRules", "splitDns", "blockAppDns")),
            f"Features: {features}")
    resolver = own_resolver()
    cli("connect", "--profile-id", profile_id, "--revision", "1",
        "--destination", "198.51.100.0/24", "--tunnel-name", "ruled.example",
        "--split-dns", "--block-app-dns", stdin=profile.read_text())
    state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 90)
    require(state["phase"] == "connected", f"names: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
    session = state["session"]["id"]
    entry = sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False)
    require(FORWARDER in entry and "198.51.100.1" not in entry, f"Published DNS:\n{entry}")
    require(f"inet {FORWARDER} " in sh("ifconfig", "lo0"), "The forwarder's lo0 alias is missing.")
    rules = anchor_rules()
    require("<mvpn_dns>" in rules and "<mvpn_tunnel>" in rules and "<mvpn_direct>" in rules, f"Guard rules:\n{rules}")
    print(f"--- names: guard rules ---\n{rules}", flush=True)
    dns_table = sudo("pfctl", "-a", ANCHOR, "-t", "mvpn_dns", "-T", "show", check=False)
    note("names: connected", f"forwarder published; own resolver {resolver}; table mvpn_dns: {dns_table.split()}")

    # The VPN's own names go to the peer through the tunnel.
    answers = lookup("host.corp.example")
    require(PEER_ANSWER in answers and peer_asked("host.corp.example"),
            f"host.corp.example: {answers}; peer asked: {peer_asked('host.corp.example')}")
    note("names: vpn name", f"host.corp.example answered {answers} by the peer")
    # A tunnel-ruled name: its address is protected, then routed into the tunnel.
    answers = lookup("ruled.example")
    require(PEER_ANSWER in answers and peer_asked("ruled.example"), f"ruled.example: {answers}")
    require(PEER_ANSWER in table("mvpn_tunnel"), f"mvpn_tunnel: {table('mvpn_tunnel')}")
    via = host_route(PEER_ANSWER)
    require(via and via.startswith("utun"), f"{PEER_ANSWER} leaves by {via}")
    note("names: tunnel rule", f"ruled.example -> {PEER_ANSWER}, in mvpn_tunnel, routed via {via}")
    # Everything else goes to this Mac's own server, never to the peer.
    answers = lookup("example.com")
    require(not peer_asked("example.com"), "example.com was asked through the tunnel.")
    require(answers and PEER_ANSWER not in answers, f"example.com: {answers}")
    note("names: other name", f"example.com answered {answers} directly")
    # DNS-over-HTTPS hosts get no answer, from anyone.
    answers = lookup("dns.google")
    require(not answers and not peer_asked("dns.google"), f"dns.google: {answers}")
    note("names: app dns", "dns.google got no answer")
    # Only the controller may ask this Mac's server; an ordinary user may not.
    if resolver:
        try:
            out = sh("dig", "+time=2", "+tries=1", f"@{resolver}", "example.com", check=False, timeout=15)
        except subprocess.TimeoutExpired:
            out = "timed out"
        require("ANSWER SECTION" not in out, f"An ordinary user reached {resolver} directly:\n{out}")
        note("names: own resolver", f"an ordinary user's query to {resolver} was blocked")
    if leak_before:
        # Only 198.51.100.0/24 is selected: everything else leaves directly.
        require(reachable(INTERNET_PROBE, 80, bind=local), "Unselected traffic was blocked.")
        note("names: unselected traffic", "leaves directly")
    retry_keeps_learned_routes(session)

    cli("disconnect", "--session", session)
    state = wait_for(lambda: settled(("disconnected",)), "disconnect", 30)
    require(state["protection"] == "off" and not state["cleanupRequired"], f"After disconnect: {state}")
    require(f"inet {FORWARDER} " not in sh("ifconfig", "lo0"), "The forwarder's lo0 alias remains.")
    require(not anchor_rules(), "The pf anchor still holds rules.")
    require("No such key" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False), "The DNS entry remains.")
    note("names: disconnect", "alias, tables, rules and DNS removed")
    require(host_route(PEER_ANSWER) is None, "The tunnel rule's host route remains.")
    direct_cycle(profile_id, profile)


def lay_foreign_route():
    """Another program's route to a host that the controller's record names with
    another way: the controller must leave it."""
    sudo("route", "-n", "add", "-host", FOREIGN_HOST, "127.0.0.1")
    require(host_route(FOREIGN_HOST) == "lo0", f"{FOREIGN_HOST} leaves by {host_route(FOREIGN_HOST)}")
    sudo("tee", "-a", f"{STATE}/learned-routes", stdin=f"{FOREIGN_HOST} 192.0.2.1 en0\n")


def direct_cycle(profile_id, profile):
    """A direct rule over a full tunnel: the answer's address passes outside
    the tunnel by a recorded host route, which outlives a killed controller
    and goes with Disconnect."""
    cli("connect", "--profile-id", profile_id, "--revision", "1",
        "--direct-name", "direct.example", stdin=profile.read_text())
    state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 90)
    require(state["phase"] == "connected", f"direct: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
    session = state["session"]["id"]
    answers = lookup("direct.example")
    require(PEER_ANSWER in answers, f"direct.example: {answers}")
    require(PEER_ANSWER in table("mvpn_direct"), f"mvpn_direct: {table('mvpn_direct')}")
    via = host_route(PEER_ANSWER)
    require(via and not via.startswith("utun"), f"{PEER_ANSWER} leaves by {via}")
    note("direct: rule", f"direct.example -> {PEER_ANSWER}, in mvpn_direct, routed via {via}")
    stop_daemon(daemon_pid, "KILL")
    require(host_route(PEER_ANSWER) == via, "The direct route went with the killed controller.")
    lay_foreign_route()
    try:
        start_daemon()
        cli("disconnect", "--session", session)
        state = wait_for(lambda: settled(("disconnected",)), "disconnect", 30)
        require(host_route(FOREIGN_HOST) == "lo0", "Another program's route went with the recorded ones.")
    finally:
        sudo("route", "-n", "delete", "-host", FOREIGN_HOST, check=False)
    require(state["protection"] == "off" and not state["cleanupRequired"], f"After disconnect: {state}")
    require(host_route(PEER_ANSWER) is None, "The recorded direct route remains after Disconnect.")
    require(f"inet {FORWARDER} " not in sh("ifconfig", "lo0"), "The forwarder's lo0 alias remains.")
    require(not anchor_rules(), "The pf anchor still holds rules.")
    note("direct: sigkill and disconnect",
         "the recorded route survives the kill and goes with Disconnect; another program's stays")


def restore_beside_a_bad_record():
    """With no daemon, one step that fails does not keep the network blocked."""
    record = f"{STATE}/remote-access.json"
    sudo("tee", record, stdin="not a record")
    try:
        done = subprocess.run(["sudo", "-n", str(SERVICE), "macos-restore-networking"],
                              capture_output=True, text=True, timeout=60)
    finally:
        sudo("rm", "-f", record)
    require(done.returncode != 0 and "remote-access.json" in done.stderr, f"Restore beside a bad record: {done}")
    require(not anchor_rules() and not anchor_rules(LOCKDOWN_ANCHOR), "Restore left rules in pf.")
    require("No such file" in sudo("ls", f"{STATE}/lockdown.json", check=False), "Restore left the lockdown setting.")
    note("restore", "network free and lockdown off although a record could not be read, and the command says so")


def lockdown_cycle(profile_id, profile, local, leak_before, baseline_state):
    """Block traffic without VPN: the standing anchor blocks outside a session,
    steps aside for a session's guard and a pause, survives SIGKILL, and goes
    with lockdown off. Kept short: it cuts the runner off from the internet."""
    status = cli("status")
    require("lockdown" in status.get("supportedFeatures", []), f"Features: {status.get('supportedFeatures')}")
    try:
        shown = cli("lockdown", "on", "--allow-lan")
        require(shown.get("enabled") and shown.get("allowLan") and shown.get("enforced"), f"Lockdown: {shown}")
        rules = anchor_rules(LOCKDOWN_ANCHOR)
        require(rules.splitlines()[-1:] == ["block drop out quick all"] and "pass out quick all" not in rules,
                f"Lockdown rules:\n{rules}")
        require(pf_state() == "Enabled", f"pf is {pf_status()} under lockdown.")
        print(f"--- lockdown rules ---\n{rules}", flush=True)
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic left without VPN under lockdown.")
        note("lockdown: on", f"{len(rules.splitlines())} rules; blocked without a session")

        cli("lockdown", "pause", "6")
        require("pass out quick all" in anchor_rules(LOCKDOWN_ANCHOR), "A pause did not open the standing anchor.")
        if leak_before:
            require(reachable(INTERNET_PROBE, 80, bind=local), "Traffic did not pass during a pause.")
        # Nothing can be written there, as on a full disk: the pause still ends.
        sudo("chflags", "uchg", STATE)
        try:
            wait_for(lambda: "pass out quick all" not in anchor_rules(LOCKDOWN_ANCHOR), "the pause to end", 20)
        finally:
            sudo("chflags", "nouchg", STATE)
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic passed after the pause ended.")
        cli("lockdown", "pause", "400", check=False)
        require("pass out quick all" not in anchor_rules(LOCKDOWN_ANCHOR), "A pause over 300 s opened the anchor.")
        note("lockdown: pause", "opened, then blocked again on time")

        cli("connect", "--profile-id", profile_id, "--revision", "1", stdin=profile.read_text())
        state = wait_for(lambda: settled(("connected", "failed")), "a connection under lockdown", 90)
        require(state["phase"] == "connected", f"Under lockdown: {state['phase']} failure={state.get('failure')}")
        # pfctl's optimizer may reorder passes and drop those the open rule
        # covers; the block stays last.
        rules = anchor_rules(LOCKDOWN_ANCHOR)
        require("pass out quick all no state" in rules.splitlines()
                and rules.splitlines()[-1:] == ["block drop out quick all"],
                f"The standing anchor does not let the session's guard decide:\n{rules}")
        print(f"--- lockdown rules during a session ---\n{rules}", flush=True)
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "A connection bypassed the session's guard.")
        cli("disconnect", "--session", state["session"]["id"])
        wait_for(lambda: settled(("disconnected",)), "disconnect under lockdown", 30)
        require(not anchor_rules(), "The session's anchor still holds rules.")
        require("pass out quick all" not in anchor_rules(LOCKDOWN_ANCHOR), "Lockdown stayed open after disconnect.")
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic left after the session ended.")
        note("lockdown: session", "the session's guard decides while connected; blocked again after")

        stop_daemon(daemon_pid, "KILL")
        require(anchor_rules(LOCKDOWN_ANCHOR).endswith("block drop out quick all"), "SIGKILL removed lockdown.")
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic left while the daemon was down.")
        start_daemon()
        require(cli("status").get("lockdown", {}).get("enforced"), "The restarted daemon does not enforce lockdown.")
        note("lockdown: sigkill", "still blocked while down; enforced again after restart")

        stop_daemon(daemon_pid, "KILL")
        restore_beside_a_bad_record()
        start_daemon()
        require(not anchor_rules(LOCKDOWN_ANCHOR), "Lockdown came back after restore.")
        cli("lockdown", "on", "--allow-lan")
        require(anchor_rules(LOCKDOWN_ANCHOR), "Lockdown did not turn on again.")
    finally:
        # Never leave the runner cut off.
        cli("lockdown", "off", check=False)
    require(not anchor_rules(LOCKDOWN_ANCHOR), "The standing anchor still holds rules after lockdown off.")
    require(pf_state() == baseline_state, f"pf is {pf_status()} after lockdown off.")
    if leak_before:
        require(reachable(INTERNET_PROBE, 80, bind=local), "Connectivity did not return after lockdown off.")
    note("lockdown: off", "anchor empty, pf restored")


def start_beside_a_bad_record():
    """With no guard left, one record that cannot be read neither ends the start
    nor keeps the rest of a dead session on this Mac."""
    routes = f"{STATE}/endpoint-routes"
    stale = [f"{STATE}/guard.rules", f"{STATE}/sign-in.rules"]
    # Not UTF-8.
    sudo("sh", "-c", 'printf "\\377" > "$1"', "sh", routes)
    for path in stale:
        sudo("tee", path, stdin="block drop out quick all\n")
    sudo("ifconfig", "lo0", "alias", FORWARDER, "255.255.255.255")
    sudo("scutil", stdin=f"d.init\nd.add ServerAddresses * {FORWARDER}\nset {DNS_KEY}\nquit\n")
    try:
        start_daemon()
        state = snapshot()
        require(state["phase"] == "disconnected" and state["protection"] == "off", f"Start beside a bad record: {state}")
        require("No such key" in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False), "The dead session's DNS entry remains.")
        require(f"inet {FORWARDER} " not in sh("ifconfig", "lo0"), "The dead session's lo0 alias remains.")
        for path in stale:
            require("No such file" in sudo("ls", path, check=False), f"{path} outlived its anchor.")
        stop_daemon(daemon_pid, "TERM")
    finally:
        sudo("rm", "-f", routes)
    note("start", "a dead session's DNS entry, lo0 alias and guard records go although its routes cannot be read")


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(SERVICE.exists() and PEER.exists(), "Build with: cargo build -p mastervpn-service --bins --examples")
    baseline_pf = pf_status()
    baseline_state = pf_state()
    baseline_dns = sh("scutil", "--dns")
    interface, local = physical_address()
    leak_before = reachable(INTERNET_PROBE, 80, bind=local)
    note("baseline", f"{interface} {local}; pf {baseline_pf}; outbound reachable before: {leak_before}")

    global peer, DNS_LOG
    profile = WORK / "client.conf"
    DNS_LOG = WORK / "peer-dns.log"
    peer = subprocess.Popen([str(PEER), "51820", str(profile), str(DNS_LOG)], stdout=subprocess.PIPE, text=True)
    require(peer.stdout.readline().strip() == "ready", "The test peer did not start.")
    note("peer", "WireGuard peer listening on 127.0.0.1:51820")

    # The controller tells an anchor that does not exist from a failed listing.
    missing = subprocess.run(["sudo", "-n", "pfctl", "-a", ANCHOR, "-sr"], capture_output=True, text=True, timeout=30)
    note("missing anchor", f"pfctl exits with {missing.returncode}: {' '.join(missing.stderr.split())}")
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
        own_address(cycle, tunnel, rules)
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
            # Rules that pf only lists block nothing. Not where another program
            # had pf on: this also ends its reference.
            if baseline_state == "Disabled":
                sudo("pfctl", "-d", check=False)
                require(pf_state() == "Disabled", f"pf did not turn off: {pf_status()}")
            pid = start_daemon()
            require(pf_state() == "Enabled", f"The restarted daemon left pf as it was: {pf_status()}")
            require("block drop out quick all" in anchor_rules(), "The restarted daemon lost the guard.")
            if leak_before:
                require(not reachable(INTERNET_PROBE, 80, bind=local), "Traffic leaked after the restart.")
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

    names_cycle(profile_id, profile, local, leak_before)
    lockdown_cycle(profile_id, profile, local, leak_before, baseline_state)

    # The names cycles restart the daemon.
    stop_daemon(daemon_pid, "TERM")
    require(not SOCKET.exists(), "The socket was left behind.")
    note("shutdown", "SIGTERM removes the socket")
    start_beside_a_bad_record()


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
