#!/usr/bin/env python3
"""End-to-end IKEv2 smoke test of the macOS LaunchDaemon on a disposable Mac.

Run from the repository root as an ordinary user with passwordless sudo (a
hosted CI runner), after:

    cargo build -p mastervpn-service --bins --locked
    packaging/macos/build-strongswan.sh <payload>   # then installed root-owned
    brew install strongswan                          # the test server

It changes the machine's real routes, DNS and pf rules, and puts them back; do
not run it on a Mac you use. Homebrew's strongSwan stands in for a server on
an lo0 alias, with a throwaway CA, EAP-MSCHAPv2 and an address pool; the
controller runs the bundled charon (kernel-libipsec on a utun) against it.
Addresses are in 198.18.0.0/15, a range reserved for tests.

Both ends share one host, so the selection must leave out the server's own
address (no full tunnel), and data is shown one way: packets into the client's
utun and the server's inbound ESP counters. Cases: connect, the utun and its
routes, the guard passing only UDP 500 and 4500 to the server, the pushed DNS
server and a replacement, SIGKILL recovery, a clean disconnect, a wrong
password and an untrusted server certificate.
"""
import json, os, pathlib, re, shutil, socket, subprocess, sys, tempfile, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
BUILT_SERVICE = TARGET / "mastervpn-service"
CHARON = pathlib.Path("/Library/PrivilegedHelperTools/mastervpn-charon")
ANCHOR = "com.apple/250.mastervpn"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
SERVER = "198.18.204.1"
# What the server's selectors cover, its pool, and the DNS server it pushes.
SELECTED, PROBE = "198.18.210.0/24", "198.18.210.7"
POOL, PUSHED_DNS = "198.18.211.0/24", "198.18.210.53"
REPLACEMENT_DNS = "198.18.210.54"
# A reserved documentation domain that really serves pages; looked up before
# any guard exists.
INTERNET_PROBE_NAME = "example.com"
USERNAME, PASSWORD = "mastervpn-ci-user", "ephemeral-ci-password"
PROFILE_ID = str(uuid.uuid4())
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mastervpn-ikev2-smoke-"))
INSTALL = pathlib.Path("/private/var/tmp") / f"mastervpn-ikev2-smoke-{uuid.uuid4().hex[:8]}"
SERVICE = INSTALL / "mastervpn-service"
VICI = WORK / "server.vici"
report = []
daemon = daemon_pid = server = None
aliased = False


def note(name, detail="ok"):
    report.append((name, detail))
    print(f"[ok] {name}: {detail}", flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sh(*argv, stdin=None, check=True, timeout=60):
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


def packets_out(interface):
    """Packets sent into an interface: the first (link) row of netstat."""
    rows = sh("netstat", "-I", interface, "-b", "-n").splitlines()[1:]
    # With -b the last columns are Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll.
    return int(rows[0].split()[-4])


def brew_tool(*names):
    prefix = pathlib.Path(sh("brew", "--prefix", "strongswan"))
    for name in names:
        for place in (prefix / "bin", prefix / "sbin", prefix / "libexec" / "ipsec"):
            if (place / name).exists():
                return str(place / name)
    raise RuntimeError(f"Install the server with: brew install strongswan ({names} not found)")


def certificates():
    """A throwaway CA and the server's certificate for its address, plus an
    unrelated CA for the untrusted case. Nothing enters a trust store."""
    pki = brew_tool("pki")

    def make(*args, stdin=None):
        done = subprocess.run([pki, *args], input=stdin, capture_output=True, timeout=60)
        require(done.returncode == 0, f"pki {args[0]}: {done.stderr.decode(errors='replace')}")
        return done.stdout

    for name in ("ca", "other-ca"):
        key = make("--gen", "--type", "rsa", "--size", "2048", "--outform", "pem")
        (WORK / f"{name}.key").write_bytes(key)
        (WORK / f"{name}.pem").write_bytes(make(
            "--self", "--ca", "--lifetime", "2", "--in", str(WORK / f"{name}.key"), "--type", "rsa",
            "--dn", f"CN=MasterVPN CI {name}", "--outform", "pem"))
    (WORK / "server.key").write_bytes(make("--gen", "--type", "rsa", "--size", "2048", "--outform", "pem"))
    public = make("--pub", "--in", str(WORK / "server.key"), "--type", "rsa")
    (WORK / "server.pem").write_bytes(make(
        "--issue", "--lifetime", "2", "--cacert", str(WORK / "ca.pem"), "--cakey", str(WORK / "ca.key"),
        "--dn", f"CN={SERVER}", "--san", SERVER, "--flag", "serverAuth", "--flag", "ikeIntermediate",
        "--outform", "pem", stdin=public))


def start_server():
    """Homebrew's charon on the lo0 alias: UDP 500 and 4500, kernel SAs, no routes."""
    global server, aliased
    sudo("ifconfig", "lo0", "alias", f"{SERVER}/32")
    aliased = True
    (WORK / "server-strongswan.conf").write_text(f"""charon {{
  port = 500
  port_nat_t = 4500
  install_routes = no
  install_virtual_ip = no
  plugins {{
    vici {{
      socket = unix://{VICI}
    }}
  }}
  filelog {{
    ci {{
      path = {WORK / 'server-charon.log'}
      default = 1
      ike = 2
      cfg = 2
      knl = 2
    }}
  }}
}}
""")
    # swanctl loads private keys only from the private/ folder of its directory.
    swanctl_dir = WORK / "swanctl"
    (swanctl_dir / "private").mkdir(parents=True, exist_ok=True)
    shutil.copy(WORK / "server.key", swanctl_dir / "private" / "server.key")
    (swanctl_dir / "swanctl.conf").write_text(f"""connections {{
  ci {{
    version = 2
    local_addrs = {SERVER}
    pools = ci-pool
    send_certreq = no
    local {{
      auth = pubkey
      certs = {WORK / 'server.pem'}
      id = {SERVER}
    }}
    remote {{
      auth = eap-mschapv2
      eap_id = %any
    }}
    children {{
      ci {{
        local_ts = {SELECTED}
      }}
    }}
  }}
}}
pools {{
  ci-pool {{
    addrs = {POOL}
    dns = {PUSHED_DNS}
  }}
}}
secrets {{
  eap-ci {{
    id = {USERNAME}
    secret = "{PASSWORD}"
  }}
}}
""")
    log = open(WORK / "server.log", "ab")
    server = subprocess.Popen(["sudo", "-n", "env", f"STRONGSWAN_CONF={WORK / 'server-strongswan.conf'}",
                               brew_tool("charon")], stdout=log, stderr=log)
    def listening():
        if server.poll() is not None:
            raise RuntimeError("The IKEv2 server exited during start.")
        return subprocess.run(["sudo", "-n", "test", "-S", str(VICI)]).returncode == 0

    wait_for(listening, "the IKEv2 server's VICI socket", 30)
    out = sudo("env", f"SWANCTL_DIR={swanctl_dir}", brew_tool("swanctl"), "--load-all", "--noprompt",
               "--file", str(swanctl_dir / "swanctl.conf"), "--uri", f"unix://{VICI}", check=False)
    require("loaded connection 'ci'" in out, f"The IKEv2 server did not load its connection:\n{out}")
    require(re.search(r"loaded \w*\s*key", out), f"The IKEv2 server did not load its private key:\n{out}")


def stop_server():
    global server, aliased
    if server is not None and server.poll() is None:
        sudo("kill", "-TERM", str(server.pid), check=False)
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            pass
    server = None
    if aliased:
        sudo("ifconfig", "lo0", "-alias", SERVER, check=False)
        aliased = False


def server_packets_in():
    """Inbound ESP packets the server's CHILD_SAs counted."""
    out = sudo(brew_tool("swanctl"), "--list-sas", "--uri", f"unix://{VICI}", check=False)
    counts = [int(m) for m in re.findall(r"^\s*in\s.*?(\d+) packets", out, re.MULTILINE)]
    return sum(counts), out


def connect(password=PASSWORD, dns=None, ca=None):
    document = {"format": "mastervpn-remote-access", "version": 1, "protocol": "IKEv2", "server": SERVER,
                "dnsServers": [], "mtu": None, "legacyCrypto": False,
                "ikev2": {"auth": "eapMschapv2",
                          "caCertificates": [(WORK / (ca or "ca.pem")).read_text()]}}
    request = {"source": json.dumps(document), "allowBootstrapDns": False, "allowLegacyCrypto": False,
               "allowLan": False, "destinations": [SELECTED], "domains": None, "dns": dns,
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
    state = wait_for(lambda: settled(("connected", "failed")), "a connection result", 120)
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
    require(not (interface_for(PROBE) or "").startswith("utun"), f"{cycle}: a tunnel route remains.")
    require("mastervpn-charon" not in sh("ps", "-axo", "comm"), f"{cycle}: the controller's charon still runs.")
    note(f"{cycle}: disconnect", "protection off, charon gone, rules, DNS and routes removed, pf restored")


def checks(cycle, local, probe_address, resolver=PUSHED_DNS):
    tunnel = interface_for(PROBE)
    require(tunnel and tunnel.startswith("utun"), f"{cycle}: {PROBE} leaves by {tunnel}, not a utun.")
    require("inet 198.18.211." in sh("ifconfig", tunnel), f"{cycle}: {tunnel} holds no pool address:\n"
            + sh("ifconfig", tunnel))
    require(not (interface_for(SERVER) or "").startswith("utun"), f"{cycle}: the server is routed into the tunnel.")
    note(f"{cycle}: link", f"{tunnel} holds a pool address; {SELECTED} routes through it")
    rules = anchor_rules()
    require("block drop out quick" in rules and f"on {tunnel}" in rules, f"{cycle}: guard rules:\n{rules}")
    udp = [r for r in rules.splitlines() if "proto udp" in r and SERVER in r]
    require(any("500" in r for r in udp) and any("4500" in r for r in udp),
            f"{cycle}: the guard does not pass UDP 500 and 4500 to the server:\n{rules}")
    require(not any("proto tcp" in r and SERVER in r for r in rules.splitlines()),
            f"{cycle}: the guard passes TCP to the server:\n{rules}")
    address = next(l.split()[1] for l in sh("ifconfig", tunnel).splitlines() if l.split()[:1] == ["inet"])
    require(guards_address(rules, tunnel, address), f"{cycle}: no rule keeps other links from {address}:\n{rules}")
    note(f"{cycle}: pf guard", f"{len(rules.splitlines())} rules, UDP 500 and 4500 to {SERVER}")
    published = sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False)
    require(resolver in published, f"{cycle}: {resolver} is not published:\n{published}")
    other = PUSHED_DNS if resolver != PUSHED_DNS else REPLACEMENT_DNS
    require(other not in published, f"{cycle}: {other} is published too:\n{published}")
    note(f"{cycle}: dns", f"{resolver} published")
    before, before_in = packets_out(tunnel), server_packets_in()[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        for _ in range(5):
            probe.sendto(b"mastervpn-ci", (PROBE, 9))
    deadline = time.time() + 10
    while ((sent := packets_out(tunnel) - before) < 5 or server_packets_in()[0] - before_in < 5) \
            and time.time() < deadline:
        time.sleep(0.5)
    arrived, listing = server_packets_in()
    require(sent >= 5, f"{cycle}: only {sent} packets went into {tunnel}.")
    require(arrived - before_in >= 5, f"{cycle}: the server counted {arrived - before_in} ESP packets in:\n{listing}")
    note(f"{cycle}: data", f"{sent} packets into {tunnel}; the server decrypted {arrived - before_in}")
    if probe_address:
        require(reachable(probe_address, 80, bind=local), f"{cycle}: traffic outside the selection was blocked.")
        note(f"{cycle}: unselected traffic", "leaves directly")


def refused(cycle, expected, baseline_state, **kw):
    connect(**kw)
    state = wait_for(lambda: settled(("failed", "disconnected", "reconnecting")), "a refusal", 90)
    require(state.get("failure") == expected, f"{cycle}: {state}")
    note(cycle, expected)
    if state["phase"] != "disconnected":
        disconnect(state["session"]["id"], baseline_state, cycle)


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(BUILT_SERVICE.exists(), "Build with: cargo build -p mastervpn-service --bins")
    require(CHARON.exists(), "Install the bundled charon: packaging/macos/build-strongswan.sh")
    baseline_state = pf_state()
    interface, local = physical_address()
    try:
        probe_address = socket.gethostbyname(INTERNET_PROBE_NAME)
    except OSError:
        probe_address = None
    if probe_address and not reachable(probe_address, 80, bind=local):
        probe_address = None
    note("baseline", f"{interface} {local}; pf {baseline_state}; {INTERNET_PROBE_NAME} reachable: {bool(probe_address)}")
    install()
    certificates()
    start_server()
    note("server", f"strongSwan IKEv2 on {SERVER}: EAP-MSCHAPv2, pool {POOL}, selectors {SELECTED}")

    pid = start_daemon()
    status = cli("status")
    require("IKEv2" in status.get("supportedProtocols", []), f"Protocols: {status.get('supportedProtocols')}")
    note("serve", "the daemon offers IKEv2 with the bundled charon")

    connect()
    state = connected("connect")
    session = state["session"]["id"]
    checks("connect", local, probe_address)

    stop_daemon(pid, "KILL")
    require("block drop out quick" in anchor_rules(), "SIGKILL discarded the guard.")
    note("sigkill", "the guard survives")
    pid = start_daemon()
    state = snapshot()
    require(state["cleanupRequired"] and state["phase"] == "failed" and state.get("failure") == "cleanupIncomplete",
            f"After restart: {state}")
    require(state["session"]["id"] == session, "The restarted daemon lost the session identity.")
    note("recovery", "the restarted daemon offers the retained IKEv2 session")
    disconnect(session, baseline_state, "recovery")

    # Again, with a replacement for the server's DNS.
    connect(dns={"split": False, "blockAppDns": False, "servers": [REPLACEMENT_DNS]})
    state = connected("reconnect")
    checks("reconnect", local, None, resolver=REPLACEMENT_DNS)
    disconnect(state["session"]["id"], baseline_state, "reconnect")

    refused("wrong password", "authenticationRejected", baseline_state, password="wrong-password")
    refused("untrusted certificate", "certificateRejected", baseline_state, ca="other-ca.pem")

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
    stop_server()
    sudo("rm", "-rf", str(INSTALL), check=False)
    for name in ("daemon.log", "server.log", "server-charon.log"):
        log = WORK / name
        if subprocess.run(["sudo", "-n", "test", "-f", str(log)]).returncode == 0:
            text = sudo("cat", str(log), check=False)
            print(f"--- {name} ---\n" + text[-6000:], flush=True)
    print("--- service.log ---\n" + sudo("tail", "-n", "120", "/Library/Logs/MasterVPN/service.log", check=False), flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write("| step | result |\n| --- | --- |\n")
            for name, detail in report:
                out.write(f"| {name} | {detail.splitlines()[0] if detail else ''} |\n")
            if code:
                out.write("| **FAILED** | see the log |\n")
    sudo("rm", "-rf", str(WORK), check=False)
sys.exit(code)
