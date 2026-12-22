#!/usr/bin/env python3
"""End-to-end OpenVPN smoke test of the macOS LaunchDaemon on a disposable Mac.

Run from the repository root as an ordinary user with passwordless sudo (a
hosted CI runner), after:

    cargo build -p mastervpn-service --bins --locked
    ./packaging/macos/build-openvpn.sh            # prints the dylib's path
    brew install openvpn

It changes the machine's real routes, DNS and pf rules, and puts them back; do
not run it on a Mac you use. An OpenVPN 2 server on an lo0 alias, 198.18.203.1, stands in
for a real one (profiles refuse loopback servers), with its tunnel pool in 198.18.200.0/24 (a range reserved for tests).
The controller and the dylib are copied into a root-owned directory, because
the controller loads the engine only from such a place.

On one host the server's tunnel address is local, so nothing makes a round
trip through the tunnel; data is proven by counters. Cases: UDP and TCP
connect, routes on the utun, the guard, pushed DNS, a blocked leak, a wrong
password, SIGKILL recovery, a clean disconnect, and a dynamic (CRV1) challenge
answered from the CLI.
"""
import base64, json, os, pathlib, shutil, socket, subprocess, sys, tempfile, time, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGET = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "debug"
BUILT_SERVICE = TARGET / "mastervpn-service"
DYLIB = pathlib.Path(os.environ.get("MASTERVPN_OPENVPN_DYLIB", ROOT / "target/openvpn-macos/libmastervpn_openvpn.dylib"))
ANCHOR = "com.apple/250.mastervpn"
DNS_KEY = "State:/Network/Service/com.mastervpn.tunnel/DNS"
POOL, SERVER_ADDRESS = "198.18.200.0", "198.18.200.1"
CHALLENGE_PROMPT, CHALLENGE_CODE = "Enter the CI code", "246810"
# The server listens here: an lo0 alias, since profiles refuse loopback.
LISTEN = "198.18.203.1"
# A selected destination inside the tunnel; the counters show it went in.
TUNNELED = "198.51.100.7"
# A reserved documentation domain that really serves pages, looked up at start,
# before any guard exists. Unresolvable: an unroutable address skips the leak checks.
try:
    INTERNET_PROBE = socket.gethostbyname("example.com")
except OSError:
    INTERNET_PROBE = "192.0.2.1"
USERNAME, PASSWORD = "mastervpn-ci-user", "ephemeral-ci-password"
WORK = pathlib.Path(tempfile.mkdtemp(prefix="mastervpn-openvpn-smoke-"))
INSTALL = pathlib.Path("/private/var/tmp") / f"mastervpn-openvpn-smoke-{uuid.uuid4().hex[:8]}"
SERVICE = INSTALL / "mastervpn-service"
report = []
daemon = daemon_pid = server = None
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


def packets_out(interface):
    """Packets sent into an interface: the first (link) row of netstat."""
    rows = sh("netstat", "-I", interface, "-b", "-n").splitlines()[1:]
    # With -b the last columns are Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll.
    return int(rows[0].split()[-4])


def certificates():
    """Ephemeral mutual-TLS credentials; nothing is added to a trust store."""
    def openssl(*args):
        sh("openssl", *args, timeout=60)
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256",
            "-days", "2", "-subj", "/CN=MasterVPN ephemeral CI CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", str(WORK / "ca.key"), "-out", str(WORK / "ca.crt"))
    for serial, (stem, purpose) in enumerate((("server", "serverAuth"), ("client", "clientAuth")), 10):
        openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256",
                "-subj", f"/CN=mastervpn-ci-{stem}", "-keyout", str(WORK / f"{stem}.key"), "-out", str(WORK / f"{stem}.csr"))
        extension = WORK / f"{stem}.ext"
        extension.write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={purpose}\n")
        openssl("x509", "-req", "-in", str(WORK / f"{stem}.csr"), "-CA", str(WORK / "ca.crt"), "-CAkey", str(WORK / "ca.key"),
                "-set_serial", str(serial), "-days", "2", "-sha256", "-extfile", str(extension), "-out", str(WORK / f"{stem}.crt"))


def openvpn_binary():
    for candidate in ("/opt/homebrew/sbin/openvpn", "/usr/local/sbin/openvpn"):
        if pathlib.Path(candidate).exists():
            return candidate
    raise RuntimeError("Install the server with: brew install openvpn")


def start_server(protocol, challenge=False):
    """An OpenVPN 2 server on the lo0 alias that checks one username and
    password. With `challenge`, the password earns a dynamic (CRV1) challenge
    through deferred authentication, and only its answer signs in."""
    global server, aliased
    if not aliased:
        sudo("ifconfig", "lo0", "alias", f"{LISTEN}/32")
        aliased = True
    name = f"{protocol}-challenge" if challenge else protocol
    checker = WORK / f"check-{name}.sh"
    if challenge:
        user = base64.b64encode(USERNAME.encode()).decode()
        checker.write_text(
            "#!/bin/sh\n"
            f'[ "$(sed -n 1p "$1")" = "{USERNAME}" ] || exit 1\n'
            'pass=$(sed -n 2p "$1")\n'
            f'[ "$pass" = "CRV1::ci-state::{CHALLENGE_CODE}" ] && exit 0\n'
            f'[ "$pass" = "{PASSWORD}" ] || exit 1\n'
            f"printf '%s' 'CRV1:R,E:ci-state:{user}:{CHALLENGE_PROMPT}' > \"$auth_failed_reason_file\"\n"
            'printf 0 > "$auth_control_file"\n'
            "exit 2\n")
    else:
        checker.write_text(f'#!/bin/sh\n[ "$(sed -n 1p "$1")" = "{USERNAME}" ] && [ "$(sed -n 2p "$1")" = "{PASSWORD}" ]\n')
    checker.chmod(0o755)
    status = WORK / f"server-{name}.status"
    options = [
        "dev utun", "dev-type tun", f"proto {protocol}-server" if protocol == "tcp" else "proto udp", f"local {LISTEN}", "port 1194",
        "topology subnet", f"server {POOL} 255.255.255.0", "dh none", "data-ciphers AES-256-GCM", "auth SHA256",
        "tls-version-min 1.2", "verify-client-cert none", "username-as-common-name", "keepalive 5 30", "verb 3",
        f'push "dhcp-option DNS {SERVER_ADDRESS}"', 'push "redirect-gateway def1"',
        "script-security 2", f'auth-user-pass-verify "{checker}" via-file', f"tmp-dir {WORK}",
        f"status {status} 1", "status-version 2",
        f"ca {WORK / 'ca.crt'}", f"cert {WORK / 'server.crt'}", f"key {WORK / 'server.key'}",
    ]
    config = WORK / f"server-{name}.conf"
    config.write_text("\n".join(options) + "\n")
    log = open(WORK / f"server-{name}.log", "ab")
    server = subprocess.Popen(["sudo", "-n", openvpn_binary(), "--config", str(config)], stdout=log, stderr=log)
    wait_for(lambda: "Initialization Sequence Completed" in (WORK / f"server-{name}.log").read_text(errors="replace"),
             "the OpenVPN server to start", 30)
    return status


def stop_server():
    global server
    if server is not None and server.poll() is None:
        # sudo passes the signal on to the server it started.
        sudo("kill", "-TERM", str(server.pid), check=False)
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            pass
    server = None


def client_input(protocol, password=PASSWORD):
    source = (f"client\ndev tun\nproto {protocol}\nremote {LISTEN} 1194\nnobind\nremote-cert-tls server\n"
              "tls-version-min 1.2\ndata-ciphers AES-256-GCM\nauth SHA256\nauth-user-pass\n"
              f"<ca>\n{(WORK / 'ca.crt').read_text()}</ca>\n")
    return json.dumps({"source": source, "remote": 0, "destinations": ["0.0.0.0/0", "::/0"],
                       "username": USERNAME, "password": password})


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
    """The controller and the engine, root-owned, as the package installs them."""
    sudo("install", "-d", "-o", "root", "-g", "wheel", "-m", "755", str(INSTALL))
    for source in (BUILT_SERVICE, DYLIB):
        sudo("install", "-o", "root", "-g", "wheel", "-m", "755", str(source), str(INSTALL / source.name))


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
    require(not (interface_for(TUNNELED) or "").startswith("utun"), f"{cycle}: a tunnel route remains.")
    note(f"{cycle}: disconnect", "protection off, rules, DNS and routes removed, pf restored")


def server_utun():
    """The server's own utun, which holds the pool's first address."""
    current = None
    for line in sh("ifconfig", "-a").splitlines():
        if not line.startswith(("\t", " ")):
            current = line.split(":")[0]
        elif f"inet {SERVER_ADDRESS} " in line:
            return current
    return None


def main():
    require(sys.platform == "darwin", "This test runs on macOS.")
    require(BUILT_SERVICE.exists(), "Build with: cargo build -p mastervpn-service --bins")
    require(DYLIB.exists(), "Build the engine with: ./packaging/macos/build-openvpn.sh")
    baseline_state = pf_state()
    interface, local = physical_address()
    leak_before = reachable(INTERNET_PROBE, 80, bind=local)
    note("baseline", f"{interface} {local}; pf {baseline_state}; outbound reachable before: {leak_before}")
    certificates()
    install()

    pid = start_daemon()
    status = cli("status")
    require("OpenVPN" in status.get("supportedProtocols", []), f"Protocols: {status.get('supportedProtocols')}")
    note("serve", "the daemon loaded the engine and offers OpenVPN")

    profile_id = str(uuid.uuid4())
    for protocol in ("udp", "tcp"):
        cycle = f"{protocol}"
        stats_file = start_server(protocol)
        note(f"{cycle}: server", f"OpenVPN over {protocol.upper()} on {LISTEN}:1194")
        cli("connect-openvpn", "--profile-id", profile_id, "--revision", "1", stdin=client_input(protocol))
        state = connected(cycle)
        session = state["session"]["id"]
        tunnel = interface_for(TUNNELED)
        require(tunnel and tunnel.startswith("utun") and tunnel != server_utun(),
                f"{cycle}: {TUNNELED} leaves by {tunnel}, not the client's utun.")
        note(f"{cycle}: routes", f"{TUNNELED} via {tunnel}")
        rules = anchor_rules()
        require("block drop out quick all" in rules and f"on {tunnel}" in rules, f"{cycle}: guard rules:\n{rules}")
        wanted = "proto tcp" if protocol == "tcp" else "proto udp"
        require(any(wanted in rule and LISTEN in rule and "1194" in rule for rule in rules.splitlines()),
                f"{cycle}: the guard does not pass the server over {protocol}:\n{rules}")
        address = next(l.split()[1] for l in sh("ifconfig", tunnel).splitlines() if l.split()[:1] == ["inet"])
        require(guards_address(rules, tunnel, address), f"{cycle}: no rule keeps other links from {address}:\n{rules}")
        note(f"{cycle}: pf guard", f"{len(rules.splitlines())} rules")
        require(SERVER_ADDRESS in sudo("scutil", stdin=f"show {DNS_KEY}\nquit\n", check=False),
                f"{cycle}: the pushed DNS server is not published.")
        note(f"{cycle}: dns", f"pushed resolver {SERVER_ADDRESS} published")
        before = packets_out(tunnel)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            for _ in range(5):
                probe.sendto(b"mastervpn-ci", (TUNNELED, 9))
        # Allow a moment for the engine to take the probes.
        deadline = time.time() + 10
        while (sent := packets_out(tunnel) - before) < 5 and time.time() < deadline:
            time.sleep(0.5)
        if sent < 5:
            # Say where the probes went before failing.
            facts = [sh("netstat", "-I", tunnel, "-b", "-n", check=False),
                     sh("ifconfig", tunnel, check=False),
                     sh("route", "-n", "get", TUNNELED, check=False),
                     sudo("pfctl", "-a", ANCHOR, "-vsr", check=False),
                     sudo("pfctl", "-si", check=False),
                     sudo("cat", str(stats_file), check=False)]
            raise RuntimeError(f"{cycle}: only {sent} packets went into {tunnel}.\n" + "\n---\n".join(facts))
        note(f"{cycle}: data", f"{sent} packets went into {tunnel}; server status:\n"
             + "\n".join(l for l in sudo("cat", str(stats_file), check=False).splitlines() if l.startswith("CLIENT_LIST"))[:400])
        if leak_before:
            require(not reachable(INTERNET_PROBE, 80, bind=local), f"{cycle}: a connection bypassed the tunnel and the guard.")
            note(f"{cycle}: leak attempt", "a connection bound to the physical interface was blocked")

        if protocol == "udp":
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
            note("recovery", "the restarted daemon offers the retained OpenVPN session")
        disconnect(session, baseline_state, cycle)

        if protocol == "udp":
            # A wrong password fails the attempt and leaves nothing behind.
            cli("connect-openvpn", "--profile-id", profile_id, "--revision", "1",
                stdin=client_input(protocol, password="wrong-password"))
            state = wait_for(lambda: settled(("failed", "disconnected", "reconnecting")), "a refusal", 90)
            require(state.get("failure") == "authenticationRejected", f"wrong password: {state}")
            note("wrong password", "authenticationRejected")
            if state["phase"] != "disconnected":
                disconnect(state["session"]["id"], baseline_state, "wrong password")
        stop_server()

    # A dynamic (CRV1) challenge: the prompt under a blocking guard with no
    # tunnel, then the answer on a fresh engine handle.
    start_server("udp", challenge=True)
    note("challenge: server", f"OpenVPN over UDP asks a CRV1 challenge on {LISTEN}:1194")
    cli("connect-openvpn", "--profile-id", profile_id, "--revision", "1", stdin=client_input("udp"))
    state = wait_for(lambda: settled(("awaitingAuthentication", "failed", "disconnected")), "a challenge", 90)
    require(state["phase"] == "awaitingAuthentication",
            f"challenge: {state['phase']} failure={state.get('failure')} history={state.get('history')}")
    require(state["protection"] == "blocking", f"challenge: protection {state['protection']}")
    require(not (interface_for(TUNNELED) or "").startswith("utun"), "challenge: a tunnel route remains at the prompt.")
    session = state["session"]["id"]
    prompt = cli("authentication", "--session", session)
    require(CHALLENGE_PROMPT in prompt["prompt"] and prompt["echo"] and prompt["responseRequired"],
            f"challenge: prompt {prompt}")
    note("challenge: prompt", "published with protection blocking and no tunnel")
    cli("answer-authentication", "--session", session, "--challenge", prompt["challengeId"],
        stdin=CHALLENGE_CODE)
    connected("challenge: answer")
    require(interface_for(TUNNELED).startswith("utun"), "challenge: no tunnel route after the answer.")
    note("challenge: answer", "connected through a fresh engine handle")
    disconnect(session, baseline_state, "challenge")
    stop_server()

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
    if aliased:
        sudo("ifconfig", "lo0", "-alias", LISTEN, check=False)
    sudo("rm", "-rf", str(INSTALL), check=False)
    for name in ("daemon.log", "server-udp.log", "server-tcp.log", "server-udp-challenge.log"):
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
