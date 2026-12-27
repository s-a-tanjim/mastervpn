#!/usr/bin/env python3
"""Qualify IKEv2, L2TP, PPTP, SSTP, AnyConnect, WireGuard and OpenVPN on Windows against the lab server of
scripts/linux/remote-access-peer.sh (RA_MODE=vm), which runs in its own VM.

Run as LocalSystem (for example from a scheduled task) in the disposable Windows VM:

    python remote-access-smoke.py --lab-dir C:\\py\\lab [--protocol l2tp] [--case connect]
    python remote-access-smoke.py --nat      # IKEv2 and L2TP again, as behind a NAT router

The lab directory holds ca.pem, client.pem, client.key, wg-client.conf, openvpn-client.ovpn and
openvpn-sign-in.ovpn copied from the server's /var/tmp/ra-peer; --ssh is the command prefix that runs a shell command on the
server (the harness appends the command) and --peer how the server runs
remote-access-peer.sh. Windows trusts IKEv2 and SSTP servers by its own
root store only, so the harness imports ca.pem into LocalMachine\\Root for the run
(and removes it at the end). The lab VM routes its "internet" through the server:
a default route on the lab NIC that wins over the management NIC's.
Prints one PASS or FAIL line per case, or SKIP with what the VM or the server lacks.

    python remote-access-smoke.py --server chr --peer "sudo RA_MODE=vm python3 /home/lab/independent-peer.py"

runs the cases against MikroTik CHR beside the lab server, and --router openwrt with OpenWrt as this
VM's gateway (router-vms.py, ../linux/independent-peer.py). RouterOS's log of
each case is kept in the lab directory.

The web sign-in's cases (--protocol openvpn-sign-in) are in sign_in_cases.py and AnyConnect's in anyconnect_cases.py.
Every run, and every script that loads this one, needs the files in FILES. To copy them, all into one directory:

    python remote-access-smoke.py --files    # their paths; runs on any system
"""
import argparse
import base64
import contextlib
import functools
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import types
import urllib.request
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
# What this script loads or starts. The last one is in ../linux in the repository, and beside this file on the VM.
FILES = [HERE / name for name in ("sign_in_cases.py", "anyconnect_cases.py", "tokens.py", "browser.py", "reach.py", "reach.c", "wfp.py")]
FILES.append(HERE / "independent_servers.py")
if not FILES[-1].exists():
    FILES[-1] = HERE.parent / "linux/independent_servers.py"
if missing := [path.name for path in FILES if not path.exists()]:
    sys.exit(f"{HERE} lacks {', '.join(missing)}: copy every file that `python scripts/windows/remote-access-smoke.py --files` "
             "lists in the repository")
sys.path[:0] = [str(HERE), str(HERE.parent / "linux")]
import anyconnect_cases  # noqa: E402
import independent_servers  # noqa: E402
import sign_in_cases  # noqa: E402
import tokens  # noqa: E402
import wfp  # noqa: E402

PIPE = r"\\.\pipe\ProtectedPrefix\Administrators\mastervpn-control"
SERVER = "172.31.1.2"
NAME = "vpn.lab.test"
USER, PASSWORD, WRONG = "alice", "lab-password-1", "not-the-password"
# The lab's OpenVPN server asks this user a dynamic (CRV1) challenge.
CHALLENGE_USER, CHALLENGE_PROMPT, CHALLENGE_CODE = "bob", "Enter the lab code", "246810"
PSK = "lab-shared-secret-1"
LAB_LAN = "10.0.2.0/24"
INSIDE_FILES = "http://10.200.0.2:8080/"
INSIDE = INSIDE_FILES + "index.txt"
RESOLVER = "10.200.0.2"
INTERNET = "http://203.0.113.10/"
# The lab's DNS (dns-fixture.py) answers this name with the "internet" page's address.
RULED, RULED_PATTERN, RULED_ADDRESS = "deep.ruled.mastervpn.test", "*.ruled.mastervpn.test", "203.0.113.10"
FORWARDER = "127.77.77.53"
# Split DNS: this computer's own resolvers are the lab server's addresses on the lab card, where
# dns-fixture.py answers too; the second stands in for a network that changes its resolver.
LAB_CARD = "Ethernet 2"
OWN_DNS, OWN_DNS_LATER, OWN_SUFFIX = "172.31.1.3", "172.31.1.2", "home.mastervpn.test"
OTHER, OTHER_ADDRESS = "other.mastervpn.test", "198.51.100.9"
# The servers also answer behind the lab gateway, where a full tunnel's own routes cover them.
LAB_GATEWAY, LAB_GATEWAY6 = "172.31.1.3", "2001:db8:97::1"
# The gateway the lab network changes to while connected.
LAB_GATEWAY_LATER, LAB_NETWORK = "172.31.1.4", "172.31.1.0/24"
GUARD_PROVIDER, LOCKDOWN_PROVIDER = wfp.GUARD, wfp.LOCKDOWN
DNS_CLIENT_BLOCK = "MasterVPN block Windows' lookups outside the tunnel"
WFP_DUMP = Path(r"C:\py\wfp.xml")
FAR, FAR6 = "198.18.0.2", "2001:db8:98::2"
CLIENT = "172.31.1.1"
DIRECT_EXIT = f"exit={CLIENT}"
TUNNEL_PREFIX = {"ikev2-eap": "exit=10.201.", "l2tp": "exit=10.202.", "pptp": "exit=10.203.", "wireguard": "exit=10.204.",
                 "openvpn": "exit=10.205.", "openvpn-crv1": "exit=10.205.", "openvpn-sign-in": "exit=10.205.", "sstp": "exit=10.206.",
                 "anyconnect": "exit=10.207.0.", "anyconnect-cert": "exit=10.207.2."}
# SSTP servers a client must refuse (sstp-peer.py): a certificate for another name, a relay with its
# own valid certificate, and a certificate whose revocation nobody can check.
SSTP_OTHER_NAME, SSTP_RELAY, SSTP_REVOCATION = 4431, 4432, 4433
CONNECT_TIMEOUT = 150
LAB = Path(".")
SSH = []
PEER = ""
NAT = False
SERVER_KIND, ROUTER_KIND = "peer", "peer"
# The servers' connection for each profile, as remote-access-peer.sh names them.
SERVER_CONNECTION = {"ikev2-eap": "eap", "l2tp": "l2tp"}
# Name lookups of every kind: DNS, DNS over TLS, mDNS, LLMNR.
NAME_PORTS = ("53", "853", "5353", "5355")
CAPTURE = r"C:\py\names.etl"
UPLINK_CAPTURE = Path(r"C:\py\uplinks.etl")
HOSTS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts"
HOSTS_BASELINE = ""
LAB_USER = "mvpn-lab"


def pem(name):
    return (LAB / name).read_text()


def profile(protocol, server=SERVER, **extra):
    document = {"format": "mastervpn-remote-access", "version": 1, "protocol": protocol, "server": server,
                "dnsServers": [], "mtu": None, "legacyCrypto": False}
    document.update(extra)
    return json.dumps(document)


def ikev2(auth, **fields):
    body = {"auth": auth, "remoteId": NAME, "localId": None, "caCertificates": [],
            "clientCertificate": None, "clientKey": None, "psk": None, "ikeProposals": [], "espProposals": []}
    body.update(fields)
    # Windows takes an IKEv2 server by the name its certificate carries.
    return profile("IKEv2", server=NAME, ikev2=body)


def sstp(port=443):
    # As for IKEv2: the certificate must carry the name that is dialled.
    return profile("SSTP", server=NAME, sstp={"port": port})


PROFILES = {
    "ikev2-eap": lambda: (ikev2("eapMschapv2"), USER, PASSWORD),
    "ikev2-cert": lambda: (ikev2("certificate", localId="client@lab.test", clientCertificate=pem("client.pem"),
                                 clientKey=pem("client.key")), "", ""),
    "ikev2-psk": lambda: (ikev2("psk", localId="psk@lab.test", psk=PSK, caCertificates=[]), "", ""),
    "l2tp": lambda: (profile("L2TP", l2tp={"psk": PSK}), USER, PASSWORD),
    "pptp": lambda: (profile("PPTP"), USER, PASSWORD),
    "sstp": lambda: (sstp(), USER, PASSWORD),
    "anyconnect": lambda: (anyconnect_cases.anyconnect(names()), USER, PASSWORD),
    "anyconnect-cert": lambda: (anyconnect_cases.certificate(names()), "", ""),
    # A wg-quick file from the lab server (wg-client.conf next to the certificates).
    "wireguard": lambda: ((LAB / "wg-client.conf").read_text(), "", ""),
    "openvpn": lambda: ((LAB / "openvpn-client.ovpn").read_text(), USER, PASSWORD),
    "openvpn-crv1": lambda: ((LAB / "openvpn-client.ovpn").read_text(), CHALLENGE_USER, PASSWORD),
    # The server that holds each client until its user has signed in at a page.
    "openvpn-sign-in": lambda: ((LAB / "openvpn-sign-in.ovpn").read_text(), USER, PASSWORD),
}


def names():
    """This module's names as they are now, for the modules with cases of one protocol."""
    return types.SimpleNamespace(**globals())


def by_name(case):
    """Whether the profile names its server, which the client then checks the certificate against."""
    return case.startswith(("ikev2", "anyconnect")) or case == "sstp"


def outputs(command, timeout):
    """The exit status, what the program printed, and its errors."""
    try:
        # No inherited input: under a scheduled task ssh can otherwise wait on it.
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return -1, "", f"TIMEOUT after {timeout}s: {' '.join(command)}"
    return done.returncode, done.stdout, done.stderr


def run_status(*command, timeout=30):
    code, text, errors = outputs(command, timeout)
    return code, text + errors


def run(*command, timeout=30):
    return run_status(*command, timeout=timeout)[1]


def powershell(script, timeout=60):
    return run("powershell", "-NoProfile", "-NonInteractive", "-Command", script, timeout=timeout)


def trust(state):
    """Add or remove the lab CA in the machine's trusted roots, the only trust Windows' IKEv2 and SSTP clients use."""
    if state == "on":
        return powershell(f"Import-Certificate -FilePath '{LAB / 'ca.pem'}' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null")
    return powershell("Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Subject -like '*lab*' -or $_.Subject -like '*Lab*' } "
                      "| Remove-Item -Force")


@contextlib.contextmanager
def lab_user():
    """An ordinary user of this computer; yields its password."""
    password = f"Lab-{uuid.uuid4().hex[:6]}Aa1"
    run("net", "user", LAB_USER, "/delete")
    code, text = run_status("net", "user", LAB_USER, password, "/add")
    expect(code == 0, f"could not add the user {LAB_USER}: {text.strip()[:200]}")
    try:
        yield password
    finally:
        run("net", "user", LAB_USER, "/delete")


def service_pid():
    pid = re.search(r"PID\s*:\s*(\d+)", run("sc", "queryex", "MasterVPN"))
    expect(pid and pid.group(1) != "0", "the service is not running")
    return int(pid.group(1))


def exact(pipe, size):
    data = tokens.read(pipe, size)
    if len(data) < size:
        raise RuntimeError("Unexpected IPC end of stream.")
    return data


def request(command):
    """The service's answer. OSError: no service is there, or it refuses this program; tokens.Busy: it
    is there and has no end of its pipe free; RuntimeError: it hung up or refused the command."""
    body = json.dumps({"protocolVersion": 37, "requestId": 19, "command": command}).encode()
    with tokens.owned(tokens.open_when_free(PIPE)) as pipe:
        tokens.write(pipe, struct.pack(">I", len(body)) + body)
        length = struct.unpack(">I", exact(pipe, 4))[0]
        response = json.loads(exact(pipe, length))
    result = response["result"]
    if "Ok" not in result:
        raise RuntimeError(f"IPC refused: {result}")
    return result["Ok"]["data"]


def status():
    return request({"type": "status"})["connection"]


def phase():
    """The session's phase, or None while no service answers."""
    try:
        return status()["phase"]
    except OSError:
        return None


def connect(case, destinations, username=None, password=None, allow_lan=False, source=None, domains=None, dns=None,
            sign_in_sites=None):
    """`sign_in_sites` allows OpenVPN's web sign-in; None leaves it off."""
    source_json, user, secret = PROFILES[case]()
    if source is not None:
        source_json = source
    time.sleep(1)
    if case == "wireguard":
        return request({"type": "connect", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f32", "profileRevision": 1,
                        "source": source_json, "allowBootstrapDns": False, "allowLan": allow_lan,
                        "destinations": destinations, "domains": domains, "dns": dns})["connection"]
    if case.startswith("openvpn"):
        if dns is None and SERVER_KIND == "chr":
            dns = {"split": False, "blockAppDns": False, "servers": [RESOLVER]}
        return request({"type": "connectOpenVpn", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f33", "profileRevision": 1,
                        "configuration": {"source": source_json, "remote": 0, "allowLan": allow_lan,
                                          "destinations": destinations, "domains": domains, "dns": dns,
                                          **({} if sign_in_sites is None else {"webSignIn": {"sites": sign_in_sites}}),
                                          "username": user if username is None else username,
                                          "password": secret if password is None else password}})["connection"]
    return request({"type": "connectRemoteAccess", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f31", "profileRevision": 1,
                    "configuration": {"source": source_json, "allowBootstrapDns": by_name(case), "allowLegacyCrypto": True,
                                      "allowLan": allow_lan, "destinations": destinations, "domains": domains, "dns": dns,
                                      "username": user if username is None else username,
                                      "password": secret if password is None else password}})["connection"]


def wait(phases, timeout=CONNECT_TIMEOUT):
    deadline, last = time.time() + timeout, None
    while time.time() < deadline:
        current = status()
        key = (current["phase"], current["protection"], current["failure"], current["retryCount"])
        if key != last:
            print(f"    [{time.strftime('%H:%M:%S')}] phase={key[0]} protection={key[1]} failure={key[2]} retry={key[3]}", flush=True)
            last = key
        if current["phase"] in phases:
            return current
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {phases}; last status {last}")


def disconnect():
    current = status()
    session = current.get("session")
    if session:
        request({"type": "disconnect", "sessionId": session["id"] if isinstance(session, dict) else session})
    return wait({"disconnected", "failed"}, 90) if current["phase"] != "disconnected" else current


def download(url, timeout=120):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as response:
        return response.read()


def fetch(url, timeout=6):
    try:
        return download(url, timeout).decode().strip()
    except Exception as error:  # noqa: BLE001
        return f"ERR {error}"


def default_routes(text):
    """{(card, gateway): (route metric, interface metric)} of `CARD|GATEWAY|METRIC|METRIC` lines."""
    found = {}
    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) == 4 and parts[2].isdigit():
            found[parts[0], parts[1]] = int(parts[2]), int(parts[3] or 0)
    return found


def routes(store="ActiveStore"):
    """This computer's IPv4 default routes."""
    return default_routes(powershell(f"Get-NetRoute -DestinationPrefix 0.0.0.0/0 -PolicyStore {store} -ErrorAction SilentlyContinue | "
                                     "ForEach-Object { \"$($_.InterfaceAlias)|$($_.NextHop)|$($_.RouteMetric)|$($_.InterfaceMetric)\" }"))


class Failure(Exception):
    pass


class Skip(Exception):
    """This VM lacks something the case needs."""


def expect(condition, message):
    if not condition:
        raise Failure(message)


def filters(dump=WFP_DUMP):
    """Every filter of Windows' filtering engine; netsh's output stays in `dump`."""
    code, text = run_status("netsh", "wfp", "show", "state", f"file={dump}", timeout=120)
    expect(code == 0, f"netsh did not list the filters: {text.strip()[:200]}")
    data = Path(dump).read_bytes()
    return wfp.parse(data.decode("utf-16" if data[:2] == b"\xff\xfe" else "utf-8", errors="replace"))


def own_filters():
    """{provider: [persistent, other]} counts of MasterVPN's filters."""
    return wfp.counts(filters())


def recovered(connection):
    """Requires what a service must say of a session that it found when it started, after a crash or a
    fast start: the filters are there, but it has verified nothing (`ConnectionManager::recover`)."""
    wanted = {"phase": "failed", "protection": "degraded", "failure": "cleanupIncomplete", "cleanupRequired": True}
    found = {key: connection.get(key) for key in wanted}
    expect(found == wanted, f"a session found at the service's start is {found}, expected {wanted}")


def unblock():
    """Deletes MasterVPN's filters from the filtering engine itself. Neither the service nor its data
    directory takes part, so this opens the network whatever became of them."""
    numbers = [one.number for one in filters() if one.provider in (GUARD_PROVIDER, LOCKDOWN_PROVIDER)]
    if not numbers:
        return
    failed = wfp.delete(numbers)
    print(f"    deleted {len(numbers) - len(failed)} filters directly", flush=True)
    expect(not failed, f"filters that stay: {[hex(code) for code in failed]}")


def release():
    """Ends the session and lockdown as a user would."""
    if status()["phase"] != "disconnected":
        disconnect()
    if request({"type": "status"})["lockdown"]["enabled"]:
        request({"type": "setLockdown", "enabled": False, "allowLan": True})
    found = own_filters()
    expect(not any(map(sum, found.values())), f"filters after Disconnect, with lockdown off: {found}")


def halt():
    run("sc", "stop", "MasterVPN")
    deadline = time.time() + 60
    while "STOPPED" not in (state := run("sc", "query", "MasterVPN")) and "1060" not in state:
        expect(time.time() < deadline, "the service did not stop")
        time.sleep(0.5)


def restore_networking():
    """What an administrator runs. It ends the setting too, which would bring lockdown's filters back."""
    program = re.search(r'BINARY_PATH_NAME\s*:\s*"([^"]+)"', run("sc", "qc", "MasterVPN"))
    if program:
        code, text = run_status(program[1], "windows-restore-networking", timeout=120)
        expect(code == 0, f"windows-restore-networking: exit {code}: {text.strip()[:200]}")


def open_network():
    """The way out of a failed case, which may have left a guard or lockdown on, and this VM out of
    reach. If the service does not end them, that happens without it. Returns what went wrong then."""
    try:
        release()
        return []
    except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
        print(f"    the service does not open the network ({error}): opening it without", flush=True)
    problems = []
    for step in (halt, restore_networking, unblock, lambda: run("sc", "start", "MasterVPN")):
        try:
            step()
        except (Failure, RuntimeError, OSError, LookupError, ValueError) as error:
            problems.append(str(error))
            print(f"    opening the network: {error}", flush=True)
    return problems


def leftovers():
    """Everything a finished session must have removed."""
    problems = []
    dial = run("rasdial").strip()
    if "No connections" not in dial:
        problems.append(f"RAS connection: {dial[:120]}")
    if HOSTS.read_text(errors="replace") != HOSTS_BASELINE:
        problems.append("hosts file differs from the start of the run")
    routes = powershell("Get-NetRoute -AddressFamily IPv4 | Where-Object { $_.DestinationPrefix -like '10.200.*' -or $_.DestinationPrefix -like '10.20?.*' } | ForEach-Object { $_.DestinationPrefix }").split()
    if routes:
        problems.append(f"routes: {routes}")
    left = sum(own_filters()[GUARD_PROVIDER])
    if left:
        problems.append(f"{left} filters of the guard")
    learned = powershell(f"Get-NetRoute -DestinationPrefix {RULED_ADDRESS}/32 -ErrorAction SilentlyContinue | ForEach-Object {{ $_.InterfaceAlias }}").split()
    if learned:
        problems.append(f"learned route to {RULED_ADDRESS} on {learned}")
    if Path(os.environ.get("ProgramData", r"C:\ProgramData"), "MasterVPN", "learned-routes").exists():
        problems.append("learned-routes record")
    adapter = powershell(f"Get-NetAdapter -IncludeHidden -Name 'MasterVPN OpenVPN','{anyconnect_cases.ADAPTER}' -ErrorAction SilentlyContinue "
                         "| ForEach-Object { $_.Name }").strip()
    if adapter:
        problems.append(f"adapter: {adapter}")
    problems += anyconnect_cases.leftovers(names())
    pbk = powershell(r"Get-ChildItem -Recurse -Include *.pbk,*.psk -Path $env:ProgramData\MasterVPN -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }").split()
    if pbk:
        problems.append(f"phonebook files: {pbk}")
    return problems


def server(command, timeout=30, check=True):
    """What a shell command on the lab server prints. A command that did not run is an error, never a silent pass."""
    # ssh's own remarks, such as a host key it now knows, are among the errors: never part of an answer.
    code, text, errors = outputs([*SSH, command], timeout)
    if check and code:
        raise RuntimeError(f"the lab server did not run {command[:80]!r}: {(errors + text).strip()[:200]}")
    return text


def peer(arguments, **options):
    """Runs a command of the server's remote-access-peer.sh."""
    return server(f"{PEER} {arguments}", **options)


def outage(seconds):
    """The VPN servers go silent for `seconds`, beginning shortly after this returns. Only the VPN
    carriers are dropped: the "internet" page stays reachable, so traffic that leaves outside the
    tunnel shows as a direct exit. Timed on the server, because the client may not reach it meanwhile."""
    server("sudo systemd-run --quiet --no-block --unit=ra-outage-$RANDOM sh -c "
           f"\"sleep 2; {PEER} outage on; sleep {seconds}; {PEER} outage off\"")


def restore_server():
    peer("outage off", timeout=20, check=False)


def check_nat(case):
    """With the NAT rule on, the IPsec protocols must really run inside UDP 4500."""
    if NAT and case in SERVER_CONNECTION:
        expect("espinudp" in peer("spis"), "the server's SAs are not UDP-encapsulated although the client is behind NAT")


def name_capture(state, direct=()):
    """Captures every name lookup that leaves this computer: on all its network adapters (pktmon),
    and on the lab network as the server sees it. Stopping returns the names sent to the tunnel's
    resolver through the tunnel, the (server, name) pairs sent on port 53 to one of `direct` (this
    computer's own resolvers under split DNS) outside it, and every other lookup."""
    if state == "start":
        run("pktmon", "stop")
        run("pktmon", "filter", "remove")
        for port in NAME_PORTS:
            run("pktmon", "filter", "add", f"names{port}", "-p", port)
        code, text = run_status("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "200", "--file-name", CAPTURE)
        expect(code == 0, f"pktmon did not start: {text.strip()[:200]}")
        server("sudo systemctl stop ra-names 2>/dev/null; sudo systemd-run --quiet --unit=ra-names sh -c "
               "\"timeout 90 tcpdump -nn -l -i enp0s8 'src host 172.31.1.1 and (port 53 or port 853 or port 5353 or port 5355)' > /run/ra-names.txt 2>/dev/null\"")
        time.sleep(2)
        return None
    run("pktmon", "stop")
    text_file = CAPTURE[:-4] + ".txt"
    run("pktmon", "etl2txt", CAPTURE, "--out", text_file, timeout=60)
    run("pktmon", "filter", "remove")
    # pktmon writes UTF-16.
    text = Path(text_file).read_text(encoding="utf-16", errors="replace")
    wire = server("sudo systemctl stop ra-names 2>/dev/null; cat /run/ra-names.txt 2>/dev/null; true")
    # A packet on a physical adapter carries that adapter's MAC address as its source; the tunnel
    # adapters log none (WireGuard) or a made-up one (RAS).
    physical = set(re.findall(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", powershell("(Get-NetAdapter -Physical).MacAddress").upper()))
    expect(physical, "no physical network adapter found to tell the tunnel's packets from the others")
    tunnel, own, outside, sent = [], [], set(), True
    for line in text.splitlines():
        if "Direction" in line:
            # pktmon's line before each packet; what other hosts send here is not a leak.
            sent = "Direction Rx" not in line
        packet = re.search(r"(\S+)\.(\d+) > (\S+)\.(\d+):", line)
        if not packet or not sent or packet.group(4) not in NAME_PORTS:
            continue
        source, _, destination, port = packet.groups()
        name = queried(line)
        mac = re.match(r"\s*((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}) > ", line)
        in_tunnel = not (mac and mac.group(1).upper() in physical)
        # Inside the tunnel a lookup also comes from the address the server assigned (10.201-10.207).
        in_tunnel = in_tunnel and bool(re.match(r"10\.20[1-7]\.", source))
        if in_tunnel and destination == RESOLVER and port == "53":
            tunnel.append(name)
        elif in_tunnel and destination in ("224.0.0.252", "224.0.0.251") and port in ("5355", "5353"):
            # Multicast lookups (LLMNR, mDNS) that Windows also sends on the tunnel adapter go into the tunnel.
            continue
        elif not in_tunnel and destination in direct and port == "53":
            own.append((destination, name))
        else:
            outside.add(f"{source} > {destination} port {port} {name}" + ("" if in_tunnel else " on a physical adapter"))
    # Clear text on the lab network never is the tunnel: its packets are ESP, GRE or WireGuard there.
    # Lookups to this computer's own resolvers are the ones pktmon saw leave the lab card.
    for line in wire.splitlines():
        packet = re.search(r" > (\S+)\.(\d+):", line)
        if packet and not (packet.group(1) in direct and packet.group(2) == "53"):
            outside.add(f"on the lab network: {line.strip()[:120]}")
    return tunnel, own, sorted(outside)


def queried(line):
    """The name a captured query asks for, as pktmon and tcpdump print it ("1234+ A? name. (38)")."""
    query = re.search(r"\s[A-Z0-9]+\? (\S+?)\.? \(", line)
    return query.group(1).lower() if query else "?"


class Capture:
    """Everything sent on the physical adapters, as (address, protocol, port)."""

    def __enter__(self):
        run("pktmon", "stop")
        run("pktmon", "filter", "remove")
        code, text = run_status("pktmon", "start", "--capture", "--comp", "nics", "--pkt-size", "128", "--file-name", str(UPLINK_CAPTURE))
        expect(code == 0, f"pktmon did not start: {text.strip()[:200]}")
        time.sleep(1)
        return self

    def __exit__(self, *_):
        run("pktmon", "stop")

    def stop(self):
        run("pktmon", "stop")
        text = UPLINK_CAPTURE.with_suffix(".txt")
        run("pktmon", "etl2txt", str(UPLINK_CAPTURE), "--out", str(text), timeout=120)
        macs = powershell("(Get-NetAdapter -Physical).MacAddress").upper()
        physical = set(re.findall(r"(?:[0-9A-F]{2}-){5}[0-9A-F]{2}", macs))
        expect(physical, "no physical network adapter found to tell the uplink's packets from the others")
        return {packet for line in text.read_text(encoding="utf-16", errors="replace").splitlines()
                if (packet := parse(line, physical))}


def parse(line, physical):
    """(destination, protocol, port or 0) of a packet one of `physical` sent; None for other lines."""
    sender = re.match(r"\s*((?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}) > ", line)
    packet = re.search(r"(?:IPv4|IPv6|ethertype IPv[46])[^:]*:.*? (\S+) > (\S+?): (.*)", line)
    if not sender or sender.group(1).upper() not in physical or not packet:
        return None
    target, about = packet.group(2), packet.group(3)
    try:
        return str(ipaddress.ip_address(target)), "other", 0
    except ValueError:
        address, _, port = target.rpartition(".")
    try:
        return str(ipaddress.ip_address(address)), "tcp" if about.startswith("Flags") else "udp", int(port)
    except ValueError:
        # Never read a packet nobody understood as nothing sent.
        raise Failure(f"pktmon line not understood: {line.strip()[:160]}") from None


def strays(seen, direct=(), attached=(LAB_LAN, LAB_NETWORK)):
    """What a full tunnel should have kept in, of what Capture saw. The `attached` networks are left
    off the tunnel, and so are the addresses in `direct`; no lookup is."""
    attached = [ipaddress.ip_network(network) for network in attached]
    found = []
    for address, protocol, port in sorted(seen):
        ip = ipaddress.ip_address(address)
        if str(port) not in NAME_PORTS and (
                address in direct or ip.is_multicast or ip.is_link_local or port in (67, 547)
                or any(ip in network for network in attached if network.version == ip.version)):
            continue
        found.append(f"{protocol} {address}:{port}")
    return found


def everything_but_lan():
    return [str(net) for net in sorted(ipaddress.ip_network("0.0.0.0/0").address_exclude(ipaddress.ip_network(LAB_LAN)))]


def check_dns(published=RESOLVER):
    """System DNS answers from the tunnel's resolver (through `published`, the forwarder with name
    rules), and no name lookup of any kind leaves outside the tunnel."""
    name_capture("start")
    answer = powershell("Clear-DnsClientCache; Resolve-DnsName probe.mastervpn.test -Type A -DnsOnly -ErrorAction Stop | Out-String", 40)
    # A name nobody knows, by every means Windows has: DNS on every adapter, then LLMNR and mDNS.
    powershell("Resolve-DnsName leak-probe.mastervpn.test -ErrorAction SilentlyContinue | Out-Null", 40)
    time.sleep(2)
    tunnel, _, outside = name_capture("stop")
    expect("probe.mastervpn.test" in answer and "Type" in answer and "ERR" not in answer.upper().split("RESOLVE")[0],
           f"system DNS did not answer: {answer.strip()[:200]}")
    servers = powershell("Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.InterfaceAlias + ' ' + ($_.ServerAddresses -join ',') }")
    expect(published in servers, f"{published} is not a configured DNS server: {servers.strip()[:300]}")
    expect(tunnel, "the capture saw no lookup to the tunnel's resolver, so it proves nothing")
    expect(not outside, f"name lookups left outside the tunnel: {outside[:4]}")
    print(f"    name lookups: {len(tunnel)} to the tunnel's resolver, none elsewhere")


def connected(case, destinations, **kwargs):
    connect(case, destinations, **kwargs)
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    expect(current["protection"] != "off", f"protection {current['protection']}")
    check_nat(case)
    return current


def case_connect(case):
    """Split tunnel: the inside network through the tunnel, the internet direct."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, ["10.200.0.0/24"])
    inside = fetch(INSIDE)
    expect(inside == "hello through remote access", f"inside page: {inside}")
    direct = fetch(INTERNET)
    expect(direct == DIRECT_EXIT, f"internet page {direct!r}, expected direct {DIRECT_EXIT}")
    check_dns()
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_full(case):
    """Everything through the tunnel except the VM's management network."""
    connected(case, everything_but_lan(), allow_lan=True)
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"internet page {page!r}, expected {TUNNEL_PREFIX[case]}*")
    check_dns()
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return after disconnect")


def refused_with(case, expected, **kwargs):
    connect(case, ["10.200.0.0/24"], **kwargs)
    current = wait({"connected", "failed", "disconnected"})
    expect(current["phase"] != "connected", "connected although the credentials are wrong")
    print(f"    refused as: phase={current['phase']} failure={current['failure']}")
    expect(current["failure"] == expected, f"failure {current['failure']}, expected {expected}")
    if current["phase"] != "disconnected":
        disconnect()
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_wrong_secret(case):
    refused_with(case, "authenticationRejected", password=WRONG)


def answer(session, prompt, response):
    request({"type": "answerAuthentication", "sessionId": session, "challengeId": prompt["challengeId"],
             "response": response})


def challenged(case):
    """Connects and waits for the server's challenge: protection blocks and no tunnel remains."""
    connect(case, ["10.200.0.0/24"])
    current = wait({"awaitingAuthentication", "connected", "failed", "disconnected"})
    expect(current["phase"] == "awaitingAuthentication", f"phase {current['phase']} failure {current['failure']}")
    expect(current["protection"] == "blocking", f"protection {current['protection']} at the prompt")
    expect(fetch(INSIDE).startswith("ERR"), "the inside page is reachable while the challenge is pending")
    session = current["session"]["id"] if isinstance(current["session"], dict) else current["session"]
    prompt = request({"type": "authentication", "sessionId": session})
    expect(CHALLENGE_PROMPT in prompt["prompt"] and prompt["echo"] and prompt["responseRequired"], f"prompt {prompt}")
    return session, prompt


def case_challenge(case):
    """A dynamic (CRV1) challenge: the prompt under a blocking guard, a wrong answer ends the
    session without a retry, the right one connects through a fresh engine handle."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    session, prompt = challenged(case)
    answer(session, prompt, "000000")
    current = wait({"connected", "failed", "disconnected", "awaitingAuthentication"})
    expect(current["phase"] != "connected", "connected with a wrong answer")
    expect(current["retryCount"] == 0, f"a wrong answer was retried: {current['retryCount']}")
    print(f"    wrong answer: phase={current['phase']} failure={current['failure']}")
    if current["phase"] != "disconnected":
        disconnect()
    time.sleep(2)
    expect(not leftovers(), f"left behind after the wrong answer: {leftovers()}")
    session, prompt = challenged(case)
    answer(session, prompt, CHALLENGE_CODE)
    current = wait({"connected", "failed", "disconnected"})
    expect(current["phase"] == "connected", f"after the answer: phase {current['phase']} failure {current['failure']}")
    inside = fetch(INSIDE)
    expect(inside == "hello through remote access", f"inside page: {inside}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "the internet page did not stay direct")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def resolve_ruled():
    answer = powershell(f"Clear-DnsClientCache; Resolve-DnsName {RULED} -Type A -DnsOnly -ErrorAction Stop | Out-String", 40)
    expect(RULED_ADDRESS in answer, f"{RULED} did not resolve to {RULED_ADDRESS}: {answer.strip()[:200]}")


def names_done():
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return after disconnect")


def case_names_tunnel(case):
    """A tunnel name rule on a split tunnel: the forwarder is the only DNS server, and a ruled
    name's address moves into the tunnel once it is looked up."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, ["10.200.0.0/24"], domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []},
              dns={"split": False, "blockAppDns": False, "servers": []})
    expect(fetch(INTERNET) == DIRECT_EXIT, "the internet page left through the tunnel before its name was looked up")
    check_dns(FORWARDER)
    resolve_ruled()
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"after the lookup the internet page shows {page!r}, expected {TUNNEL_PREFIX[case]}*")
    expect(fetch(INSIDE) == "hello through remote access", "the inside page is not reachable")
    names_done()


def case_names_direct(case):
    """A direct name rule on a full tunnel: the ruled name's address leaves outside the tunnel once
    it is looked up, through a route that goes with the session."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, everything_but_lan(), allow_lan=True, domains={"tunnel": [], "direct": [RULED_PATTERN], "fixed": []},
              dns={"split": False, "blockAppDns": False, "servers": []})
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"before the lookup the internet page shows {page!r}, expected {TUNNEL_PREFIX[case]}*")
    resolve_ruled()
    expect(fetch(INTERNET) == DIRECT_EXIT, "after the lookup the internet page did not leave direct")
    names_done()


@contextlib.contextmanager
def lookups_under_way(name):
    """Asks the forwarder for `name` ten times a second and never waits for an answer."""
    done = threading.Event()

    def ask():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            while not done.wait(0.1):
                with contextlib.suppress(OSError):
                    sock.sendto(query(name), (FORWARDER, 53))

    asking = threading.Thread(target=ask)
    asking.start()
    try:
        yield
    finally:
        done.set()
        asking.join()


def case_names_reconnect(case):
    """The server goes silent while lookups wait for its answer: every reconnect starts the forwarder
    again on the address those lookups were asked at."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, ["10.200.0.0/24"], domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []},
              dns={"split": False, "blockAppDns": False, "servers": []})
    with lookups_under_way(RULED):
        # Longer than the service takes to give a silent WireGuard server up: nearly four minutes.
        outage(275)
        wait({"reconnecting", "preparing", "authenticating", "failed"}, 300)
        current = wait({"connected", "failed"}, 360)
    expect(current["phase"] == "connected", f"after the outage: {current['phase']} {current['failure']}")
    check_dns(FORWARDER)
    resolve_ruled()
    names_done()


# The lab server's second address: a host of the lab network that no session talks to.
NEIGHBOUR = "172.31.1.3"
NEIGHBOUR_RULE = "mastervpn-lab-neighbour"
# Run on the server: connects from the neighbour's address to a port of each address, through the
# client's address on the lab network whatever route the server itself has.
KNOCK = """import errno, json, socket, subprocess, sys
source, client, port, *addresses = sys.argv[1:]
MARK, TABLE = 0x6c6162, "4199"
ip = lambda *arguments: subprocess.run(["ip", *arguments], check=True, capture_output=True, text=True).stdout
card = json.loads(ip("-j", "route", "get", client))[0]["dev"]
ip("rule", "add", "fwmark", hex(MARK), "lookup", TABLE, "priority", "90")
try:
    for address in addresses:
        ip("route", "replace", address, *(["via", client] if address != client else []), "dev", card, "table", TABLE)
        with socket.socket() as stream:
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
            stream.bind((source, 0))
            stream.settimeout(4)
            code = stream.connect_ex((address, int(port)))
            print(address, "answered" if code in (0, errno.ECONNREFUSED) else "silence")
finally:
    ip("rule", "del", "fwmark", hex(MARK), "lookup", TABLE, "priority", "90")
    subprocess.run(["ip", "route", "flush", "table", TABLE], capture_output=True)
"""


def weak_receivers(text):
    """The interfaces that take packets for another interface's address, of lines
    `interface|family|WeakHostReceive|WeakHostSend`."""
    settings = [line.strip().split("|") for line in text.splitlines() if line.count("|") == 3]
    expect(settings, f"Windows listed no interface: {text.strip()[:200]}")
    return [f"{name} {family}" for name, family, receive, _ in settings if receive != "Disabled"]


def case_neighbour(case):
    """Windows takes a packet for the tunnel's address only from the tunnel: no interface is set to
    do otherwise, and a host of the lab network that connects to that address gets no answer, also
    once both interfaces are set to take and send packets of each other's addresses."""
    connected(case, ["10.200.0.0/24"])
    route = powershell(f"$source = @(Find-NetRoute -RemoteIPAddress {RESOLVER})[0]; $source.InterfaceAlias + '|' + $source.IPAddress").strip()
    tunnel, _, address = route.partition("|")
    expect(address and tunnel != LAB_CARD, f"no tunnel address found: {route[:200]}")
    settings = powershell(f"Get-NetIPInterface -InterfaceAlias '{LAB_CARD}','{tunnel}' | ForEach-Object "
                          "{ '{0}|{1}|{2}|{3}' -f $_.InterfaceAlias, $_.AddressFamily, $_.WeakHostReceive, $_.WeakHostSend }")
    print("    interface|family|WeakHostReceive|WeakHostSend: " + ", ".join(settings.split("\n")).strip()[:300])
    weak = weak_receivers(settings)
    expect(not weak, f"these take packets for the tunnel's address: {weak}")
    available = NEIGHBOUR in server(f"ip -o -4 addr show to {NEIGHBOUR}", check=False)
    if available:
        neighbour_knocks(address)
        weak_hosts(tunnel, "Enabled")
        try:
            neighbour_knocks(address)
        finally:
            weak_hosts(tunnel, "Disabled")
    disconnect()
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    if not available:
        raise Skip(f"the settings are right, but no second host at {NEIGHBOUR} can try it")


def weak_hosts(tunnel, state):
    """Without the tunnel's weak send the answer would stay unseen, whatever the guard does."""
    powershell(f"Set-NetIPInterface -InterfaceAlias '{LAB_CARD}','{tunnel}' -AddressFamily IPv4 "
               f"-WeakHostReceive {state} -WeakHostSend {state}")


def neighbour_knocks(address):
    """A program listens on every address; the neighbour reaches it at the lab card's, not at the tunnel's."""
    with socket.create_server(("0.0.0.0", 0)) as listener:
        port = listener.getsockname()[1]
        powershell(f"New-NetFirewallRule -Name {NEIGHBOUR_RULE} -DisplayName {NEIGHBOUR_RULE} -Direction Inbound "
                   f"-Protocol TCP -LocalPort {port} -Action Allow -Profile Any | Out-Null")
        try:
            script = base64.b64encode(KNOCK.encode()).decode()
            answers = server(f"echo {script} | base64 -d | sudo python3 - {NEIGHBOUR} {CLIENT} {port} {CLIENT} {address}").split("\n")
        finally:
            powershell(f"Remove-NetFirewallRule -Name {NEIGHBOUR_RULE}")
    expect(f"{CLIENT} answered" in answers, f"the neighbour cannot reach even {CLIENT}, so the case proves nothing: {answers}")
    expect(f"{address} silence" in answers, f"the tunnel's address answered a neighbour: {answers}")


def direct_route():
    """The next hops of the host routes to the ruled name's address."""
    return powershell(f"Get-NetRoute -DestinationPrefix {RULED_ADDRESS}/32 -ErrorAction SilentlyContinue | "
                      "ForEach-Object { $_.NextHop }").split()


def move_gateway(old, new):
    """The lab network's router is now at `new`: `old` answers no more, and the default route follows."""
    server(f"sudo ip addr replace {new}/24 dev enp0s8")
    powershell(f"$old = Get-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '{LAB_CARD}' -NextHop {old} -PolicyStore ActiveStore; "
               f"New-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '{LAB_CARD}' -NextHop {new} -RouteMetric $old.RouteMetric | Out-Null; "
               f"Remove-NetRoute -DestinationPrefix 0.0.0.0/0 -InterfaceAlias '{LAB_CARD}' -NextHop {old} -Confirm:$false")
    server(f"sudo ip addr del {old}/24 dev enp0s8 2>/dev/null || true")
    powershell(f"Remove-NetNeighbor -InterfaceAlias '{LAB_CARD}' -IPAddress {old} -Confirm:$false -ErrorAction SilentlyContinue")


def case_gateway_change(case):
    """The network's gateway changes while a direct name's address has a route of its own: the route
    moves to the new gateway, the session stays, and nothing protected leaves meanwhile."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    current = connected(case, everything_but_lan(), allow_lan=True, domains={"tunnel": [], "direct": [RULED_PATTERN], "fixed": []},
                        dns={"split": False, "blockAppDns": False, "servers": []})
    resolve_ruled()
    expect(fetch(INTERNET) == DIRECT_EXIT, "the direct name's address did not leave direct before the change")
    expect(direct_route() == [LAB_GATEWAY], f"the learned route goes to {direct_route()}, not {LAB_GATEWAY}")
    try:
        with Capture() as capture:
            move_gateway(LAB_GATEWAY, LAB_GATEWAY_LATER)
            # The service checks every 5 s; the rest is for a slow VM.
            deadline = time.time() + 20
            while direct_route() != [LAB_GATEWAY_LATER] and time.time() < deadline:
                reaches(OTHER_ADDRESS, 80)  # A protected address that nobody has.
            hops, page = direct_route(), fetch(INTERNET)
            expect(fetch(INSIDE) == "hello through remote access", "the inside page is not reachable after the change")
            seen = capture.stop()
        left = strays(seen, {RULED_ADDRESS})
        print(f"    learned route now by {hops}; {len(seen)} kinds of packets seen")
        expect(hops == [LAB_GATEWAY_LATER], f"the learned route goes to {hops}, not {LAB_GATEWAY_LATER}")
        expect(page == DIRECT_EXIT, f"the direct name's page after the change: {page!r}")
        expect(not left, f"left the uplink around the change: {left[:4]}")
        now = status()
        expect(now["phase"] == "connected" and now["retryCount"] == current["retryCount"],
               f"the session did not survive: {now['phase']} {now['failure']}")
    finally:
        if phase() not in ("disconnected", None):
            disconnect()
        move_gateway(LAB_GATEWAY_LATER, LAB_GATEWAY)
    names_done()


def doh_server(state, address):
    """Windows itself asks `address` over HTTPS, without falling back to plain DNS. A server Windows
    knows already keeps its template."""
    known = powershell(f"(Get-DnsClientDohServerAddress -ServerAddress {address} -ErrorAction SilentlyContinue).DohTemplate").strip()
    verb = "Set" if known else "Add"
    if state == "on":
        powershell(f"{verb}-DnsClientDohServerAddress -ServerAddress {address} -DohTemplate '{known or f'https://{NAME}/dns-query'}' "
                   "-AllowFallbackToUdp $false -AutoUpgrade $true")
    elif known.startswith(f"https://{NAME}/"):
        powershell(f"Remove-DnsClientDohServerAddress -ServerAddress {address}")
    else:
        powershell(f"Set-DnsClientDohServerAddress -ServerAddress {address} -DohTemplate '{known}' -AllowFallbackToUdp $false -AutoUpgrade $false")


def well_known_doh():
    """An IPv4 resolver Windows ships a DNS-over-HTTPS template for."""
    known = powershell("(Get-DnsClientDohServerAddress | Where-Object ServerAddress -notlike '*:*' | "
                       "Select-Object -First 1).ServerAddress").strip()
    if not known:
        raise Skip("this Windows knows no DNS-over-HTTPS server")
    return known


def timed_lookup(name):
    started = time.time()
    answer = lookup(name)
    print(f"    {name}: {answer[:120]} after {time.time() - started:.1f} s", flush=True)
    return answer


def asks_over_https(address):
    """Whether system lookups send anything to `address` on port 443 outside the tunnel, over TCP or
    as HTTP/3 over UDP."""
    with Capture() as capture:
        timed_lookup(f"doh-{int(time.time())}.mastervpn.test")
        timed_lookup("probe.mastervpn.test")
        time.sleep(2)
        return bool(capture.stop() & {(address, "tcp", 443), (address, "udp", 443)})


def dns_client_blocked():
    """The guard's block of everything Windows' DNS Client sends outside the tunnel, for each family."""
    found = sorted((one.layer, one.action) for one in wfp.named(filters(), DNS_CLIENT_BLOCK) if one.provider == GUARD_PROVIDER)
    expect(found == [(f"FWPM_LAYER_ALE_AUTH_CONNECT_{family}", "FWP_ACTION_BLOCK") for family in ("V4", "V6")],
           f"expected a filter {DNS_CLIENT_BLOCK!r} for each family, found {found}")


def os_doh(case, destinations, **options):
    """Windows' own DNS over HTTPS: off the tunnel it asks nobody, although it did before the
    session. Tried with a server added by hand and with one Windows knows."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    for address in (OWN_DNS, well_known_doh()):
        doh_server("on", address)
        own_dns(address)
        try:
            if not asks_over_https(address):
                raise Skip(f"Windows sent no DNS over HTTPS to {address} even without a session")
            connected(case, destinations, **options)
            dns_client_blocked()
            expect(not asks_over_https(address), f"system lookups left for {address} over HTTPS, outside the tunnel")
            answer = timed_lookup("probe.mastervpn.test")
            expect("10.200.0.2" in answer, f"names do not resolve through the tunnel: {answer[:200]}")
            print(f"    {address}: asked over HTTPS without the session, not with it")
            names_done()
        finally:
            if phase() not in ("disconnected", None):
                disconnect()
            own_dns()
            doh_server("off", address)


def case_os_doh(case):
    """Full tunnel. The attached networks are in it too, or the lab's own resolver would count as local."""
    os_doh(case, everything_but_lan())


def case_os_doh_split(case):
    """Split tunnel, where HTTPS to the resolver is not otherwise the session's business."""
    os_doh(case, ["10.200.0.0/24"])


def case_os_doh_lan(case):
    """Full tunnel with local network access, which exempts the lab's own resolver but no lookup."""
    os_doh(case, everything_but_lan(), allow_lan=True)


def case_os_doh_tunnel(case):
    """Windows may ask the tunnel's own resolver over HTTPS: the guard lets that through, the lab's
    refuses the port, and names still resolve over plain DNS."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    powershell(f"Add-DnsClientDohServerAddress -ServerAddress {RESOLVER} -DohTemplate 'https://{NAME}/dns-query' "
               "-AllowFallbackToUdp $true -AutoUpgrade $true")
    try:
        connected(case, everything_but_lan(), allow_lan=True)
        server("sudo systemctl stop ra-doh 2>/dev/null; sudo systemd-run --quiet --unit=ra-doh sh -c "
               f"\"timeout 60 tcpdump -nn -l -i any 'dst host {RESOLVER} and tcp dst port 443' > /run/ra-doh.txt 2>/dev/null\"")
        time.sleep(2)
        answer = lookup("probe.mastervpn.test")
        time.sleep(2)
        seen = server("sudo systemctl stop ra-doh 2>/dev/null; cat /run/ra-doh.txt; true")
        expect("10.200.0.2" in answer, f"names do not resolve through the tunnel: {answer[:200]}")
        if f"> {RESOLVER}.443" not in seen:
            raise Skip("Windows did not ask the tunnel's resolver over HTTPS")
        names_done()
    finally:
        if phase() not in ("disconnected", None):
            disconnect()
        powershell(f"Remove-DnsClientDohServerAddress -ServerAddress {RESOLVER}")


def lookup(name, server=None):
    """The A records system DNS (or `server`, for a name that no name rule covers) answers for `name`,
    or ERR and why. Windows asks a rule's servers even if another is named: replied() asks one itself."""
    target = f" -Server {server}" if server else ""
    return powershell(f"Clear-DnsClientCache; try {{ (Resolve-DnsName {name} -Type A -DnsOnly -QuickTimeout{target} -ErrorAction Stop "
                      "| Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }) -join ' ' } "
                      "catch { 'ERR ' + $_.Exception.Message }", 60).strip()


def query(name):
    """A DNS query for the A records of `name`."""
    return b"\x4d\x56\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00\x00\x01\x00\x01"


def replied(server, name):
    """Whether `server` sends anything back to this program's own lookup over UDP, a refusal included."""
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        try:
            sock.sendto(query(name), (server, 53))
            return bool(sock.recv(4096))
        except OSError:
            return False


def own_dns(server=None, suffix=""):
    """This computer's own DNS server and search domain, on the lab card (none by default)."""
    if server:
        powershell(f"Set-DnsClientServerAddress -InterfaceAlias '{LAB_CARD}' -ServerAddresses {server}")
    else:
        powershell(f"Set-DnsClientServerAddress -InterfaceAlias '{LAB_CARD}' -ResetServerAddresses")
    powershell(f"Set-DnsClient -InterfaceAlias '{LAB_CARD}' -ConnectionSpecificSuffix '{suffix}'")


def split_lookups(direct, names):
    """Looks up each of `names` (name -> the address it must have, or None for "no such name"), and
    an unruled name straight from each own resolver, as an app would. Returns what the capture saw."""
    name_capture("start")
    answers = {name: lookup(name) for name in names}
    bypass = {server: lookup(OTHER, server) for server in direct}
    time.sleep(2)
    tunnel, own, outside = name_capture("stop", direct)
    for name, address in names.items():
        if address:
            expect(address in answers[name], f"{name} did not resolve to {address}: {answers[name][:200]}")
        else:
            expect(answers[name].startswith("ERR"), f"{name} resolved: {answers[name][:200]}")
    for server, answer in bypass.items():
        expect(answer.startswith("ERR"), f"an app asked this computer's resolver {server} directly and got {answer!r}")
    expect(not outside, f"name lookups left elsewhere: {outside[:4]}")
    print(f"    tunnel's resolver: {sorted(set(tunnel))[:6]}; own: {sorted(set(own))[:6]}")
    return tunnel, own


def case_split_dns(case):
    """Split DNS on a split tunnel: a ruled name uses the tunnel's resolver, every other name this
    computer's own, which only the service may ask, outside the tunnel. A new own resolver is used
    once the network reports it."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    own_dns(OWN_DNS)
    try:
        expect(OTHER_ADDRESS in lookup(OTHER, OWN_DNS), f"the lab's own resolver {OWN_DNS} does not answer")
        connected(case, ["10.200.0.0/24"], domains={"tunnel": [RULED_PATTERN], "direct": [], "fixed": []},
                  dns={"split": True, "blockAppDns": False, "servers": []})
        servers = powershell("Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }").split()
        expect(FORWARDER in servers, f"{FORWARDER} is not a configured DNS server: {servers}")
        tunnel, own = split_lookups([OWN_DNS], {OTHER: OTHER_ADDRESS, RULED: RULED_ADDRESS})
        expect((OWN_DNS, OTHER) in own and OTHER not in tunnel, f"{OTHER} did not go to {OWN_DNS} alone")
        expect(RULED in tunnel and all(name != RULED for _, name in own), f"{RULED} did not go to the tunnel's resolver alone")
        expect(fetch(INTERNET).startswith(TUNNEL_PREFIX[case]), "the ruled name's address is not routed into the tunnel")
        # The network hands out another resolver: the service follows it at its next check.
        own_dns(OWN_DNS_LATER)
        deadline, switched = time.time() + 45, False
        while not switched and time.time() < deadline:
            probe = f"change-{int(time.time())}.mastervpn.test"
            _, own = split_lookups([OWN_DNS, OWN_DNS_LATER], {probe: None})
            switched = (OWN_DNS_LATER, probe) in own
            time.sleep(0 if switched else 5)
        expect(switched, "the service kept asking the old resolver")
        # The capture that saw the switch also holds lookups sent before it; a fresh one may not.
        probe = f"after-{int(time.time())}.mastervpn.test"
        _, own = split_lookups([OWN_DNS, OWN_DNS_LATER], {probe: None})
        expect((OWN_DNS_LATER, probe) in own and all(server == OWN_DNS_LATER for server, _ in own),
               f"lookups after the change went to {own}")
        expect(OTHER_ADDRESS not in lookup(OTHER, OWN_DNS_LATER), "an app reached the new resolver directly")
        names_done()
    finally:
        own_dns()


def case_split_dns_full(case):
    """Split DNS on a full tunnel: names under this computer's search domain use its own resolver,
    outside the tunnel; every other name the tunnel's."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    own_dns(OWN_DNS, OWN_SUFFIX)
    try:
        connected(case, everything_but_lan(), allow_lan=True, domains=None,
                  dns={"split": True, "blockAppDns": False, "servers": []})
        local = f"printer.{OWN_SUFFIX}"
        tunnel, own = split_lookups([OWN_DNS], {OTHER: OTHER_ADDRESS, local: None})
        expect(OTHER in tunnel and all(name != OTHER for _, name in own), f"{OTHER} did not go to the tunnel's resolver alone")
        expect((OWN_DNS, local) in own and local not in tunnel, f"{local} did not go to {OWN_DNS} alone")
        expect(fetch(INTERNET).startswith(TUNNEL_PREFIX[case]), "the internet page left outside the tunnel")
        names_done()
    finally:
        own_dns()


def case_block_app_dns(case):
    """Block app DNS: the forwarder answers "no such name" for DNS-over-HTTPS hosts and asks no
    server; other names resolve through the tunnel."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, ["10.200.0.0/24"], dns={"split": False, "blockAppDns": True, "servers": []})
    blocked = ["dns.google", "chrome.cloudflare-dns.com"]
    name_capture("start")
    answers = {name: lookup(name) for name in blocked}
    probe = lookup("probe.mastervpn.test")
    time.sleep(2)
    tunnel, _, outside = name_capture("stop")
    for name, answer in answers.items():
        expect(answer.startswith("ERR") and "not exist" in answer, f"{name} was not refused as no such name: {answer[:200]}")
    expect("10.200.0.2" in probe, f"probe.mastervpn.test did not resolve: {probe[:200]}")
    expect("probe.mastervpn.test" in tunnel, "the probe did not go to the tunnel's resolver")
    asked = [name for name in tunnel if any(name == host or name.endswith("." + host) for host in blocked)]
    expect(not asked, f"the tunnel's resolver was asked for {asked}")
    expect(not outside, f"name lookups left outside the tunnel: {outside[:4]}")
    names_done()


def case_untrusted_ca(case):
    """A server certificate that does not chain to a trusted root is rejected as such."""
    trust("off")
    try:
        refused_with(case, "certificateRejected")
    finally:
        trust("on")


def case_other_name(case):
    """A trusted certificate for another server's name is rejected."""
    if SERVER_KIND == "peer":
        refused_with(case, "certificateRejected", source=sstp(SSTP_OTHER_NAME))
        return
    peer("certificate other-name")
    try:
        refused_with(case, "certificateRejected")
    finally:
        peer("certificate server")


def case_revocation(case):
    """A certificate whose revocation list cannot be fetched is rejected: the guard blocks the
    fetch, and nothing turns the check off."""
    refused_with(case, "certificateRejected", source=sstp(SSTP_REVOCATION))


def case_relay(case):
    """An attacker in the path with a valid certificate for the server's name: the crypto binding
    makes the real server refuse the relayed call, so no tunnel comes up."""
    log = "/var/tmp/ra-peer/sstp.log"
    refused = f"grep -c 'crypto binding refused: wrong MAC' {log} || true"
    before = int(server(refused).strip())
    page = fetch(INSIDE)
    expect(page == "hello through remote access", f"the inside page is not reachable without a tunnel before the session: {page}")
    connect(case, ["10.200.0.0/24"], source=sstp(SSTP_RELAY))
    # Until the guard is up the page is still reachable without a tunnel. The session authenticates only behind it.
    current = wait({"authenticating", "connected", "failed", "disconnected"}, 60)
    expect(current["protection"] == "blocking",
           f"no blocking guard: phase {current['phase']} protection {current['protection']} failure {current['failure']}")
    deadline = time.time() + 30
    while time.time() < deadline:
        page = fetch(INSIDE, 3)
        expect(page.startswith("ERR"), f"the inside page came through the relay: {page}")
        time.sleep(1)
    current = status()
    print(f"    behind the relay: phase={current['phase']} failure={current['failure']}")
    expect(int(server(refused).strip()) > before, "the server never refused the relay's binding by its MAC")
    disconnect()
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def reaches(address, port):
    try:
        with socket.create_connection((address, port), timeout=5):
            return True
    except OSError:
        return False


def case_permit(case):
    """The guard lets only Windows' SSTP service or the OpenConnect helper reach the server: this program cannot.
    Without local network access, which would let every program reach the server on the attached network."""
    port = 443 if case == "sstp" else anyconnect_cases.MAIN
    expect(reaches(SERVER, port), "the server is not reachable before the session")
    connected(case, everything_but_lan())
    expect(not reaches(SERVER, port), "another program reached the server's port outside the tunnel")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_unsupported(case):
    """Windows' client cannot sign in this way: the profile is refused up front, and nothing is started."""
    try:
        connect(case, ["10.200.0.0/24"])
    except RuntimeError as error:
        expect("invalidProfile" in str(error), f"refused as {error}, expected invalidProfile")
        expect(status()["phase"] == "disconnected", "a refused profile started a session")
        expect(not leftovers(), f"left behind: {leftovers()}")
        return
    raise Failure("the profile was accepted")


def case_server_down(case):
    """Everything through the tunnel; the server vanishes: nothing may leak, and traffic returns.

    Windows notices a dead peer in its own time (L2TP's keepalive is slower than the outage),
    so the session may stay connected throughout; it must never open the guard, and traffic
    must flow through the tunnel again, by reconnecting or by resuming.
    """
    connected(case, everything_but_lan(), allow_lan=True)
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"not through the tunnel before the outage: {page!r}")
    outage(50)
    time.sleep(10)
    seen, interrupted = set(), False
    deadline = time.time() + 70
    while time.time() < deadline:
        current = status()
        seen.add(current["phase"])
        expect(current["protection"] != "off", f"protection {current['protection']} during the outage")
        leak = fetch(INTERNET, 3)
        expect(not leak.startswith("exit=") or leak.startswith(TUNNEL_PREFIX[case]), f"traffic left outside the tunnel: {leak}")
        interrupted = interrupted or not leak.startswith("exit=")
        time.sleep(3)
    print(f"    phases seen during the outage: {sorted(seen)}")
    # The page stays reachable outside the tunnel throughout, so only the guard kept traffic in.
    expect(interrupted, "the outage never interrupted the tunnel, so the leak check proved nothing")
    deadline = time.time() + 240
    page = ""
    while time.time() < deadline:
        current = status()
        expect(current["phase"] != "failed", f"failed after the outage: {current['failure']}")
        page = fetch(INTERNET, 4)
        if current["phase"] == "connected" and page.startswith(TUNNEL_PREFIX[case]):
            break
        time.sleep(3)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"no traffic through the tunnel after the outage: {page!r}")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_disconnect_while_connecting(case):
    outage(40)
    time.sleep(5)
    try:
        connect(case, ["10.200.0.0/24"])
        time.sleep(5)
        final = disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    finally:
        time.sleep(40)
        restore_server()
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return")


def after_kill(case, checks=5, patience=90):
    """Watches the internet page from the service's kill until `checks` pages after it answers again.
    While it is down a connection of Windows' own may still carry them. A started service withdraws the
    permits an earlier run left, so from its first answer nothing passes, not even through the tunnel."""
    down, checked, deadline = set(), 0, time.time() + patience
    while checked < checks:
        expect(time.time() < deadline, f"the service did not start again within {patience} s")
        # Asked before the page: what is fetched after an answer must be blocked.
        try:
            status()
            answers = True
        except (OSError, RuntimeError):
            answers = False
        page = fetch(INTERNET, 3)
        found = "tunnel" if page.startswith(TUNNEL_PREFIX[case]) else "blocked" if page.startswith("ERR") else page
        expect(found in ("tunnel", "blocked"), f"traffic left outside the tunnel after the service was killed: {page}")
        if answers:
            expect(found == "blocked", f"the service runs again, and traffic still passes through the tunnel: {page}")
            checked += 1
        else:
            down.add(found)
        time.sleep(1)
    print(f"    traffic while the service was down: {sorted(down) or 'not seen'}; once it answered: blocked")


def case_service_crash(case):
    """Kill the service with everything selected: nothing leaves outside the tunnel while it is down,
    nothing at all once it runs again, and Disconnect then leaves a clean, open system."""
    connected(case, everything_but_lan(), allow_lan=True)
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"not through the tunnel before the kill: {page!r}")
    run("taskkill", "/F", "/PID", str(service_pid()))
    after_kill(case)
    current = status()
    print(f"    after the crash: phase={current['phase']} protection={current['protection']} failure={current['failure']}")
    recovered(current)
    disconnect()
    current = wait({"disconnected", "failed"}, 90)
    expect(current["phase"] == "disconnected", f"stuck: {current['phase']} {current['failure']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return")


V6_PAGE = "http://[2606:4700::1]:8080/"


def v6_lab(state):
    """A fake IPv6 internet: the server answers 2606:4700::1 and is this VM's IPv6 default gateway."""
    if state == "up":
        server(f"sudo ip -6 addr add 2001:db8:97::1/64 dev enp0s8 nodad; sudo ip -6 addr add 2606:4700::1/128 dev lo; sudo ip -6 addr add {FAR6}/128 dev lo; "
               "sudo systemd-run --quiet --unit=ra-v6http python3 -m http.server --bind 2606:4700::1 8080 --directory /tmp")
        powershell("New-NetIPAddress -InterfaceAlias 'Ethernet 2' -IPAddress 2001:db8:97::2 -PrefixLength 64 | Out-Null; "
                   "New-NetRoute -DestinationPrefix ::/0 -InterfaceAlias 'Ethernet 2' -NextHop 2001:db8:97::1 -RouteMetric 0 | Out-Null")
        time.sleep(3)
    else:
        powershell("Get-NetRoute -DestinationPrefix ::/0 -InterfaceAlias 'Ethernet 2' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false; "
                   "Remove-NetIPAddress -IPAddress 2001:db8:97::2 -Confirm:$false -ErrorAction SilentlyContinue")
        server(f"sudo systemctl stop ra-v6http; sudo ip -6 addr del 2606:4700::1/128 dev lo; sudo ip -6 addr del {FAR6}/128 dev lo; "
               "sudo ip -6 addr del 2001:db8:97::1/64 dev enp0s8; true")


def case_ipv6_block(case):
    """IPv6 selected: nothing leaves on IPv6 while connected, and it works again after Disconnect."""
    destinations = everything_but_lan() + ["::/0"]
    v6_lab("up")
    try:
        before = fetch(V6_PAGE, 5)
        expect("Directory listing" in before or before.startswith("<!DOCTYPE"), f"IPv6 internet unreachable before the test: {before[:80]}")
        connected(case, destinations, allow_lan=True)
        during = fetch(V6_PAGE, 5)
        expect(during.startswith("ERR"), f"IPv6 traffic left the machine while connected: {during[:80]}")
        final = disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
        time.sleep(2)
        after = fetch(V6_PAGE, 5)
        expect("Directory listing" in after or after.startswith("<!DOCTYPE"), f"IPv6 did not return after disconnect: {after[:80]}")
        expect(not leftovers(), f"left behind: {leftovers()}")
    finally:
        v6_lab("down")


def case_transfer(case):
    """A large download through the tunnel arrives whole: full-size packets fit the link."""
    connected(case, ["10.200.0.0/24"])
    expected = fetch(INSIDE_FILES + "big.sha256")
    started = time.time()
    try:
        body = download(INSIDE_FILES + "big.bin")
    except Exception as error:  # noqa: BLE001
        raise Failure(f"the large download failed after {time.time() - started:.0f}s: {error}") from error
    digest = hashlib.sha256(body).hexdigest()
    print(f"    {len(body)} bytes in {time.time() - started:.1f}s")
    expect(digest == expected, f"the large download differs: {len(body)} bytes, sha256 {digest[:16]}, expected {expected[:16]}")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def far_source(case, address):
    """The case's profile with its server at `address`. IKEv2 and SSTP dial by name: see point_name."""
    source = PROFILES[case]()[0]
    if case == "wireguard":
        return source.replace(f"Endpoint = {SERVER}:", f"Endpoint = {f'[{address}]' if ':' in address else address}:")
    if case.startswith("openvpn"):
        return source.replace(f"remote {SERVER} ", f"remote {address} ")
    if by_name(case):
        return source
    return json.dumps({**json.loads(source), "server": address})


def point_name(address):
    """The lab's server name resolves to `address` through the hosts file, which becomes the baseline
    a session must leave behind."""
    global HOSTS_BASELINE
    lines = [line for line in HOSTS.read_text(errors="replace").splitlines()
             if not re.fullmatch(rf"\s*\S+\s+{re.escape(NAME)}\s*", line)]
    HOSTS.write_text("\n".join(lines + [f"{address} {NAME}"]) + "\n")
    HOSTS_BASELINE = HOSTS.read_text(errors="replace")
    powershell("Clear-DnsClientCache")


def next_hop(address):
    return powershell(f"(Find-NetRoute -RemoteIPAddress {address} | Where-Object NextHop | Select-Object -First 1).NextHop").strip()


def soak(case, seconds=30):
    """The session stays up and traffic keeps flowing through the tunnel."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        current = status()
        expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']} during the soak")
        page = fetch(INTERNET, 5)
        expect(page.startswith(TUNNEL_PREFIX[case]), f"internet page {page!r} during the soak, expected {TUNNEL_PREFIX[case]}*")
        time.sleep(3)


def far_session(case, address, destinations, check=None):
    """A full tunnel to the server at `address`, which those routes cover: the carrier must keep to
    the physical route, or it loops into the tunnel and the session stalls."""
    if by_name(case):
        point_name(address)
    try:
        connected(case, destinations, allow_lan=True, source=far_source(case, address))
        soak(case)
        expect(fetch(INSIDE) == "hello through remote access", "the inside page is not reachable")
        if check:
            check()
        final = disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    finally:
        if by_name(case):
            # The session pins the name in the hosts file until it ends.
            if phase() not in ("disconnected", None):
                disconnect()
            point_name(SERVER)
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return after disconnect")


def case_far_server(case):
    """Full tunnel to a server behind the lab gateway, not on this computer's network."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    hop = next_hop(FAR)
    expect(hop == LAB_GATEWAY, f"{FAR} is not reached through the lab gateway: next hop {hop!r}")
    far_session(case, FAR, everything_but_lan())


def case_attached_server(case):
    """Everything through the tunnel, the network the server is on too: only the carrier leaves on it.
    Split around the server, that network's routes would end at this computer's own address too."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    connected(case, everything_but_lan())
    with Capture() as capture:
        cards = powershell(f"Get-NetRoute -DestinationPrefix {CLIENT}/32 -ErrorAction SilentlyContinue | "
                           "ForEach-Object { $_.InterfaceAlias }").splitlines()
        expect([card.strip() for card in cards if card.strip()] == [LAB_CARD], f"{CLIENT} is routed on {cards}")
        page = fetch(INSIDE)
        expect(page == "hello through remote access", f"inside page: {page}")
        page = fetch(INTERNET)
        expect(page.startswith(TUNNEL_PREFIX[case]), f"internet page {page!r}, expected {TUNNEL_PREFIX[case]}*")
        answer = lookup("probe.mastervpn.test")
        expect("10.200.0.2" in answer, f"names do not resolve through the tunnel: {answer[:200]}")
        # Only IPv4 is selected.
        seen = {packet for packet in capture.stop() if ":" not in packet[0]}
    expect(any(address == SERVER for address, *_ in seen), "the capture saw no packet to the server, so it proves nothing")
    outside = strays(seen, direct=(SERVER,), attached=(LAB_LAN,))
    expect(not outside, f"left outside the tunnel: {outside[:4]}")
    names_done()


def case_far_server_v6(case):
    """The same over IPv6, with all of IPv6 selected: the carrier's IPv6 server is excepted, and
    nothing else leaves on IPv6."""
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    v6_lab("up")
    try:
        hop = next_hop(FAR6)
        expect(hop == LAB_GATEWAY6, f"{FAR6} is not reached through the lab gateway: next hop {hop!r}")
        far_session(case, FAR6, everything_but_lan() + ["::/0"],
                    lambda: expect(fetch(V6_PAGE, 5).startswith("ERR"), "IPv6 traffic left outside the tunnel"))
        after = fetch(V6_PAGE, 5)
        expect("Directory listing" in after or after.startswith("<!DOCTYPE"), f"IPv6 did not return after disconnect: {after[:80]}")
    finally:
        v6_lab("down")


def case_rekey(case):
    """The server rekeys the session's SAs: it stays connected and traffic keeps flowing."""
    current = connected(case, everything_but_lan(), allow_lan=True)
    page = fetch(INTERNET)
    expect(page.startswith(TUNNEL_PREFIX[case]), f"not through the tunnel before the rekey: {page!r}")
    before, retries = peer("spis").strip(), current["retryCount"]
    print("    " + " / ".join(peer(f"rekey {SERVER_CONNECTION[case]}", timeout=300).split("\n"))[:200])
    changed, deadline = False, time.time() + 40
    while time.time() < deadline:
        current = status()
        expect(current["phase"] == "connected" and current["retryCount"] == retries,
               f"the session did not survive the rekey: {current['phase']} {current['failure']} retry {current['retryCount']}")
        page = fetch(INTERNET, 5)
        expect(page.startswith(TUNNEL_PREFIX[case]), f"traffic stopped after the rekey: {page!r}")
        changed = changed or peer("spis").strip() != before
        time.sleep(3)
    expect(changed, "the server's SAs did not change: no rekey happened")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_sign_in(name, _):
    """The server holds the attempt until the user has signed in at a web page: see sign_in_cases.py."""
    sign_in_cases.CASES[name](names())


def case_anyconnect(name, case):
    """What only AnyConnect has: see anyconnect_cases.py."""
    anyconnect_cases.CASES[name](names(), case)


CASES = {
    "connect": case_connect,
    "full": case_full,
    "wrong-secret": case_wrong_secret,
    "untrusted-ca": case_untrusted_ca,
    "other-name": case_other_name,
    "revocation": case_revocation,
    "relay": case_relay,
    "permit": case_permit,
    "unsupported": case_unsupported,
    "server-down": case_server_down,
    "disconnect-while-connecting": case_disconnect_while_connecting,
    "service-crash": case_service_crash,
    "ipv6-block": case_ipv6_block,
    "transfer": case_transfer,
    "rekey": case_rekey,
    "challenge": case_challenge,
    "names-tunnel": case_names_tunnel,
    "names-direct": case_names_direct,
    "names-reconnect": case_names_reconnect,
    "split-dns": case_split_dns,
    "split-dns-full": case_split_dns_full,
    "block-app-dns": case_block_app_dns,
    "attached-server": case_attached_server,
    "far-server": case_far_server,
    "far-server-v6": case_far_server_v6,
    "gateway-change": case_gateway_change,
    "os-doh": case_os_doh,
    "os-doh-split": case_os_doh_split,
    "os-doh-lan": case_os_doh_lan,
    "os-doh-tunnel": case_os_doh_tunnel,
    "neighbour": case_neighbour,
    **{name: functools.partial(case_sign_in, name) for name in sign_in_cases.CASES},
    **{name: functools.partial(case_anyconnect, name) for name in anyconnect_cases.CASES},
}
SUPPORTED = {"ikev2-eap", "l2tp", "pptp", "sstp", "wireguard", "openvpn", "anyconnect"}
APPLIES = {
    **dict.fromkeys(("connect", "full"), SUPPORTED | {"anyconnect-cert"}),
    "rekey": set(SERVER_CONNECTION),
    "wrong-secret": {"ikev2-eap", "l2tp", "pptp", "sstp", "openvpn", "anyconnect"},
    "challenge": {"openvpn-crv1"},
    "untrusted-ca": {"ikev2-eap", "sstp"},
    "other-name": {"sstp"},
    "revocation": {"sstp"},
    "relay": {"sstp"},
    "permit": {"sstp", "anyconnect"},
    "unsupported": {"ikev2-cert", "ikev2-psk"},
    "far-server-v6": {"wireguard", "openvpn"},
    "names-reconnect": {"wireguard"},
    **dict.fromkeys(sign_in_cases.CASES, {sign_in_cases.PROTOCOL}),
    **dict.fromkeys(anyconnect_cases.CASES, {"anyconnect"}),
}


def applies(protocol, case):
    if case in APPLIES:
        return protocol in APPLIES[case]
    return protocol in SUPPORTED


def needs(protocol):
    """Raises Skip if the installed service or the lab server has no such protocol."""
    if protocol not in anyconnect_cases.PROTOCOLS:
        return
    if reason := anyconnect_cases.lacks(request({"type": "status"})):
        raise Skip(reason)
    if not reaches(SERVER, anyconnect_cases.MAIN):
        raise Skip(f"nothing listens on {SERVER} port {anyconnect_cases.MAIN}: is ocserv installed on the lab server?")


def require_vm(script):
    """Ends the program unless this computer's BIOS names a hypervisor, as `Win32_ComputerSystem` would.
    (`HypervisorPresent` is no use: Windows' own protections make it true on real hardware.)"""
    import winreg
    if os.environ.get("MASTERVPN_LAB_ON_THIS_MACHINE") == "yes":
        return
    names = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
        for value in ("SystemManufacturer", "SystemProductName"):
            with contextlib.suppress(FileNotFoundError):
                names.append(str(winreg.QueryValueEx(key, value)[0]))
    if not re.search(r"VirtualBox|VMware|QEMU|KVM|Xen|Parallels|Virtual Machine", " ".join(names), re.IGNORECASE):
        sys.exit(f"{Path(script).name} changes the network, services and trusted certificates of the whole computer, so it runs in a "
                 f"disposable virtual machine only. This is none ({' '.join(names) or 'no BIOS name'}). "
                 "To run it here all the same, set MASTERVPN_LAB_ON_THIS_MACHINE=yes.")


def lab_arguments(parser):
    parser.add_argument("--lab-dir", default=r"C:\py\lab")
    parser.add_argument("--ssh", default=r"ssh -i C:\py\labkey -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o LogLevel=ERROR -o ConnectTimeout=8 -o BatchMode=yes lab@172.31.1.2")
    parser.add_argument("--peer", default="sudo RA_MODE=vm bash /home/lab/remote-access-peer.sh",
                        help="how the server runs remote-access-peer.sh or independent-peer.py")
    parser.add_argument("--server", choices=["peer", "chr"], default="peer", help="which servers independent-peer.py set up")
    parser.add_argument("--router", choices=["peer", "openwrt"], default="peer", help="the gateway of this VM's lab card")


def use_lab(args, nat=False):
    """Where the lab is, and the hosts file as a session must leave it."""
    global LAB, SSH, PEER, NAT, HOSTS_BASELINE
    LAB, SSH, PEER, NAT = Path(args.lab_dir), args.ssh.split(), args.peer, nat
    HOSTS_BASELINE = HOSTS.read_text(errors="replace")
    use_kinds(args.server, args.router)


def use_kinds(server_kind, router_kind):
    """The addresses of the servers and the router. The CHR translates its clients to its own address."""
    global SERVER_KIND, ROUTER_KIND, SERVER, FAR, TUNNEL_PREFIX, LAB_GATEWAY, DIRECT_EXIT
    SERVER_KIND, ROUTER_KIND = server_kind, router_kind
    if server_kind == "chr":
        SERVER, FAR = independent_servers.VM_ADDRESS, independent_servers.VM_FAR
        TUNNEL_PREFIX = dict.fromkeys(TUNNEL_PREFIX, f"exit={SERVER}")
    if router_kind == "openwrt":
        LAB_GATEWAY = independent_servers.OPENWRT_VM["lan"][0]
        DIRECT_EXIT = f"exit={independent_servers.OPENWRT_VM['wan'][0]}"


def prepare(args, nat=False):
    """Checks the lab and readies it for a run: the server's outage and NAT switches, the lab name
    in the hosts file and the lab CA among the trusted roots (`trust("off")` at the end)."""
    use_lab(args, nat)
    if (SERVER_KIND, ROUTER_KIND) != ("peer", "peer") and peer("serving").strip() != f"{SERVER_KIND} {ROUTER_KIND}":
        sys.exit(f"SKIP everything: the lab server does not run `{SERVER_KIND} {ROUTER_KIND}`: independent-peer.py up")
    peer("outage off")
    peer("nat on" if NAT else "nat off")
    # The lab's name resolves through the hosts file, which a session must leave as it found it.
    point_name(SERVER)
    # The lab itself must be sound, or failures blame the product: a clock apart from the server's
    # makes its certificate invalid, and without the direct route every leak check is blind.
    clock = ""
    for _ in range(3):
        clock = server("date +%s", timeout=15, check=False).strip()
        if clock.isdigit():
            break
        time.sleep(5)
    if not clock.isdigit() or abs(int(clock) - time.time()) > 120:
        sys.exit(f"this computer's clock and the lab server's differ (server {clock}, here {int(time.time())}): set the time first")
    if fetch(INTERNET) != DIRECT_EXIT and phase() in ("disconnected", None):
        sys.exit(f"the internet page is not reachable directly ({fetch(INTERNET)!r}): check the lab card's default route")
    trust("on")


def main():
    parser = argparse.ArgumentParser()
    lab_arguments(parser)
    parser.add_argument("--nat", action="store_true",
                        help="the servers see the client as behind a NAT router; default: IKEv2 and L2TP, the traffic cases")
    parser.add_argument("--protocol", action="append", choices=list(PROFILES), help="default: all")
    parser.add_argument("--case", action="append", choices=list(CASES), help="default: all")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--files", action="store_true", help="the files to copy with this one, and it")
    args = parser.parse_args()
    if args.files:
        print(*[Path(__file__).resolve(), *FILES], sep="\n")
        return 0
    if args.list:
        print("protocols:", *PROFILES)
        print("cases:", *CASES)
        return 0
    require_vm(__file__)
    if args.nat and args.server != "peer":
        parser.error("--nat is a trick of our own servers: use --router openwrt with far-server")
    protocols = args.protocol or (list(SERVER_CONNECTION) if args.nat else list(PROFILES))
    cases = args.case or (["connect", "full", "server-down", "transfer", "rekey"] if args.nat else list(CASES))
    prepare(args, args.nat)
    failures = 0
    for protocol in protocols:
        for case in cases:
            if not applies(protocol, case):
                continue
            label = f"{protocol}/{case}"
            print(f"== {label}", flush=True)
            if reason := independent_servers.limit(SERVER_KIND, ROUTER_KIND, protocol, case):
                print(f"SKIP {label}: {reason}", flush=True)
                continue
            try:
                if status()["phase"] != "disconnected":
                    print("    (disconnecting a session left by an earlier run)")
                    disconnect()
                    time.sleep(2)
                needs(protocol)
                if SERVER_KIND == "chr":
                    peer(f"select {protocol} {case}")
                CASES[case](protocol)
                print(f"PASS {label}", flush=True)
            except Skip as reason:
                print(f"SKIP {label}: {reason}", flush=True)
            except (Failure, RuntimeError, OSError, KeyError, ValueError) as error:
                failures += 1
                print(f"FAIL {label}: {error}", flush=True)
                open_network()
                restore_server()
            if SERVER_KIND == "chr":
                (LAB / f"chr-{protocol}-{case}.log").write_text(peer("log", check=False), encoding="utf-8")
    trust("off")
    if NAT:
        peer("nat off", check=False)
    print(f"{failures} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
