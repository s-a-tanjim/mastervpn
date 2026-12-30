#!/usr/bin/env python3
"""Qualify every engine of the installed controller against the servers of remote-access-peer.sh.

Run as root in the disposable VM with the installed controller and the peer up:

    remote-access-peer.sh up
    remote-access-smoke.py [--protocol P] [--case C]   # default: every protocol and case
    remote-access-smoke.py --nat             # the IPsec protocols again, as behind a NAT router
    remote-access-smoke.py --suspend --case suspend   # suspends the VM if its clock can wake it
    remote-access-smoke.py --server chr --router openwrt   # servers that are not ours: independent-peer.py
    remote-access-smoke.py --list

Each case connects through the controller's IPC, checks routing, DNS, the traffic
guard and cleanup, and prints one PASS or FAIL line with the reason, or SKIP with
what the VM or the server lacks. More cases: split_dns_cases.py, router_cases.py,
ipv6_only_cases.py, openconnect_cases.py and independent_cases.py. A failed case leaves the state of both ends in
/var/tmp/mastervpn-lab/logs, and with --server chr every case leaves RouterOS's log there.
"""
import argparse
import base64
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import independent_cases  # noqa: E402
import independent_servers  # noqa: E402
import app_leftovers  # noqa: E402
import arrival_cases  # noqa: E402
import ipc_client  # noqa: E402
import ipv6_only_cases  # noqa: E402
import lab_capture  # noqa: E402
import lab_evidence  # noqa: E402
import lab_machine  # noqa: E402
import openconnect_cases  # noqa: E402
import root_directory  # noqa: E402
import router_cases  # noqa: E402
import split_dns_cases  # noqa: E402

PEER = Path("/var/tmp/ra-peer")
SERVER = "172.31.1.2"
# The same server behind a router.
FAR_SERVER, FAR_SERVER6 = "198.18.0.2", "2001:db8:98::2"
NAME = "vpn.lab.test"
USER, PASSWORD, WRONG = "alice", "lab-password-1", "not-the-password"
PSK = "lab-shared-secret-1"
# The VM's own network card and that card's IPv4 network: see `vm_network`.
VM_CARD, VM_LAN = "", ""
INSIDE_FILES = "http://10.200.0.2:8080/"
INSIDE = INSIDE_FILES + "index.txt"
INTERNET = "http://203.0.113.10/"
INTERNET6 = "http://[2001:db8:113::10]/"
DIRECT_EXIT, TUNNEL_EXIT, TUNNEL_EXIT6 = "exit=172.31.3.1", "exit=172.31.4.1", "exit=2001:db8:4::1"
CONNECT_TIMEOUT = 120
# The direct exit behind the router.
ROUTED_EXIT = "exit=172.31.8.1"
PEER_SCRIPT = ["bash", str(Path(__file__).resolve().parent / "remote-access-peer.sh")]
INDEPENDENT_SCRIPT = [sys.executable, str(Path(__file__).resolve().parent / "independent-peer.py")]
SERVER_KIND, ROUTER_KIND = "peer", "peer"
SERVER_LOGS = lab_evidence.DIRECTORY
# The servers' connection for each profile, as remote-access-peer.sh names them.
SERVER_CONNECTION = {"ikev2-eap": "eap", "ikev2-cert": "cert", "ikev2-psk": "psk", "l2tp": "l2tp"}
NAT = False
SUSPEND = False
# SSTP servers a client must refuse (sstp-peer.py): a certificate for another name, a relay with a
# valid certificate of its own, and one with the SHA-1 crypto binding only.
SSTP_OTHER_NAME, SSTP_RELAY, SSTP_SHA1 = 4431, 4432, 4434
SSTP_LOG = PEER / "sstp.log"
# The network's DNS server, which knows the servers' name; in VM mode it is the servers' own.
NAME_SERVER = "172.31.3.2" if Path("/sys/class/net/rd0").exists() else SERVER


def pem(name):
    return (PEER / name).read_text()


def profile(protocol, **extra):
    document = {"format": "mastervpn-remote-access", "version": 1, "protocol": protocol,
                "server": SERVER, "dnsServers": [], "mtu": None, "legacyCrypto": False}
    document.update(extra)
    return json.dumps(document)


def ikev2(auth, **fields):
    body = {"auth": auth, "remoteId": NAME, "localId": None, "caCertificates": [pem("ca.pem")],
            "clientCertificate": None, "clientKey": None, "psk": None, "ikeProposals": [], "espProposals": []}
    body.update(fields)
    return profile("IKEv2", ikev2=body)


def sstp(port=443, **trust):
    """The server by the name in its certificate; it trusts the lab's CA unless told otherwise."""
    return profile("SSTP", server=NAME, sstp={"port": port, **(trust or {"caCertificates": [pem("ca.pem")]})})


def fingerprint(name):
    return hashlib.sha256(base64.b64decode("".join(pem(name).splitlines()[1:-1]))).hexdigest()


def anyconnect(port=openconnect_cases.MAIN, **more):
    return openconnect_cases.anyconnect(LAB, port, **more)


PROFILES = {
    "ikev2-eap": lambda: (ikev2("eapMschapv2"), USER, PASSWORD),
    "ikev2-cert": lambda: (ikev2("certificate", localId="client@lab.test", clientCertificate=pem("client.pem"),
                                 clientKey=pem("client.key")), "", ""),
    "ikev2-psk": lambda: (ikev2("psk", localId="psk@lab.test", psk=PSK, caCertificates=[]), "", ""),
    "l2tp": lambda: (profile("L2TP", l2tp={"psk": PSK}), USER, PASSWORD),
    "pptp": lambda: (profile("PPTP"), USER, PASSWORD),
    "sstp": lambda: (sstp(), USER, PASSWORD),
    "anyconnect": lambda: (anyconnect(), USER, PASSWORD),
    "anyconnect-dtls": lambda: (anyconnect(dtls=True), USER, PASSWORD),
    "anyconnect-cert": lambda: (openconnect_cases.certificate(LAB), "", ""),
    "wireguard": lambda: (pem("wg-client.conf"), "", ""),
    "openvpn": lambda: (pem("openvpn-client.ovpn"), USER, PASSWORD),
    "openvpn-tcp": lambda: (pem("openvpn-tcp-client.ovpn"), USER, PASSWORD),
}
# The tunnels that can reach their server over IPv6, and all that carry it here.
IPV6_SERVER = {"ikev2-eap", "ikev2-cert", "ikev2-psk", "wireguard", "openvpn"}
IPV6 = IPV6_SERVER | openconnect_cases.ANYCONNECT
# Dialled by the name in the server's certificate: see `resolved`.
BY_NAME = {"sstp"} | openconnect_cases.ANYCONNECT
# What each protocol sends outside its tunnel: (protocol, port). IPsec is always inside UDP 4500.
CARRIERS = {**dict.fromkeys(["ikev2-eap", "ikev2-cert", "ikev2-psk", "l2tp"], [("udp", 500), ("udp", 4500)]),
            "pptp": [("tcp", 1723), ("47", 0)], "sstp": [("tcp", 443)],
            "anyconnect": [("tcp", openconnect_cases.MAIN)],
            "anyconnect-dtls": [("tcp", openconnect_cases.MAIN), ("udp", openconnect_cases.DTLS_PORT)], "anyconnect-cert": [("tcp", openconnect_cases.CERTIFICATE)],
            "wireguard": [("udp", 51820)], "openvpn": [("udp", 1194)],
            "openvpn-tcp": [("tcp", 1194)]}


def carriers(case, address):
    return {(address, *carrier) for carrier in CARRIERS[case]}


def source_at(case, address):
    """The case's profile with its server at `address`, unless it is dialled by name."""
    source = PROFILES[case]()[0]
    if case == "wireguard":
        return source.replace(f"Endpoint = {SERVER}:", f"Endpoint = {f'[{address}]' if ':' in address else address}:")
    if case.startswith("openvpn"):
        source = source.replace("proto udp\n", "proto udp6\n") if ":" in address else source
        return source.replace(f"remote {SERVER} ", f"remote {address} ")
    return source if case in BY_NAME else json.dumps({**json.loads(source), "server": address})


def sh(*command, check=False, timeout=20):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return f"TIMEOUT after {timeout}s: {' '.join(command)}"
    if check and result.returncode:
        raise RuntimeError(f"{command}: {result.stderr.strip()}")
    return result.stdout + result.stderr


def peer(*arguments):
    """Runs a command of the lab's server script."""
    if (SERVER_KIND, ROUTER_KIND) == ("peer", "peer"):
        return sh(*PEER_SCRIPT, *arguments, check=True)
    # It signs in to another VM, and `rekey` waits for RouterOS.
    return sh(*INDEPENDENT_SCRIPT, *arguments, check=True, timeout=300)


def vm_network():
    """The network card of the VM's default route, and the network its gateway is in. Read while the
    lab's router is off, which brings a default route of its own."""
    routes = [route for route in json.loads(sh("ip", "-j", "-4", "route", "show", "default", check=True)) if "gateway" in route]
    expect(routes, "this VM has no IPv4 default route, so its own network is unknown")
    route = min(routes, key=lambda route: route.get("metric", 0))
    for link in json.loads(sh("ip", "-j", "-4", "addr", "show", "dev", route["dev"], check=True)):
        for address in link.get("addr_info", []):
            network = ipaddress.ip_interface(f"{address['local']}/{address['prefixlen']}").network
            if ipaddress.ip_address(route["gateway"]) in network:
                return route["dev"], str(network)
    raise Failure(f"no address of {route['dev']} is in its gateway's network")


def everything_but_lan():
    return [str(net) for net in sorted(ipaddress.ip_network("0.0.0.0/0").address_exclude(ipaddress.ip_network(VM_LAN)))]


def everything():
    return everything_but_lan() + ["::/0"]


def controller():
    return ipc_client.request(0, {"type": "status"})["response"]["Ok"]


def status():
    return controller()["connection"]


def send(command):
    reply = ipc_client.request(0, command)
    if "response" not in reply or "Ok" not in reply["response"]:
        raise RuntimeError(f"IPC refused: {reply}")
    return reply["response"]["Ok"]["connection"]


def connect(case, destinations, username=None, password=None, allow_lan=False, dns=None, source=None, domains=None, code="",
            allow_incoming=False):
    source_json, user, secret = PROFILES[case]()
    if source is not None:
        source_json = source
    common = {"source": source_json, "allowLan": allow_lan, "allowIncoming": allow_incoming, "destinations": destinations,
              "domains": domains, "dns": dns}
    sign_in = {"username": user if username is None else username, "password": secret if password is None else password}
    if case == "wireguard":
        return send({"type": "connect", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f32", "profileRevision": 1, **common})
    if case.startswith("openvpn"):
        if dns is None and SERVER_KIND == "chr":
            dns = {"split": False, "blockAppDns": False, "servers": ["10.200.0.2"]}
        return send({"type": "connectOpenVpn", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f33", "profileRevision": 1,
                     "configuration": {**common, **sign_in, "remote": 0}})
    return send({"type": "connectRemoteAccess", "profileId": "6f1c2a84-3b7e-4d55-9a10-0c5e8b2d7f31", "profileRevision": 1,
                 "configuration": {**common, **sign_in, "code": code, "allowBootstrapDns": NAME == json.loads(source_json)["server"],
                                   "allowLegacyCrypto": True}})


def wait(phases, timeout=CONNECT_TIMEOUT, log=None):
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
        sid = session["id"] if isinstance(session, dict) else session
        send({"type": "disconnect", "sessionId": sid})
    return wait({"disconnected", "failed"}, 60) if current["phase"] != "disconnected" else current


def fetch(url, timeout=6):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read().decode().strip()
    except Exception as error:  # noqa: BLE001
        return f"ERR {error}"


def leftovers():
    """Everything a finished session must have removed."""
    problems = []
    for name in ("charon-systemd", "pppd", "xl2tpd", "pptp", "openconnect", "openconnect-rep"):
        # the lab peer's own helpers run in netns rasrv; only count the client's
        for pid in sh("pgrep", "-x", name).split():
            if pid.isdigit() and os.readlink(f"/proc/{pid}/ns/net") == os.readlink("/proc/self/ns/net"):
                problems.append(f"process: {name} {pid}")
    for table in sh("nft", "list", "tables").splitlines():
        # A session's table; lockdown's own is there while the setting is on.
        if " mvpn_" in table and not table.endswith(" mvpn_lockdown"):
            problems.append(f"nft: {table}")
    links = sh("ip", "-br", "link")
    for line in links.splitlines():
        if line.startswith(("mvp", "ppp")):
            problems.append(f"link: {line}")
    rules = sh("ip", "rule")
    if any(word in rules for word in ("mastervpn", "fwmark", "uidrange")):
        problems.append(f"ip rule: {rules.strip()}")
    # The kernel's own per-socket default policies are always present.
    blocks = [block for block in sh("ip", "xfrm", "policy").split("\nsrc ") if block.strip() and "socket" not in block]
    if blocks:
        problems.append(f"xfrm policy: {blocks[0].strip()[:160]}")
    state = sh("ip", "xfrm", "state").strip()
    if state:
        problems.append(f"xfrm state: {state[:160]}")
    return problems + app_leftovers.found()


def download(url, timeout=90):
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return response.read()


class Failure(Exception):
    pass


class Skip(Exception):
    """This VM lacks something the case needs."""


@contextlib.contextmanager
def session(case, destinations, **options):
    """A connected session, disconnected at the end with nothing left behind."""
    time.sleep(1)
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    try:
        connect(case, destinations, **options)
        current = wait({"connected", "failed"})
        expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
        yield current
    except BaseException as error:
        if isinstance(error, Exception) and not isinstance(error, Skip):
            keep_evidence(case)
        with contextlib.suppress(RuntimeError, OSError, KeyError):
            disconnect()
        raise
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


@lab_evidence.attempt()
def keep_evidence(case):
    """Saves the state of both ends and the router while the failed session is still there."""
    # The server's packet makes it ask the link for this computer, if it does not know it any more.
    present = {entry.name for entry in Path("/run/netns").glob("*")}
    servers = [name for name in ("rasrv", "rarouter", "rainet") if name in present]
    probes = [f"curl -sS -m 3 {INTERNET}", "ping -n -c 2 -W 1 10.200.0.2"]
    if "rasrv" in servers:
        probes.append("ip netns exec rasrv ping -n -c 2 -W 1 172.31.1.1")
    path = lab_evidence.save(case, [None, *servers], probes, sorted(PEER.glob("*.log")))
    print(f"    the lab at that moment: {path}")


class Traffic:
    """A program that keeps asking the "internet" pages. `exits` holds every address they saw."""

    def __init__(self):
        self.exits, self.done = set(), threading.Event()
        self.askers = [threading.Thread(target=self.ask, args=(page,), daemon=True) for page in (INTERNET, INTERNET6)]

    def ask(self, page):
        while not self.done.is_set():
            answer = fetch(page, 2)
            if answer.startswith("exit="):
                self.exits.add(answer)
            self.done.wait(0.2)

    def __enter__(self):
        for asker in self.askers:
            asker.start()
        return self

    def __exit__(self, *_):
        self.done.set()
        for asker in self.askers:
            asker.join(timeout=10)


def expect(condition, message):
    if not condition:
        raise Failure(message)


def check_nat(case):
    """With the NAT rule on, the IPsec protocols must really run inside UDP 4500."""
    if NAT and case in SERVER_CONNECTION:
        # The client holds this session's SAs only; the server may still list older ones.
        own = [block for block in sh("ip", "xfrm", "state").split("\nsrc ") if block.strip()]
        expect(own and all("espinudp" in block for block in own),
               f"the client's SAs are not all UDP-encapsulated although it is behind NAT: {own[:1]}")
        expect("espinudp" in peer("spis"), "the server's SAs are not UDP-encapsulated although the client is behind NAT")


def check_dns():
    """System DNS answers from the server's resolver over the tunnel link; nothing leaks to the underlay."""
    captures = [subprocess.Popen(["tcpdump", "-nn", "-l", "-i", link, "port 53 or port 853"], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True) for link in ("ra0", "rd0")]
    time.sleep(1)
    sh("resolvectl", "flush-caches")
    started = time.time()
    answer = sh("resolvectl", "query", "probe.mastervpn.test")
    expect(time.time() - started < 5, f"system DNS took {time.time() - started:.0f}s (UDP replies dropped?)")
    time.sleep(1)
    leaked = []
    for capture in captures:
        capture.terminate()
        leaked.extend(line for line in capture.communicate()[0].splitlines() if "172.31" in line or "203.0" in line)
    expect("10.200.0.2" in answer and "link: mvp" in answer, f"system DNS did not use the tunnel resolver: {answer.strip()[:200]}")
    expect(not leaked, f"DNS reached the underlay: {leaked[:3]}")


def case_connect(case):
    """Split tunnel: the inside network through the tunnel, the internet direct."""
    sh("systemctl", "reset-failed", "mastervpn")
    expect(not leftovers(), f"dirty before start: {leftovers()}")
    (PEER / "ocserv/client-name").unlink(missing_ok=True)
    connect(case, ["10.200.0.0/24"])
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    expect(current["protection"] != "off", f"protection {current['protection']}")
    check_nat(case)
    inside = fetch(INSIDE)
    expect(inside == "hello through remote access", f"inside page: {inside}")
    direct = fetch(INTERNET)
    expect(direct == DIRECT_EXIT, f"internet page {direct!r}, expected direct {DIRECT_EXIT}")
    check_dns()
    if case in openconnect_cases.ANYCONNECT:
        name = (PEER / "ocserv/client-name").read_text()
        expect(name == "localhost", f"the server was told this computer is {name!r}")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_full(case):
    """Everything through the tunnel except the VM's own network."""
    connect(case, everything_but_lan())
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    check_nat(case)
    exit_page = fetch(INTERNET)
    expect(exit_page == TUNNEL_EXIT, f"internet page {exit_page!r}, expected tunnel {TUNNEL_EXIT}")
    check_dns()
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return after disconnect")


def refused_with(case, expected, **kwargs):
    """Connecting must fail with exactly the failure code the user needs to see."""
    time.sleep(1)
    connect(case, ["10.200.0.0/24"], **kwargs)
    current = wait({"connected", "failed", "disconnected"})
    expect(current["phase"] != "connected", "connected although the credentials are wrong")
    print(f"    refused as: phase={current['phase']} failure={current['failure']}")
    expect(current["failure"] == expected, f"failure {current['failure']}, expected {expected}")
    time.sleep(1)
    if current["phase"] != "disconnected":
        disconnect()
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_wrong_secret(case):
    """A wrong password is reported as rejected authentication."""
    refused_with(case, "authenticationRejected", password=WRONG)


def case_wrong_psk(case):
    """A wrong pre-shared key is reported as rejected authentication."""
    source, user, secret = PROFILES[case]()
    document = json.loads(source)
    if case == "l2tp":
        document["l2tp"]["psk"] = "not-the-shared-secret"
    else:
        document["ikev2"]["psk"] = "not-the-shared-secret"
    if case == "l2tp":
        # IKEv1 main mode gives the client no reason: the server cannot read a
        # message made with the wrong key, so the attempt looks like silence
        # and is retried like any unreachable server. It must never connect.
        time.sleep(1)
        connect(case, ["10.200.0.0/24"], source=json.dumps(document))
        deadline = time.time() + 70
        while time.time() < deadline:
            current = status()
            expect(current["phase"] != "connected", "connected with a wrong pre-shared key")
            if current["failure"] and current["failure"] not in ("peerUnreachable", "transport"):
                break
            time.sleep(2)
        print(f"    never connected; last status phase={current['phase']} failure={current['failure']}")
        disconnect()
        time.sleep(1)
        expect(not leftovers(), f"left behind: {leftovers()}")
        return
    refused_with(case, "authenticationRejected", source=json.dumps(document))


def case_untrusted_ca(case):
    """A server certificate that does not chain to the profile's CA is rejected as such."""
    source, user, secret = PROFILES[case]()
    document = json.loads(source)
    section = next(name for name in ("ikev2", "sstp", "openconnect") if name in document)
    document[section]["caCertificates"] = [pem("client.pem")]
    refused_with(case, "certificateRejected", source=json.dumps(document))


def server_link(state):
    sh("ip", "-n", "rasrv", "link", "set", "ra1", state, check=True)


def case_server_down(case):
    """Everything through the tunnel; the server vanishes: nothing may leak, and it reconnects."""
    time.sleep(1)
    connect(case, everything_but_lan())
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    page = fetch(INTERNET)
    expect(page == TUNNEL_EXIT, f"not through the tunnel before the outage: {page!r}")
    server_link("down")
    try:
        current = wait({"reconnecting", "failed"}, 120)
        expect(current["protection"] in ("blocking", "degraded", "enforcing"), f"protection {current['protection']}")
        leak = fetch(INTERNET, 4)
        expect(not leak.startswith("exit="), f"traffic flowed during the outage: {leak}")
        expect(current["protection"] != "off", "protection was dropped during the outage")
    finally:
        server_link("up")
    current = wait({"connected", "failed"}, 180)
    expect(current["phase"] == "connected", f"no reconnect: {current['phase']} {current['failure']}")
    expect(fetch(INTERNET) == TUNNEL_EXIT, "not through the tunnel after the reconnect")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_disconnect_while_connecting(case):
    """Disconnect during a stalled attempt ends every helper at once."""
    server_link("down")
    try:
        time.sleep(1)
        connect(case, ["10.200.0.0/24"])
        time.sleep(4)
        final = disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']} {final['failure']}")
    finally:
        server_link("up")
    time.sleep(2)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return")


def case_controller_crash(case):
    """SIGKILL the controller with everything selected: nothing leaves outside the tunnel while it
    is down or recovering, and Disconnect then leaves a clean, open system."""
    time.sleep(1)
    connect(case, everything_but_lan())
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    page = fetch(INTERNET)
    expect(page == TUNNEL_EXIT, f"not through the tunnel before the kill: {page!r}")
    pid = sh("systemctl", "show", "-p", "MainPID", "--value", "mastervpn").strip()
    sh("kill", "-9", pid)
    seen, deadline = set(), time.time() + 15
    while time.time() < deadline:
        page = fetch(INTERNET, 3)
        seen.add(page if page.startswith("exit=") else "blocked")
        expect(page != DIRECT_EXIT, "traffic left outside the tunnel after the controller was killed")
        time.sleep(1)
    print(f"    traffic after the kill: {sorted(seen)}")
    current = status()
    print(f"    after the crash: phase={current['phase']} protection={current['protection']} failure={current['failure']}")
    if current["phase"] != "disconnected":
        disconnect()
        current = wait({"disconnected", "failed"}, 60)
    expect(current["phase"] == "disconnected", f"stuck: {current['phase']} {current['failure']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")
    expect(fetch(INTERNET) == DIRECT_EXIT, "direct path did not return")


V6_PAGE = "http://[2606:4700::1]:8080/"


def v6_uplink(state):
    """A fake IPv6 internet: netns v6net serves 2606:4700::1, reached by the VM's default IPv6 route."""
    if state == "up":
        for command in (
            "ip netns add v6net", "ip link add v6a type veth peer name v6b", "ip link set v6b netns v6net",
            "ip addr add 2001:db8:97::142/64 dev v6a nodad", "ip link set v6a up",
            "ip -n v6net addr add 2001:db8:97::1/64 dev v6b nodad", "ip -n v6net link set v6b up",
            "ip -n v6net link set lo up", "ip -n v6net addr add 2606:4700::1/128 dev lo",
            "ip -n v6net -6 route add default via 2001:db8:97::142 dev v6b",
            "ip -6 route add default via 2001:db8:97::1 dev v6a metric 1024",
        ):
            sh(*command.split(), check=True)
        subprocess.Popen(["ip", "netns", "exec", "v6net", "python3", "-m", "http.server", "--bind", "2606:4700::1", "8080",
                          "--directory", "/tmp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         start_new_session=True)
        time.sleep(1.5)
    else:
        for pid in sh("ip", "netns", "pids", "v6net").split():
            sh("kill", pid)
        sh("ip", "-6", "route", "del", "default", "via", "2001:db8:97::1", "dev", "v6a")
        sh("ip", "link", "del", "v6a")
        sh("ip", "netns", "del", "v6net")


def case_ipv6_block(case):
    """IPv6 selected: nothing leaves on IPv6 while connected, and it works again after Disconnect."""
    destinations = everything_but_lan() + ["::/0"]
    v6_uplink("up")
    try:
        before = fetch(V6_PAGE, 4)
        expect(before.startswith("<!DOCTYPE") or "Directory listing" in before, f"IPv6 internet unreachable before the test: {before[:80]}")
        time.sleep(1)
        connect(case, destinations)
        current = wait({"connected", "failed"})
        expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
        during = fetch(V6_PAGE, 5)
        expect(during.startswith("ERR"), f"IPv6 traffic left the machine while connected: {during[:80]}")
        final = disconnect()
        expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
        time.sleep(1)
        after = fetch(V6_PAGE, 4)
        expect("Directory listing" in after or after.startswith("<!DOCTYPE"), f"IPv6 did not return after disconnect: {after[:80]}")
        expect(not leftovers(), f"left behind: {leftovers()}")
    finally:
        try:
            v6_uplink("down")
        except Exception:  # noqa: BLE001
            pass


def case_transfer(case):
    """A large download through the tunnel arrives whole: full-size packets fit the link."""
    time.sleep(1)
    connect(case, ["10.200.0.0/24"])
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    check_nat(case)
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
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_rekey(case):
    """The server rekeys the session's SAs: it stays connected and traffic keeps flowing."""
    time.sleep(1)
    connect(case, everything_but_lan())
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    check_nat(case)
    page = fetch(INTERNET)
    expect(page == TUNNEL_EXIT, f"not through the tunnel before the rekey: {page!r}")
    before, retries = peer("spis").strip(), current["retryCount"]
    print("    " + " / ".join(peer("rekey", SERVER_CONNECTION[case]).split("\n"))[:200])
    changed, deadline = False, time.time() + 30
    while time.time() < deadline:
        current = status()
        expect(current["phase"] == "connected" and current["retryCount"] == retries,
               f"the session did not survive the rekey: {current['phase']} {current['failure']} retry {current['retryCount']}")
        page = fetch(INTERNET, 5)
        expect(page == TUNNEL_EXIT, f"traffic stopped after the rekey: {page!r}")
        changed = changed or peer("spis").strip() != before
        time.sleep(3)
    expect(changed, "the server's SAs did not change: no rekey happened")
    final = disconnect()
    expect(final["phase"] == "disconnected", f"after disconnect: {final['phase']}")
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


NAMED = []


@contextlib.contextmanager
def resolved(address):
    """The server's name leads to `address` in the lab's DNS: the controller asks DNS alone for a
    server, never the hosts file. The outermost use sends the lab's domain to that DNS server."""
    link = json.loads(sh("ip", "-j", "route", "get", NAME_SERVER, check=True))[0]["dev"]
    NAMED.append(address)
    try:
        peer("name", address)
        if len(NAMED) == 1:
            sh("resolvectl", "dns", link, NAME_SERVER, check=True)
            sh("resolvectl", "domain", link, f"~{NAME.partition('.')[2]}", check=True)
        sh("resolvectl", "flush-caches", check=True)
        yield
    finally:
        NAMED.pop()
        if not NAMED:
            sh("resolvectl", "revert", link)
        peer("name", NAMED[-1] if NAMED else SERVER)
        sh("resolvectl", "flush-caches")


def case_other_name(case):
    """A certificate the profile's CA vouches for, but for another server."""
    if SERVER_KIND == "peer":
        refused_with(case, "certificateRejected",
                     source=sstp(SSTP_OTHER_NAME) if case == "sstp" else anyconnect(openconnect_cases.OTHER_NAME))
        return
    peer("certificate", "other-name")
    try:
        refused_with(case, "certificateRejected")
    finally:
        peer("certificate", "server")


def case_relay(case):
    """An attacker in the path with a valid certificate for the server's name, who also rewrites the
    client's crypto binding: the server refuses its MAC and the tunnel never comes up."""
    refused = "crypto binding refused: wrong MAC"
    before = SSTP_LOG.read_text().count(refused)
    refused_with(case, "certificateRejected", source=sstp(SSTP_RELAY))
    expect(SSTP_LOG.read_text().count(refused) > before, "the server never refused the relay's binding by its MAC")


def case_sha1_only(case):
    """A server that offers only the SHA-1 crypto binding gets no sign-in."""
    refused_with(case, "unsupportedConfiguration", source=sstp(SSTP_SHA1))


def case_pin(case):
    """The pinned certificate connects without any CA; another one is refused."""
    refused_with(case, "certificateRejected", source=sstp(certificateSha256=fingerprint("relay.pem")))
    connect(case, ["10.200.0.0/24"], source=sstp(certificateSha256=fingerprint("server.pem")))
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    inside = fetch(INSIDE)
    expect(inside == "hello through remote access", f"inside page: {inside}")
    disconnect()
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def not_the_sessions(lines, sockets, server, carriers):
    """What is wrong with the packets that left, "" if they are the session's own transport alone.
    `lines` are of `tcpdump -nn -q`, `sockets` of `ss -Htun` while only the session is connected to
    the server. It has one TCP connection, and one UDP socket at most, if `carriers` allow DTLS;
    then DTLS may carry everything and the TCP connection stay silent."""
    own = {carrier: set() for carrier in carriers}
    for protocol, state, _, _, local, remote, *_ in map(str.split, sockets):
        address, _, port = remote.rpartition(":")
        if state == "ESTAB" and address == server and (protocol, int(port)) in own:
            own[protocol, int(port)].add(local.rpartition(":")[2])
    for (protocol, port), ports in own.items():
        if len(ports) > 1 or protocol == "tcp" and not ports:
            return f"not one {protocol} connection to port {port}: from ports {sorted(ports)}"
    for line in lines:
        # "TIME IP SOURCE.PORT > ADDRESS.PORT: tcp LENGTH", or "UDP, length LENGTH".
        _, _, source, _, target, what, *_ = line.split()
        address, _, port = target.rstrip(":").rpartition(".")
        carrier = (what.rstrip(",").lower(), int(port) if port.isdecimal() else 0)
        if address != server or carrier not in own:
            return f"left outside the tunnel: {line}"
        if source.rpartition(".")[2] not in own[carrier]:
            return f"not from the session's own port {sorted(own[carrier])}: {line}"
    return "" if lines else "this proves nothing: the capture saw none of the session's packets"


def case_leak(case):
    """While connected with everything selected, only the VPN's own connections leave for the server or
    the internet; another program cannot use the guard's openings for them."""
    connect(case, everything_but_lan())
    current = wait({"connected", "failed"})
    expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
    # ARP and neighbour discovery are not captured.
    captures = [subprocess.Popen(["tcpdump", "-nn", "-q", "-l", "-Q", "out", "-i", link, "ip or (ip6 and not icmp6)"],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) for link in ("ra0", "rd0")]
    time.sleep(1)
    expect(fetch(INTERNET) == TUNNEL_EXIT, "not through the tunnel")
    for protocol, port in CARRIERS[case]:
        if protocol == "tcp":
            fetch(f"http://{SERVER}:{port}/", 3)
        else:
            with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                other.sendto(b"stray", (SERVER, port))
    fetch(f"http://{SERVER}:4431/", 3)
    sh("ping", "-c", "2", "-W", "1", "203.0.113.10")
    time.sleep(1)
    # The probes above are closed, so what is connected to the server is the session's.
    sockets = sh("ss", "-Htun", check=True).splitlines()
    seen = []
    for capture in captures:
        capture.terminate()
        # A capture that ends without a packet can still print an empty line.
        seen.append([line for line in capture.communicate()[0].splitlines() if line])
    expect(not seen[1], f"left on the other uplink: {seen[1][:3]}")
    wrong = not_the_sessions(seen[0], sockets, SERVER, CARRIERS[case])
    expect(not wrong, wrong)
    disconnect()
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


def case_far_server(case):
    """A server behind a router, inside the selected destinations: its own connection stays outside."""
    with resolved(FAR_SERVER):
        connect(case, everything_but_lan())
        current = wait({"connected", "failed"})
        expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
        expect(fetch(INTERNET) == TUNNEL_EXIT, "not through the tunnel")
        expect(FAR_SERVER in sh("ss", "-tn", "state", "established"), "no connection to the far address")
        disconnect()
    time.sleep(1)
    expect(not leftovers(), f"left behind: {leftovers()}")


# A host of the network behind rd0, and this computer's addresses there.
NEIGHBOURS = {4: ("172.31.3.2", "172.31.3.1"), 6: ("2001:db8:3::2", "2001:db8:3::1")}
# Says whether anything answers a connection to a port nobody listens on: a refusal is an answer.
KNOCK = """import errno, socket, sys
stream = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET)
stream.settimeout(3)
if sys.argv[2:]:
    stream.bind((sys.argv[2], 0))
print("answered" if stream.connect_ex((sys.argv[1], 9)) in (0, errno.ECONNREFUSED) else "silence")"""

# Asks on the link who has an address, by ARP or neighbour solicitation. The solicitation also goes
# to every node, since a host may not listen where its other links' addresses are asked for.
SOLICIT = """import ipaddress, socket, struct, sys, time
card, source, target = sys.argv[1], *map(ipaddress.ip_address, sys.argv[2:])
link = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
link.bind((card, 0x0806))
own = link.getsockname()[4]
if target.version == 4:
    stream, wanted = link, lambda data: data[20:22] == bytes([0, 2]) and data[28:32] == target.packed
    request = bytes([255] * 6) + own + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1) + own + source.packed + bytes(6) + target.packed
    ask = lambda: link.send(request)
else:
    stream, wanted = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 58), lambda data: data[0] == 136 and data[8:24] == target.packed
    index = socket.if_nametoindex(card)
    stream.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    stream.bind((str(source), 0))
    request = struct.pack("!BBHI", 135, 0, 0, 0) + target.packed + bytes([1, 1]) + own
    groups = ["ff02::1", str(ipaddress.ip_address(int(ipaddress.ip_address("ff02::1:ff00:0")) | int(target) & 0xFFFFFF))]
    ask = lambda: [stream.sendto(request, (group, 0, 0, index)) for group in groups]
stream.settimeout(0.2)
answered = False
for _ in range(3):
    ask()
    until = time.monotonic() + 1
    while not answered and time.monotonic() < until:
        try:
            answered = wanted(stream.recv(2048))
        except TimeoutError:
            pass
print("answered" if answered else "silence")"""


def tunnel_link():
    """The session's link and its addresses, by family."""
    for link in json.loads(sh("ip", "-j", "addr", "show", check=True)):
        if link.get("ifname", "").startswith("mvp"):
            found = [ipaddress.ip_address(info["local"]) for info in link["addr_info"] if info["scope"] == "global"]
            return link["ifname"], {address.version: str(address) for address in found}
    raise Failure("the session has no link")


def neighbour_asks(address):
    """What answers when the neighbour sends an echo request and a TCP connection to `address`,
    through this computer's address in its network, and when it asks the link who has it."""
    version = ipaddress.ip_address(address).version
    neighbour, here = NEIGHBOURS[version]
    route = ["ip", "-n", "rainet", f"-{version}", "route"]
    if address != here:
        sh(*route, "replace", address, "via", here, check=True)
    try:
        inside = ("ip", "netns", "exec", "rainet")
        echo = sh(*inside, "ping", "-n", "-c", "3", "-i", "0.3", "-W", "2", address)
        expect("3 packets transmitted" in echo, f"the neighbour sent no echo requests: {echo.strip()[-160:]}")
        answers = {"echo"} if "bytes from" in echo else set()
        for what, probe in (("tcp", (KNOCK, address)), ("link", (SOLICIT, "rd1", neighbour, address))):
            answer = sh(*inside, sys.executable, "-c", *probe).strip()
            expect(answer in ("answered", "silence"), f"the neighbour's {what} probe failed: {answer[-160:]}")
            answers |= {what} if answer == "answered" else set()
        return answers
    finally:
        if address != here:
            sh(*route, "del", address)


def case_neighbour(case):
    """A host of the attached network sends packets to the tunnel's address and asks the link who has
    it: no answer to it or into the tunnel, while this computer still reaches its own tunnel address."""
    with session(case, ["10.200.0.0/24"]):
        _, addresses = tunnel_link()
        expect(addresses, "the tunnel's link has no address")
        for version, address in addresses.items():
            here = NEIGHBOURS[version][1]
            answers = neighbour_asks(here)
            expect(answers == {"echo", "tcp", "link"}, f"the neighbour cannot reach even {here}, so the case proves nothing: {answers}")
            answers = neighbour_asks(address)
            expect(not answers, f"{address} answered a neighbour: {sorted(answers)}")
            own = sh("ping", "-n", "-c", "1", "-W", "2", address)
            expect("bytes from" in own, f"this computer cannot reach its own {address}: {own.strip()[-160:]}")
        expect(fetch(INSIDE) == "hello through remote access", "the inside page is not reachable")
    # With everything selected, an answer would leave through the tunnel.
    with session(case, everything()):
        link, addresses = tunnel_link()
        expect(set(addresses) == ({4, 6} if case in IPV6 else {4}), f"the tunnel's addresses are {addresses}")
        with lab_capture.Uplinks([link]) as wire:
            for address in addresses.values():
                answers = neighbour_asks(address)
                expect(not answers, f"{address} answered a neighbour: {sorted(answers)}")
            expect(fetch(INTERNET) == TUNNEL_EXIT, "not through the tunnel")
        expect(wire.packets, "the capture saw nothing in the tunnel, so it proves nothing")
        neighbours = {neighbour for neighbour, _ in NEIGHBOURS.values()}
        answers = [tuple(packet) for packet in wire.packets if packet.destination in neighbours and packet.protocol != "udp"]
        expect(not answers, f"answers to the neighbour went into the tunnel: {answers[:4]}")
        for _, here in NEIGHBOURS.values():
            # Without an answer a router or server on the link loses this computer once its entry is old.
            expect("link" in neighbour_asks(here), f"the link no longer learns who has this computer's own {here}")
        print(f"    {', '.join(addresses.values())} on {link}: silent to the neighbour")


def stale_senders(source, page):
    """Sockets on the uplink's address: a TCP connection to `page`'s host and a UDP socket."""
    family = socket.AF_INET6 if ":" in source else socket.AF_INET
    stream = socket.create_connection((page, 80), 5, (source, 0))
    datagram = socket.socket(family, socket.SOCK_DGRAM)
    datagram.bind((source, 0))
    datagram.connect((page, 9))
    datagram.settimeout(2)
    return stream, datagram


def ends_at_once(action, seconds=2):
    """Whether the system refuses `action` within so many seconds."""
    started = time.monotonic()
    try:
        action()
    except (ConnectionError, PermissionError):
        return time.monotonic() - started < seconds
    except TimeoutError:
        pass
    return False


@contextlib.contextmanager
def way_to_page6():
    """The lab gives this computer an IPv6 way to the internet page only behind its router."""
    route = ("2001:db8:113::/64", "via", NEIGHBOURS[6][0], "dev", "rd0")
    sh("ip", "-6", "route", "replace", *route, check=True)
    try:
        yield
    finally:
        sh("ip", "-6", "route", "del", *route)


# A network namespace that stands for a container, its address and this computer's on its link.
CONTAINER, CONTAINER_ADDRESS, CONTAINER_GATEWAY = "racontainer", "172.31.20.2", "172.31.20.1"
PUBLISHED = """table ip lab_published {{
  chain incoming {{
    type nat hook prerouting priority dstnat; policy accept;
    ip daddr {address} tcp dport 9 dnat to {container}
  }}
}}
"""


@contextlib.contextmanager
def published_container(address=NEIGHBOURS[4][1]):
    """A container whose TCP port 9 is published on this computer's `address`, the one on rd0 unless
    another is given. Nothing listens there: its refusal is an answer."""
    inside = ("ip", "-n", CONTAINER)
    rules = Path("/run/lab-published.nft")
    try:
        sh("ip", "netns", "add", CONTAINER, check=True)
        sh("ip", "link", "add", "rc0", "type", "veth", "peer", "name", "rc1", "netns", CONTAINER, check=True)
        sh("ip", "addr", "add", f"{CONTAINER_GATEWAY}/24", "dev", "rc0", check=True)
        sh("ip", "link", "set", "rc0", "up", check=True)
        sh(*inside, "addr", "add", f"{CONTAINER_ADDRESS}/24", "dev", "rc1", check=True)
        sh(*inside, "link", "set", "rc1", "up", check=True)
        sh(*inside, "route", "add", "default", "via", CONTAINER_GATEWAY, check=True)
        rules.write_text(PUBLISHED.format(address=address, container=CONTAINER_ADDRESS))
        sh("nft", "-f", str(rules), check=True)
        with ipv6_only_cases.setting(ipv6_only_cases.IP_FORWARD, "1"), ipv6_only_cases.setting(ipv6_only_cases.RP_FILTER, "2"):
            yield
    finally:
        sh("nft", "delete", "table", "ip", "lab_published")
        sh("ip", "link", "del", "rc0")
        sh("ip", "netns", "del", CONTAINER)
        rules.unlink(missing_ok=True)


def a_containers_answer_stays_out(case):
    """A neighbour connects to a published port from an address the session routes into the tunnel.
    The container's answer, which NAT gives the uplink's address again, does not enter the tunnel;
    what the container sends from its own address does."""
    asker, here = "203.0.113.10", NEIGHBOURS[4][1]
    knock = ("ip", "netns", "exec", "rainet", sys.executable, "-c", KNOCK, here, asker)
    with published_container():
        answer = sh(*knock).strip()
        expect(answer == "answered", f"the published port does not work without a session: {answer[-160:]}")
        with session(case, [f"{asker}/32", "10.200.0.0/24"]):
            link, _ = tunnel_link()
            before = ipv6_only_cases.counted(LAB, "sources_dropped")
            capture = subprocess.Popen(["tcpdump", "-nn", "-l", "-Q", "out", "-i", link, "host", asker],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                time.sleep(1)
                answer = sh(*knock).strip()
                sh("ip", "netns", "exec", CONTAINER, "ping", "-n", "-c", "2", "-W", "1", asker)
                time.sleep(1)
            finally:
                capture.terminate()
                lines = capture.communicate()[0].splitlines()
            expect(answer == "silence", f"the neighbour's connection ended as {answer[-160:]!r}")
            expect(any(f"IP {CONTAINER_ADDRESS} >" in line for line in lines),
                   "the container's own packets did not enter the tunnel")
            shown = [line for line in lines if f"IP {here}." in line]
            expect(not shown, f"the VPN's side saw the uplink's {here}: {shown[:3]}")
            expect(ipv6_only_cases.counted(LAB, "sources_dropped") > before, "the guard did not count the container's answer")


def case_uplink_source(case):
    """Sockets on the uplink's own address, from before the session and made during it, are refused at
    once instead of telling the VPN's side that address; new connections use the tunnel's. Nor does
    a published container's answer tell it, or the attached network see the tunnel's address."""
    with way_to_page6() if case in IPV6 else contextlib.nullcontext():
        stale_senders_are_refused(case)
    a_containers_answer_stays_out(case)
    the_tunnels_address_stays_inside(case)


def the_tunnels_address_stays_inside(case):
    with session(case, ["10.200.0.0/24"]):
        _, addresses = tunnel_link()
        expect(addresses, "the tunnel's link has no address")
        for version, address in addresses.items():
            neighbour, here = NEIGHBOURS[version]
            family = socket.AF_INET6 if version == 6 else socket.AF_INET
            before = ipv6_only_cases.counted(LAB, "addresses_dropped")
            capture = subprocess.Popen(["tcpdump", "-nn", "-l", "-Q", "out", "-i", "rd0", "host", address, "or", "host", here],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                time.sleep(1)
                # The neighbour is asked for anew, so a request in the tunnel's name would show.
                sh("ip", "neigh", "flush", "dev", "rd0")
                for source in (address, here):
                    with socket.socket(family, socket.SOCK_DGRAM) as datagram, contextlib.suppress(OSError):
                        datagram.bind((source, 0))
                        datagram.sendto(b"source", (neighbour, 9))
                    with contextlib.suppress(OSError):
                        socket.create_connection((neighbour, 9), 2, (source, 0)).close()
                time.sleep(1)
            finally:
                capture.terminate()
                lines = capture.communicate()[0].splitlines()
            expect(any(here in line for line in lines), f"the capture saw nothing from {here}, so it proves nothing")
            shown = [line for line in lines if re.search(rf"(?<![\da-f:.]){re.escape(address)}(?![\da-f:])", line)]
            expect(not shown, f"the attached network saw the tunnel's {address}: {shown[:3]}")
            dropped = ipv6_only_cases.counted(LAB, "addresses_dropped") - before
            expect(dropped >= 2, f"the guard counted {dropped} packets from {address}, not both")


def stale_senders_are_refused(case):
    pages = {4: "203.0.113.10", **({6: "2001:db8:113::10"} if case in IPV6 else {})}
    sources = {version: NEIGHBOURS[version][1] for version in pages}
    before = {version: stale_senders(sources[version], page) for version, page in pages.items()}
    try:
        with session(case, everything()):
            link, _ = tunnel_link()
            capture = subprocess.Popen(["tcpdump", "-nn", "-l", "-Q", "out", "-i", link, "ip or ip6"],
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            try:
                time.sleep(1)
                for version, page in pages.items():
                    source, (stream, datagram) = sources[version], before[version]
                    # The refusal of the first packet is what the next call reports.
                    expect(ends_at_once(lambda: (stream.sendall(b"GET / HTTP/1.0\r\n\r\n"), stream.recv(100))),
                           f"the connection from {source} went on")
                    expect(ends_at_once(lambda: (datagram.send(b"stale"), datagram.recv(100))), f"the UDP socket on {source} went on")
                    expect(ends_at_once(lambda: socket.create_connection((page, 80), 5, (source, 0))), f"{source} connected during the session")
                expect(fetch(INTERNET) == TUNNEL_EXIT, "not through the tunnel")
                if case in IPV6:
                    expect(fetch(INTERNET6) == TUNNEL_EXIT6, "IPv6 is not through the tunnel")
                time.sleep(1)
            finally:
                capture.terminate()
                lines = capture.communicate()[0].splitlines()
        # tcpdump -nn: "TIME IP SOURCE.PORT > ADDRESS.PORT: ...".
        senders = [line.split()[2] for line in lines if len(line.split()) > 3]
        expect(any(".80:" in line for line in lines), "the capture saw nothing in the tunnel, so it proves nothing")
        stale = [sender for sender in senders if sender.rpartition(".")[0] in sources.values()]
        expect(not stale, f"sent into the tunnel from the uplink's address: {stale[:4]}")
    finally:
        for sockets in before.values():
            for held in sockets:
                held.close()


# Sends a datagram from argv[1], this computer's address in the tunnel, to each address that follows,
# and keeps its socket until its input ends: the guard and the kernel take only a report about those.
HINTED_PORT, HINTED_FROM = 9, 40009
SENDER = f"""import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams:
    datagrams.bind((sys.argv[1], {HINTED_FROM}))
    for address in sys.argv[2:]:
        datagrams.sendto(b"hint", (address, {HINTED_PORT}))
    print("sent", flush=True)
    sys.stdin.read()
"""

# ICMP "fragmentation needed" from the inside server to argv[1], each quoting SENDER's datagram from
# there to one of the addresses that follow: the kernel notes a path MTU for that address.
PATH_MTU_HINTS = f"""import ipaddress, socket, struct, sys
def checksum(data):
    total = sum(struct.unpack(f">{{len(data) // 2}}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff
client, *addresses = (ipaddress.ip_address(word).packed for word in sys.argv[1:])
with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw:
    raw.bind(("10.200.0.2", 0))
    for address in addresses:
        quoted = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 1400, 1, 0x4000, 64, 17, 0, client, address) + struct.pack(">4H", {HINTED_FROM}, {HINTED_PORT}, 1380, 0)
        message = lambda total: struct.pack(">BBHHH", 3, 4, total, 0, 1000) + quoted
        raw.sendto(message(checksum(message(0))), (sys.argv[1], 0))
"""


# `MAX_INSPECTED` of routing.rs: more messages than this in one dump were refused.
INSPECTED = 8192
# Halves of /24s: the controller joins neighbouring networks into one route, and these have none.
HINTED_NETWORKS = ["10.200.0.0/24", *(f"10.100.{number}.0/25" for number in range(255))]
HINTED = [f"10.100.0.{host}" for host in range(1, 41)]


def listed_exceptions(networks, hinted):
    """(routes, exceptions) of a session for `networks` after a hint for each address of `hinted`.
    The kernel keeps exceptions with the next hop. The session's routes differ in their destination
    alone, so they share one, and a dump lists all its exceptions again for each route. It drops
    some only when 7 or more fall into one of 2048 buckets, which 40 practically never do."""
    routes = len(list(ipaddress.collapse_addresses(map(ipaddress.ip_network, networks))))
    return routes, routes * len(hinted)


def case_path_mtu_hints(case):
    """The tunnel's side may report a smaller path MTU for what this computer sends. Hints for 40 destinations of a session with 256 routes
    make the kernel list more exceptions than a check reads routes: the session stays, and ends cleanly."""
    if "rasrv" not in sh("ip", "netns", "list"):
        raise Skip("needs the servers in namespaces")
    routes, exceptions = listed_exceptions(HINTED_NETWORKS, HINTED)
    try:
        with session(case, HINTED_NETWORKS):
            watch = router_cases.Watch(LAB)
            link, addresses = tunnel_link()
            installed = json.loads(sh("ip", "-j", "-4", "route", "show", "table", "all", "dev", link, check=True))
            installed = sum(route.get("type", "unicast") == "unicast" for route in installed)
            expect(installed == routes, f"this proves nothing: the session has {installed} routes, not {routes}")
            sender = subprocess.Popen([sys.executable, "-c", SENDER, addresses[4], *HINTED], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)
            with sender:
                expect(sender.stdout.readline() == "sent\n", "the datagrams to report about were not sent")
                for _ in range(2):
                    sh("ip", "netns", "exec", "rasrv", "python3", "-c", PATH_MTU_HINTS, addresses[4], *HINTED, check=True)
                    # An exception is listed once a route was made from it.
                    for address in HINTED:
                        sh("ip", "route", "get", address, check=True)
            noted = sh("ip", "-4", "-o", "route", "show", "table", "all", "cached", check=True).count(" mtu 1000")
            configured = len(sh("ip", "-4", "-o", "route", "show", "table", "all", check=True).splitlines())
            print(f"    {installed} routes x {len(HINTED)} hints = {exceptions} exceptions expected; the kernel lists "
                  f"{noted}, and {configured} configured routes in all tables")
            expect(noted > INSPECTED, f"this proves nothing: the kernel lists {noted} exceptions, not over {INSPECTED}")
            # A full check runs at least every 5 s.
            time.sleep(15)
            watch.check()
            expect(not watch.events() and status()["phase"] == "connected", f"the hints ended the session: {watch.events()}")
            expect(fetch(INSIDE) == "hello through remote access", "the inside page does not load any more")
    finally:
        # Only after Disconnect, which has to cope with them.
        sh("ip", "route", "flush", "cache")


LAB = sys.modules[__name__]
CASES = {
    "connect": case_connect,
    "full": case_full,
    "wrong-secret": case_wrong_secret,
    "wrong-psk": case_wrong_psk,
    "untrusted-ca": case_untrusted_ca,
    "server-down": case_server_down,
    "disconnect-while-connecting": case_disconnect_while_connecting,
    "controller-crash": case_controller_crash,
    "ipv6-block": case_ipv6_block,
    "transfer": case_transfer,
    "rekey": case_rekey,
    "other-name": case_other_name,
    "relay": case_relay,
    "sha1-only": case_sha1_only,
    "pin": case_pin,
    "leak": case_leak,
    "far-server": case_far_server,
    "neighbour": case_neighbour,
    "uplink-source": case_uplink_source,
    "path-mtu-hints": case_path_mtu_hints,
    **arrival_cases.CASES,
    **split_dns_cases.CASES,
    **router_cases.CASES,
    **ipv6_only_cases.CASES,
    **openconnect_cases.CASES,
    **independent_cases.CASES,
}
# Cases that need something the profile lacks are skipped for it.
APPLIES = {
    "rekey": set(SERVER_CONNECTION),
    "wrong-secret": {"ikev2-eap", "l2tp", "pptp", "sstp", "openvpn", "anyconnect"},
    "wrong-psk": {"ikev2-psk", "l2tp"},
    "untrusted-ca": {"ikev2-eap", "ikev2-cert", "sstp", "anyconnect"},
    "other-name": {"sstp", "anyconnect"},
    "relay": {"sstp"},
    "sha1-only": {"sstp"},
    "pin": {"sstp"},
    "leak": BY_NAME,
    "far-server": BY_NAME,
    "path-mtu-hints": {"wireguard", "ikev2-eap", "ikev2-cert", "ikev2-psk"},
    "router-full-v6": IPV6_SERVER,
    "roam-to-v6": IPV6_SERVER,
    **arrival_cases.APPLIES,
    **ipv6_only_cases.APPLIES,
    **openconnect_cases.APPLIES,
    **independent_cases.APPLIES,
}


def controllers_name(protocol):
    """The protocol of a profile here, as the controller calls it."""
    return {"wireguard": "WireGuard", "openvpn": "OpenVPN", "ikev2": "IKEv2", "l2tp": "L2TP", "pptp": "PPTP",
            "sstp": "SSTP", "anyconnect": "AnyConnect"}[protocol.partition("-")[0]]


def needs(protocol):
    """Raises Skip without the protocol's server or the programs the controller runs it with."""
    file = {"wireguard": "wg-client.conf", "openvpn": "openvpn-client.ovpn", "openvpn-tcp": "openvpn-tcp-client.ovpn"}.get(protocol)
    if file and not (PEER / file).exists() or protocol in openconnect_cases.ANYCONNECT and not (PEER / "ocserv").exists():
        raise Skip(f"the lab server has no {protocol} (is it installed?)")
    if lacks := ipc_client.missing(controller(), controllers_name(protocol)):
        raise Skip(lacks)


def keep_server_log(label):
    """Keeps what RouterOS logged during the case, and prints what it says about SSTP's TLS and binding."""
    try:
        log = peer("log")
    except RuntimeError as error:
        print(f"    no log from RouterOS: {error}")
        return
    (SERVER_LOGS / f"{label.replace('/', '-')}.log").write_text(log)
    if label.startswith("sstp/"):
        for line in [line for line in log.splitlines() if re.search("bind|crypto|tls|ssl|certificate", line, re.IGNORECASE)][:6]:
            print(f"    RouterOS: {line.strip()[:200]}")


def main():
    global NAT, SUSPEND, SERVER_KIND, ROUTER_KIND, ROUTED_EXIT, VM_CARD, VM_LAN
    parser = argparse.ArgumentParser()
    parser.add_argument("--protocol", action="append", choices=list(PROFILES), help="default: all")
    parser.add_argument("--case", action="append", choices=list(CASES), help="default: all")
    parser.add_argument("--nat", action="store_true",
                        help="the servers see the client as behind a NAT router; default: the IPsec protocols' traffic cases")
    parser.add_argument("--suspend", action="store_true", help="let the case `suspend` suspend this VM for a minute")
    parser.add_argument("--server", choices=["peer", "chr"], default="peer", help="which servers independent-peer.py runs")
    parser.add_argument("--router", choices=["peer", "openwrt"], default="peer", help="which router it runs")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    if args.list:
        print("protocols:", *PROFILES)
        print("cases:", *CASES)
        return 0
    lab_machine.require_vm(__file__)
    if os.geteuid():
        sys.exit("run as root")
    root_directory.claim(PEER, create=False)
    lab_evidence.directory()
    NAT, SUSPEND, SERVER_KIND, ROUTER_KIND = args.nat, args.suspend, args.server, args.router
    serving = sh(*INDEPENDENT_SCRIPT, "serving").strip()
    if serving != f"{SERVER_KIND} {ROUTER_KIND}":
        print(f"SKIP everything: independent-peer.py runs `{serving}`, not `{SERVER_KIND} {ROUTER_KIND}`")
        return 3
    if NAT and SERVER_KIND != "peer":
        parser.error("--nat is a trick of our own servers: use the router-full case")
    if SERVER_KIND == "chr":
        IPV6.difference_update(independent_servers.CHR_IPV4_ONLY)
    if ROUTER_KIND == "openwrt":
        ROUTED_EXIT = f"exit={independent_cases.OPENWRT}"
    protocols = args.protocol or (list(SERVER_CONNECTION) if NAT else [name for name in PROFILES if name != "openvpn-tcp" or SERVER_KIND == "chr"])
    cases = args.case or (["connect", "full", "server-down", "transfer", "rekey"] if NAT else list(CASES))
    peer("outage", "off")
    peer("router", "off")
    VM_CARD, VM_LAN = vm_network()
    peer("nat", "on" if NAT else "off")
    try:
        failures = run(protocols, cases)
    finally:
        if NAT:
            peer("nat", "off")
    print(f"{failures} failure(s)")
    return 1 if failures else 0


def run(protocols, cases):
    failures = 0
    for protocol in protocols:
        for case in cases:
            if protocol not in APPLIES.get(case, set(PROFILES)):
                continue
            label = f"{protocol}/{case}"
            print(f"== {label}", flush=True)
            if reason := independent_servers.limit(SERVER_KIND, ROUTER_KIND, protocol, case):
                print(f"SKIP {label}: {reason}", flush=True)
                continue
            if status()["phase"] != "disconnected":
                print("    (disconnecting a session left by an earlier run)")
                disconnect()
                time.sleep(2)
            try:
                with resolved(SERVER) if protocol in BY_NAME else contextlib.nullcontext():
                    needs(protocol)
                    if SERVER_KIND == "chr":
                        peer("select", protocol, case)
                    run_case = CASES[case]
                    # The cases of the other modules get this one: its servers, helpers and checks.
                    run_case(protocol) if run_case.__module__ == __name__ else run_case(LAB, protocol)
                print(f"PASS {label}", flush=True)
            except Skip as reason:
                print(f"SKIP {label}: {reason}", flush=True)
            except (Failure, RuntimeError, OSError, LookupError, ValueError, subprocess.SubprocessError) as error:
                failures += 1
                print(f"FAIL {label}: {error}", flush=True)
                try:
                    if status()["phase"] != "disconnected":
                        keep_evidence(protocol)
                    disconnect()
                except Exception:  # noqa: BLE001
                    pass
            if SERVER_KIND == "chr":
                keep_server_log(label)
    return failures


if __name__ == "__main__":
    sys.exit(main())
