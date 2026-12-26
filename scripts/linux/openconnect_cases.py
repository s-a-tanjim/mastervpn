"""AnyConnect, for remote-access-smoke.py: what only the openconnect engine has.

`lab` is that runner's module. The servers are the ocserv instances of remote-access-peer.sh, one
for each thing a server can ask or push, and anyconnect-sso-peer.py, which has what ocserv lacks:
the browser sign-in and compression nobody asked for. GlobalProtect and Fortinet have no free server, so nothing here covers them."""
import base64
import contextlib
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import pwd
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

import ipc_client
import ipv6_only_cases
import lab_capture
import split_dns_cases

ANYCONNECT = {"anyconnect", "anyconnect-dtls", "anyconnect-cert"}
MAIN, OTP, CERTIFICATE, SPLIT, HOSTILE, OTHER_NAME, GROUPS, SSO, HELLO = 4440, 4441, 4442, 4443, 4444, 4445, 4446, 4447, 4448
COMPRESSING, REFUSING, WEAK, PASSWORDS = 4449, 4450, 4451, 4452
# The tunnel of the server on PASSWORDS, which answers pings to its own end alone.
PASSWORDS_INSIDE, PASSWORDS_NETWORK = "10.207.10.1", "10.207.10.0/24"
SWITCHED_ON, NOT_SHOWN = "The server switched on compression.", "openconnect did not show the server's terms"
DTLS_PORT = 443
USER, OTP_SECRET = "mastervpn-openconnect", b"lab-otp-secret-1"
LOGIN = "login.lab.test"
CALLBACK = ("::1", 29786)
# openconnect finds a server dead 60 to 75 s after its last packet: twice its interval of 30 s, seen only at the next
# probe. With the looks at that and at the status, and some room.
SILENCE_LIMIT = 90
HELLO_TEXT = "hello through remote access"


def anyconnect(lab, port=MAIN, sign_in="password", **more):
    """The server by the name in its certificate; it trusts the lab's CA unless told otherwise."""
    section = {"port": port, "signIn": sign_in, "caCertificates": [lab.pem("ca.pem")], **more}
    return lab.profile("AnyConnect", server=lab.NAME, openconnect={name: value for name, value in section.items() if value})


def certificate(lab, port=CERTIFICATE):
    return anyconnect(lab, port, "certificate", clientCertificate=lab.pem("client.pem"), clientKey=lab.pem("client.key"))


def public_key_pin(lab, name):
    key = subprocess.run(["openssl", "x509", "-in", str(lab.PEER / name), "-noout", "-pubkey"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=key, capture_output=True, check=True).stdout
    return "pin-sha256:" + base64.b64encode(hashlib.sha256(der).digest()).decode()


def one_time_code(now, secret=OTP_SECRET):
    """RFC 6238 with SHA-1, 30 seconds and six digits, as oathtool and ocserv have it."""
    digest = hmac.digest(secret, struct.pack(">Q", int(now) // 30), "sha1")
    start = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[start:start + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def works(lab):
    inside = lab.fetch(lab.INSIDE)
    lab.expect(inside == HELLO_TEXT, f"inside page: {inside}")


def tunnel_address():
    addresses = json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True, check=True).stdout)
    return next((entry["local"] for link in addresses if link["ifname"].startswith("mvp") for entry in link["addr_info"]), None)


def case_one_time_code(lab, case):
    """The password, then the code: a wrong one is refused, a right one signs in, and it is not sent again."""
    source = anyconnect(lab, OTP, "passwordAndCode")
    lab.refused_with(case, "authenticationRejected", source=source, code="000000")
    # The server takes each code once.
    time.sleep(31 - time.time() % 30)
    with lab.session(case, ["10.200.0.0/24"], source=source, code=one_time_code(time.time())):
        works(lab)
        lab.peer("ocserv", "otp", "restart")
        current = lab.wait({"failed"}, 150)
        lab.expect(current["protection"] == "blocking" and not current["retryCount"],
                   f"a consumed code was tried again: {current['failure']} retry {current['retryCount']}")


def case_group(lab, case):
    """The profile's group is the one the server uses, and one the user is not in is refused."""
    with lab.session(case, ["10.200.0.0/24"], source=anyconnect(lab, GROUPS, authGroup="staff")):
        address = tunnel_address()
        lab.expect(address and address.startswith("10.207.8."), f"not the group's network: {address}")
        works(lab)
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, GROUPS, authGroup="admins"))


def only_carrier(lab, port, destinations, **options):
    """A session during which nothing but TLS to `port` leaves. Yields once it is watched."""
    @contextlib.contextmanager
    def run():
        with lab.session("anyconnect", destinations, **options), lab_capture.Uplinks(["ra0", "rd0"]) as wire:
            yield
            time.sleep(1)
        left = lab_capture.strays(wire.packets, {(lab.SERVER, "tcp", port)})
        lab.expect(not left, f"left outside the tunnel: {[tuple(packet) for packet in left[:4]]}")
    return run()


def case_pushed_routes(lab, case):
    """The server routes one network and leaves out another; the user's own choice applies. It also
    names a DTLS port other than 443, which stays closed: the session is on TLS."""
    source = anyconnect(lab, SPLIT, dtls=True)
    with only_carrier(lab, SPLIT, lab.everything(), source=source):
        page = lab.fetch(lab.INTERNET)
        lab.expect(page == lab.TUNNEL_EXIT, f"a network the server leaves out went {page!r}, expected {lab.TUNNEL_EXIT}")
        works(lab)
        page = lab.fetch(lab.INTERNET6)
        lab.expect(page.startswith("ERR"), f"IPv6, which the server does not route, went {page!r}")
    with lab.session(case, ["10.200.0.0/24"], source=source):
        lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "a network the user did not select is in the tunnel")


def case_hostile_pushes(lab, case):
    """Hundreds of routes, everything, the server's own address left out, a name too long, and a
    banner: nothing changes but what the user selected."""
    with lab.session(case, ["10.200.0.0/24"], source=anyconnect(lab, HOSTILE)):
        works(lab)
        lab.expect(lab.fetch(lab.INTERNET) == lab.DIRECT_EXIT, "the server's routes were applied")
        routes = lab.sh("ip", "route", "show", "table", "all")
        lab.expect("10.99." not in routes, "the server's routes are in the routing tables")
        lab.expect(lab.status()["phase"] == "connected", "the session ended")
    log = lab.sh("journalctl", "-u", "mastervpn", "--since", "-2min", "--no-pager")
    lab.expect("hostile-banner" not in log, "the server's banner is in the log")


def case_system_trust(lab, case):
    """Without the profile's CA the lab's certificate is not trusted: refused at once, with no question."""
    started = time.time()
    lab.refused_with(case, "certificateRejected", source=anyconnect(lab, caCertificates=None))
    lab.expect(time.time() - started < 30, f"it took {time.time() - started:.0f}s: did openconnect ask?")


def submissions(lab):
    """What the refusing server's forms brought it since the last look."""
    file = lab.PEER / "sso/submitted"
    lines = file.read_text().splitlines() if file.exists() else []
    file.unlink(missing_ok=True)
    return [json.loads(line) for line in lines]


def case_refused_once(lab, case):
    """A server that refuses the password gets it once, whatever it says: messages of openconnect's
    own that stand for a lost connection, nothing at all, or a closed connection. openconnect itself
    posts a form again whose connection closed without an answer."""
    submissions(lab)
    for path, most in (("cookie", 1), ("session", 1), ("unreachable", 1), ("tls", 1), ("silent", 1), ("dropped", 2)):
        lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, REFUSING, path=path))
        passwords = [given["fields"].get("password") for given in submissions(lab)]
        print(f"    {path}: {len(passwords)} sign-in(s)")
        lab.expect(1 <= len(passwords) <= most and set(passwords) == {lab.PASSWORD}, f"{path}: the server saw {passwords}")


def case_extra_field(lab, case):
    """A form with a text field of the server's own ends the attempt before anything is sent; with a
    one-time code, that field gets the code, once, and the password goes to its own field alone."""
    submissions(lab)
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, REFUSING, path="extra"))
    lab.expect(not (given := submissions(lab)), f"the server was sent {given}")
    lab.refused_with(case, "authenticationRejected", source=anyconnect(lab, REFUSING, "passwordAndCode", path="extra"), code="123456")
    given = [one["fields"] for one in submissions(lab)]
    lab.expect(given == [{"note": "123456", "username": lab.USER, "password": lab.PASSWORD}], f"the server was sent {given}")


def case_public_key_pin(lab, case):
    """The pinned key connects without any CA; another one is refused."""
    lab.refused_with(case, "certificateRejected",
                     source=anyconnect(lab, caCertificates=None, publicKeyPin=public_key_pin(lab, "relay.pem")))
    with lab.session(case, ["10.200.0.0/24"], source=anyconnect(lab, caCertificates=None, publicKeyPin=public_key_pin(lab, "server.pem"))):
        works(lab)


def offered(hello):
    """The TLS versions, cipher suites and signature algorithms of a ClientHello."""
    cursor = 4 + 2 + 32
    cursor += 1 + hello[cursor]
    size = struct.unpack(">H", hello[cursor:cursor + 2])[0]
    ciphers = set(struct.unpack(f">{size // 2}H", hello[cursor + 2:cursor + 2 + size]))
    cursor += 2 + size
    cursor += 1 + hello[cursor] + 2
    versions, signatures = {struct.unpack(">H", hello[4:6])[0]}, set()
    while cursor + 4 <= len(hello):
        kind, size = struct.unpack(">HH", hello[cursor:cursor + 4])
        body = hello[cursor + 4:cursor + 4 + size]
        if kind == 43:
            versions = set(struct.unpack(f">{body[0] // 2}H", body[1:1 + body[0]]))
        elif kind == 13:
            signatures = set(struct.unpack(f">{(size - 2) // 2}H", body[2:]))
        cursor += 4 + size
    return versions, ciphers, signatures


def weak_server_refused(lab, case, *options):
    """The server speaks TLS 1.2 with `options` only. OpenSSL, told to accept them, connects; the
    VPN must fail in the TLS handshake."""
    server = subprocess.Popen(["ip", "netns", "exec", "rasrv", "openssl", "s_server", "-accept", str(WEAK), "-tls1_2", "-quiet",
                               "-cert", str(lab.PEER / "server.pem"), "-key", str(lab.PEER / "server.key"), *options],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        control = subprocess.run(["openssl", "s_client", "-connect", f"{lab.SERVER}:{WEAK}", "-tls1_2", *options],
                                 stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        lab.expect(control.returncode == 0, f"the server does not work at all with {options}")
        lab.connect(case, ["10.200.0.0/24"], source=anyconnect(lab, WEAK))
        deadline = time.time() + 30
        while not (failure := lab.status()["failure"]) and time.time() < deadline:
            time.sleep(0.2)
        lab.expect(failure == "transport", f"{options}: failure {failure}, expected transport")
        lab.disconnect()
    finally:
        server.kill()
        server.wait()


def case_tls_floor(lab, case):
    """openconnect offers TLS 1.2 and 1.3 only, ciphers that authenticate what they encrypt with keys
    that keep past sessions secret, and no SHA-1. A server with nothing better is refused."""
    hello = lab.PEER / "sso/hello"
    hello.unlink(missing_ok=True)
    lab.connect(case, ["10.200.0.0/24"], source=anyconnect(lab, HELLO))
    deadline = time.time() + 30
    while not hello.exists() and time.time() < deadline:
        time.sleep(0.5)
    lab.disconnect()
    lab.expect(hello.exists(), "no ClientHello arrived")
    versions, ciphers, signatures = offered(hello.read_bytes())
    lab.expect(versions == {0x0303, 0x0304}, f"versions offered: {sorted(map(hex, versions))}")
    # TLS 1.3; then DHE_RSA, ECDHE_ECDSA and ECDHE_RSA with AES-GCM, AES-CCM and ChaCha20-Poly1305;
    # and the renegotiation marker.
    known = ({0x00FF} | set(range(0x1301, 0x1306)) | {0x009E, 0x009F, 0xC02B, 0xC02C, 0xC02F, 0xC030}
             | {0xC09E, 0xC09F, 0xC0A2, 0xC0A3, 0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF, 0xCCA8, 0xCCA9, 0xCCAA})
    lab.expect(ciphers <= known, f"weaker ciphers offered: {sorted(map(hex, ciphers - known))}")
    lab.expect(signatures and not signatures & {0x0201, 0x0202, 0x0203}, f"signatures offered: {sorted(map(hex, signatures))}")
    weak_server_refused(lab, case, "-cipher", "AES128-GCM-SHA256")
    weak_server_refused(lab, case, "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0", "-sigalgs", "RSA+SHA1")


def processes():
    """This namespace's openconnect and its relay: name, status fields, command line, open files."""
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text().strip()
            if not name.startswith("openconnect") or os.readlink(entry / "ns/net") != os.readlink("/proc/self/ns/net"):
                continue
            fields = dict(line.split(":", 1) for line in (entry / "status").read_text().splitlines() if ":" in line)
            files = [os.readlink(file) for file in (entry / "fd").iterdir()]
            yield name, {key: value.split() for key, value in fields.items()}, (entry / "cmdline").read_bytes(), files
        except FileNotFoundError:
            continue


def case_helper(lab, case):
    """The installed unit offers the three protocols of openconnect and starts it. openconnect and its
    relay run as their own user without any capability, cannot gain one, hold no tunnel device, and
    show no secret in their command lines."""
    reported = lab.controller()
    for protocol in ("AnyConnect", "GlobalProtect", "Fortinet"):
        lab.expect(protocol in reported["supportedProtocols"], f"{protocol} is not offered: {reported['unavailableProtocols']}")
    unit = lab.sh("systemctl", "show", "--property=MainPID", "--value", "mastervpn.service").strip()
    uid = lab.sh("id", "-u", USER).strip()
    with lab.session(case, ["10.200.0.0/24"]):
        works(lab)
        found = list(processes())
        lab.expect(len(found) == 2, f"expected openconnect and its relay, found {[name for name, *_ in found]}")
        lab.expect(any(fields["PPid"] == [unit] for _, fields, *_ in found), f"mastervpn.service ({unit}) did not start openconnect")
        for name, fields, command, files in found:
            print(f"    {name}: uid {fields['Uid'][0]} caps {fields['CapEff'][0]} no_new_privs {fields['NoNewPrivs'][0]}")
            lab.expect(uid != "0" and set(fields["Uid"]) == {uid}, f"{name} runs as {fields['Uid']}, not {uid}")
            lab.expect(set(fields["Gid"]) != {"0"} and not fields["Groups"], f"{name} has groups {fields['Gid']} {fields['Groups']}")
            for kind in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
                lab.expect(int(fields[kind][0], 16) == 0, f"{name} has {kind} {fields[kind]}")
            lab.expect(fields["NoNewPrivs"] == ["1"], f"{name} may gain privileges")
            lab.expect(fields["Seccomp"] == ["2"], f"{name} has no seccomp filter")
            lab.expect(not any("/dev/net/tun" in file for file in files), f"{name} holds the tunnel device")
            for secret in (lab.USER, lab.PASSWORD):
                lab.expect(secret.encode() not in command, f"{name} shows a credential in its command line")


# Which targets answer: a TCP connection, a UDP packet the kernel takes, or a ping. A dropped packet
# is an error for UDP and a ping, and silence for TCP.
REACH = """import socket, sys
for target in sys.argv[1:]:
    kind, address, port = target.split("|")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    try:
        if kind == "tcp":
            socket.create_connection((address, int(port)), 3).close()
        elif kind == "udp":
            with socket.socket(family, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"probe", (address, int(port)))
        else:
            with socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_ICMPV6 if ":" in address else socket.IPPROTO_ICMP) as sender:
                sender.sendto(bytes([128 if ":" in address else 8]) + bytes(7), (address, 0))
        print(target)
    except OSError:
        pass
"""


def reached(user, targets):
    """Those of `targets` that a program of `user` reaches."""
    entry = pwd.getpwnam(user)
    found = subprocess.run([sys.executable, "-c", REACH, *targets], user=entry.pw_uid, group=entry.pw_gid, extra_groups=[], cwd="/",
                           capture_output=True, text=True, timeout=60)
    if found.returncode:
        raise RuntimeError(f"the probe as {user} failed: {found.stderr[-300:]}")
    return set(found.stdout.split())


def helper_dropped(lab):
    """Packets of openconnect's user that the session's guard has dropped."""
    return ipv6_only_cases.counted(lab, "helper_dropped")


def reconnecting_after(lab, limit):
    """Seconds until the session is shown to reconnect, None if it is `connected` all the time. openconnect does
    that by itself: the guard stays as it is and no attempt is counted."""
    began = time.monotonic()
    while (waited := time.monotonic() - began) <= limit:
        current = lab.status()
        lab.expect(current["protection"] == "enforcing" and current["retryCount"] == 0 and current["phase"] in ("connected", "reconnecting"),
                   f"after {waited:.0f} s: phase {current['phase']} failure {current['failure']} protection {current['protection']} "
                   f"retry {current['retryCount']}")
        if current["phase"] == "reconnecting":
            return waited
        time.sleep(1)
    return None


def expect_loss_seen(lab):
    """To be called as the server falls silent."""
    waited = reconnecting_after(lab, SILENCE_LIMIT)
    lab.expect(waited is not None, f"still connected {SILENCE_LIMIT} s after the server fell silent")
    print(f"    reconnecting {waited:.0f} s after the server fell silent")


def case_confinement(lab, case):
    """In split routing a program of openconnect's user reaches nothing: no address outside the tunnel or
    inside it, not the server's other ports, nor loopback, over TCP, UDP or ICMP. An ordinary user reaches
    all of that. The same while the session waits for its server."""
    with socket.create_server(("127.0.0.1", 0)) as here, socket.create_server(("::1", 0), family=socket.AF_INET6) as here6:
        loopback = [f"tcp|127.0.0.1|{here.getsockname()[1]}", f"tcp|::1|{here6.getsockname()[1]}"]
        outside = ["tcp|203.0.113.10|80", "udp|203.0.113.10|9", "icmp|203.0.113.10|0",
                   "tcp|2001:db8:113::10|80", "udp|2001:db8:113::10|9", "icmp|2001:db8:113::10|0"]
        targets = [*loopback, *outside, f"tcp|{lab.SERVER}|{OTP}"]
        # This computer may keep pings from its users, and its network may have no IPv6.
        allowed = reached("nobody", targets)
        missed = {*loopback, *outside[:2], targets[-1]} - allowed
        lab.expect(not missed, f"without a session an ordinary user does not reach {sorted(missed)}, so nothing is proven")
        missed = allowed - reached(USER, targets)
        lab.expect(not missed, f"without a session {USER} does not reach {sorted(missed)}, so nothing is proven")

        def judge(when, theirs):
            before = helper_dropped(lab)
            missed = theirs - reached("nobody", targets)
            lab.expect(not missed, f"{when}: another user does not reach {sorted(missed)}")
            lab.expect(helper_dropped(lab) == before, f"{when}: another user's packets were dropped as openconnect's")
            free = reached(USER, [*targets, *inside])
            lab.expect(not free, f"{when}: openconnect's user reached {sorted(free)}")
            count = helper_dropped(lab) - before
            lab.expect(count >= len(allowed.intersection(outside)), f"{when}: {count} packets of openconnect's user were counted")
            print(f"    {when}: {count} packets of {USER} dropped, none of another user's")

        inside = ["tcp|10.200.0.2|8080"]
        with lab.session(case, ["10.200.0.0/24"]):
            works(lab)
            lab.expect(reached("nobody", inside) == set(inside), "another user does not reach the tunnel")
            judge("connected", allowed)
            works(lab)
            lab.peer("outage", "on")
            try:
                expect_loss_seen(lab)
                judge("while reconnecting", {target for target in allowed if lab.SERVER not in target})
            finally:
                lab.peer("outage", "off")
            current = lab.wait({"connected", "failed"}, 180)
            lab.expect(current["phase"] == "connected", f"no reconnect: {current['phase']} {current['failure']}")
            works(lab)


def case_server_silent(lab, case):
    """An idle session stays connected. Once its server is silent it is shown to reconnect in time, with the
    guard in force, and the same openconnect comes back without a sign-in."""
    def process():
        return next((fields["Pid"] for name, fields, *_ in processes() if name == "openconnect"), None)

    with lab.session(case, lab.everything_but_lan()):
        lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "not through the tunnel before the outage")
        before = process()
        lab.expect(before, "openconnect does not run")
        lab.expect(reconnecting_after(lab, SILENCE_LIMIT) is None, "an idle session was taken for a lost one")
        lab.peer("outage", "on")
        try:
            expect_loss_seen(lab)
            leak = lab.fetch(lab.INTERNET, 4)
            lab.expect(not leak.startswith("exit="), f"traffic flowed during the outage: {leak}")
        finally:
            lab.peer("outage", "off")
        current = lab.wait({"connected", "failed"}, 180)
        lab.expect(current["phase"] == "connected" and current["retryCount"] == 0,
                   f"no reconnect: {current['phase']} {current['failure']} retry {current['retryCount']}")
        lab.expect(process() == before, "another openconnect carries the session")
        lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "not through the tunnel after the outage")


def case_server_restart(lab, case):
    """The server forgets every session: nothing leaks, and a password signs in again."""
    with lab.session(case, lab.everything_but_lan()), lab.Traffic() as traffic:
        lab.expect(lab.fetch(lab.INTERNET) == lab.TUNNEL_EXIT, "not through the tunnel before the restart")
        lab.peer("ocserv", "main", "restart")
        deadline = time.time() + 180
        while time.time() < deadline:
            lab.expect(lab.status()["protection"] != "off", "the guard was dropped")
            if lab.status()["phase"] == "connected" and lab.fetch(lab.INTERNET, 3) == lab.TUNNEL_EXIT:
                break
            time.sleep(2)
        else:
            raise lab.Failure(f"no session again: {lab.status()['phase']} {lab.status()['failure']}")
    stray = traffic.exits - {lab.TUNNEL_EXIT, lab.TUNNEL_EXIT6}
    lab.expect(not stray, f"traffic left outside the tunnel: {sorted(stray)}")


def service_log(lab, since):
    return lab.sh("journalctl", "-u", "mastervpn", "--since", f"@{int(since)}", "--no-pager", "-o", "cat")


def pings(lab, seconds):
    """Whether the server on PASSWORDS answers through the tunnel within this time."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        if " 0% packet loss" in lab.sh("ping", "-n", "-c", "1", "-W", "2", PASSWORDS_INSIDE):
            return True
        time.sleep(1)
    return False


def refused_for_compression(lab, form, started):
    """The server saw one sign-in, and the service says what ended it."""
    given = submissions(lab)
    lab.expect(len(given) == 1, f"{form}: the server saw {len(given)} sign-ins, expected 1")
    lab.expect(SWITCHED_ON in (log := service_log(lab, started)), f"{form}: the service's log lacks {SWITCHED_ON!r}: {log[-600:]}")
    print(f"    {form}: ended as unsupportedConfiguration after one sign-in")


def case_compression_forced(lab, case):
    """A server that switches on compression nobody offered ends the attempt, or the session when it
    does so at a reconnect, after one sign-in: over TLS, for DTLS, and later on."""
    source = anyconnect(lab, PASSWORDS)
    try:
        for form in ("cstp", "dtls"):
            submissions(lab)
            started = time.time()
            lab.peer("compression", form)
            lab.refused_with(case, "unsupportedConfiguration", source=source)
            refused_for_compression(lab, form, started)
        lab.peer("compression", "off")
        started = time.time()
        lab.connect(case, [PASSWORDS_NETWORK], source=source)
        current = lab.wait({"connected", "failed"})
        lab.expect(current["phase"] == "connected", f"without compression: phase {current['phase']} failure {current['failure']}")
        lab.expect(pings(lab, 15), "no traffic before the reconnect")
        lab.peer("compression", "cstp")
        lab.peer("hang-up")
        current = lab.wait({"failed", "disconnected"}, 90)
        lab.expect(current["failure"] == "unsupportedConfiguration", f"at a reconnect: failure {current['failure']}, expected unsupportedConfiguration")
        refused_for_compression(lab, "reconnect", started)
    finally:
        lab.peer("compression", "off")
        lab.disconnect()
    time.sleep(1)
    lab.expect(not lab.leftovers(), f"left behind: {lab.leftovers()}")


def case_terms_shown(lab, case):
    """The installed openconnect prints the headers of every answer to CONNECT, or no session would
    outlive its server's restart: a new sign-in at ocserv, then the old cookie at the other server."""
    started = time.time()
    with lab.session(case, ["10.200.0.0/24"]):
        works(lab)
        lab.peer("ocserv", "main", "restart")
        deadline = time.time() + 180
        while lab.fetch(lab.INSIDE, 3) != HELLO_TEXT:
            current = lab.status()
            lab.expect(current["phase"] != "failed" and time.time() < deadline,
                       f"no traffic after the restart: {current['phase']} {current['failure']}; {service_log(lab, started)[-600:]}")
            time.sleep(2)
        lab.expect(lab.status()["phase"] == "connected", f"after the restart: {lab.status()['phase']}")
    submissions(lab)
    with lab.session(case, [PASSWORDS_NETWORK], source=anyconnect(lab, PASSWORDS)):
        lab.expect(pings(lab, 15), "no traffic before the server hung up")
        lab.peer("hang-up")
        time.sleep(2)
        lab.expect(pings(lab, 60), f"no traffic after the server hung up: {lab.status()['phase']} {lab.status()['failure']}")
        lab.expect(len(given := submissions(lab)) == 1, f"the server saw {len(given)} sign-ins, expected 1")
    lab.expect(NOT_SHOWN not in (log := service_log(lab, started)), f"the service's log says {NOT_SHOWN!r}: {log[-600:]}")


def case_compressing_server(lab, case):
    """A server that compresses whatever it may connects without compression: with it, the attempt
    would end as in compression-forced."""
    started = time.time()
    with lab.session(case, ["10.200.0.0/24"], source=anyconnect(lab, COMPRESSING)):
        works(lab)
    lab.expect(SWITCHED_ON not in service_log(lab, started), "the server compressed")


def visit(lab, url):
    """What the browser is told to load next; None when the page cannot be reached."""
    parts = urllib.parse.urlsplit(url)
    trust = ssl.create_default_context(cadata=lab.pem("ca.pem"))
    page = http.client.HTTPSConnection(parts.hostname, 443, timeout=5, context=trust)
    try:
        page.request("GET", f"{parts.path}?{parts.query}")
        return page.getresponse().getheader("Location")
    except OSError:
        return None
    finally:
        page.close()


def hand_over(path):
    """A request to openconnect's own listener; the status line of its answer."""
    with socket.create_connection(CALLBACK, timeout=10) as stream:
        stream.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        return stream.recv(4096).split(b"\r\n", 1)[0].decode()


def ask_for_sign_in(lab, case):
    """Starts an attempt and waits for its page. Returns how to press "Open sign-in"."""
    lab.connect(case, lab.everything(), source=anyconnect(lab, SSO, "browser"), username="", password="")
    deadline = time.time() + 60
    while "webSignIn" not in (current := lab.status()):
        lab.expect(current["phase"] != "failed" and time.time() < deadline, f"no page: {current['phase']} {current['failure']}")
        time.sleep(0.5)
    shown = current["webSignIn"]
    lab.expect(shown["host"] == LOGIN and not shown["open"] and current["protection"] == "blocking", f"unexpected sign-in: {shown}")
    session = current["session"]["id"]

    def press():
        reply = ipc_client.request(0, {"type": "openSignIn", "sessionId": session, "host": LOGIN, "approve": True})
        lab.expect("Ok" in reply.get("response", {}), f"the page was not opened: {reply}")
        return reply["response"]["Ok"]["url"]
    return press


def case_browser_sign_in(lab, case):
    """The page is out of reach until the user opens it, a stray request does not end the wait, a
    token of another attempt does not sign in, and the right one does; then the window is shut."""
    if not importlib.util.find_spec("cryptography"):
        raise lab.Skip("the sign-in page needs python3-cryptography")
    # The window asks the network's own servers for the page, so the lab's must be the only one.
    with split_dns_cases.network_dns(lab, split_dns_cases.NETWORK):
        press = ask_for_sign_in(lab, case)
        lab.expect(visit(lab, f"https://{LOGIN}/done") is None and lab.fetch(lab.INTERNET, 3).startswith("ERR"),
                   "the internet was in reach before the user opened the page")
        listening = lab.sh("ss", "-Hltn", f"sport = :{CALLBACK[1]}").split()
        lab.expect(listening and all("[::1]" in word for word in listening if word.endswith(f":{CALLBACK[1]}")),
                   f"the listener is not on the loopback address alone: {listening}")
        first = visit(lab, press())
        lab.expect(first, "the page did not load after the user opened it")
        lab.expect(lab.fetch(lab.INTERNET, 3).startswith("ERR"), "the window let another port out")
        # It hangs up on a request line under 15 bytes, such as "GET / HTTP/1.1", without an answer.
        with contextlib.suppress(ConnectionError):
            hand_over("/")
        lab.expect("404" in hand_over("/favicon.ico"), "a stray request was not refused")
        lab.disconnect()

        press = ask_for_sign_in(lab, case)
        press()
        with contextlib.suppress(OSError):
            hand_over(urllib.parse.urlsplit(first).path)
        current = lab.wait({"connected", "failed"}, 60)
        lab.expect(current["phase"] == "failed", "a token of another attempt signed in")
        print(f"    another attempt's token: failure={current['failure']}")
        lab.expect(visit(lab, f"https://{LOGIN}/done") is None and "sign_in" not in lab.sh("nft", "list", "ruleset"),
                   "the window outlived its sign-in")
        lab.disconnect()

        press = ask_for_sign_in(lab, case)
        lab.expect("302" in hand_over(urllib.parse.urlsplit(visit(lab, press())).path + "?return=https://" + LOGIN + "/done"),
                   "openconnect did not take the token")
        current = lab.wait({"connected", "failed"}, 60)
        lab.expect(current["phase"] == "connected", f"phase {current['phase']} failure {current['failure']}")
        lab.expect("webSignIn" not in current and "sign_in" not in lab.sh("nft", "list", "ruleset"), "the window is still open")
        works(lab)
        lab.disconnect()
    time.sleep(1)
    lab.expect(not lab.leftovers(), f"left behind: {lab.leftovers()}")


CASES = {
    "one-time-code": case_one_time_code,
    "group": case_group,
    "pushed-routes": case_pushed_routes,
    "hostile-pushes": case_hostile_pushes,
    "refused-once": case_refused_once,
    "extra-field": case_extra_field,
    "system-trust": case_system_trust,
    "public-key-pin": case_public_key_pin,
    "tls-floor": case_tls_floor,
    "helper": case_helper,
    "confinement": case_confinement,
    "server-silent": case_server_silent,
    "server-restart": case_server_restart,
    "terms-shown": case_terms_shown,
    "compression-forced": case_compression_forced,
    "compressing-server": case_compressing_server,
    "browser-sign-in": case_browser_sign_in,
}
APPLIES = {**dict.fromkeys(CASES, {"anyconnect"}), "helper": ANYCONNECT, "server-silent": {"anyconnect", "anyconnect-dtls"}}
