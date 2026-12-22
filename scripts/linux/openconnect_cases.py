"""AnyConnect, for remote-access-smoke.py: what only the openconnect engine has.

`lab` is that runner's module. The servers are the ocserv instances of remote-access-peer.sh, one
for each thing a server can ask or push, and anyconnect-sso-peer.py, which has the browser
sign-in ocserv lacks. GlobalProtect and Fortinet have no free server, so nothing here covers them."""
import base64
import contextlib
import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import struct
import subprocess
import time
import urllib.parse
from pathlib import Path

import ipc_client
import lab_capture

ANYCONNECT = {"anyconnect", "anyconnect-tls", "anyconnect-cert"}
MAIN, OTP, CERTIFICATE, SPLIT, HOSTILE, OTHER_NAME, GROUPS, SSO, HELLO = 4440, 4441, 4442, 4443, 4444, 4445, 4446, 4447, 4448
DTLS_PORT = 443
USER, OTP_SECRET = "mastervpn-openconnect", b"lab-otp-secret-1"
LOGIN, LOGIN_ADDRESS = "login.lab.test", "203.0.113.10"
CALLBACK = ("::1", 29786)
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
    source = anyconnect(lab, SPLIT)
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


def case_public_key_pin(lab, case):
    """The pinned key connects without any CA; another one is refused."""
    lab.refused_with(case, "certificateRejected",
                     source=anyconnect(lab, caCertificates=None, publicKeyPin=public_key_pin(lab, "relay.pem")))
    with lab.session(case, ["10.200.0.0/24"], source=anyconnect(lab, caCertificates=None, publicKeyPin=public_key_pin(lab, "server.pem"))):
        works(lab)


def offered(hello):
    """The TLS versions and cipher suites of a ClientHello."""
    cursor = 4 + 2 + 32
    cursor += 1 + hello[cursor]
    size = struct.unpack(">H", hello[cursor:cursor + 2])[0]
    ciphers = set(struct.unpack(f">{size // 2}H", hello[cursor + 2:cursor + 2 + size]))
    cursor += 2 + size
    cursor += 1 + hello[cursor] + 2
    versions = {struct.unpack(">H", hello[4:6])[0]}
    while cursor + 4 <= len(hello):
        kind, size = struct.unpack(">HH", hello[cursor:cursor + 4])
        body = hello[cursor + 4:cursor + 4 + size]
        if kind == 43:
            versions = set(struct.unpack(f">{body[0] // 2}H", body[1:1 + body[0]]))
        cursor += 4 + size
    return versions, ciphers


def case_tls_floor(lab, case):
    """openconnect offers TLS 1.2 and 1.3 only, and only ciphers that authenticate what they encrypt."""
    hello = lab.PEER / "sso/hello"
    hello.unlink(missing_ok=True)
    lab.connect(case, ["10.200.0.0/24"], source=anyconnect(lab, HELLO))
    deadline = time.time() + 30
    while not hello.exists() and time.time() < deadline:
        time.sleep(0.5)
    lab.disconnect()
    lab.expect(hello.exists(), "no ClientHello arrived")
    versions, ciphers = offered(hello.read_bytes())
    lab.expect(versions == {0x0303, 0x0304}, f"versions offered: {sorted(map(hex, versions))}")
    # TLS 1.3, AES-GCM, AES-CCM and ChaCha20-Poly1305, and the renegotiation marker.
    known = ({0x00FF} | set(range(0x1301, 0x1306)) | set(range(0x009C, 0x00AE)) | set(range(0xC02B, 0xC033))
             | set(range(0xC09C, 0xC0B0)) | set(range(0xCCA8, 0xCCAF)))
    lab.expect(ciphers <= known, f"weaker ciphers offered: {sorted(map(hex, ciphers - known))}")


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
    """openconnect and its relay run as their own user without any capability, cannot gain one, hold
    no tunnel device, and show no secret in their command lines."""
    uid = lab.sh("id", "-u", USER).strip()
    with lab.session(case, ["10.200.0.0/24"]):
        works(lab)
        found = list(processes())
        lab.expect(len(found) == 2, f"expected openconnect and its relay, found {[name for name, *_ in found]}")
        for name, fields, command, files in found:
            print(f"    {name}: uid {fields['Uid'][0]} caps {fields['CapEff'][0]} no_new_privs {fields['NoNewPrivs'][0]}")
            lab.expect(uid != "0" and set(fields["Uid"]) == {uid}, f"{name} runs as {fields['Uid']}, not {uid}")
            lab.expect(set(fields["Gid"]) != {"0"} and not fields["Groups"], f"{name} has groups {fields['Gid']} {fields['Groups']}")
            for kind in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
                lab.expect(int(fields[kind][0], 16) == 0, f"{name} has {kind} {fields[kind]}")
            lab.expect(fields["NoNewPrivs"] == ["1"], f"{name} may gain privileges")
            lab.expect(not any("/dev/net/tun" in file for file in files), f"{name} holds the tunnel device")
            for secret in (lab.USER, lab.PASSWORD):
                lab.expect(secret.encode() not in command, f"{name} shows a credential in its command line")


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


@contextlib.contextmanager
def named(lab, name, address):
    """`name` leads to `address` in this disposable machine's hosts file."""
    before = lab.HOSTS.read_text()
    lab.HOSTS.write_text(f"{before.rstrip()}\n{address} {name}\n")
    time.sleep(3)
    try:
        yield
    finally:
        lab.HOSTS.write_text(before)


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
    with named(lab, LOGIN, LOGIN_ADDRESS):
        press = ask_for_sign_in(lab, case)
        lab.expect(visit(lab, f"https://{LOGIN}/done") is None and lab.fetch(lab.INTERNET, 3).startswith("ERR"),
                   "the internet was in reach before the user opened the page")
        listening = lab.sh("ss", "-Hltn", f"sport = :{CALLBACK[1]}").split()
        lab.expect(listening and all("[::1]" in word for word in listening if word.endswith(f":{CALLBACK[1]}")),
                   f"the listener is not on the loopback address alone: {listening}")
        first = visit(lab, press())
        lab.expect(first, "the page did not load after the user opened it")
        lab.expect(lab.fetch(lab.INTERNET, 3).startswith("ERR"), "the window let another port out")
        lab.expect("404" in hand_over("/"), "a stray request was not refused")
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
    "system-trust": case_system_trust,
    "public-key-pin": case_public_key_pin,
    "tls-floor": case_tls_floor,
    "helper": case_helper,
    "server-restart": case_server_restart,
    "browser-sign-in": case_browser_sign_in,
}
APPLIES = {**dict.fromkeys(CASES, {"anyconnect"}), "helper": ANYCONNECT}
