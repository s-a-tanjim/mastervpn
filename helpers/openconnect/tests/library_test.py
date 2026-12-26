#!/usr/bin/env python3
"""The helper and the real library against small servers on 127.0.0.1, without privileges.

    library_test.py HELPER [NAME...]

Speaks the service's side of channel.h. Needs python3-cryptography."""
import base64
import datetime
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOST = "vpn.example.com"
START, STOP, REACHED, REPORT, ENDED, RECONNECTING, RECONNECTED = 1, 2, 16, 17, 18, 19, 20
STOPPED, BAD_MESSAGE, BAD_VERSION, UNREACHABLE, TLS_FAILED, CERTIFICATE_REJECTED, SIGN_IN_REFUSED = 0, 1, 2, 5, 6, 7, 8
INTERNAL = 4
FIELD_REFUSED, GROUP_REFUSED, SIGN_IN_ENDED, WEB_UNSUPPORTED, PORT_BUSY, HOST_SCAN, REDIRECTED = 9, 10, 11, 12, 13, 14, 15
SETTINGS_REFUSED, CREDENTIALS_UNUSABLE, SESSION_ENDED, COMPRESSION_FORCED = 16, 17, 18, 19
ANYCONNECT, GLOBALPROTECT, FORTINET = 1, 2, 3
PASSWORD, PASSWORD_AND_CODE, CERTIFICATE, BROWSER = 1, 2, 3, 4
SYSTEM, CA, PIN = 1, 2, 3
FIELDS = {name: number for number, name in enumerate(
    "protocol host port path address interface mtu sign_in group username password code trust ca pin certificate key".split(), 1)}
SIZES = {"protocol": 1, "port": 2, "interface": 4, "mtu": 2, "sign_in": 1, "trust": 1}
STF = b"STF\x01"
MACOS = sys.platform == "darwin"
LOOPBACK = "lo0" if MACOS else "lo"
# What precedes each packet on macOS (channel.h); the tests' packets are all IPv4.
PACKET_FAMILY = struct.pack(">I", socket.AF_INET) if MACOS else b""
PACKET = bytes([0x45]) + bytes(8) + b"\x11" + bytes(2) + ipaddress.ip_address("192.0.2.10").packed + ipaddress.ip_address("192.0.2.53").packed


# Certificates

def certificate(name, issuer=None, authority=False, usage=None):
    """(certificate, key), signed by `issuer` or by itself."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer[0].subject if issuer else subject)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
               .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True))
    if not authority:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
    if usage:
        builder = builder.add_extension(x509.ExtendedKeyUsage(usage), critical=False)
    return builder.sign(issuer[1] if issuer else key, hashes.SHA256()), key


def pem(certificate_or_key):
    if isinstance(certificate_or_key, x509.Certificate):
        return certificate_or_key.public_bytes(serialization.Encoding.PEM)
    return certificate_or_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())


def pin(certificate):
    return hashlib.sha256(certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).digest()


AUTHORITY = certificate("Test CA", authority=True)
OTHER_AUTHORITY = certificate("Other CA", authority=True)
SERVER = certificate(HOST, AUTHORITY)
CLIENT = certificate("alice", AUTHORITY)


# The server

def form(fields, identity="main", error=""):
    return (f'<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request"><auth id="{identity}">'
            f'{error}<form method="post" action="/">{fields}</form></auth></config-auth>')


USERNAME = '<input type="text" name="username" label="Username:"/>'
SECRET = '<input type="password" name="password" label="Password:"/>'
LOGIN = form(USERNAME + SECRET)
WEB = form('<input type="sso" name="sso-token"/>').replace("<form ", (
    "<sso-v2-login>https://login.example.com/sign-in</sso-v2-login><sso-v2-login-final>https://login.example.com/done"
    "</sso-v2-login-final><sso-v2-token-cookie-name>t</sso-v2-token-cookie-name>"
    "<sso-v2-browser-mode>external</sso-v2-browser-mode><form "), 1)
SUCCESS = ('<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="complete">'
           '<session-token>c00c1e</session-token><auth id="success"/></config-auth>')
SCAN = LOGIN.replace("</auth>", "</auth><host-scan><host-scan-ticket>1</host-scan-ticket><host-scan-token>2</host-scan-token>"
                     "<host-scan-base-uri>/scan</host-scan-base-uri><host-scan-wait-uri>/wait</host-scan-wait-uri></host-scan>")
SETTINGS = (("Version", 1), ("Address", "192.0.2.10"), ("Netmask", "255.255.255.0"), ("MTU", 1300), ("DPD", 30))


class Server:
    """Answers the POSTs of a sign-in with `answers` in turn, then CONNECT with `settings`, then echoes packets.
    A GlobalProtect tunnel is echoed too."""

    def __init__(self, answers=(), settings=SETTINGS, identity=SERVER, versions=(), ciphers=None, clients=None, drop_tunnels=0, silent_tunnels=0,
                 address="127.0.0.1"):
        self.answers, self.settings, self.drop_tunnels = list(answers), settings, drop_tunnels
        self.silent_tunnels = silent_tunnels
        self.requests, self.tunnels, self.said_goodbye = [], 0, False
        self.packets = []
        self.stream = None
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version, self.tls.maximum_version = versions or (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
        if ciphers:
            self.tls.set_ciphers(ciphers)
        with tempfile.NamedTemporaryFile() as file:
            file.write(pem(identity[0]) + pem(identity[1]))
            file.flush()
            self.tls.load_cert_chain(file.name)
        if clients:
            self.tls.verify_mode = ssl.CERT_REQUIRED
            self.tls.load_verify_locations(cadata=pem(clients).decode())
        self.listener = socket.create_server((address, 0), family=socket.AF_INET6 if ":" in address else socket.AF_INET)
        self.listener.settimeout(None)
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.call, args=(connection,), daemon=True).start()

    def call(self, connection):
        try:
            with self.tls.wrap_socket(connection, server_side=True) as stream:
                self.talk(stream, stream.makefile("rb"))
        except (OSError, ValueError):
            pass

    def talk(self, stream, reader):
        while line := reader.readline(8192).decode("latin-1").strip():
            headers = {}
            while field := reader.readline(65536).decode("latin-1").strip():
                name, _, value = field.partition(":")
                headers[name.lower()] = value.strip()
            body = reader.read(int(headers.get("content-length", 0))).decode()
            self.requests.append((line, headers, body))
            if line.startswith("CONNECT "):
                self.tunnels += 1
                self.carry(stream, reader)
                return
            if "/ssl-tunnel-connect.sslvpn" in line:
                stream.sendall(b"START_TUNNEL")
                while len(head := reader.read(16)) == 16:
                    packet = reader.read(struct.unpack(">6xH8x", head)[0])
                    self.packets.append(packet)
                    stream.sendall(head + packet)
                return
            answer = self.answers.pop(0) if self.answers else None
            if answer is None:
                return
            if isinstance(answer, str):
                answer = answer.encode()
                answer = b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n\r\n" % len(answer) + answer
            stream.sendall(answer)

    def carry(self, stream, reader):
        lines = (f"{name if name.startswith('X-') else 'X-CSTP-' + name}: {value}\r\n" for name, value in self.settings)
        stream.sendall("".join(["HTTP/1.1 200 CONNECTED\r\n", *lines, "\r\n"]).encode())
        self.stream = stream
        if self.tunnels <= self.drop_tunnels:
            return
        if self.tunnels <= self.silent_tunnels:
            stream.settimeout(None)
            reader.read()
            return
        while len(head := reader.read(8)) == 8 and head[:4] == STF:
            length, kind = struct.unpack(">HB", head[4:7])
            body = reader.read(length)
            if kind == 0:
                self.packets.append(body)
                stream.sendall(head + body)
            elif kind == 3:
                stream.sendall(STF + struct.pack(">HBB", 0, 4, 0))
            elif kind == 5:
                self.said_goodbye = True
                return

    def submitted(self):
        """What each reply to a form had in it."""
        return [dict(re.findall(r"<([\w-]+)>([^<]*)</\1>", re.search(r"<auth>(.*?)</auth>", body, re.S)[1]))
                for _, _, body in self.requests if 'type="auth-reply"' in body]


# The service's side of the channel

def start_body(fields, version=1):
    body = b""
    for name in FIELDS:
        value = fields.get(name)
        if value is None:
            continue
        if isinstance(value, int):
            value = value.to_bytes(SIZES[name], "big")
        elif isinstance(value, str):
            value = value.encode()
        body += struct.pack(">HHI", FIELDS[name], 0, len(value)) + value
    return b"MVOC" + struct.pack(">HH", version, sum(fields.get(name) is not None for name in FIELDS)) + body


def message(kind, body=b""):
    return struct.pack(">HHI", kind, 0, len(body)) + body


class Helper:
    path = None
    started = []

    def __init__(self, port=0, raw=None, **fields):
        self.control, control = socket.socketpair()
        self.packets, packets = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.control.settimeout(20)
        self.packets.settimeout(20)
        control.setblocking(True)
        packets.setblocking(True)
        places = {control.fileno(): 3, packets.fileno(): 4}
        # The helper has to close the two that stay open besides 3 and 4.
        self.process = subprocess.Popen(
            [self.path], pass_fds=(3, 4, *places), preexec_fn=lambda: [os.dup2(*place) for place in places.items()],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.started.append(self)
        control.close()
        packets.close()
        self.reached = False
        self.reports, self.reconnects = [], []
        usual = {"protocol": ANYCONNECT, "host": HOST, "port": port, "address": ipaddress.ip_address("127.0.0.1").packed,
                 "interface": socket.if_nametoindex(LOOPBACK), "mtu": 1400, "sign_in": PASSWORD, "username": "alice",
                 "password": "correct horse", "trust": CA, "ca": pem(AUTHORITY[0])}
        self.control.sendall(message(START, start_body({**usual, **fields})) if raw is None else raw)

    def read(self, size):
        data = b""
        while len(data) < size:
            part = self.control.recv(size - len(data))
            if not part:
                return None
            data += part
        return data

    def next(self):
        head = self.read(8)
        if head is None:
            return None, None
        kind, zero, length = struct.unpack(">HHI", head)
        assert zero == 0 and length <= 16384
        return kind, self.read(length) if length else b""

    def report(self):
        kind, body = self.next()
        if kind == REACHED:
            assert not self.reached and body == b""
            self.reached = True
            kind, body = self.next()
        assert kind == REPORT, (kind, body)
        return body.decode()

    def ended(self):
        """The status, after which nothing comes but the end."""
        while True:
            kind, body = self.next()
            assert kind is not None, "ended without a status"
            if kind == REACHED:
                assert not self.reached
                self.reached = True
            elif kind == REPORT:
                self.reports.append(body.decode())
            elif kind in (RECONNECTING, RECONNECTED):
                assert body == b""
                self.reconnects.append(kind)
            else:
                assert kind == ENDED and len(body) == 2, (kind, body)
                assert self.next() == (None, None)
                self.gone()
                return struct.unpack(">H", body)[0]

    def gone(self):
        """The process exits by itself and has printed nothing."""
        output, _ = self.process.communicate(timeout=20)
        assert self.process.returncode == 0 and output == b"", (self.process.returncode, output)

    def stop(self):
        self.control.sendall(message(STOP))

    def send_packet(self, packet):
        self.packets.send(PACKET_FAMILY + packet)

    def receive_packet(self):
        framed = self.packets.recv(2000)
        assert framed.startswith(PACKET_FAMILY), framed[:8]
        return framed.removeprefix(PACKET_FAMILY)

    def abandon(self):
        """Ends what a failed test left running, and says how the process ended."""
        if self.process.returncode is not None:
            return f"exited with {self.process.returncode}"
        try:
            output, _ = self.process.communicate(timeout=1)
            return f"exited with {self.process.returncode}, printed {output}"
        except subprocess.TimeoutExpired:
            self.process.kill()
            output, _ = self.process.communicate()
            return f"was still running, printed {output}"


def tunnel(server, **fields):
    helper = Helper(server.port, **fields)
    text = helper.report()
    assert text.startswith("tunnel\n"), text
    return helper, text


def expect(status, server, reached=None, **fields):
    helper = Helper(server.port, **fields)
    got = helper.ended()
    assert got == status, f"status {got}, not {status}"
    assert reached is None or helper.reached == reached, "reached"
    return helper


def wait_until(condition, what):
    deadline = time.monotonic() + 20
    while not condition():
        assert time.monotonic() < deadline, f"not in time: {what}"
        time.sleep(0.05)


unchecked = []


def not_checked(what):
    """Says that this system has no way to check something the test checks elsewhere."""
    unchecked.append(what)
    print("NOT CHECKED on this system:", what, flush=True)


# Tests

def test_password_and_packets():
    server = Server([LOGIN, SUCCESS])
    helper, text = tunnel(server)
    assert text == "tunnel\nINTERNAL_IP4_ADDRESS=192.0.2.10\nINTERNAL_IP4_MTU=1300\n", text
    for _ in range(100):
        helper.send_packet(PACKET)
        assert helper.receive_packet() == PACKET
    helper.send_packet(PACKET.ljust(1300, b"x"))
    assert helper.receive_packet() == PACKET.ljust(1300, b"x")
    # An echo alone would also bring back a family that the helper took for a part of the packet.
    assert server.packets == [PACKET] * 100 + [PACKET.ljust(1300, b"x")], server.packets[-1][:8]
    started = time.monotonic()
    helper.stop()
    assert helper.ended() == STOPPED and time.monotonic() - started < 3
    wait_until(lambda: server.said_goodbye, "the server's end of the session")
    assert server.submitted() == [{"username": "alice", "password": "correct horse"}]
    connect = next(headers for line, headers, _ in server.requests if line.startswith("CONNECT"))
    assert not [name for name in connect if "dtls" in name or "encoding" in name], connect
    assert connect["x-cstp-hostname"] == "localhost", connect
    assert not any("strap" in name or "single-sign-on" in body for _, headers, body in server.requests for name in headers)


def test_whole_report():
    server = Server([LOGIN, SUCCESS], settings=(
        *SETTINGS, ("Address-IP6", "2001:db8::10/64"), ("DNS", "192.0.2.53"), ("DNS", "192.0.2.54"), ("Default-Domain", "example.com"),
        ("Split-DNS", "a.example.com"), ("Split-DNS", "b.example.com"), ("Split-Include", "198.51.100.0/255.255.255.0"),
        ("Split-Include-IP6", "2001:db8:1::/48"), ("Split-Exclude", "203.0.113.0/255.255.255.0"), ("Banner", "Hello%20there"),
        ("MSIE-Proxy-PAC-URL", "http://192.0.2.1/p"), ("Tunnel-All-DNS", "false")))
    helper, text = tunnel(server)
    helper.stop()
    helper.ended()
    lines = text.splitlines()
    assert lines[0] == "tunnel" and dict(line.split("=", 1) for line in lines[1:]) == {
        "INTERNAL_IP4_ADDRESS": "192.0.2.10", "INTERNAL_IP6_ADDRESS": "2001:db8::10", "INTERNAL_IP4_MTU": "1300",
        "INTERNAL_IP4_DNS": "192.0.2.53 192.0.2.54", "CISCO_DEF_DOMAIN": "example.com",
        "CISCO_SPLIT_DNS": "b.example.com,a.example.com", "CISCO_SPLIT_INC": "1", "CISCO_IPV6_SPLIT_INC": "1",
        "CISCO_SPLIT_EXC": "1", "CISCO_BANNER": "11", "CISCO_PROXY_PAC": "18"}, text


def test_hostile_settings():
    expect(SETTINGS_REFUSED, Server([LOGIN, SUCCESS], settings=(*SETTINGS, ("Default-Domain", "a\x01b"))))
    many = [("Split-DNS", f"{number:04}." + "a" * 60 + ".example.com") for number in range(400)]
    expect(SETTINGS_REFUSED, Server([LOGIN, SUCCESS], settings=(*SETTINGS, *many)))
    assert expect(SIGN_IN_ENDED, Server([LOGIN, SUCCESS], settings=())).reached


def test_code_under_the_same_name():
    server = Server([LOGIN, form(SECRET, "passwd"), SUCCESS])
    helper, _ = tunnel(server, sign_in=PASSWORD_AND_CODE, code="123456")
    helper.stop()
    helper.ended()
    assert server.submitted() == [{"username": "alice", "password": "correct horse"}, {"password": "123456"}]


def test_wrong_password():
    server = Server([LOGIN, form(USERNAME + SECRET, error="<error>Login failed.</error>"), SUCCESS])
    expect(SIGN_IN_REFUSED, server, reached=True, sign_in=PASSWORD_AND_CODE, code="123456")
    assert len(server.submitted()) == 1


def test_unknown_field_sends_nothing():
    server = Server([form(USERNAME + SECRET + '<input type="text" name="note" label="Note:"/>')])
    expect(FIELD_REFUSED, server, reached=True)
    assert not server.submitted()


def test_groups():
    groups = '<select name="group_list" label="Group:"><option value="a">Staff</option><option value="b">Guests</option></select>'
    login = form(groups + USERNAME + SECRET)
    server = Server([login, login, SUCCESS])
    helper, _ = tunnel(server, group="guests")
    helper.stop()
    helper.ended()
    assert server.submitted()[-1]["password"] == "correct horse", server.submitted()
    assert "<group-select>b</group-select>" in server.requests[-2][2] or server.submitted()[-1].get("group_list") == "b", server.requests
    for group in ("Gu", None):
        server = Server([login])
        expect(GROUP_REFUSED, server, group=group)
        assert not server.submitted()


def test_certificate_rules():
    wrong_name = certificate("other.example.com", AUTHORITY)
    self_signed = certificate(HOST)
    for identity, fields in (
            (SERVER, {"ca": pem(OTHER_AUTHORITY[0])}), (wrong_name, {}), (self_signed, {}),
            (SERVER, {"trust": SYSTEM, "ca": None}), (SERVER, {"trust": PIN, "ca": None, "pin": bytes(32)})):
        server = Server([LOGIN, SUCCESS], identity=identity)
        expect(CERTIFICATE_REJECTED, server, reached=False, **fields)
        assert not server.requests
    # A pin stands for the chain and the name, as on Linux.
    for identity in (SERVER, self_signed, wrong_name):
        helper, _ = tunnel(Server([LOGIN, SUCCESS], identity=identity), trust=PIN, ca=None, pin=pin(identity[0]))
        helper.stop()
        assert helper.ended() == STOPPED


def test_certificate_usage():
    for_clients, for_servers = x509.ExtendedKeyUsageOID.CLIENT_AUTH, x509.ExtendedKeyUsageOID.SERVER_AUTH
    for usage in ([for_clients], [x509.ExtendedKeyUsageOID.CODE_SIGNING]):
        server = Server([LOGIN, SUCCESS], identity=certificate(HOST, AUTHORITY, usage=usage))
        expect(CERTIFICATE_REJECTED, server, reached=False)
        assert not server.requests, "the server got a request"
    for usage in ([for_servers], [for_clients, for_servers]):
        helper, _ = tunnel(Server([LOGIN, SUCCESS], identity=certificate(HOST, AUTHORITY, usage=usage)))
        helper.stop()
        assert helper.ended() == STOPPED


def test_other_profile_authorities():
    """A profile's CA may be an intermediate one, or the server's own certificate."""
    between = certificate("Between", AUTHORITY, authority=True)
    own = certificate(HOST)
    for identity, trusted in ((certificate(HOST, between), between), (own, own)):
        helper, _ = tunnel(Server([LOGIN, SUCCESS], identity=identity), ca=pem(trusted[0]))
        helper.stop()
        assert helper.ended() == STOPPED


def test_another_certificate_on_reconnect():
    """Each connection is checked, not only the first."""
    server = Server([LOGIN, SUCCESS], drop_tunnels=1)
    other = Server(identity=certificate(HOST))
    carry = server.carry

    def swap(stream, reader):
        server.tls = other.tls
        carry(stream, reader)
    server.carry = swap
    helper, _ = tunnel(server, trust=PIN, ca=None, pin=pin(SERVER[0]))
    assert helper.ended() == CERTIFICATE_REJECTED and server.tunnels == 1


def test_reconnect():
    server = Server([LOGIN, SUCCESS], drop_tunnels=1)
    helper, _ = tunnel(server)
    wait_until(lambda: server.tunnels == 2, "the reconnect")
    helper.send_packet(PACKET)
    assert helper.receive_packet() == PACKET and server.tunnels == 2
    helper.stop()
    # The server was there at once, so it was never lost.
    assert helper.ended() == STOPPED and not helper.reports and not helper.reconnects


def test_silent_server():
    """Dead peer detection finds it silent, which the service is told, and that it is back."""
    server = Server([LOGIN, SUCCESS], silent_tunnels=1)
    helper, _ = tunnel(server)
    helper.control.settimeout(90)
    assert helper.next() == (RECONNECTING, b"")
    assert helper.next() == (RECONNECTED, b"") and server.tunnels == 2
    helper.send_packet(PACKET)
    assert helper.receive_packet() == PACKET
    helper.stop()
    assert helper.ended() == STOPPED and len(server.submitted()) == 1


ENCODINGS = [(f"X-{channel}-Content-Encoding", encoding) for channel, encoding in
             (("CSTP", "lzs"), ("CSTP", "deflate"), ("CSTP", "oc-lz4"), ("DTLS", "lzs"), ("DTLS", "oc-lz4"), ("DTLS12", "lzs"))]


def test_forced_compression():
    for header, encoding in ENCODINGS:
        server = Server([LOGIN, SUCCESS], settings=(*SETTINGS, (header, encoding)))
        helper = expect(COMPRESSION_FORCED, server, reached=True)
        assert not helper.reports and server.tunnels == 1, f"{header}: {encoding} brought a tunnel up"


def test_forced_compression_on_reconnect():
    for header, encoding in ENCODINGS:
        server = Server([LOGIN, SUCCESS], drop_tunnels=1)
        carry = server.carry

        def switch_on(stream, reader):
            if server.tunnels == 2:
                server.settings = (*SETTINGS, (header, encoding))
            carry(stream, reader)
        server.carry = switch_on
        helper, _ = tunnel(server)
        wait_until(lambda: server.tunnels == 2, "the reconnect")
        # If it were accepted, this would go out compressed and come back.
        helper.packets.settimeout(1)
        try:
            helper.send_packet(PACKET)
            answer = helper.receive_packet()
        except OSError:  # the helper is gone, or silent
            answer = b""
        assert not answer, f"{header}: {encoding} was accepted on a reconnect"
        assert helper.ended() == COMPRESSION_FORCED and server.tunnels == 2


def test_compressed_packet_out_of_the_blue():
    server = Server([LOGIN, SUCCESS])
    helper, _ = tunnel(server)
    helper.send_packet(PACKET)
    helper.receive_packet()
    server.stream.sendall(STF + struct.pack(">HBB", 4, 8, 0) + b"\x22\x9d\xc6\x00")
    assert helper.ended() == SESSION_ENDED


def test_session_ended_by_the_server():
    server = Server([LOGIN, SUCCESS])
    helper, _ = tunnel(server)
    helper.send_packet(PACKET)
    helper.receive_packet()
    server.stream.sendall(STF + struct.pack(">HBB", 1, 5, 0) + b"\xb0")
    assert helper.ended() == SESSION_ENDED


def test_tls_floor():
    one_two = (ssl.TLSVersion.TLSv1_2,) * 2
    for refused in ({"versions": (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1), "ciphers": "ALL:@SECLEVEL=0"},
                    {"versions": one_two, "ciphers": "ECDHE-ECDSA-AES128-SHA256"}):
        server = Server([LOGIN, SUCCESS], **refused)
        expect(TLS_FAILED, server, reached=False)
        assert not server.requests
    helper, _ = tunnel(Server([LOGIN, SUCCESS], versions=one_two, ciphers="ECDHE-ECDSA-AES128-GCM-SHA256"))
    helper.stop()
    helper.ended()


def test_offer():
    """What the ClientHello offers."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        helper = Helper(listener.getsockname()[1])
        connection, _ = listener.accept()
        with connection:
            size = struct.unpack(">3xH", connection.recv(5, socket.MSG_WAITALL))[0]
            hello = connection.recv(size, socket.MSG_WAITALL)
    assert helper.ended() == TLS_FAILED
    at = 38 + 1 + hello[38]
    count = struct.unpack_from(">H", hello, at)[0]
    ciphers = set(struct.unpack_from(f">{count // 2}H", hello, at + 2)) - {0x00FF}
    assert ciphers <= {0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xCCAA, 0x009E, 0x009F}, ciphers
    at += 2 + count
    compression = hello[at + 1:at + 1 + hello[at]]
    at += 1 + hello[at] + 2
    extensions = {}
    while at < len(hello):
        kind, length = struct.unpack_from(">HH", hello, at)
        extensions[kind] = hello[at + 4:at + 4 + length]
        at += 4 + length
    assert HOST.encode() in extensions[0]
    assert compression == b"\0", compression
    signatures = {value for (value,) in struct.iter_unpack(">H", extensions[13][2:])}
    assert signatures and not [value for value in signatures if value >> 8 in (1, 2, 3)], signatures
    assert {value for (value,) in struct.iter_unpack(">H", extensions[43][1:])} == {0x0303, 0x0304}


def test_library_configuration_is_not_read():
    with tempfile.TemporaryDirectory() as directory:
        config = Path(directory, "openssl.cnf")
        config.write_text("openssl_conf = a\n[a]\nssl_conf = b\n[b]\nsystem_default = c\n[c]\nMaxProtocol = TLSv1.2\nMinProtocol = TLSv1.2\n")
        os.environ["OPENSSL_CONF"] = str(config)
        try:
            helper, _ = tunnel(Server([LOGIN, SUCCESS], versions=(ssl.TLSVersion.TLSv1_3,) * 2))
        finally:
            del os.environ["OPENSSL_CONF"]
    helper.stop()
    helper.ended()


def test_redirects():
    def moved(url):
        return f"HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n".encode()
    other = Server([LOGIN, SUCCESS])
    for url in ("https://other.example.com/", f"https://{HOST}:{other.port}/", "https://192.0.2.99/"):
        expect(REDIRECTED, Server([moved(url)] * 2))
    assert not other.requests
    server = Server([])
    server.answers = [moved(f"https://{HOST}:{server.port}/other"), LOGIN, SUCCESS]
    helper, _ = tunnel(server)
    helper.stop()
    helper.ended()


def test_http_sign_in_is_not_answered():
    for scheme in ("Basic realm=a", "NTLM", "Negotiate", "Digest realm=a,nonce=b"):
        question = f"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: {scheme}\r\nContent-Length: 0\r\n\r\n".encode()
        server = Server([question] * 3)
        expect(SIGN_IN_ENDED, server, reached=True)
        for _, headers, _ in server.requests:
            assert "authorization" not in headers, f"the helper answered {scheme}"
            assert "x-support-http-auth" not in headers, "the helper offers HTTP authentication"


def test_addresses_and_interface():
    literal = certificate("ignored.example.com")
    server = Server([LOGIN, SUCCESS], identity=literal, address="::1")
    helper, _ = tunnel(server, host="2001:db8::1", address=ipaddress.ip_address("::1").packed, trust=PIN, ca=None, pin=pin(literal[0]))
    helper.stop()
    assert helper.ended() == STOPPED
    server = Server([LOGIN])
    expect(INTERNAL, server, reached=False, interface=2 ** 31 - 1)
    assert not server.requests


def test_host_scan():
    expect(HOST_SCAN, Server([SCAN, SCAN]))


def test_client_certificate():
    identity = {"certificate": pem(CLIENT[0]), "key": pem(CLIENT[1])}
    server = Server([SUCCESS], clients=AUTHORITY[0])
    helper, _ = tunnel(server, sign_in=CERTIFICATE, username=None, password=None, **identity)
    helper.stop()
    assert helper.ended() == STOPPED
    for broken in ({"key": pem(OTHER_AUTHORITY[1])}, {"key": "nothing"}, {"certificate": "nothing"}):
        expect(CREDENTIALS_UNUSABLE, Server([SUCCESS]), sign_in=CERTIFICATE, username=None, password=None, **{**identity, **broken})
    expect(CREDENTIALS_UNUSABLE, Server([LOGIN]), ca="nothing")
    expect(CREDENTIALS_UNUSABLE, Server([LOGIN]), ca=pem(AUTHORITY[0]) + b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")


def sealed(token, public_key):
    """The token as a sign-in page gives it to the browser (scripts/linux/anyconnect-sso-peer.py)."""
    own = ec.generate_private_key(ec.SECP256R1())
    shared = own.exchange(ec.ECDH(), serialization.load_der_public_key(public_key))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AC_ECIES").derive(shared)
    nonce = os.urandom(12)
    text = AESGCM(key).encrypt(nonce, token.encode(), None)
    fields = {1: own.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
              2: text[-16:-4], 3: text[:-16], 4: nonce}
    return b"\x00\x01" + b"".join(struct.pack(">HH", tag, len(value)) + value for tag, value in fields.items())


def browser(**fields):
    return {"sign_in": BROWSER, "username": None, "password": None, **fields}


def test_browser():
    server = Server([WEB, SUCCESS])
    helper = Helper(server.port, **browser())
    assert helper.report() == "sign-in\nhttps://login.example.com/sign-in\n"
    key = base64.b64decode(server.requests[0][1]["x-anyconnect-strap-dh-pubkey"])
    path = "/api/sso/" + urllib.parse.quote(base64.b64encode(sealed("t0ken", key)).decode(), safe="")
    with socket.create_connection(("::1", 29786), timeout=10) as page:
        page.sendall(f"GET {path}?return=https://login.example.com/done HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        assert b"302" in page.recv(4096)
    assert helper.report().startswith("tunnel\n")
    helper.stop()
    assert helper.ended() == STOPPED
    assert "<sso-token>t0ken</sso-token>" in server.requests[1][2]


def test_stop_and_end_while_waiting_for_the_browser():
    helper = Helper(Server([WEB]).port, **browser())
    helper.report()
    helper.stop()
    assert helper.ended() == STOPPED
    helper = Helper(Server([WEB]).port, **browser())
    helper.report()
    helper.control.close()
    helper.gone()


def test_other_connections_to_the_sign_in_port():
    def connect(request):
        page = socket.create_connection(("::1", 29786))
        page.sendall(request)
        return page
    # What is no sign-in at all is turned away, and the browser still gets through.
    server = Server([WEB, SUCCESS])
    helper = Helper(server.port, **browser())
    helper.report()
    for request in (b"hello\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"GET /api/sso/*** HTTP/1.1\r\n\r\n"):
        with connect(request) as page:
            try:
                assert b"302" not in page.recv(4096)
            except ConnectionResetError:
                pass
    key = base64.b64decode(server.requests[0][1]["x-anyconnect-strap-dh-pubkey"])
    blob = urllib.parse.quote(base64.b64encode(sealed("t0ken", key)).decode(), safe="")
    with connect(f"GET /api/sso/{blob} HTTP/1.1\r\n\r\n".encode()) as page:
        page.recv(4096)
    assert helper.report().startswith("tunnel\n")
    helper.stop()
    helper.ended()
    # A token that was not sealed for this attempt ends it, and the server gets nothing.
    other = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    server = Server([WEB, SUCCESS])
    helper = Helper(server.port, **browser())
    helper.report()
    blob = urllib.parse.quote(base64.b64encode(sealed("forged", other)).decode(), safe="")
    with connect(f"GET /api/sso/{blob} HTTP/1.1\r\n\r\n".encode()) as page:
        page.recv(4096)
    assert helper.ended() == SIGN_IN_ENDED
    assert len(server.requests) == 1, server.requests
    # A silent one holds the browser up, but not a stop.
    helper = Helper(Server([WEB]).port, **browser())
    helper.report()
    with connect(b""):
        time.sleep(0.2)
        helper.stop()
        assert helper.ended() == STOPPED


def test_browser_refusals():
    expect(WEB_UNSUPPORTED, Server([WEB]))
    expect(WEB_UNSUPPORTED, Server([WEB.replace("https://login.example.com/sign-in", "https://login.example.com/" + "a" * 2048)]), **browser())
    with socket.socket(socket.AF_INET6) as taken:
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("::1", 29786))
        taken.listen()
        expect(PORT_BUSY, Server([WEB]), **browser())


def test_unreachable():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    helper = Helper(port)
    assert helper.ended() == UNREACHABLE and not helper.reached


def test_stop_while_connecting():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        helper = Helper(listener.getsockname()[1])
        connection, _ = listener.accept()
        with connection:
            helper.stop()
            assert helper.ended() == STOPPED


def test_bad_starts():
    assert Helper(raw=message(STOP)).ended() == BAD_MESSAGE
    assert Helper(raw=message(START, b"MVOC")).ended() == BAD_MESSAGE
    assert Helper(raw=struct.pack(">HHI", START, 0, 256 * 1024 + 1)).ended() == BAD_MESSAGE
    assert Helper(raw=struct.pack(">HHI", START, 1, 0)).ended() == BAD_MESSAGE
    assert Helper(raw=message(START, start_body({}, version=2))).ended() == BAD_VERSION
    helper = Helper(raw=message(START, start_body({}))[:-3])
    helper.control.close()
    helper.gone()


def test_garbage_after_start():
    helper, _ = tunnel(Server([LOGIN, SUCCESS]))
    helper.control.sendall(message(START))
    assert helper.next() == (None, None)
    helper.gone()


def open_files(process):
    """{descriptor or "cwd": name}; the name of a file is its path."""
    if MACOS:
        listing = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", str(process), "-Ffn"], capture_output=True, text=True, timeout=20)
        # A line for the process, then one for each file and one for its name.
        names = dict(re.findall(r"^f(.+)\n(?:n(.*))?", listing.stdout, re.M))
        files = {int(file) if file.isdecimal() else file: name for file, name in names.items() if file.isdecimal() or file == "cwd"}
        assert "cwd" in files, (listing.returncode, listing.stdout, listing.stderr)
        return files
    directory = Path("/proc", str(process))
    return {"cwd": os.readlink(directory / "cwd"), **{int(entry.name): os.readlink(entry) for entry in (directory / "fd").iterdir()}}


def test_confinement():
    # A tunnel also proves that every setrlimit() of platform_confine() succeeded: the helper ends otherwise.
    helper, _ = tunnel(Server([LOGIN, SUCCESS]))
    if MACOS:
        not_checked("the helper's limits on core files, processes and file sizes: macOS shows no other process's limits")
    else:
        limits = {line[:26].strip(): line[26:].split()[:2] for line in Path("/proc", str(helper.process.pid), "limits").read_text().splitlines()}
        for name in ("Max core file size", "Max processes", "Max file size"):
            assert limits[name] == ["0", "0"], limits
    files = open_files(helper.process.pid)
    assert files.pop("cwd") == "/", files
    assert {0, 1, 2, 3, 4} <= files.keys(), files
    assert not [name for name in files.values() if name.startswith("/") and name != "/dev/null"], files
    helper.stop()
    helper.ended()


def http(body, status="200 OK"):
    return f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode()


PRELOGIN = http("<prelogin-response><status>Success</status></prelogin-response>")
CHALLENGE = http('var respStatus = "Challenge";\nvar respMsg = "Code?";\nthisForm.inputStr.value = "5";\n')
GATEWAY_COOKIE = http('<?xml version="1.0"?><jnlp><application-desc>' + "".join(f"<argument>{value}</argument>" for value in (
    "", "c00c1e", "c0de", "gateway", "alice", "auth", "vsys1", "example.com", "(null)", "", "", "", "tunnel", "-1", "4100", "192.0.2.10"))
    + "</application-desc></jnlp>")
GATEWAY_SETTINGS = http('<?xml version="1.0"?><response status="success"><ip-address>192.0.2.10</ip-address><netmask>255.255.255.255</netmask>'
                        "<mtu>1300</mtu><dns><member>192.0.2.53</member></dns><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>")


def test_globalprotect_sign_in():
    wrong = http("", "512 Custom")
    server = Server([PRELOGIN, wrong])
    expect(SIGN_IN_REFUSED, server, reached=True, protocol=GLOBALPROTECT)
    logins = [body for line, _, body in server.requests if "/login.esp" in line]
    assert len(logins) == 1 and "passwd=correct%20horse" in logins[0] and "user=alice" in logins[0], server.requests
    assert not any("global-protect" in line for line, _, _ in server.requests)
    server = Server([PRELOGIN, CHALLENGE, CHALLENGE])
    expect(SIGN_IN_REFUSED, server, protocol=GLOBALPROTECT, sign_in=PASSWORD_AND_CODE, code="123456")
    assert "passwd=123456" in server.requests[-1][2] and "inputStr=5" in server.requests[-1][2], server.requests
    server = Server([PRELOGIN, CHALLENGE])
    expect(SIGN_IN_REFUSED, server, protocol=GLOBALPROTECT)
    assert len(server.requests) == 2


def test_globalprotect_tunnel():
    no_report = http('<?xml version="1.0"?><response status="success"><hip-report-needed>no</hip-report-needed></response>')
    server = Server([PRELOGIN, GATEWAY_COOKIE, GATEWAY_SETTINGS, no_report])
    helper, text = tunnel(server, protocol=GLOBALPROTECT)
    assert "INTERNAL_IP4_ADDRESS=192.0.2.10\n" in text and "INTERNAL_IP4_DNS=192.0.2.53\n" in text, text
    helper.send_packet(PACKET)
    assert helper.receive_packet() == PACKET and server.packets == [PACKET], server.packets
    helper.stop()
    assert helper.ended() == STOPPED


def test_fortinet_sign_in():
    server = Server([http("<html/>"), http("", "405 Method Not Allowed")])
    expect(SIGN_IN_REFUSED, server, reached=True, protocol=FORTINET)
    logins = [body for _, _, body in server.requests if "credential=" in body]
    assert len(logins) == 1 and "username=alice" in logins[0], server.requests
    question = http("ret=2,reqid=1,polid=1,grp=a,portal=b,magic=c,tokeninfo=ftm,chal_msg=Code?")
    server = Server([http("<html/>"), question, question])
    expect(SIGN_IN_REFUSED, server, protocol=FORTINET, sign_in=PASSWORD_AND_CODE, code="123456")
    assert "code=123456" in server.requests[-1][2] and "credential" not in server.requests[-1][2], server.requests


def main():
    # Occupies 3 and 4, which each helper's channel replaces.
    while os.open(os.devnull, os.O_RDONLY) < 4:
        pass
    socket.setdefaulttimeout(20)
    warnings.simplefilter("ignore", DeprecationWarning)
    Helper.path = str(Path(sys.argv[1]).resolve())
    passed = failed = 0
    for name, test in list(globals().items()):
        if not name.startswith("test_") or (sys.argv[2:] and name not in sys.argv[2:]):
            continue
        try:
            test()
            passed += 1
            print("ok    ", name, flush=True)
        except Exception as error:  # a test's own failure must not hide the others'
            failed += 1
            print("FAILED", name, type(error).__name__, str(error)[:600], flush=True)
            print("".join(traceback.format_tb(error.__traceback__)), end="")
            for helper in Helper.started:
                print("  a helper", helper.abandon(), flush=True)
        Helper.started.clear()
    print(f"library: {passed} passed" + (f", {failed} FAILED" if failed else "")
          + (f", {len(unchecked)} check(s) not made on this system" if unchecked else ""))
    sys.exit(1 if failed or not passed else 0)


if __name__ == "__main__":
    main()
