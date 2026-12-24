#!/usr/bin/env python3
"""An AnyConnect server with browser sign-in, for remote-access-peer.sh: ocserv has none.

    anyconnect-sso-peer.py DIR vpn    the VPN server on TCP 4447: its form asks for a sign-in token.
                                      On TCP 4450, one that refuses every password; on 4452, one
                                      that takes the lab's
    anyconnect-sso-peer.py DIR page   the sign-in page on 203.0.113.10, TCP 443
    anyconnect-sso-peer.py DIR password ADDRESS PORT CLIENT SERVER
                                      the one that takes the lab's password, alone and without
                                      privileges: CLIENT and SERVER are the tunnel's addresses

The page hands the browser on to openconnect's own listener on this computer with the token
encrypted to the key openconnect made for this attempt. The two run in different namespaces and
share DIR/sso: ID.key holds that key, ID.token the token the server then accepts, once. The VPN
server also takes a plain TCP connection on 4448 and keeps its first bytes, the ClientHello, in
DIR/sso/hello. The one on 4450 answers as the path it is asked for says (REFUSALS, "mute", "silent",
"dropped", "extra"). It and the one that takes a password append what each form brought them to
DIR/sso/submitted, a JSON line each. The latter has no network device: it answers pings to its end of
the tunnel itself.

The servers with a tunnel answer CONNECT with the header lines in DIR/sso/terms too, if it exists. On
SIGHUP they close the tunnel's connection. A client may come back with its cookie, also after a restart."""
import base64
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

PORT, HELLO_PORT, REFUSING_PORT, PASSWORD_PORT = 4447, 4448, 4450, 4452
USER, PASSWORD = "alice", "lab-password-1"
PAGE_ADDRESS, PAGE_HOST = "203.0.113.10", "login.lab.test"
CLIENT, SERVER, INSIDE = "10.207.7.2", "10.207.7.1", "10.200.0.2"
PASSWORD_TUNNEL = "10.207.10.2", "10.207.10.1"
CALLBACK = "http://localhost:29786/api/sso/"
HEADER = b"STF\x01"
DATA, DPD_REQUEST, DPD_REPLY, BYE, KEEPALIVE = 0, 3, 4, 5, 7
FORM = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request"><auth id="main"><title>Lab</title>
<sso-v2-login>https://{host}/sign-in?id={id}</sso-v2-login>
<sso-v2-login-final>https://{host}/done</sso-v2-login-final>
<sso-v2-token-cookie-name>labToken</sso-v2-token-cookie-name>
<sso-v2-browser-mode>external</sso-v2-browser-mode>
<form><input type="sso" name="sso-token"/></form></auth></config-auth>"""
SUCCESS = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete"><session-token>{cookie}</session-token>
<auth id="success"><message>ok</message></auth></config-auth>"""
REFUSED = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request"><auth id="failed"><error>refused</error></auth></config-auth>"""

QUESTIONS = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request"><auth id="main"><title>Lab</title>{error}
<form method="post" action="/{path}">{extra}<input type="text" name="username" label="Username:"/>
<input type="password" name="password" label="Password:"/></form></auth></config-auth>"""
# Messages of openconnect's own, said by the server.
REFUSALS = {
    "cookie": "Cookie was rejected by server; exiting.",
    "session": "Session terminated by server; exiting.",
    "unreachable": "Failed to connect to host vpn.lab.test",
    "tls": "SSL connection failure: Error in the pull function.",
}
SILENCE = 120


def log(text):
    print(text, flush=True)


def sealed(token, public_key):
    """The token as AnyConnect's sign-in page gives it to the browser: ECDH on P-256, HKDF with
    SHA-256, AES-256-GCM with a tag of 12 bytes, in tagged fields."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    own = ec.generate_private_key(ec.SECP256R1())
    shared = own.exchange(ec.ECDH(), serialization.load_der_public_key(public_key))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"AC_ECIES").derive(shared)
    nonce = secrets.token_bytes(12)
    text = AESGCM(key).encrypt(nonce, token.encode(), None)
    fields = {1: own.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
              2: text[-16:-4], 3: text[:-16], 4: nonce}
    return b"\x00\x01" + b"".join(struct.pack(">HH", tag, len(value)) + value for tag, value in fields.items())


def context(directory, name):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    return tls


class Page(http.server.BaseHTTPRequestHandler):
    shared = None

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        number = urllib.parse.parse_qs(url.query).get("id", [""])[0]
        key = self.shared / f"{number}.key"
        if url.path == "/sign-in" and re.fullmatch("[0-9a-f]{16}", number) and key.exists():
            token = secrets.token_hex(20)
            (self.shared / f"{number}.token").write_text(token)
            blob = base64.b64encode(sealed(token, base64.b64decode(key.read_text()))).decode()
            self.send_response(302)
            self.send_header("Location", f"{CALLBACK}{urllib.parse.quote(blob, safe='')}?return=https://{PAGE_HOST}/done")
        else:
            self.send_response(200 if url.path == "/done" else 404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


class PageServer(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer's own looks up the address's name before it listens: 10 s without an answer.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def page(directory):
    Page.shared = directory / "sso"
    server = PageServer((PAGE_ADDRESS, 443), Page)
    server.socket = context(directory, "login").wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()


def requests(reader):
    """Each HTTP request of a connection: its first line, headers and body."""
    while line := reader.readline(8192).decode("latin-1").strip():
        headers = {}
        while field := reader.readline(65536).decode("latin-1").strip():
            name, _, value = field.partition(":")
            headers[name.lower()] = value.strip()
        yield line, headers, reader.read(int(headers.get("content-length", 0))).decode()


def reply(stream, answer):
    stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: %d\r\n\r\n" % len(answer) + answer)


def tunnel_device():
    """The server's end of the one tunnel. Replies carry the "inside" address."""
    import fcntl  # Linux alone gets here.

    device = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(device, 0x400454CA, struct.pack("16sH22x", b"sso0", 0x1001))  # TUNSETIFF, IFF_TUN | IFF_NO_PI
    for command in (f"addr replace {SERVER} peer {CLIENT} dev sso0", "link set sso0 mtu 1300 up",
                    f"route replace {CLIENT}/32 dev sso0 src {INSIDE}"):
        subprocess.run(["ip", *command.split()], check=True)
    return device


def checksum(data):
    total = sum(struct.unpack(f">{len(data) // 2}H", data[:len(data) & ~1])) + (data[-1] << 8 if len(data) % 2 else 0)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def pong(packet, address):
    """The answer to a ping that `address` got whole; None for any other packet."""
    start = (packet[0] & 15) * 4
    if (packet[0] >> 4 != 4 or packet[9] != 1 or packet[16:20] != socket.inet_aton(address) or packet[start:start + 2] != b"\x08\0"
            or struct.unpack(">H", packet[6:8])[0] & 0x3FFF):
        return None
    message = b"\0\0\0\0" + packet[start + 4:]
    # The sum of the IP header stays the same when its addresses change places.
    return packet[:12] + packet[16:20] + packet[12:16] + packet[20:start] + b"\0\0" + struct.pack(">H", checksum(message)) + message[4:]


def submitted(file, path, body):
    """The fields a form brought, also written down in `file`; None when this is not a form."""
    given = re.search(r"<auth>(.*?)</auth>", body, re.DOTALL) if 'type="auth-reply"' in body else None
    if not given:
        return None
    fields = dict(re.findall(r"<([\w-]+)>([^<]*)</\1>", given[1]))
    with file.open("a") as lines:
        lines.write(json.dumps({"path": path, "fields": fields}) + "\n")
    return fields


class Server:
    address, resolver = CLIENT, INSIDE

    def __init__(self, directory):
        self.shared, self.client, self.writing = directory / "sso", None, threading.Lock()

    def start_device(self):
        self.device = tunnel_device()
        threading.Thread(target=self.from_device, daemon=True).start()

    def hang_up(self, *_):
        if client := self.client:
            log("hanging up")
            # Not SSLSocket's own, which takes the TLS state from the thread that reads.
            socket.socket.shutdown(client, socket.SHUT_RDWR)

    def deliver(self, _, packet):
        os.write(self.device, packet)

    def signed_in(self):
        """The answer to a sign-in, with a new cookie."""
        cookie = secrets.token_hex(16)
        (self.shared / f"{cookie}.cookie").touch()
        return SUCCESS.format(cookie=cookie).encode()

    def send(self, stream, kind, body=b""):
        with self.writing:
            stream.sendall(HEADER + struct.pack(">HBB", len(body), kind, 0) + body)

    def from_device(self):
        while packet := os.read(self.device, 65536):
            if (client := self.client) and packet[0] >> 4 == 4:
                try:
                    self.send(client, DATA, packet)
                except OSError:
                    self.client = None

    def call(self, stream):
        reader = stream.makefile("rb")
        for line, headers, body in requests(reader):
            if line.startswith("CONNECT /CSCOSSLC/tunnel "):
                cookie = re.search(r"webvpn=(\w+)", headers.get("cookie", ""))
                if not cookie or not (self.shared / f"{cookie[1]}.cookie").exists():
                    stream.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    return
                self.carry(stream, reader)
                return
            reply(stream, self.form(headers, body))

    def form(self, headers, body):
        if 'type="init"' in body and "single-sign-on-external-browser" in body and (key := headers.get("x-anyconnect-strap-dh-pubkey")):
            number = secrets.token_hex(8)
            (self.shared / f"{number}.key").write_text(key)
            log(f"sign-in {number} asked")
            return FORM.format(host=PAGE_HOST, id=number).encode()
        token = re.search(r"<sso-token>(\w+)</sso-token>", body)
        for known in self.shared.glob("*.token"):
            if token and secrets.compare_digest(known.read_text(), token[1]):
                known.unlink()
                log(f"sign-in {known.stem} accepted")
                return self.signed_in()
        log("sign-in refused")
        return REFUSED.encode()

    def carry(self, stream, reader):
        settings = {"Version": 1, "Address": self.address, "Netmask": "255.255.255.255", "DNS": self.resolver, "MTU": 1300,
                    "DPD": 30, "Keepalive": 20, "Rekey-Method": "none"}
        terms = self.shared / "terms"
        extra = terms.read_text().splitlines() if terms.exists() else []
        lines = ["HTTP/1.1 200 CONNECTED", *(f"X-CSTP-{name}: {value}" for name, value in settings.items()), *extra, "", ""]
        stream.sendall("\r\n".join(lines).encode())
        self.client = stream
        log(f"tunnel up {' '.join(extra)}".rstrip())
        try:
            while len(head := reader.read(8)) == 8 and head[:4] == HEADER:
                length, kind = struct.unpack(">HB", head[4:7])
                body = reader.read(length)
                if kind == DATA:
                    self.deliver(stream, body)
                elif kind == DPD_REQUEST:
                    self.send(stream, DPD_REPLY)
                elif kind == BYE:
                    log("the client said goodbye")
                    break
                elif kind not in (DPD_REPLY, KEEPALIVE):
                    break
        finally:
            # The client may be back already, on another connection.
            if self.client is stream:
                self.client = None
            log("tunnel ended")


class Passwords(Server):
    """Takes the lab's password, and answers pings to its end of the tunnel."""

    def __init__(self, directory, client, server):
        super().__init__(directory)
        self.address, self.resolver = client, server

    def deliver(self, stream, packet):
        if len(packet) >= 28 and (answer := pong(packet, self.resolver)):
            self.send(stream, DATA, answer)

    def form(self, _, body):
        fields = submitted(self.shared / "submitted", "", body)
        if fields is None:
            return QUESTIONS.format(path="", error="", extra="").encode()
        accepted = (fields.get("username"), fields.get("password")) == (USER, PASSWORD)
        log(f"password {'accepted' if accepted else 'refused'}")
        return self.signed_in() if accepted else QUESTIONS.format(path="", error="<error>Login failed.</error>", extra="").encode()


class Refusing:
    """Asks for a password, writes down what it is given, and never accepts it."""

    def __init__(self, directory):
        self.submitted = directory / "sso/submitted"

    def form(self, path, body):
        """The answer, or None for none."""
        if path == "mute":
            with self.submitted.open("a") as lines:
                lines.write(json.dumps({"path": path, "fields": {}}) + "\n")
            return None
        given = submitted(self.submitted, path, body) is not None
        if given and path not in REFUSALS and path != "extra":
            return None
        error = f"<error>{REFUSALS.get(path, 'Login failed.')}</error>" if given else ""
        extra = '<input type="text" name="note" label="Note:"/>' if path == "extra" else ""
        return QUESTIONS.format(path=path, error=error, extra=extra).encode()

    def call(self, stream):
        for line, _, body in requests(stream.makefile("rb")):
            path = line.split(" ")[1].strip("/")
            answer = self.form(path, body)
            if answer is None:
                time.sleep(SILENCE if path in ("silent", "mute") else 0)
                return
            reply(stream, answer)


def serve(server, port, tls, address="0.0.0.0"):
    def handle(connection):
        try:
            with tls.wrap_socket(connection, server_side=True) as stream:
                server.call(stream)
        except (OSError, ValueError) as error:
            log(f"call ended: {error}")

    with socket.create_server((address, port)) as listener:
        while True:
            connection, _ = listener.accept()
            threading.Thread(target=handle, args=(connection,), daemon=True).start()


def keep_hello(directory):
    """Keeps what a client says first, and hangs up."""
    with socket.create_server(("0.0.0.0", HELLO_PORT)) as listener:
        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(5)
                try:
                    head = connection.recv(5, socket.MSG_WAITALL)
                    record = connection.recv(struct.unpack(">3xH", head)[0], socket.MSG_WAITALL)
                except (OSError, struct.error):
                    continue
                (directory / "sso/hello").write_bytes(record)


def vpn(directory):
    server, passwords, tls = Server(directory), Passwords(directory, *PASSWORD_TUNNEL), context(directory, "server")
    server.start_device()
    signal.signal(signal.SIGHUP, lambda *_: (server.hang_up(), passwords.hang_up()))
    threading.Thread(target=keep_hello, args=(directory,), daemon=True).start()
    for other, port in ((Refusing(directory), REFUSING_PORT), (passwords, PASSWORD_PORT)):
        threading.Thread(target=serve, args=(other, port, tls), daemon=True).start()
    serve(server, PORT, tls)


def password(directory, address, port, client, server):
    (directory / "sso").mkdir(exist_ok=True)
    passwords = Passwords(directory, client, server)
    signal.signal(signal.SIGHUP, passwords.hang_up)
    serve(passwords, int(port), context(directory, "server"), address)


if __name__ == "__main__":
    {"vpn": vpn, "page": page, "password": password}[sys.argv[2]](Path(sys.argv[1]), *sys.argv[3:])
