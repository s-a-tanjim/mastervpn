#!/usr/bin/env python3
"""The web sign-in of the Windows lab's OpenVPN server, for remote-access-peer.sh (RA_MODE=vm).

    openvpn-sign-in-peer.py DIR serve            hold the server's clients, and serve the pages
    openvpn-sign-in-peer.py DIR expect SECONDS   a case begins: the next client is held this long
    openvpn-sign-in-peer.py DIR hold SECONDS     the client that waits is held this long from now
    openvpn-sign-in-peer.py DIR approve|refuse   the user of that client signed in, or was refused
    openvpn-sign-in-peer.py DIR state            what happened since `expect`, as JSON:
                                                 {"waiting": true, "arrivals": ["CLIENT > ADDRESS:PORT", ...]}

`serve` keeps the one connection to the server's management socket. The others ask it over a socket
in DIR/sign-in, which is root's. The sign-in page is on PAGE_ADDRESS; a site no profile lists is on
OTHER_ADDRESS. Both answer on TCP 443 and 80, so a port that does not answer was blocked. `arrivals`
are the connections that reached them: a client inside a tunnel comes from the tunnel's address."""
import collections
import http.server
import json
import os
from pathlib import Path
import selectors
import socket
import socketserver
import ssl
import sys
import threading

PAGE_HOST, PAGE_ADDRESS = "sign-in.lab.test", "203.0.113.20"
OTHER_HOST, OTHER_ADDRESS = "elsewhere.lab.test", "203.0.113.21"
URL = f"https://{PAGE_HOST}/start?code=synthetic"
CONTENT = "provider"
# How long a client is held until `expect` says otherwise; the server forgets it then.
SERVER_WAITS = 290
MOST_ARRIVALS = 1000


class Management:
    """The server's management socket. What it reports by itself waits in `events`."""

    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(10)
        self.socket.connect(str(path))
        self.rest, self.events = b"", collections.deque()

    def fileno(self):
        return self.socket.fileno()

    def read(self):
        """The lines that have come."""
        data = self.socket.recv(65536)
        if not data:
            raise ConnectionError("the OpenVPN server closed its management socket")
        *lines, self.rest = (self.rest + data).split(b"\n")
        return [line.decode(errors="replace").strip() for line in lines]

    def receive(self):
        self.events.extend(self.read())

    def command(self, text):
        self.socket.sendall(f"{text}\n".encode())
        answer = None
        while answer is None:
            for line in self.read():
                if answer is None and line.startswith(("SUCCESS:", "ERROR:")):
                    answer = line
                else:
                    self.events.append(line)
        if not answer.startswith("SUCCESS:"):
            raise RuntimeError(f"the server refused {text.split()[0]}: {answer}")


class SignIns:
    """The one client that waits, and what is done with it."""

    def __init__(self, management):
        self.management = management
        self.client, self.seconds, self.arrivals = None, SERVER_WAITS, []

    def hold(self, seconds):
        self.management.command(f'client-pending-auth {" ".join(self.client)} "WEB_AUTH::{URL}" {seconds}')

    def event(self, line):
        kind, _, rest = line.partition(",")
        if kind == ">CLIENT:CONNECT":
            self.client = rest.split(",")[:2]
            self.hold(self.seconds)
            print(f"client {self.client[0]} held for {self.seconds} s", flush=True)
        elif kind == ">CLIENT:DISCONNECT" and self.client and rest.split(",")[0] == self.client[0]:
            self.client = None

    def events(self):
        while self.management.events:
            self.event(self.management.events.popleft())

    def arrived(self, client, address, port):
        if len(self.arrivals) < MOST_ARRIVALS:
            self.arrivals.append(f"{client} > {address}:{port}")

    def order(self, verb, seconds=None):
        """Does what the harness asks; the state afterwards."""
        if verb == "expect":
            self.client, self.seconds, self.arrivals = None, int(seconds), []
        elif verb != "state":
            if not self.client:
                raise RuntimeError("no client waits for a sign-in")
            if verb == "hold":
                self.hold(int(seconds))
            else:
                answer = {"approve": "client-auth-nt {}", "refuse": 'client-deny {} "synthetic refusal"'}[verb]
                self.management.command(answer.format(" ".join(self.client)))
                self.client = None
        return {"waiting": self.client is not None, "arrivals": self.arrivals}


class Page(http.server.BaseHTTPRequestHandler):
    timeout = 10

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(CONTENT)))
        self.end_headers()
        self.wfile.write(CONTENT.encode())

    def log_message(self, *_):
        pass


class Pages(http.server.ThreadingHTTPServer):
    def __init__(self, address, arrived, tls=None):
        self.arrived = arrived
        super().__init__(address, Page)
        if tls:
            self.socket = tls.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def server_bind(self):
        # HTTPServer's own looks up the address's name before it listens: 10 s without an answer.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        connection, client = super().get_request()
        self.arrived(client[0], *self.server_address[:2])
        return connection, client

    def handle_error(self, request, client_address):
        """A client that hung up, or a connection made only to see whether it is."""


def answer(sign_ins, connection):
    """One order: its words on a line, answered with a line of JSON."""
    with connection:
        connection.settimeout(5)
        try:
            words = connection.makefile("r").readline().split()
            result = sign_ins.order(*words)
        except (RuntimeError, ValueError, TypeError, KeyError, TimeoutError) as error:
            result = {"error": str(error)}
        try:
            connection.sendall((json.dumps(result) + "\n").encode())
        except OSError as error:
            print(f"an order's answer was not taken: {error}", flush=True)


def listen(path):
    control = socket.socket(socket.AF_UNIX)
    mask = os.umask(0o177)
    try:
        control.bind(str(path))
    finally:
        os.umask(mask)
    control.listen(4)
    return control


def attend(sign_ins, control):
    """Until the OpenVPN server ends."""
    with selectors.DefaultSelector() as selector:
        selector.register(sign_ins.management, selectors.EVENT_READ, sign_ins.management.receive)
        selector.register(control, selectors.EVENT_READ, lambda: answer(sign_ins, control.accept()[0]))
        while True:
            try:
                sign_ins.events()
            except RuntimeError as error:
                print(error, flush=True)
            for key, _ in selector.select() if not sign_ins.management.events else ():
                key.data()


def serve(directory):
    sign_ins = SignIns(Management(directory / "sign-in/management.sock"))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory / "sign-in.pem", directory / "sign-in.key")
    control = listen(directory / "sign-in/control")
    for address in (PAGE_ADDRESS, OTHER_ADDRESS):
        for port, context in ((443, tls), (80, None)):
            threading.Thread(target=Pages((address, port), sign_ins.arrived, context).serve_forever, daemon=True).start()
    attend(sign_ins, control)


def ask(directory, words):
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(20)
        control.connect(str(directory / "sign-in/control"))
        control.sendall((" ".join(words) + "\n").encode())
        return json.loads(control.makefile("r").readline())


def main():
    directory, words = Path(sys.argv[1]), sys.argv[2:]
    if words == ["serve"]:
        serve(directory)
    result = ask(directory, words)
    if "error" in result:
        sys.exit(f"sign-in {' '.join(words)}: {result['error']}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
