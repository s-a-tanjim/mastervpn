#!/usr/bin/env python3
"""An SSTP server (MS-SSTP) for the lab: TLS from the standard library, PPP from pppd.
Run by remote-access-peer.sh in its server VM, as root:

    sstp-peer.py DIR PPP_OPTIONS

DIR holds the lab's certificates. Four ports, one certificate each:

    443   server.pem       the server's own certificate
    4431  other-name.pem   from the same authority, for another name
    4432  relay.pem        for the right name, but not the server's: what an attacker with a valid
                           certificate would show. Relays to 443, which must refuse the call,
                           because the client's crypto binding names the wrong certificate
    4433  revocation.pem   the right name, with a revocation list nobody can fetch

The certificate hash and nonce of the crypto binding are checked; its MAC, keyed by the
sign-in, is not. Clients get 10.206.0.100 and up.
"""
import asyncio
import hashlib
import itertools
import re
import secrets
import ssl
import struct
import sys
from pathlib import Path

INSIDE, POOL = "10.200.0.2", "10.206.0."
REQUEST = b"SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ "
CONNECT_REQUEST, CONNECT_ACK, CONNECTED, ABORT, DISCONNECT, DISCONNECT_ACK, ECHO, ECHO_REPLY = 1, 2, 4, 5, 6, 7, 8, 9
BINDING, BINDING_REQUEST = 3, 4
SHA256 = 2
hosts = itertools.cycle(range(100, 200))


def log(text):
    print(text, flush=True)


def checksum_table():
    for value in range(256):
        for _ in range(8):
            value = value >> 1 ^ (0x8408 if value & 1 else 0)
        yield value


TABLE = list(checksum_table())


def checksum(data):
    """The PPP frame check sequence (RFC 1662)."""
    value = 0xFFFF
    for byte in data:
        value = value >> 8 ^ TABLE[(value ^ byte) & 0xFF]
    return value


def to_serial(frame):
    """A PPP frame as pppd reads it from a serial line."""
    frame += struct.pack("<H", checksum(frame) ^ 0xFFFF)
    return b"~" + re.sub(rb"[\x00-\x1f}~]", lambda match: bytes((0x7D, match[0][0] ^ 0x20)), frame) + b"~"


def from_serial(line):
    """The frame between two flags, or None when it is damaged."""
    frame = re.sub(rb"}(.)", lambda match: bytes((match[1][0] ^ 0x20,)), line, flags=re.DOTALL)
    return frame[:-2] if len(frame) > 4 and checksum(frame) == 0xF0B8 else None


def packet(body, control=False):
    return struct.pack(">BBH", 0x10, control, len(body) + 4) + body


def message(kind, *attributes):
    body = struct.pack(">HH", kind, len(attributes))
    for number, value in attributes:
        body += struct.pack(">BBH", 0, number, len(value) + 4) + value
    return packet(body, True)


def binding_error(body, nonce, certificate):
    """What is wrong with the crypto binding of a Call Connected message, if anything."""
    number, length = struct.unpack(">xBH", body[4:8]) if len(body) >= 8 else (0, 0)
    if number != BINDING or length != 104 or len(body) != 108:
        return "missing"
    if body[11] != SHA256 or body[12:44] != nonce:
        return "wrong nonce or hash"
    return None if body[44:76] == hashlib.sha256(certificate).digest() else "another certificate"


class Session:
    def __init__(self, reader, writer, certificate, command):
        self.reader, self.writer, self.certificate, self.command = reader, writer, certificate, command
        self.nonce, self.pppd, self.forwarding = secrets.token_bytes(32), None, None

    async def send(self, data):
        self.writer.write(data)
        await self.writer.drain()

    async def from_pppd(self):
        pending = b""
        while chunk := await self.pppd.stdout.read(65536):
            *lines, pending = (pending + chunk).split(b"~")
            for line in lines:
                if frame := from_serial(line):
                    await self.send(packet(frame))
        # pppd ended, as after a refused sign-in.
        await self.send(message(DISCONNECT))

    async def run(self):
        head = await self.reader.readuntil(b"\r\n\r\n")
        if not head.startswith(REQUEST):
            raise ConnectionError("not an SSTP request")
        await self.send(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: lab\r\n\r\n")
        while True:
            _, control, length = struct.unpack(">BBH", await self.reader.readexactly(4))
            body = await self.reader.readexactly((length & 0xFFF) - 4)
            if not control & 1:
                if self.pppd:
                    self.pppd.stdin.write(to_serial(body))
                    await self.pppd.stdin.drain()
                continue
            kind = struct.unpack(">H", body[:2])[0]
            if kind == CONNECT_REQUEST and not self.pppd:
                await self.send(message(CONNECT_ACK, (BINDING_REQUEST, bytes((0, 0, 0, SHA256)) + self.nonce)))
                self.pppd = await asyncio.create_subprocess_exec(
                    *self.command, f"{INSIDE}:{POOL}{next(hosts)}",
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
                self.forwarding = asyncio.create_task(self.from_pppd())
            elif kind == CONNECTED:
                if error := binding_error(body, self.nonce, self.certificate):
                    log(f"crypto binding refused: {error}")
                    await self.send(message(ABORT))
                    return
                log("crypto binding accepted")
            elif kind == ECHO:
                await self.send(message(ECHO_REPLY))
            elif kind == DISCONNECT:
                await self.send(message(DISCONNECT_ACK))
                return
            elif kind in (ABORT, DISCONNECT_ACK):
                return

    async def close(self):
        if self.forwarding:
            self.forwarding.cancel()
            # A client that left first is reported by `run`.
            await asyncio.gather(self.forwarding, return_exceptions=True)
        if self.pppd:
            if self.pppd.returncode is None:
                self.pppd.terminate()
            await self.pppd.wait()


async def relay(reader, writer, port):
    """Passes the call on to the real server over a TLS connection of its own."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    server_reader, server_writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)

    async def copy(source, target):
        while data := await source.read(65536):
            target.write(data)
            await target.drain()

    ways = [asyncio.create_task(copy(reader, server_writer)), asyncio.create_task(copy(server_reader, writer))]
    await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
    for way in ways:
        way.cancel()
    await asyncio.gather(*ways, return_exceptions=True)
    server_writer.close()


async def serve(port, directory, name, command, relay_to=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    certificate = ssl.PEM_cert_to_DER_cert((directory / f"{name}.pem").read_text())

    async def handle(reader, writer):
        log(f"{port}: call from {writer.get_extra_info('peername')[0]}")
        session = Session(reader, writer, certificate, command)
        try:
            await (relay(reader, writer, relay_to) if relay_to else session.run())
        except (OSError, EOFError, asyncio.LimitOverrunError, struct.error) as error:
            log(f"{port}: {error}")
        finally:
            await session.close()
            writer.close()
            log(f"{port}: call ended")

    return await asyncio.start_server(handle, "0.0.0.0", port, ssl=context)


async def main():
    directory = Path(sys.argv[1])
    pppd = ["pppd", "notty", "nodetach", "noccp", "mtu", "1400", "file", sys.argv[2]]
    servers = [
        await serve(443, directory, "server", pppd),
        await serve(4431, directory, "other-name", pppd),
        await serve(4432, directory, "relay", pppd, relay_to=443),
        await serve(4433, directory, "revocation", pppd),
    ]
    log("ready")
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    asyncio.run(main())
