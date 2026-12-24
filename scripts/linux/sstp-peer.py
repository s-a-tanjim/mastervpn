#!/usr/bin/env python3
"""An SSTP server (MS-SSTP) for the lab: TLS from the standard library, PPP from pppd.
Run by remote-access-peer.sh in its server VM, as root:

    sstp-peer.py DIR PPP_OPTIONS [ADDRESS...]

It listens on every address, or on those named; 127.0.0.1 must be among them for the relay.
DIR holds the lab's certificates and chap-secrets. Five ports:

    443   server.pem       the server's own certificate
    4431  other-name.pem   from the same authority, for another name
    4432  relay.pem        for the right name, but not the server's: what an attacker with a valid
                           certificate would show. Relays to 443 and writes 443's certificate
                           into the client's crypto binding, which 443 must refuse by its MAC:
                           only the two ends of the sign-in have the key
    4433  revocation.pem   the right name, with a revocation list nobody can fetch
    4434  server.pem       offers only the SHA-1 crypto binding

TLS below 1.2 is refused, and the version agreed is logged. Clients get 10.206.0.100 and up.
"""
import asyncio
import hashlib
import hmac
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
VALUE_NOT_SUPPORTED = 4
SHA1, SHA256 = 1, 2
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


def md4(data):
    """RFC 1320. OpenSSL 3 offers it only with its legacy provider."""
    def rotate(value, count):
        value &= 0xFFFFFFFF
        return (value << count | value >> 32 - count) & 0xFFFFFFFF

    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    padded = data + b"\x80" + bytes((55 - len(data)) % 64) + struct.pack("<Q", 8 * len(data))
    rounds = (
        (lambda x, y, z: x & y | ~x & z, 0, range(16), (3, 7, 11, 19)),
        (lambda x, y, z: x & y | x & z | y & z, 0x5A827999, [i // 4 + i % 4 * 4 for i in range(16)], (3, 5, 9, 13)),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15)),
    )
    for start in range(0, len(padded), 64):
        words, (a, b, c, d) = struct.unpack("<16I", padded[start:start + 64]), state
        for mix, constant, order, shifts in rounds:
            for step, word in enumerate(order):
                a, b, c, d = d, rotate(a + mix(b, c, d) + words[word] + constant, shifts[step % 4]), b, c
        state = [old + new & 0xFFFFFFFF for old, new in zip(state, (a, b, c, d))]
    return struct.pack("<4I", *state)


def chap_response(frame):
    """The name and NT response of an MS-CHAPv2 Response, if the PPP frame is one."""
    frame = frame.removeprefix(b"\xff\x03")
    if frame[:3] != b"\xc2\x23\x02" or len(frame) < 56 or frame[6] != 49:
        return None
    length = struct.unpack(">H", frame[4:6])[0]
    return frame[56:2 + length].decode("latin-1"), frame[31:55]


def binding_key(password, response):
    """The Higher-Layer Authentication Key: the MPPE keys of RFC 3079 for this sign-in."""
    twice = md4(md4(password.encode("utf-16-le")))
    master = hashlib.sha1(twice + response + b"This is the MPPE Master Key").digest()[:16]

    def start_key(magic):
        return hashlib.sha1(master + bytes(40) + magic + b"\xf2" * 40).digest()[:16]

    return (start_key(b"On the client side, this is the send key; on the server side, it is the receive key.")
            + start_key(b"On the client side, this is the receive key; on the server side, it is the send key."))


def binding_error(body, nonce, certificate, key):
    """What is wrong with the crypto binding of a Call Connected message, if anything."""
    number, length = struct.unpack(">xBH", body[4:8]) if len(body) >= 8 else (0, 0)
    if number != BINDING or length != 104 or len(body) != 108:
        return "missing"
    if body[11] != SHA256 or body[12:44] != nonce:
        return "wrong nonce or hash"
    if body[44:76] != hashlib.sha256(certificate).digest():
        return "another certificate"
    if key is None:
        return "no sign-in"
    compound = hmac.digest(key, b"SSTP inner method derived CMK\x20\x00\x01", "sha256")
    unsigned = packet(body[:76] + bytes(32), True)
    return None if body[76:] == hmac.digest(compound, unsigned, "sha256") else "wrong MAC"


class Session:
    def __init__(self, reader, writer, certificate, command, passwords, hashes):
        self.reader, self.writer, self.certificate, self.command = reader, writer, certificate, command
        self.passwords, self.hashes = passwords, hashes
        self.nonce, self.pppd, self.forwarding, self.key = secrets.token_bytes(32), None, None, None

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
                    if response := chap_response(body):
                        name, proof = response
                        self.key = binding_key(self.passwords.get(name, ""), proof)
                    self.pppd.stdin.write(to_serial(body))
                    await self.pppd.stdin.drain()
                continue
            kind = struct.unpack(">H", body[:2])[0]
            if kind == CONNECT_REQUEST and not self.pppd:
                await self.send(message(CONNECT_ACK, (BINDING_REQUEST, bytes((0, 0, 0, self.hashes)) + self.nonce)))
                self.pppd = await asyncio.create_subprocess_exec(
                    *self.command, f"{INSIDE}:{POOL}{next(hosts)}",
                    stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE)
                self.forwarding = asyncio.create_task(self.from_pppd())
            elif kind == CONNECTED:
                if error := binding_error(body, self.nonce, self.certificate, self.key):
                    log(f"crypto binding refused: {error}")
                    await self.send(message(ABORT, (2, bytes((0, 0, 0, BINDING, 0, 0, 0, VALUE_NOT_SUPPORTED)))))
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


async def relay(reader, writer, port, shown):
    """Passes the call on to the real server over a TLS connection of its own, and claims in the
    client's name that it saw that server's certificate instead of the one `shown` here."""
    context = ssl.create_default_context()
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    server_reader, server_writer = await asyncio.open_connection("127.0.0.1", port, ssl=context)
    real = server_writer.get_extra_info("ssl_object").getpeercert(True)
    hashes = [hashlib.sha256(certificate).digest() for certificate in (shown, real)]

    async def copy(source, target):
        while data := await source.read(65536):
            target.write(data.replace(*hashes))
            await target.drain()

    ways = [asyncio.create_task(copy(reader, server_writer)), asyncio.create_task(copy(server_reader, writer))]
    await asyncio.wait(ways, return_when=asyncio.FIRST_COMPLETED)
    for way in ways:
        way.cancel()
    await asyncio.gather(*ways, return_exceptions=True)
    server_writer.close()


def read_passwords(directory):
    """The names and passwords of pppd's chap-secrets."""
    lines = [line.split() for line in (directory / "chap-secrets").read_text().splitlines()]
    return {line[0]: line[2] for line in lines if len(line) >= 3}


async def serve(addresses, port, directory, name, command, relay_to=None, hashes=SHA256):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    certificate = ssl.PEM_cert_to_DER_cert((directory / f"{name}.pem").read_text())

    async def handle(reader, writer):
        log(f"{port}: call from {writer.get_extra_info('peername')[0]} over {writer.get_extra_info('ssl_object').version()}")
        session = Session(reader, writer, certificate, command, read_passwords(directory), hashes)
        try:
            await (relay(reader, writer, relay_to, certificate) if relay_to else session.run())
        except (OSError, EOFError, asyncio.LimitOverrunError, struct.error) as error:
            log(f"{port}: {error}")
        finally:
            await session.close()
            writer.close()
            log(f"{port}: call ended")

    return await asyncio.start_server(handle, addresses, port, ssl=context)


async def main():
    directory = Path(sys.argv[1])
    pppd = ["pppd", "notty", "nodetach", "noccp", "mtu", "1400", "file", sys.argv[2]]
    addresses = sys.argv[3:] or "0.0.0.0"
    servers = [
        await serve(addresses, 443, directory, "server", pppd),
        await serve(addresses, 4431, directory, "other-name", pppd),
        await serve(addresses, 4432, directory, "relay", pppd, relay_to=443),
        await serve(addresses, 4433, directory, "revocation", pppd),
        await serve(addresses, 4434, directory, "server", pppd, hashes=SHA1),
    ]
    log("ready")
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    asyncio.run(main())
