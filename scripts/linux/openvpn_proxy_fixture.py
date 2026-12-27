#!/usr/bin/env python3
"""HTTP CONNECT proxy of the OpenVPN harness; it runs in the server's namespace."""
import argparse
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import re

ADDRESS = '198.51.100.8'
PORT = 3128
# Known to the proxy alone: a client that looks it up itself gets no answer.
SERVER_NAME = 'behind-proxy.mastervpn.test'
USERNAME = 'lab-proxy-user'
PASSWORD = 'lab-proxy-password'
REALM = 'mastervpn-lab'
MODES = ('none', 'digest', 'basic')
MAX_REQUEST = 8192


def challenge(mode, nonce):
    return f'Basic realm="{REALM}"' if mode == 'basic' else \
        f'Digest realm="{REALM}", nonce="{nonce}", qop="auth", algorithm=MD5'


def accepts(mode, authorization, target, nonce):
    """Whether one Proxy-Authorization value proves the lab credentials."""
    if mode == 'none':
        return authorization is None
    if authorization is None:
        return False
    if mode == 'basic':
        expected = base64.b64encode(f'{USERNAME}:{PASSWORD}'.encode()).decode()
        return authorization == f'Basic {expected}'
    if not authorization.startswith('Digest '):
        return False
    fields = {name.lower(): quoted or bare
              for name, quoted, bare in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', authorization)}
    md5 = lambda text: hashlib.md5(text.encode()).hexdigest()
    proof = md5(':'.join((md5(f'{USERNAME}:{REALM}:{PASSWORD}'), nonce, fields.get('nc', ''),
                          fields.get('cnonce', ''), 'auth', md5(f'CONNECT:{target}'))))
    return (fields.get('username') == USERNAME and fields.get('nonce') == nonce
            and fields.get('uri') == target and fields.get('response') == proof)


class Proxy:
    def __init__(self, mode, upstream, state):
        self.mode, self.upstream, self.state = mode, upstream, Path(state)
        self.nonce = os.urandom(16).hex()
        self.values = {'connects': 0, 'refused': 0, 'targets': [], 'schemes': []}
        self.save()

    def save(self):
        temporary = self.state.with_name(self.state.name + '.new')
        temporary.write_text(json.dumps(self.values))
        temporary.replace(self.state)

    async def handle(self, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
            lines = head.decode('ascii').split('\r\n')
            method, target, _ = lines[0].split(' ')
            headers = dict(line.lower().split(':', 1) for line in lines[1:] if line)
            exact = next((line.split(':', 1)[1].strip() for line in lines
                          if line.lower().startswith('proxy-authorization:')), None)
            self.values['targets'].append(target)
            self.values['schemes'].append(headers.get('proxy-authorization', ' none').split()[0])
            known = method == 'CONNECT' and target == f'{SERVER_NAME}:1194'
            if not known or not accepts(self.mode, exact, target, self.nonce):
                self.values['refused'] += 1
                self.save()
                status = '407 Proxy Authentication Required' if known else '403 Forbidden'
                offer = f'Proxy-Authenticate: {challenge(self.mode, self.nonce)}\r\n' if known else ''
                writer.write(f'HTTP/1.1 {status}\r\n{offer}Content-Length: 0\r\n\r\n'.encode())
                await writer.drain()
                return
            self.values['connects'] += 1
            self.save()
            upstream_reader, upstream_writer = await asyncio.open_connection(self.upstream, 1194)
            writer.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
            await asyncio.gather(relay(reader, upstream_writer), relay(upstream_reader, writer))
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()


async def relay(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def serve(mode, upstream, state):
    proxy = Proxy(mode, upstream, state)
    server = await asyncio.start_server(proxy.handle, ADDRESS, PORT, limit=MAX_REQUEST)
    async with server:
        await server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=MODES)
    parser.add_argument('upstream')
    parser.add_argument('state')
    args = parser.parse_args()
    asyncio.run(serve(args.mode, args.upstream, args.state))


if __name__ == '__main__':
    main()
