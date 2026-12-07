#!/usr/bin/env python3
"""Trusted, disposable server hook for the isolated lab; never a product authenticator."""
import base64
import fcntl
import json
import os
from pathlib import Path
import secrets
import sys

USERNAME = 'mastervpn-lab-user'
PASSWORD = 'ephemeral-lab-password'
RESPONSE = '123456'
PROMPT = 'MasterVPN lab: enter the test response'
ACK_PROMPT = 'MasterVPN lab: continue this connection'
MODES = ('static', 'dynamic', 'ack', 'rounds')


def initialize(directory):
    directory.mkdir(mode=0o700)
    (directory / 'state.json').write_text(json.dumps({
        'phase': 'new', 'round': 0, 'cookie': '', 'calls': 0,
        'initial': 0, 'replies': 0, 'accepted': 0, 'rejected': 0,
    }))


def verify(directory, mode, credentials):
    if mode not in MODES or os.environ.get('script_type') != 'user-pass-verify':
        raise ValueError('Invalid fixture invocation.')
    with credentials.open('rb') as source:
        data = source.read(8193)
    if len(data) > 8192 or b'\0' in data:
        raise ValueError('Invalid fixture input.')
    lines = data.decode('utf-8').split('\n')
    if len(lines) != 3 or lines[-1] != '':
        raise ValueError('Invalid fixture input.')
    username, password, _ = lines
    with (directory / 'state.json').open('r+') as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        state = json.loads(file.read(4097))
        state['calls'] += 1
        accepted = challenge = False
        if state['phase'] == 'new':
            state['initial'] += 1
            packed = 'SCRV1:' + base64.b64encode(PASSWORD.encode()).decode() + ':' + base64.b64encode(RESPONSE.encode()).decode()
            valid = username == USERNAME and password == (packed if mode == 'static' else PASSWORD)
            accepted = valid and mode == 'static'
            challenge = valid and mode != 'static'
        elif state['phase'] == 'pending':
            state['replies'] += 1
            response = '' if mode == 'ack' else RESPONSE
            valid = username == USERNAME and password == f'CRV1::{state["cookie"]}::{response}'
            challenge = valid and mode == 'rounds' and state['round'] == 1
            accepted = valid and not challenge
        # Every attempted exchange consumes its prior state, including rejection.
        state['phase'], state['cookie'] = 'done', ''
        if challenge:
            state['phase'] = 'pending'
            state['round'] += 1
            state['cookie'] = secrets.token_hex(16)
            flags = '' if mode == 'ack' else ('R,E' if mode == 'rounds' else 'R')
            prompt = ACK_PROMPT if mode == 'ack' else PROMPT
            reason = f'CRV1:{flags}:{state["cookie"]}:{base64.b64encode(USERNAME.encode()).decode()}:{prompt}'
            # OpenVPN owns this path in the lab's private tmp-dir. A synchronous
            # rejection reads the reason file before deleting its control files.
            Path(os.environ['auth_failed_reason_file']).write_text(reason)
        elif accepted:
            state['accepted'] += 1
        else:
            state['rejected'] += 1
        file.seek(0)
        json.dump(state, file)
        file.truncate()
    return 0 if accepted else 1


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if len(sys.argv) != 4:
            raise ValueError('Invalid fixture invocation.')
        result = verify(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]))
    except (OSError, ValueError, KeyError, TypeError):
        print('Authentication fixture failed; no request data logged.', file=sys.stderr)
        result = 1
    sys.exit(result)
