"""Per-profile OpenVPN options and the HTTP proxy, for openvpn-session-smoke.py.

`lab` is that runner's module: its namespaces, helpers and checks."""
import json
import signal
import time
import uuid
from datetime import datetime, timedelta, timezone

import openvpn_proxy_fixture as proxy_fixture
from openvpn_sign_in_cases import Management

UDP, TCP = 0, 1  # Indices into lab.PROTOCOLS, IPv4.
SECOND_PORT = 1195
# What the profile says about key renewal while the server renews every 10 seconds.
RENEWALS = {'rekey': 'reneg-sec 300', 'rekey-silent-profile': None}
# The server's MTU and the device's: Core's buffers end at 1600, the push allowlist at 9000.
MTUS = {'mtu': (1400, 1400), 'mtu-lowered': (9000, 1600), 'mtu-refused': (9001, None)}
# Whether the server is revoked, and the list's X.509 version.
REVOCATION_LISTS = {'crl': (False, 1), 'crl-v2': (False, 2), 'crl-revoked': (True, 1), 'crl-revoked-v2': (True, 2)}
# A server's reason for ending a session, in the words this app once used for its own refusals.
HALT = 'MasterVPN rejected server push: unsupported PUSH_UPDATE'
OPTIONS = (*RENEWALS, 'tls-crypt-v2', *MTUS, 'stub-compression', *REVOCATION_LISTS)


def block(name, path):
    return f'<{name}>\n{path.read_text()}</{name}>\n'


def revocation_list(lab, directory, revoked, version=1):
    """A current list of the lab CA, with or without its server certificate. A CRL number makes
    openssl write version 2."""
    stamp = lambda days: (datetime.now(timezone.utc) + timedelta(days=days)).strftime('%y%m%d%H%M%SZ')
    index = directory / 'crl-index.txt'
    index.write_text(f'R\t{stamp(2)}\t{stamp(0)}\t0A\tunknown\t/CN=mastervpn-lab-server\n' if revoked else '')
    config = directory / 'crl.cnf'
    options = f'[ca]\ndefault_ca=lab\n[lab]\ndatabase={index}\ndefault_md=sha256\ndefault_crl_days=2\n'
    if version == 2:
        number = directory / 'crlnumber'
        number.write_text('01\n')
        options += f'crlnumber={number}\n'
    config.write_text(options)
    path = directory / ('revoked.crl' if revoked else 'empty.crl')
    lab.run('openssl', 'ca', '-gencrl', '-config', str(config), '-cert', str(directory / 'ca.crt'),
            '-keyfile', str(directory / 'ca.key'), '-out', str(path))
    return path


def tls_crypt_v2(lab, directory):
    server, client = directory / 'v2-server.key', directory / 'v2-client.key'
    if not client.exists():
        lab.run('openvpn', '--genkey', 'tls-crypt-v2-server', str(server))
        lab.run('openvpn', '--tls-crypt-v2', str(server), '--genkey', 'tls-crypt-v2-client', str(client))
    return server, client


def option_request(lab, directory, name):
    """One option's profile and what its server needs beside the usual options."""
    request = lab.profile(directory, lab.PROTOCOLS[UDP], False)
    server = ''
    first = lambda directive: request.update(profile=f'{directive}\n{request["profile"]}')
    if name in RENEWALS:
        # The profile's own minimum is 300 seconds; the server renews sooner.
        if RENEWALS[name]:
            first(RENEWALS[name])
        server = 'reneg-sec 10\n'
    elif name == 'tls-crypt-v2':
        key, client = tls_crypt_v2(lab, directory)
        request['profile'] += block('tls-crypt-v2', client)
        server = f'tls-crypt-v2 "{key}"\n'
    elif name in MTUS:
        # A 2.6 server always pushes its own MTU.
        first('tun-mtu 1300')
        server = f'tun-mtu {MTUS[name][0]}\n'
    elif name == 'stub-compression':
        first('compress stub-v2')
        server = 'compress stub-v2\npush "compress stub-v2"\nallow-compression no\n'
    elif name in REVOCATION_LISTS:
        request['profile'] += block('crl-verify', revocation_list(lab, directory, *REVOCATION_LISTS[name]))
    elif name == 'remote-random':
        first(f'remote-random\nremote {lab.UNDERLAY[0]} {SECOND_PORT}')
        request['randomRemote'] = True
    else:
        raise RuntimeError('Unknown option case.')
    return request, server


def proxy_request(lab, directory, mode, wrong_password=False):
    request = lab.profile(directory, lab.PROTOCOLS[TCP], False)
    sign_in = {'none': '', 'digest': ' auto-nct', 'basic': ' auto'}[mode]
    source = request['profile'].replace(f'remote {lab.UNDERLAY[0]} 1194', f'remote {proxy_fixture.SERVER_NAME} 1194')
    request['profile'] = f'http-proxy {proxy_fixture.ADDRESS} {proxy_fixture.PORT}{sign_in}\n{source}'
    if mode != 'none':
        request.update(proxyUsername=proxy_fixture.USERNAME, allowProxyBasic=mode == 'basic',
                       proxyPassword='wrong-password' if wrong_password else proxy_fixture.PASSWORD)
    return request


class Session:
    """A server, optionally the proxy, and one lab session; cleaned up on exit."""

    def __init__(self, lab, binary, service, directory, label, protocol, request, server_options='', proxy=None, authentication=None):
        self.lab, self.service, self.label = lab, service, label
        self.binary, self.directory, self.protocol = binary, directory, protocol
        self.request, self.server_options, self.proxy_mode = request, server_options, proxy
        self.authentication = authentication
        self.server = self.proxy = self.client = None
        self.log = directory / f'{label}-client.log'
        self.proxy_state = directory / f'{label}-proxy.json'

    def __enter__(self):
        try:
            self.open()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(self, *_):
        self.close()

    def open(self):
        lab, directory = self.lab, self.directory
        self.initial = lab.base_state()
        config = directory / 'server.conf'
        config.write_text(lab.server_config(directory, self.protocol, False, authentication=self.authentication) + self.server_options)
        self.server_log = directory / f'{self.label}-server.log'
        self.server = lab.start(lab.SERVER + ['openvpn', '--config', str(config)], self.server_log)
        lab.wait_for(self.server, lambda: any(link['ifname'] == 'tun0' for link in lab.capture(*lab.SERVER, 'ip', '-j', 'link', 'show')))
        for address in lab.DNS:
            lab.wait_for(self.server, lambda: lab.run(*lab.CLIENT, 'ping', '-c', '1', '-W', '1', address, check=False, timeout=3).returncode == 0, seconds=10)
        if self.proxy_mode:
            fixture = lab.SCRIPTS / 'openvpn_proxy_fixture.py'
            self.proxy = lab.start(lab.SERVER + ['python3', str(fixture), self.proxy_mode, lab.UNDERLAY[0], str(self.proxy_state)],
                                   directory / f'{self.label}-proxy.log')
            lab.wait_for(self.proxy, self.proxy_state.exists, seconds=10)
            time.sleep(0.3)  # The state file appears just before the socket listens.
        for name in ('plaintext', 'dns', 'beyond_proxy'):
            lab.run(*lab.CLIENT, 'nft', 'reset', 'counter', 'inet', 'mastervpn_observer', name)
        self.client = lab.start(lab.CLIENT + [self.binary, '--session', '--owner', '1000', '--profile-id', str(uuid.uuid4()), '--revision', '1'],
                                self.log, self.request)

    def close(self):
        lab = self.lab
        try:
            lab.stop(self.client)
        finally:
            try:
                if lab.JOURNAL.exists():
                    lab.run(*lab.CLIENT, self.service, 'openvpn-transport-lab', '--recover', '--owner', '1000', check=False)
            finally:
                try:
                    lab.stop(self.proxy)
                finally:
                    lab.stop(self.server)

    def connected(self):
        """Waits for the tunnel and proves its traffic; returns the journal record."""
        lab = self.lab
        lab.wait_for(self.client, lambda: 'connected' in lab.events(self.log, True), seconds=45)
        self.table, self.index = lab.verify_live_tunnel(self.client, self.initial, False, work=self.directory)
        return json.loads(lab.JOURNAL.read_text())

    def finish(self):
        lab = self.lab
        lab.stop(self.client, signal.SIGINT)
        lab.require(lab.events(self.log, True)[-1] == 'stopped' and not lab.JOURNAL.exists(), 'Graceful shutdown retained owned state.')
        lab.recovered(self.service, self.initial, self.table, self.index)
        print(f'PASS: {self.label}', flush=True)

    def refused(self, failure):
        """The session failed for `failure` without a retry, with its guard kept."""
        lab = self.lab
        self.client.wait(timeout=50)
        snapshots = [json.loads(line)['snapshot'] for line in self.log.read_text().splitlines() if '"snapshot"' in line]
        last = snapshots[-1]
        lab.require((last['phase'], last['failure'], last['retryCount'], last['protection']) == ('failed', failure, 0, 'blocking'),
                    f'Expected {failure}: {last["phase"]}, {last["failure"]}, {last["retryCount"]}, {last["protection"]}')
        lab.require(lab.JOURNAL.exists(), 'Failure discarded its recovery record.')
        for address in lab.PROTECTED:
            lab.ping(address, blocked=True)
        lab.no_plaintext()
        lab.recovered(self.service, self.initial)
        print(f'PASS: {self.label}', flush=True)


def option_case(lab, binary, service, directory, name):
    request, server = option_request(lab, directory, name)
    with Session(lab, binary, service, directory, f'option-{name}', lab.PROTOCOLS[UDP], request, server) as session:
        if name in ('crl-revoked', 'crl-revoked-v2'):
            session.refused('certificateRejected')
            return
        if name == 'mtu-refused':
            session.refused('policyVerificationFailed')
            return
        record = session.connected()
        if name in MTUS:
            device = next(link for link in lab.capture(*lab.CLIENT, 'ip', '-j', 'link', 'show') if link['ifindex'] == record['interfaceIndex'])
            lab.require(device['mtu'] == MTUS[name][1], f'The device has MTU {device["mtu"]}.')
        if name in RENEWALS:
            renewals = lambda: session.server_log.read_text(errors='replace').count('soft reset')
            # The server drops the first key at the second renewal.
            for count in range(1, 6):
                lab.wait_for(session.client, lambda: renewals() >= count, seconds=20)
                time.sleep(2)
                lab.require(session.client.poll() is None, 'The session ended before the keys were renewed five times.')
                for address in lab.PROTECTED:
                    lab.ping(address)
            seen = lab.events(session.log, True)
            lab.require(set(seen[seen.index('connected'):]) == {'connected'}, 'A key renewal interrupted the session.')
        session.finish()


def one_time_code_case(lab, binary, service, directory):
    """`reneg-sec 0` with a one-time code: nothing renews the keys, so the used code is never asked
    for again. The importer reads 0 as 12 hours, and that renewal is out of reach here."""
    # Short: the path of the server's hook must fit one OpenVPN configuration line.
    own = directory / 'code'
    own.mkdir(mode=0o700)
    for name in ('ca.crt', 'client.crt', 'client.key', 'server.crt', 'server.key'):
        (own / name).write_bytes((directory / name).read_bytes())
    lab.auth_fixture.initialize(own / 'authentication')
    request = lab.profile(own, lab.PROTOCOLS[UDP], False, authentication='static')
    request['profile'] = f'reneg-sec 0\n{request["profile"]}'
    with Session(lab, binary, service, own, 'one-time-code-reneg-0', lab.PROTOCOLS[UDP], request, 'reneg-sec 0\n',
                 authentication='static') as session:
        session.connected()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            for address in lab.PROTECTED:
                lab.ping(address)
            time.sleep(5)
        seen = lab.events(session.log, True)
        lab.require(set(seen[seen.index('connected'):]) == {'connected'}, f'The session was interrupted: {seen}')
        lab.require('soft reset' not in session.server_log.read_text(errors='replace'), 'The keys were renewed.')
        state = json.loads((own / 'authentication/state.json').read_text())
        lab.require((state['calls'], state['accepted']) == (1, 1), f'The code was asked for again: {state}')
        session.finish()


def server_halt_case(lab, binary, service, directory):
    """The server ends the session: no retry whatever its reason says, and none of it is logged."""
    path = directory / 'management.sock'
    request = lab.profile(directory, lab.PROTOCOLS[UDP], False)
    with Session(lab, binary, service, directory, 'server-halt', lab.PROTOCOLS[UDP], request, f'management {path} unix\n') as session:
        session.connected()
        with Management(path) as management:
            management.command(f'client-kill 0 "HALT,{HALT}"')  # A server's first client is 0.
        session.refused('policyVerificationFailed')
    logs = ''.join(path.read_text(errors='replace') for path in (session.log, session.log.with_suffix('.error')))
    lab.require('CLIENT_HALT' in logs, 'The halt was not logged.')
    lab.require(not any(words in logs for words in ('rejected server push', 'server push refused', 'PUSH_UPDATE')),
                "The server's words reached the client log.")


def random_remote_case(lab, binary, service, directory):
    """Each session pins one of the two servers; both come up over several sessions."""
    lab.run(*lab.SERVER, 'nft', '-f', '-', input=f'''table inet second_port {{
 chain pre {{ type nat hook prerouting priority -100; udp dport {SECOND_PORT} redirect to :1194; }}
}}
''')
    offered = {f'{lab.UNDERLAY[0]}:{port}' for port in (1194, SECOND_PORT)}
    used = set()
    try:
        for attempt in range(12):
            request, _ = option_request(lab, directory, 'remote-random')
            with Session(lab, binary, service, directory, f'option-remote-random-{attempt}', lab.PROTOCOLS[UDP], request) as session:
                endpoints = session.connected()['guard']['endpoints']
                lab.require(len(endpoints) == 1 and set(endpoints) <= offered, f'The guard permits {endpoints}.')
                used |= set(endpoints)
                session.finish()
            if used == offered:
                return
        raise RuntimeError('Twelve sessions used the same server.')
    finally:
        lab.run(*lab.SERVER, 'nft', 'delete', 'table', 'inet', 'second_port', check=False)


def looked_up(queries, name):
    """The queries, as dns-fixture.py lists them, for `name` or a name below it. The resolver's own,
    such as its probes for the root, are none of these."""
    return [query for query in queries if f'.{query.split()[1]}'.endswith(f'.{name}')]


def proxy_case(lab, binary, service, directory, mode, wrong_password=False):
    label = f'proxy-{mode}{"-wrong-password" if wrong_password else ""}'
    names = directory / 'dns.names'
    asked_before = len(names.read_text().splitlines())
    request = proxy_request(lab, directory, mode, wrong_password)
    with Session(lab, binary, service, directory, label, lab.PROTOCOLS[TCP], request, proxy=mode) as session:
        if wrong_password:
            session.refused('proxyAuthenticationRejected')
        else:
            record = session.connected()
            lab.require(record['guard']['endpoints'] == [f'{proxy_fixture.ADDRESS}:{proxy_fixture.PORT}']
                        and record['guard']['transport'] == 'tcp', 'The guard permits more than the proxy.')
            # Every TCP and UDP packet on the uplink went to the proxy.
            lab.require(lab.counter('beyond_proxy') == 0, 'Something but the proxy was contacted outside the tunnel.')
            session.finish()
        state = json.loads(session.proxy_state.read_text())
    lab.require(set(state['targets']) == {f'{proxy_fixture.SERVER_NAME}:1194'}, 'The proxy was not asked for the server by name.')
    # A password goes out only in answer to the proxy's own request for one.
    expected = ['none'] if mode == 'none' else ['none', mode]
    lab.require(state['schemes'] == expected and state['connects'] == (0 if wrong_password else 1), f'Proxy requests: {state}')
    lab.require(not looked_up(names.read_text().splitlines()[asked_before:], proxy_fixture.SERVER_NAME),
                'The server behind the proxy was looked up locally.')
    logs = ''.join(path.read_text(errors='replace') for path in (session.log, session.log.with_suffix('.error')))
    lab.require(proxy_fixture.PASSWORD not in logs and proxy_fixture.USERNAME not in logs, 'Proxy credentials reached the client log.')


def run_all(lab, binary, service, directory):
    for name in OPTIONS:
        option_case(lab, binary, service, directory, name)
    one_time_code_case(lab, binary, service, directory)
    server_halt_case(lab, binary, service, directory)
    random_remote_case(lab, binary, service, directory)
    for mode in proxy_fixture.MODES:
        proxy_case(lab, binary, service, directory, mode)
    proxy_case(lab, binary, service, directory, 'digest', wrong_password=True)
