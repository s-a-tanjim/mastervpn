#!/usr/bin/env python3
"""Live OpenVPN qualification; launched only by the isolated shell harness."""
import ctypes
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import uuid
import stat
from ipc_client import request as ipc_request, SOCKET
from dns_counters import read_counts as dns_counts
import lab_evidence
import openvpn_advanced_cases as advanced
import openvpn_auth_fixture as auth_fixture
import openvpn_sign_in_cases as sign_in

CLIENT = ['ip', 'netns', 'exec', 'mvovpn-client']
SERVER = ['ip', 'netns', 'exec', 'mvovpn-server']
JOURNAL = Path('/run/mastervpn-openvpn-transport-lab/device.json')
PROTECTED = ('203.0.113.9', '2001:db8:200::9')
UNDERLAY = ('192.0.2.2', '2001:db8:0::2')
DNS = ('10.200.0.1', 'fdc0:200::1')
SPLIT = ['10.200.0.0/24', 'fdc0:200::/64', '203.0.113.9/32', '2001:db8:200::9/128']
UNSELECTED = '198.18.0.0'
PROTOCOLS = [('udp4', 'udp4', UNDERLAY[0]), ('tcp4-client', 'tcp4-server', UNDERLAY[0]),
             ('udp6', 'udp6', UNDERLAY[1]), ('tcp6-client', 'tcp6-server', UNDERLAY[1])]
SCRIPTS = Path(__file__).resolve().parent
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
LIBC.prctl.restype = ctypes.c_int


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, input=None, check=True, timeout=15):
    result = subprocess.run(args, input=input, capture_output=True, text=True, timeout=timeout)
    require(not check or result.returncode == 0, f'{args[0]} failed (exit {result.returncode}); inspect private lab logs.')
    return result


def certificates(directory):
    """Ephemeral mutual-TLS credentials; no trust-store or installed-file changes."""
    for stem in ('ca', 'other-ca'):
        run('openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-sha256', '-days', '2', '-subj', f'/CN=MasterVPN ephemeral {stem}',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
            '-keyout', str(directory / f'{stem}.key'), '-out', str(directory / f'{stem}.crt'))
    for serial, (stem, purpose) in enumerate((('server', 'serverAuth'), ('client', 'clientAuth')), 10):
        run('openssl', 'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
            '-nodes', '-sha256', '-subj', f'/CN=mastervpn-lab-{stem}',
            '-keyout', str(directory / f'{stem}.key'), '-out', str(directory / f'{stem}.csr'))
        extension = directory / f'{stem}.ext'
        extension.write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={purpose}\n')
        run('openssl', 'x509', '-req', '-in', str(directory / f'{stem}.csr'), '-CA', str(directory / 'ca.crt'),
            '-CAkey', str(directory / 'ca.key'), '-set_serial', str(serial), '-days', '2', '-sha256',
            '-extfile', str(extension), '-out', str(directory / f'{stem}.crt'))


def profile(directory, protocol, full, negative=None, authentication=None, hostname=False):
    client_proto, _, endpoint = protocol
    if hostname:
        endpoint = 'endpoint.mastervpn.test'
    ca = 'other-ca' if negative == 'issuer' else 'ca'
    source = f'client\ndev tun\nproto {client_proto}\nremote {endpoint} 1194\nnobind\nremote-cert-tls server\ntls-version-min 1.2\ndata-ciphers AES-256-GCM\nauth SHA256\n'
    if authentication:
        source += 'auth-user-pass\n'
        if authentication == 'static':
            source += f'static-challenge "{auth_fixture.PROMPT}" 0\n'
    for role, name in [('ca', f'{ca}.crt'), ('cert', 'client.crt'), ('key', 'client.key')]:
        source += f'<{role}>\n{(directory / name).read_text()}</{role}>\n'
    request = {'profile': source, 'destinations': ['0.0.0.0/0', '::/0'] if full else SPLIT.copy()}
    if authentication:
        request.update(username=auth_fixture.USERNAME, password=auth_fixture.PASSWORD)
        if authentication == 'static':
            request['response'] = auth_fixture.RESPONSE
    return request


def server_config(directory, protocol, full, negative=None, authentication=None, unoffered=False):
    def quoted(path):
        return '"' + str(path).replace('\\', '\\\\').replace('"', '\\"') + '"'
    _, server_proto, endpoint = protocol
    ccd = directory / 'ccd'
    ccd.mkdir(exist_ok=True)
    # The compatibility helper may push the obsolete tun-ipv6 flag. Our client
    # intentionally rejects it; remove that flag for this supported-subset case.
    (ccd / 'mastervpn-lab-client').write_text('push-remove tun-ipv6\n')
    options = ['dev tun0', f'proto {server_proto}', f'local {endpoint}', 'port 1194',
               'topology subnet', 'server 10.200.0.0 255.255.255.0', 'server-ipv6 fdc0:200::/64',
               'dh none', 'disable-dco', 'data-ciphers AES-256-GCM', 'auth SHA256',
               'tls-version-min 1.2', 'remote-cert-tls client', 'keepalive 5 30', 'verb 3',
               'push "dhcp-option DNS 10.200.0.1"', 'push "dhcp-option DNS6 fdc0:200::1"',
               f'client-config-dir {quoted(ccd)}']
    for role, name in [('ca', 'ca.crt'), ('cert', 'server.crt'), ('key', 'server.key')]:
        options.append(f'{role} {quoted(directory / name)}')
    if full:
        options.append('push "redirect-gateway def1 ipv6"')
    else:
        # The server also offers an unselected route; only the selection is used.
        options += ['push "route 10.200.0.0 255.255.255.0"', 'push "route-ipv6 fdc0:200::/64"',
                    'push "route-ipv6 2001:db8:200::9/128"', f'push "route {UNSELECTED} 255.255.0.0"']
        # A selected destination the server pushes no route for still uses the tunnel.
        if not unoffered:
            options.append('push "route 203.0.113.9 255.255.255.255"')
    if negative == 'directive':
        options.append('push "route-delay 1"')
    if authentication:
        require(authentication in auth_fixture.MODES, 'Invalid authentication fixture.')
        command = ' '.join(quoted(part) for part in (
            '/usr/bin/python3', SCRIPTS / 'openvpn_auth_fixture.py', directory / 'authentication', authentication))
        options += ['script-security 2', f'tmp-dir {quoted(directory / "authentication")}',
                    f'auth-user-pass-verify {quoted(command)} via-file']
    return '\n'.join(options) + '\n'


def events(path, lifecycle=False):
    source = path.read_bytes()
    require(len(source) <= (1048576 if lifecycle else 65536), 'Lab event output exceeded its bound.')
    result = []
    for line in source.splitlines(keepends=True):
        if not line.endswith(b'\n'):
            break
        value = json.loads(line)
        if lifecycle:
            if value == {'event': 'stopped'}:
                result.append('stopped')
                continue
            require(set(value) == {'event', 'snapshot'} and value['event'] == 'connection', 'Unexpected session event.')
            snapshot = value['snapshot']
            require(isinstance(snapshot, dict) and snapshot.get('phase') in
                    ('disconnected', 'preparing', 'authenticating', 'awaitingAuthentication', 'connected', 'reconnecting', 'disconnecting', 'failed'), 'Invalid session phase.')
            require(snapshot.get('protection') in ('off', 'enforcing', 'blocking', 'degraded'), 'Invalid session protection.')
            if snapshot['phase'] == 'connected':
                # ConnectionManager keeps cleanupRequired true from Prepare until the adapter
                # confirms reconciliation: a connected session owns its device and guard.
                require(snapshot['protection'] == 'enforcing' and snapshot.get('cleanupRequired') is True,
                        'Connected was published without verified protection.')
            if snapshot['phase'] == 'awaitingAuthentication':
                require(snapshot['protection'] == 'blocking' and snapshot.get('cleanupRequired') is False,
                        'Authentication was published without verified protection.')
            result.append(snapshot['phase'])
            continue
        require(set(value) == {'event'} and value['event'] in
                ('transport-approval-queued', 'tun-approval-queued', 'tunnel-established', 'protection-released'), 'Unexpected lab event.')
        result.append(value['event'])
    return result


def parent_death(parent):
    # No threads run in this runner. Arm before exec, then close the fork race.
    if LIBC.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(125)


def start(args, log, request=None):
    parent = os.getpid()
    with log.open('wb') as output, log.with_suffix('.error').open('wb') as error:
        process = subprocess.Popen(args, stdin=subprocess.PIPE if request is not None else subprocess.DEVNULL,
                                   stdout=output, stderr=error, preexec_fn=lambda: parent_death(parent))
    process.lab_logs = (log, log.with_suffix('.error'))
    if request is not None:
        try:
            process.stdin.write(json.dumps(request).encode())
            process.stdin.close()
        except BaseException:
            stop(process)
            raise
    return process


def stop(process, sig=signal.SIGTERM):
    if process is None or process.poll() is not None:
        return
    process.send_signal(sig)
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
        raise RuntimeError('A lab process failed to stop within its deadline.')


def latency_measured(path):
    """A connected snapshot reported a probe through the tunnel to its DNS server."""
    for line in path.read_bytes().splitlines():
        try:
            statistics = json.loads(line).get('snapshot', {}).get('statistics') or {}
        except ValueError:
            continue
        value = statistics.get('latency', {}).get('roundTripMicros')
        if type(value) is int and 0 < value < 2_000_000:
            return True
    return False


def exit_output(process):
    text = ''
    for path in getattr(process, 'lab_logs', ()):
        try:
            tail = path.read_text(errors='replace')[-3000:]
        except OSError:
            continue
        if tail.strip():
            text += f'\n--- {path.name} (exit {process.returncode}) ---\n{tail}'
    return text


def wait_for(process, predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        if process.poll() is not None:
            raise RuntimeError('Lab process exited before the expected observation.' + exit_output(process))
        time.sleep(0.05)
    raise RuntimeError('Timed out waiting for a lab observation.')


def capture(*args):
    return json.loads(run(*args).stdout)


def base_state():
    return [capture(*CLIENT, 'ip', '-j', family, what, 'show', *suffix)
            for family in ('-4', '-6') for what, suffix in [('route', ['table', 'main']), ('rule', [])]]


def ping(address, blocked=False, interface=None):
    args = CLIENT + ['ping', '-c', '1', '-W', '1']
    if interface:
        args += ['-I', interface]
    result = run(*args, address, check=False, timeout=4)
    require(result.returncode == (1 if blocked else 0), 'Unexpected protected-traffic reachability.')


def query(server, *, blocked=False, tcp=False, port=53, record='A', check=True):
    args = CLIENT + ['python3', str(SCRIPTS / 'dns-fixture.py'), 'query', server,
                     '--port', str(port), '--record', record]
    if blocked:
        args.append('--blocked')
    if tcp:
        args.append('--tcp')
    run(*args, timeout=5, check=check)


def observe_plaintext():
    # Later than the guard: escaped packets would increment these counters.
    run(*CLIENT, 'nft', '-f', '-', input='''table inet mastervpn_observer {
 counter plaintext {}
 counter dns {}
 counter underlay {}
 counter beyond_proxy {}
 chain egress {
  type filter hook postrouting priority 400; policy accept;
  oifname "lan0" ip daddr { 10.200.0.0/24, 203.0.113.9 } counter name plaintext
  oifname "lan0" ip6 daddr { fdc0:200::/64, 2001:db8:200::9 } counter name plaintext
  oifname "lan0" meta l4proto { tcp, udp } th dport { 53, 853, 5353, 5355 } counter name dns
  oifname "lan0" ip daddr != 198.51.100.8 meta l4proto { tcp, udp } counter name beyond_proxy
  oifname "lan0" meta nfproto ipv6 meta l4proto { tcp, udp } counter name beyond_proxy
  oifname "lan0" ip daddr 192.0.2.2 icmp type echo-request counter name underlay
  oifname "lan0" ip6 daddr 2001:db8::2 icmpv6 type echo-request counter name underlay
 }
}''')


def counter(name):
    document = capture(*CLIENT, 'nft', '-j', 'list', 'counter', 'inet', 'mastervpn_observer', name)
    records = [v['counter'] for v in document['nftables'] if 'counter' in v]
    require(len(records) == 1, 'Missing observer counter.')
    return records[0]['packets']


def no_plaintext(dns_before=0):
    require(counter('plaintext') == 0 and counter('dns') == dns_before, 'Plaintext traffic escaped onto the underlay.')


def check_dns_blocked(counts_path, full=False):
    record = json.loads(JOURNAL.read_text()) if JOURNAL.exists() else {}
    # Under full routing an established TUN carries the underlay address, where the
    # server may answer; the lan0 observer is then the evidence of an escape.
    tunnelled = full and bool(record.get('interfaceIndex'))
    before, observed = dns_counts(counts_path)['probe'], counter('dns')
    for address in UNDERLAY:
        for tcp in (False, True):
            query(address, blocked=True, tcp=tcp, check=not tunnelled)
    require(counter('dns') == observed, 'Off-tunnel DNS escaped onto the underlay.')
    require(tunnelled or dns_counts(counts_path)['probe'] == before, 'A blocked bootstrap-path DNS probe reached the server.')


def recovered(service, initial, table=None, index=None):
    run(*CLIENT, service, 'openvpn-transport-lab', '--recover', '--owner', '1000')
    require(not JOURNAL.exists(), 'Recovery left its journal.')
    require(base_state() == initial, 'Cleanup changed main routes or left policy rules.')
    links = capture(*CLIENT, 'ip', '-j', 'link', 'show')
    require(not any(link['ifname'].startswith('mvpt') for link in links), 'Cleanup left a TUN.')
    tables = [v['table']['name'] for v in capture(*CLIENT, 'nft', '-j', 'list', 'ruleset')['nftables'] if 'table' in v]
    require(tables == ['mastervpn_observer'], 'Cleanup changed unrelated firewall state or left a guard.')
    if table is not None:
        for family in ('-4', '-6'):
            routes = capture(*CLIENT, 'ip', '-j', family, 'route', 'show', 'table', 'all')
            require(not any(str(route.get('table')) == str(table) for route in routes), 'Private routes remain.')
    if index is not None:
        run(*CLIENT, 'busctl', '--system', 'get-property', 'org.freedesktop.resolve1', '/org/freedesktop/resolve1', 'org.freedesktop.resolve1.Manager', 'ResolvConfMode')
        result = run(*CLIENT, 'busctl', '--system', 'call', 'org.freedesktop.resolve1', '/org/freedesktop/resolve1', 'org.freedesktop.resolve1.Manager', 'GetLink', 'i', str(index), check=False)
        require(result.returncode != 0, 'The resolver retained a removed TUN link.')
    for address in PROTECTED:
        ping(address)


@lab_evidence.attempt()
def keep_evidence(work):
    """Saves both ends' state, the newest logs below `work` and some packets: the lab is gone afterwards."""
    probes = [' '.join([*CLIENT, 'ping', '-n', '-c', '2', '-W', '1', DNS[0]]),
              ' '.join([*SERVER, 'ping', '-n', '-c', '2', '-W', '1', '192.0.2.1'])]
    logs = sorted(work.rglob('*.log'), key=lambda log: log.stat().st_mtime)[-6:]
    path = lab_evidence.save('openvpn-session', ['mvovpn-client', 'mvovpn-server'], probes, logs)
    print(f'The lab at that moment: {path}', file=sys.stderr, flush=True)


def verify_live_tunnel(client, initial, full, dns_before=0, work=None):
    """Proves the tunnel's traffic. `work`: the lab's directory, for the evidence a failure leaves."""
    try:
        return check_live_tunnel(client, initial, full, dns_before)
    except Exception:
        if work is not None:
            keep_evidence(work)
        raise


def check_live_tunnel(client, initial, full, dns_before):
    record = json.loads(JOURNAL.read_text())
    require(record['version'] == 8 and record['interfaceIndex'] > 0, 'Negotiated ownership was not journaled.')
    index = record['interfaceIndex']
    table = 0x6D000000 | (uuid.UUID(record['deviceId']).int & 0xFFFFFF)
    links = capture(*CLIENT, 'ip', '-j', 'link', 'show')
    interface = next(link['ifname'] for link in links if link['ifindex'] == index)
    # Connected and handed-off observations do not prove live traffic.
    # Require echo replies through the owned device as a separate gate.
    wait_for(client, lambda: run(*CLIENT, 'ping', '-I', interface, '-c', '1', '-W', '1', PROTECTED[0], check=False, timeout=3).returncode == 0)
    for address in (*PROTECTED, *DNS):
        ping(address, interface=interface)
        route = capture(*CLIENT, 'ip', '-j', '-6' if ':' in address else '-4', 'route', 'get', address)
        require(route[0]['dev'] == interface, 'A selected destination bypasses the TUN.')
    for family, route_before in zip(('-4', '-6'), (initial[0], initial[2])):
        require(capture(*CLIENT, 'ip', '-j', family, 'route', 'show', 'table', 'main') == route_before, 'Setup changed the main table.')
    if not full:
        installed = capture(*CLIENT, 'ip', '-j', '-4', 'route', 'show', 'table', 'all')
        require(all(route.get('dst') != f'{UNSELECTED}/16' for route in installed),
                'A server route outside the selection was installed.')
    underlay_before = counter('underlay')
    for host in UNDERLAY:
        if full:
            # Full routing carries the server's underlay address through the TUN, where
            # the server answers for it; only the marked transport may use lan0.
            ping(host, interface=interface)
            route = capture(*CLIENT, 'ip', '-j', '-6' if ':' in host else '-4', 'route', 'get', host)
            require(route[0]['dev'] == interface, 'Full routing sent underlay traffic around the TUN.')
        else:
            ping(host)
        for port in (53, 853, 5353, 5355):
            for tcp in (False, True):
                # Through the TUN the server may answer; no_plaintext() checks lan0 below.
                query(host, blocked=True, tcp=tcp, port=port, check=not full)
    require(not full or counter('underlay') == underlay_before, 'Full routing sent underlay traffic onto lan0.')
    query('127.0.0.53', record='A')
    query('127.0.0.53', record='AAAA')
    run(*CLIENT, 'python3', '-c', "import socket; a={v[4][0] for v in socket.getaddrinfo('probe.mastervpn.test',None)}; assert {'10.200.0.2','fdc0:200::2'} <= a")
    no_plaintext(dns_before)
    return table, index


def case(binary, service, directory, protocol, full, outcome='graceful', negative=None, lifecycle=False, unoffered=False):
    label = f'{protocol[0]}-{full}-{outcome}-{"unoffered" if unoffered else negative}-executor-{lifecycle}'
    config = directory / 'server.conf'
    config.write_text(server_config(directory, protocol, full, negative, unoffered=unoffered))
    server = client = None
    initial = base_state()
    table = index = None
    try:
        server = start(SERVER + ['openvpn', '--config', str(config)], directory / f'{label}-server.log')
        wait_for(server, lambda: any(link['ifname'] == 'tun0' for link in capture(*SERVER, 'ip', '-j', 'link', 'show')))
        for address in DNS:
            wait_for(server, lambda: run(*CLIENT, 'ping', '-c', '1', '-W', '1', address, check=False, timeout=3).returncode == 0, seconds=10)
        for address in (*PROTECTED, *UNDERLAY, *DNS):
            ping(address)
        for host in UNDERLAY:
            query(host)
        for name in ('plaintext', 'dns'):
            run(*CLIENT, 'nft', 'reset', 'counter', 'inet', 'mastervpn_observer', name)
        if outcome == 'cancel':
            run(*SERVER, 'nft', '-f', '-', input='table inet cancel_wait {\n chain input { type filter hook input priority 0; policy accept; udp dport 1194 drop; }\n}\n')
        log = directory / f'{label}-client.log'
        client = start(CLIENT + [binary, '--session' if lifecycle else '--hold-tunnel', '--owner', '1000', '--profile-id', str(uuid.uuid4()), '--revision', '1'],
                       log, profile(directory, protocol, full, negative))
        read_events = lambda: events(log, lifecycle)
        connected = 'connected' if lifecycle else 'tunnel-established'
        released = 'stopped' if lifecycle else 'protection-released'
        ready = {'authenticating', 'connected'} if lifecycle else {'transport-approval-queued'}
        wait_for(client, lambda: bool(ready.intersection(read_events())))
        if outcome == 'cancel':
            stop(client, signal.SIGINT)
            require(client.returncode == 0 and read_events()[-1] == released and not JOURNAL.exists()
                    and connected not in read_events() and 'tun-approval-queued' not in read_events(), 'Bootstrap cancellation did not finish cleanup.')
        elif negative:
            client.wait(timeout=40)
            require(client.returncode != 0 and 'tun-approval-queued' not in events(log), 'Rejected input received TUN approval.')
            require(JOURNAL.exists() and json.loads(JOURNAL.read_text())['version'] == 7, 'Failed negotiation lost its bootstrap guard.')
        else:
            wait_for(client, lambda: connected in read_events())
            table, index = verify_live_tunnel(client, initial, full, work=directory)
            stop(client, signal.SIGKILL if outcome == 'crash' else signal.SIGINT)
            require(client.returncode == (-signal.SIGKILL if outcome == 'crash' else 0), 'Unexpected shutdown status.')
            if outcome == 'graceful':
                require(read_events()[-1] == released and not JOURNAL.exists(), 'Graceful shutdown retained owned state.')
        if outcome == 'crash' or negative:
            require(JOURNAL.exists(), 'Failure discarded its recovery record.')
            for address in PROTECTED:
                ping(address, blocked=True)
            no_plaintext()
        recovered(service, initial, table, index)
        print(f'PASS: {label}', flush=True)
    finally:
        try:
            stop(client)
        finally:
            try:
                if JOURNAL.exists():
                    run(*CLIENT, service, 'openvpn-transport-lab', '--recover', '--owner', '1000', check=False)
            finally:
                try:
                    stop(server)
                finally:
                    if outcome == 'cancel':
                        run(*SERVER, 'nft', 'delete', 'table', 'inet', 'cancel_wait', check=False)


def ipc_status():
    result = ipc_request(1000, {'type': 'status'}).get('response', {})
    require('Ok' in result, 'Authorized controller status failed.')
    status = result['Ok']
    require(status['tunnelAvailable'] and status['supportedProtocols'] == ['OpenVPN'], 'Unexpected controller capabilities.')
    value = status['connection']
    if value['phase'] == 'connected':
        # A connected session owns its device and guard until reconciliation.
        require(value['protection'] == 'enforcing' and value['cleanupRequired'] is True, 'Connected without verified protection.')
    return value


def ipc_accept(command):
    result = ipc_request(1000, command).get('response', {})
    require('Ok' in result, 'Authorized OpenVPN command failed.')
    return result['Ok']['connection']


def verify_blocked_bootstrap(initial, dns_before=0):
    record = json.loads(JOURNAL.read_text())
    require(record['version'] == 7 and record['interfaceIndex'] is None,
            'Pending or rejected authentication retained tunnel ownership.')
    require(base_state() == initial, 'Pending or rejected connection changed host routing.')
    require(not any(link['ifname'].startswith('mvpt') for link in capture(*CLIENT, 'ip', '-j', 'link', 'show')),
            'Pending or rejected connection left a TUN device.')
    for address in PROTECTED:
        ping(address, blocked=True)
    for address in UNDERLAY:
        query(address, blocked=True)
    no_plaintext(dns_before)
    return 0x6D000000 | (uuid.UUID(record['deviceId']).int & 0xFFFFFF)


def authentication_exchange(client, directory, initial, session_id, mode, outcome, dns_before=0):
    previous = None
    for _ in range(2 if mode == 'rounds' else 1):
        wait_for(client, lambda: ipc_status()['phase'] == 'awaitingAuthentication', seconds=50)
        pending = ipc_status()
        require(pending['session']['id'] == session_id and pending['protection'] == 'blocking'
                and not pending['cleanupRequired'] and pending['retryCount'] == 0, 'Unsafe authentication wait.')
        verify_blocked_bootstrap(initial, dns_before)
        command = {'type': 'authentication', 'sessionId': session_id}
        for uid in (0, 1001):
            require(ipc_request(uid, command).get('closed'), 'Another UID could read a private prompt.')
        result = ipc_request(1000, command).get('response', {})
        require('Ok' in result, 'Private prompt retrieval failed.')
        prompt = result['Ok']
        require(prompt['sessionId'] == session_id and uuid.UUID(prompt['challengeId']).int != 0
                and prompt['prompt'] == (auth_fixture.ACK_PROMPT if mode == 'ack' else auth_fixture.PROMPT)
                and prompt['echo'] == (mode == 'rounds') and prompt['responseRequired'] == (mode != 'ack')
                and 0 < prompt['expiresInMillis'] <= 120000, 'Unexpected private prompt metadata.')
        again = ipc_request(1000, command).get('response', {}).get('Ok', {})
        require(again.get('challengeId') == prompt['challengeId']
                and 0 < again.get('expiresInMillis', 0) <= prompt['expiresInMillis'], 'Reading renewed the challenge.')
        status = json.dumps(ipc_status())
        state = json.loads((directory / 'authentication/state.json').read_text())
        for private in (prompt['prompt'], prompt['challengeId'], state['cookie'], auth_fixture.PASSWORD):
            require(private and private not in status, 'Status leaked authentication data.')
        answer = {'type': 'answerAuthentication', 'sessionId': session_id,
                  'challengeId': prompt['challengeId'], 'response': '' if mode == 'ack' else auth_fixture.RESPONSE}
        for uid in (0, 1001):
            require(ipc_request(uid, answer).get('closed'), 'Another UID could answer a private prompt.')
        stale = {**answer, 'challengeId': previous or str(uuid.uuid4())}
        require(ipc_request(1000, stale).get('response') == {'Err': 'staleChallenge'}, 'A stale challenge was accepted.')
        require(ipc_request(1000, {**command, 'sessionId': str(uuid.uuid4())}).get('response')
                == {'Err': 'staleSession'}, 'A foreign session could read the prompt.')
        if outcome == 'cancel':
            ipc_accept({'type': 'disconnect', 'sessionId': session_id})
            wait_for(client, lambda: ipc_status()['phase'] == 'disconnected')
            require(ipc_request(1000, answer).get('response') == {'Err': 'staleSession'}, 'A late response survived cancellation.')
            return None
        if outcome == 'reject':
            answer['response'] = 'incorrect-test-response'
        ipc_accept(answer)
        # Wait for this round to advance; the next prompt may arrive before an
        # intermediate Authenticating poll. Its sequence must still be newer.
        wait_for(client, lambda: ipc_status()['sequence'] != pending['sequence'])
        previous = prompt['challengeId']
    return answer


def remove_dead_socket(process, identity):
    require(process.poll() is not None, 'Refusing to remove a live controller socket.')
    value = SOCKET.lstat()
    require(stat.S_ISSOCK(value.st_mode) and value.st_uid == 0
            and (value.st_dev, value.st_ino) == identity, 'Controller socket ownership changed.')
    SOCKET.unlink()


def check_clean_bootstrap(initial):
    snapshot = ipc_status()
    require(snapshot['protection'] == 'off' and not snapshot['cleanupRequired']
            and snapshot['statistics'] is None and not JOURNAL.exists(), 'Bootstrap left networking resources.')
    require(base_state() == initial, 'Bootstrap changed host routing.')
    require(not any(link['ifname'].startswith('mvpt') for link in capture(*CLIENT, 'ip', '-j', 'link', 'show')),
            'Bootstrap left a TUN device.')
    tables = [v['table']['name'] for v in capture(*CLIENT, 'nft', '-j', 'list', 'ruleset')['nftables'] if 'table' in v]
    require(tables == ['mastervpn_observer'], 'Bootstrap changed firewall state.')


def reject_unapproved(command, initial, counts_path):
    before = dns_counts(counts_path)
    for approval in ({}, {'allowBootstrapDns': False}):
        time.sleep(0.55)
        unapproved = {**command, 'configuration': {**command['configuration'], **approval}}
        require(ipc_request(1000, unapproved).get('response') == {'Err': 'invalidProfile'},
                'Hostname bootstrap did not require fresh approval.')
    require(ipc_status()['session'] is None, 'Unapproved bootstrap created a session.')
    check_clean_bootstrap(initial)
    require(dns_counts(counts_path) == before, 'An endpoint name was queried without approval.')


def bootstrap_preflight(client, command, initial, counts_path):
    reject_unapproved(command, initial, counts_path)
    before = dns_counts(counts_path)
    configuration = command['configuration']
    require(configuration['source'].count('endpoint.mastervpn.test') == 1, 'Unexpected hostname fixture.')
    time.sleep(0.55)
    ipc_accept({**command, 'configuration': {**configuration, 'allowBootstrapDns': True,
               'source': configuration['source'].replace('endpoint.mastervpn.test', 'missing.mastervpn.test')}})
    wait_for(client, lambda: ipc_status()['phase'] == 'failed')
    failed = ipc_status()
    require(failed['failure'] == 'endpointResolutionFailed' and failed['retryCount'] == 0,
            'DNS failure lost its sanitized preflight cause.')
    check_clean_bootstrap(initial)
    require(dns_counts(counts_path)['other'] > before['other'], 'The resolver never queried the synthetic DNS peer.')
    ipc_accept({'type': 'disconnect', 'sessionId': failed['session']['id']})
    wait_for(client, lambda: ipc_status()['phase'] == 'disconnected')
    check_clean_bootstrap(initial)


def check_pinned_remote(record, protocol):
    address = ipaddress.ip_address(protocol[2])
    endpoint = f'[{address}]:1194' if address.version == 6 else f'{address}:1194'
    require(record['guard']['endpoints'] == [endpoint]
            and record['guard']['transport'] == ('tcp' if protocol[0].startswith('tcp') else 'udp'),
            'Bootstrap did not preserve the selected numeric endpoint, port and transport.')


def check_retry_policy(before, after):
    require(after['deviceId'] == before['deviceId'] and after['guard'] == before['guard'],
            'Retry changed the pinned endpoint or retained protection policy.')
    require(after['interfaceIndex'] > 0 and after['interfaceIndex'] != before['interfaceIndex'],
            'Retry did not create a fresh TUN device.')


def controller_case(binary, service, directory, full, crash, negative=None, authentication=None, outcome='graceful',
                    protocol=PROTOCOLS[0], hostname=False, prefix=False):
    label = f'ipc-{protocol[0]}-hostname-{hostname}-{full}-crash-{crash}-{negative or "valid"}-{authentication or "certificate"}-{outcome}{"-prefix" if prefix else ""}'
    lookup = 'prefixed' if prefix else 'endpoint'
    counts_path = directory / 'dns.counts'
    require(not SOCKET.exists() and not JOURNAL.exists(), 'Previous controller state remains.')
    if authentication:
        # OpenVPN refuses configuration lines over 256 characters, and this path
        # is embedded in one, so the directory gets a short name.
        directory = directory / hashlib.sha256(label.encode()).hexdigest()[:10]
        directory.mkdir(mode=0o700)
        for name in ('ca.crt', 'client.crt', 'client.key', 'server.crt', 'server.key'):
            (directory / name).write_bytes((directory.parent / name).read_bytes())
        auth_fixture.initialize(directory / 'authentication')
    config = directory / 'server.conf'
    config.write_text(server_config(directory, protocol, full, negative, authentication))
    initial = base_state()
    server = client = None
    table = index = identity = None
    dns_before = 0
    try:
        if hostname:
            run(*CLIENT, 'resolvectl', 'dns', 'lan0', '192.0.2.2')
            run(*CLIENT, 'resolvectl', 'default-route', 'lan0', 'yes')
        server = start(SERVER + ['openvpn', '--config', str(config)], directory / f'{label}-server.log')
        wait_for(server, lambda: any(link['ifname'] == 'tun0' for link in capture(*SERVER, 'ip', '-j', 'link', 'show')))
        for address in DNS:
            wait_for(server, lambda: run(*CLIENT, 'ping', '-c', '1', '-W', '1', address, check=False, timeout=3).returncode == 0, seconds=10)
        for address in (*PROTECTED, *UNDERLAY, *DNS):
            ping(address)
        for name in ('plaintext', 'dns'):
            run(*CLIENT, 'nft', 'reset', 'counter', 'inet', 'mastervpn_observer', name)
        client = start(CLIENT + [binary, '--serve', '--owner', '1000'], directory / f'{label}-controller.log')
        wait_for(client, lambda: 'Ok' in ipc_request(1000, {'type': 'status'}).get('response', {}))
        value = SOCKET.lstat()
        identity = (value.st_dev, value.st_ino)
        for uid in (0, 1001):
            require(ipc_request(uid, {'type': 'status'}).get('closed'), 'Unauthorized caller received controller data.')
        request = profile(directory, protocol, full, negative, authentication, hostname)
        if authentication == 'static' and outcome == 'reject':
            request['response'] = 'incorrect-test-response'
        request['source'] = request.pop('profile')
        request['remote'] = 0
        if prefix:
            request['source'] = 'remote-random-hostname\n' + request['source']
            plain_lookups = dns_counts(counts_path)['endpoint']
        profile_id = str(uuid.uuid4())
        command = {'type': 'connectOpenVpn', 'profileId': profile_id, 'profileRevision': 1, 'configuration': request}
        if hostname:
            bootstrap_preflight(client, command, initial, counts_path)
            resolved_before = dns_counts(counts_path)[lookup]
            time.sleep(0.55)
        approved = {**command, 'configuration': {**request, 'allowBootstrapDns': hostname}}
        accepted = ipc_accept(approved)
        session_id = accepted['session']['id']
        if hostname:
            expected_phase = 'awaitingAuthentication' if authentication and authentication != 'static' else 'connected'
            wait_for(client, lambda: ipc_status()['phase'] == expected_phase, seconds=50)
            resolved = dns_counts(counts_path)[lookup]
            require(resolved > resolved_before, 'Fresh approved session did not resolve its endpoint.')
            # Approved lookup precedes protection. Keep this baseline immutable
            # across authentication/retry; it is not an installation-timing probe.
            dns_before = counter('dns')
            check_pinned_remote(json.loads(JOURNAL.read_text()), protocol)
            check_dns_blocked(counts_path, full)
        answer = None
        if authentication and authentication != 'static':
            answer = authentication_exchange(client, directory, initial, session_id, authentication, outcome, dns_before)
        if negative or outcome == 'reject':
            wait_for(client, lambda: ipc_status()['phase'] == 'failed', seconds=50)
            failed = ipc_status()
            expected = 'authenticationRejected' if outcome == 'reject' else {'issuer': 'certificateRejected', 'directive': 'policyVerificationFailed'}[negative]
            require(failed['failure'] == expected and failed['retryCount'] == 0,
                    'Native failure was lost or allowed an automatic retry.')
            require(failed['protection'] == 'blocking' and not failed['cleanupRequired'],
                    'Native rejection did not retain verified protection.')
            table = verify_blocked_bootstrap(initial, dns_before)
        elif outcome != 'cancel':
            wait_for(client, lambda: ipc_status()['phase'] == 'connected', seconds=50)
            table, index = verify_live_tunnel(client, initial, full, dns_before, directory)
        if outcome == 'retry':
            before = json.loads(JOURNAL.read_text())
            # Silence the owned server port while stopped, avoiding ICMP refusal
            # consuming all retries before the retained-guard probes can finish.
            run(*SERVER, 'nft', '-f', '-', input='table inet retry_wait {\n chain input { type filter hook input priority 0; policy accept; udp dport 1194 drop; }\n}\n')
            stop(server)
            wait_for(client, lambda: ipc_status()['phase'] == 'authenticating' and ipc_status()['retryCount'] >= 1, seconds=60)
            verify_blocked_bootstrap(initial, dns_before)
            check_dns_blocked(counts_path, full)
            server = start(SERVER + ['openvpn', '--config', str(config)], directory / f'{label}-retry-server.log')
            wait_for(server, lambda: any(link['ifname'] == 'tun0' for link in capture(*SERVER, 'ip', '-j', 'link', 'show')))
            run(*SERVER, 'nft', 'delete', 'table', 'inet', 'retry_wait')
            wait_for(client, lambda: ipc_status()['phase'] == 'connected' and ipc_status()['retryCount'] >= 1, seconds=60)
            require(ipc_status()['session']['id'] == session_id, 'Retry changed the session owner.')
            table, index = verify_live_tunnel(client, initial, full, dns_before, directory)
            check_retry_policy(before, json.loads(JOURNAL.read_text()))
        if hostname:
            check_dns_blocked(counts_path, full)
            no_plaintext(dns_before)
            require(dns_counts(counts_path)[lookup] == resolved, 'A protected session repeated endpoint DNS lookup.')
        if answer:
            # An accepted reply can be retried after a lost acknowledgement;
            # the service must not forward even this different body to Core.
            ipc_accept({**answer, 'response': 'must-not-reach-server'})
        if authentication:
            state = json.loads((directory / 'authentication/state.json').read_text())
            replies = 0 if authentication == 'static' or outcome == 'cancel' else (2 if authentication == 'rounds' else 1)
            require(state['initial'] == 1 and state['calls'] == 1 + replies and state['replies'] == replies
                    and state['accepted'] == (outcome == 'graceful') and state['rejected'] == (outcome == 'reject'),
                    'Server observed missing, rejected or replayed authentication exchanges.')
        active = ipc_status()['session'] is not None
        stale = ipc_request(1000, {'type': 'disconnect', 'sessionId': str(uuid.uuid4())}).get('response')
        if active:
            require(stale == {'Err': 'staleSession'}, 'Stale disconnect was accepted.')
        else:
            # Disconnect is idempotent without a session: an unknown ID changes nothing.
            require('Ok' in stale and stale['Ok']['connection']['phase'] == 'disconnected'
                    and ipc_status()['session'] is None, 'Idle disconnect changed controller state.')
        if crash:
            stop(client, signal.SIGKILL)
            require(JOURNAL.exists(), 'Crash discarded recovery ownership.')
            for address in PROTECTED:
                ping(address, blocked=True)
            no_plaintext(dns_before)
            remove_dead_socket(client, identity)
            client = start(CLIENT + [binary, '--serve', '--owner', '1000'], directory / f'{label}-recovered.log')
            wait_for(client, lambda: 'Ok' in ipc_request(1000, {'type': 'status'}).get('response', {}))
            value = SOCKET.lstat()
            identity = (value.st_dev, value.st_ino)
            saved = ipc_status()
            require(saved['session']['id'] == session_id and saved['session']['profileId'] == profile_id
                    and saved['phase'] == 'failed' and saved['cleanupRequired'], 'Restart did not restore explicit recovery ownership.')
        # Recovery sends no profile, key, username, or password to the new process.
        require(ipc_request(1001, {'type': 'disconnect', 'sessionId': session_id}).get('closed'), 'Another UID could release protection.')
        if outcome != 'cancel':
            ipc_accept({'type': 'disconnect', 'sessionId': session_id})
        wait_for(client, lambda: ipc_status()['phase'] == 'disconnected')
        require(not JOURNAL.exists(), 'Authenticated disconnect retained owned state.')
        if hostname:
            check_clean_bootstrap(initial)
            # Repeat the approved connection only for certificate-only cases;
            # challenge fixtures deliberately consume their credentials once.
            if not authentication:
                time.sleep(0.55)
                fresh = ipc_accept(approved)['session']['id']
                require(fresh != session_id, 'Fresh approval reused the old session.')
                wait_for(client, lambda: ipc_status()['phase'] == 'connected', seconds=50)
                fresh_resolved = dns_counts(counts_path)[lookup]
                require(fresh_resolved > resolved, 'Fresh session reused an old DNS answer.')
                dns_before = counter('dns')
                check_pinned_remote(json.loads(JOURNAL.read_text()), protocol)
                table, index = verify_live_tunnel(client, initial, full, dns_before, directory)
                check_dns_blocked(counts_path, full)
                no_plaintext(dns_before)
                require(dns_counts(counts_path)[lookup] == fresh_resolved, 'A fresh protected session repeated endpoint DNS lookup.')
                ipc_accept({'type': 'disconnect', 'sessionId': fresh})
                wait_for(client, lambda: ipc_status()['phase'] == 'disconnected')
            reject_unapproved(command, initial, counts_path)
            require(not prefix or dns_counts(counts_path)['endpoint'] == plain_lookups, 'The server was looked up without its random label.')
        stop(client)
        require(client.returncode == 0 and not SOCKET.exists(), 'Controller shutdown did not release its socket.')
        recovered(service, initial, table, index)
        print(f'PASS: {label}', flush=True)
    finally:
        try:
            stop(client)
        finally:
            try:
                if client is not None and identity is not None and SOCKET.exists():
                    remove_dead_socket(client, identity)
                if JOURNAL.exists():
                    run(*CLIENT, service, 'openvpn-transport-lab', '--recover', '--owner', '1000', check=False)
            finally:
                try:
                    stop(server)
                finally:
                    if outcome == 'retry':
                        run(*SERVER, 'nft', 'delete', 'table', 'inet', 'retry_wait', check=False)
                    if hostname:
                        run(*CLIENT, 'resolvectl', 'revert', 'lan0')


def domain_case(binary, service, directory, crash):
    """Only the resolver's network and one name use the tunnel; all else direct."""
    label = f'udp4-domains-crash-{crash}'
    config = directory / 'server.conf'
    config.write_text(server_config(directory, PROTOCOLS[0], False))
    server = client = None
    initial = base_state()
    table = index = None
    ruled = 'ruled.mastervpn.test'
    deep = ('203.0.113.10', '2001:db8:200::10')
    resolver_networks = ['10.200.0.0/24', 'fdc0:200::/64']
    try:
        server = start(SERVER + ['openvpn', '--config', str(config)], directory / f'{label}-server.log')
        wait_for(server, lambda: any(link['ifname'] == 'tun0' for link in capture(*SERVER, 'ip', '-j', 'link', 'show')))
        for address in DNS:
            wait_for(server, lambda: run(*CLIENT, 'ping', '-c', '1', '-W', '1', address, check=False, timeout=3).returncode == 0, seconds=10)
        request = profile(directory, PROTOCOLS[0], False)
        request['destinations'] = resolver_networks
        request['domains'] = {'tunnel': [ruled], 'direct': [], 'fixed': resolver_networks}
        log = directory / f'{label}-client.log'
        client = start(CLIENT + [binary, '--session', '--owner', '1000', '--profile-id', str(uuid.uuid4()), '--revision', '1'],
                       log, request)
        wait_for(client, lambda: 'connected' in events(log, True), seconds=45)
        wait_for(client, lambda: latency_measured(log), seconds=20)
        record = json.loads(JOURNAL.read_text())
        require(record['guard']['domains']['rules']['tunnel'] == [ruled], 'Journal lacks the domain rules.')
        index = record['interfaceIndex']
        table = 0x6D000000 | (uuid.UUID(record['deviceId']).int & 0xFFFFFF)
        interface = next(link['ifname'] for link in capture(*CLIENT, 'ip', '-j', 'link', 'show') if link['ifindex'] == index)
        route = lambda address: capture(*CLIENT, 'ip', '-j', '-6' if ':' in address else '-4', 'route', 'get', address)[0]['dev']
        resolve = lambda name: run(*CLIENT, 'python3', '-c', f"import socket; print(sorted({{v[4][0] for v in socket.getaddrinfo('{name}', None)}}))").stdout
        # Connect-time priming learns the exact name; a subdomain only by lookup.
        wait_for(client, lambda: route(PROTECTED[0]) == interface, seconds=10)
        require(route(deep[0]) == 'lan0', 'An unlooked-up subdomain was tunneled.')
        found = resolve(f'deep.{ruled}')
        require(all(address in found for address in deep), f'The ruled subdomain did not resolve: {found}')
        found = resolve(ruled)
        require(all(address in found for address in PROTECTED), f'The ruled name did not resolve: {found}')
        for address in (*PROTECTED, *deep):
            require(route(address) == interface, f'{address} was not routed through the TUN.')
            ping(address)
            ping(address, blocked=True, interface='lan0')
        guard = 'mvpn_' + uuid.UUID(record['deviceId']).hex
        sets = {v['set']['name']: v['set'].get('elem', []) for v in capture(*CLIENT, 'nft', '-j', 'list', 'table', 'inet', guard)['nftables'] if 'set' in v}
        require(sorted(sets['domain_tunnel4']) == sorted([PROTECTED[0], deep[0]])
                and sorted(sets['domain_tunnel6']) == sorted([PROTECTED[1], deep[1]]),
                f'Guard sets: {sets}')
        query('127.0.0.53', record='A')
        stop(client, signal.SIGKILL if crash else signal.SIGINT)
        if crash:
            require(JOURNAL.exists(), 'Crash discarded its recovery record.')
            # The TUN is gone; learned addresses stay blocked by the guard sets.
            for address in (*PROTECTED, *deep):
                ping(address, blocked=True)
        else:
            require(events(log, True)[-1] == 'stopped' and not JOURNAL.exists(), 'Graceful shutdown retained owned state.')
        recovered(service, initial, table, index)
        for address in (*PROTECTED, *deep):
            require(route(address) == 'lan0', 'A learned route survived cleanup.')
        print(f'PASS: {label}', flush=True)
    finally:
        try:
            stop(client)
        finally:
            try:
                if JOURNAL.exists():
                    run(*CLIENT, service, 'openvpn-transport-lab', '--recover', '--owner', '1000', check=False)
            finally:
                stop(server)


def domain_direct_case(binary, service, directory):
    """Everything through the tunnel except one name, including hostile answers."""
    label = 'udp4-domains-direct'
    config = directory / 'server.conf'
    config.write_text(server_config(directory, PROTOCOLS[0], True))
    server = client = None
    initial = base_state()
    table = index = None
    ruled, hostile = 'ruled.mastervpn.test', 'hostile.mastervpn.test'
    deep = ('203.0.113.10', '2001:db8:200::10')
    try:
        server = start(SERVER + ['openvpn', '--config', str(config)], directory / f'{label}-server.log')
        wait_for(server, lambda: any(link['ifname'] == 'tun0' for link in capture(*SERVER, 'ip', '-j', 'link', 'show')))
        for address in DNS:
            wait_for(server, lambda: run(*CLIENT, 'ping', '-c', '1', '-W', '1', address, check=False, timeout=3).returncode == 0, seconds=10)
        request = profile(directory, PROTOCOLS[0], True)
        # The hand-wired resolver networks are what a hostile answer names.
        request['domains'] = {'tunnel': [], 'direct': [ruled, hostile],
                              'fixed': ['0.0.0.0/0', '::/0', '10.200.0.0/24', 'fdc0:200::/64']}
        log = directory / f'{label}-client.log'
        client = start(CLIENT + [binary, '--session', '--owner', '1000', '--profile-id', str(uuid.uuid4()), '--revision', '1'],
                       log, request)
        wait_for(client, lambda: 'connected' in events(log, True), seconds=45)
        record = json.loads(JOURNAL.read_text())
        index = record['interfaceIndex']
        table = 0x6D000000 | (uuid.UUID(record['deviceId']).int & 0xFFFFFF)
        interface = next(link['ifname'] for link in capture(*CLIENT, 'ip', '-j', 'link', 'show') if link['ifindex'] == index)
        route = lambda address: capture(*CLIENT, 'ip', '-j', '-6' if ':' in address else '-4', 'route', 'get', address)[0]['dev']
        resolve = lambda name: run(*CLIENT, 'python3', '-c', f"import socket; print(sorted({{v[4][0] for v in socket.getaddrinfo('{name}', None)}}))").stdout
        wait_for(client, lambda: route(PROTECTED[0]) == 'lan0', seconds=10)
        require(route(deep[0]) == interface, 'An unlooked-up subdomain left the TUN.')
        ping(deep[0], blocked=True, interface='lan0')
        require(all(address in resolve(f'deep.{ruled}') for address in deep), 'The direct subdomain did not resolve.')
        for address in (*PROTECTED, *deep):
            require(route(address) == 'lan0', f'{address} was not sent direct.')
            ping(address)
        require(all(address in resolve(hostile) for address in ('10.200.0.2', 'fdc0:200::2')), 'The hostile name did not resolve.')
        # Here the fixture's answer is this client's own tunnel address; it and
        # the resolver must stay off the uplink and out of the direct sets.
        for address in ('10.200.0.2', 'fdc0:200::2', *DNS):
            require(route(address) != 'lan0', f'A hostile answer moved {address} onto the uplink.')
        guard = 'mvpn_' + uuid.UUID(record['deviceId']).hex
        sets = {v['set']['name']: v['set'].get('elem', []) for v in capture(*CLIENT, 'nft', '-j', 'list', 'table', 'inet', guard)['nftables'] if 'set' in v}
        require(not {'10.200.0.2', 'fdc0:200::2'} & set(sets['domain_direct4'] + sets['domain_direct6']),
                'A hostile answer reached the direct sets.')
        require(sorted(sets['domain_direct4']) == sorted([PROTECTED[0], deep[0]])
                and sorted(sets['domain_direct6']) == sorted([PROTECTED[1], deep[1]]), f'Guard sets: {sets}')
        dns_before = counter('dns')
        for tcp in (False, True):
            query(PROTECTED[0], blocked=True, tcp=tcp, check=False)
        require(counter('dns') == dns_before, 'DNS to a direct-ruled address left on the uplink.')
        stop(client, signal.SIGINT)
        require(events(log, True)[-1] == 'stopped' and not JOURNAL.exists(), 'Graceful shutdown retained owned state.')
        recovered(service, initial, table, index)
        print(f'PASS: {label}', flush=True)
    finally:
        try:
            stop(client)
        finally:
            try:
                if JOURNAL.exists():
                    run(*CLIENT, service, 'openvpn-transport-lab', '--recover', '--owner', '1000', check=False)
            finally:
                stop(server)


def main():
    if sys.argv[1:] == ['--help']:
        print('Use openvpn-session-smoke.sh; this runner requires its private namespaces and resolver.')
        return
    require(len(sys.argv) == 4, 'Use the isolated shell harness.')
    binary, service, work = sys.argv[1:]
    directory = Path(work).resolve()
    require(os.geteuid() == 0 and directory.parent == Path('/run') and directory.name.startswith('mastervpn-openvpn-session.'), 'Invalid lab context.')
    require(os.readlink('/proc/self/ns/mnt') != os.readlink('/proc/1/ns/mnt'), 'Private mount namespace required.')
    namespaces = [os.stat(p).st_ino for p in ['/proc/self/ns/net', '/proc/1/ns/net', '/run/netns/mvovpn-client', '/run/netns/mvovpn-server']]
    require(len(set(namespaces)) == 4, 'Distinct isolated network namespaces required.')
    require(not JOURNAL.exists(), 'The fresh lab already has a recovery record.')
    # SIGTERM unwinds the runner and joins children before the shell stops DNS.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    certificates(directory)
    observe_plaintext()
    print(run('openvpn', '--version').stdout.splitlines()[0], flush=True)
    if os.environ.get('MASTERVPN_SMOKE_ONLY') == 'domains':
        # Development shortcut; qualification runs every case.
        for crash in (False, True):
            domain_case(binary, service, directory, crash)
        domain_direct_case(binary, service, directory)
        return
    if os.environ.get('MASTERVPN_SMOKE_ONLY') == 'advanced':
        advanced.run_all(sys.modules[__name__], binary, service, directory)
        controller_case(binary, service, directory, False, False, hostname=True, prefix=True)
        return
    if os.environ.get('MASTERVPN_SMOKE_ONLY') == 'full':
        for protocol in PROTOCOLS:
            case(binary, service, directory, protocol, True)
        controller_case(binary, service, directory, True, False)
        return
    if os.environ.get('MASTERVPN_SMOKE_ONLY') == 'sign-in':
        sign_in.run_all(sys.modules[__name__], binary, service, directory)
        return
    for protocol in PROTOCOLS:
        for full in (False, True):
            case(binary, service, directory, protocol, full)
    for full in (False, True):
        case(binary, service, directory, PROTOCOLS[0], full, outcome='crash')
    case(binary, service, directory, PROTOCOLS[0], True, outcome='cancel')
    for negative in ('issuer', 'directive'):
        case(binary, service, directory, PROTOCOLS[0], False, negative=negative)
    case(binary, service, directory, PROTOCOLS[0], False, unoffered=True)
    for full in (False, True):
        case(binary, service, directory, PROTOCOLS[0], full, lifecycle=True)
    case(binary, service, directory, PROTOCOLS[0], True, outcome='cancel', lifecycle=True)
    case(binary, service, directory, PROTOCOLS[0], False, outcome='crash', lifecycle=True)
    for crash in (False, True):
        domain_case(binary, service, directory, crash)
    domain_direct_case(binary, service, directory)
    for full in (False, True):
        for crash in (False, True):
            controller_case(binary, service, directory, full, crash)
    for negative in ('issuer', 'directive'):
        controller_case(binary, service, directory, False, False, negative)
    for authentication, outcome in (('static', 'graceful'), ('static', 'reject'),
                                    ('dynamic', 'graceful'), ('dynamic', 'reject'),
                                    ('ack', 'graceful'), ('rounds', 'graceful'), ('dynamic', 'cancel')):
        controller_case(binary, service, directory, False, False, authentication=authentication, outcome=outcome)
    for number, protocol in enumerate(PROTOCOLS):
        controller_case(binary, service, directory, number % 2 == 0, False,
                        protocol=protocol, hostname=True, outcome='retry' if number == 0 else 'graceful')
    controller_case(binary, service, directory, False, False, authentication='rounds', hostname=True)
    controller_case(binary, service, directory, False, False, hostname=True, prefix=True)
    advanced.run_all(sys.modules[__name__], binary, service, directory)
    sign_in.run_all(sys.modules[__name__], binary, service, directory)
    print('PASS: live OpenVPN traffic, domain rules, profile options, HTTP proxy, web sign-in, resolver enforcement, retained failure protection and credential-free recovery.', flush=True)


if __name__ == '__main__':
    main()
