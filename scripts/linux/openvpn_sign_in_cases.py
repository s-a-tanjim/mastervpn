"""OpenVPN web sign-in, for openvpn-session-smoke.py.

The server holds each client over its management socket and names the page. The
provider is an HTTPS server that is reached only outside the tunnel until the
tunnel is up. `lab` is that runner's module."""
import json
from pathlib import Path
import signal
import socket
import time
import uuid

from ipc_client import SOCKET, request as ipc_request, request_connect

OWNER, STRANGER = 1000, 1001
USERNAME, PASSWORD = 'lab-user', 'ephemeral-lab-password'
HOST, SITE = 'deep.ruled.mastervpn.test', ('203.0.113.10', '2001:db8:200::10')
URL = f'https://{HOST}/start?code=synthetic'
# Has an address on the same server, and is not the page's host.
UNLISTED, UNLISTED_ADDRESS = 'ruled.mastervpn.test', '203.0.113.9'
# OpenVPN's own server drops control characters and caps the message at 256 bytes.
PAGE_REFUSED = {
    'http': f'WEB_AUTH::http://{HOST}/',
    'address': f'WEB_AUTH::https://{SITE[0]}/',
    'user-info': f'WEB_AUTH::https://user@{HOST}/',
    'port': f'WEB_AUTH::https://{HOST}:8443/',
}
UNSUPPORTED = {
    'hidden': f'WEB_AUTH:hidden:https://{HOST}/',
    'proxy': f'WEB_AUTH:proxy:https://{HOST}/',
    'text': 'CR_TEXT:R,E:Enter the code',
}

PROVIDER = '''import http.server, socket, ssl, sys
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"provider")
    def log_message(self, *_): pass
class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server = Server(("::", 443), Page)
server.socket = context.wrap_socket(server.socket, server_side=True)
open(sys.argv[3], "w").close()
server.serve_forever()
'''
# Seconds: the window in the cases that outlast it, and how long the server waits for the user.
SHORT_WINDOW, SERVER_WAITS = 20, 120
# Prints the page's text once it loads.
FETCH = '''import ssl, sys, urllib.request
context = ssl.create_default_context(); context.check_hostname = False; context.verify_mode = ssl.CERT_NONE
print(urllib.request.urlopen(sys.argv[1], timeout=4, context=context).read().decode())
'''
# Says so once it is connected, which for UDP proves nothing.
REACH = '''import socket, sys
kind = {"tcp": socket.SOCK_STREAM, "udp": socket.SOCK_DGRAM}[sys.argv[1]]
with socket.socket(socket.AF_INET6 if ":" in sys.argv[2] else socket.AF_INET, kind) as sock:
    sock.settimeout(1); sock.connect((sys.argv[2], int(sys.argv[3]))); print("connected", flush=True); sock.send(b"probe")
'''


class Management:
    """The server's management socket, one command at a time."""

    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.connect(str(path))
        self.lines = self.socket.makefile('r', errors='replace')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.lines.close()
        self.socket.close()

    def until(self, prefixes, seconds=30):
        self.socket.settimeout(seconds)
        for line in self.lines:
            if line.startswith(prefixes):
                return line.strip()
        raise RuntimeError('The server closed its management socket.')

    def command(self, text):
        self.socket.sendall(f'{text}\n'.encode())
        reply = self.until(('SUCCESS:', 'ERROR:'))
        if not reply.startswith('SUCCESS:'):
            raise RuntimeError(f'The server refused {text.split()[0]}: {reply}')

    def client(self):
        """Waits for a client to sign in; returns its IDs."""
        return self.until('>CLIENT:CONNECT,').split(',')[1:3]

    def hold(self, client, message, timeout):
        self.command(f'client-pending-auth {" ".join(client)} "{message}" {timeout}')

    def approve(self, client):
        self.command(f'client-auth-nt {" ".join(client)}')

    def deny(self, client):
        self.command(f'client-deny {" ".join(client)} "synthetic refusal"')


def server_options(path):
    return f'management {path} unix\nmanagement-client-auth\n'


def observe(lab):
    """Counts what leaves on the uplink, after the guard."""
    lab.run(*lab.CLIENT, 'nft', '-f', '-', input=f'''table inet sign_in_observer {{
 counter site {{}}
 counter lookup {{}}
 counter stray {{}}
 chain egress {{
  type filter hook postrouting priority 401; policy accept;
  oifname != "lan0" accept
  ip daddr {lab.UNDERLAY[0]} udp dport 1194 accept
  ip daddr {SITE[0]} tcp dport 443 counter name site accept
  ip6 daddr {SITE[1]} tcp dport 443 counter name site accept
  ip daddr {lab.UNDERLAY[0]} meta l4proto {{ tcp, udp }} th dport 53 counter name lookup accept
  meta l4proto {{ tcp, udp, icmp }} counter name stray
 }}
}}
''')


def seen(lab, name):
    document = lab.capture(*lab.CLIENT, 'nft', '-j', 'list', 'counter', 'inet', 'sign_in_observer', name)
    return next(item['counter']['packets'] for item in document['nftables'] if 'counter' in item)


def loads(lab, url=URL, seconds=10):
    """As the user's browser would, outside root."""
    result = lab.run(*lab.CLIENT, 'setpriv', '--reuid', str(OWNER), '--regid', str(OWNER), '--clear-groups',
                     'timeout', str(seconds), 'python3', '-c', FETCH, url, check=False, timeout=seconds + 5)
    return result.returncode == 0 and result.stdout.strip() == 'provider'


def stays_out(lab, url=URL):
    """The page does not load by its name. systemd-resolved repeats a blocked lookup for over 20 s,
    so 2 s do not tell blocked from slow: `closed` and `open_page` also connect to addresses, and
    compare what left on the uplink."""
    return not loads(lab, url, seconds=2)


def blocked(lab, kind, address, port):
    """TCP does not connect. That nothing left on the uplink, the counters prove."""
    lab.require(not reach(lab, kind, address, port) or kind == 'udp', f'{address} answered on TCP {port}.')


def reach(lab, kind, address, port):
    result = lab.run(*lab.CLIENT, 'python3', '-c', REACH, kind, address, str(port), check=False, timeout=5)
    return 'connected' in result.stdout


def leftovers(lab):
    """What a window may add: elements that let traffic through, and its link."""
    sets = [item['set'] for item in lab.capture(*lab.CLIENT, 'nft', '-j', 'list', 'ruleset')['nftables'] if 'set' in item]
    links = lab.capture(*lab.CLIENT, 'ip', '-j', 'link', 'show')
    return ([item['name'] for item in sets if item['name'].startswith('sign_in')]
            + [link['ifname'] for link in links if link['ifname'].startswith('mvpw')])


class SignIn:
    """A server that holds its clients, the provider, and the controller."""

    def __init__(self, lab, binary, service, directory, label):
        self.lab, self.binary, self.service, self.directory, self.label = lab, binary, service, directory, label
        self.server = self.provider = self.client = self.management = None
        self.identity = None
        self.journal = lab.JOURNAL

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
        observe(lab)
        lab.run(*lab.CLIENT, 'resolvectl', 'dns', 'lan0', lab.UNDERLAY[0])
        lab.run(*lab.CLIENT, 'resolvectl', 'default-route', 'lan0', 'yes')
        path = directory / 'management.sock'
        path.unlink(missing_ok=True)
        config = directory / 'server.conf'
        config.write_text(lab.server_config(directory, lab.PROTOCOLS[0], True) + server_options(path))
        self.server = lab.start(lab.SERVER + ['openvpn', '--config', str(config)], directory / f'{self.label}-server.log')
        lab.wait_for(self.server, lambda: any(link['ifname'] == 'tun0' for link in lab.capture(*lab.SERVER, 'ip', '-j', 'link', 'show')))
        lab.wait_for(self.server, path.exists)
        self.management = Management(path)
        ready = directory / f'{self.label}-provider.ready'
        self.provider = lab.start(lab.SERVER + ['python3', '-c', PROVIDER, str(directory / 'server.crt'),
                                                str(directory / 'server.key'), str(ready)],
                                  directory / f'{self.label}-provider.log')
        lab.wait_for(self.provider, ready.exists)
        lab.require(loads(lab), 'The provider is unreachable without a session.')
        self.recount()
        for name in ('plaintext', 'dns'):
            lab.run(*lab.CLIENT, 'nft', 'reset', 'counter', 'inet', 'mastervpn_observer', name)
        self.serve()

    def recount(self):
        self.lab.run(*self.lab.CLIENT, 'nft', 'reset', 'counters', 'table', 'inet', 'sign_in_observer')

    def controller(self):
        return [self.binary, '--serve', '--owner', str(OWNER)]

    def status(self):
        return self.lab.ipc_status()

    def serve(self):
        lab = self.lab
        self.client = lab.start(lab.CLIENT + self.controller(),
                                self.directory / f'{self.label}-controller.log')
        lab.wait_for(self.client, lambda: 'Ok' in ipc_request(OWNER, {'type': 'status'}).get('response', {}))
        value = SOCKET.lstat()
        self.identity = (value.st_dev, value.st_ino)

    def close(self):
        lab = self.lab
        steps = [lambda: lab.stop(self.client), self.release, lambda: self.management and self.management.__exit__(),
                 lambda: lab.stop(self.provider), lambda: lab.stop(self.server),
                 lambda: lab.run(*lab.CLIENT, 'nft', 'delete', 'table', 'inet', 'sign_in_observer', check=False),
                 lambda: lab.run(*lab.CLIENT, 'resolvectl', 'revert', 'lan0', check=False)]
        failure = None
        for step in steps:
            try:
                step()
            except Exception as error:
                failure = failure or error
        if failure:
            raise failure

    def release(self):
        lab = self.lab
        if self.client is not None and self.identity is not None and SOCKET.exists():
            lab.remove_dead_socket(self.client, self.identity)
        if lab.JOURNAL.exists():
            lab.run(*lab.CLIENT, self.service, 'openvpn-transport-lab', '--recover', '--owner', str(OWNER), check=False)

    def connect(self, sites):
        """Starts an attempt; `sites` None leaves web sign-in off."""
        lab = self.lab
        request = lab.profile(self.directory, lab.PROTOCOLS[0], True)
        source = f'auth-user-pass\n{request["profile"]}'
        configuration = {'source': source, 'remote': 0, 'destinations': request['destinations'],
                         'username': USERNAME, 'password': PASSWORD}
        if sites is not None:
            configuration['webSignIn'] = {'sites': sites}
        reply = request_connect(OWNER, {'type': 'connectOpenVpn', 'profileId': str(uuid.uuid4()), 'profileRevision': 1,
                                        'configuration': configuration}).get('response', {})
        lab.require('Ok' in reply, f'The connection was refused: {reply}')
        self.session = reply['Ok']['connection']['session']['id']
        return self.management.client()

    def press(self, host=HOST, approve=True, uid=OWNER):
        return ipc_request(uid, {'type': 'openSignIn', 'sessionId': self.session, 'host': host, 'approve': approve})

    def waiting(self, timeout):
        """The page is shown; nothing is open yet."""
        lab = self.lab
        lab.wait_for(self.client, lambda: 'webSignIn' in self.status())
        status = self.status()
        shown = status['webSignIn']
        lab.require(shown['host'] == HOST and 0 < shown['remainingSeconds'] <= timeout and not shown['open']
                    and status['protection'] == 'blocking', f'Unexpected sign-in status: {shown}')
        lab.require('synthetic' not in json.dumps(status), 'Status holds the page address.')
        lab.require(not leftovers(lab) and stays_out(lab), 'The provider was reachable before the user opened it.')
        blocked(lab, 'tcp', SITE[0], 443)
        lab.require(seen(lab, 'site') == seen(lab, 'lookup') == 0, 'Something left before the user opened the page.')
        return shown

    def open_page(self):
        """The user opens the page: the provider answers, and nothing else does."""
        lab = self.lab
        lab.require(self.press().get('response') == {'Ok': {'url': URL}}, 'The page was not opened.')
        lab.require(self.status()['webSignIn']['open'] and leftovers(lab), 'The window is not open.')
        lab.require(loads(lab), 'The provider is unreachable during the sign-in.')
        lab.require(seen(lab, 'site') > 0 and seen(lab, 'lookup') > 0, 'The provider was not reached on the uplink.')
        lookups = seen(lab, 'lookup')
        lab.require(stays_out(lab, f'https://{UNLISTED}/'), 'A site that is not listed loaded.')
        lab.require(seen(lab, 'lookup') == lookups, 'A name that is not listed was looked up.')
        site = seen(lab, 'site')
        blocked(lab, 'tcp', UNLISTED_ADDRESS, 443)
        for kind, port in (('tcp', 80), ('udp', 443), ('udp', 53)):
            blocked(lab, kind, SITE[0], port)
        for server in lab.UNDERLAY:
            lab.query(server, blocked=True)
        lab.require(seen(lab, 'lookup') == lookups and seen(lab, 'site') == site, 'Another program used the window.')
        self.contained()

    def contained(self):
        self.lab.require(seen(self.lab, 'stray') == 0, 'Traffic beyond the provider left on the uplink.')

    def closed(self, connected=False):
        """No pass is left, and the provider is out of reach outside the tunnel."""
        lab = self.lab
        lab.require(not leftovers(lab), f'The window left {leftovers(lab)}.')
        before = seen(lab, 'site'), seen(lab, 'lookup')
        lab.require(loads(lab) if connected else stays_out(lab), 'The provider follows neither the tunnel nor the guard.')
        for address in SITE:
            # A tunnel may answer; the uplink may not.
            (reach if connected else blocked)(lab, 'tcp', address, 443)
        lab.require((seen(lab, 'site'), seen(lab, 'lookup')) == before, 'The provider was reached after the window.')
        self.contained()

    def failed(self, failure):
        lab = self.lab
        lab.wait_for(self.client, lambda: self.status()['phase'] == 'failed', seconds=50)
        status = self.status()
        lab.require((status['failure'], status['retryCount'], status['protection']) == (failure, 0, 'blocking')
                    and 'webSignIn' not in status, f'Expected {failure}: {status["failure"]}, {status["protection"]}')
        self.closed()

    def disconnect(self):
        lab = self.lab
        lab.ipc_accept({'type': 'disconnect', 'sessionId': self.session})
        lab.wait_for(self.client, lambda: self.status()['phase'] == 'disconnected')
        lab.require(not self.journal.exists() and not leftovers(lab), 'The session left state.')

    def finish(self):
        self.disconnect()
        print(f'PASS: {self.label}', flush=True)


class Lockdown(SignIn):
    """The installed controller's own mode, whose standing guard blocks this
    namespace whenever no session's guard decides."""

    def __init__(self, *arguments):
        super().__init__(*arguments)
        self.journal = Path('/run/mastervpn/openvpn/device.json')

    def controller(self):
        return [self.service, 'serve-network', '--allow-uid', str(OWNER)]

    def status(self):
        result = ipc_request(OWNER, {'type': 'status'}).get('response', {})
        self.lab.require('Ok' in result, 'Authorized controller status failed.')
        self.lab.require(result['Ok']['lockdown']['enforced'], 'The standing guard is not in place.')
        return result['Ok']['connection']

    def lock(self, enabled):
        reply = ipc_request(OWNER, {'type': 'setLockdown', 'enabled': enabled, 'allowLan': False})
        state = reply.get('response', {}).get('Ok', {}).get('lockdown', {})
        self.lab.require(state.get('enabled') is enabled and state.get('enforced'), 'The lockdown setting was not applied.')

    def release(self):
        """The standing guard goes with its setting, also after a failure."""
        if self.client is not None and self.identity is not None and SOCKET.exists():
            self.lab.remove_dead_socket(self.client, self.identity)
        self.lab.run(*self.lab.CLIENT, self.service, 'lockdown', 'off', '--offline')


def success_case(attempt):
    lab = attempt.lab
    client = attempt.connect(['*.idp.example'])
    attempt.management.hold(client, f'WEB_AUTH::{URL}', SERVER_WAITS)
    lab.require(attempt.waiting(SERVER_WAITS)['needsApproval'], 'An unlisted host needs no approval.')
    for uid in (0, STRANGER):
        lab.require(attempt.press(uid=uid).get('closed'), 'Another user could open the page.')
    lab.require(attempt.press(approve=False).get('response') == {'Err': 'signInNotApproved'}, 'The host was not approved.')
    lab.require(attempt.press(host=UNLISTED).get('response') == {'Err': 'staleChallenge'}, 'Another host was opened.')
    lab.require(not leftovers(lab), 'A refused request opened the window.')
    attempt.open_page()
    attempt.management.approve(client)
    lab.wait_for(attempt.client, lambda: attempt.status()['phase'] == 'connected', seconds=50)
    attempt.closed(connected=True)
    lab.verify_live_tunnel(attempt.client, attempt.initial, True, lab.counter('dns'), attempt.directory)
    attempt.contained()
    attempt.finish()


def ending_case(attempt, ending):
    lab = attempt.lab
    window = SHORT_WINDOW if ending in ('timeout', 'resume') else SERVER_WAITS
    client = attempt.connect([HOST])
    page = f'WEB_AUTH:external:{URL}'
    attempt.management.hold(client, page, window)
    lab.require(not attempt.waiting(window)['needsApproval'], 'A listed host needs approval.')
    if window < SERVER_WAITS:
        # The client keeps the first time it was told. The server would refuse it at the same moment.
        attempt.management.hold(client, page, SERVER_WAITS)
    lab.require(attempt.press(approve=False).get('response') == {'Ok': {'url': URL}}, 'A listed host was refused.')
    attempt.open_page()
    if ending == 'timeout':
        attempt.failed('signInTimedOut')
    elif ending == 'resume':
        # Stopped as a sleeping computer's would be: the kernel ends the passes by itself.
        attempt.client.send_signal(signal.SIGSTOP)
        try:
            time.sleep(window + 1)
            before = seen(lab, 'site')
            blocked(lab, 'tcp', SITE[0], 443)
            lab.require(seen(lab, 'site') == before, 'The passes outlived the window.')
        finally:
            attempt.client.send_signal(signal.SIGCONT)
        attempt.failed('signInTimedOut')
    elif ending == 'reject':
        attempt.management.deny(client)
        attempt.failed('signInRejected')
    elif ending == 'crash':
        attempt.client.send_signal(signal.SIGKILL)
        attempt.client.wait(timeout=5)
        lab.remove_dead_socket(attempt.client, attempt.identity)
        attempt.serve()
        status = attempt.status()
        lab.require(status['session']['id'] == attempt.session and status['phase'] == 'failed', 'The session was not restored.')
        attempt.closed()
    attempt.finish()


def lockdown_case(attempt):
    lab = attempt.lab
    attempt.lock(True)
    attempt.closed()
    client = attempt.connect([HOST])
    attempt.management.hold(client, f'WEB_AUTH::{URL}', SERVER_WAITS)
    attempt.waiting(SERVER_WAITS)
    attempt.open_page()
    attempt.management.approve(client)
    lab.wait_for(attempt.client, lambda: attempt.status()['phase'] == 'connected', seconds=50)
    attempt.closed(connected=True)
    attempt.disconnect()
    attempt.closed()
    # Ended with the window open, the standing guard takes over.
    attempt.recount()
    client = attempt.connect([HOST])
    attempt.management.hold(client, f'WEB_AUTH::{URL}', SERVER_WAITS)
    attempt.waiting(SERVER_WAITS)
    attempt.open_page()
    attempt.disconnect()
    attempt.closed()
    attempt.lock(False)
    lab.require(loads(lab), 'The standing guard stayed after lockdown was turned off.')
    print(f'PASS: {attempt.label}', flush=True)


def refusal_case(attempt, message, sites, failure):
    client = attempt.connect(sites)
    attempt.management.hold(client, message, 60)
    attempt.failed(failure)
    attempt.finish()


def run_all(lab, binary, service, directory):
    attempt = lambda label: SignIn(lab, binary, service, directory, f'sign-in-{label}')
    with attempt('success') as current:
        success_case(current)
    for ending in ('timeout', 'resume', 'reject', 'cancel', 'crash'):
        with attempt(ending) as current:
            ending_case(current, ending)
    page = f'WEB_AUTH::{URL}'
    cases = [('disabled', page, None, 'signInDisabled')]
    cases += [(name, message, [], 'signInPageRefused') for name, message in PAGE_REFUSED.items()]
    cases += [(name, message, [], 'signInUnsupported') for name, message in UNSUPPORTED.items()]
    for name, message, sites, failure in cases:
        with attempt(name) as current:
            refusal_case(current, message, sites, failure)
    if 'OpenVPN' in json.loads(lab.run(service, '--build-info').stdout)['networkProtocols']:
        with Lockdown(lab, binary, service, directory, 'sign-in-lockdown') as current:
            lockdown_case(current)
    else:
        print('SKIP: sign-in-lockdown needs a service built with openvpn-native.', flush=True)
