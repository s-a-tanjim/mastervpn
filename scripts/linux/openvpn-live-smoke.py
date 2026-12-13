#!/usr/bin/env python3
"""Live OpenVPN checks, called only by openvpn-live-smoke.sh.

Runs the real controller in the live namespace against the profile's server.
Every claim is checked against the kernel: the uplink observer records each
destination that leaves outside the tunnel for the whole run.
"""
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
import uuid

from ipc_client import request, SOCKET

JOURNAL = Path('/run/mastervpn-openvpn-transport-lab/device.json')
OWNER = 1000
OBSERVER = """table inet mvlive_observer {
  set seen {
    type ipv4_addr . inet_proto . inet_service
    flags dynamic
    size 4096
  }
  counter other4 {}
  counter other6 {}
  chain postrouting {
    type filter hook postrouting priority 400; policy accept;
    oifname "lan0" meta l4proto { tcp, udp } update @seen { ip daddr . meta l4proto . th dport }
    oifname "lan0" meta nfproto ipv4 meta l4proto != { tcp, udp } counter name other4
    oifname "lan0" meta nfproto ipv6 meta l4proto != ipv6-icmp counter name other6
    oifname "lan0" icmpv6 type != { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } counter name other6
  }
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, check=True, **kwargs):
    return subprocess.run(args, check=check, capture_output=True, text=True, timeout=30, **kwargs)


def status():
    result = request(OWNER, {'type': 'status'}).get('response', {})
    require('Ok' in result, 'Authorized controller status failed.')
    return result['Ok']['connection']


def accept(command):
    result = request(OWNER, command).get('response', {})
    require('Ok' in result, f'The controller refused {command["type"]}: {result}')
    return result['Ok']['connection']


def wait_phase(controller, wanted, seconds):
    deadline, last = time.monotonic() + seconds, None
    while time.monotonic() < deadline:
        require(controller.poll() is None, 'The controller exited.')
        value = status()
        brief = (value['phase'], value['protection'], value.get('failure'), value['retryCount'])
        if brief != last:
            print(f'  controller: {brief[0]}, protection {brief[1]}, failure {brief[2]}, retries {brief[3]}', flush=True)
            last = brief
        if value['phase'] == wanted:
            return value
        require(value['phase'] != 'failed', f'The session failed: {value.get("failure")}')
        time.sleep(0.2)
    raise RuntimeError(f'The session did not reach {wanted} within {seconds}s.')


def link_name(index):
    for link in json.loads(run('ip', '-j', 'link', 'show').stdout):
        if link['ifindex'] == index:
            return link['ifname']
    return None


def link_bytes(name):
    stats = json.loads(run('ip', '-j', '-s', 'link', 'show', 'dev', name).stdout)[0]['stats64']
    return stats['rx']['bytes'], stats['tx']['bytes']


def guard_tables():
    rules = json.loads(run('nft', '-j', 'list', 'ruleset').stdout)['nftables']
    return sorted(item['table']['name'] for item in rules
                  if 'table' in item and item['table']['name'] != 'mvlive_observer')


def seen_destinations():
    listed = json.loads(run('nft', '-j', 'list', 'set', 'inet', 'mvlive_observer', 'seen').stdout)['nftables']
    found = set()
    for item in listed:
        for element in item.get('set', {}).get('elem', []):
            value = element.get('elem', {}).get('val', element) if isinstance(element, dict) else element
            address, protocol, port = value['concat']
            protocol = {6: 'tcp', 17: 'udp'}.get(protocol, protocol)
            found.add((address, protocol, int(port)))
    return found


def counter(name):
    listed = json.loads(run('nft', '-j', 'list', 'counter', 'inet', 'mvlive_observer', name).stdout)['nftables']
    return next(item['counter']['packets'] for item in listed if 'counter' in item)


def blocked_outside_tunnel(address, port):
    """A socket pinned to the uplink must not reach the internet while protected."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b'lan0')
    probe.settimeout(4)
    try:
        probe.connect((address, port))
    except OSError:
        return True
    finally:
        probe.close()
    return False


def https_reachable(host):
    context = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=15) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.version()


def main():
    require(len(sys.argv) == 7, 'Use openvpn-live-smoke.sh.')
    binary, profile, workdir, upstream, legacy, family = sys.argv[1:]
    require(os.geteuid() == 0 and Path(workdir).parent == Path('/run'), 'Invalid live context.')
    for namespace in ('net', 'mnt'):
        require(os.readlink(f'/proc/self/ns/{namespace}') != os.readlink(f'/proc/1/ns/{namespace}'),
                'Refusing to run outside the live namespaces.')
    source = Path(profile).read_text()
    run('nft', '-f', '-', input=OBSERVER)
    controller_log = open(Path(workdir) / 'controller.log', 'wb')
    controller = subprocess.Popen([binary, '--serve', '--owner', str(OWNER)], stdin=subprocess.DEVNULL,
                                  stdout=controller_log, stderr=subprocess.STDOUT)
    session = None
    try:
        deadline = time.monotonic() + 15
        while not (SOCKET.is_socket() and 'Ok' in request(OWNER, {'type': 'status'}).get('response', {})):
            require(controller.poll() is None and time.monotonic() < deadline, 'The controller did not listen.')
            time.sleep(0.1)
        require(status()['phase'] == 'disconnected' and not guard_tables(), 'The live namespace was not clean.')

        # The server's routes bound the plan: an IPv4-only server cannot
        # protect ::/0, so dual stack is opt-in.
        destinations = ['0.0.0.0/0'] + (['::/0'] if family == 'dual' else [])
        print(f'Connecting (full tunnel: {", ".join(destinations)}) ...', flush=True)
        configuration = {'source': source, 'remote': 0, 'allowBootstrapDns': True,
                         'allowLegacyCrypto': legacy == '--allow-legacy-crypto',
                         'destinations': destinations}
        accepted = accept({'type': 'connectOpenVpn', 'profileId': str(uuid.uuid4()), 'profileRevision': 1,
                           'configuration': configuration})
        session = accepted['session']['id']
        connected = wait_phase(controller, 'connected', 120)
        require(connected['protection'] == 'enforcing', 'Connected without enforcing protection.')
        record = json.loads(JOURNAL.read_text())
        endpoints = record['guard']['endpoints']
        transport = record['guard']['transport']
        require(len(endpoints) == 1, 'Expected one pinned server endpoint.')
        server, _, port = endpoints[0].rpartition(':')
        server = str(ipaddress.ip_address(server.strip('[]')))
        tunnel = link_name(record['interfaceIndex'])
        require(tunnel, 'The journaled tunnel interface does not exist.')
        print(f'  server {server} port {port}/{transport}, tunnel {tunnel}', flush=True)

        for address in ('1.1.1.1', '9.9.9.9'):
            route = json.loads(run('ip', '-j', 'route', 'get', address).stdout)[0]
            require(route['dev'] == tunnel, f'{address} is not routed through the tunnel.')
        route = json.loads(run('ip', '-j', 'route', 'get', server).stdout)[0]
        print(f'  unmarked traffic to the server itself uses {route["dev"]}', flush=True)
        before = link_bytes(tunnel)
        resolved = socket.getaddrinfo('example.com', 443, socket.AF_INET, socket.SOCK_STREAM)
        require(resolved, 'DNS through the tunnel returned nothing.')
        print(f'  DNS through the tunnel: example.com -> {resolved[0][4][0]}', flush=True)
        print(f'  HTTPS through the tunnel: example.com ({https_reachable("example.com")})', flush=True)
        print(f'  HTTPS through the tunnel: 1.1.1.1 ({https_reachable("one.one.one.one")})', flush=True)
        after = link_bytes(tunnel)
        require(after[0] > before[0] and after[1] > before[1], 'No traffic crossed the tunnel.')
        print(f'  tunnel carried {after[0] - before[0]} B in, {after[1] - before[1]} B out', flush=True)
        require(blocked_outside_tunnel('1.1.1.1', 443), 'A socket pinned to the uplink bypassed the tunnel.')
        print('  a socket pinned to the uplink was blocked', flush=True)

        print('Disconnecting ...', flush=True)
        accept({'type': 'disconnect', 'sessionId': session})
        done = wait_phase(controller, 'disconnected', 60)
        session = None
        require(done['protection'] == 'off' and not done['cleanupRequired'] and done['session'] is None,
                'Disconnect kept a session or protection.')
        require(link_name(record['interfaceIndex']) is None, 'The tunnel interface remained.')
        require(not guard_tables(), f'Firewall tables remained: {guard_tables()}')
        require(not JOURNAL.exists(), 'The recovery journal remained.')
        routes = json.loads(run('ip', '-j', 'route', 'show', 'table', 'all').stdout)
        require(not any(route.get('dev') == tunnel for route in routes), 'Tunnel routes remained.')
        require(run('ip', 'rule', 'show').stdout.count('\n') == 3, 'Policy routing rules remained.')

        allowed = {(server, transport, int(port)), (upstream, 'udp', 53), (upstream, 'tcp', 53)}
        seen = seen_destinations()
        leaks = sorted(seen - allowed)
        print(f'  uplink destinations: {sorted(seen)}', flush=True)
        require(not leaks, f'Traffic left outside the tunnel: {leaks}')
        require(counter('other4') == 0 and counter('other6') == 0, 'Non-TCP/UDP traffic left outside the tunnel.')
    except BaseException:
        if session:
            try:
                print(f'  final controller state: {status()}', flush=True)
            except BaseException:
                pass
        raise
    finally:
        if session:
            try:
                accept({'type': 'disconnect', 'sessionId': session})
                wait_phase(controller, 'disconnected', 60)
            except BaseException as error:
                print(f'  disconnect during failure handling failed: {error}', flush=True)
        controller.terminate()
        try:
            controller.wait(timeout=30)
        except subprocess.TimeoutExpired:
            controller.kill()
            controller.wait(timeout=30)
        controller_log.close()
        log = (Path(workdir) / 'controller.log').read_text(errors='replace').strip()
        if log:
            print('Controller output:\n' + log[-4000:], flush=True)
        run('nft', 'delete', 'table', 'inet', 'mvlive_observer', check=False)
    print('PASS: live OpenVPN connection, tunnel DNS and HTTPS, uplink pinning blocked, '
          'no traffic outside the tunnel, clean disconnect.')


if __name__ == '__main__':
    main()
