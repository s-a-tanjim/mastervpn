#!/usr/bin/env python3
"""Offline checks for the live harness: real certificates, Core parser and OpenVPN options."""
import base64
import ctypes
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import sys
import signal
import socket
import subprocess
import tempfile
import unittest
from unittest import mock

import openvpn_advanced_cases as advanced
import openvpn_auth_fixture as auth_fixture
import openvpn_proxy_fixture as proxy_fixture
import openvpn_sign_in_cases as sign_in
from dns_counters import Counts

spec = importlib.util.spec_from_file_location('session', Path(__file__).with_name('openvpn-session-smoke.py'))
session = importlib.util.module_from_spec(spec)
spec.loader.exec_module(session)


class ProfileInfo(ctypes.Structure):
    _fields_ = [('requires_password', ctypes.c_uint32), ('static_challenge', ctypes.c_uint32), ('challenge_echo', ctypes.c_uint32)]


class Address(ctypes.Structure):
    _fields_ = [('family', ctypes.c_uint32), ('bytes', ctypes.c_uint8 * 16)]


class TransportTarget(ctypes.Structure):
    _fields_ = [('remote', Address), ('port', ctypes.c_uint32), ('protocol', ctypes.c_uint32)]


class Harness(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.umask(0o077)
        cls.temporary = tempfile.TemporaryDirectory(prefix='mastervpn-openvpn-fixtures-')
        cls.directory = Path(cls.temporary.name)
        session.certificates(cls.directory)
        cls.native = ctypes.CDLL(os.environ['MASTERVPN_OPENVPN_LIBRARY'])
        cls.native.mvp_ovpn_abi_version.restype = ctypes.c_uint32
        if cls.native.mvp_ovpn_abi_version() != 16:
            raise RuntimeError('Fixture check requires native ABI 16.')
        cls.native.mvp_ovpn_create.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.POINTER(ProfileInfo), ctypes.POINTER(ctypes.c_void_p)]
        cls.native.mvp_ovpn_create.restype = ctypes.c_int
        cls.native.mvp_ovpn_destroy.argtypes = [ctypes.c_void_p]
        cls.native.mvp_ovpn_destroy.restype = ctypes.c_int
        cls.native.mvp_ovpn_transport_pin_resolved.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(TransportTarget)]
        cls.native.mvp_ovpn_transport_pin_resolved.restype = ctypes.c_int

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_generated_certificate_chains_and_purposes(self):
        for stem, purpose in [('server', 'sslserver'), ('client', 'sslclient')]:
            session.run('openssl', 'verify', '-CAfile', str(self.directory / 'ca.crt'),
                        '-purpose', purpose, str(self.directory / f'{stem}.crt'))
            result = session.run('openssl', 'verify', '-CAfile', str(self.directory / 'other-ca.crt'),
                                 '-purpose', purpose, str(self.directory / f'{stem}.crt'), check=False)
            self.assertNotEqual(result.returncode, 0)
        result = session.run('openssl', 'verify', '-CAfile', str(self.directory / 'ca.crt'),
                             '-purpose', 'sslserver', str(self.directory / 'client.crt'), check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_all_client_profiles_are_accepted_by_actual_core_without_starting(self):
        for protocol in session.PROTOCOLS:
            for full in (False, True):
                request = session.profile(self.directory, protocol, full)
                source = request['profile'].encode()
                self.assertEqual(request['destinations'], ['0.0.0.0/0', '::/0'] if full else session.SPLIT)
                info, handle = ProfileInfo(), ctypes.c_void_p()
                self.assertEqual(self.native.mvp_ovpn_create(source, len(source), 0, ctypes.byref(info), ctypes.byref(handle)), 0)
                try:
                    self.assertTrue(handle.value)
                    self.assertEqual(info.requires_password, 0)
                    self.assertIn(f'remote {protocol[2]} 1194', request['profile'])
                finally:
                    self.assertEqual(self.native.mvp_ovpn_destroy(handle), 0)

    def test_openvpn_parses_server_options_without_starting_networking(self):
        for protocol in session.PROTOCOLS:
            for full in (False, True):
                for negative, unoffered in ((None, False), ('issuer', False), ('directive', False), (None, True)):
                    config = self.directory / 'server.conf'
                    config.write_text(session.server_config(self.directory, protocol, full, negative, unoffered=unoffered))
                    # OpenVPN parses options, then exits to list ciphers before
                    # initialization. This is not a server or negotiation test.
                    session.run('openvpn', '--config', str(config), '--show-ciphers')

    def test_named_profiles_pin_each_transport_and_family_in_actual_core(self):
        for protocol in session.PROTOCOLS:
            for full in (False, True):
                request = session.profile(self.directory, protocol, full, hostname=True)
                self.assertIn('remote endpoint.mastervpn.test 1194', request['profile'])
                source = request['profile'].encode()
                info, handle = ProfileInfo(), ctypes.c_void_p()
                self.assertEqual(self.native.mvp_ovpn_create(source, len(source), 0, ctypes.byref(info), ctypes.byref(handle)), 0)
                try:
                    address = ipaddress.ip_address(protocol[2])
                    raw = (ctypes.c_uint8 * 16)(*address.packed)
                    target = TransportTarget(Address(address.version, raw), 1194, 6 if protocol[0].startswith('tcp') else 17)
                    self.assertEqual(self.native.mvp_ovpn_transport_pin_resolved(handle, 0, ctypes.byref(target)), 0)
                finally:
                    self.assertEqual(self.native.mvp_ovpn_destroy(handle), 0)

    def test_bootstrap_preflight_drives_approval_and_nxdomain_before_setup(self):
        with tempfile.TemporaryDirectory(dir=self.directory) as temporary:
            path = Path(temporary) / 'counts'
            counts = Counts(path)
            configuration = {'source': 'remote endpoint.mastervpn.test 1194', 'remote': 0, 'destinations': session.SPLIT}
            command = {'type': 'connectOpenVpn', 'configuration': configuration}
            idle = {'phase': 'disconnected', 'session': None}
            failed = {'phase': 'failed', 'session': {'id': 'failed-session'},
                      'failure': 'endpointResolutionFailed', 'retryCount': 0}
            current = idle
            commands = []

            def accepted(value):
                nonlocal current
                commands.append(value)
                if value['type'] == 'connectOpenVpn':
                    self.assertTrue(value['configuration']['allowBootstrapDns'])
                    self.assertIn('missing.mastervpn.test', value['configuration']['source'])
                    counts.record('other')
                    current = failed
                else:
                    self.assertEqual(value, {'type': 'disconnect', 'sessionId': 'failed-session'})
                    current = idle
                return current

            with mock.patch.object(session.time, 'sleep'), \
                 mock.patch.object(session, 'ipc_request', return_value={'response': {'Err': 'invalidProfile'}}) as ipc, \
                 mock.patch.object(session, 'ipc_status', side_effect=lambda: current), \
                 mock.patch.object(session, 'ipc_accept', side_effect=accepted), \
                 mock.patch.object(session, 'check_clean_bootstrap') as clean:
                session.bootstrap_preflight(mock.Mock(), command, [], path)
            self.assertEqual(len(commands), 2)
            self.assertEqual(clean.call_count, 3)
            self.assertNotIn('allowBootstrapDns', ipc.call_args_list[0].args[1]['configuration'])
            self.assertIs(ipc.call_args_list[1].args[1]['configuration']['allowBootstrapDns'], False)
            self.assertEqual(configuration, command['configuration'])
            self.assertNotIn('allowBootstrapDns', configuration)

    def test_unapproved_lookup_is_detected_even_when_ipc_rejects(self):
        with tempfile.TemporaryDirectory(dir=self.directory) as temporary:
            path = Path(temporary) / 'counts'
            counts = Counts(path)
            def rejected(*args):
                counts.record('endpoint')
                return {'response': {'Err': 'invalidProfile'}}
            with mock.patch.object(session.time, 'sleep'), \
                 mock.patch.object(session, 'ipc_request', side_effect=rejected), \
                 mock.patch.object(session, 'ipc_status', return_value={'session': None}), \
                 mock.patch.object(session, 'check_clean_bootstrap'), \
                 self.assertRaisesRegex(RuntimeError, 'without approval'):
                session.reject_unapproved({'configuration': {}}, [], path)

    def test_server_counts_reject_false_dns_timeout_success_on_every_path(self):
        with tempfile.TemporaryDirectory(dir=self.directory) as temporary, \
             mock.patch.object(session, 'JOURNAL', Path(temporary) / 'absent.json'), \
             mock.patch.object(session, 'counter', return_value=0):
            path = Path(temporary) / 'counts'
            counts = Counts(path)
            for full in (False, True):
                with mock.patch.object(session, 'query') as query:
                    session.check_dns_blocked(path, full)
                # Without an established TUN nothing carries the probes: all must be dropped.
                self.assertEqual(query.call_args_list, [mock.call(host, blocked=True, tcp=tcp, check=True)
                                 for host in session.UNDERLAY for tcp in (False, True)])
            for leaking in range(4):
                with self.subTest(leaking=leaking):
                    probes = iter(range(4))
                    def query(*args, **kwargs):
                        if next(probes) == leaking:
                            counts.record('probe')
                    with mock.patch.object(session, 'query', side_effect=query), \
                         self.assertRaisesRegex(RuntimeError, 'reached the server'):
                        session.check_dns_blocked(path)

    def test_full_tunnel_dns_answers_are_allowed_but_underlay_dns_is_not(self):
        with tempfile.TemporaryDirectory(dir=self.directory) as temporary:
            journal = Path(temporary) / 'journal.json'
            journal.write_text(json.dumps({'version': 8, 'interfaceIndex': 42}))
            path = Path(temporary) / 'counts'
            counts = Counts(path)
            def answered(*args, **kwargs):
                counts.record('probe')
            with mock.patch.object(session, 'JOURNAL', journal), \
                 mock.patch.object(session, 'counter', return_value=3), \
                 mock.patch.object(session, 'query', side_effect=answered) as query:
                session.check_dns_blocked(path, True)
            self.assertTrue(all(call.kwargs['check'] is False for call in query.call_args_list))
            with mock.patch.object(session, 'JOURNAL', journal), \
                 mock.patch.object(session, 'counter', side_effect=[3, 4]), \
                 mock.patch.object(session, 'query'), \
                 self.assertRaisesRegex(RuntimeError, 'escaped onto the underlay'):
                session.check_dns_blocked(path, True)

    def test_pins_preserve_family_port_transport_and_retry_ownership(self):
        for protocol in session.PROTOCOLS:
            address = ipaddress.ip_address(protocol[2])
            endpoint = f'[{address}]:1194' if address.version == 6 else f'{address}:1194'
            guard = {'endpoints': [endpoint], 'transport': 'tcp' if protocol[0].startswith('tcp') else 'udp'}
            before = {'deviceId': 'owned-id', 'interfaceIndex': 42, 'guard': guard}
            after = {**before, 'interfaceIndex': 43}
            session.check_pinned_remote(before, protocol)
            session.check_retry_policy(before, after)
            for mutation in ({'endpoints': ['192.0.2.2:1195']}, {'endpoints': ['endpoint.mastervpn.test:1194']},
                             {'endpoints': ['[2001:db8::3]:1194']}, {'transport': 'sctp'}):
                changed = {**after, 'guard': {**guard, **mutation}}
                with self.assertRaises(RuntimeError):
                    session.check_pinned_remote(changed, protocol)
                with self.assertRaises(RuntimeError):
                    session.check_retry_policy(before, changed)
            for mutation in ({'deviceId': 'foreign-id'}, {'interfaceIndex': 42}, {'interfaceIndex': 0}):
                with self.assertRaises(RuntimeError):
                    session.check_retry_policy(before, {**after, **mutation})

    def test_observer_retains_approved_dns_baseline_and_rejects_later_traffic(self):
        with mock.patch.object(session, 'counter', side_effect=[0, 7]):
            session.no_plaintext(7)
        for observations in ([1], [0, 8], [0, 6]):
            with mock.patch.object(session, 'counter', side_effect=observations), self.assertRaises(RuntimeError):
                session.no_plaintext(7)

    def test_preflight_resource_check_rejects_partial_cleanup(self):
        snapshot = {'protection': 'off', 'cleanupRequired': False, 'statistics': None}
        rules = {'nftables': [{'table': {'name': 'mastervpn_observer'}}]}
        journal = self.directory / 'absent-journal'
        with mock.patch.object(session, 'JOURNAL', journal), mock.patch.object(session, 'base_state', return_value=[]):
            with mock.patch.object(session, 'ipc_status', return_value=snapshot), \
                 mock.patch.object(session, 'capture', side_effect=[[], rules]):
                session.check_clean_bootstrap([])
            for change in ({'protection': 'blocking'}, {'cleanupRequired': True}, {'statistics': {}}):
                with mock.patch.object(session, 'ipc_status', return_value={**snapshot, **change}), self.assertRaises(RuntimeError):
                    session.check_clean_bootstrap([])
            for resources in ([ [{'ifname': 'mvpt-leaked'}] ], [[], {'nftables': []}],
                              [[], {'nftables': rules['nftables'] + [{'table': {'name': 'mvpn_leaked'}}]}]):
                with mock.patch.object(session, 'ipc_status', return_value=snapshot), \
                     mock.patch.object(session, 'capture', side_effect=resources), self.assertRaises(RuntimeError):
                    session.check_clean_bootstrap([])

    def test_authentication_profiles_and_server_options_use_actual_parsers(self):
        for mode in auth_fixture.MODES:
            with self.subTest(mode=mode):
                request = session.profile(self.directory, session.PROTOCOLS[0], False, authentication=mode)
                source = request['profile'].encode()
                info, handle = ProfileInfo(), ctypes.c_void_p()
                self.assertEqual(self.native.mvp_ovpn_create(source, len(source), 0, ctypes.byref(info), ctypes.byref(handle)), 0)
                try:
                    self.assertEqual(info.requires_password, 1)
                    self.assertEqual(info.static_challenge, mode == 'static')
                    self.assertEqual(info.challenge_echo, 0)
                    self.assertEqual('response' in request, mode == 'static')
                finally:
                    self.assertEqual(self.native.mvp_ovpn_destroy(handle), 0)
                config = self.directory / 'auth-server.conf'
                config.write_text(session.server_config(self.directory, session.PROTOCOLS[0], False, authentication=mode))
                self.assertIn('remote-cert-tls client', config.read_text())
                self.assertNotIn('verify-client-cert none', config.read_text())
                session.run('openvpn', '--config', str(config), '--show-ciphers')

    def test_option_profiles_and_server_options_use_actual_parsers(self):
        for name in advanced.OPTIONS:
            with self.subTest(name=name):
                request, extra = advanced.option_request(session, self.directory, name)
                source = request['profile'].encode()
                info, handle = ProfileInfo(), ctypes.c_void_p()
                self.assertEqual(self.native.mvp_ovpn_create(source, len(source), 0, ctypes.byref(info), ctypes.byref(handle)), 0)
                self.assertEqual(self.native.mvp_ovpn_destroy(handle), 0)
                config = self.directory / 'option-server.conf'
                config.write_text(session.server_config(self.directory, session.PROTOCOLS[0], False) + extra)
                session.run('openvpn', '--config', str(config), '--show-ciphers')

    def test_the_sign_in_server_starts_with_a_management_socket(self):
        path = self.directory / 'management.sock'
        config = self.directory / 'sign-in-server.conf'
        config.write_text(session.server_config(self.directory, session.PROTOCOLS[0], True) + sign_in.server_options(path))
        session.run('openvpn', '--config', str(config), '--show-ciphers')

    def test_management_holds_and_answers_the_client_that_connected(self):
        path = self.directory / 'fake-management.sock'
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen(1)
            with sign_in.Management(path) as management:
                server, _ = listener.accept()
                with server:
                    server.settimeout(5)
                    server.sendall(b'>INFO:ready\n>CLIENT:CONNECT,4,1\n>CLIENT:ENV,END\nSUCCESS: held\nERROR: refused\n')
                    client = management.client()
                    management.hold(client, f'WEB_AUTH::{sign_in.URL}', 60)
                    with self.assertRaises(RuntimeError):
                        management.approve(client)
                    self.assertEqual(server.recv(4096).decode(),
                                     f'client-pending-auth 4 1 "WEB_AUTH::{sign_in.URL}" 60\nclient-auth-nt 4 1\n')

    def test_revocation_list_revokes_only_when_asked(self):
        for revoked, version in advanced.REVOCATION_LISTS.values():
            path = advanced.revocation_list(session, self.directory, revoked, version)
            text = session.run('openssl', 'crl', '-in', str(path), '-noout', '-text').stdout
            self.assertIn(f'Version {version} ', text)
            result = session.run('openssl', 'verify', '-crl_check', '-CAfile', str(self.directory / 'ca.crt'),
                                 '-CRLfile', str(path), str(self.directory / 'server.crt'), check=False)
            self.assertEqual(result.returncode == 0, not revoked)

    def test_proxy_profiles_name_the_server_only_to_the_proxy(self):
        for mode in proxy_fixture.MODES:
            request = advanced.proxy_request(session, self.directory, mode)
            self.assertIn(f'remote {proxy_fixture.SERVER_NAME} 1194', request['profile'])
            self.assertEqual('proxyPassword' in request, mode != 'none')
            self.assertEqual(request.get('allowProxyBasic', False), mode == 'basic')

    def test_only_lookups_of_the_server_behind_the_proxy_count(self):
        name = proxy_fixture.SERVER_NAME
        queries = [f'any {name}', f'any 0123456789ab.{name}', 'any .', f'any x{name}', 'any endpoint.mastervpn.test']
        self.assertEqual(advanced.looked_up(queries, name), queries[:2])

    def test_proxy_fixture_accepts_only_its_own_credentials(self):
        target = f'{proxy_fixture.SERVER_NAME}:1194'
        md5 = lambda text: hashlib.md5(text.encode()).hexdigest()
        def digest(password):
            proof = md5(':'.join((md5(f'{proxy_fixture.USERNAME}:{proxy_fixture.REALM}:{password}'),
                                  'n1', '00000001', 'c1', 'auth', md5(f'CONNECT:{target}'))))
            return (f'Digest username="{proxy_fixture.USERNAME}", realm="{proxy_fixture.REALM}", nonce="n1", '
                    f'uri="{target}", qop=auth, nc=00000001, cnonce="c1", response="{proof}"')
        basic = lambda password: 'Basic ' + base64.b64encode(f'{proxy_fixture.USERNAME}:{password}'.encode()).decode()
        for mode, value in (('digest', digest), ('basic', basic)):
            self.assertTrue(proxy_fixture.accepts(mode, value(proxy_fixture.PASSWORD), target, 'n1'))
            for wrong in (None, value('wrong'), 'Digest', 'Basic'):
                self.assertFalse(proxy_fixture.accepts(mode, wrong, target, 'n1'))
        self.assertFalse(proxy_fixture.accepts('digest', digest(proxy_fixture.PASSWORD), target, 'n2'))
        self.assertTrue(proxy_fixture.accepts('none', None, target, 'n1'))
        self.assertFalse(proxy_fixture.accepts('none', basic(proxy_fixture.PASSWORD), target, 'n1'))

    def invoke_hook(self, directory, mode, password, username=auth_fixture.USERNAME):
        credentials, reason = directory / 'credentials', directory / 'reason'
        credentials.write_text(f'{username}\n{password}\n')
        reason.write_text('')
        result = subprocess.run([sys.executable, str(Path(auth_fixture.__file__)), str(directory), mode, str(credentials)],
                                env={**os.environ, 'script_type': 'user-pass-verify', 'auth_failed_reason_file': str(reason)},
                                capture_output=True, text=True, timeout=3)
        self.assertEqual(result.stdout, '')
        if password:
            self.assertNotIn(password, result.stderr)
        return result.returncode, reason.read_text(), json.loads((directory / 'state.json').read_text())

    def test_server_hook_static_vectors_accept_once_and_reject_bad_credentials(self):
        # Fixed protocol vector independent of the hook's encoder.
        packed = 'SCRV1:ZXBoZW1lcmFsLWxhYi1wYXNzd29yZA==:MTIzNDU2'
        for password, username, accepted in ((packed, auth_fixture.USERNAME, True),
                                               (packed, 'wrong-user', False),
                                               ('SCRV1:ZXBoZW1lcmFsLWxhYi1wYXNzd29yZA==:YmFk', auth_fixture.USERNAME, False),
                                               (auth_fixture.PASSWORD, auth_fixture.USERNAME, False),
                                               ('SCRV1:!invalid!:MTIzNDU2', auth_fixture.USERNAME, False)):
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory(dir=self.directory) as temporary:
                directory = Path(temporary) / 'auth'
                auth_fixture.initialize(directory)
                code, reason, state = self.invoke_hook(directory, 'static', password, username)
                self.assertEqual(code, 0 if accepted else 1)
                self.assertEqual(reason, '')
                self.assertEqual(state['accepted'], int(accepted))
                self.assertEqual(self.invoke_hook(directory, 'static', packed)[0], 1)

    def test_server_hook_dynamic_ack_and_multiple_rounds_have_one_use_cookies(self):
        for mode, rounds in (('dynamic', 1), ('ack', 1), ('rounds', 2)):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(dir=self.directory) as temporary:
                directory = Path(temporary) / 'auth'
                auth_fixture.initialize(directory)
                code, reason, state = self.invoke_hook(directory, mode, auth_fixture.PASSWORD)
                previous = None
                for round_number in range(1, rounds + 1):
                    self.assertEqual(code, 1)
                    marker, flags, cookie, username, prompt = reason.split(':', 4)
                    self.assertEqual(marker, 'CRV1')
                    self.assertEqual(flags, '' if mode == 'ack' else ('R,E' if mode == 'rounds' else 'R'))
                    self.assertEqual(username, 'bWFzdGVydnBuLWxhYi11c2Vy')
                    self.assertEqual(prompt, auth_fixture.ACK_PROMPT if mode == 'ack' else auth_fixture.PROMPT)
                    self.assertEqual(state['round'], round_number)
                    self.assertNotEqual(cookie, previous)
                    reply = f'CRV1::{cookie}::' + ('' if mode == 'ack' else auth_fixture.RESPONSE)
                    code, reason, state = self.invoke_hook(directory, mode, reply)
                    previous = cookie
                self.assertEqual(code, 0)
                self.assertEqual(reason, '')
                self.assertEqual(state['calls'], rounds + 1)
                self.assertEqual(state['initial'], 1)
                self.assertEqual(state['replies'], rounds)
                self.assertEqual(state['accepted'], 1)
                self.assertEqual(state['cookie'], '')
                self.assertEqual(self.invoke_hook(directory, mode, reply)[0], 1)

    def test_server_hook_bad_reply_consumes_challenge_and_invalid_input_fails_closed(self):
        for wrong in ('bad-code', 'foreign-cookie', 'initial-password'):
            with self.subTest(wrong=wrong), tempfile.TemporaryDirectory(dir=self.directory) as temporary:
                directory = Path(temporary) / 'auth'
                auth_fixture.initialize(directory)
                _, _, state = self.invoke_hook(directory, 'dynamic', auth_fixture.PASSWORD)
                valid = f'CRV1::{state["cookie"]}::{auth_fixture.RESPONSE}'
                reply = {'bad-code': f'CRV1::{state["cookie"]}::incorrect',
                         'foreign-cookie': f'CRV1::foreign::{auth_fixture.RESPONSE}',
                         'initial-password': auth_fixture.PASSWORD}[wrong]
                code, reason, state = self.invoke_hook(directory, 'dynamic', reply)
                self.assertEqual(code, 1)
                self.assertEqual(reason, '')
                self.assertEqual(state['rejected'], 1)
                self.assertEqual(state['cookie'], '')
                self.assertEqual(self.invoke_hook(directory, 'dynamic', valid)[0], 1)
        for invalid in ('x' * 8193, 'line\nbreak', 'has\0nul'):
            with tempfile.TemporaryDirectory(dir=self.directory) as temporary:
                directory = Path(temporary) / 'auth'
                auth_fixture.initialize(directory)
                code, reason, state = self.invoke_hook(directory, 'dynamic', invalid)
                self.assertEqual(code, 1)
                self.assertEqual(reason, '')
                self.assertEqual(state['phase'], 'new')

    def test_tunnel_verification_uses_explicit_full_or_split_scope(self):
        journal = self.directory / 'journal.json'
        journal.write_text(json.dumps({'version': 8, 'interfaceIndex': 42, 'deviceId': '00000000-0000-0000-0000-000000000001'}))
        def capture(*args):
            if 'link' in args:
                return [{'ifname': 'mvpt-fixture', 'ifindex': 42}]
            return [] if 'main' in args else [{'dev': 'mvpt-fixture'}]
        for full in (False, True):
            with mock.patch.object(session, 'JOURNAL', journal), mock.patch.object(session, 'capture', side_effect=capture), \
                 mock.patch.object(session, 'run', return_value=mock.Mock(returncode=0)), \
                 mock.patch.object(session, 'ping') as ping, mock.patch.object(session, 'query'), \
                 mock.patch.object(session, 'counter', return_value=0), \
                 mock.patch.object(session, 'no_plaintext') as observer:
                self.assertEqual(session.verify_live_tunnel(mock.Mock(), [[], [], [], []], full, dns_before=7), (0x6D000001, 42))
                observer.assert_called_once_with(7)
                for address in session.UNDERLAY:
                    # Full routing reaches the underlay through the TUN; split uses lan0.
                    if full:
                        ping.assert_any_call(address, interface='mvpt-fixture')
                    else:
                        ping.assert_any_call(address)
        with mock.patch.object(session, 'JOURNAL', journal), mock.patch.object(session, 'capture', side_effect=capture), \
             mock.patch.object(session, 'run', return_value=mock.Mock(returncode=0)), \
             mock.patch.object(session, 'ping'), mock.patch.object(session, 'query'), \
             mock.patch.object(session, 'counter', side_effect=[0, 1]), \
             mock.patch.object(session, 'no_plaintext'), \
             self.assertRaisesRegex(RuntimeError, 'underlay traffic onto lan0'):
            session.verify_live_tunnel(mock.Mock(), [[], [], [], []], True, dns_before=7)

    def test_a_failed_tunnel_check_keeps_its_own_error(self):
        failure = RuntimeError('the check failed')
        for work, saved in ((None, 0), (self.directory, 1)):
            with self.subTest(work=work), mock.patch.object(session, 'check_live_tunnel', side_effect=failure), \
                 mock.patch.object(session.lab_evidence, 'save', side_effect=LookupError('no evidence')) as save, \
                 mock.patch('sys.stderr', new_callable=io.StringIO) as printed:
                with self.assertRaises(RuntimeError) as raised:
                    session.verify_live_tunnel(mock.Mock(), [], True, work=work)
                self.assertIs(raised.exception, failure)
                self.assertEqual(save.call_count, saved)
                self.assertEqual('no evidence' in printed.getvalue(), bool(saved))

    def test_private_ipc_driver_handles_new_rounds_and_cancellation(self):
        session_id = '00000000-0000-0000-0000-000000000010'
        for outcome in ('graceful', 'cancel'):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory(dir=self.directory) as temporary:
                directory = Path(temporary)
                auth_fixture.initialize(directory / 'authentication')
                (directory / 'authentication/state.json').write_text('{"cookie":"native-only-test-cookie"}')
                snapshots, replies = [], []
                expected_answers = []
                for number in range(1, 2 if outcome == 'cancel' else 3):
                    pending = {'session': {'id': session_id}, 'phase': 'awaitingAuthentication',
                               'sequence': str(number * 2), 'protection': 'blocking', 'cleanupRequired': False, 'retryCount': 0}
                    prompt = {'sessionId': session_id, 'challengeId': f'00000000-0000-0000-0000-{number:012d}',
                              'prompt': auth_fixture.PROMPT, 'echo': True, 'responseRequired': True, 'expiresInMillis': 100000}
                    snapshots += [pending, pending, pending,
                                  {**pending, 'phase': 'disconnected' if outcome == 'cancel' else 'authenticating',
                                   'sequence': str(number * 2 + 1)}]
                    replies += [{'closed': True}, {'closed': True}, {'response': {'Ok': prompt}},
                                {'response': {'Ok': {**prompt, 'expiresInMillis': 99000}}},
                                {'closed': True}, {'closed': True}, {'response': {'Err': 'staleChallenge'}},
                                {'response': {'Err': 'staleSession'}}, {'response': {'Ok': {'connection': pending}}}]
                    answer = {'type': 'answerAuthentication', 'sessionId': session_id,
                              'challengeId': prompt['challengeId'], 'response': auth_fixture.RESPONSE}
                    expected_answers.append(answer)
                    if outcome == 'cancel':
                        replies.append({'response': {'Err': 'staleSession'}})
                with mock.patch.object(session, 'ipc_status', side_effect=snapshots) as status, \
                     mock.patch.object(session, 'ipc_request', side_effect=replies) as ipc, \
                     mock.patch.object(session, 'verify_blocked_bootstrap') as blocked:
                    result = session.authentication_exchange(mock.Mock(), directory, [], session_id, 'rounds', outcome, dns_before=7)
                self.assertEqual(status.call_count, len(snapshots))
                self.assertEqual(ipc.call_count, len(replies))
                self.assertEqual(blocked.call_count, len(expected_answers))
                self.assertTrue(all(call == mock.call([], 7) for call in blocked.call_args_list))
                if outcome == 'cancel':
                    self.assertIsNone(result)
                    self.assertEqual(ipc.call_args_list[-2], mock.call(1000, {'type': 'disconnect', 'sessionId': session_id}))
                    self.assertEqual(ipc.call_args_list[-1], mock.call(1000, expected_answers[0]))
                else:
                    self.assertEqual(result, expected_answers[-1])
                    self.assertEqual(ipc.call_args_list[8], mock.call(1000, expected_answers[0]))
                    self.assertEqual(ipc.call_args_list[15], mock.call(1000, {**expected_answers[1], 'challengeId': expected_answers[0]['challengeId']}))
                    self.assertEqual(ipc.call_args_list[17], mock.call(1000, expected_answers[1]))

    def test_event_reader_waits_for_complete_lines_and_rejects_unexpected_output(self):
        log = self.directory / 'events.log'
        log.write_text('{"event":"transport-approval-queued"}\n{"event":"tun-approval')
        self.assertEqual(session.events(log), ['transport-approval-queued'])
        for value in ({'event': 'connected'}, {'event': 'tun-approval-queued', 'profile': 'unexpected'}):
            log.write_text(json.dumps(value) + '\n')
            with self.assertRaises(RuntimeError):
                session.events(log)
        log.write_bytes(b'x' * 65537)
        with self.assertRaises(RuntimeError):
            session.events(log)

    def test_spawned_child_has_parent_death_signal_and_is_joined_on_stop(self):
        log = self.directory / 'child.log'
        code = '''import ctypes, time
libc = ctypes.CDLL(None)
value = ctypes.c_int()
assert libc.prctl(2, ctypes.byref(value), 0, 0, 0) == 0
print(value.value, flush=True)
time.sleep(30)
'''
        child = session.start([sys.executable, '-c', code], log)
        try:
            session.wait_for(child, lambda: bool(log.read_text()), seconds=3)
            self.assertEqual(int(log.read_text()), signal.SIGKILL)
        finally:
            session.stop(child)
        self.assertEqual(child.returncode, -signal.SIGTERM)

    def test_lifecycle_events_require_protection_before_connected(self):
        log = self.directory / 'lifecycle.log'
        value = {'event': 'connection', 'snapshot': {'phase': 'connected', 'protection': 'enforcing', 'cleanupRequired': True}}
        log.write_text(json.dumps(value) + '\n{"event":"stopped"}\n')
        self.assertEqual(session.events(log, lifecycle=True), ['connected', 'stopped'])
        # Connected owns resources until reconciliation, so cleanupRequired must stay true.
        for change in ({'protection': 'off'}, {'cleanupRequired': False}, {'phase': 'unexpected'}):
            invalid = {'event': 'connection', 'snapshot': {**value['snapshot'], **change}}
            log.write_text(json.dumps(invalid) + '\n')
            with self.assertRaises(RuntimeError):
                session.events(log, lifecycle=True)
        log.write_text('{"event":"transport-approval-queued"}\n')
        with self.assertRaises(RuntimeError):
            session.events(log, lifecycle=True)
        log.write_bytes(b'x' * 1048577)
        with self.assertRaises(RuntimeError):
            session.events(log, lifecycle=True)
        value['snapshot'] = {'phase': 'awaitingAuthentication', 'protection': 'blocking', 'cleanupRequired': False}
        log.write_text(json.dumps(value) + '\n')
        self.assertEqual(session.events(log, lifecycle=True), ['awaitingAuthentication'])
        value['snapshot']['protection'] = 'off'
        log.write_text(json.dumps(value) + '\n')
        with self.assertRaises(RuntimeError):
            session.events(log, lifecycle=True)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: python3 scripts/linux/test_openvpn_session.py path/to/libmastervpn_openvpn.so')
    os.environ['MASTERVPN_OPENVPN_LIBRARY'] = str(Path(sys.argv.pop()).resolve(strict=True))
    unittest.main()
