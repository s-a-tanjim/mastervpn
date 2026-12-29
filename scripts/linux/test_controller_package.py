#!/usr/bin/env python3
"""Rootless archive and maintainer-policy checks; no installation or system bus."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

import build_controller_package as package


def archive(path, flag):
    data = subprocess.run(['dpkg-deb', flag, str(path)], check=True, capture_output=True, timeout=30).stdout
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as source:
        return {member.name.removeprefix('./'): (member, source.extractfile(member).read() if member.isfile() else None)
                for member in source}


class Version(unittest.TestCase):
    def test_a_build_id_makes_a_newer_version_and_a_release_has_none(self):
        self.assertEqual(package.package_version('1.2.3', 'net2'), '1.2.3~net2')
        builds = [package.package_version('1.2.3', 'net2', build) for build in ('1795046400.0ab1', '1795046500.fe01')]
        for older, newer in zip(['1.2.3~net2', *builds], [*builds, '1.2.3']):
            subprocess.run(['dpkg', '--compare-versions', older, 'lt', newer], check=True)
        for bad in ('', 'a b', 'x\nEssential: yes', '1-2'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                package.package_version('1.2.3', 'net2', bad)


@unittest.skipUnless('MASTERVPN_NETWORK_CONTROLLER_BINARY' in os.environ
                     and 'MASTERVPN_OPENVPN_LIBRARY' in os.environ,
                     'Set MASTERVPN_NETWORK_CONTROLLER_BINARY and MASTERVPN_OPENVPN_LIBRARY.')
class NetworkArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='mastervpn-network-package-tests-')
        cls.directory = Path(cls.temporary.name)
        cls.binary = Path(os.environ['MASTERVPN_NETWORK_CONTROLLER_BINARY']).resolve(strict=True)
        cls.library = Path(os.environ['MASTERVPN_OPENVPN_LIBRARY']).resolve(strict=True)
        cls.output = cls.directory / 'network.deb'
        cls.info = package.build(cls.binary, cls.output, 1795046400, cls.library)
        cls.control = archive(cls.output, '--ctrl-tarfile')
        cls.files = archive(cls.output, '--fsys-tarfile')

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_controller_library_and_networking_unit_are_installed_together(self):
        self.assertEqual(self.info['networkProtocols'], ['WireGuard', 'OpenVPN'])
        library, contents = self.files['usr/lib/mastervpn/libmastervpn_openvpn.so']
        self.assertEqual((library.mode, library.uid, library.gid), (0o644, 0, 0))
        self.assertEqual(hashlib.sha256(contents).hexdigest(), self.info['openvpnLibrarySha256'])
        unit = self.files['usr/lib/systemd/system/mastervpn.service'][1].decode()
        self.assertIn('ExecStart=/usr/lib/mastervpn/mastervpn-service serve-network\n', unit)
        # After every crash, however many.
        for setting in ('StartLimitIntervalSec=0', 'Restart=on-failure', 'RestartSec=2'):
            self.assertIn(f'\n{setting}\n', unit)
        self.assertNotIn('EnvironmentFile', unit)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE CAP_NET_BIND_SERVICE CAP_NET_RAW '
                      'CAP_SETUID CAP_SETGID CAP_KILL CAP_BPF CAP_SETPCAP\n', unit)
        # With it systemd takes CAP_SETUID, which starting openconnect needs.
        self.assertNotIn('\nUser=', unit)
        self.assertIn('DeviceAllow=/dev/net/tun rw', unit)
        self.assertIn('DeviceAllow=/dev/ppp rw', unit)
        self.assertIn('SystemCallArchitectures=native\n', unit)
        self.assertIn('SystemCallErrorNumber=EPERM\n', unit)
        self.assertIn('SystemCallFilter=~@clock @cpu-emulation @debug @module @mount @obsolete @raw-io @reboot @swap\n',
                      unit)
        self.assertIn('StateDirectory=mastervpn\nStateDirectoryMode=0700\n', unit)
        lockdown = self.files['usr/lib/systemd/system/mastervpn-lockdown.service']
        self.assertEqual((lockdown[0].mode, lockdown[0].uid, lockdown[0].gid), (0o644, 0, 0))
        boot = lockdown[1].decode()
        self.assertIn('ExecStart=/usr/lib/mastervpn/mastervpn-service lockdown restore\n', boot)
        self.assertIn('DefaultDependencies=no\n', boot)
        self.assertIn('Before=network-pre.target', boot)
        self.assertIn('CapabilityBoundingSet=CAP_NET_ADMIN\n', boot)
        self.assertNotIn('\nUser=', boot)
        hook =self.files['usr/lib/mastervpn/remote-hook'][0]
        self.assertEqual((hook.mode, hook.uid, hook.gid), (0o755, 0, 0))
        for name in package.REMOTE_HOOK_LINKS:
            link = self.files[f'usr/lib/mastervpn/{name}'][0]
            self.assertTrue(link.issym())
            self.assertEqual(link.linkname, 'remote-hook')
        report = self.files[f'usr/lib/mastervpn/{package.OPENCONNECT_REPORT}'][0]
        self.assertTrue(report.issym())
        self.assertEqual(report.linkname, 'mastervpn-service')
        # The user openconnect runs as exists before the controller starts.
        users = self.files['usr/lib/sysusers.d/mastervpn.conf'][1].decode()
        engine = (package.ROOT / 'crates/service/src/wireguard/remote/openconnect.rs').read_text()
        self.assertIn('\nu mastervpn-openconnect - ', users)
        self.assertIn('const USER: &str = "mastervpn-openconnect";', engine)
        postinst = self.control['postinst'][1].decode()
        self.assertLess(postinst.index('systemd-sysusers mastervpn.conf'), postinst.index('\n        start_service\n'))
        control = self.control['control'][1].decode()
        self.assertIn('Package: mastervpn-controller\n', control)
        for relation in ('Conflicts', 'Replaces'):
            self.assertIn(f'{relation}: mastervpn, mastervpn-controller-dev\n', control)
        self.assertIn('Suggests: charon-systemd, ', control)
        self.assertIn('xl2tpd, ppp, pptp-linux, openconnect\n', control)
        self.assertNotIn('Recommends:', control)
        for dependency in ('wireguard-tools', 'nftables', 'systemd-resolved', 'polkitd', 'liblz4'):
            self.assertIn(dependency, control)

    def test_polkit_decides_access_with_no_uid_to_configure(self):
        policy = self.files[f'usr/share/polkit-1/actions/{package.POLICY}']
        self.assertEqual(policy[0].mode, 0o644)
        text = policy[1].decode()
        self.assertIn('<action id="app.mastervpn.network-control">', text)
        self.assertIn('<allow_active>yes</allow_active>', text)
        self.assertIn('<allow_any>auth_admin_keep</allow_any>', text)
        # The policy id must be the one the controller asks polkit about.
        source = (package.ROOT / 'crates/service/src/linux/polkit.rs').read_text()
        self.assertIn('pub const ACTION: &str = "app.mastervpn.network-control";', source)
        self.assertNotIn('etc/mastervpn/controller.env', self.files)
        self.assertNotIn('conffiles', self.control)
        # Editing this computer's connections always takes an administrator
        # at the active local session.
        edit = text[text.index('<action id="app.mastervpn.host-network">'):]
        for default in ('<allow_any>no<', '<allow_inactive>no<', '<allow_active>auth_admin_keep<'):
            self.assertIn(default, edit)
        self.assertIn('const HOST_ACTION: &str = "app.mastervpn.host-network";', source)
        desktop = (package.ROOT / 'apps/desktop/src-tauri/src/host_edit.rs').read_text()
        self.assertIn('const ACTION: &str = "app.mastervpn.host-network";', desktop)

    def test_maintainer_scripts_start_the_service_and_stop_it_only_when_idle(self):
        for name in package.SCRIPTS:
            subprocess.run(['sh', '-n'], input=self.control[name][1], check=True, timeout=3)
        postinst = self.control['postinst'][1].decode()
        self.assertIn('deb-systemd-helper --quiet was-enabled mastervpn.service', postinst)
        self.assertIn('\n        start_service\n', postinst)
        prerm = self.control['prerm'][1].decode()
        body = prerm[prerm.index('case "${1:-}" in'):]
        self.assertLess(body.index('stop_idle_service /run'), body.index('begin_maintenance /run'))
        # The command takes the startup lock, which begin_maintenance then holds.
        self.assertLess(body.index('stop_idle_service /run'), body.index('revert_unkept_network_change '))
        self.assertLess(body.index('revert_unkept_network_change '), body.index('begin_maintenance /run'))
        # Removal turns lockdown off once nothing can start the controller again.
        self.assertLess(body.index('begin_maintenance /run'),
                        body.index('/usr/lib/mastervpn/mastervpn-service lockdown off --offline'))
        self.assertIn('deb-systemd-helper enable mastervpn-lockdown.service', postinst)

    def test_library_with_another_abi_version_is_refused(self):
        with mock.patch.object(package, 'expected_engine_abi', return_value=package.expected_engine_abi() + 1), \
                self.assertRaisesRegex(ValueError, 'ABI version'):
            package.build(self.binary, self.directory / 'refused.deb', 1795046400, self.library)
        self.assertFalse((self.directory / 'refused.deb').exists())

    def test_controller_without_origin_runpath_is_refused(self):
        copied = self.directory / 'relinked'
        shutil.copyfile(self.binary, copied)
        copied.chmod(0o755)
        subprocess.run(['patchelf', '--set-rpath', '/opt/elsewhere', str(copied)], check=True)
        with self.assertRaisesRegex(ValueError, 'MASTERVPN_OPENVPN_RPATH'):
            package.build(copied, self.directory / 'refused.deb', 1795046400, self.library)
        self.assertFalse((self.directory / 'refused.deb').exists())


class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix='mastervpn-package-tests-')
        cls.directory = Path(cls.temporary.name)
        cls.binary = Path(os.environ['MASTERVPN_CONTROLLER_BINARY']).resolve(strict=True)
        cls.output = cls.directory / 'first.deb'
        cls.info = package.build(cls.binary, cls.output, 1795046400)
        cls.control = archive(cls.output, '--ctrl-tarfile')
        cls.files = archive(cls.output, '--fsys-tarfile')

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_archive_contents_ownership_permissions_and_library_dependencies(self):
        files = {name for name, (entry, _) in self.files.items() if entry.isfile()}
        self.assertEqual(files, {'usr/lib/mastervpn/mastervpn-service', 'usr/lib/systemd/system/mastervpn.service',
                                'etc/mastervpn/controller.env', 'usr/share/doc/mastervpn-controller-dev/README',
                                'usr/share/doc/mastervpn-controller-dev/build-info.json'})
        for entry, _ in self.files.values():
            self.assertEqual((entry.uid, entry.gid), (0, 0))
            self.assertFalse(entry.issym() or entry.islnk())
            self.assertEqual(entry.mtime, 1795046400)
        self.assertEqual(self.files['etc/mastervpn/controller.env'][0].mode, 0o600)
        self.assertEqual(self.files['usr/lib/mastervpn/mastervpn-service'][0].mode, 0o755)
        for name in package.SCRIPTS:
            entry, script = self.control[name]
            self.assertEqual(entry.mode, 0o755)
            self.assertTrue(script.startswith(b'#!/bin/sh\nset -eu\n'))
            subprocess.run(['sh', '-n'], input=script, check=True, timeout=3)
        control = self.control['control'][1].decode()
        self.assertIn('Package: mastervpn-controller-dev\n', control)
        self.assertIn('Version: ' + self.info['version'] + '~' + package.REVISION + '\n', control)
        self.assertRegex(control, r'Depends: .*libc6 \(>= [0-9.]+\)')
        self.assertIn('systemd, init-system-helpers (>= 1.54)', control)
        self.assertIn('Pre-Depends: util-linux\n', control)
        self.assertEqual(self.control['conffiles'][1], b'/etc/mastervpn/controller.env\n')
        unit = self.files['usr/lib/systemd/system/mastervpn.service'][1].decode()
        self.assertIn('ExecStart=/usr/lib/mastervpn/mastervpn-service serve --allow-uid ${MASTERVPN_ALLOWED_UID}\n', unit)
        self.assertIn('CapabilityBoundingSet=\n', unit)
        self.assertNotIn('\nUser=', unit)
        self.assertIn('PrivateDevices=yes\n', unit)
        self.assertIn('RuntimeDirectoryPreserve=yes\n', unit)
        self.assertNotIn('serve-lab', unit)
        self.assertTrue(self.files['etc/mastervpn/controller.env'][1].endswith(b'MASTERVPN_ALLOWED_UID=\n'))

    def test_payload_identity_checksums_and_build_info_match_input(self):
        payload = self.files['usr/lib/mastervpn/mastervpn-service'][1]
        self.assertEqual(hashlib.sha256(payload).hexdigest(), self.info['binarySha256'])
        self.assertEqual(payload, self.binary.read_bytes())
        info = json.loads(self.files['usr/share/doc/mastervpn-controller-dev/build-info.json'][1])
        actual = json.loads(package.run(str(self.binary), '--build-info'))
        for key, value in actual.items():
            self.assertEqual(info[key], value)
        self.assertEqual(info['serveMode'], 'readOnly')
        for line in self.control['md5sums'][1].decode().splitlines():
            checksum, name = line.split('  ')
            self.assertEqual(hashlib.md5(self.files[name][1]).hexdigest(), checksum)

    def test_identical_inputs_produce_identical_archive(self):
        second = self.directory / 'second.deb'
        package.build(self.binary, second, 1795046400)
        self.assertEqual(self.output.read_bytes(), second.read_bytes())

    def test_existing_output_and_symlink_are_never_replaced(self):
        existing = self.directory / 'existing.deb'
        existing.write_bytes(b'keep existing artifact')
        dangling = self.directory / 'dangling.deb'
        dangling.symlink_to('absent')
        for path in (existing, dangling):
            with self.assertRaisesRegex(ValueError, 'replace'):
                package.build(self.binary, path, 0)
        self.assertEqual(existing.read_bytes(), b'keep existing artifact')
        self.assertTrue(dangling.is_symlink())
        self.assertFalse((self.directory / 'absent').exists())

    def test_invalid_timestamp_and_non_native_input_leave_no_artifact(self):
        output = self.directory / 'invalid.deb'
        for epoch in (-1, 2**32):
            with self.assertRaisesRegex(ValueError, 'timestamp'):
                package.build(self.binary, output, epoch)
        invalid = self.directory / 'invalid-executable'
        invalid.write_bytes(b'not an ELF executable')
        with self.assertRaisesRegex(ValueError, 'native Linux'):
            package.build(invalid, output, 0)
        self.assertFalse(output.exists())

    def test_mismatched_build_metadata_is_rejected_before_staging(self):
        architecture = package.run('dpkg', '--print-architecture')
        valid = json.loads(package.run(str(self.binary), '--build-info'))
        output = self.directory / 'mismatched.deb'
        for info in ([], {**valid, 'version': '0.0.0'}, {**valid, 'serveMode': 'networking'},
                     {**valid, 'protocolVersion': True}, {**valid, 'unknown': 'field'},
                     {**valid, 'maintenanceProtocol': 0}, {**valid, 'maintenanceProtocol': True},
                     {key: value for key, value in valid.items() if key != 'maintenanceProtocol'}):
            with self.subTest(info=info), mock.patch.object(package, 'run', side_effect=[architecture, json.dumps(info)]), \
                 self.assertRaisesRegex(ValueError, 'identity'):
                package.build(self.binary, output, 0)
        self.assertFalse(output.exists())

    def test_chrootless_execution_refuses_before_accessing_host_state(self):
        for name in package.SCRIPTS:
            script = self.directory / name
            script.write_bytes(self.control[name][1])
            result = subprocess.run(['sh', str(script), 'invalid-mode'], capture_output=True, text=True,
                                    timeout=3, env={**os.environ, 'DPKG_ROOT': str(self.directory / 'image')})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stderr, 'Chrootless controller installation is unsupported.\n')
        self.assertFalse((self.directory / 'image').exists())


class Maintenance(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='mastervpn-maintenance-tests-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.root = self.directory / 'root'
        self.root.mkdir()
        self.log = self.directory / 'calls'
        self.commands = self.directory / 'commands'
        self.commands.mkdir()
        for name in ('systemctl', 'deb-systemd-helper'):
            command = self.commands / name
            command.write_text('#!/bin/sh\nprintf "%s %s\\n" "${0##*/}" "$*" >> "$TEST_LOG"\n'
                               'if [ "$1" = show ]; then printf "%s\\n" "$TEST_STATE"; exit "$TEST_RESULT"; fi\n'
                               # A connection that starts while the controller is being stopped.
                               'if [ "$1" = stop ] && [ -n "${TEST_ON_STOP:-}" ]; then printf x > "$TEST_ON_STOP"; fi\n')
            command.chmod(0o755)
        self.env = {**os.environ, 'PATH': str(self.commands) + ':' + os.environ['PATH'],
                    'TEST_LOG': str(self.log), 'TEST_STATE': 'inactive', 'TEST_RESULT': '0'}
        self.source = (package.ROOT / 'packaging/linux/maintenance.sh').read_text()
        # Never this computer's own package database.
        self.owned_by('')

    def shell(self, source, *args):
        return subprocess.run(['sh', '-eu', '-c', self.source + '\n' + source, 'policy', *map(str, args)],
                              capture_output=True, text=True, timeout=15, env=self.env)

    def test_stopped_policy_refuses_runtime_state_even_dangling_links(self):
        self.assertEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        for name in ('mastervpn', 'mastervpn-wireguard-lab', 'mastervpn-openvpn-transport-lab',
                     'mastervpn-remote-access-lab'):
            path = self.root / name
            for symlink in (False, True):
                with self.subTest(name=name, symlink=symlink):
                    if symlink:
                        path.symlink_to('missing-runtime')
                    else:
                        path.mkdir()
                        (path / 'device.json').write_text('preserve recovery evidence')
                    result = self.shell('require_stopped "$1"', self.root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('runtime state remains', result.stderr)
                    if symlink:
                        self.assertTrue(path.is_symlink())
                        path.unlink()
                    else:
                        self.assertEqual((path / 'device.json').read_text(), 'preserve recovery evidence')
                        (path / 'device.json').unlink()
                        path.rmdir()
        self.assertFalse(self.log.exists())

    def test_idle_system_journals_pass_but_owned_networking_refuses(self):
        runtime = self.root / 'mastervpn'
        runtime.mkdir()
        for journal in ('wireguard', 'openvpn', 'remote-access'):
            path = runtime / journal
            path.mkdir(mode=0o700)
            (path / 'device.lock').write_text('')
        self.assertEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        for journal in ('wireguard', 'openvpn', 'remote-access'):
            for evidence in ('device.json', 'device.pending', 'unexpected'):
                with self.subTest(journal=journal, evidence=evidence):
                    record = runtime / journal / evidence
                    record.write_text('preserve recovery evidence')
                    result = self.shell('require_stopped "$1"', self.root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('still owns networking', result.stderr)
                    self.assertEqual(record.read_text(), 'preserve recovery evidence')
                    record.unlink()
        moved = runtime / 'openvpn'
        moved.rename(runtime / 'elsewhere')
        moved.symlink_to('elsewhere')
        self.assertNotEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        self.assertTrue(moved.is_symlink())

    def test_used_password_entries_stop_no_package_change(self):
        # The names the controller uses (host_network/mod.rs, grants.rs).
        source = package.ROOT / 'crates/service/src/host_network'
        self.assertIn('"/run/mastervpn/host-network"', (source / 'mod.rs').read_text())
        self.assertIn('const SPENT: &str = "spent.json";', (source / 'grants.rs').read_text())
        entries = self.root / 'mastervpn/host-network'
        entries.mkdir(parents=True, mode=0o700)
        for name in (None, 'spent.json', 'spent.json.new'):
            with self.subTest(name=name):
                if name:
                    (entries / name).write_text('[]')
                self.assertEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        for name, kind in (('unexpected', 'file'), ('.hidden', 'file'), ('directory', 'dir'), ('link', 'link')):
            with self.subTest(name=name):
                path = entries / name
                {'file': path.touch, 'dir': path.mkdir, 'link': lambda path=path: path.symlink_to('spent.json')}[kind]()
                self.assertNotEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
                path.rmdir() if kind == 'dir' else path.unlink()
        entries.rename(self.root / 'elsewhere')
        entries.symlink_to(self.root / 'elsewhere')
        self.assertNotEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)

    def test_remote_access_journal_may_keep_session_directories_only(self):
        # The names the controller uses (deployment.rs, remote.rs).
        source = package.ROOT / 'crates/service/src/wireguard'
        self.assertIn('Self::System => "/run/mastervpn/remote-access",', (source / 'deployment.rs').read_text())
        self.assertIn('root.join(format!("s{}", id.simple()))', (source / 'remote.rs').read_text())
        journal = self.root / 'mastervpn/remote-access'
        journal.mkdir(parents=True, mode=0o700)
        (journal / 'device.lock').write_text('')
        session = journal / ('s' + '0123456789abcdef' * 2)
        session.mkdir(mode=0o700)
        (session / 'charon.conf').write_text('')
        self.assertEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        evidence = [('device.json', 'file'), ('device.pending', 'file'), ('unexpected', 'file'),
                    ('s' + 'f' * 32, 'file'), ('s' + 'F' * 32, 'dir'), ('s' + 'f' * 31, 'dir'),
                    ('s' + 'f' * 33, 'dir'), ('t' + 'f' * 32, 'dir'), ('.s' + 'f' * 32, 'dir'),
                    ('s' + 'e' * 32, 'link')]
        for name, kind in evidence:
            with self.subTest(name=name, kind=kind):
                path = journal / name
                if kind == 'file':
                    path.write_text('preserve recovery evidence')
                elif kind == 'dir':
                    path.mkdir()
                else:
                    path.symlink_to(session.name, target_is_directory=True)
                result = self.shell('require_stopped "$1"', self.root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('still owns networking', result.stderr)
                if kind == 'file':
                    self.assertEqual(path.read_text(), 'preserve recovery evidence')
                if kind == 'dir':
                    path.rmdir()
                else:
                    path.unlink()
        self.assertEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        (journal / 'device.lock').unlink()
        (journal / 'device.lock').symlink_to('elsewhere')
        self.assertNotEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)

    def test_upgrades_stop_only_an_idle_controller_and_restart_it_if_a_connection_raced(self):
        (self.root / 'systemd/system').mkdir(parents=True)
        journal = self.root / 'mastervpn/openvpn'
        journal.mkdir(parents=True, mode=0o700)
        (journal / 'device.lock').write_text('')
        calls = lambda: self.log.read_text().splitlines() if self.log.exists() else []
        self.assertEqual(self.shell('stop_idle_service "$1"', self.root).returncode, 0)
        self.assertEqual(calls(), ['systemctl stop mastervpn.service'])
        self.log.unlink()
        # Connected: refuse without stopping, which would leave the Internet blocked.
        (journal / 'device.json').write_text('owned')
        result = self.shell('stop_idle_service "$1"', self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('still owns networking', result.stderr)
        self.assertEqual(calls(), [])
        (journal / 'device.json').unlink()
        # A connection started during the stop: refuse and start the controller again.
        self.env['TEST_ON_STOP'] = str(journal / 'device.json')
        result = self.shell('stop_idle_service "$1"', self.root)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls(), ['systemctl stop mastervpn.service', 'systemctl start mastervpn.service'])

    def test_live_manager_must_confirm_stopped_including_failed_queries(self):
        (self.root / 'systemd/system').mkdir(parents=True)
        for state in ('inactive', 'failed', 'active', 'activating', 'deactivating', '', 'inactive\nactive'):
            with self.subTest(state=state):
                self.env['TEST_STATE'] = state
                result = self.shell('require_stopped "$1"', self.root)
                self.assertEqual(result.returncode == 0, state in ('inactive', 'failed'))
        self.env.update(TEST_STATE='inactive', TEST_RESULT='1')
        self.assertNotEqual(self.shell('require_stopped "$1"', self.root).returncode, 0)
        self.assertTrue(all(line == 'systemctl show --property=ActiveState --value mastervpn.service'
                            for line in self.log.read_text().splitlines()))

    def test_first_install_refuses_manual_files_without_removing_them(self):
        self.assertEqual(self.shell('require_no_manual_install "$1"', self.root).returncode, 0)
        for name in ('usr/lib/mastervpn/mastervpn-service', 'etc/systemd/system/mastervpn.service',
                     'etc/systemd/system/mastervpn.service.d'):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to('missing-manual-install')
            self.assertNotEqual(self.shell('require_no_manual_install "$1"', self.root).returncode, 0)
            self.assertTrue(path.is_symlink())
            path.unlink()

    def owned_by(self, answer):
        """What dpkg-query says about the controller's path; empty for no owner."""
        query = self.commands / 'dpkg-query'
        query.write_text('#!/bin/sh\n[ -n "%s" ] || exit 1\nprintf "%%s: %%s\\n" "%s" "$2"\n' % (answer, answer))
        query.chmod(0o755)

    def test_a_package_switch_passes_files_and_masks_the_packages_left(self):
        check = 'require_no_manual_install "$1"'
        binary = self.root / 'usr/lib/mastervpn/mastervpn-service'
        binary.parent.mkdir(parents=True)
        binary.write_text('controller')
        for owner, accepted in (('mastervpn', True), ('mastervpn-controller', True),
                                ('mastervpn-controller-dev', True), ('', False), ('another-package', False),
                                ('mastervpn-controller, another-package', False)):
            with self.subTest(owner=owner):
                self.owned_by(owner)
                self.assertEqual(self.shell(check, self.root).returncode == 0, accepted)
        binary.unlink()
        # The mask deb-systemd-helper records, never an administrator's or a real unit.
        unit = self.root / 'etc/systemd/system/mastervpn.service'
        unit.parent.mkdir(parents=True)
        unit.symlink_to('/dev/null')
        self.assertNotEqual(self.shell(check, self.root).returncode, 0)
        record = self.root / 'var/lib/systemd/deb-systemd-helper-masked/mastervpn.service'
        record.parent.mkdir(parents=True)
        record.write_text('')
        self.assertEqual(self.shell(check, self.root).returncode, 0)
        unit.unlink()
        unit.symlink_to('/opt/mastervpn.service')
        self.assertNotEqual(self.shell(check, self.root).returncode, 0)
        unit.unlink()
        unit.write_text('[Service]')
        self.assertNotEqual(self.shell(check, self.root).returncode, 0)

    def test_only_a_replacement_by_a_networking_package_keeps_lockdown_untouched(self):
        for arguments, expected in ((('remove', 'in-favour', 'mastervpn', '1'), True),
                                    (('remove', 'in-favour', 'mastervpn-controller', '1'), True),
                                    (('remove', 'in-favour', 'mastervpn-controller-dev', '1'), False),
                                    (('remove', 'in-favour', 'another-package', '1'), False),
                                    (('remove',), False), (('upgrade', '1'), False)):
            with self.subTest(arguments=arguments):
                result = self.shell('replaced_by_other_package "$@"', *arguments)
                self.assertEqual(result.returncode == 0, expected)

    def test_apt_hands_lockdown_to_the_next_package_within_one_run_only(self):
        state = self.root / 'state'
        state.mkdir(mode=0o700)
        setting = state / 'lockdown.json'
        # An edit of this computer's network that waits to be kept, and the
        # originals: every step leaves them alone.
        network = state / 'host-network'
        network.mkdir(mode=0o700)
        edits = {'pending.json': '{"version":1}', 'original.json': '{"connections":{}}'}
        for name, content in edits.items():
            (network / name).write_text(content)
            (network / name).chmod(0o600)
        # The controller is not installed here: a stand-in records the call.
        source = self.source.replace('/usr/lib/mastervpn/mastervpn-service lockdown restore', 'systemctl restore')
        self.assertNotEqual(source, self.source)
        script = self.directory / 'script'
        script.write_text(source + '\n"$1" "$2"\n')
        def run(*steps):
            # One dpkg stand-in per step, all started by one apt stand-in.
            commands = '\n'.join(f'sh -c \'sh -eu "$1" {step} "$2"; exit $?\' dpkg "$1" "$2"' for step in steps)
            result = subprocess.run(['sh', '-euc', commands + '\n:', 'apt', str(script), str(state)],
                                    capture_output=True, text=True, timeout=15, env=self.env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, '')
        forget = lambda: setting.unlink(missing_ok=True)
        setting.write_text('{"allowLan":true}')
        setting.chmod(0o600)
        run('hand_over_lockdown')
        self.assertEqual((state / 'switch').stat().st_mode & 0o7777, 0o700)
        forget()
        # Another run: an ordinary removal followed by a later installation.
        run('take_over_lockdown')
        self.assertFalse(setting.exists())
        self.assertFalse((state / 'switch').exists())
        self.assertFalse(self.log.exists())
        # The same run, with the removal's `lockdown off` between the two.
        setting.write_text('{"allowLan":true}')
        setting.chmod(0o600)
        script.write_text(source + f'\n"$1" "$2"\n[ "$1" != hand_over_lockdown ] || rm -f "{setting}"\n')
        run('hand_over_lockdown', 'take_over_lockdown')
        self.assertEqual(setting.read_text(), '{"allowLan":true}')
        self.assertEqual(setting.stat().st_mode & 0o7777, 0o600)
        self.assertFalse((state / 'switch').exists())
        self.assertEqual(self.log.read_text(), 'systemctl restore\n')
        # Lockdown off: nothing to hand over.
        forget()
        self.log.unlink()
        run('hand_over_lockdown', 'take_over_lockdown')
        self.assertEqual(list(state.iterdir()), [network])
        self.assertFalse(self.log.exists())
        self.assertEqual({path.name: path.read_text() for path in network.iterdir()}, edits)
        self.assertEqual({path.stat().st_mode & 0o7777 for path in network.iterdir()}, {0o600})

    def test_lifecycle_dispatch_cannot_bypass_guard_on_upgrade_fallback(self):
        # Test script dispatch separately; real filesystem/manager checks above
        # exercise the same functions with harmless private paths.
        mock_functions = '''
begin_maintenance() { printf 'guard %s\n' "$*" >> "$TEST_LOG"; return "$TEST_RESULT"; }
finish_maintenance() { printf 'finish %s\n' "$*" >> "$TEST_LOG"; }
require_no_manual_install() { printf 'manual %s\n' "$*" >> "$TEST_LOG"; }
require_upgrade_coordination() { :; }
packaged_controller() { return 1; }
reload_manager() { printf 'reload\n' >> "$TEST_LOG"; }
'''
        for name, modes in {'preinst': ('install', 'upgrade'),
                            'prerm': ('remove', 'upgrade', 'deconfigure', 'failed-upgrade')}.items():
            source = mock_functions + (package.ROOT / 'packaging/linux' / name).read_text()
            for mode in modes:
                self.log.write_text('')
                self.env['TEST_RESULT'] = '1'
                result = self.shell(source, mode)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.log.read_text(), ('manual /\n' if mode == 'install' else '') + 'guard /run\n')
        self.env['TEST_RESULT'] = '0'
        cases = [('postinst', 'configure', ['deb-systemd-helper unmask mastervpn.service',
                                          'deb-systemd-helper update-state mastervpn.service', 'reload', 'finish /run']),
                 ('postrm', 'remove', ['deb-systemd-helper mask mastervpn.service', 'reload', 'finish /run']),
                 ('postrm', 'purge', ['deb-systemd-helper purge mastervpn.service',
                                     'deb-systemd-helper unmask mastervpn.service', 'reload', 'finish /run'])]
        for name, mode, expected in cases:
            self.log.write_text('')
            result = self.shell(mock_functions + (package.ROOT / 'packaging/linux' / name).read_text(), mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.log.read_text().splitlines(), expected)
        for name, modes in {'preinst': ('abort-upgrade',),
                            'postinst': ('abort-upgrade', 'abort-remove', 'abort-deconfigure'),
                            'postrm': ('upgrade', 'failed-upgrade', 'abort-install', 'abort-upgrade', 'disappear')}.items():
            for mode in modes:
                self.log.write_text('')
                result = self.shell(mock_functions + (package.ROOT / 'packaging/linux' / name).read_text(), mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.log.read_text(), '')

    def test_networking_package_removal_masks_and_purge_forgets_lockdown(self):
        functions = ("reload_manager() { printf 'reload\\n' >> \"$TEST_LOG\"; }\n"
                     "finish_maintenance() { printf 'finish %s\\n' \"$*\" >> \"$TEST_LOG\"; }\n")
        functions += 'packaged_controller() { return "$TEST_RESULT"; }\n'
        functions += "forget_state() { printf 'forget %s\\n' \"$*\" >> \"$TEST_LOG\"; }\n"
        source = functions + (package.ROOT / 'packaging/linux/network-postrm').read_text()
        self.env['TEST_RESULT'] = '1'
        cases = {'remove': ['deb-systemd-helper mask mastervpn.service',
                            'deb-systemd-helper mask mastervpn-lockdown.service', 'reload', 'finish /run'],
                 'purge': ['deb-systemd-helper purge mastervpn.service',
                           'deb-systemd-helper unmask mastervpn.service',
                           'deb-systemd-helper purge mastervpn-lockdown.service',
                           'deb-systemd-helper unmask mastervpn-lockdown.service',
                           'forget /var/lib/mastervpn', 'reload', 'finish /run']}
        for mode, expected in cases.items():
            with self.subTest(mode=mode):
                self.log.write_text('')
                result = self.shell(source, mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.log.read_text().splitlines(), expected)
        # Another MasterVPN package installed the controller since: its units,
        # lockdown setting and maintenance marker stay.
        self.env['TEST_RESULT'] = '0'
        for name in ('postrm', 'network-postrm'):
            for mode in cases:
                self.log.write_text('')
                result = self.shell(functions + (package.ROOT / 'packaging/linux' / name).read_text(), mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.log.read_text(), '')
        # The controller's state directory is the one purge removes.
        self.assertIn('pub const STATE_DIRECTORY: &str = "/var/lib/mastervpn";',
                      (package.ROOT / 'crates/service/src/lockdown.rs').read_text())

    def test_purge_keeps_the_way_back_from_network_edits_and_removal_reverts_unkept_ones(self):
        state = self.root / 'state'
        network = state / 'host-network'
        library = self.root / 'library'
        library.mkdir()
        controller = library / 'mastervpn-service'
        controller.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$TEST_LOG"\n'
                              '[ "$TEST_RESULT" = 0 ] || { echo "Error: no NetworkManager" >&2; exit 1; }\n')
        controller.chmod(0o755)
        self.log.write_text('')

        def edited(*names):
            shutil.rmtree(state, ignore_errors=True)
            network.mkdir(parents=True)
            network.chmod(0o700)
            (state / 'lockdown.json').write_text('{}')
            (state / '.hidden').mkdir()
            for name in names:
                (network / name).write_text(name)
                (network / name).chmod(0o600)

        def do(action):
            result = self.shell(action, state, library)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result

        revert, purge = 'revert_unkept_network_change "$1" "$2"', 'forget_state "$1"'
        for names in ((), ('original.json',)):
            edited(*names)
            do(revert)
            self.assertEqual(self.log.read_text(), '')
        edited('original.json', 'pending.json')
        self.assertEqual(do(revert).stderr, '')
        self.assertEqual(self.log.read_text(), 'restore-host-network --unkept\n')
        self.env['TEST_RESULT'] = '1'
        self.assertEqual(do(revert).stderr, 'A network change that was not kept could not be reverted. '
                                            f'Its previous settings are in {network}/pending.json\n')

        # Purge runs nothing: the controller is gone by then.
        self.log.write_text('')
        for names in (('original.json',), ('pending.json',), ('original.json', 'pending.json')):
            with self.subTest(names=names):
                edited(*names)
                said = do(purge).stdout
                self.assertEqual(said.count('\n'), 1)
                self.assertIn(f'{network}. ', said)
                self.assertIn('install MasterVPN again', said)
                self.assertEqual(list(state.iterdir()), [network])
                self.assertEqual(network.stat().st_mode & 0o7777, 0o700)
                self.assertEqual({path.name: path.read_text() for path in network.iterdir()},
                                 {name: name for name in names})
                self.assertEqual({path.stat().st_mode & 0o7777 for path in network.iterdir()}, {0o600})
        edited()
        self.assertEqual(do(purge).stdout, '')
        self.assertFalse(state.exists())
        do(purge)
        self.assertEqual(self.log.read_text(), '')

    def test_marker_is_idempotent_and_never_replaces_the_lock_inode(self):
        def invoke(action):
            result = self.shell(action + ' "$1" "$2"', self.root, os.getuid())
            self.assertEqual(result.returncode, 0, result.stderr)
        invoke('begin_maintenance')
        lock = self.root / 'mastervpn/startup.lock'
        marker = self.root / 'mastervpn/package-maintenance'
        inode = lock.stat().st_ino
        self.assertEqual(lock.stat().st_mode & 0o7777, 0o600)
        self.assertEqual(marker.stat().st_mode & 0o7777, 0o700)
        invoke('begin_maintenance')
        self.assertTrue(marker.is_dir())
        invoke('finish_maintenance')
        self.assertFalse(marker.exists())
        self.assertEqual(lock.stat().st_ino, inode)
        invoke('finish_maintenance')
        self.assertEqual(lock.stat().st_ino, inode)

    def test_unsafe_coordination_paths_are_refused_without_changing_them(self):
        runtime = self.root / 'mastervpn'
        unrelated = self.directory / 'unrelated'
        unrelated.mkdir()
        runtime.symlink_to(unrelated, target_is_directory=True)
        result = self.shell('begin_maintenance "$1" "$2"', self.root, os.getuid())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(unrelated.iterdir()), [])
        runtime.unlink()
        runtime.mkdir(mode=0o755)
        runtime.chmod(0o755)
        target = unrelated / 'preserved'
        target.write_text('preserve this file')
        lock = runtime / 'startup.lock'
        lock.symlink_to(target)
        result = self.shell('begin_maintenance "$1" "$2"', self.root, os.getuid())
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_text(), 'preserve this file')
        self.assertFalse((runtime / 'package-maintenance').exists())
        lock.unlink()
        lock.write_text('')
        lock.chmod(0o644)
        self.assertNotEqual(self.shell('begin_maintenance "$1" "$2"', self.root, os.getuid()).returncode, 0)
        lock.chmod(0o600)
        extra = unrelated / 'hard-link'
        os.link(lock, extra)
        self.assertNotEqual(self.shell('begin_maintenance "$1" "$2"', self.root, os.getuid()).returncode, 0)
        self.assertEqual(lock.stat().st_ino, extra.stat().st_ino)

    def test_unknown_marker_contents_or_failed_service_query_keep_startup_closed(self):
        begin = self.shell('begin_maintenance "$1" "$2"', self.root, os.getuid())
        self.assertEqual(begin.returncode, 0, begin.stderr)
        marker = self.root / 'mastervpn/package-maintenance'
        evidence = marker / 'unexpected-state'
        evidence.write_text('do not discard')
        for action in ('begin_maintenance', 'finish_maintenance'):
            result = self.shell(action + ' "$1" "$2"', self.root, os.getuid())
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(evidence.read_text(), 'do not discard')
        evidence.unlink()
        (self.root / 'systemd/system').mkdir(parents=True)
        self.env.update(TEST_STATE='inactive', TEST_RESULT='1')
        result = self.shell('finish_maintenance "$1" "$2"', self.root, os.getuid())
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(marker.is_dir())

    def test_legacy_upgrade_requires_masked_or_absent_unit_before_changing_files(self):
        (self.root / 'systemd/system').mkdir(parents=True)
        for state in ('masked', 'not-found', 'loaded', '', 'masked\nloaded'):
            self.env['TEST_STATE'] = state
            result = self.shell('require_upgrade_coordination "$1" "$2"', self.root, '0.1.0~dev1')
            self.assertEqual(result.returncode == 0, state in ('masked', 'not-found'))
        self.env.update(TEST_STATE='masked', TEST_RESULT='1')
        self.assertNotEqual(self.shell('require_upgrade_coordination "$1" "$2"', self.root, '0.1.0~dev1').returncode, 0)
        self.log.write_text('')
        for version in ('', '0.1.0~dev2', '0.1.0~dev3', '0.2.0'):
            self.assertEqual(self.shell('require_upgrade_coordination "$1" "$2"', self.root, version).returncode, 0)
        self.assertEqual(self.log.read_text(), '')

    def test_actual_debian_helper_preserves_enablement_and_manual_masks(self):
        unit = self.root / 'usr/lib/systemd/system/mastervpn.service'
        unit.parent.mkdir(parents=True)
        contents = (package.ROOT / 'packaging/linux/mastervpn.service').read_text()
        unit.write_text(contents)
        env = {**os.environ, 'DPKG_ROOT': str(self.root), 'DPKG_MAINTSCRIPT_PACKAGE': package.PACKAGE}
        def helper(action):
            subprocess.run(['/usr/bin/deb-systemd-helper', action, 'mastervpn.service'],
                           env=env, check=True, capture_output=True, timeout=5)
        helper('unmask')
        helper('update-state')
        enabled = self.root / 'etc/systemd/system/multi-user.target.wants/mastervpn.service'
        self.assertFalse(enabled.is_symlink())
        enabled.parent.mkdir(parents=True, exist_ok=True)
        enabled.symlink_to('/usr/lib/systemd/system/mastervpn.service')
        unit.unlink()
        helper('mask')
        mask = self.root / 'etc/systemd/system/mastervpn.service'
        self.assertEqual(os.readlink(mask), '/dev/null')
        unit.write_text(contents)
        helper('unmask')
        helper('update-state')
        self.assertFalse(mask.is_symlink())
        self.assertTrue(enabled.is_symlink())
        unit.unlink()
        helper('purge')
        helper('unmask')
        self.assertFalse(enabled.is_symlink())
        mask.parent.mkdir(parents=True, exist_ok=True)
        mask.symlink_to('/dev/null')
        unit.write_text(contents)
        helper('unmask')
        self.assertEqual(os.readlink(mask), '/dev/null')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: test_controller_package.py <locally built mastervpn-service>')
    os.environ['MASTERVPN_CONTROLLER_BINARY'] = str(Path(sys.argv.pop()).resolve(strict=True))
    unittest.main()
