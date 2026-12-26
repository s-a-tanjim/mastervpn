#!/usr/bin/env python3
"""Checks the release packaging steps that do not need a full build."""
import hashlib
import io
import json
import os
import shutil
import subprocess
import tarfile
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release  # noqa: E402

CONTROLLER_CONTROL = """Package: mastervpn-controller
Version: 0.1.0~net9
Section: net
Priority: optional
Architecture: amd64
Maintainer: Local MasterVPN build <root@localhost>
Depends: libc6 (>= 2.39), wireguard-tools, polkitd
Suggests: charon-systemd, xl2tpd
Pre-Depends: util-linux
Conflicts: mastervpn, mastervpn-controller-dev
Replaces: mastervpn, mastervpn-controller-dev
Installed-Size: 100
Description: MasterVPN connection controller
 Runs the controller.
"""
DESKTOP_CONTROL = """Package: master-vpn
Version: 0.1.0
Architecture: amd64
Installed-Size: 200
Maintainer: mastervpn
Priority: optional
Depends: libgtk-3-0, libwebkit2gtk-4.1-0
Description: A private workspace for your VPN connections
 (none)
"""


def field(deb, name):
    return subprocess.run(['dpkg-deb', '--field', deb, name], check=True, text=True,
                          capture_output=True).stdout.strip()


def package(directory, name, control, files, scripts=()):
    root = directory / name
    (root / 'DEBIAN').mkdir(parents=True)
    sums = []
    for path, (content, mode) in files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        target.chmod(mode)
        sums.append(f'{hashlib.md5(content.encode()).hexdigest()}  {path}')
    (root / 'DEBIAN/md5sums').write_text('\n'.join(sums) + '\n')
    (root / 'DEBIAN/control').write_text(control)
    for script in scripts:
        (root / 'DEBIAN' / script).write_text('#!/bin/sh\nexit 0\n')
        (root / 'DEBIAN' / script).chmod(0o755)
    deb = directory / f'{name}.deb'
    subprocess.run(['dpkg-deb', '--root-owner-group', '--build', root, deb], check=True, capture_output=True)
    return deb


class MergeTest(unittest.TestCase):
    CONTROLLER_FILES = {
        'usr/lib/mastervpn/mastervpn-service': ('service', 0o755),
        'usr/share/doc/mastervpn-controller/README': ('readme', 0o644),
        'usr/share/polkit-1/actions/app.mastervpn.network-control.policy': ('policy', 0o644),
    }
    DESKTOP_FILES = {
        'usr/bin/mastervpn-desktop': ('desktop', 0o755),
        'usr/share/applications/MasterVPN.desktop': ('entry', 0o644),
    }

    def merged(self, directory, desktop_files=None, desktop_scripts=(), desktop_control=DESKTOP_CONTROL):
        controller = package(directory, 'controller', CONTROLLER_CONTROL, self.CONTROLLER_FILES,
                             ('preinst', 'postinst', 'prerm', 'postrm'))
        desktop = package(directory, 'desktop', desktop_control, desktop_files or self.DESKTOP_FILES,
                          desktop_scripts)
        out = directory / 'out'
        out.mkdir(exist_ok=True)
        return build_release.merge(controller, desktop, out, 1_700_000_000)

    def test_one_package_carries_both_with_the_controller_scripts(self):
        with tempfile.TemporaryDirectory() as temporary:
            deb, fields = self.merged(Path(temporary))
            self.assertEqual(deb.name, 'mastervpn_0.1.0~net9_amd64.deb')
            self.assertEqual(fields['Package'], 'mastervpn')
            self.assertEqual(field(deb, 'Depends'),
                             'libc6 (>= 2.39), wireguard-tools, polkitd, libgtk-3-0, libwebkit2gtk-4.1-0')
            self.assertEqual(field(deb, 'Pre-Depends'), 'util-linux')
            self.assertEqual(field(deb, 'Suggests'), 'charon-systemd, xl2tpd')
            self.assertEqual(field(deb, 'Recommends'), '')
            self.assertEqual(field(deb, 'Conflicts'), 'mastervpn-controller, master-vpn, mastervpn-controller-dev')
            # dpkg replaces the controller-only package itself only with both.
            self.assertEqual(field(deb, 'Replaces'), 'mastervpn-controller, mastervpn-controller-dev')
            self.assertEqual(field(deb, 'Installed-Size'), '300')
            listing = subprocess.run(['dpkg-deb', '--contents', deb], check=True, text=True,
                                     capture_output=True).stdout
            entries = {line.split()[-1]: line for line in listing.splitlines()}
            self.assertTrue(entries['./usr/bin/mastervpn-desktop'].startswith('-rwxr-xr-x root/root'))
            self.assertIn('./usr/lib/mastervpn/mastervpn-service', entries)
            self.assertIn('./usr/share/doc/mastervpn/README', entries)
            self.assertNotIn('./usr/share/doc/mastervpn-controller/README', entries)
            control = subprocess.run(['dpkg-deb', '--ctrl-tarfile', deb], check=True, capture_output=True).stdout
            with tarfile.open(fileobj=io.BytesIO(control)) as archive:
                names = {member.name: member for member in archive.getmembers()}
                for script in ('preinst', 'postinst', 'prerm', 'postrm'):
                    self.assertEqual(names[f'./{script}'].mode, 0o755)
                sums = archive.extractfile('./md5sums').read().decode()
            self.assertIn(f"{hashlib.md5(b'desktop').hexdigest()}  usr/bin/mastervpn-desktop", sums)
            self.assertIn(f"{hashlib.md5(b'readme').hexdigest()}  usr/share/doc/mastervpn/README", sums)
            self.assertEqual(len(sums.splitlines()), 5)

    def test_the_merge_is_reproducible(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            self.assertEqual(self.merged(Path(first))[0].read_bytes(), self.merged(Path(second))[0].read_bytes())

    def test_conflicting_files_scripts_and_versions_are_refused(self):
        cases = [
            {'desktop_files': {**self.DESKTOP_FILES, 'usr/lib/mastervpn/mastervpn-service': ('other', 0o755)}},
            {'desktop_scripts': ('postinst',)},
            {'desktop_control': DESKTOP_CONTROL.replace('Version: 0.1.0', 'Version: 0.2.0')},
        ]
        for case in cases:
            with self.subTest(case=list(case)), tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(SystemExit):
                    self.merged(Path(temporary), **case)


class PreflightTest(unittest.TestCase):
    def test_missing_tools_are_named_before_anything_is_built(self):
        with mock.patch.object(build_release.shutil, 'which', lambda tool: None if tool in ('npm', 'gpg') else tool):
            with self.assertRaises(SystemExit) as raised:
                build_release.require_tools(signed=True)
        message = str(raised.exception)
        self.assertIn('npm: install Node.js 24', message)
        self.assertIn('nvm use', message)
        self.assertIn('gpg: install the gnupg package', message)
        self.assertNotIn('cargo', message)
        # Unsigned builds do not need GnuPG.
        with mock.patch.object(build_release.shutil, 'which', lambda tool: None if tool == 'gpg' else tool):
            build_release.require_tools(signed=False)

    def test_a_failed_build_leaves_no_release_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / 'release'
            argv = ['build_release.py', str(out), '--unsigned']
            with mock.patch.object(sys, 'argv', argv), \
                    mock.patch.object(build_release, 'require_tools', lambda signed: None), \
                    mock.patch.object(build_release, 'os_release', lambda: {'ID': 'ubuntu', 'VERSION_CODENAME': 'resolute'}), \
                    mock.patch.object(build_release, 'build', side_effect=FileNotFoundError('npm')):
                with self.assertRaises(FileNotFoundError):
                    build_release.main()
            self.assertEqual(list(out.iterdir()), [])


@unittest.skipUnless(shutil.which('gpg') and shutil.which('gpgv'), 'Needs gpg and gpgv.')
class SignExistingTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='mastervpn-sign-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        home = self.directory / 'gnupg'
        home.mkdir(mode=0o700)
        self.env = {'GNUPGHOME': str(home)}
        self.addCleanup(subprocess.run, ['gpgconf', '--kill', 'gpg-agent'], env={**os.environ, **self.env},
                        capture_output=True)
        gpg = ['gpg', '--batch', '--pinentry-mode', 'loopback', '--passphrase', '']
        subprocess.run([*gpg, '--quick-gen-key', 'MasterVPN test <test@example.invalid>', 'ed25519', 'sign', '1d'],
                       env={**os.environ, **self.env}, check=True, capture_output=True)
        listing = subprocess.run(['gpg', '--batch', '--with-colons', '--list-secret-keys'], env={**os.environ, **self.env},
                                 check=True, capture_output=True, text=True).stdout
        self.key = next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
        self.release = self.directory / 'artifact' / 'noble'
        dists = self.release / 'apt/dists/noble'
        dists.mkdir(parents=True)
        (dists / 'Release').write_text('Origin: MasterVPN\nCodename: noble\n')
        (self.release / 'mastervpn_0.1.0~net9_amd64.deb').write_bytes(b'package')
        (self.release / 'release.json').write_text(json.dumps({'codename': 'noble', 'signed': False}) + '\n')
        build_release.checksums(self.release)

    def sign(self, *extra, key=None):
        argv = ['build_release.py', '--sign-existing', str(self.release), *extra]
        env = {**self.env, 'MASTERVPN_SIGNING_KEY': self.key if key is None else key}
        with mock.patch.object(sys, 'argv', argv), mock.patch.dict(os.environ, env), \
                mock.patch('sys.stdout', io.StringIO()):
            build_release.main()

    def test_signs_an_unsigned_release_once_without_building(self):
        with mock.patch.object(build_release, 'build', side_effect=AssertionError('built')):
            self.sign()
        repository = self.release / 'apt'
        for path in ('dists/noble/InRelease', 'dists/noble/Release.gpg', 'mastervpn-archive-keyring.gpg'):
            self.assertTrue((repository / path).is_file(), path)
        with tempfile.TemporaryDirectory() as home:
            subprocess.run(['gpgv', '--keyring', repository / 'mastervpn-archive-keyring.gpg',
                            repository / 'dists/noble/InRelease'], env={**os.environ, 'GNUPGHOME': home},
                           check=True, capture_output=True)
        self.assertIs(json.loads((self.release / 'release.json').read_text())['signed'], True)
        sums = (self.release / 'SHA256SUMS').read_text()
        self.assertIn('  apt/dists/noble/InRelease\n', sums)
        self.assertIn('  apt/mastervpn-archive-keyring.gpg\n', sums)
        info = hashlib.sha256((self.release / 'release.json').read_bytes()).hexdigest()
        self.assertIn(f'{info}  release.json\n', sums)
        with self.assertRaises(SystemExit) as raised:
            self.sign()
        self.assertIn('already signed', str(raised.exception))

    def test_refuses_without_a_key_or_with_build_arguments(self):
        for extra, key in (((), ''), (('--unsigned',), None), ((str(self.directory / 'out'),), None)):
            with self.subTest(extra=extra, key=key), mock.patch('sys.stderr', io.StringIO()):
                with self.assertRaises(SystemExit):
                    self.sign(*extra, key=key)
        self.assertFalse((self.release / 'apt/dists/noble/InRelease').exists())
        self.assertIs(json.loads((self.release / 'release.json').read_text())['signed'], False)


if __name__ == '__main__':
    unittest.main()
