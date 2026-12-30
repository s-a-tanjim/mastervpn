#!/usr/bin/env python3
"""Build a MasterVPN Linux release for the distribution this runs on.

Produces, under OUTPUT/<codename>/:
  mastervpn_<version>_<arch>.deb   the desktop app and its networking controller (system service)
  apt/                             an APT repository serving it
  SHA256SUMS, release.json

The app and the controller speak one IPC version, so they ship as one package
and always upgrade together. A controller-only package for headless machines
can be built with build_controller_package.py.

The repository is signed when MASTERVPN_SIGNING_KEY names a secret key in the
GnuPG home (GNUPGHOME). Without one, --unsigned is required and the result is
for local testing only. Nothing is uploaded or published.

--sign-existing DIR signs the repository of a release built with --unsigned
(DIR is its <codename> directory) in place, without building anything: the
release workflow builds without the key and signs in a separate job.

Run on the target distribution: OpenSSL and libc dependencies follow the build host.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_controller_package as controller  # noqa: E402

ROOT = controller.ROOT
DESKTOP = ROOT / 'apps/desktop'
LIBRARY_DIR = ROOT / 'target/openvpn-release'
NETWORK_TARGET = ROOT / 'target/network'
ORIGIN = 'MasterVPN'
PACKAGE = 'mastervpn'
COMPONENT = 'main'


def run(*args, cwd=ROOT, env=None, capture=False):
    print('+', ' '.join(map(str, args)), flush=True)
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, check=True, text=True,
                            env={**os.environ, **(env or {})},
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout if capture else None


def os_release():
    values = {}
    for line in Path('/etc/os-release').read_text().splitlines():
        key, _, value = line.partition('=')
        values[key] = value.strip().strip('"')
    return values


def source_epoch():
    if 'SOURCE_DATE_EPOCH' in os.environ:
        return int(os.environ['SOURCE_DATE_EPOCH'])
    return int(run('git', 'log', '-1', '--format=%ct', capture=True).strip())


def build_controller(output, epoch):
    run('cmake', '-S', 'experiments/openvpn', '-B', LIBRARY_DIR, '-DCMAKE_BUILD_TYPE=Release')
    run('cmake', '--build', LIBRARY_DIR, '--target', 'mastervpn_openvpn', '--parallel')
    run('cargo', 'build', '-p', 'mastervpn-service', '--release', '--locked', '--features', 'openvpn-native',
        '--target-dir', NETWORK_TARGET,
        env={'MASTERVPN_OPENVPN_LIB_DIR': str(LIBRARY_DIR), 'MASTERVPN_OPENVPN_RPATH': '$ORIGIN'})
    staged = output / 'controller.deb'
    info = controller.build(NETWORK_TARGET / 'release/mastervpn-service', staged, epoch,
                            LIBRARY_DIR / 'libmastervpn_openvpn.so')
    return staged, info


def build_desktop(epoch):
    run('npm', 'ci')  # the workspace root owns the lockfile
    run('npm', 'run', 'tauri', '--', 'build', '--bundles', 'deb', cwd=DESKTOP,
        env={'SOURCE_DATE_EPOCH': str(epoch)})
    controller.binary_hardening.check(ROOT / 'target/release/mastervpn-desktop')
    bundles = sorted((ROOT / 'target/release/bundle/deb').glob('*.deb'), key=lambda path: path.stat().st_mtime)
    if not bundles:
        raise SystemExit('The desktop build produced no .deb.')
    return bundles[-1]


def merge(controller_deb, desktop_deb, output, epoch):
    """Combine the controller and desktop packages into one `mastervpn` package.

    The controller package (from build_controller_package.py, with its tested
    maintainer scripts) is the base; the desktop's files are added beside it.
    Returns the new package's path and fields.
    """
    controller_fields, desktop_fields = deb_fields(controller_deb), deb_fields(desktop_deb)
    if controller_fields['Architecture'] != desktop_fields['Architecture']:
        raise SystemExit('The controller and desktop packages were built for different architectures.')
    version = controller_fields['Version']
    if version.split('~')[0] != desktop_fields['Version']:
        raise SystemExit(f"The desktop version {desktop_fields['Version']} does not match the controller version {version}.")
    with tempfile.TemporaryDirectory(prefix='mastervpn-merge-') as temporary:
        root, desktop = Path(temporary) / 'root', Path(temporary) / 'desktop'
        run('dpkg-deb', '--raw-extract', controller_deb, root)
        run('dpkg-deb', '--raw-extract', desktop_deb, desktop)
        if sorted(path.name for path in (desktop / 'DEBIAN').iterdir()) != ['control', 'md5sums']:
            raise SystemExit('The desktop package has maintainer scripts or conffiles; merge them deliberately.')
        documentation = root / 'usr/share/doc'
        (documentation / controller_fields['Package']).rename(documentation / PACKAGE)
        for source in sorted(desktop.rglob('*')):
            relative = source.relative_to(desktop)
            if relative.parts[0] == 'DEBIAN':
                continue
            target = root / relative
            if source.is_dir() and not source.is_symlink():
                target.mkdir(exist_ok=True)
            elif target.exists() or target.is_symlink():
                raise SystemExit(f'Both packages install /{relative}.')
            else:
                shutil.copy2(source, target, follow_symlinks=False)
        sums = [line.replace(f"usr/share/doc/{controller_fields['Package']}/", f'usr/share/doc/{PACKAGE}/')
                for line in (root / 'DEBIAN/md5sums').read_text().splitlines()]
        sums += (desktop / 'DEBIAN/md5sums').read_text().splitlines()
        (root / 'DEBIAN/md5sums').write_text('\n'.join(sorted(sums, key=lambda line: line.split(None, 1)[1])) + '\n')
        depends = [item.strip() for field in (controller_fields, desktop_fields)
                   for item in field.get('Depends', '').split(',') if item.strip()]
        others = [name for name in controller_fields['Conflicts'].split(', ') if name != PACKAGE]
        description = controller_fields['Description'].split('\n', 1)[1]
        control = [
            ('Package', PACKAGE),
            ('Version', version),
            ('Section', 'net'),
            ('Priority', 'optional'),
            ('Architecture', controller_fields['Architecture']),
            ('Maintainer', controller_fields['Maintainer']),
            ('Installed-Size', str(int(controller_fields['Installed-Size']) + int(desktop_fields['Installed-Size']))),
            ('Pre-Depends', controller_fields['Pre-Depends']),
            ('Depends', ', '.join(dict.fromkeys(depends))),
            # The remote-access helpers: named in the app, never pulled in.
            *([('Suggests', controller_fields['Suggests'])] if 'Suggests' in controller_fields else []),
            # The controller-only package, and the earlier separate desktop package.
            ('Conflicts', ', '.join([controller_fields['Package'], desktop_fields['Package'], *others])),
            ('Replaces', ', '.join([controller_fields['Package'], *others])),
            ('Description', 'MasterVPN desktop app and connection controller\n'
                            ' The MasterVPN app for WireGuard, OpenVPN, IKEv2, L2TP, PPTP, SSTP,\n'
                            ' AnyConnect, GlobalProtect and Fortinet profiles, with the controller\n'
                            ' it uses to change networking.\n .\n' + description),
        ]
        (root / 'DEBIAN/control').write_text(''.join(f'{name}: {value}\n' for name, value in control))
        final = output / f"{PACKAGE}_{version}_{controller_fields['Architecture']}.deb"
        run('dpkg-deb', '--root-owner-group', '--build', root, final, env={'SOURCE_DATE_EPOCH': str(epoch)})
    return final, deb_fields(final)


def deb_fields(path):
    text = run('dpkg-deb', '--field', path, capture=True)
    fields, key = {}, None
    for line in text.splitlines():
        if line.startswith(' ') and key:
            fields[key] += '\n' + line
        else:
            key, _, value = line.partition(':')
            fields[key] = value.strip()
    return fields


def build_repository(output, packages, codename, architecture, key):
    repository = output / 'apt'
    pool = repository / 'pool' / COMPONENT
    pool.mkdir(parents=True)
    for package in packages:
        shutil.copyfile(package, pool / package.name)
    binary = repository / 'dists' / codename / COMPONENT / f'binary-{architecture}'
    binary.mkdir(parents=True)
    packages_file = binary / 'Packages'
    packages_file.write_text(run('apt-ftparchive', 'packages', 'pool', cwd=repository, capture=True))
    run('gzip', '-9n', '-k', packages_file)
    release = repository / 'dists' / codename / 'Release'
    options = [f'-oAPT::FTPArchive::Release::{name}={value}' for name, value in (
        ('Origin', ORIGIN), ('Label', ORIGIN), ('Suite', codename), ('Codename', codename),
        ('Architectures', architecture), ('Components', COMPONENT),
        ('Description', f'{ORIGIN} for {codename}'))]
    release.write_text(run('apt-ftparchive', *options, 'release', release.parent, capture=True))
    if key:
        sign_repository(repository, codename, key)
    return repository


def sign_repository(repository, codename, key):
    release = repository / 'dists' / codename / 'Release'
    base = ['gpg', '--batch', '--yes', '--local-user', key]
    run(*base, '--clearsign', '--output', release.parent / 'InRelease', release)
    run(*base, '--armor', '--detach-sign', '--output', release.parent / 'Release.gpg', release)
    run('gpg', '--batch', '--yes', '--export', '--output', repository / 'mastervpn-archive-keyring.gpg', key)
    # Prove the signature with only the exported public key, as apt will.
    with tempfile.TemporaryDirectory(prefix='mastervpn-verify-') as home:
        run('gpgv', '--keyring', repository / 'mastervpn-archive-keyring.gpg', release.parent / 'InRelease',
            env={'GNUPGHOME': home})


def sign_existing(directory, key):
    """Sign the repository of an unsigned release in place and record it."""
    info_path = directory / 'release.json'
    try:
        info = json.loads(info_path.read_text())
    except (OSError, ValueError):
        raise SystemExit(f'{directory} has no readable release.json.')
    codename = info.get('codename')
    repository = directory / 'apt'
    if not isinstance(codename, str) or not re.fullmatch(r'[a-z0-9]+', codename):
        raise SystemExit(f'{info_path} names no valid codename.')
    if info.get('signed') is not False or (repository / 'dists' / codename / 'InRelease').exists():
        raise SystemExit(f'{directory} is already signed.')
    if not (repository / 'dists' / codename / 'Release').is_file():
        raise SystemExit(f'{directory} has no repository for {codename}.')
    sign_repository(repository, codename, key)
    info['signed'] = True
    info_path.write_text(json.dumps(info, sort_keys=True, indent=2) + '\n')
    checksums(directory)


def checksums(output):
    lines = []
    for path in sorted(output.rglob('*')):
        if path.is_file() and path.name != 'SHA256SUMS':
            with path.open('rb') as source:
                lines.append(f'{hashlib.file_digest(source, "sha256").hexdigest()}  {path.relative_to(output)}')
    (output / 'SHA256SUMS').write_text('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('output', type=Path, nargs='?', help='Release directory; must not exist yet.')
    parser.add_argument('--unsigned', action='store_true',
                        help='Allow an unsigned repository for local testing when no signing key is configured.')
    parser.add_argument('--sign-existing', type=Path, metavar='DIR',
                        help='Sign the repository of a release built with --unsigned, in place; builds nothing.')
    args = parser.parse_args()
    key = os.environ.get('MASTERVPN_SIGNING_KEY', '').strip()
    if args.sign_existing:
        if args.output or args.unsigned:
            parser.error('--sign-existing takes no output directory and no --unsigned.')
        if not key:
            parser.error('Set MASTERVPN_SIGNING_KEY (and GNUPGHOME) to sign the repository.')
        require_tools(signed=True, build=False)
        sign_existing(args.sign_existing.resolve(), key)
        print(f'Signed the repository in {args.sign_existing}')
        return
    if not args.output:
        parser.error('Name the release directory.')
    if not key and not args.unsigned:
        parser.error('Set MASTERVPN_SIGNING_KEY (and GNUPGHOME) to sign the repository, or pass --unsigned.')
    release = os_release()
    codename = release.get('VERSION_CODENAME')
    if not codename:
        raise SystemExit('Cannot determine this distribution codename from /etc/os-release.')
    require_tools(signed=bool(key))
    final = args.output.resolve() / codename
    if final.exists():
        raise SystemExit(f'{final} already exists. Remove it or choose another output directory.')
    # Build beside the destination and rename only on success, so a failed
    # build never leaves a half-finished release behind.
    output = final.with_name(f'.{codename}.partial')
    shutil.rmtree(output, ignore_errors=True)
    output.mkdir(parents=True)
    try:
        repository = build(output, codename, release, key)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise
    output.rename(final)
    print(f'Built {codename} release in {final}' + ('' if key else ' (UNSIGNED: local testing only)'))
    print(f'Repository: {final / repository.relative_to(output)}')


def require_tools(signed, build=True):
    hints = {
        'npm': 'Node.js 24 (see .nvmrc). With nvm, run `nvm use` in this shell first: '
               'a lazily loaded nvm only defines npm as a shell function, which this script cannot run.',
        'cargo': 'the Rust toolchain (rustup).',
        'cmake': 'the cmake package.',
        'dpkg-deb': 'the dpkg package.',
        'apt-ftparchive': 'the apt-utils package.',
        'gzip': 'the gzip package.',
        'gpg': 'the gnupg package.',
        'gpgv': 'the gpgv package.',
    }
    tools = (['cmake', 'cargo', 'npm', 'dpkg-deb', 'apt-ftparchive', 'gzip'] if build else []) \
        + (['gpg', 'gpgv'] if signed else [])
    missing = [tool for tool in tools if not shutil.which(tool)]
    if missing:
        raise SystemExit('Missing build tools:\n' + '\n'.join(f'  {tool}: install {hints[tool]}' for tool in missing))


def build(output, codename, release, key):
    epoch = source_epoch()
    with tempfile.TemporaryDirectory(prefix='mastervpn-parts-') as parts:
        controller_deb, info = build_controller(Path(parts), epoch)
        package, fields = merge(controller_deb, build_desktop(epoch), output, epoch)
    repository = build_repository(output, [package], codename, fields['Architecture'], key or None)
    (output / 'release.json').write_text(json.dumps({
        'distribution': release.get('ID'), 'codename': codename, 'signed': bool(key),
        'package': package.name, 'version': fields['Version'],
        # serveMode describes the plain `serve` command, not this networking controller.
        'controller': {k: v for k, v in info.items() if k != 'serveMode'},
    }, sort_keys=True, indent=2) + '\n')
    checksums(output)
    return repository


if __name__ == '__main__':
    main()
