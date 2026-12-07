#!/usr/bin/env python3
"""Build an unsigned, read-only development controller .deb without installing it."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'mastervpn-controller-dev'
REVISION = 'dev4'
SCRIPTS = ('preinst', 'prerm', 'postinst', 'postrm')


def run(*args, cwd=None):
    return subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True,
                          timeout=120, env={**os.environ, 'LC_ALL': 'C'}).stdout.strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def build(binary, output, epoch):
    require(0 <= epoch <= 2**32 - 1, 'SOURCE_DATE_EPOCH must be an unsigned 32-bit timestamp.')
    require(not output.exists() and not output.is_symlink(), 'Refusing to replace an existing package.')
    binary = binary.resolve(strict=True)
    require(binary.is_file(), 'Expected a locally built controller executable.')
    architecture = run('dpkg', '--print-architecture')
    with binary.open('rb') as source:
        header = source.read(20)
    require(architecture in ('amd64', 'arm64') and len(header) == 20
            and header[:7] == b'\x7fELF\x02\x01\x01'
            and struct.unpack('<HH', header[16:20]) in ((2, 62 if architecture == 'amd64' else 183),
                                                     (3, 62 if architecture == 'amd64' else 183)),
            'Build a native Linux amd64/arm64 controller on the target distribution.')
    info = json.loads(run(str(binary), '--build-info'))
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is not None, 'Unsupported development package version.')
    require(isinstance(info, dict) and set(info) == {'version', 'protocolVersion', 'serveMode', 'maintenanceProtocol'} and info['version'] == version
            and type(info['protocolVersion']) is int and info['protocolVersion'] > 0
            and info['serveMode'] == 'readOnly' and type(info['maintenanceProtocol']) is int
            and info['maintenanceProtocol'] == 1, 'Controller identity does not match this read-only package and startup protocol.')
    # This is an unsigned local artifact. Its input digest is not a build attestation.
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.mastervpn-package-', dir=output.parent) as temporary:
        work = Path(temporary)
        root = work / 'root'
        metadata = root / 'DEBIAN'
        metadata.mkdir(parents=True)
        def write(relative, contents, mode=0o644):
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
            path.chmod(mode)
            return path
        installed = root / 'usr/lib/mastervpn/mastervpn-service'
        installed.parent.mkdir(parents=True)
        shutil.copyfile(binary, installed)
        installed.chmod(0o755)
        sources = ROOT / 'packaging/linux'
        write('usr/lib/systemd/system/mastervpn.service', (sources / 'mastervpn.service').read_text())
        write('etc/mastervpn/controller.env', (sources / 'controller.env.example').read_text(), 0o600)
        write('DEBIAN/conffiles', '/etc/mastervpn/controller.env\n')
        for name in SCRIPTS:
            write(f'DEBIAN/{name}', '#!/bin/sh\nset -eu\n'
                  + 'if [ -n "${DPKG_ROOT:-}" ]; then\n'
                  + '    printf "%s\\n" "Chrootless controller installation is unsupported." >&2\n    exit 1\nfi\n'
                  + (sources / 'maintenance.sh').read_text()
                  + '\n' + (sources / name).read_text(), 0o755)
        with installed.open('rb') as source:
            info['binarySha256'] = hashlib.file_digest(source, 'sha256').hexdigest()
        info['sourceDateEpoch'] = epoch
        write(f'usr/share/doc/{PACKAGE}/build-info.json', json.dumps(info, sort_keys=True, indent=2) + '\n')
        write(f'usr/share/doc/{PACKAGE}/README', (sources / 'README.md').read_text())
        # shlibdeps uses the build host's symbol metadata; never guess the libc floor.
        (work / 'debian').mkdir()
        (work / 'debian/control').write_text(f'Source: {PACKAGE}\n\nPackage: {PACKAGE}\nArchitecture: any\n')
        dependencies = run('dpkg-shlibdeps', '-O', '-e' + str(installed), cwd=work)
        require(dependencies.startswith('shlibs:Depends=') and '\n' not in dependencies, 'Unexpected dependency metadata.')
        depends = dependencies.removeprefix('shlibs:Depends=')
        require(depends != '', 'Missing native library dependencies.')
        size = sum(path.stat().st_size for path in root.rglob('*') if path.is_file() and metadata not in path.parents)
        write('DEBIAN/control', f'''Package: {PACKAGE}
Version: {version}~{REVISION}
Section: net
Priority: optional
Architecture: {architecture}
Maintainer: Local MasterVPN build <root@localhost>
Depends: {depends}, systemd, init-system-helpers (>= 1.54)
Pre-Depends: util-linux
Installed-Size: {(size + 1023) // 1024}
Description: MasterVPN read-only development controller
 Local, unsigned development package. Does not enable VPN connections,
 start or enable its service, install OpenVPN Core, or alter networking.
 Administrator UID configuration and explicit service start are required.
''')
        paths = sorted(path for path in root.rglob('*') if path.is_file() and metadata not in path.parents
                       and path != root / 'etc/mastervpn/controller.env')
        checksums = []
        for path in paths:
            with path.open('rb') as source:
                checksums.append(hashlib.file_digest(source, 'md5').hexdigest() + '  ' + str(path.relative_to(root)))
        write('DEBIAN/md5sums', '\n'.join(checksums) + '\n')
        for path in [*root.rglob('*'), root]:
            if path.is_dir():
                path.chmod(0o755)
            os.utime(path, (epoch, epoch))
        artifact = work / 'controller.deb'
        subprocess.run(['dpkg-deb', '--root-owner-group', '--uniform-compression', '-Zxz', '-z6',
                        '--threads-max=1', '--build', str(root), str(artifact)], check=True,
                       stdout=subprocess.DEVNULL, timeout=120,
                       env={**os.environ, 'SOURCE_DATE_EPOCH': str(epoch), 'LC_ALL': 'C'})
        # Publish atomically without following or replacing any existing output.
        artifact.chmod(0o644)
        os.link(artifact, output)
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path, help='trusted local release mastervpn-service build')
    parser.add_argument('output', type=Path, help='new .deb path; existing files are refused')
    args = parser.parse_args()
    try:
        build(args.binary, args.output.absolute(), int(os.environ.get('SOURCE_DATE_EPOCH', '0')))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Controller package build failed: {error}\n')
    print(f'Built {args.output}; nothing was installed or started.')


if __name__ == '__main__':
    main()
