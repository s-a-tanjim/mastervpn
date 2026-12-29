#!/usr/bin/env python3
"""Build an unsigned controller .deb without installing it.

The default package is the read-only development controller. With
--openvpn-library it is the networking controller, which changes this
computer's routes, DNS and firewall for connections its configured user starts.
"""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'packaging'))
import binary_hardening  # noqa: E402

PACKAGE = 'mastervpn-controller-dev'
REVISION = 'dev4'
NETWORK_PACKAGE = 'mastervpn-controller'
NETWORK_REVISION = 'net2'
# The packages that install the same controller; dpkg replaces one with another.
REPLACED = f'mastervpn, {PACKAGE}'
NETWORK_DEPENDS = 'wireguard-tools, nftables, systemd-resolved, dbus, polkitd, iproute2'
# IKEv2 needs charon; L2TP charon, xl2tpd and pppd; PPTP pppd and pptp;
# AnyConnect, GlobalProtect and Fortinet openconnect. The controller offers each protocol whose helpers are installed and names the
# packages of the others. Suggested, not recommended: charon-systemd and xl2tpd
# start system daemons on installation that MasterVPN does not use.
NETWORK_SUGGESTS = ('charon-systemd, libstrongswan-standard-plugins, libstrongswan-extra-plugins, '
                    'libcharon-extauth-plugins, libcharon-extra-plugins, xl2tpd, ppp, pptp-linux, openconnect')
REMOTE_HOOK_LINKS = ('remote-ip-up', 'remote-ip-down')
# The controller under the name openconnect runs it by, to report a tunnel.
OPENCONNECT_REPORT = 'openconnect-report'
POLICY = 'app.mastervpn.network-control.policy'
SCRIPTS = ('preinst', 'prerm', 'postinst', 'postrm')


def run(*args, cwd=None, library_path=None):
    env = {**os.environ, 'LC_ALL': 'C'}
    if library_path is not None:
        env['LD_LIBRARY_PATH'] = str(library_path)
    return subprocess.run(args, cwd=cwd, check=True, text=True, capture_output=True,
                          timeout=120, env=env).stdout.strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def elf(path, architecture, types):
    with path.open('rb') as source:
        header = source.read(20)
    machine = 62 if architecture == 'amd64' else 183
    return (len(header) == 20 and header[:7] == b'\x7fELF\x02\x01\x01'
            and struct.unpack('<HH', header[16:20]) in tuple((kind, machine) for kind in types))


def runpaths(path):
    dynamic = run('readelf', '-d', str(path))
    return re.findall(r'\((?:RUNPATH|RPATH)\)\s+Library (?:runpath|rpath): \[(.*)\]', dynamic)


def expected_engine_abi():
    source = (ROOT / 'crates/core/src/openvpn/abi.rs').read_text()
    found = re.search(r'^pub const ABI_VERSION: u32 = (\d+);', source, re.MULTILINE)
    require(found is not None, 'crates/core/src/openvpn/abi.rs names no ABI_VERSION.')
    return int(found[1])


def package_version(version, revision, build_id=None):
    """`build_id` tells builds of one version apart; a release has none."""
    require(build_id is None or re.fullmatch(r'[0-9a-z.]+', build_id), 'A build ID has digits, small letters and dots only.')
    return f'{version}~{revision}' + (f'+{build_id}' if build_id else '')


def build(binary, output, epoch, openvpn_library=None, build_id=None):
    network = openvpn_library is not None
    package_name = NETWORK_PACKAGE if network else PACKAGE
    require(0 <= epoch <= 2**32 - 1, 'SOURCE_DATE_EPOCH must be an unsigned 32-bit timestamp.')
    require(not output.exists() and not output.is_symlink(), 'Refusing to replace an existing package.')
    binary = binary.resolve(strict=True)
    require(binary.is_file(), 'Expected a locally built controller executable.')
    architecture = run('dpkg', '--print-architecture')
    require(architecture in ('amd64', 'arm64') and elf(binary, architecture, (2, 3)),
            'Build a native Linux amd64/arm64 controller on the target distribution.')
    binary_hardening.check(binary)
    if network:
        openvpn_library = openvpn_library.resolve(strict=True)
        require(openvpn_library.is_file() and elf(openvpn_library, architecture, (3,)),
                'Expected the native libmastervpn_openvpn.so built for this architecture.')
        abi, expected = ctypes.CDLL(str(openvpn_library)).mvp_ovpn_abi_version(), expected_engine_abi()
        require(abi == expected,
                f'{openvpn_library} has ABI version {abi}, but the controller expects {expected}. Build it again.')
        binary_hardening.check(openvpn_library)
        # The library is installed beside the controller, never on the system path.
        require(runpaths(binary) == ['$ORIGIN'],
                'Build the networking controller with MASTERVPN_OPENVPN_RPATH=$ORIGIN.')
    # $ORIGIN finds the library only once both are installed side by side.
    info = json.loads(run(str(binary), '--build-info',
                          library_path=openvpn_library.parent if network else None))
    version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) is not None, 'Unsupported development package version.')
    protocols = ['WireGuard', 'OpenVPN'] if network else ['WireGuard']
    require(isinstance(info, dict) and set(info) == {'version', 'protocolVersion', 'serveMode', 'networkProtocols', 'maintenanceProtocol'}
            and info['version'] == version
            and type(info['protocolVersion']) is int and info['protocolVersion'] > 0
            and info['serveMode'] == 'readOnly' and info['networkProtocols'] == protocols
            and type(info['maintenanceProtocol']) is int
            and info['maintenanceProtocol'] == 1, 'Controller identity does not match this package and startup protocol.')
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
        libraries = []
        if network:
            library = root / 'usr/lib/mastervpn/libmastervpn_openvpn.so'
            shutil.copyfile(openvpn_library, library)
            library.chmod(0o644)
            libraries.append(library)
        sources = ROOT / 'packaging/linux'
        unit = 'mastervpn-network.service' if network else 'mastervpn.service'
        write('usr/lib/systemd/system/mastervpn.service', (sources / unit).read_text())
        if network:
            # polkit authorizes users; there is no UID to configure.
            write(f'usr/share/polkit-1/actions/{POLICY}', (sources / POLICY).read_text())
            write('usr/lib/systemd/system/mastervpn-lockdown.service',
                  (sources / 'mastervpn-lockdown.service').read_text())
            # Reports IKEv2, L2TP and PPTP links; pppd runs it through two names.
            write('usr/lib/mastervpn/remote-hook', (sources / 'remote-hook').read_text(), 0o755)
            for name in REMOTE_HOOK_LINKS:
                (root / 'usr/lib/mastervpn' / name).symlink_to('remote-hook')
            (root / 'usr/lib/mastervpn' / OPENCONNECT_REPORT).symlink_to(installed.name)
            write('usr/lib/sysusers.d/mastervpn.conf', (sources / 'mastervpn.sysusers').read_text())
        else:
            write('etc/mastervpn/controller.env', (sources / 'controller.env.example').read_text(), 0o600)
            write('DEBIAN/conffiles', '/etc/mastervpn/controller.env\n')
        for name in SCRIPTS:
            fragment = sources / f'network-{name}'
            if not (network and fragment.exists()):
                fragment = sources / name
            write(f'DEBIAN/{name}', '#!/bin/sh\nset -eu\n'
                  + 'if [ -n "${DPKG_ROOT:-}" ]; then\n'
                  + '    printf "%s\\n" "Chrootless controller installation is unsupported." >&2\n    exit 1\nfi\n'
                  + (sources / 'maintenance.sh').read_text()
                  + '\n' + fragment.read_text(), 0o755)
        with installed.open('rb') as source:
            info['binarySha256'] = hashlib.file_digest(source, 'sha256').hexdigest()
        for library in libraries:
            with library.open('rb') as source:
                info['openvpnLibrarySha256'] = hashlib.file_digest(source, 'sha256').hexdigest()
        info['sourceDateEpoch'] = epoch
        write(f'usr/share/doc/{package_name}/build-info.json', json.dumps(info, sort_keys=True, indent=2) + '\n')
        write(f'usr/share/doc/{package_name}/README', (sources / 'README.md').read_text())
        # shlibdeps uses the build host's symbol metadata; never guess the libc floor.
        (work / 'debian').mkdir()
        (work / 'debian/control').write_text(f'Source: {package_name}\n\nPackage: {package_name}\nArchitecture: any\n')
        private = [f'-l{library.parent}' for library in libraries[:1]]
        dependencies = run('dpkg-shlibdeps', '-O', *private, '-e' + str(installed),
                           *('-e' + str(library) for library in libraries), cwd=work)
        require(dependencies.startswith('shlibs:Depends=') and '\n' not in dependencies, 'Unexpected dependency metadata.')
        depends = dependencies.removeprefix('shlibs:Depends=')
        require(depends != '', 'Missing native library dependencies.')
        size = sum(path.stat().st_size for path in root.rglob('*') if path.is_file() and not path.is_symlink() and metadata not in path.parents)
        if network:
            depends += ', ' + NETWORK_DEPENDS
            relations = f'Suggests: {NETWORK_SUGGESTS}\nConflicts: {REPLACED}\nReplaces: {REPLACED}\n'
            description = '''MasterVPN connection controller
 Runs the WireGuard, OpenVPN, IKEv2, L2TP, PPTP, SSTP, AnyConnect,
 GlobalProtect and Fortinet connection controller as a system service,
 enabled and started on installation. Users signed in at this
 computer (polkit action app.mastervpn.network-control) can connect and
 disconnect; connections change this computer's routes, DNS and firewall.
 Upgrades and removal are refused while a connection owns networking.
'''
        else:
            relations = ''
            description = '''MasterVPN read-only development controller
 Local, unsigned development package. Does not enable VPN connections,
 start or enable its service, install OpenVPN Core, or alter networking.
 Administrator UID configuration and explicit service start are required.
'''
        write('DEBIAN/control', f'''Package: {package_name}
Version: {package_version(version, NETWORK_REVISION if network else REVISION, build_id)}
Section: net
Priority: optional
Architecture: {architecture}
Maintainer: Local MasterVPN build <root@localhost>
Depends: {depends}, systemd, init-system-helpers (>= 1.54)
Pre-Depends: util-linux
{relations}Installed-Size: {(size + 1023) // 1024}
Description: {description}''')
        paths = sorted(path for path in root.rglob('*') if path.is_file() and not path.is_symlink() and metadata not in path.parents
                       and path != root / 'etc/mastervpn/controller.env')
        checksums = []
        for path in paths:
            with path.open('rb') as source:
                checksums.append(hashlib.file_digest(source, 'md5').hexdigest() + '  ' + str(path.relative_to(root)))
        write('DEBIAN/md5sums', '\n'.join(checksums) + '\n')
        for path in [*root.rglob('*'), root]:
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
            os.utime(path, (epoch, epoch), follow_symlinks=False)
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
    parser.add_argument('--openvpn-library', type=Path,
                        help='libmastervpn_openvpn.so; builds the networking controller package')
    parser.add_argument('--build-id',
                        help='added to the package version, so that a newer build upgrades an older one of the same version')
    args = parser.parse_args()
    try:
        build(args.binary, args.output.absolute(), int(os.environ.get('SOURCE_DATE_EPOCH', '0')),
              args.openvpn_library, args.build_id)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f'Controller package build failed: {error}\n')
    print(f'Built {args.output}; nothing was installed or started.')


if __name__ == '__main__':
    main()
