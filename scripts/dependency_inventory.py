#!/usr/bin/env python3
"""Generate offline CycloneDX build-input inventories, not binary attestations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
COMPONENTS = {
    'controller': ('Cargo.toml', 'Cargo.lock', 'mastervpn-service'),
    'desktop': ('Cargo.toml', 'Cargo.lock', 'mastervpn-desktop'),
    'openvpn': ('experiments/openvpn/Cargo.toml', 'experiments/openvpn/Cargo.lock', 'mastervpn-openvpn-abi-test'),
}
LIMITS = ('Pre-build dependency inventory. Cargo uses the filtered workspace resolution and may include '
          'features unified with other workspace packages. Normal/build dependencies are included; dev-only '
          'edges are excluded. Build dependencies and proc macros are not necessarily shipped. npm includes '
          'development/optional packages reported from its lockfile. System libraries, compiler runtimes, '
          'drivers, nested vendored source and final linked/bundled contents require separate inventory. '
          'Declared licenses are metadata, not a compatibility or notice-compliance determination.')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def prop(name, value):
    return {'name': 'mastervpn:' + name, 'value': str(value)}


def command(*args):
    executable = shutil.which(args[0])
    require(executable is not None, 'Required inventory tool is not installed: ' + args[0])
    result = subprocess.run([executable, *args[1:]], cwd=ROOT, text=True, capture_output=True,
                            timeout=120, env={**os.environ, 'CARGO_NET_OFFLINE': 'true'})
    require(result.returncode == 0,
            args[0] + ' inventory command failed; ensure the locked dependencies are cached. No download was attempted.')
    return result.stdout


def inputs(properties, paths, root):
    for relative in sorted(set(paths)):
        value = prop('input:' + relative + ':sha256', sha256(root / relative))
        previous = [p for p in properties if p['name'] == value['name']]
        require(not previous or previous == [value], 'An inventory input changed during generation.')
        if not previous:
            properties.append(value)


def cargo_bom(metadata, lock, package, target, root=ROOT):
    packages = {p['id']: p for p in metadata['packages']}
    nodes = {n['id']: n for n in metadata['resolve']['nodes']}
    roots = [p for p in packages.values() if p['name'] == package and p['source'] is None]
    require(len(roots) == 1, 'Expected one local inventory root package.')
    root_id = roots[0]['id']
    pending, edges = [root_id], {}
    while pending:
        identity = pending.pop()
        if identity in edges:
            continue
        require(identity in nodes and identity in packages, 'Unresolved package in dependency graph.')
        dependencies = {dep['pkg'] for dep in nodes[identity]['deps']
                        if any(kind['kind'] in (None, 'build') for kind in dep['dep_kinds'])}
        edges[identity] = dependencies
        pending.extend(dependencies)
    checksums = {(p['name'], p['version'], p.get('source')): p.get('checksum') for p in lock['package']}
    components, manifests = {}, []
    for identity in sorted(edges):
        p = packages[identity]
        source = p['source']
        require(source in (None, REGISTRY), 'Unsupported Cargo source; add explicit inventory handling before release.')
        properties = [prop('cargo:features', ','.join(sorted(nodes[identity]['features'])))]
        component = {'type': 'library', 'name': p['name'], 'version': p['version'], 'properties': properties}
        if source is None:
            relative = Path(p['manifest_path']).resolve().relative_to(root.resolve()).as_posix()
            manifests.append(relative)
            component['bom-ref'] = 'mastervpn:local:' + relative
            properties.append(prop('manifest', relative))
        else:
            purl = 'pkg:cargo/' + quote(p['name'], safe='') + '@' + quote(p['version'], safe='')
            component.update({'bom-ref': purl, 'purl': purl})
            checksum = checksums.get((p['name'], p['version'], source))
            require(isinstance(checksum, str) and re.fullmatch('[0-9a-f]{64}', checksum),
                    'A resolved Cargo registry package has no locked SHA-256.')
            component['hashes'] = [{'alg': 'SHA-256', 'content': checksum}]
            properties.append(prop('hashSubject', 'Cargo registry archive; checksum recorded from Cargo.lock'))
        declared = p.get('license')
        if declared:
            properties.append(prop('declaredLicense', declared))
            # Preserve legacy Cargo slash syntax without interpreting it as SPDX.
            component['licenses'] = [{'license': {'name': declared}}] if '/' in declared else [{'expression': declared}]
            if '/' in declared:
                properties.append(prop('licenseReview', 'legacy Cargo declaration'))
        elif p.get('license_file'):
            base = Path(p['manifest_path']).resolve().parent
            license_path = (base / p['license_file']).resolve()
            relative = license_path.relative_to(base).as_posix()
            properties.extend([prop('licenseFile', relative), prop('licenseFileSha256', sha256(license_path))])
        else:
            properties.append(prop('licenseReview', 'missing declaration'))
        components[identity] = component
    root_component = components.pop(root_id)
    root_component['type'] = 'application'
    all_components = {root_id: root_component, **components}
    properties = [prop('target', target), prop('limitations', LIMITS)]
    inputs(properties, manifests, root)
    return {
        '$schema': 'http://cyclonedx.org/schema/bom-1.5.schema.json',
        'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
        'metadata': {'lifecycles': [{'phase': 'pre-build'}], 'component': root_component, 'properties': properties},
        'components': sorted(components.values(), key=lambda c: c['bom-ref']),
        'dependencies': sorted([{'ref': all_components[key]['bom-ref'],
                                 'dependsOn': sorted(all_components[dep]['bom-ref'] for dep in values)}
                                for key, values in edges.items()], key=lambda e: e['ref']),
        'compositions': [{'aggregate': 'incomplete', 'assemblies': [root_component['bom-ref']]}],
    }


def add_openvpn(bom, root=ROOT):
    pin = json.loads((root / 'experiments/openvpn/source-license.json').read_text())
    cmake = (root / 'experiments/openvpn/CMakeLists.txt').read_text()
    require(re.fullmatch('[0-9a-f]{40}', pin['revision'])
            and re.fullmatch('[0-9a-f]{64}', pin['archiveSha256'])
            and re.fullmatch('[0-9a-f]{64}', pin['licenseSha256']),
            'Invalid OpenVPN source pin.')
    url = 'https://codeload.github.com/OpenVPN/openvpn3/tar.gz/' + pin['revision']
    require(re.findall(r'^\s*URL (\S+)\s*$', cmake, re.M) == [url]
            and re.findall(r'^\s*URL_HASH SHA256=(\S+)\s*$', cmake, re.M) == [pin['archiveSha256']],
            'OpenVPN source pin changed; review the license evidence before regenerating the inventory.')
    component = {
        'type': 'library', 'bom-ref': 'mastervpn:openvpn3:' + pin['revision'],
        'name': pin['name'], 'version': pin['version'],
        'licenses': [{'expression': pin['declaredLicense']}],
        'hashes': [{'alg': 'SHA-256', 'content': pin['archiveSha256']}],
        'externalReferences': [{'type': 'distribution', 'url': url},
                               {'type': 'license', 'url': 'https://github.com/OpenVPN/openvpn3/blob/'
                                + pin['revision'] + '/' + pin['licenseFile']}],
        'properties': [prop('hashSubject', 'Pinned upstream source archive, before local overlays'),
                       prop('revision', pin['revision']), prop('licenseFileSha256', pin['licenseSha256']),
                       prop('licenseNote', pin['note']), prop('nativeDependencies', 'OpenSSL, LZ4 and Asio versions/contents are not collected here')],
    }
    bom['components'].append(component)
    bom['dependencies'].append({'ref': component['bom-ref'], 'dependsOn': []})
    root_ref = bom['metadata']['component']['bom-ref']
    next(edge for edge in bom['dependencies'] if edge['ref'] == root_ref)['dependsOn'].append(component['bom-ref'])
    inputs(bom['metadata']['properties'], ['experiments/openvpn/CMakeLists.txt',
           'experiments/openvpn/source-license.json', 'experiments/openvpn/core_overlay.cmake'], root)


def add_phone_engine(bom, root=ROOT):
    """What a phone app is linked with besides crates: the OpenVPN engine, and the libraries inside it."""
    add_openvpn(bom, root)
    script = 'packaging/mobile/build-openvpn.sh'
    source = (root / script).read_text()
    commits = re.findall(r'^vcpkg_commit=([0-9a-f]{40})$', source, re.M)
    versions = re.findall(r'^# vcpkg release \S+ \(OpenSSL (\S+), LZ4 (\S+), Asio (\S+)\)\.$', source, re.M)
    require(len(commits) == 1 and len(versions) == 1, 'The phone engine build no longer names its vcpkg pin and versions.')
    core = next(c for c in bom['components'] if c['name'] == 'openvpn3')
    edge = next(edge for edge in bom['dependencies'] if edge['ref'] == core['bom-ref'])
    core['properties'] = [p for p in core['properties'] if p['name'] != 'mastervpn:nativeDependencies']
    licenses = {'openssl': 'Apache-2.0', 'lz4': 'BSD-2-Clause', 'asio': 'BSL-1.0'}
    for (name, license), version in zip(licenses.items(), versions[0], strict=True):
        reference = f'mastervpn:vcpkg:{name}@{version}'
        bom['components'].append({'type': 'library', 'bom-ref': reference, 'name': name, 'version': version,
                                  'licenses': [{'expression': license}],
                                  'properties': [prop('vcpkgCommit', commits[0]), prop('linkage', 'static, in the app')]})
        bom['dependencies'].append({'ref': reference, 'dependsOn': []})
        edge['dependsOn'].append(reference)
    inputs(bom['metadata']['properties'], [script], root)


def validate_graph(bom):
    require(bom.get('bomFormat') == 'CycloneDX' and bom.get('specVersion') == '1.5', 'Unexpected SBOM format.')
    refs = [c['bom-ref'] for c in [bom['metadata']['component'], *bom['components']]]
    require(len(refs) == len(set(refs)), 'Duplicate component identity.')
    graph = bom['dependencies']
    require(len({edge['ref'] for edge in graph}) == len(graph), 'Duplicate graph node.')
    require({edge['ref'] for edge in graph} == set(refs), 'Dependency graph omits a component.')
    require(all(dep in refs for edge in graph for dep in edge['dependsOn']), 'Dangling dependency reference.')


def generate(component, target):
    if component == 'frontend':
        bom = json.loads(command('npm', 'sbom', '--package-lock-only', '--sbom-format', 'cyclonedx',
                                 '--sbom-type', 'application', '--offline', '--ignore-scripts'))
        bom.pop('serialNumber', None)
        bom['metadata'].pop('timestamp', None)
        properties = bom['metadata'].setdefault('properties', [])
        properties.append(prop('limitations', LIMITS))
        inputs(properties, ['package.json', 'package-lock.json', 'apps/desktop/package.json'], ROOT)
        bom['compositions'] = [{'aggregate': 'incomplete', 'assemblies': [bom['metadata']['component']['bom-ref']]}]
    else:
        manifest, lockfile, package = COMPONENTS[component]
        metadata = json.loads(command('cargo', 'metadata', '--format-version', '1', '--locked', '--offline',
                                      '--filter-platform', target, '--manifest-path', manifest))
        bom = cargo_bom(metadata, tomllib.loads((ROOT / lockfile).read_text()), package, target)
        inputs(bom['metadata']['properties'], [manifest, lockfile], ROOT)
        bom['metadata']['properties'].append(prop('cargoVersion', command('cargo', '--version').strip()))
        if component == 'openvpn':
            add_openvpn(bom)
            inputs(bom['metadata']['properties'], ['Cargo.toml'], ROOT)
        elif component == 'desktop' and re.search('-(android|ios)', target):
            add_phone_engine(bom)
    inputs(bom['metadata']['properties'], ['scripts/dependency_inventory.py'], ROOT)
    bom['components'].sort(key=lambda c: c['bom-ref'])
    for edge in bom['dependencies']:
        edge['dependsOn'].sort()
    bom['dependencies'].sort(key=lambda e: e['ref'])
    validate_graph(bom)
    return bom


def write_new(output, bom):
    require(not output.exists() and not output.is_symlink(), 'Refusing to replace an existing inventory.')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.mastervpn-inventory-', dir=output.parent) as temporary:
        staged = Path(temporary) / 'inventory.json'
        staged.write_text(json.dumps(bom, indent=2, sort_keys=True) + '\n')
        os.link(staged, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('component', choices=[*COMPONENTS, 'frontend'])
    parser.add_argument('output', type=Path, help='new .cdx.json path; existing files are refused')
    parser.add_argument('--target', help='Rust target triple; defaults to rustc host, not a compatibility claim')
    args = parser.parse_args()
    try:
        require(not args.output.exists() and not args.output.is_symlink(), 'Refusing to replace an existing inventory.')
        target = args.target
        if args.component != 'frontend':
            if target is None:
                target = next(line.removeprefix('host: ') for line in command('rustc', '-vV').splitlines() if line.startswith('host: '))
            require(re.fullmatch('[a-zA-Z0-9_.-]+', target), 'Expected a Rust target triple.')
        bom = generate(args.component, target)
        write_new(args.output.absolute(), bom)
    except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError) as error:
        parser.exit(1, f'Inventory generation failed: {error}\n')
    entries = [bom['metadata']['component'], *bom['components']]
    missing = sum(not entry.get('licenses') for entry in entries)
    print(f'Wrote {args.output}: {len(entries)} components; {missing} without a license declaration. Pre-build inventory only.')


if __name__ == '__main__':
    main()
