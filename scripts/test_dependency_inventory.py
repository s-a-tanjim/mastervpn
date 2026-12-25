#!/usr/bin/env python3
"""Offline inventory checks; no package downloads or native builds."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dependency_inventory as inventory


class InventoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.metadata = {'packages': [], 'resolve': {'nodes': []}}
        self.lock = {'package': []}
        self.package('app', 'app', '1.0', None)
        self.package('core', 'core', '1.0', None)
        self.package('http1', 'http', '1.0', inventory.REGISTRY, 'MIT OR Apache-2.0')
        self.package('http2', 'http', '2.0', inventory.REGISTRY, 'MIT')
        self.package('builder', 'builder', '1.0', inventory.REGISTRY, 'MIT/Apache-2.0')
        self.package('tests', 'tests', '1.0', inventory.REGISTRY, 'MIT')
        self.package('unrelated', 'unrelated', '1.0', None)
        self.edge('app', 'http1')
        self.edge('app', 'core')
        self.edge('app', 'builder', 'build')
        self.edge('app', 'tests', 'dev')
        self.edge('http1', 'http2')
        self.edge('http2', 'http1')  # A repeated/cyclic visit must terminate.
        self.edge('builder', 'http2')

    def package(self, identity, name, version, source, license=None):
        manifest = self.root / identity / 'Cargo.toml'
        manifest.parent.mkdir()
        manifest.write_text(f'[package]\nname = "{name}"\nversion = "{version}"\n')
        self.metadata['packages'].append({'id': identity, 'name': name, 'version': version,
                                         'source': source, 'manifest_path': str(manifest),
                                         'license': license, 'license_file': None})
        self.metadata['resolve']['nodes'].append({'id': identity, 'deps': [], 'features': ['z', 'a']})
        self.lock['package'].append({'name': name, 'version': version, 'source': source,
                                     'checksum': inventory.sha256(manifest)})

    def edge(self, source, target, kind=None):
        node = next(n for n in self.metadata['resolve']['nodes'] if n['id'] == source)
        node['deps'].append({'pkg': target, 'dep_kinds': [{'kind': kind}]})

    def bom(self):
        return inventory.cargo_bom(self.metadata, self.lock, 'app', 'x86_64-unknown-linux-gnu', self.root)

    def test_root_closure_keeps_build_edges_and_distinct_versions(self):
        bom = self.bom()
        inventory.validate_graph(bom)
        self.assertEqual(bom['metadata']['component']['name'], 'app')
        self.assertEqual({(p['name'], p['version']) for p in bom['components']},
                         {('core', '1.0'), ('http', '1.0'), ('http', '2.0'), ('builder', '1.0')})
        edges = {n['ref']: n['dependsOn'] for n in bom['dependencies']}
        self.assertIn('pkg:cargo/builder@1.0', edges['mastervpn:local:app/Cargo.toml'])
        self.assertEqual(edges['pkg:cargo/http@1.0'], ['pkg:cargo/http@2.0'])
        self.assertEqual(bom['compositions'][0]['aggregate'], 'incomplete')
        self.assertEqual(bom['metadata']['lifecycles'], [{'phase': 'pre-build'}])

    def test_licenses_preserve_expressions_and_legacy_declarations_without_guessing(self):
        bom = self.bom()
        entries = {p['name']: p for p in bom['components'] if p['version'] == '1.0'}
        self.assertEqual(entries['http']['licenses'], [{'expression': 'MIT OR Apache-2.0'}])
        self.assertEqual(entries['builder']['licenses'], [{'license': {'name': 'MIT/Apache-2.0'}}])
        self.assertNotIn('licenses', entries['core'])
        self.assertIn(inventory.prop('licenseReview', 'missing declaration'), entries['core']['properties'])

    def test_license_file_records_evidence_without_leaking_paths_or_inventing_spdx(self):
        core = next(p for p in self.metadata['packages'] if p['id'] == 'core')
        core['license_file'] = 'LICENSE'
        license_file = self.root / 'core/LICENSE'
        license_file.write_text('A fixture license, not an SPDX expression.\n')
        bom = self.bom()
        component = next(p for p in bom['components'] if p['name'] == 'core')
        self.assertNotIn('licenses', component)
        self.assertIn(inventory.prop('licenseFileSha256', inventory.sha256(license_file)), component['properties'])
        self.assertNotIn(str(self.root), json.dumps(bom))
        self.assertNotIn('purl', component)
        core['license_file'] = '../outside'
        with self.assertRaises(ValueError):
            self.bom()

    def test_locked_archive_checksums_are_required_and_source_specific(self):
        entry = next(p for p in self.lock['package'] if p['name'] == 'http' and p['version'] == '1.0')
        expected = entry['checksum']
        http = next(p for p in self.bom()['components'] if p['bom-ref'] == 'pkg:cargo/http@1.0')
        self.assertEqual(http['hashes'], [{'alg': 'SHA-256', 'content': expected}])
        for checksum in (None, 'not-a-sha256'):
            entry['checksum'] = checksum
            with self.assertRaisesRegex(ValueError, 'no locked SHA-256'):
                self.bom()
        entry['checksum'], entry['source'] = expected, 'another registry'
        with self.assertRaisesRegex(ValueError, 'no locked SHA-256'):
            self.bom()

    def test_unsupported_sources_and_unresolved_edges_refuse_partial_inventories(self):
        package = next(p for p in self.metadata['packages'] if p['id'] == 'http1')
        package['source'] = 'git+https://example.invalid/repo'
        with self.assertRaisesRegex(ValueError, 'Unsupported Cargo source'):
            self.bom()
        package['source'] = inventory.REGISTRY
        self.edge('core', 'missing')
        with self.assertRaisesRegex(ValueError, 'Unresolved package'):
            self.bom()

    def test_duplicate_roots_and_outside_local_packages_are_rejected(self):
        self.metadata['packages'].append({**self.metadata['packages'][0], 'id': 'other-app'})
        with self.assertRaisesRegex(ValueError, 'one local inventory root'):
            self.bom()
        self.metadata['packages'].pop()
        self.metadata['packages'][0]['manifest_path'] = str(self.root.parent / 'Cargo.toml')
        with self.assertRaises(ValueError):
            self.bom()

    def test_output_is_stable_under_metadata_reordering(self):
        expected = self.bom()
        self.metadata['packages'].reverse()
        self.metadata['resolve']['nodes'].reverse()
        for node in self.metadata['resolve']['nodes']:
            node['deps'].reverse()
            node['features'].reverse()
        self.assertEqual(expected, self.bom())
        first, second = self.root / 'first.json', self.root / 'second.json'
        inventory.write_new(first, expected)
        inventory.write_new(second, self.bom())
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_input_evidence_is_unique_and_detects_changed_files(self):
        props = []
        inventory.inputs(props, ['app/Cargo.toml'], self.root)
        inventory.inputs(props, ['app/Cargo.toml'], self.root)
        self.assertEqual(len(props), 1)
        (self.root / 'app/Cargo.toml').write_text('changed')
        with self.assertRaisesRegex(ValueError, 'input changed'):
            inventory.inputs(props, ['app/Cargo.toml'], self.root)

    def test_invalid_graph_cannot_be_emitted(self):
        good = self.bom()
        for fault in ('duplicate component', 'duplicate edge', 'missing node', 'dangling reference'):
            with self.subTest(fault=fault):
                broken = deepcopy(good)
                if fault == 'duplicate component':
                    broken['components'].append(broken['components'][0])
                elif fault == 'duplicate edge':
                    broken['dependencies'].append(broken['dependencies'][0])
                elif fault == 'missing node':
                    broken['dependencies'].pop()
                else:
                    broken['dependencies'][0]['dependsOn'].append('missing')
                with self.assertRaises(ValueError):
                    inventory.validate_graph(broken)

    def test_existing_files_symlinks_and_racing_writers_are_not_replaced(self):
        output = self.root / 'inventory.json'
        output.write_text('keep')
        with self.assertRaisesRegex(ValueError, 'Refusing to replace'):
            inventory.write_new(output, self.bom())
        self.assertEqual(output.read_text(), 'keep')
        link = self.root / 'link.json'
        link.symlink_to(self.root / 'missing.json')
        with self.assertRaisesRegex(ValueError, 'Refusing to replace'):
            inventory.write_new(link, self.bom())
        self.assertTrue(link.is_symlink())
        race = self.root / 'race.json'
        original_link = os.link

        def other_writer(source, destination):
            destination.write_text('other writer')
            original_link(source, destination)

        with patch.object(inventory.os, 'link', side_effect=other_writer):
            with self.assertRaises(FileExistsError):
                inventory.write_new(race, self.bom())
        self.assertEqual(race.read_text(), 'other writer')
        self.assertEqual(list(self.root.glob('.mastervpn-inventory-*')), [])

    def test_frontend_uses_offline_lockfile_graph_and_removes_variable_metadata(self):
        source = self.bom()
        source['serialNumber'] = 'urn:uuid:00000000-0000-0000-0000-000000000000'
        source['metadata']['timestamp'] = '2026-11-19T00:00:00Z'
        with patch.object(inventory, 'command', return_value=json.dumps(source)) as command:
            bom = inventory.generate('frontend', None)
        self.assertNotIn('serialNumber', bom)
        self.assertNotIn('timestamp', bom['metadata'])
        self.assertEqual(bom['dependencies'], source['dependencies'])
        self.assertIn('--offline', command.call_args.args)
        self.assertIn('--package-lock-only', command.call_args.args)
        self.assertIn('--ignore-scripts', command.call_args.args)
        source['dependencies'].pop()
        with patch.object(inventory, 'command', return_value=json.dumps(source)):
            with self.assertRaises(ValueError):
                inventory.generate('frontend', None)

    def test_command_failure_is_sanitized_and_cargo_networking_is_disabled(self):
        with patch.object(inventory.shutil, 'which', return_value='/tools/cargo'), \
             patch.object(inventory.subprocess, 'run') as run:
            run.return_value.returncode = 1
            run.return_value.stderr = 'private checkout path or repository credentials'
            with self.assertRaisesRegex(ValueError, 'locked dependencies are cached') as failure:
                inventory.command('cargo', 'metadata', '--offline')
        self.assertNotIn('private', str(failure.exception))
        self.assertEqual(run.call_args.kwargs['env']['CARGO_NET_OFFLINE'], 'true')
        self.assertNotIn('shell', run.call_args.kwargs)

    def copy_openvpn_pin(self, directory):
        directory.mkdir(parents=True)
        for filename in ('source-license.json', 'CMakeLists.txt', 'core_overlay.cmake'):
            (directory / filename).write_bytes((inventory.ROOT / 'experiments/openvpn' / filename).read_bytes())

    def test_openvpn_records_the_pinned_archive_and_refuses_unreviewed_drift(self):
        experiment = self.root / 'experiments/openvpn'
        self.copy_openvpn_pin(experiment)
        bom = self.bom()
        inventory.add_openvpn(bom, self.root)
        inventory.validate_graph(bom)
        core = next(p for p in bom['components'] if p['name'] == 'openvpn3')
        pin = json.loads((experiment / 'source-license.json').read_text())
        self.assertEqual(core['hashes'][0]['content'], pin['archiveSha256'])
        self.assertEqual(core['licenses'], [{'expression': 'AGPL-3.0-only OR MPL-2.0'}])
        for field, value in [('revision', 'a' * 40), ('archiveSha256', 'b' * 64), ('licenseSha256', 'invalid')]:
            with self.subTest(field=field):
                (experiment / 'source-license.json').write_text(json.dumps({**pin, field: value}))
                with self.assertRaisesRegex(ValueError, 'pin'):
                    inventory.add_openvpn(self.bom(), self.root)

    def test_a_phone_app_lists_the_engine_and_the_libraries_inside_it(self):
        self.copy_openvpn_pin(self.root / 'experiments/openvpn')
        script = self.root / 'packaging/mobile/build-openvpn.sh'
        script.parent.mkdir(parents=True)
        source = (inventory.ROOT / 'packaging/mobile/build-openvpn.sh').read_text()
        script.write_text(source)
        bom = self.bom()
        inventory.add_phone_engine(bom, self.root)
        inventory.validate_graph(bom)
        core = next(p for p in bom['components'] if p['name'] == 'openvpn3')
        inside = next(edge for edge in bom['dependencies'] if edge['ref'] == core['bom-ref'])['dependsOn']
        self.assertEqual([ref.split(':')[-1].split('@')[0] for ref in inside], ['openssl', 'lz4', 'asio'])
        script.write_text(source.replace('vcpkg_commit=', 'commit='))
        with self.assertRaisesRegex(ValueError, 'pin'):
            inventory.add_phone_engine(self.bom(), self.root)


if __name__ == '__main__':
    unittest.main()
