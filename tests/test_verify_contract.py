import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/verify_contract.py'


def load():
    spec = importlib.util.spec_from_file_location('verify_contract', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'truth_test.go'
        self.source.write_text('package p\nfunc TestTruth(t *testing.T) {}\nfunc helper() {}\nfunc FuzzTruth(f *testing.F) {}\n')
        (self.root / 'README.md').write_text('Claims and limitations')
        (self.root / 'go.mod').write_text('module p\n')
        self.manifest = {'schema_version': 2, 'go_modules': ['go.mod'], 'language': 'p',
                         'evidence_files': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                            for p in (self.source, self.root / 'README.md')},
                         'capabilities': [{'id': 'p.truth', 'contract': 'Preserve truth',
                                           'declared_status': 'partial', 'evidence_strength': ['semantic'],
                                           'evidence': [{'path': 'truth_test.go', 'symbol': 'helper',
                                                         'what_it_asserts': 'Truth cases'},
                                                        {'path': 'README.md', 'symbol': 'Supported syntax prose',
                                                         'what_it_asserts': 'Bounded claim'}],
                                           'remaining_gap': 'No vendor execution'}],
                         'fuzz_targets': ['FuzzTruth']}

    def verify(self):
        path = self.root / 'contract.json'
        path.write_text(json.dumps(self.manifest))
        return load().verify(self.root, path)

    def test_valid_helper_and_prose_anchors(self):
        self.assertEqual(self.verify()['capabilities'], 1)

    def test_github_output_only_after_validated_inventory(self):
        manifest = self.root / 'contract.json'
        manifest.write_text(json.dumps(self.manifest))
        output = self.root / 'outputs'
        command = [sys.executable, str(SCRIPT), '--root', str(self.root),
                   '--manifest', 'contract.json', '--github-output', str(output)]
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(output.read_text(), 'fuzz-targets=["FuzzTruth"]\n')
        output.unlink()
        self.source.write_text('// drift')
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(output.exists())

    def module(self, relative):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('module nested\n')
        return path

    def test_undeclared_nested_and_hidden_modules(self):
        self.module('generator/go.mod')
        self.module('.tools/go.mod')
        with self.assertRaisesRegex(ValueError, r'missing declarations: .tools/go.mod, generator/go.mod'):
            self.verify()
        self.manifest['go_modules'] += ['generator/go.mod', '.tools/go.mod']
        self.assertEqual(self.verify()['capabilities'], 1)

    def test_stale_module_declarations(self):
        self.manifest['go_modules'] += ['removed/go.mod', 'old/go.mod']
        with self.assertRaisesRegex(ValueError, r'stale declarations: old/go.mod, removed/go.mod'):
            self.verify()

    def test_required_unique_normalized_module_declarations(self):
        variants = [None, [], 'go.mod', ['go.mod', 'go.mod'], ['nested/go.mod'],
                    ['go.mod', 1], ['go.mod', 'go.sum'], ['go.mod', '../go.mod'],
                    ['go.mod', '/go.mod'], ['go.mod', './go.mod'],
                    ['go.mod', 'a//go.mod'], ['go.mod', 'a/../go.mod'],
                    ['go.mod', 'a\\go.mod']]
        for value in variants:
            with self.subTest(value=value):
                self.manifest['go_modules'] = value
                with self.assertRaises(ValueError):
                    self.verify()
        del self.manifest['go_modules']
        with self.assertRaises(ValueError):
            self.verify()

    def test_old_schema_requires_immutable_old_verifier(self):
        self.manifest['schema_version'] = 1
        with self.assertRaisesRegex(ValueError, 'schema_version must be 2'):
            self.verify()

    def test_only_git_and_vendor_directories_are_excluded(self):
        for relative in ['vendor/example/go.mod', '.git/worktrees/go.mod',
                         'nested/vendor/example/go.mod', 'nested/.git/go.mod']:
            self.module(relative)
        self.assertEqual(self.verify()['capabilities'], 1)
        self.module('testdata/go.mod')
        with self.assertRaisesRegex(ValueError, 'missing declarations: testdata/go.mod'):
            self.verify()

    def test_symlink_module_files_are_rejected_even_when_undeclared(self):
        (self.root / 'nested').mkdir()
        (self.root / 'nested/go.mod').symlink_to(self.root / 'go.mod')
        with self.assertRaisesRegex(ValueError, 'symlink.*nested/go.mod'):
            self.verify()
        self.manifest['go_modules'].append('nested/go.mod')
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_directories_are_not_followed_or_valid_declarations(self):
        with tempfile.TemporaryDirectory() as external:
            (Path(external) / 'go.mod').write_text('module external\n')
            (self.root / 'linked').symlink_to(external, target_is_directory=True)
            self.assertEqual(self.verify()['capabilities'], 1)
            self.manifest['go_modules'].append('linked/go.mod')
            with self.assertRaises(ValueError):
                self.verify()

    def test_directory_named_go_mod_is_not_a_module(self):
        (self.root / 'nested/go.mod').mkdir(parents=True)
        self.assertEqual(self.verify()['capabilities'], 1)
        self.manifest['go_modules'].append('nested/go.mod')
        with self.assertRaises(ValueError):
            self.verify()

    def test_module_failure_emits_no_outputs(self):
        self.module('generator/go.mod')
        (self.root / 'contract.json').write_text(json.dumps(self.manifest))
        output = self.root / 'outputs'
        command = [sys.executable, str(SCRIPT), '--root', str(self.root),
                   '--manifest', 'contract.json', '--github-output', str(output)]
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    output.write_text('prior=value\n')
                result = subprocess.run(command, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('generator/go.mod', result.stderr)
                self.assertEqual(result.stdout, '')
                if existing:
                    self.assertEqual(output.read_text(), 'prior=value\n')
                else:
                    self.assertFalse(output.exists())

    def test_hash_drift(self):
        self.source.write_text(self.source.read_text() + '// drift\n')
        with self.assertRaisesRegex(ValueError, 'hash'): self.verify()

    def test_missing_anchor(self):
        self.manifest['capabilities'][0]['evidence'][0]['symbol'] = 'TestMissing'
        with self.assertRaisesRegex(ValueError, 'anchor'): self.verify()

    def test_comment_is_not_function_anchor(self):
        self.source.write_text('// func TestMissing(t *testing.T) {}\npackage p\nfunc FuzzTruth(f *testing.F) {}\n')
        self.manifest['evidence_files']['truth_test.go'] = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.manifest['capabilities'][0]['evidence'][0]['symbol'] = 'TestMissing'
        with self.assertRaisesRegex(ValueError, 'anchor'): self.verify()

    def test_missing_fuzz_target(self):
        self.manifest['fuzz_targets'] = ['FuzzAbsent']
        with self.assertRaisesRegex(ValueError, 'fuzz target'): self.verify()

    def test_traversal_and_symlinks(self):
        for path in ('../outside', '/etc/passwd', 'linked'):
            with self.subTest(path=path):
                if path == 'linked': (self.root / path).symlink_to(self.source)
                self.manifest['evidence_files'] = {path: '0' * 64}
                with self.assertRaises(ValueError): self.verify()

    def test_malformed_shapes_and_vocab(self):
        variants = [('schema_version', True), ('language', ''), ('evidence_files', []),
                    ('capabilities', {}), ('fuzz_targets', ['FuzzTruth', 'FuzzTruth'])]
        for key, value in variants:
            with self.subTest(key=key):
                previous = self.manifest[key]; self.manifest[key] = value
                with self.assertRaises(ValueError): self.verify()
                self.manifest[key] = previous
        for key, value in [('id', '../bad'), ('declared_status', 'yes'),
                           ('evidence_strength', ['unknown']), ('evidence', []), ('remaining_gap', 1)]:
            with self.subTest(key=key):
                previous = self.manifest['capabilities'][0][key]
                self.manifest['capabilities'][0][key] = value
                with self.assertRaises(ValueError): self.verify()
                self.manifest['capabilities'][0][key] = previous

    def test_duplicate_capability_and_unhashed_evidence(self):
        self.manifest['capabilities'] *= 2
        with self.assertRaisesRegex(ValueError, 'duplicate'): self.verify()
        self.manifest['capabilities'] = self.manifest['capabilities'][:1]
        del self.manifest['evidence_files']['truth_test.go']
        with self.assertRaisesRegex(ValueError, 'evidence_files'): self.verify()


if __name__ == '__main__': unittest.main()
