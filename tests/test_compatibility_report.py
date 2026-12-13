import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/compatibility_report.py'


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CompatibilityReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c',
                        'user.email=test@example.com', 'commit', '--allow-empty', '-qm', 'base'], check=True)
        self.rev = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()
        self.source = self.root / 'corpus.json'
        self.source.write_text('["a", "a"]')
        h = digest(b'a')
        self.manifest = {'schema_version': 1, 'language': 'kql',
                         'source_files': {'corpus.json': digest(self.source.read_bytes())},
                         'cases': [dict(case_id=f'corpus.json:{i}', input_sha256=h, classification='query',
                                        provenance='verified', apis=['parse']) for i in range(2)]}
        self.results = [dict(case_id=f'corpus.json:{i}', api='parse', input_sha256=h,
                             parser_revision=self.rev, errors=[], expression_incomplete=False,
                             expression_present=False, condition_count=0, internal_failure=False,
                             consumption='verified', correctness='verified', expectation_id='oracle-1',
                             evidence_refs=['review/1'], raw_result={}) for i in range(2)]

    def run_report(self, gate='strict', output='report.json'):
        (self.root / 'manifest.json').write_text(json.dumps(self.manifest))
        (self.root / 'results.jsonl').write_text(''.join(json.dumps(x) + '\n' for x in self.results))
        p = subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root), '--manifest', 'manifest.json',
                            '--results', 'results.jsonl', '--output', output, '--revision', self.rev,
                            '--gate', gate], capture_output=True, text=True)
        report = self.root / output
        return p, json.loads(report.read_text()) if report.exists() and output == 'report.json' else None

    def test_complete_repeated_inputs_and_empty_public_result(self):
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['source_occurrences'], 2)
        self.assertEqual(report['unique_input_hashes'], 1)
        self.assertTrue(report['support_complete'])

    def test_inventory_passes_but_strict_fails_for_unverified_semantics(self):
        self.results[0]['correctness'] = 'unverified'
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(report['strict_pass'])
        self.assertFalse(report['support_complete'])
        p, _ = self.run_report('strict')
        self.assertNotEqual(p.returncode, 0)

    def test_missing_extra_duplicate_and_invalid_results_fail(self):
        original = self.results[:]
        for rows in (original[:1], original + [original[0]], original + [dict(original[0], api='extra')],
                     [dict(original[0], internal_failure='false'), original[1]]):
            with self.subTest(rows=rows):
                self.results = rows
                p, _ = self.run_report('inventory')
                self.assertNotEqual(p.returncode, 0)

    def test_debt_and_unresolved_rows_never_pass_strict(self):
        for field, value in (('errors', ['syntax error']), ('expression_incomplete', True),
                             ('consumption', 'failed'), ('internal_failure', True)):
            with self.subTest(field=field):
                original = self.results[0][field]
                self.results[0][field] = value
                p, report = self.run_report('inventory')
                self.assertEqual(p.returncode == 0, field != 'internal_failure')
                self.assertFalse(report['strict_pass'])
                self.results[0][field] = original
        for field in ('classification', 'provenance'):
            original = self.manifest['cases'][0][field]
            self.manifest['cases'][0][field] = 'unresolved'
            p, report = self.run_report('strict')
            self.assertNotEqual(p.returncode, 0)
            self.assertFalse(report['support_complete'])
            self.manifest['cases'][0][field] = original

    def test_control_expected_errors_and_evidence(self):
        case = self.manifest['cases'][0]
        case.update(classification='control', classification_evidence='independent review',
                    expected_errors=['expected error'], expected_expression_incomplete=True)
        self.results[0]['errors'] = ['expected error']
        self.results[0]['expression_incomplete'] = True
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['diagnostic_cases'], 1)
        self.results[0]['expression_incomplete'] = False
        p, _ = self.run_report()
        self.assertNotEqual(p.returncode, 0)
        self.results[0]['expression_incomplete'] = True
        self.results[0]['errors'] = ['different error']
        p, _ = self.run_report()
        self.assertNotEqual(p.returncode, 0)
        self.manifest['cases'][1].update(classification='control', classification_evidence='review',
                                         expected_errors=[], expected_expression_incomplete=False)
        self.results[0]['errors'] = ['expected error']
        p, _ = self.run_report()
        self.assertNotEqual(p.returncode, 0)

    def test_wrong_hash_revision_and_manifest_duplicates_fail(self):
        for field, value in (('input_sha256', '0' * 64), ('parser_revision', '0' * 40)):
            original = self.results[0][field]
            self.results[0][field] = value
            p, _ = self.run_report('inventory')
            self.assertNotEqual(p.returncode, 0)
            self.results[0][field] = original
        self.manifest['source_files']['corpus.json'] = '0' * 64
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.manifest['source_files']['corpus.json'] = digest(self.source.read_bytes())
        self.manifest['cases'].append(dict(self.manifest['cases'][0]))
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_duplicate_json_keys_and_symlink_outputs_rejected(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0)
        (self.root / 'results.jsonl').write_text('{"case_id":"x","case_id":"y"}\n')
        p = subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root), '--manifest', 'manifest.json',
                            '--results', 'results.jsonl', '--output', 'report.json', '--revision', self.rev, '--gate', 'inventory'],
                           capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        (self.root / 'link').symlink_to(self.source)
        p, _ = self.run_report(output='link')
        self.assertNotEqual(p.returncode, 0)

    def test_failed_rerun_invalidates_previous_report(self):
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(report['support_complete'])
        self.results.pop()
        p, report = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.assertTrue(report is None or not report.get('support_complete', False))
        self.results.append(dict(self.results[0], case_id='corpus.json:1'))
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        (self.root / 'results.jsonl').unlink()
        p = subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root), '--manifest', 'manifest.json',
                            '--results', 'results.jsonl', '--output', 'report.json', '--revision', self.rev,
                            '--gate', 'inventory'], capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse((self.root / 'report.json').exists())

    def test_invalid_manifest_metadata_invalidates_previous_report(self):
        for field, invalid in (('language', ''), ('schema_version', 2)):
            with self.subTest(field=field):
                original = self.manifest[field]
                p, report = self.run_report()
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertTrue(report['support_complete'])
                self.manifest[field] = invalid
                p, report = self.run_report()
                self.assertNotEqual(p.returncode, 0)
                self.assertIsNone(report)
                self.manifest[field] = original

    def test_external_revision_must_match_checkout_and_results(self):
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['parser_revision'], self.rev)
        self.rev = '0' * 40
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_committed_manifest_survives_new_checkout_revision(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        subprocess.run(['git', '-C', str(self.root), 'add', 'manifest.json'], check=True)
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c',
                        'user.email=test@example.com', 'commit', '-qm', 'manifest'], check=True)
        before = (self.root / 'manifest.json').read_bytes()
        subprocess.run(['git', '-C', str(self.root), '-c', 'user.name=Test', '-c',
                        'user.email=test@example.com', 'commit', '--allow-empty', '-qm', 'code'], check=True)
        self.rev = subprocess.check_output(['git', '-C', str(self.root), 'rev-parse', 'HEAD'], text=True).strip()
        for row in self.results:
            row['parser_revision'] = self.rev
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual((self.root / 'manifest.json').read_bytes(), before)

    def test_unjustified_control_and_overwrite_fail(self):
        self.manifest['cases'][0]['classification'] = 'control'
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.manifest['cases'][0]['classification'] = 'query'
        p, _ = self.run_report(output='corpus.json')
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(self.source.read_text(), '["a", "a"]')


if __name__ == '__main__':
    unittest.main()
