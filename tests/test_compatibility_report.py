import hashlib
import importlib.util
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
                             consumption='verified', correctness='verified', expectation_id=f'oracle-{i}',
                             evidence_refs=['review/1'], raw_result={}) for i in range(2)]

    def run_report(self, gate='strict', output='report.json'):
        if getattr(self, 'with_projections', True):
            cells = [c for c in self.manifest['cases'] if c['classification'] == 'query'
                     and 'parse' not in c.get('schema_unknown_expectations', {})]
            if cells:
                rows = [dict(case_id=c['case_id'], input_sha256=c['input_sha256'],
                             expectations={'parse': dict(expectation_id='oracle-' + c['case_id'].rsplit(':', 1)[1],
                                                         expected_raw_result={})}) for c in cells]
                artifact = self.root / 'expectations.jsonl'
                if hasattr(self, 'projection_rows'):
                    rows = self.projection_rows
                artifact.write_text(getattr(self, 'projection_text', ''.join(json.dumps(x) + '\n' for x in rows)))
                review = self.root / 'projection-review.txt'
                review.write_text('Independently reviewed fixture')
                self.manifest['source_files'].update({'expectations.jsonl': digest(artifact.read_bytes()),
                                                       'projection-review.txt': digest(review.read_bytes())})
                self.manifest['projection_expectations'] = dict(format='case-api-raw-v1', path='expectations.jsonl',
                                                                 review_evidence_ref='projection-review.txt')
            else:
                self.manifest.pop('projection_expectations', None)
        (self.root / 'manifest.json').write_text(json.dumps(self.manifest))
        (self.root / 'results.jsonl').write_text(''.join(json.dumps(x) + '\n' for x in self.results))
        p = subprocess.run([sys.executable, str(SCRIPT), '--root', str(self.root), '--manifest', 'manifest.json',
                            '--results', 'results.jsonl', '--output', output, '--revision', self.rev,
                            '--gate', gate], capture_output=True, text=True)
        report = self.root / output
        return p, json.loads(report.read_text()) if report.exists() and output == 'report.json' else None

    def test_missing_independent_artifact_is_strict_debt(self):
        self.with_projections = False
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(report['strict_pass'])
        self.assertEqual(report['projection_missing_expectation_cells'], 2)

    def test_independent_comparison_and_declarations(self):
        self.results[0].update(correctness='unverified', expectation_id=None, evidence_refs=[])
        before = json.dumps(self.results)
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['projection_matched_cells'], 2)
        self.assertEqual(json.dumps(self.results), before)
        for change, reason in (({'raw_result': {'extra': 1}}, 'mismatch'),
                               ({'expectation_id': 'wrong'}, 'evidence_binding'),
                               ({'correctness': 'failed'}, 'native_correctness_failed')):
            with self.subTest(change=change):
                original = self.results[0].copy()
                self.results[0].update(change)
                p, report = self.run_report('inventory')
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertFalse(report['strict_pass'])
                self.assertIn(reason, [x['reason'] for x in report['projection_failures']])
                self.assertEqual(report['projection_compared_cells'], 2)
                self.results[0] = original

    def test_projection_matrix_corruption_fails_structurally(self):
        h = self.manifest['cases'][0]['input_sha256']
        def row(i):
            return dict(case_id=f'corpus.json:{i}', input_sha256=h,
                        expectations={'parse': dict(expectation_id=f'oracle-{i}', expected_raw_result={})})
        baseline = [row(0), row(1)]
        for rows in ([row(0)], baseline + [row(0)], [row(0), dict(row(1), input_sha256='0'*64)],
                     [row(0), dict(row(1), expectations={'unknown': dict(expectation_id='x', expected_raw_result={})})],
                     [row(0), dict(row(1), expectations={'parse': dict(expectation_id='oracle-0', expected_raw_result={})})]):
            with self.subTest(rows=rows):
                self.projection_rows = rows
                p, report = self.run_report('inventory')
                self.assertNotEqual(p.returncode, 0)
                self.assertIsNone(report)
        del self.projection_rows
        self.projection_text = '{"case_id":"x","case_id":"y"}\n'
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_cli_full_projection_mutations_and_failure_continuation(self):
        expected = {'predicates': [{'value': 1, 'source': 'events.status'}],
                    'group': {'op': 'AND', 'items': [{'scope': 'events'}, {'scope': 'users'}]}}
        for case in self.manifest['cases']:
            case['apis'] = ['parse', 'inspect']
        self.results = [dict(row, api=api, expectation_id=None, correctness='unverified', evidence_refs=[],
                             raw_result=json.loads(json.dumps(expected)))
                        for row in self.results for api in ('parse', 'inspect')]
        self.projection_rows = [dict(case_id=c['case_id'], input_sha256=c['input_sha256'],
                                     expectations={api: dict(expectation_id=c['case_id'] + api,
                                                             expected_raw_result=expected)
                                                   for api in c['apis']}) for c in self.manifest['cases']]
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['projection_matched_cells'], 4)
        mutations = [lambda x: x.pop('predicates'), lambda x: x['predicates'][0].update(value='1'),
                     lambda x: x['group']['items'].reverse(), lambda x: x['group'].update(op='OR'),
                     lambda x: x.update(group=x['group']['items']),
                     lambda x: x['group']['items'][0].update(scope='other'),
                     lambda x: x['predicates'][0].update(source='events. status')]
        for mutate in mutations:
            self.results[0]['raw_result'] = json.loads(json.dumps(expected))
            mutate(self.results[0]['raw_result'])
            self.results[0].update(correctness='verified', expectation_id=self.projection_rows[0]['case_id'] + 'parse',
                                   evidence_refs=['arbitrary'])
            p, report = self.run_report('inventory')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertFalse(report['strict_pass'])
            self.assertEqual(report['projection_matched_cells'], 3)
            self.assertEqual(report['projection_failures'][0]['case_id'], 'corpus.json:0')
            self.assertEqual(report['projection_failures'][0]['api'], 'parse')

    def test_output_hardlink_cannot_overwrite_projection_artifact(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        artifact = self.root / 'expectations.jsonl'
        before = artifact.read_bytes()
        (self.root / 'alias').hardlink_to(artifact)
        p, _ = self.run_report(output='alias')
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(artifact.read_bytes(), before)
        self.assertTrue((self.root / 'alias').exists())

    def test_invalid_descriptor_invalidates_safe_stale_report(self):
        for change in ({'format': 'unknown'}, {'extra': 'invalid'}):
            with self.subTest(change=change):
                self.with_projections = True
                p, report = self.run_report()
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertTrue(report['strict_pass'])
                self.with_projections = False
                self.manifest['projection_expectations'].update(change)
                p, report = self.run_report('inventory')
                self.assertNotEqual(p.returncode, 0)
                self.assertIsNone(report)

    def test_malformed_cases_is_controlled_structural_failure(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.with_projections = False
        for value in (None, 42, {'not': 'a list'}, 'invalid'):
            with self.subTest(value=value):
                self.manifest['cases'] = value
                p, report = self.run_report('inventory')
                self.assertNotEqual(p.returncode, 0)
                self.assertNotIn('Traceback', p.stderr)
                self.assertIsNone(report)

    def test_unsafe_output_preserved_with_invalid_descriptor(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.with_projections = False
        self.manifest['projection_expectations']['format'] = 'invalid'
        artifact = self.root / 'expectations.jsonl'
        before = artifact.read_bytes()
        (self.root / 'artifact-hardlink').hardlink_to(artifact)
        (self.root / 'artifact-symlink').symlink_to(artifact)
        for output in ('expectations.jsonl', 'artifact-hardlink', 'artifact-symlink'):
            with self.subTest(output=output):
                p, _ = self.run_report('inventory', output=output)
                self.assertNotEqual(p.returncode, 0)
                self.assertEqual(artifact.read_bytes(), before)
                self.assertTrue((self.root / output).exists())

    def test_projection_descriptor_and_path_corruption(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.with_projections = False
        original = dict(self.manifest['projection_expectations'])
        for change in ({'format': 'unknown'}, {'path': 'missing'}, {'review_evidence_ref': 'expectations.jsonl'},
                       {'path': '../outside'}, {'extra': 'invalid'}):
            with self.subTest(change=change):
                self.manifest['projection_expectations'] = dict(original, **change)
                p, _ = self.run_report('inventory')
                self.assertNotEqual(p.returncode, 0)
        self.manifest['projection_expectations'] = None
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_projection_digest_and_nested_duplicate_rejected(self):
        p, _ = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.with_projections = False
        for name in ('expectations.jsonl', 'projection-review.txt'):
            old = self.manifest['source_files'][name]
            self.manifest['source_files'][name] = '0' * 64
            p, _ = self.run_report('inventory')
            self.assertNotEqual(p.returncode, 0)
            self.manifest['source_files'][name] = old
        path = self.root / 'expectations.jsonl'
        path.write_text('{"case_id":"corpus.json:0","expectations":{"x":{"x":1,"x":2}}}\n')
        self.manifest['source_files']['expectations.jsonl'] = digest(path.read_bytes())
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_numeric_lexemes_and_recursive_comparator(self):
        spec = importlib.util.spec_from_file_location('compat', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        pairs = [('1', '1.0'), ('1.0', '1e0'), ('-0', '0'), ('true', '1'),
                 ('9007199254740992', '9007199254740993'), ('1e9999', '1e9998'),
                 ('{"x":[1,2]}', '{"x":[2,1]}'), ('{"x":null}', '{}'),
                 ('{"group":{"op":"AND"}}', '{"group":{"op":"OR"}}')]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                self.assertFalse(module.same_json(module.read_lossless(a), module.read_lossless(b)))
                self.assertTrue(module.same_json(module.read_lossless(a), module.read_lossless(a)))
        self.assertTrue(module.same_json(module.read_lossless('{"a":1,"b":"\\u0061"}'),
                                         module.read_lossless('{"b":"a","a":1}')))
        for invalid in ('{"a":{"x":1,"x":2}}', '1 2', 'NaN', 'Infinity'):
            with self.assertRaises(ValueError):
                module.read_lossless(invalid)

    def test_complete_repeated_inputs_and_empty_public_result(self):
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['source_occurrences'], 2)
        self.assertEqual(report['unique_input_hashes'], 1)
        self.assertTrue(report['support_complete'])

    def test_inventory_passes_but_strict_fails_for_unverified_semantics(self):
        self.results[0]['correctness'] = 'failed'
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
        self.results.append(dict(self.results[0], case_id='corpus.json:1', expectation_id='oracle-1'))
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


class SchemaUnknownTests(unittest.TestCase):
    setUp = CompatibilityReportTests.setUp
    run_report = CompatibilityReportTests.run_report

    def prepare(self):
        review = self.root / 'review.txt'
        review.write_text('Independently reviewed expected extraction')
        self.manifest['source_files']['review.txt'] = digest(review.read_bytes())
        raw = {'predicates': [{'owner': 'events', 'field': 'status', 'operator': '=', 'value': 200}],
               'boolean': 'AND', 'output_schema': None}
        unknown = {'kind': 'output_schema', 'raw_pointer': '/output_schema',
                   'source_span': {'start': 0, 'end': 1, 'unit': 'utf8_bytes'}, 'scope_id': 'events'}
        self.manifest['cases'][0]['schema_unknown_expectations'] = {
            'parse': {'expectation_id': 'independent-1', 'review_evidence_ref': 'review.txt',
                      'expected_raw_result': raw, 'unknowns': [unknown]}}
        self.manifest['cases'][0]['provenance'] = 'verified'
        self.results[0].update(raw_result=json.loads(json.dumps(raw)), expression_incomplete=True,
                               errors=[], internal_failure=False, consumption='verified', correctness='verified',
                               expectation_id='independent-1', evidence_refs=['review.txt'],
                               schema_unknowns=[dict(unknown)])

    def test_explicit_independent_catalog_unknown_can_qualify(self):
        self.prepare()
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(report['support_complete'])
        self.assertEqual(report['incomplete_cases'], 1)
        self.assertEqual(report['schema_unknown_cases'], 1)
        self.assertEqual(report['qualified_schema_unknown_cases'], 1)
        self.assertEqual(report['schema_unknown_debt_cases'], 0)

    def test_lost_extraction_never_qualifies(self):
        for field, value in (('predicates', []), ('boolean', 'OR'),
                             ('predicates', [{'owner': 'other'}]),
                             ('predicates', [{'owner': 'events', 'field': 'status', 'operator': '=', 'value': 201}])):
            with self.subTest(field=field, value=value):
                self.prepare()
                self.results[0]['raw_result'][field] = value
                p, report = self.run_report('inventory')
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertFalse(report['strict_pass'])
                self.assertEqual(report['schema_unknown_debt_cases'], 1)

    def test_unverified_or_mismatched_evidence_never_qualifies(self):
        for field, value in (('correctness', 'unverified'), ('consumption', 'unverified'),
                             ('errors', ['bad']), ('internal_failure', True),
                             ('expectation_id', 'wrong'), ('evidence_refs', ['other'])):
            with self.subTest(field=field):
                self.prepare()
                self.results[0][field] = value
                p, report = self.run_report('inventory')
                self.assertEqual(p.returncode == 0, field != 'internal_failure')
                self.assertFalse(report['strict_pass'])
        self.prepare()
        self.manifest['cases'][0]['provenance'] = 'unresolved'
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(report['strict_pass'])

    def test_invalid_or_unmatched_descriptors_do_not_qualify(self):
        for field, value in (('kind', 'syntax'), ('raw_pointer', '/missing'),
                             ('source_span', {'start': True, 'end': 1, 'unit': 'utf8_bytes'}),
                             ('source_span', {'start': 1, 'end': 0, 'unit': 'utf8_bytes'}),
                             ('scope_id', '')):
            with self.subTest(field=field):
                self.prepare()
                self.results[0]['schema_unknowns'][0][field] = value
                p, report = self.run_report('inventory')
                self.assertTrue(p.returncode != 0 or not report['strict_pass'])
        self.prepare()
        self.results[0]['schema_unknowns'][0]['scope_id'] = 'different'
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(report['strict_pass'])

    def test_duplicate_unhashed_or_unjustified_unknown_rejected(self):
        self.prepare()
        self.results[0]['schema_unknowns'].append(dict(self.results[0]['schema_unknowns'][0]))
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.prepare()
        self.manifest['source_files']['review.txt'] = '0' * 64
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.prepare()
        del self.manifest['cases'][0]['schema_unknown_expectations']
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(report['strict_pass'])

    def test_review_reference_and_both_descriptor_lists_are_required(self):
        self.prepare()
        self.manifest['cases'][0]['schema_unknown_expectations']['parse']['review_evidence_ref'] = 'missing'
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)
        self.prepare()
        del self.results[0]['schema_unknowns']
        p, report = self.run_report('inventory')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(report['schema_unknown_debt_cases'], 1)
        self.assertFalse(report['strict_pass'])

    def test_field_binding_and_pointer_escapes(self):
        self.prepare()
        expectation = self.manifest['cases'][0]['schema_unknown_expectations']['parse']
        expectation['expected_raw_result']['binding/name'] = None
        self.results[0]['raw_result']['binding/name'] = None
        expectation['unknowns'][0].update(kind='field_binding', raw_pointer='/binding~1name')
        self.results[0]['schema_unknowns'][0].update(kind='field_binding', raw_pointer='/binding~1name')
        p, report = self.run_report()
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(report['support_complete'])
        self.results[0]['schema_unknowns'][0]['raw_pointer'] = '/binding~2name'
        p, _ = self.run_report('inventory')
        self.assertNotEqual(p.returncode, 0)

    def test_controls_cannot_use_unknown_policy(self):
        self.prepare()
        self.manifest['cases'][0].update(classification='control', classification_evidence='review',
                                         expected_errors=[], expected_expression_incomplete=False)
        p, report = self.run_report('inventory')
        self.assertTrue(p.returncode != 0 or not report['strict_pass'])


if __name__ == '__main__':
    unittest.main()
