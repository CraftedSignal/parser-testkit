import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/fuzz_report.py'


def load():
    spec = importlib.util.spec_from_file_location('fuzz_report', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FuzzReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.cache = self.root / 'cache-source'
        self.cache.mkdir()
        self.seed = self.root / 'testdata/fuzz/FuzzTruth'
        self.seed.mkdir(parents=True)
        self.log = self.root / 'run.log'
        self.log.write_text('PASS\nok p 1s\n')
        self.tool = load()
        self.args = argparse.Namespace(target='FuzzTruth', corpus=str(self.cache),
                                       artifact=str(self.root / 'artifact'), log=str(self.log),
                                       exit_code='0', root=str(self.root))

    def collect(self):
        return self.tool.collect(self.args)

    def failing(self, name='0123456789abcdef', data=b'go test fuzz v1\nstring("bad")\n'):
        (self.seed / name).write_bytes(data)
        self.log.write_text(f'--- FAIL: FuzzTruth (1.0s)\n    Failing input written to testdata/fuzz/FuzzTruth/{name}\n    To re-run:\n    go test -run=FuzzTruth/{name}\nFAIL\n')
        self.args.exit_code = '1'
        return name

    def test_success_copies_raw_log_cache_seeds_and_metadata(self):
        (self.cache / 'mutation').write_bytes(b'mutation')
        (self.seed / 'seed').write_bytes(b'seed')
        env = {'GITHUB_REPOSITORY': 'CraftedSignal/p', 'GITHUB_SHA': 'abc',
               'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_RUN_ID': '123'}
        with patch.dict(os.environ, env): report = self.collect()
        self.assertEqual(report['outcome'], 'success')
        self.assertEqual(report['reproducers'], [])
        self.assertEqual(report['repository'], 'CraftedSignal/p')
        self.assertEqual(report['revision'], 'abc')
        self.assertEqual(report['run_url'], 'https://github.com/CraftedSignal/p/actions/runs/123')
        artifact = Path(self.args.artifact)
        self.assertEqual((artifact / 'fuzz.log').read_bytes(), self.log.read_bytes())
        self.assertEqual((artifact / 'cache/FuzzTruth/mutation').read_bytes(), b'mutation')
        self.assertEqual((artifact / 'testdata/fuzz/FuzzTruth/seed').read_bytes(), b'seed')
        self.assertEqual(json.loads((artifact / 'report.json').read_text()), report)
        self.assertIn('go_version', report)

    def test_native_minimized_failure_fingerprint_and_replay(self):
        name = self.failing()
        report = self.collect()
        self.assertEqual(report['outcome'], 'counterexample')
        self.assertEqual(len(report['reproducers']), 1)
        repro = report['reproducers'][0]
        self.assertEqual(repro['path'], f'testdata/fuzz/FuzzTruth/{name}')
        self.assertEqual(repro['sha256'], hashlib.sha256((self.seed / name).read_bytes()).hexdigest())
        self.assertEqual(repro['replay_command'], f"go test -run='^FuzzTruth$/{name}$' -count=1 -timeout=3m .")
        self.args.artifact = str(self.root / 'another-artifact')
        self.assertEqual(self.collect()['reproducers'][0]['fingerprint'], repro['fingerprint'])

    def test_failed_subtest_native_form(self):
        name = self.failing()
        self.log.write_text(f'--- FAIL: FuzzTruth/{name} (0.00s)\n')
        self.assertEqual(self.collect()['outcome'], 'counterexample')

    def test_nonzero_deadline_panic_build_error_without_reproducer(self):
        (self.seed / '0123456789abcdef').write_bytes(b'existing seed')
        for log in ('context deadline exceeded', 'panic: bad', 'build failed',
                    'go test -run=FuzzTruth/0123456789abcdef'):
            with self.subTest(log=log):
                self.log.write_text(log)
                self.args.exit_code = '1'
                report = self.collect()
                self.assertEqual(report['outcome'], 'failure_without_reproducer')
                self.assertEqual(report['reproducers'], [])

    def test_strict_target_hash_and_existing_file_required(self):
        name = self.failing()
        for log in (f'Failing input written to testdata/fuzz/FuzzOther/{name}',
                    'Failing input written to testdata/fuzz/FuzzTruth/not-a-hash',
                    'Failing input written to testdata/fuzz/FuzzTruth/ffffffffffffffff',
                    f'Failing input written to ../testdata/fuzz/FuzzTruth/{name}',
                    f'Failing input written to testdata/fuzz/FuzzTruth/{name}/../../outside',
                    f'--- FAIL: FuzzTruth/{name}extra (0s)'):
            with self.subTest(log=log):
                self.log.write_text(log)
                self.assertEqual(self.collect()['reproducers'], [])

    def test_not_run_and_missing_log(self):
        self.args.exit_code = ''
        self.log.unlink()
        report = self.collect()
        self.assertEqual(report['outcome'], 'not_run')
        self.assertIsNone(report['exit_code'])
        self.assertFalse(report['log_present'])
        self.args.exit_code = '1'
        self.assertEqual(self.collect()['outcome'], 'failure_without_reproducer')

    def test_success_exit_missing_log_is_collection_error_and_cli_failure(self):
        self.log.unlink()
        self.assertEqual(self.collect()['outcome'], 'collection_error')
        command = [sys.executable, str(SCRIPT), 'collect']
        for name in ('target', 'corpus', 'artifact', 'log', 'exit_code', 'root'):
            command.extend(['--' + name.replace('_', '-'), getattr(self.args, name)])
        result = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads((Path(self.args.artifact) / 'report.json').read_text())['outcome'], 'collection_error')

    def test_default_cache_limits_are_enforced_at_boundaries(self):
        self.assertEqual(self.tool.MAX_CACHE_FILES, 4096)
        self.assertEqual(self.tool.MAX_CACHE_BYTES, 32 * 1024 * 1024)
        for index in range(4097):
            path = self.cache / str(index)
            path.write_bytes(b'')
            os.utime(path, (index, index))
        report = self.collect()
        self.assertEqual(report['corpus']['cache']['retained_files'], 4096)
        self.assertFalse((self.cache / '0').exists())
        for path in self.cache.iterdir(): path.unlink()
        large = self.cache / 'exact-cap'
        with large.open('wb') as stream: stream.truncate(32 * 1024 * 1024)
        os.utime(large, (10, 10))
        (self.cache / 'overflow').write_bytes(b'x')
        os.utime(self.cache / 'overflow', (1, 1))
        report = self.collect()
        self.assertEqual(report['corpus']['cache']['retained_bytes'], 32 * 1024 * 1024)
        self.assertFalse((self.cache / 'overflow').exists())

    def test_ignores_symlink_sources_rejects_symlink_outputs_and_traversal(self):
        outside = self.root / 'secret'
        outside.write_text('secret')
        (self.cache / 'link').symlink_to(outside)
        (self.seed / '0123456789abcdef').symlink_to(outside)
        self.log.write_text('Failing input written to testdata/fuzz/FuzzTruth/0123456789abcdef')
        self.args.exit_code = '1'
        report = self.collect()
        self.assertEqual(report['reproducers'], [])
        self.assertFalse((Path(self.args.artifact) / 'cache/FuzzTruth/link').exists())
        self.args.artifact = str(self.root / 'output-link')
        Path(self.args.artifact).symlink_to(self.root / 'artifact', target_is_directory=True)
        with self.assertRaises(ValueError): self.collect()
        self.args.target = '../FuzzTruth'
        with self.assertRaises(ValueError): self.collect()

    def test_cache_limits_keep_recent_first_and_preserve_checked_in_corpus(self):
        for index in range(5):
            path = self.cache / str(index)
            path.write_bytes(b'1234')
            os.utime(path, (index, index))
        (self.seed / 'checked').write_bytes(b'1234567890' * 3)
        with patch.object(self.tool, 'MAX_CACHE_FILES', 3), patch.object(self.tool, 'MAX_CACHE_BYTES', 8):
            report = self.collect()
        self.assertEqual(sorted(p.name for p in self.cache.iterdir()), ['3', '4'])
        self.assertEqual(report['corpus']['cache']['retained_files'], 2)
        self.assertEqual(report['corpus']['cache']['retained_bytes'], 8)
        self.assertEqual(report['corpus']['cache']['pruned_files'], 3)
        self.assertTrue((Path(self.args.artifact) / 'testdata/fuzz/FuzzTruth/checked').exists())

    def test_summary_deduplicates_verified_bytes_and_keeps_unclassified_failures(self):
        self.failing()
        self.collect()
        first = Path(self.args.artifact) / 'report.json'
        self.args.artifact = str(self.root / 'second')
        self.collect()
        second = Path(self.args.artifact) / 'report.json'
        self.log.write_text('panic: no reproducer')
        self.args.artifact = str(self.root / 'third')
        self.collect()
        third = Path(self.args.artifact) / 'report.json'
        summary = self.tool.summarize([first, second, third])
        self.assertEqual(len(summary['counterexamples']), 1)
        self.assertEqual(len(summary['counterexamples'][0]['occurrences']), 2)
        self.assertEqual(len(summary['failures_without_reproducer']), 1)
        (second.parent / 'testdata/fuzz/FuzzTruth/0123456789abcdef').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'hash'): self.tool.summarize([second])


if __name__ == '__main__': unittest.main()
