#!/usr/bin/env python3
"""Collect native Go fuzz evidence, or group downloaded reports without execution."""
import argparse
import hashlib
import html
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys

MAX_CACHE_FILES = 4096
MAX_CACHE_BYTES = 32 * 1024 * 1024
TARGET = re.compile(r'Fuzz[A-Za-z0-9_]+\Z')
HASH = r'[0-9a-f]{16,64}'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def safe_path(path):
    """Reject explicit symlinks, including parent components, before resolving."""
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'symlink path forbidden')
    return path.resolve()


def safe_relative(root, relative):
    require(isinstance(relative, str), 'relative path must be a string')
    parts = PurePosixPath(relative)
    require(not parts.is_absolute() and '\\' not in relative and
            all(part not in ('', '.', '..') for part in relative.split('/')), 'unsafe relative path')
    path = safe_path(root / relative)
    require(path.is_relative_to(root) and path.is_file(), 'missing or unsafe file')
    return path


def files_under(path):
    if not path.exists():
        return []
    require(path.is_dir(), 'corpus must be a directory')
    files = []
    for directory, dirs, names in os.walk(path, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(names):
            candidate = Path(directory) / name
            if not candidate.is_symlink() and candidate.is_file():
                files.append(candidate)
    return files


def copy_file(source, destination):
    safe_path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)


def fingerprint(target, data):
    return hashlib.sha256(target.encode('ascii') + b'\0' + data).hexdigest()


def native_hashes(log, target):
    """Only exact native diagnostic lines are evidence, not replay suggestions."""
    found = set()
    written = re.compile(r'\s*Failing input written to testdata/fuzz/' + re.escape(target) + r'/(' + HASH + r')\s*\Z')
    failed = re.compile(r'\s*--- FAIL: ' + re.escape(target) + r'/(' + HASH + r') \([^\r\n]*\)\s*\Z')
    for line in log.splitlines():
        match = written.fullmatch(line) or failed.fullmatch(line)
        if match:
            found.add(match.group(1))
    return sorted(found)


def go_version(root):
    try:
        result = subprocess.run(['go', 'version'], cwd=root, capture_output=True, text=True, timeout=15,
                                check=False)
        if result.returncode == 0:
            return result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def collect(args):
    require(isinstance(args.target, str) and TARGET.fullmatch(args.target), 'invalid fuzz target')
    root = safe_path(args.root)
    require(root.is_dir(), 'checkout root missing')
    cache = safe_path(args.corpus if Path(args.corpus).is_absolute() else root / args.corpus)
    artifact = safe_path(args.artifact if Path(args.artifact).is_absolute() else root / args.artifact)
    log_path = safe_path(args.log if Path(args.log).is_absolute() else root / args.log)
    seed = safe_path(root / 'testdata' / 'fuzz' / args.target)
    require(not root.is_relative_to(artifact), 'artifact cannot contain checkout root')
    for source in (cache, seed):
        require(not source.is_relative_to(artifact) and not artifact.is_relative_to(source),
                'artifact and source corpus must not overlap')
    require(not log_path.is_relative_to(artifact), 'artifact cannot contain input log')
    require(args.exit_code == '' or re.fullmatch(r'[0-9]+', args.exit_code), 'exit-code must be empty or a nonnegative integer')
    exit_code = int(args.exit_code) if args.exit_code != '' else None
    artifact.mkdir(parents=True, exist_ok=True)
    # Own only these outputs; remove stale evidence if collection is retried.
    for relative in (f'cache/{args.target}', f'testdata/fuzz/{args.target}', 'fuzz.log', 'report.json'):
        output = safe_path(artifact / relative)
        if output.is_dir():
            shutil.rmtree(output)
        elif output.exists():
            output.unlink()
    cache_files = sorted(files_under(cache), key=lambda p: (-p.stat().st_mtime_ns, p.relative_to(cache).as_posix()))
    retained_bytes = retained_files = pruned_files = 0
    for path in cache_files:
        size = path.stat().st_size
        if retained_files >= MAX_CACHE_FILES or retained_bytes + size > MAX_CACHE_BYTES:
            path.unlink()
            pruned_files += 1
            continue
        copy_file(path, artifact / 'cache' / args.target / path.relative_to(cache))
        retained_files += 1
        retained_bytes += size
    seed_files = files_under(seed)
    for path in seed_files:
        copy_file(path, artifact / 'testdata' / 'fuzz' / args.target / path.relative_to(seed))
    log_present = log_path.is_file()
    log = ''
    if log_present:
        copy_file(log_path, artifact / 'fuzz.log')
        log = log_path.read_text(errors='replace')
    reproducers = []
    if exit_code not in (0, None):
        for name in native_hashes(log, args.target):
            relative = f'testdata/fuzz/{args.target}/{name}'
            try:
                path = safe_relative(root, relative)
            except ValueError:
                continue
            data = path.read_bytes()
            copy_file(path, artifact / relative)
            reproducers.append({'path': relative, 'sha256': hashlib.sha256(data).hexdigest(),
                                'fingerprint': fingerprint(args.target, data),
                                'replay_command': f"go test -run='^{args.target}$/{name}$' -count=1 -timeout=3m ."})
    if exit_code is None:
        outcome = 'not_run'
    elif exit_code == 0:
        outcome = 'success' if log_present else 'collection_error'
    else:
        outcome = 'counterexample' if reproducers else 'failure_without_reproducer'
    repository = os.environ.get('GITHUB_REPOSITORY', '')
    run_id = os.environ.get('GITHUB_RUN_ID', '')
    server = os.environ.get('GITHUB_SERVER_URL', 'https://github.com').rstrip('/')
    report = {'schema_version': 1, 'repository': repository, 'revision': os.environ.get('GITHUB_SHA', ''),
              'run_url': f'{server}/{repository}/actions/runs/{run_id}' if repository and run_id else '',
              'go_version': go_version(root), 'target': args.target, 'exit_code': exit_code,
              'outcome': outcome, 'log_present': log_present, 'reproducers': reproducers,
              'corpus': {'cache': {'observed_files': len(cache_files), 'retained_files': retained_files,
                                   'retained_bytes': retained_bytes, 'pruned_files': pruned_files,
                                   'max_files': MAX_CACHE_FILES, 'max_bytes': MAX_CACHE_BYTES},
                         'checked_in_and_failing': {'files': len(seed_files),
                                                   'bytes': sum(p.stat().st_size for p in seed_files)}}}
    (artifact / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def summarize(paths):
    groups = {}
    report_indices = {}
    failures = []
    not_run = success = 0
    for report_path in paths:
        report_path = safe_path(report_path)
        report_index = report_indices.setdefault(report_path, len(report_indices) + 1)
        report = json.loads(report_path.read_text())
        require(isinstance(report, dict) and type(report.get('schema_version')) is int and report['schema_version'] == 1,
                'unsupported report schema')
        repository = report.get('repository')
        require(repository is None or isinstance(repository, str), 'invalid report repository')
        normalized_repository = repository.strip().casefold() if repository is not None else ''
        if normalized_repository:
            scope = {'kind': 'repository', 'repository': normalized_repository}
            scope_key = ('repository', normalized_repository)
        else:
            scope = {'kind': 'report', 'report_index': report_index}
            scope_key = ('report', report_index)
        target = report.get('target')
        require(isinstance(target, str) and TARGET.fullmatch(target), 'invalid report target')
        outcome = report.get('outcome')
        require(outcome in {'success', 'counterexample', 'failure_without_reproducer', 'not_run', 'collection_error'},
                'invalid report outcome')
        reproducers = report.get('reproducers')
        require(isinstance(reproducers, list), 'invalid reproducers array')
        occurrence = {key: report.get(key) for key in ('repository', 'revision', 'run_url', 'target', 'exit_code', 'outcome')}
        require((outcome == 'counterexample') == bool(reproducers), 'inconsistent report reproducers')
        seen_fingerprints = set()
        for reproducer in reproducers:
            require(isinstance(reproducer, dict), 'invalid reproducer')
            relative = reproducer.get('path')
            require(isinstance(relative, str) and re.fullmatch(r'testdata/fuzz/' + re.escape(target) + '/' + HASH, relative),
                    'invalid reproducer path')
            source = safe_relative(report_path.parent, relative)
            data = source.read_bytes()
            require(hashlib.sha256(data).hexdigest() == reproducer.get('sha256'), 'reproducer hash mismatch')
            key = fingerprint(target, data)
            require(key == reproducer.get('fingerprint'), 'reproducer fingerprint mismatch')
            group = groups.setdefault((*scope_key, key), {'scope': scope, 'fingerprint': key, 'target': target,
                                            'sha256': reproducer['sha256'], 'occurrences': []})
            entry = {**occurrence, 'path': relative}
            if key not in seen_fingerprints:
                group['occurrences'].append(entry)
                seen_fingerprints.add(key)
        if outcome in ('failure_without_reproducer', 'collection_error'):
            failures.append(occurrence)
        elif outcome == 'not_run':
            not_run += 1
        elif outcome == 'success':
            success += 1
    return {'schema_version': 2, 'counterexamples': [groups[key] for key in sorted(groups)],
            'failures_without_reproducer': failures, 'successful_runs': success, 'not_run': not_run}


def write_step_summary(report):
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if path:
        # Only constrained target/outcome and integers enter rendered HTML.
        with open(path, 'a') as summary:
            summary.write('<p>Fuzz <code>' + html.escape(report['target']) + '</code>: <strong>' +
                          html.escape(report['outcome']) + '</strong>; ' + str(len(report['reproducers'])) +
                          ' verified reproducer(s). See report.json and raw fuzz.log. '
                          'Collection does not change the fuzz step exit status.</p>\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    collector = commands.add_parser('collect')
    for name in ('target', 'corpus', 'artifact', 'log', 'exit-code', 'root'):
        collector.add_argument('--' + name, required=True)
    summary = commands.add_parser('summarize')
    summary.add_argument('reports', nargs='+')
    args = parser.parse_args()
    try:
        if args.command == 'collect':
            report = collect(args)
            write_step_summary(report)
            print(f'Fuzz collection: {report["target"]}: {report["outcome"]}; {len(report["reproducers"])} verified reproducer(s).')
            return 1 if report['outcome'] == 'collection_error' else 0
        print(json.dumps(summarize(args.reports), indent=2, sort_keys=True))
        return 0
    except (ValueError, OSError, UnicodeError) as error:
        print(f'Fuzz report error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__': sys.exit(main())
