#!/usr/bin/env python3
"""Verify bounded parser evidence anchors; never execute parser tests."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys

STRENGTHS = {'semantic', 'shape', 'syntax', 'robustness', 'none'}
STATUSES = {'supported', 'partial', 'unsupported', 'unspecified'}
IDENTIFIER = re.compile(r'[A-Za-z][A-Za-z0-9_.-]*\Z')
GO_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*\Z')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text(value, label):
    require(isinstance(value, str) and bool(value.strip()), f'{label} must be a nonempty string')


def contained(root, relative):
    """Accept only normalized relative paths without any symlink component."""
    text(relative, 'path')
    path = PurePosixPath(relative)
    require(not path.is_absolute() and '\\' not in relative and
            all(part not in ('', '.', '..') for part in relative.split('/')), 'unsafe relative path')
    result = root
    for part in path.parts:
        result = result / part
        require(not result.is_symlink(), 'symlink path forbidden')
    require(result.is_file(), f'missing source file: {relative}')
    require(result.resolve().is_relative_to(root.resolve()), 'path outside checkout')
    return result


def verify_go_modules(root, modules):
    """Require exact review of repository-owned Go modules, without running Go."""
    require(isinstance(modules, list) and bool(modules), 'go_modules must be a nonempty array')
    declared = set()
    for relative in modules:
        text(relative, 'go_modules path')
        path = PurePosixPath(relative)
        require(not path.is_absolute() and '\\' not in relative and
                all(part not in ('', '.', '..') for part in relative.split('/')) and
                path.name == 'go.mod', 'go_modules paths must be normalized relative go.mod paths')
        require(relative not in declared, f'duplicate go_modules path: {relative}')
        declared.add(relative)
    require('go.mod' in declared, 'go_modules must include root go.mod')

    discovered = set()

    def walk_error(error):
        raise error

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        dirs[:] = [name for name in dirs if name not in {'.git', 'vendor'}]
        if 'go.mod' not in files:
            continue
        path = Path(directory) / 'go.mod'
        relative = path.relative_to(root).as_posix()
        require(not path.is_symlink(), f'symlink go.mod forbidden: {relative}')
        if path.is_file():
            discovered.add(relative)
    missing = sorted(discovered - declared)
    stale = sorted(declared - discovered)
    differences = []
    if missing:
        differences.append('missing declarations: ' + ', '.join(missing))
    if stale:
        differences.append('stale declarations: ' + ', '.join(stale))
    require(not differences, 'go_modules inventory mismatch; ' + '; '.join(differences))
    for relative in modules:
        contained(root, relative)


def go_functions(source):
    # Strip comments and literals so examples and commented code cannot be anchors.
    source = re.sub(r'//[^\n]*|/\*[\s\S]*?\*/|`[^`]*`|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                    lambda m: '\n' * m.group().count('\n') + ' ', source)
    return set(re.findall(r'(?m)^\s*func\s+([A-Za-z_]\w*)\s*\(', source))


def verify(root, manifest):
    root = Path(root).resolve()
    manifest = Path(manifest)
    require(not manifest.is_symlink(), 'symlink manifest forbidden')
    data = json.loads(manifest.read_text())
    require(isinstance(data, dict), 'manifest must be an object')
    require(type(data.get('schema_version')) is int and data['schema_version'] == 2, 'schema_version must be 2')
    verify_go_modules(root, data.get('go_modules'))
    text(data.get('language'), 'language')
    files = data.get('evidence_files')
    require(isinstance(files, dict) and bool(files), 'evidence_files must be a nonempty object')
    anchors = {}
    for relative, expected in files.items():
        path = contained(root, relative)
        require(isinstance(expected, str) and re.fullmatch('[0-9a-f]{64}', expected), 'invalid sha256 hash')
        require(hashlib.sha256(path.read_bytes()).hexdigest() == expected, f'hash drift: {relative}')
        if relative.endswith('_test.go'):
            anchors[relative] = go_functions(path.read_text())
    capabilities = data.get('capabilities')
    require(isinstance(capabilities, list) and bool(capabilities), 'capabilities must be a nonempty array')
    ids = set()
    for capability in capabilities:
        require(isinstance(capability, dict), 'capability must be an object')
        identifier = capability.get('id')
        require(isinstance(identifier, str) and IDENTIFIER.fullmatch(identifier), 'invalid capability id')
        require(identifier not in ids, 'duplicate capability id')
        ids.add(identifier)
        text(capability.get('contract'), 'contract')
        text(capability.get('remaining_gap'), 'remaining_gap')
        require(isinstance(capability.get('declared_status'), str) and capability['declared_status'] in STATUSES,
                'invalid declared_status')
        strengths = capability.get('evidence_strength')
        require(isinstance(strengths, list) and bool(strengths) and all(isinstance(s, str) and s in STRENGTHS for s in strengths)
                and len(set(strengths)) == len(strengths) and ('none' not in strengths or len(strengths) == 1),
                'invalid evidence_strength')
        evidence = capability.get('evidence')
        require(isinstance(evidence, list) and bool(evidence), 'evidence must be a nonempty array')
        for entry in evidence:
            require(isinstance(entry, dict), 'evidence must be an object')
            relative = entry.get('path')
            require(isinstance(relative, str) and relative in files, 'evidence path must be in evidence_files')
            text(entry.get('symbol'), 'symbol')
            text(entry.get('what_it_asserts'), 'what_it_asserts')
            if relative.endswith('_test.go'):
                require(entry['symbol'] in anchors[relative], f'missing Go function anchor: {relative}:{entry["symbol"]}')
    fuzz = data.get('fuzz_targets')
    require(isinstance(fuzz, list), 'fuzz_targets must be an array')
    require(all(isinstance(name, str) and GO_NAME.fullmatch(name) and name.startswith('Fuzz') and len(name) > 4 for name in fuzz),
            'invalid fuzz target name')
    require(len(set(fuzz)) == len(fuzz), 'duplicate fuzz target')
    # Targets need not be capability evidence; inventory all safe checkout test sources.
    available = set()
    for path in root.rglob('*_test.go'):
        relative = path.relative_to(root).as_posix()
        try:
            source = contained(root, relative)
        except ValueError:
            continue
        available.update(go_functions(source.read_text()))
    for target in fuzz:
        require(target in available, f'missing fuzz target: {target}')
    return {'capabilities': len(capabilities), 'files': len(files), 'fuzz_targets': len(fuzz)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='.')
    parser.add_argument('--manifest', default='.github/parser-contract.json')
    parser.add_argument('--github-output')
    args = parser.parse_args()
    root = Path(args.root).resolve()
    try:
        manifest = contained(root, args.manifest)
        result = verify(root, manifest)
        if args.github_output:
            targets = json.loads(manifest.read_text())['fuzz_targets']
            with open(args.github_output, 'a') as output:
                output.write('fuzz-targets=' + json.dumps(targets, separators=(',', ':')) + '\n')
    except (ValueError, OSError, UnicodeError) as error:
        print(f'Contract anchor verification failed: {error}', file=sys.stderr)
        return 1
    print(f'Verified anchors: {result["capabilities"]} capabilities, {result["files"]} hashed files, '
          f'{result["fuzz_targets"]} fuzz targets. Parser tests were not run.')
    return 0


if __name__ == '__main__': sys.exit(main())
