#!/usr/bin/env python3
"""Validate a reviewed corpus manifest and its complete native API results."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

SHA = re.compile(r'[0-9a-f]{64}\Z')
REV = re.compile(r'[0-9a-f]{40}\Z')


def require(value, message):
    if not value:
        raise ValueError(message)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key: ' + key)
        result[key] = value
    return result


def read_json(data):
    return json.loads(data, object_pairs_hook=no_duplicates,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError('invalid JSON constant')))


class NumberToken:
    def __init__(self, value):
        self.value = value


def read_lossless(data):
    return json.loads(data, object_pairs_hook=no_duplicates, parse_int=NumberToken,
                      parse_float=NumberToken,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError('invalid JSON constant')))


def same_json(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, NumberToken):
        return a.value == b.value
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same_json(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same_json(x, y) for x, y in zip(a, b))
    return a == b


def safe_path(path):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)), 'symlink path forbidden')
    return path.resolve()


def relative_path(root, value):
    require(isinstance(value, str) and value and not PurePosixPath(value).is_absolute()
            and '\\' not in value and all(p not in ('', '.', '..') for p in value.split('/')),
            'invalid relative path')
    path = safe_path(root / value)
    require(root in path.parents, 'path outside root')
    return path


def string(value):
    return isinstance(value, str) and bool(value.strip())


def strings(value):
    return isinstance(value, list) and all(string(x) for x in value)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def unknowns(value, raw):
    """Validate explicitly located catalog unknowns; pointers identify JSON null."""
    require(isinstance(value, list) and value, 'unknowns must be nonempty')
    pointers = set()
    for item in value:
        require(isinstance(item, dict) and set(item) == {'kind', 'raw_pointer', 'source_span', 'scope_id'}
                and item['kind'] in ('output_schema', 'field_binding') and string(item['scope_id']),
                'invalid unknown descriptor')
        span = item['source_span']
        require(isinstance(span, dict) and set(span) == {'start', 'end', 'unit'} and
                type(span['start']) is int and type(span['end']) is int and
                0 <= span['start'] < span['end'] and span['unit'] == 'utf8_bytes', 'invalid unknown span')
        pointer = item['raw_pointer']
        require(isinstance(pointer, str) and pointer.startswith('/') and pointer not in pointers,
                'invalid or duplicate unknown pointer')
        pointers.add(pointer)
        node = raw
        for token in pointer[1:].split('/'):
            require(not re.search(r'~(?![01])', token), 'invalid JSON pointer escape')
            token = token.replace('~1', '/').replace('~0', '~')
            if isinstance(node, dict):
                require(token in node, 'unknown pointer missing')
                node = node[token]
            elif isinstance(node, list):
                require(re.fullmatch(r'0|[1-9][0-9]*', token) and int(token) < len(node),
                        'unknown pointer index invalid')
                node = node[int(token)]
            else:
                raise ValueError('unknown pointer cannot resolve')
        require(node is None, 'unknown pointer must resolve to null')
    return sorted(canonical(item) for item in value)


def run(args):
    root = safe_path(args.root)
    require(root.is_dir(), 'root missing')
    manifest_path = relative_path(root, args.manifest)
    results_path = relative_path(root, args.results)
    output = relative_path(root, args.output)
    require(manifest_path.is_file(), 'manifest missing')
    require(output not in (manifest_path, results_path) and
            not (output.exists() and any(p.exists() and output.samefile(p) for p in (manifest_path, results_path))),
            'output overlaps input')
    raw_manifest = manifest_path.read_bytes()
    manifest = read_json(raw_manifest)
    require(isinstance(manifest, dict), 'invalid manifest')
    sources = manifest.get('source_files')
    require(isinstance(sources, dict) and sources, 'source files missing')
    source_paths = {}
    for name in sources:
        source = relative_path(root, name)
        require(output != source and not (output.exists() and source.exists() and output.samefile(source)),
                'output overlaps source')
        source_paths[name] = source
    descriptor = manifest.get('projection_expectations')
    if 'projection_expectations' in manifest:
        require(isinstance(descriptor, dict), 'invalid projection descriptor')
        artifact, review = descriptor.get('path'), descriptor.get('review_evidence_ref')
        require(isinstance(artifact, str) and isinstance(review, str) and artifact in sources and review in sources,
                'projection artifacts must be pinned')
        protected = [manifest_path, results_path]
        raw_cases = manifest.get('cases')
        for case in raw_cases if isinstance(raw_cases, list) else []:
            if isinstance(case, dict) and isinstance(case.get('case_id'), str) and ':' in case['case_id']:
                corpus_name = case['case_id'].rsplit(':', 1)[0]
                if corpus_name in source_paths:
                    protected.append(source_paths[corpus_name])
        for name in (artifact, review):
            path = source_paths[name]
            require(all(path != other and not (path.exists() and other.exists() and path.samefile(other))
                        for other in protected), 'projection artifact overlaps input')
            protected.append(path)
    # Once every protected path is known safe, a failed run cannot leave an old green report.
    if output.exists():
        require(output.is_file(), 'output must be a file')
        output.unlink()
    if 'projection_expectations' in manifest:
        require(set(descriptor) == {'format', 'path', 'review_evidence_ref'}
                and descriptor['format'] == 'case-api-raw-v1', 'invalid projection descriptor')
    require(type(manifest.get('schema_version')) is int and manifest['schema_version'] == 1
            and string(manifest.get('language')), 'invalid manifest')
    require(results_path.is_file(), 'results missing')
    revision = args.revision
    require(isinstance(revision, str) and REV.fullmatch(revision), 'invalid revision')
    head = subprocess.run(['git', '-C', str(root), 'rev-parse', 'HEAD'], capture_output=True, text=True)
    require(head.returncode == 0 and head.stdout.strip() == revision, 'checkout revision mismatch')
    for name, sha in sources.items():
        source = source_paths[name]
        require(source.is_file(), 'source missing')
        require(isinstance(sha, str) and SHA.fullmatch(sha) and digest(source.read_bytes()) == sha,
                'source hash mismatch')
    cases = manifest.get('cases')
    require(isinstance(cases, list) and cases, 'cases missing')
    expected = {}
    by_id = {}
    for case in cases:
        require(isinstance(case, dict), 'invalid case')
        cid = case.get('case_id')
        require(isinstance(cid, str) and ':' in cid, 'invalid case id')
        name, index = cid.rsplit(':', 1)
        require(name in sources and re.fullmatch(r'0|[1-9][0-9]*', index) and cid not in by_id,
                'duplicate or invalid case id')
        h = case.get('input_sha256')
        require(isinstance(h, str) and SHA.fullmatch(h), 'invalid input hash')
        require(case.get('classification') in ('query', 'control', 'unresolved') and
                case.get('provenance') in ('verified', 'unresolved'), 'invalid classification or provenance')
        apis = case.get('apis')
        require(strings(apis) and apis and len(apis) == len(set(apis)), 'invalid APIs')
        if case['classification'] == 'control':
            require(string(case.get('classification_evidence')) and strings(case.get('expected_errors')) and
                    type(case.get('expected_expression_incomplete')) is bool,
                    'control requires classification evidence and expected errors')
        extensions = case.get('schema_unknown_expectations', {})
        require(isinstance(extensions, dict) and set(extensions).issubset(apis), 'invalid unknown API map')
        for api, extension in extensions.items():
            require(isinstance(extension, dict) and set(extension) ==
                    {'expectation_id', 'review_evidence_ref', 'expected_raw_result', 'unknowns'} and
                    string(extension['expectation_id']) and string(extension['review_evidence_ref']),
                    'invalid unknown expectation')
            ref = extension['review_evidence_ref']
            require(ref in sources and ref != name and ref not in (args.manifest, args.results),
                    'unknown review artifact must be independently pinned')
            unknowns(extension['unknowns'], extension['expected_raw_result'])
        by_id[cid] = case
        for api in apis:
            expected[(cid, api)] = case
    eligible = {(cid, api): case for (cid, api), case in expected.items()
                if case['classification'] == 'query' and api not in case.get('schema_unknown_expectations', {})}
    projections = {}
    identity = None
    if descriptor is not None:
        artifact, review = descriptor['path'], descriptor['review_evidence_ref']
        corpus_paths = [source_paths[c['case_id'].rsplit(':', 1)[0]] for c in cases]
        for name in (artifact, review):
            path = source_paths[name]
            require(all(path != other and not path.samefile(other) for other in corpus_paths),
                    'projection artifact overlaps corpus')
        require(eligible, 'projection artifact has no eligible cells')
        seen_cases, ids = set(), set()
        for line in source_paths[artifact].read_text(encoding='utf-8').splitlines():
            require(line.strip(), 'blank projection row')
            item = read_lossless(line)
            require(isinstance(item, dict), 'invalid projection row')
            cid = item.get('case_id')
            require(isinstance(cid, str) and cid in by_id and cid not in seen_cases, 'extra or duplicate projection case')
            seen_cases.add(cid)
            case = by_id[cid]
            require(item.get('input_sha256') == case['input_sha256'], 'projection hash mismatch')
            if 'query' in item:
                require(isinstance(item['query'], str) and digest(item['query'].encode('utf-8')) == case['input_sha256'],
                        'projection query hash mismatch')
            for field in ('classification', 'provenance'):
                require(field not in item or item[field] == case[field], 'projection metadata conflict')
            api_map = item.get('expectations')
            require(isinstance(api_map, dict) and api_map, 'invalid projection APIs')
            for api, value in api_map.items():
                key = (cid, api)
                require(key in eligible and isinstance(value, dict) and set(value) == {'expectation_id', 'expected_raw_result'}
                        and string(value['expectation_id']) and value['expectation_id'] not in ids
                        and value['expected_raw_result'] is not None, 'invalid projection cell')
                ids.add(value['expectation_id'])
                projections[key] = value
        require(set(projections) == set(eligible), 'incomplete projection matrix')
        identity = {'format': descriptor['format'], 'path': artifact, 'sha256': sources[artifact],
                    'review_evidence_ref': review, 'review_sha256': sources[review]}
    lossless_manifest = read_lossless(raw_manifest)
    lossless_cases = {c['case_id']: c for c in lossless_manifest['cases']}
    raw_results = results_path.read_bytes()
    observed = {}
    lossless_observed = {}
    for line in raw_results.decode('utf-8').splitlines():
        require(line.strip(), 'blank result row')
        row = read_json(line)
        require(isinstance(row, dict), 'invalid result')
        cid, api = row.get('case_id'), row.get('api')
        require(isinstance(cid, str) and isinstance(api, str), 'invalid result identity')
        key = (cid, api)
        require(key in expected and key not in observed, 'extra or duplicate result')
        require(row.get('input_sha256') == expected[key]['input_sha256'] and
                row.get('parser_revision') == revision, 'result identity mismatch')
        require(strings(row.get('errors')) and type(row.get('expression_incomplete')) is bool and
                type(row.get('expression_present')) is bool and type(row.get('internal_failure')) is bool and
                type(row.get('condition_count')) is int and row['condition_count'] >= 0, 'invalid result fields')
        require('expectation_id' in row and row.get('consumption') in ('verified', 'failed', 'unverified') and
                row.get('correctness') in ('verified', 'failed', 'unverified') and
                (row.get('expectation_id') is None or string(row.get('expectation_id'))) and
                strings(row.get('evidence_refs')) and 'raw_result' in row and row['raw_result'] is not None,
                'invalid evidence fields')
        if 'schema_unknowns' in row:
            unknowns(row['schema_unknowns'], row['raw_result'])
        observed[key] = row
        lossless_observed[key] = read_lossless(line)
    require(set(observed) == set(expected), 'missing results')
    failures = set()
    unknown_cases, qualified_cases, unknown_debt = set(), set(), set()
    categories = {key: set() for key in ('diagnostic_cases', 'incomplete_cases', 'internal_failures',
                                         'unresolved_classifications', 'unresolved_provenance',
                                         'consumption_unverified', 'semantics_unverified')}
    projection_failures = []
    matched = compared = missing = binding = native_failed = 0
    projection_debt = set()
    for (cid, api), row in observed.items():
        case = expected[(cid, api)]
        control = case['classification'] == 'control'
        if row['errors']: categories['diagnostic_cases'].add(cid)
        if row['expression_incomplete']: categories['incomplete_cases'].add(cid)
        if row['internal_failure']: categories['internal_failures'].add(cid)
        if case['classification'] == 'unresolved': categories['unresolved_classifications'].add(cid)
        if case['provenance'] == 'unresolved': categories['unresolved_provenance'].add(cid)
        if row['consumption'] != 'verified': categories['consumption_unverified'].add(cid)
        extension = case.get('schema_unknown_expectations', {}).get(api)
        actual = row.get('schema_unknowns')
        has_unknowns = extension is not None or actual is not None
        qualified = bool(extension and actual and case['classification'] == 'query' and
                         case['provenance'] == 'verified' and not row['internal_failure'] and not row['errors'] and
                         row['consumption'] == 'verified' and row['correctness'] == 'verified' and
                         row['expectation_id'] == extension['expectation_id'] and
                         extension['review_evidence_ref'] in row['evidence_refs'] and
                         same_json(lossless_observed[(cid, api)]['raw_result'],
                                   lossless_cases[cid]['schema_unknown_expectations'][api]['expected_raw_result']) and
                         unknowns(actual, row['raw_result']) == unknowns(extension['unknowns'],
                                                                          extension['expected_raw_result']))
        if (cid, api) in eligible:
            projection = projections.get((cid, api))
            reasons = []
            if projection is None:
                missing += 1
                reasons.append('missing_expectation')
            else:
                compared += 1
                if same_json(lossless_observed[(cid, api)]['raw_result'], projection['expected_raw_result']):
                    matched += 1
                else:
                    reasons.append('mismatch')
                if row['expectation_id'] is not None and row['expectation_id'] != projection['expectation_id']:
                    binding += 1
                    reasons.append('evidence_binding')
            if row['correctness'] == 'failed':
                native_failed += 1
                reasons.append('native_correctness_failed')
            if reasons:
                projection_debt.add(cid)
                categories['semantics_unverified'].add(cid)
                projection_failures.extend({'case_id': cid, 'input_sha256': case['input_sha256'],
                                            'api': api, 'reason': reason} for reason in reasons)
        elif row['correctness'] != 'verified' or not row['expectation_id'] or not row['evidence_refs']:
            categories['semantics_unverified'].add(cid)
        if has_unknowns:
            unknown_cases.add(cid)
            if qualified:
                qualified_cases.add(cid)
            else:
                unknown_debt.add(cid)
        if (has_unknowns and not qualified or row['internal_failure'] or case['classification'] == 'unresolved' or
                case['provenance'] == 'unresolved' or row['consumption'] != 'verified' or
                cid in categories['semantics_unverified'] or
                (row['expression_incomplete'] != case['expected_expression_incomplete']
                 if control else row['expression_incomplete'] and not qualified) or
                (row['errors'] != case['expected_errors'] if control else bool(row['errors']))):
            failures.add(cid)
    integrity = not categories['internal_failures']
    strict = integrity and not failures and any(c['classification'] == 'query' for c in cases)
    report = {'schema_version': 1, 'language': manifest['language'], 'parser_revision': revision,
              'manifest_sha256': digest(raw_manifest), 'source_occurrences': len(cases),
              'unique_input_hashes': len({c['input_sha256'] for c in cases}),
              'expected_api_cells': len(expected), 'observed_api_cells': len(observed),
              'integrity_pass': integrity, 'strict_pass': strict, 'support_complete': strict,
              'failure_case_ids': sorted(failures),
              'policy': 'independent-whole-raw-projections-v1',
              'schema_unknown_policy': 'explicit-schema-unknown-v1',
              'results_sha256': digest(raw_results), 'verifier_sha256': digest(Path(__file__).read_bytes()),
              'projection_expectations': identity,
              'ordinary_query_api_cells': len(eligible), 'projection_expectation_cells': len(projections),
              'projection_compared_cells': compared, 'projection_matched_cells': matched,
              'projection_mismatch_cells': sum(x['reason'] == 'mismatch' for x in projection_failures),
              'projection_missing_expectation_cells': missing, 'projection_evidence_binding_failure_cells': binding,
              'native_correctness_failed_cells': native_failed, 'projection_unverified_cases': len(projection_debt),
              'projection_failures': sorted(projection_failures, key=lambda x: (x['case_id'], x['api'], x['reason'])),
              **{name + '_occurrences': sum(c['classification'] == name for c in cases)
                 for name in ('query', 'control', 'unresolved')},
              **{name + '_api_cells': sum(c['classification'] == name for c in expected.values())
                 for name in ('query', 'control', 'unresolved')},
              'schema_unknown_cases': len(unknown_cases),
              'qualified_schema_unknown_cases': len(qualified_cases - unknown_debt),
              'schema_unknown_debt_cases': len(unknown_debt),
              'diagnostic_or_incomplete_cases': len(categories['diagnostic_cases'] | categories['incomplete_cases'])}
    report.update({name: len(ids) for name, ids in categories.items()})
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return integrity if args.gate == 'inventory' else strict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('root', 'manifest', 'results', 'output', 'revision'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--gate', choices=('inventory', 'strict'), required=True)
    args = parser.parse_args()
    try:
        return 0 if run(args) else 1
    except (ValueError, OSError, UnicodeError) as error:
        print('compatibility report: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
