"""Benchmark v0: candidate records, per-case directories, label resolution and scoring.

A case lives in ``benchmarks/v0/cases/<id>/case.json``. Labels are function
names; line regions are derived from a CodeQL database of each version, so a
label survives the line shifts between the vulnerable and the fixed snapshot.
A path through a labelled function is a location proxy, not a confirmed bug.
"""
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess

from .benchmark import within_workspace
from .evaluation import location_hit, score_sarif, source_path

SCHEMA_VERSION = 1
VERSIONS = ('before', 'after')
ID = re.compile(r'^[a-z0-9][a-z0-9-]{0,79}$')
# A fix without an advisory is identified by its commit: COMMIT-<first 12 hex digits>.
ADVISORY = re.compile(r'^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|COMMIT-[0-9a-f]{12})$')
COMMIT = re.compile(r'^[0-9a-f]{40}$')
CWES = {'CWE-22', 'CWE-78', 'CWE-120', 'CWE-121', 'CWE-122', 'CWE-125', 'CWE-134', 'CWE-787', 'CWE-295', 'CWE-321', 'CWE-798'}
LANGUAGES = {'C', 'C++'}
SOURCE_KINDS = {'network_recv', 'http_request', 'env', 'file', 'argv', 'callback_param', 'project_wrapper', 'constant', 'other'}
SINK_KINDS = {'command_exec', 'memory_copy', 'memory_read', 'string_copy', 'format', 'file_path', 'credential', 'crypto_key', 'verification_setting', 'other'}
TERNARY = {'yes', 'no', 'unknown'}
TAINT_SHAPES = {'yes', 'needs_barrier', 'no', 'unclear'}
BUILD_RISKS = {'low', 'medium', 'high'}
DECISIONS = {'accept', 'reject', 'needs_review'}
SPLITS = {'development', 'test'}
TIERS = {'A', 'B'}
BUILD_STATUSES = {'scripted', 'legacy_unscripted'}
ORACLE_STATUSES = {'pending', 'detectable', 'needs_barrier', 'missing_propagation', 'not_taint_shaped'}
RUN_STATUSES = {'succeeded', 'failed', 'not_run'}
RUN_ORIGINS = {'current_execution', 'imported'}

CANDIDATE_FIELDS = {
    'id', 'project', 'family', 'advisory_ids', 'advisory_urls', 'repo_url', 'fix_commits', 'before_commit', 'cwe',
    'language', 'vulnerable_functions', 'source_kind', 'source_detail', 'sink_kind', 'sink_detail',
    'wrapper_involved', 'taint_shape', 'fix_kind', 'build_system', 'build_risk', 'build_notes', 'decision',
    'decision_reason', 'verification', 'notes'}
VERIFICATION_FIELDS = {'advisory_checked', 'fix_commit_checked', 'patch_read'}
CASE_REQUIRED = {
    'schema_version', 'id', 'project', 'family', 'advisory_ids', 'advisory_urls', 'repo_url', 'cwe', 'language',
    'split', 'tier', 'versions', 'build', 'label', 'source_kind', 'source_detail', 'sink_kind', 'sink_detail',
    'wrapper_involved', 'oracle', 'observed_in_development', 'notes'}
CASE_OPTIONAL = {'artifacts'}


def _fail(where, message):
    raise ValueError(f'{where}: {message}')


def _text(value, where, name, *, limit=2000, allow_empty=False):
    if not isinstance(value, str) or len(value) > limit or any(ord(ch) < 32 and ch not in '\n\t' for ch in value):
        _fail(where, f'invalid {name}')
    if not allow_empty and not value.strip():
        _fail(where, f'{name} must not be empty')


def _choice(value, allowed, where, name):
    if not isinstance(value, str) or value not in allowed:
        _fail(where, f'{name} must be one of {sorted(allowed)}')


def _advisories(record, where):
    ids, urls = record['advisory_ids'], record['advisory_urls']
    if not isinstance(ids, list) or not ids or len(set(ids)) != len(ids) or \
            any(not isinstance(x, str) or not ADVISORY.fullmatch(x) for x in ids):
        _fail(where, 'advisory_ids must be a nonempty list of distinct CVE, GHSA or COMMIT identifiers')
    if not isinstance(urls, list) or any(not isinstance(x, str) or not x.startswith('https://') for x in urls):
        _fail(where, 'advisory_urls must be a list of https URLs')


def _functions(value, where, *, required):
    if not isinstance(value, list) or (required and not value):
        _fail(where, 'functions must be a list' + (' with at least one entry' if required else ''))
    seen = set()
    for item in value:
        if not isinstance(item, dict) or set(item) != {'file', 'function'}:
            _fail(where, 'each function needs exactly file and function')
        if source_path(item['file'], None) != item['file']:
            _fail(where, f'function file must be a relative POSIX path: {item["file"]!r}')
        _text(item['function'], where, 'function name', limit=300)
        key = (item['file'], item['function'])
        if key in seen:
            _fail(where, f'duplicate function {key}')
        seen.add(key)


def _regions(value, where):
    if not isinstance(value, list):
        _fail(where, 'regions must be a list')
    for row in value:
        if not isinstance(row, dict) or set(row) != {'file', 'function', 'start_line', 'end_line'} or \
                source_path(row['file'], None) != row['file'] or not isinstance(row['function'], str) or \
                type(row['start_line']) is not int or type(row['end_line']) is not int or \
                not 1 <= row['start_line'] <= row['end_line']:
            _fail(where, 'invalid region')


def validate_candidate(record):
    """Check one stage-1 vetting record; accepted records must be fully verified."""
    where = f'candidate {record.get("id")!r}' if isinstance(record, dict) else 'candidate'
    if not isinstance(record, dict) or set(record) != CANDIDATE_FIELDS:
        missing = sorted(CANDIDATE_FIELDS - set(record)) if isinstance(record, dict) else []
        extra = sorted(set(record) - CANDIDATE_FIELDS) if isinstance(record, dict) else []
        _fail(where, f'fields do not match the protocol (missing {missing}, unknown {extra})')
    if not isinstance(record['id'], str) or not ID.fullmatch(record['id']):
        _fail(where, 'invalid id')
    for name in ('project', 'family'):
        _text(record[name], where, name, limit=120)
    _advisories(record, where)
    _choice(record['cwe'], CWES, where, 'cwe')
    _choice(record['language'], LANGUAGES, where, 'language')
    _choice(record['source_kind'], SOURCE_KINDS, where, 'source_kind')
    _choice(record['sink_kind'], SINK_KINDS, where, 'sink_kind')
    _choice(record['wrapper_involved'], TERNARY, where, 'wrapper_involved')
    _choice(record['taint_shape'], TAINT_SHAPES, where, 'taint_shape')
    _choice(record['build_risk'], BUILD_RISKS, where, 'build_risk')
    _choice(record['decision'], DECISIONS, where, 'decision')
    for name in ('source_detail', 'sink_detail', 'fix_kind', 'build_system', 'build_notes', 'notes'):
        _text(record[name], where, name, allow_empty=True)
    _text(record['decision_reason'], where, 'decision_reason')
    verification = record['verification']
    if not isinstance(verification, dict) or set(verification) != VERIFICATION_FIELDS or \
            any(type(x) is not bool for x in verification.values()):
        _fail(where, 'verification needs boolean advisory_checked, fix_commit_checked and patch_read')
    commits = record['fix_commits']
    if not isinstance(commits, list) or any(not isinstance(x, str) or not COMMIT.fullmatch(x) for x in commits):
        _fail(where, 'fix_commits must be full 40-character SHAs')
    before = record['before_commit']
    if before is not None and (not isinstance(before, str) or not COMMIT.fullmatch(before)):
        _fail(where, 'before_commit must be a full SHA or null')
    accepted = record['decision'] == 'accept'
    _functions(record['vulnerable_functions'], where, required=accepted)
    if record['repo_url'] is not None and (not isinstance(record['repo_url'], str) or not record['repo_url'].startswith('https://')):
        _fail(where, 'repo_url must be an https URL or null')
    if accepted:
        if not commits or before is None or record['repo_url'] is None:
            _fail(where, 'an accepted candidate needs repo_url, fix_commits and before_commit')
        if before in commits:
            _fail(where, 'before_commit cannot be one of the fix commits')
        if not all(verification.values()):
            _fail(where, 'an accepted candidate must have every verification flag true')
        if record['taint_shape'] not in ('yes', 'needs_barrier'):
            _fail(where, 'an accepted candidate must be taint shaped')
    return record


def load_candidates(path):
    doc = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(doc, dict) or set(doc) != {'schema_version', 'group', 'candidates'} or \
            doc['schema_version'] != SCHEMA_VERSION or not isinstance(doc['candidates'], list):
        raise ValueError(f'{path}: expected schema_version {SCHEMA_VERSION}, group and candidates')
    _text(doc['group'], str(path), 'group', limit=80)
    seen = set()
    for record in doc['candidates']:
        validate_candidate(record)
        if record['id'] in seen:
            raise ValueError(f'{path}: duplicate candidate id {record["id"]}')
        seen.add(record['id'])
    return doc


def validate_case(case, root):
    """Check a single case.json document against the v0 schema."""
    where = f'case {case.get("id")!r}' if isinstance(case, dict) else 'case'
    if not isinstance(case, dict) or not CASE_REQUIRED <= set(case) or set(case) - CASE_REQUIRED - CASE_OPTIONAL:
        missing = sorted(CASE_REQUIRED - set(case)) if isinstance(case, dict) else []
        extra = sorted(set(case) - CASE_REQUIRED - CASE_OPTIONAL) if isinstance(case, dict) else []
        _fail(where, f'fields do not match the schema (missing {missing}, unknown {extra})')
    if case['schema_version'] != SCHEMA_VERSION or type(case['schema_version']) is not int:
        _fail(where, 'unsupported schema_version')
    if not isinstance(case['id'], str) or not ID.fullmatch(case['id']):
        _fail(where, 'invalid id')
    for name in ('project', 'family'):
        _text(case[name], where, name, limit=120)
    _advisories(case, where)
    if case['repo_url'] is not None and (not isinstance(case['repo_url'], str) or not case['repo_url'].startswith('https://')):
        _fail(where, 'repo_url must be an https URL or null')
    _choice(case['cwe'], CWES, where, 'cwe')
    _choice(case['language'], LANGUAGES, where, 'language')
    _choice(case['split'], SPLITS, where, 'split')
    _choice(case['tier'], TIERS, where, 'tier')
    _choice(case['source_kind'], SOURCE_KINDS | {'unknown'}, where, 'source_kind')
    _choice(case['sink_kind'], SINK_KINDS | {'unknown'}, where, 'sink_kind')
    _choice(case['wrapper_involved'], TERNARY, where, 'wrapper_involved')
    for name in ('source_detail', 'sink_detail', 'notes'):
        _text(case[name], where, name, allow_empty=True)
    if type(case['observed_in_development']) is not bool:
        _fail(where, 'observed_in_development must be boolean')
    if case['observed_in_development'] and case['split'] != 'development':
        _fail(where, 'a case already observed during development cannot be in the test split')
    versions = case['versions']
    if not isinstance(versions, dict) or set(versions) != set(VERSIONS):
        _fail(where, 'versions must declare before and after')
    for name, item in versions.items():
        if not isinstance(item, dict) or set(item) != {'commit'} or not isinstance(item['commit'], str) or \
                not COMMIT.fullmatch(item['commit']):
            _fail(where, f'versions.{name} needs exactly a full commit SHA')
    if versions['before']['commit'] == versions['after']['commit']:
        _fail(where, 'before and after commits are identical')
    build = case['build']
    if not isinstance(build, dict) or set(build) != {'status', 'script', 'submodules', 'notes'}:
        _fail(where, 'build needs status, script, submodules and notes')
    _choice(build['status'], BUILD_STATUSES, where, 'build.status')
    _text(build['notes'], where, 'build.notes', allow_empty=True)
    if type(build['submodules']) is not bool:
        _fail(where, 'build.submodules must be boolean')
    if build['status'] == 'scripted':
        if not isinstance(build['script'], str) or '/' in build['script'] or not build['script'].endswith('.sh'):
            _fail(where, 'a scripted build needs a .sh file name inside the case directory')
        if case['repo_url'] is None:
            _fail(where, 'a scripted build needs repo_url')
    elif build['script'] is not None:
        _fail(where, 'an unscripted build cannot name a script')
    if build['status'] == 'legacy_unscripted' and 'artifacts' not in case:
        _fail(where, 'an unscripted build must point at existing artifacts')
    if 'artifacts' in case:
        artifacts = case['artifacts']
        if not isinstance(artifacts, dict) or set(artifacts) != set(VERSIONS):
            _fail(where, 'artifacts must declare before and after')
        for item in artifacts.values():
            if not isinstance(item, dict) or set(item) != {'database', 'source_root'}:
                _fail(where, 'each artifact needs database and source_root')
            within_workspace(root, item['database'])
            within_workspace(root, item['source_root'])
    label = case['label']
    if not isinstance(label, dict) or set(label) != {'functions', 'regions', 'basis'}:
        _fail(where, 'label needs functions, regions and basis')
    _functions(label['functions'], where, required=True)
    _text(label['basis'], where, 'label.basis')
    if not isinstance(label['regions'], dict) or set(label['regions']) - set(VERSIONS):
        _fail(where, 'label.regions may only contain before and after')
    names = {(f['file'], f['function']) for f in label['functions']}
    for version, rows in label['regions'].items():
        _regions(rows, f'{where} regions.{version}')
        if any((row['file'], row['function']) not in names for row in rows):
            _fail(where, f'regions.{version} names a function that is not in label.functions')
    oracle = case['oracle']
    if not isinstance(oracle, dict) or set(oracle) != {'status', 'models', 'notes'}:
        _fail(where, 'oracle needs status, models and notes')
    _choice(oracle['status'], ORACLE_STATUSES, where, 'oracle.status')
    _text(oracle['notes'], where, 'oracle.notes', allow_empty=True)
    if oracle['models'] is not None and (not isinstance(oracle['models'], str) or '/' in oracle['models'] or
                                         not oracle['models'].endswith('.model.yml')):
        _fail(where, 'oracle.models must be a .model.yml file name inside the case directory or null')
    if oracle['status'] == 'detectable' and oracle['models'] is None:
        _fail(where, 'a detectable oracle result needs its model file')
    return case


def split_for(family, observed):
    """The fixed assignment rule: observed families are development, others by a hash of the name."""
    key = family.strip().casefold()
    if key in observed:
        return 'development'
    return 'development' if int(hashlib.sha256(key.encode('utf-8')).hexdigest(), 16) % 4 == 0 else 'test'


def load_split(path):
    """Read the frozen family-to-split table; every entry must agree with the recorded rule."""
    doc = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(doc, dict) or set(doc) != {'schema_version', 'rule', 'observed_families', 'families'} or \
            doc['schema_version'] != SCHEMA_VERSION or not isinstance(doc['rule'], str) or \
            not isinstance(doc['observed_families'], list) or not isinstance(doc['families'], dict):
        raise ValueError(f'{path}: invalid split file')
    observed = set(doc['observed_families'])
    for family, split in doc['families'].items():
        if not isinstance(family, str) or family != family.strip().casefold() or split not in SPLITS:
            raise ValueError(f'{path}: invalid split entry for {family!r}')
        if split != split_for(family, observed):
            raise ValueError(f'{path}: {family!r} is {split} but the rule assigns {split_for(family, observed)}')
    if observed - set(doc['families']):
        raise ValueError(f'{path}: observed families missing from the table')
    return doc['families']


def load_cases(bench_dir, root):
    """Load every case directory and enforce the cross-case identity and split rules."""
    cases_dir = Path(bench_dir) / 'cases'
    cases = []
    for path in sorted(cases_dir.glob('*/case.json')):
        case = validate_case(json.loads(path.read_text(encoding='utf-8')), root)
        if case['id'] != path.parent.name:
            raise ValueError(f'{path}: directory name must equal the case id')
        for name in (case['build']['script'], case['oracle']['models']):
            if name is not None and not (path.parent / name).is_file():
                raise ValueError(f'case {case["id"]!r}: missing file {name}')
        cases.append(case)
    advisories, families, projects = {}, {}, {}
    for case in cases:
        for advisory in case['advisory_ids']:
            if advisory in advisories:
                raise ValueError(f'{advisory} appears in both {advisories[advisory]!r} and {case["id"]!r}')
            advisories[advisory] = case['id']
        for table, key, name in ((families, case['family'], 'family'), (projects, case['project'], 'project')):
            key = key.strip().casefold()
            if table.setdefault(key, case['split']) != case['split']:
                raise ValueError(f'{name} {key!r} appears in both development and test')
    split_file = Path(bench_dir) / 'split.json'
    if split_file.is_file():
        table = load_split(split_file)
        for case in cases:
            family = case['family'].strip().casefold()
            if family not in table:
                raise ValueError(f'case {case["id"]!r}: family {family!r} has no entry in split.json')
            if table[family] != case['split']:
                raise ValueError(f'case {case["id"]!r}: split.json assigns family {family!r} to {table[family]}')
    return cases


def artifact_paths(case, root, work_dir):
    """Database and source directory of each version: an explicit artifact or the default work path."""
    paths = {}
    for version in VERSIONS:
        if 'artifacts' in case:
            item = case['artifacts'][version]
            paths[version] = {'database': within_workspace(root, item['database']),
                              'source_root': within_workspace(root, item['source_root'])}
        else:
            paths[version] = {'database': Path(work_dir) / 'db' / case['id'] / version,
                              'source_root': Path(work_dir) / 'src' / case['id'] / version}
    return paths


def function_ranges(codeql, database, scratch, *, threads=2, ram=2048, timeout=900):
    """Query a database for the line range of every function defined in project source."""
    codeql = Path(codeql)
    query = Path(__file__).resolve().parent.parent / 'queries_cpp/fetch_function_ranges.ql'
    scratch = Path(scratch)
    scratch.mkdir(parents=True, exist_ok=True)
    bqrs, table = scratch / 'function-ranges.bqrs', scratch / 'function-ranges.csv'
    common = dict(check=True, timeout=timeout, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    subprocess.run([str(codeql), 'query', 'run', '--additional-packs', str(codeql.parent / 'qlpacks'),
                    f'--threads={threads}', f'--ram={ram}', '--database', str(database), '--output', str(bqrs),
                    str(query)], **common)
    subprocess.run([str(codeql), 'bqrs', 'decode', '--format=csv', '--output', str(table), str(bqrs)], **common)
    with table.open(newline='', encoding='utf-8') as stream:
        return [{'function': row['function_name'], 'qualified': row.get('qualified_name') or row['function_name'],
                 'file': row['file'], 'start_line': int(row['start_line']), 'end_line': int(row['end_line'])}
                for row in csv.DictReader(stream)]


def regions_for(functions, ranges):
    """Line regions of the labelled functions, plus the labelled functions absent from this snapshot."""
    regions, missing = [], []
    for item in functions:
        found = sorted({(r['start_line'], r['end_line']) for r in ranges
                        if r['file'] == item['file'] and
                        item['function'] in (r['function'], r.get('qualified', r['function'])) and
                        r['start_line'] <= r['end_line']})
        if not found:
            missing.append(item)
        regions += [{'file': item['file'], 'function': item['function'], 'start_line': start, 'end_line': end}
                    for start, end in found]
    return regions, missing


def functions_in(legacy_regions, ranges):
    """Functions whose definition overlaps a line region; used to turn line labels into name labels."""
    found = []
    for region in legacy_regions:
        for row in ranges:
            key = {'file': row['file'], 'function': row['function']}
            if row['file'] == region['file'] and row['start_line'] <= region['end_line'] and \
                    row['end_line'] >= region['start_line'] and key not in found:
                found.append(key)
    return found


# A rule counts as the same weakness class as a case when one of its CWE tags is in the case's family.
CWE_FAMILIES = {
    'CWE-78': {77, 78, 88},
    'CWE-22': {22, 23, 36, 73},
    'CWE-134': {134},
    **{name: {119, 120, 121, 122, 131, 787, 788, 805} for name in ('CWE-120', 'CWE-121', 'CWE-122', 'CWE-787')},
    'CWE-125': {119, 125, 126, 127, 788},
    'CWE-798': {259, 321, 798, 1392},
    'CWE-321': {321, 798, 1394},
    'CWE-295': {295, 296, 297, 599},
}
# Weaknesses where a constant reaches a place: tools report them at one location, without a path.
LOCATION_CLASSES = {'CWE-798', 'CWE-321', 'CWE-295'}
_CWE_TAG = re.compile(r'^external/cwe/cwe-0*(\d+)$')


def rule_cwes(run):
    """Map rule id to the CWE numbers in its tags, from the driver and from every extension pack."""
    tool = run.get('tool', {}) if isinstance(run, dict) else {}
    components = [tool.get('driver', {})] + list(tool.get('extensions', []) or [])
    table = {}
    for component in components:
        for rule in (component or {}).get('rules', []) or []:
            tags = (rule.get('properties') or {}).get('tags', []) or []
            numbers = {int(m.group(1)) for m in map(_CWE_TAG.match, tags) if m}
            table.setdefault(rule.get('id'), set()).update(numbers)
    return table


def same_class_matches(path, regions, cwe):
    """Count exported paths through the label whose rule belongs to the case's weakness class."""
    family = CWE_FAMILIES[cwe]
    doc = json.loads(Path(path).read_text(encoding='utf-8'))
    matched = 0
    for run in doc['runs']:
        cwes = rule_cwes(run)
        for result in run['results']:
            if not cwes.get(result.get('ruleId'), set()) & family:
                continue
            if cwe in LOCATION_CLASSES and not result.get('codeFlows'):
                matched += any(location_hit(place, regions) for place in result.get('locations', []) if isinstance(place, dict))
            for flow in result.get('codeFlows', []):
                for thread in flow['threadFlows']:
                    matched += any(location_hit(entry.get('location', {}), regions)
                                   for entry in thread['locations'] if isinstance(entry, dict))
    return matched


def load_runs(work_dir, root):
    """Run records of every method found under the work directory."""
    methods = {}
    for path in sorted((Path(work_dir) / 'runs').glob('*/runs.json')):
        doc = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(doc, dict) or doc.get('schema_version') != SCHEMA_VERSION or \
                doc.get('method') != path.parent.name or not isinstance(doc.get('records'), list):
            raise ValueError(f'{path}: invalid run file')
        records = {}
        for item in doc['records']:
            if not isinstance(item, dict) or not {'case_id', 'version', 'status', 'sarif', 'origin'} <= set(item) or \
                    item['version'] not in VERSIONS or item['status'] not in RUN_STATUSES or \
                    item['origin'] not in RUN_ORIGINS or (item['case_id'], item['version']) in records:
                raise ValueError(f'{path}: invalid or duplicate run record')
            if item['status'] == 'succeeded':
                within_workspace(root, item['sarif'])
            records[(item['case_id'], item['version'])] = item
        methods[doc['method']] = records
    return methods


def record_run(work_dir, method, record):
    """Insert or replace one run record of a method."""
    if not ID.fullmatch(method):
        raise ValueError('invalid method name')
    path = Path(work_dir) / 'runs' / method / 'runs.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = json.loads(path.read_text(encoding='utf-8')) if path.is_file() else \
        {'schema_version': SCHEMA_VERSION, 'method': method, 'records': []}
    doc['records'] = [r for r in doc['records'] if (r['case_id'], r['version']) != (record['case_id'], record['version'])]
    doc['records'].append(record)
    doc['records'].sort(key=lambda r: (r['case_id'], VERSIONS.index(r['version'])))
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return path


def score(cases, methods, root):
    """Score every method on every case.

    ``detected`` means an exported path in the vulnerable snapshot passes through
    a labelled function. ``discriminated`` additionally requires that no path
    does so in the fixed snapshot. The ``_same_class`` variants only count paths
    reported by a rule whose CWE tags fall in the case's weakness class, so an
    unrelated alert that happens to cross the labelled function does not count.
    Missing, failed and unlabelled runs stay ``None`` and are never counted as misses.
    """
    rows = []
    for method, records in sorted(methods.items()):
        for case in cases:
            row = {'method': method, 'case_id': case['id'], 'advisory': case['advisory_ids'][0], 'cwe': case['cwe'],
                   'split': case['split'], 'tier': case['tier'], 'detected': None, 'primary_hit': None,
                   'after_hit': None, 'discriminated': None, 'detected_same_class': None,
                   'after_hit_same_class': None, 'discriminated_same_class': None}
            for version in VERSIONS:
                entry = records.get((case['id'], version))
                state = {'status': entry['status'] if entry else 'not_run', 'results': None, 'paths': None,
                         'matched_paths': None, 'diagnostic': None}
                regions = case['label']['regions'].get(version, [])
                if entry and entry['status'] == 'succeeded':
                    try:
                        sarif = within_workspace(root, entry['sarif'])
                        observed = score_sarif(sarif, regions)
                        state.update(results=observed['result_count'], paths=observed['path_count'])
                        if regions:
                            same_class = same_class_matches(sarif, regions, case['cwe'])
                            state['matched_paths'] = observed['matched_paths']
                            state['matched_paths_same_class'] = same_class
                            if version == 'before':
                                row['detected'] = observed['matched_paths'] > 0
                                row['primary_hit'] = observed['primary_location_match']
                                row['detected_same_class'] = same_class > 0
                            else:
                                row['after_hit'] = observed['matched_paths'] > 0
                                row['after_hit_same_class'] = same_class > 0
                        else:
                            state['diagnostic'] = 'no label regions resolved for this version'
                    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                        state.update(status='invalid_evidence', diagnostic=str(exc))
                row[version] = state
            if row['detected'] is not None and row['after_hit'] is not None:
                row['discriminated'] = row['detected'] and not row['after_hit']
                row['discriminated_same_class'] = row['detected_same_class'] and not row['after_hit_same_class']
            rows.append(row)
    return rows


def summarize(rows):
    """Counts per method and split; denominators only include cases that were actually scored."""
    groups = {}
    for row in rows:
        for key in ((row['method'], row['split'], 'all'), (row['method'], row['split'], row['cwe'])):
            item = groups.setdefault(key, {'method': key[0], 'split': key[1], 'cwe': key[2], 'cases': 0,
                                           'scored': 0, 'detected': 0, 'detected_same_class': 0, 'primary_hit': 0,
                                           'discrimination_scored': 0, 'discriminated': 0,
                                           'discriminated_same_class': 0, 'before_results': 0})
            item['cases'] += 1
            if row['detected'] is not None:
                item['scored'] += 1
                item['detected'] += row['detected']
                item['detected_same_class'] += row['detected_same_class']
                item['primary_hit'] += bool(row['primary_hit'])
                item['before_results'] += row['before']['results']
            if row['discriminated'] is not None:
                item['discrimination_scored'] += 1
                item['discriminated'] += row['discriminated']
                item['discriminated_same_class'] += row['discriminated_same_class']
    return [groups[key] for key in sorted(groups, key=lambda k: (k[0], k[1], k[2] != 'all', k[2]))]


def _mark(value):
    return '是' if value is True else '否' if value is False else '—'


def markdown(rows, summary):
    lines = ['# Benchmark v0 评分', '',
             '“同类检出”指修复前版本有导出路径经过标注函数，且报告它的规则与案例属于同一类弱点；'
             '“同类区分修复”还要求修复后版本没有这样的路径。“任意检出”不看规则类别，'
             '不相关的告警碰巧经过标注函数也会算进去，只作参考。'
             '这些都是位置代理，不代表确认漏洞或可利用。未运行、失败和无标签的记录不计入分母。', '',
             '## 汇总', '',
             '| 方法 | 划分 | CWE | 案例 | 已评分 | 同类检出 | 同类区分修复 | 任意检出 | 任意区分修复 | 修复前告警合计 |',
             '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    for item in summary:
        lines.append(f"| {item['method']} | {item['split']} | {item['cwe']} | {item['cases']} | {item['scored']} | "
                     f"{item['detected_same_class']} | {item['discriminated_same_class']} / {item['discrimination_scored']} | "
                     f"{item['detected']} | {item['discriminated']} / {item['discrimination_scored']} | "
                     f"{item['before_results']} |")
    lines += ['', '## 逐案例', '',
              '| 方法 | 案例 | CWE | 划分 | 档位 | 修复前告警／路径 | 同类检出 | 任意检出 | 修复后告警／路径 | 同类区分修复 | 任意区分修复 |',
              '| --- | --- | --- | --- | --- | ---: | --- | --- | ---: | --- | --- |']
    for row in rows:
        def counts(state):
            return state['status'] if state['results'] is None else f"{state['results']} / {state['paths']}"
        lines.append(f"| {row['method']} | {row['case_id']} | {row['cwe']} | {row['split']} | {row['tier']} | "
                     f"{counts(row['before'])} | {_mark(row['detected_same_class'])} | {_mark(row['detected'])} | "
                     f"{counts(row['after'])} | {_mark(row['discriminated_same_class'])} | {_mark(row['discriminated'])} |")
    return '\n'.join(lines) + '\n'
