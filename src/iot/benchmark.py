"""Offline, evidence-preserving SARIF case comparison for IoT experiments."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import time

CASE_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
CWE = re.compile(r'^CWE-[0-9]{1,5}$')
CVE = re.compile(r'^CVE-[0-9]{4}-[0-9]{4,}$')
COMMIT = re.compile(r'^[0-9a-f]{40}$')
ANALYSIS_KINDS = {'general', 'manually_targeted', 'fix_informed', 'fixture'}
REQUIRED = {'id', 'project', 'cve', 'cwe', 'version', 'database', 'query', 'sarif', 'analysis_kind', 'expected'}
OPTIONAL = {'source_root', 'commit', 'notes'}
MAX_SARIF_BYTES = 100 * 1024 * 1024


def within_workspace(root, path):
    """Resolve an untrusted relative path while rejecting escapes and symlinks out."""
    if not isinstance(path, str) or not path or '\x00' in path:
        raise ValueError('path must be a nonempty relative path')
    relative = Path(path)
    if relative.is_absolute() or '..' in relative.parts or str(relative) == '.':
        raise ValueError('paths must be relative and cannot contain ..')
    full = (root / relative).resolve()
    try:
        full.relative_to(root)
    except ValueError:
        raise ValueError('path leaves workspace') from None
    return full


def _text(value, name, limit=300):
    if not isinstance(value, str) or not value.strip() or len(value) > limit or any(ord(ch) < 32 for ch in value):
        raise ValueError(f'invalid {name}')


def read_manifest(path, root):
    raw = path.read_bytes()
    if len(raw) > 2_000_000:
        raise ValueError('manifest exceeds size limit')
    doc = json.loads(raw)
    if not isinstance(doc, dict) or set(doc) != {'schema_version', 'cases'} or type(doc['schema_version']) is not int or doc['schema_version'] != 1:
        raise ValueError('expected schema_version 1 and cases')
    cases = doc['cases']
    if not isinstance(cases, list) or not cases or len(cases) > 100:
        raise ValueError('manifest must contain 1 to 100 cases')
    seen = set()
    for case in cases:
        if not isinstance(case, dict) or not REQUIRED <= set(case) or set(case) - REQUIRED - OPTIONAL:
            raise ValueError('case has missing or unknown fields')
        for name in ('id', 'project', 'cve', 'cwe', 'version', 'analysis_kind'):
            _text(case[name], name)
        if not CASE_ID.fullmatch(case['id']) or case['id'] in seen:
            raise ValueError('invalid or duplicate case id')
        seen.add(case['id'])
        if not CVE.fullmatch(case['cve']) or not CWE.fullmatch(case['cwe']):
            raise ValueError('invalid CVE or CWE identifier')
        if case['analysis_kind'] not in ANALYSIS_KINDS:
            raise ValueError('invalid analysis_kind')
        if case.get('commit') is not None and (not isinstance(case['commit'], str) or not COMMIT.fullmatch(case['commit'])):
            raise ValueError('commit must be a full lowercase 40-character SHA')
        if 'notes' in case:
            _text(case['notes'], 'notes', 2000)
        for name in ('database', 'query', 'sarif'):
            resolved = within_workspace(root, case[name])
            if name == 'query' and resolved.suffix != '.ql':
                raise ValueError('query must be a .ql file')
            if name == 'sarif' and resolved.suffix != '.sarif':
                raise ValueError('SARIF must have a .sarif extension')
        if 'source_root' in case:
            within_workspace(root, case['source_root'])
        expected = case['expected']
        if not isinstance(expected, dict) or set(expected) - {'result_count', 'path_count'}:
            raise ValueError('invalid expected fields')
        if any(type(value) is not int or value < 0 for value in expected.values()):
            raise ValueError('expected counts must be non-negative integers')
    return hashlib.sha256(raw).hexdigest(), cases


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_sarif(path):
    if path.stat().st_size > MAX_SARIF_BYTES:
        raise ValueError('SARIF exceeds size limit')
    raw = path.read_bytes()
    doc = json.loads(raw)
    if not isinstance(doc, dict) or doc.get('version') != '2.1.0' or not isinstance(doc.get('runs'), list) or not doc['runs']:
        raise ValueError('expected SARIF 2.1.0 with runs')
    result_count = path_count = 0
    for run in doc['runs']:
        if not isinstance(run, dict) or not isinstance(run.get('results'), list):
            raise ValueError('SARIF run has missing or invalid results')
        invocations = run.get('invocations', [])
        if not isinstance(invocations, list) or any(not isinstance(i, dict) or i.get('executionSuccessful') is False for i in invocations):
            raise ValueError('SARIF records failed or malformed invocation')
        for result in run['results']:
            if not isinstance(result, dict):
                raise ValueError('invalid SARIF result')
            result_count += 1
            flows = result.get('codeFlows', [])
            if not isinstance(flows, list):
                raise ValueError('invalid SARIF code flows')
            for flow in flows:
                if not isinstance(flow, dict) or not isinstance(flow.get('threadFlows'), list):
                    raise ValueError('invalid SARIF thread flows')
                for thread in flow['threadFlows']:
                    if not isinstance(thread, dict) or not isinstance(thread.get('locations'), list) or not thread['locations']:
                        raise ValueError('empty or invalid SARIF path')
                    path_count += 1
    return {'result_count': result_count, 'path_count': path_count, 'sarif_sha256': hashlib.sha256(raw).hexdigest()}


def _contained_file(root, path):
    try:
        path.resolve().relative_to(root)
        return path.is_file()
    except (ValueError, OSError):
        return False


def inspect_case(root, case, sarif_path, *, execution=None, duration=None, provenance_cache=None):
    from .provenance import verify_source_snapshot
    database = within_workspace(root, case['database'])
    query = within_workspace(root, case['query'])
    source = within_workspace(root, case['source_root']) if case.get('source_root') else None
    archive = database / 'src.zip'
    available = {'database': database.is_dir() and _contained_file(root, database / 'codeql-database.yml'),
                 'database_source_archive': _contained_file(root, archive), 'query': query.is_file(),
                 'sarif': _contained_file(root, sarif_path)}
    if source is not None:
        available['source_root'] = source.is_dir()
    item = {k: case[k] for k in ('id', 'project', 'cve', 'cwe', 'version', 'analysis_kind', 'expected')}
    item['declared_provenance'] = {key: case[key] for key in ('source_root', 'commit') if key in case}
    item['provenance'] = {'status': 'unverified', 'errors': ['Source root and full commit are required.']}
    if source is not None and case.get('commit') and available.get('source_root') and available['database_source_archive']:
        key = (str(source), str(database), case['commit'])
        if provenance_cache is None:
            provenance_cache = {}
        if key not in provenance_cache:
            provenance_cache[key] = verify_source_snapshot(source, database, case['commit'])
        item['provenance'] = provenance_cache[key]
    state = (execution or {}).get('status', 'not_run')
    item['sarif_origin'] = ('unverified_existing' if state == 'not_run' else
                            'current_execution' if state == 'succeeded' and available['sarif'] else 'none')
    item['inputs'] = {k: case[k] for k in ('database', 'query', 'sarif')}
    item['availability'] = available
    item['execution'] = execution or {'status': 'not_run'}
    item['observed'] = None
    item['comparison'] = None
    item['status'] = 'missing'
    item['diagnostics'] = []
    if case.get('notes'):
        item['notes'] = case['notes']
    if duration is not None:
        item['elapsed_seconds'] = round(duration, 3)
    try:
        if available['query']:
            item['query_sha256'] = sha256_file(query)
        if available['database_source_archive']:
            item['database_source_archive_sha256'] = sha256_file(archive)
        if available['sarif'] and item['execution']['status'] != 'failed':
            item['observed'] = read_sarif(sarif_path)
            if case['expected']:
                item['comparison'] = {key: {'expected': value, 'actual': item['observed'][key],
                                            'match': value == item['observed'][key]}
                                      for key, value in case['expected'].items()}
    except (OSError, ValueError, TypeError, KeyError) as exc:
        item['status'] = 'error'
        item['diagnostics'].append(f'invalid evidence: {exc}')
        return item
    if item['execution']['status'] == 'failed':
        item['status'] = 'error'
        item['diagnostics'].append(item['execution']['detail'])
    elif item['execution']['status'] == 'succeeded' and not available['sarif']:
        item['status'] = 'error'
        item['diagnostics'].append('CodeQL reported success but produced no SARIF')
    elif not all(available.values()):
        item['diagnostics'].append('missing: ' + ', '.join(name for name, present in available.items() if not present))
    elif not case['expected']:
        item['status'] = 'unlabeled'
        item['diagnostics'].append('counts are observations; no expected counts supplied')
    elif not all(value['match'] for value in item['comparison'].values()):
        item['status'] = 'failed'
        item['diagnostics'].append('observed counts differ from expected counts')
    else:
        item['status'] = 'passed'
    return item


def run_cases(root, cases, output, *, execute=False, codeql=None, timeout=600, threads=2, ram=2048, jobs=1):
    """Compare case artifacts or run trusted CodeQL queries in a new output dir."""
    for case in cases:
        protected = [within_workspace(root, case['database'])]
        if case.get('source_root'):
            protected.append(within_workspace(root, case['source_root']))
        if any(output == path or output.is_relative_to(path) for path in protected):
            raise ValueError('output directory must not be inside a source tree or database')
    output.mkdir(parents=True, exist_ok=False)
    if execute:
        (output / 'sarif').mkdir()
        (output / 'logs').mkdir()
    def run_group(group):
        records, provenance_cache = [], {}
        for position, case in group:
            records.append((position, run_one(case, provenance_cache)))
        return records

    def run_one(case, provenance_cache):
        sarif = within_workspace(root, case['sarif'])
        execution, elapsed = {'status': 'not_run'}, None
        if execute:
            sarif = output / 'sarif' / (case['id'] + '.sarif')
            database = within_workspace(root, case['database'])
            query = within_workspace(root, case['query'])
            execution = {'status': 'missing_input'}
            if database.is_dir() and _contained_file(root, database / 'codeql-database.yml') and query.is_file():
                logfile = output / 'logs' / (case['id'] + '.log')
                cmd = [str(codeql), 'database', 'analyze', '--rerun', '--format=sarifv2.1.0', '--output', str(sarif),
                       '--threads', str(threads), '--ram', str(ram), '--additional-packs', str(codeql.parent / 'qlpacks'),
                       str(database), str(query)]
                start = time.monotonic()
                try:
                    with logfile.open('w', encoding='utf-8') as log:
                        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                              timeout=timeout, check=False)
                    execution = {'status': 'succeeded' if proc.returncode == 0 else 'failed',
                                 'exit_code': proc.returncode, 'log': logfile.relative_to(output).as_posix()}
                    if proc.returncode:
                        execution['detail'] = f'CodeQL exited with status {proc.returncode}; see case log'
                except subprocess.TimeoutExpired:
                    execution = {'status': 'failed', 'detail': f'CodeQL timed out after {timeout} seconds; see case log',
                                 'log': logfile.relative_to(output).as_posix()}
                except OSError as exc:
                    execution = {'status': 'failed', 'detail': f'CodeQL could not start: {exc}'}
                elapsed = time.monotonic() - start
        return inspect_case(root, case, sarif, execution=execution, duration=elapsed, provenance_cache=provenance_cache)

    groups = {}
    for position, case in enumerate(cases):
        # CodeQL locks each database cache. Never run two cases on the same resolved DB concurrently.
        database_key = str(within_workspace(root, case['database']))
        groups.setdefault(database_key, []).append((position, case))
    if jobs == 1:
        grouped_results = [run_group(group) for group in groups.values()]
    else:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            grouped_results = list(pool.map(run_group, groups.values()))
    records = [record for _, record in sorted(item for group in grouped_results for item in group)]
    statuses = Counter(item['status'] for item in records)
    return {'schema_version': 1, 'generated_at_utc': datetime.now(timezone.utc).isoformat(),
            'mode': 'execute' if execute else 'existing_sarif', 'cases': records,
            'summary': {'total': len(records), **{key: statuses[key] for key in ('passed', 'failed', 'missing', 'error', 'unlabeled')}},
            'limitations': ['Count matching is not a CVE verdict, precision measurement, or proof of exploitability.',
                            'Existing SARIF origin is unverified; verified archive files do not prove complete build coverage.',
                            'Only the query file is hashed; imported query libraries, models and full compilation settings are not independently bound.',
                            'No source build, model request, server, or exploit is run by this tool.']}


def markdown_report(report):
    lines = ['# IoT CVE 多案例测试结果', '',
             '“计数匹配”仅表示结果数量符合记录的回归期望，不表示已确认漏洞、测试精度或修复是否有效。', '',
             '| 案例 | 项目 | CVE（清单声明） | CWE（清单声明） | 版本（清单声明） | 规则来源 | 计数状态 | 结果数 | 路径数 |',
             '| --- | --- | --- | --- | --- | --- | --- | ---: | ---: |']
    status_labels = {'passed': '计数匹配', 'failed': '计数不符', 'missing': '材料缺失',
                     'error': '执行或解析错误', 'unlabeled': '无计数期望'}
    def escape(value):
        return str(value).replace('\\', '\\\\').replace('|', '\\|').replace('`', '\\`')
    for case in report['cases']:
        seen = case['observed'] or {}
        values = [case[k] for k in ('id', 'project', 'cve', 'cwe', 'version', 'analysis_kind')]
        values.append(status_labels[case['status']])
        values += [seen.get('result_count', '—'), seen.get('path_count', '—')]
        lines.append('| ' + ' | '.join(escape(value) for value in values) + ' |')
    lines.extend(['', '## 状态统计', ''])
    lines.extend(f'- {key}: {value}' for key, value in report['summary'].items())
    lines.extend(['', '## 源码来源与诊断', ''])
    for case in report['cases']:
        detail = list(case['diagnostics'])
        detail.append('source=' + case['provenance']['status'])
        detail.extend(case['provenance'].get('errors', []))
        detail.append('SARIF origin=' + case['sarif_origin'])
        lines.append('- ' + escape(case['id']) + ': ' + escape('; '.join(detail)))
    lines.extend(['', '## 案例说明', ''])
    for case in report['cases']:
        if case.get('notes'):
            lines.append('- ' + escape(case['id']) + ': ' + escape(case['notes']))
    lines.extend(['', '## 结果边界', ''])
    lines.extend('- ' + escape(item) for item in report['limitations'])
    return '\n'.join(lines) + '\n'
