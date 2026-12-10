"""Evaluation catalog, split checks and conservative SARIF path-location scoring.

A location match is a benchmark proxy, never an exploitability verdict.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
from urllib.parse import unquote, urlsplit

from .benchmark import within_workspace, read_sarif

ID = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$')
CVE = re.compile(r'^CVE-\d{4}-\d{4,}$')
SUPPORTED = {'CWE-22', 'CWE-78', 'CWE-122'}
VERSIONS = ('before', 'after')


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def load_catalog(path, root):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != {'schema_version', 'cases'} or data['schema_version'] != 1 or type(data['schema_version']) is not int:
        raise ValueError('invalid catalog schema')
    cases = data['cases']
    if not isinstance(cases, list) or not 1 <= len(cases) <= 500:
        raise ValueError('catalog must contain 1 to 500 cases')
    ids, cves, families, projects = set(), {}, {}, {}
    for case in cases:
        if not isinstance(case, dict) or set(case) != {'id', 'project', 'family', 'cve', 'cwe', 'split', 'versions'}:
            raise ValueError('invalid catalog case fields')
        if not isinstance(case['id'], str) or not ID.fullmatch(case['id']) or case['id'] in ids:
            raise ValueError('invalid or duplicate case id')
        ids.add(case['id'])
        for key in ('project', 'family'):
            if not isinstance(case[key], str) or not case[key].strip() or len(case[key]) > 120 or any(ord(c) < 32 for c in case[key]):
                raise ValueError('invalid project or family')
        if not isinstance(case['cve'], str) or not CVE.fullmatch(case['cve']) or case['cwe'] not in SUPPORTED or case['split'] not in ('development', 'holdout'):
            raise ValueError('invalid CVE, CWE or split')
        if case['cve'] in cves:
            raise ValueError('duplicate CVE: each CVE is one independent case')
        cves[case['cve']] = case['split']
        family = case['family'].strip().casefold()
        if family in families and families[family] != case['split']:
            raise ValueError('project family overlaps development and holdout')
        families[family] = case['split']
        project = case['project'].strip().casefold()
        if project in projects and projects[project] != case['split']:
            raise ValueError('project overlaps development and holdout')
        projects[project] = case['split']
        versions = case['versions']
        if not isinstance(versions, dict) or set(versions) != set(VERSIONS):
            raise ValueError('case must declare before and after')
        for item in versions.values():
            if not isinstance(item, dict) or set(item) != {'database', 'source_root', 'commit'}:
                raise ValueError('invalid version fields')
            within_workspace(root, item['database'])
            within_workspace(root, item['source_root'])
            if not isinstance(item['commit'], str) or not re.fullmatch(r'[0-9a-f]{40}', item['commit']):
                raise ValueError('invalid commit')
    return cases


def source_path(uri, base):
    if not isinstance(uri, str) or not uri or base not in (None, '%SRCROOT%'):
        return None
    parsed = urlsplit(uri)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        return None
    path = unquote(parsed.path)
    p = PurePosixPath(path)
    if not path or p.is_absolute() or '..' in p.parts or '\\' in path:
        return None
    return p.as_posix()


def location_hit(location, regions):
    if not isinstance(location, dict):
        return False
    physical = location.get('physicalLocation', {})
    if not isinstance(physical, dict):
        return False
    artifact, region = physical.get('artifactLocation', {}), physical.get('region', {})
    if not isinstance(artifact, dict) or not isinstance(region, dict):
        return False
    path = source_path(artifact.get('uri'), artifact.get('uriBaseId'))
    start, end = region.get('startLine'), region.get('endLine', region.get('startLine'))
    if type(start) is not int or type(end) is not int or start < 1 or end < start:
        return False
    return any(path == row['file'] and start <= row['end_line'] and end >= row['start_line'] for row in regions)


def score_sarif(path, regions):
    counts = read_sarif(path)
    doc = json.loads(path.read_text(encoding='utf-8'))
    matched_paths = matched_results = matched_primary = location_only = 0
    for run in doc['runs']:
        for result in run['results']:
            result_hit = False
            result_paths = 0
            matched_primary += any(location_hit(loc, regions) for loc in result.get('locations', []))
            for flow in result.get('codeFlows', []):
                for thread in flow['threadFlows']:
                    result_paths += 1
                    hit = any(location_hit(entry.get('location', {}), regions)
                              for entry in thread['locations'] if isinstance(entry, dict))
                    matched_paths += bool(hit)
                    result_hit |= hit
            matched_results += result_hit
            location_only += not result_paths
    path_match = True if matched_paths else None if location_only else False
    return {**counts, 'matched_paths': matched_paths, 'matched_results': matched_results,
            'location_only_results': location_only, 'matched_primary_results': matched_primary,
            'location_match': path_match, 'primary_location_match': bool(matched_primary)}


def load_labels(path, cases):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != {'schema_version', 'labels'} or data['schema_version'] != 1 or type(data['schema_version']) is not int or not isinstance(data['labels'], dict):
        raise ValueError('invalid labels')
    if set(data['labels']) - {c['id'] for c in cases}:
        raise ValueError('unknown case in labels')
    for label in data['labels'].values():
        if not isinstance(label, dict) or set(label) != {'regions', 'basis'} or not isinstance(label['basis'], str) or not label['basis'].strip() or not isinstance(label['regions'], list) or not label['regions']:
            raise ValueError('invalid label')
        for row in label['regions']:
            if not isinstance(row, dict) or set(row) != {'file', 'start_line', 'end_line'} or source_path(row['file'], None) != row['file'] or type(row['start_line']) is not int or type(row['end_line']) is not int or not 1 <= row['start_line'] <= row['end_line']:
                raise ValueError('invalid label region')
    return data['labels']


def evaluate(cases, labels, methods, root):
    if not isinstance(methods, dict) or not methods:
        raise ValueError('at least one method is required')
    valid_ids = {c['id'] for c in cases}
    rows = []
    for name, records in methods.items():
        if not ID.fullmatch(name) or not isinstance(records, list):
            raise ValueError('invalid method')
        entries = {}
        for item in records:
            if not isinstance(item, dict) or set(item) != {'case_id', 'version', 'status', 'sarif', 'origin'}:
                raise ValueError('invalid run record')
            key = (item['case_id'], item['version'])
            if key in entries or key[0] not in valid_ids or key[1] not in VERSIONS or item['status'] not in ('succeeded', 'failed', 'not_run') or item['origin'] not in ('current_execution', 'historical_unverified'):
                raise ValueError('duplicate or invalid run record')
            if item['sarif'] is not None:
                within_workspace(root, item['sarif'])
            if item['status'] == 'succeeded' and item['sarif'] is None:
                raise ValueError('successful run requires SARIF')
            entries[key] = item
        for case in cases:
            for version in VERSIONS:
                row = {'method': name, 'case_id': case['id'], 'cve': case['cve'], 'cwe': case['cwe'], 'split': case['split'], 'version': version, 'status': 'not_run', 'origin': None, 'observed': None, 'diagnostic': None}
                entry = entries.get((case['id'], version))
                if entry:
                    row.update(status=entry['status'], origin=entry['origin'])
                    if entry['status'] == 'succeeded':
                        try:
                            path = within_workspace(root, entry['sarif'])
                            regions = labels.get(case['id'], {}).get('regions', []) if version == 'before' else []
                            row['observed'] = score_sarif(path, regions)
                            if not regions:
                                row['observed']['location_match'] = None
                                row['observed']['matched_paths'] = None
                                row['observed']['matched_results'] = None
                                row['observed']['matched_primary_results'] = None
                                row['observed']['primary_location_match'] = None
                        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                            row.update(status='invalid_evidence', diagnostic=str(exc), observed=None)
                rows.append(row)
    return rows


def markdown(rows):
    lines = ['# IoT 评测对照', '', '路径命中表示导出路径经过标注位置；位置命中仅表示告警主位置落入标注区域。两者均为粗粒度代理指标，不能确认漏洞或利用；修复版本只报告候选数量。', '', '| 方法 | CVE | CWE | 划分 | 版本 | 状态 | 候选结果 | 导出路径 | 路径命中 | 主位置命中 | 结果来源 |', '| --- | --- | --- | --- | --- | --- | ---: | ---: | --- | --- | --- |']
    for row in rows:
        obs = row['observed'] or {}
        match = obs.get('location_match')
        primary = obs.get('primary_location_match')
        cells = [row['method'], row['cve'], row['cwe'], row['split'], row['version'], row['status'], obs.get('result_count', '—'), obs.get('path_count', '—'), '是' if match is True else '否' if match is False else '—', '是' if primary is True else '否' if primary is False else '—', row['origin'] or '—']
        lines.append('| ' + ' | '.join(str(x).replace('|', '\\|') for x in cells) + ' |')
    lines += ['', '未运行、执行失败、材料无效和无标签不会记为未检出。历史 SARIF 的生成来源未经本次执行证明；固定版本出现候选或未出现候选均不证明修复状态。', '']
    return '\n'.join(lines)
