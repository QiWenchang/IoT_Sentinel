#!/usr/bin/env python3
"""Benchmark v0 entry point: validate, build, resolve labels, run methods and score.

Cases live under benchmarks/v0/cases/<id>/. Build products, runs and reports go
to the ignored work directory (.cache/v0 by default). This tool never calls a model.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot import bench_v0
from iot.benchmark import read_sarif, within_workspace

NATIVE_SUITE = 'codeql/cpp-queries:codeql-suites/cpp-security-extended.qls'


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def relative(path, root):
    return Path(path).resolve().relative_to(root).as_posix()


def tool_version(command):
    try:
        out = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False).stdout
        return out.splitlines()[0].strip() if out else None
    except (OSError, subprocess.TimeoutExpired):
        return None


class Bench:
    def __init__(self, args):
        self.root = args.workspace.resolve(strict=True)
        self.bench_dir = within_workspace(self.root, args.bench_dir)
        self.work = within_workspace(self.root, args.work_dir)
        self.codeql = Path(args.codeql).resolve()
        self.threads, self.ram, self.timeout = args.threads, args.ram, args.timeout
        if not 1 <= self.threads <= 12 or not 512 <= self.ram <= 12288 or not 1 <= self.timeout <= 14400:
            raise ValueError('threads, ram or timeout outside supported bounds')
        self.cases = bench_v0.load_cases(self.bench_dir, self.root)

    def select(self, ids=None, split=None):
        unknown = set(ids or []) - {c['id'] for c in self.cases}
        if unknown:
            raise ValueError('unknown case ids: ' + ', '.join(sorted(unknown)))
        return [c for c in self.cases if (not ids or c['id'] in ids) and (not split or c['split'] == split)]

    def case_dir(self, case):
        return self.bench_dir / 'cases' / case['id']

    def need_codeql(self):
        if not self.codeql.is_file():
            raise ValueError(f'CodeQL executable not found: {self.codeql}')


def cmd_validate(bench, args):
    print(f'{len(bench.cases)} 个案例通过校验')
    for name, key in (('划分', 'split'), ('档位', 'tier'), ('CWE', 'cwe')):
        counts = Counter(case[key] for case in bench.cases)
        print(f'  {name}: ' + ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
    counts = Counter(case['oracle']['status'] for case in bench.cases)
    print('  oracle: ' + ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
    counts = Counter(case['build']['status'] for case in bench.cases)
    print('  构建: ' + ', '.join(f'{k}={v}' for k, v in sorted(counts.items())))
    unresolved = [c['id'] for c in bench.cases if not c['label']['regions'].get('before')]
    if unresolved:
        print('  修复前标签尚未解析为行号: ' + ', '.join(unresolved))
    return 0


def cmd_list(bench, args):
    print('| 案例 | 公告 | CWE | 划分 | 档位 | 构建 | oracle |')
    print('| --- | --- | --- | --- | --- | --- | --- |')
    for case in bench.cases:
        print(f"| {case['id']} | {', '.join(case['advisory_ids'])} | {case['cwe']} | {case['split']} | "
              f"{case['tier']} | {case['build']['status']} | {case['oracle']['status']} |")
    return 0


def cmd_validate_candidates(args):
    status = 0
    seen = {}
    for name in args.files:
        try:
            doc = bench_v0.load_candidates(name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f'无效: {exc}', file=sys.stderr)
            status = 1
            continue
        for record in doc['candidates']:
            for advisory in record['advisory_ids']:
                if advisory in seen and record['decision'] == 'accept' and seen[advisory][1] == 'accept':
                    print(f'重复公告 {advisory}: {seen[advisory][0]} 与 {record["id"]}', file=sys.stderr)
                    status = 1
                seen.setdefault(advisory, (record['id'], record['decision']))
        decisions = Counter(r['decision'] for r in doc['candidates'])
        print(f"{name}: {len(doc['candidates'])} 条，" + ', '.join(f'{k}={v}' for k, v in sorted(decisions.items())))
    return status


def cmd_summarize_candidates(args):
    """Print a Markdown overview of the vetted candidates across all group files."""
    records = []
    for name in args.files:
        doc = bench_v0.load_candidates(name)
        records += [{**record, 'group': doc['group']} for record in doc['candidates']]
    accepted = [r for r in records if r['decision'] == 'accept']
    table = bench_v0.load_split(args.split_file) if args.split_file else {}
    print('# 候选核实汇总\n')
    print(f"共 {len(records)} 条记录：接受 {len(accepted)}，待复核 "
          f"{sum(r['decision'] == 'needs_review' for r in records)}，拒绝 {sum(r['decision'] == 'reject' for r in records)}。"
          f"接受的记录分布在 {len({r['family'] for r in accepted})} 个项目家族。\n")
    for title, key in (('CWE', 'cwe'), ('污点形态', 'taint_shape'), ('构建风险', 'build_risk'),
                       ('涉及包装函数', 'wrapper_involved'), ('汇点类型', 'sink_kind'), ('来源类型', 'source_kind')):
        counts = Counter(r[key] for r in accepted)
        print(f'- 接受记录按{title}：' + '，'.join(f'{k} {v}' for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))))
    print('\n## 接受的候选\n')
    if table:
        counts = Counter(table.get(r['family'].strip().casefold(), '未分配') for r in accepted)
        print('按划分：' + '，'.join(f'{k} {v}' for k, v in sorted(counts.items())) + '。\n')
    print('| 候选 | 家族 | 划分 | CWE | 污点形态 | 包装函数 | 来源 → 汇点 | 构建风险 | 小组 |')
    print('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
    for r in sorted(accepted, key=lambda r: (r['cwe'], r['family'], r['id'])):
        print(f"| {r['id']} | {r['family']} | {table.get(r['family'].strip().casefold(), '—')} | {r['cwe']} | "
              f"{r['taint_shape']} | {r['wrapper_involved']} | {r['source_kind']} → {r['sink_kind']} | "
              f"{r['build_risk']} | {r['group']} |")
    print('\n## 待复核与拒绝\n')
    print('| 候选 | 结论 | 理由 |')
    print('| --- | --- | --- |')
    for r in sorted((r for r in records if r['decision'] != 'accept'), key=lambda r: (r['decision'], r['id'], r['group'])):
        reason = ' '.join(r['decision_reason'].split()).replace('|', '\\|')
        print(f"| {r['id']} | {r['decision']} | {reason[:200]} |")
    return 0


def cmd_promote(args):
    """Turn accepted candidate records into case directories with a build script stub."""
    root = args.workspace.resolve(strict=True)
    bench_dir = within_workspace(root, args.bench_dir)
    table = bench_v0.load_split(bench_dir / 'split.json')
    records = {}
    for name in sorted((bench_dir / 'candidates').glob('*.json')):
        for record in bench_v0.load_candidates(name)['candidates']:
            if record['decision'] == 'accept':
                records[record['id']] = record
    status = 0
    for identifier in args.ids:
        record = records.get(identifier)
        directory = bench_dir / 'cases' / identifier
        if record is None:
            print(f'{identifier}: 不是已接受的候选', file=sys.stderr)
            status = 1
            continue
        if directory.exists():
            print(f'{identifier}: 案例目录已存在，跳过')
            continue
        family = record['family'].strip().casefold()
        case = {
            'schema_version': 1, 'id': identifier, 'project': record['project'], 'family': record['family'],
            'advisory_ids': record['advisory_ids'], 'advisory_urls': record['advisory_urls'],
            'repo_url': record['repo_url'], 'cwe': record['cwe'], 'language': record['language'],
            'split': table[family], 'tier': 'A',
            'versions': {'before': {'commit': record['before_commit']}, 'after': {'commit': record['fix_commits'][-1]}},
            'build': {'status': 'scripted', 'script': 'build.sh', 'submodules': False, 'notes': record['build_notes']},
            'label': {'functions': record['vulnerable_functions'], 'regions': {},
                      'basis': 'Functions changed by the fix commit(s) ' + ', '.join(c[:12] for c in record['fix_commits'])
                               + ' as recorded in the stage 1 candidate file; a function-level location proxy.'},
            'source_kind': record['source_kind'], 'source_detail': record['source_detail'],
            'sink_kind': record['sink_kind'], 'sink_detail': record['sink_detail'],
            'wrapper_involved': record['wrapper_involved'],
            'oracle': {'status': 'pending', 'models': None, 'notes': ''},
            'observed_in_development': False,
            'notes': ' '.join(x for x in (record['decision_reason'], record['notes']) if x)}
        bench_v0.validate_case(case, root)
        directory.mkdir(parents=True)
        (directory / 'case.json').write_text(json.dumps(case, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        (directory / 'build.sh').write_text('#!/usr/bin/env bash\n# Runs in the source root of one snapshot under CodeQL tracing.\n'
                                            'set -euo pipefail\necho "build.sh for ' + identifier + ' is not written yet" >&2\nexit 1\n',
                                            encoding='utf-8')
        print(f"{identifier}: 已创建（{case['split']}），请编写 {relative(directory / 'build.sh', root)}")
    return status


def resolve_case(bench, case, versions):
    """Write label regions for the requested versions; return functions missing per version."""
    paths = bench_v0.artifact_paths(case, bench.root, bench.work)
    missing = {}
    for version in versions:
        database = paths[version]['database']
        if not (database / 'codeql-database.yml').is_file():
            raise ValueError(f'{case["id"]} {version}: database not found at {database}')
        with tempfile.TemporaryDirectory(dir=bench.work) as scratch:
            ranges = bench_v0.function_ranges(bench.codeql, database, scratch, threads=bench.threads, ram=bench.ram,
                                              timeout=bench.timeout)
        regions, absent = bench_v0.regions_for(case['label']['functions'], ranges)
        case['label']['regions'][version] = regions
        missing[version] = absent
    path = bench.case_dir(case) / 'case.json'
    bench_v0.validate_case(case, bench.root)
    path.write_text(json.dumps(case, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    return missing


def cmd_resolve_labels(bench, args):
    bench.need_codeql()
    bench.work.mkdir(parents=True, exist_ok=True)
    status = 0
    for case in bench.select(args.case, args.split):
        try:
            missing = resolve_case(bench, case, bench_v0.VERSIONS)
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            print(f'{case["id"]}: 失败: {exc}', file=sys.stderr)
            status = 2
            continue
        for version in bench_v0.VERSIONS:
            names = ', '.join(f"{m['file']}:{m['function']}" for m in missing[version]) or '无'
            print(f"{case['id']} {version}: {len(case['label']['regions'][version])} 个区域；库中缺失的标注函数: {names}")
        if missing['before']:
            status = 2
    return status


def run_logged(command, log, *, cwd=None, env=None, timeout):
    with log.open('a', encoding='utf-8') as stream:
        stream.write('+ ' + ' '.join(map(str, command)) + '\n')
        stream.flush()
        return subprocess.run([str(x) for x in command], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=stream,
                              stderr=subprocess.STDOUT, timeout=timeout, check=False).returncode


def build_version(bench, case, version, overwrite):
    """Check out one snapshot, build it under CodeQL tracing and confirm the labelled functions are in the database."""
    script = bench.case_dir(case) / case['build']['script']
    commit = case['versions'][version]['commit']
    repo = bench.work / 'repos' / re.sub(r'[^a-z0-9-]+', '-', case['family'].casefold()).strip('-')
    source = bench.work / 'src' / case['id'] / version
    database = bench.work / 'db' / case['id'] / version
    log = bench.work / 'logs' / f"{case['id']}-{version}-build.log"
    record_path = bench.work / 'db' / case['id'] / f'{version}.build.json'
    for path in (repo.parent, source.parent, database.parent, log.parent):
        path.mkdir(parents=True, exist_ok=True)
    if (source.exists() or database.exists()) and not overwrite:
        raise ValueError(f'{case["id"]} {version}: source or database already exists; use --overwrite')
    log.write_text('', encoding='utf-8')
    record = {'schema_version': 1, 'case_id': case['id'], 'version': version, 'commit': commit, 'status': 'failed',
              'script_sha256': sha256(script), 'codeql': tool_version([str(bench.codeql), 'version']),
              'cc': tool_version(['cc', '--version']), 'cmake': tool_version(['cmake', '--version']),
              'log': relative(log, bench.root)}
    start = time.monotonic()

    def finish(status, reason=None):
        record.update(status=status, reason=reason, elapsed_seconds=round(time.monotonic() - start, 1))
        record_path.write_text(json.dumps(record, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        return record

    def step(command, **kwargs):
        return run_logged(command, log, timeout=bench.timeout, **kwargs) == 0

    try:
        if not (repo / '.git').exists() and not step(['git', 'clone', '--no-checkout', '--filter=blob:none', case['repo_url'], repo]):
            return finish('failed', 'clone failed')
        if not step(['git', '-C', repo, 'cat-file', '-e', commit + '^{commit}']) and \
                not step(['git', '-C', repo, 'fetch', 'origin', commit]):
            return finish('failed', 'commit not found in repository')
        if source.exists():
            step(['git', '-C', repo, 'worktree', 'remove', '--force', source])
            shutil.rmtree(source, ignore_errors=True)
        step(['git', '-C', repo, 'worktree', 'prune'])
        if not step(['git', '-C', repo, 'worktree', 'add', '--detach', '--force', source, commit]):
            return finish('failed', 'checkout failed')
        head = subprocess.run(['git', '-C', str(source), 'rev-parse', 'HEAD'], capture_output=True, text=True, check=False).stdout.strip()
        if head != commit:
            return finish('failed', f'checked out {head}, expected {commit}')
        if case['build']['submodules'] and not step(['git', '-C', source, 'submodule', 'update', '--init', '--recursive']):
            return finish('failed', 'submodule update failed')
        env = {**os.environ, 'IOT_BENCH_VERSION': version, 'IOT_BENCH_CASE_DIR': str(bench.case_dir(case)),
               'IOT_BENCH_JOBS': str(bench.threads), 'IOT_BENCH_SYSROOT': str(bench.work / 'sysroot')}
        command = [bench.codeql, 'database', 'create', database, '--language=cpp', '--source-root', source,
                   '--overwrite', f'--threads={bench.threads}', f'--ram={bench.ram}', '--command', f'bash {script}']
        if not step(command, env=env):
            return finish('failed', 'build or database creation failed')
        missing = resolve_case(bench, case, [version])[version]
        record['labelled_functions_missing'] = missing
        if missing and version == 'before':
            return finish('function_missing', 'a labelled function was not compiled into the database')
        return finish('succeeded')
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        return finish('failed', str(exc))


def cmd_build(bench, args):
    bench.need_codeql()
    status = 0
    for case in bench.select(args.case, args.split):
        if case['build']['status'] != 'scripted':
            print(f"{case['id']}: 没有构建脚本（{case['build']['status']}），跳过")
            continue
        for version in ([args.version] if args.version else bench_v0.VERSIONS):
            record = build_version(bench, case, version, args.overwrite)
            print(f"{case['id']} {version}: {record['status']}" + (f"（{record['reason']}）" if record.get('reason') else '')
                  + f"，{record['elapsed_seconds']} 秒，日志 {record['log']}")
            if record['status'] != 'succeeded':
                status = 2
    return status


def cmd_run(bench, args):
    bench.need_codeql()
    if args.method != 'native':
        raise ValueError('only the native method is implemented; register other tools with import-run')
    out = bench.work / 'runs' / args.method
    (out / 'sarif').mkdir(parents=True, exist_ok=True)
    (out / 'logs').mkdir(parents=True, exist_ok=True)
    status = 0
    for case in bench.select(args.case, args.split):
        paths = bench_v0.artifact_paths(case, bench.root, bench.work)
        for version in bench_v0.VERSIONS:
            stem = f"{case['id']}-{version}"
            sarif, log = out / 'sarif' / f'{stem}.sarif', out / 'logs' / f'{stem}.log'
            database = paths[version]['database']
            record = {'case_id': case['id'], 'version': version, 'status': 'failed', 'sarif': None,
                      'origin': 'current_execution', 'suite': NATIVE_SUITE, 'ram_mb': bench.ram,
                      'threads': bench.threads, 'log': relative(log, bench.root)}
            start = time.monotonic()
            if not (database / 'codeql-database.yml').is_file():
                record.update(status='not_run', reason='database not found')
            else:
                log.write_text('', encoding='utf-8')
                try:
                    code = run_logged([bench.codeql, 'database', 'analyze', '--rerun', '--format=sarifv2.1.0',
                                       f'--threads={bench.threads}', f'--ram={bench.ram}', '--output', sarif,
                                       database, NATIVE_SUITE], log, timeout=bench.timeout)
                    record['exit_code'] = code
                    if code == 0:
                        counts = read_sarif(sarif)
                        record.update(status='succeeded', sarif=relative(sarif, bench.root),
                                      sarif_sha256=counts['sarif_sha256'])
                    else:
                        record['reason'] = 'CodeQL exited nonzero'
                except (OSError, ValueError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
                    record['reason'] = str(exc)
            record['elapsed_seconds'] = round(time.monotonic() - start, 1)
            bench_v0.record_run(bench.work, args.method, record)
            print(f"{stem}: {record['status']}" + (f"（{record['reason']}）" if record.get('reason') else '')
                  + f"，{record['elapsed_seconds']} 秒", flush=True)
            if record['status'] == 'failed':
                status = 2
    return status


def cmd_import_run(bench, args):
    case = bench.select([args.case])[0]
    sarif = within_workspace(bench.root, args.sarif)
    counts = read_sarif(sarif)
    path = bench_v0.record_run(bench.work, args.method, {
        'case_id': case['id'], 'version': args.version, 'status': 'succeeded', 'sarif': relative(sarif, bench.root),
        'origin': 'imported', 'sarif_sha256': counts['sarif_sha256'], 'note': args.note})
    print(f"已登记 {args.method} {case['id']} {args.version}: {counts['result_count']} 个告警／{counts['path_count']} 条路径 → {relative(path, bench.root)}")
    return 0


def cmd_score(bench, args):
    output = within_workspace(bench.root, args.output)
    methods = bench_v0.load_runs(bench.work, bench.root)
    if args.method:
        unknown = set(args.method) - set(methods)
        if unknown:
            raise ValueError('no runs recorded for: ' + ', '.join(sorted(unknown)))
        methods = {name: methods[name] for name in args.method}
    if not methods:
        raise ValueError('no run records found; run a method or import a SARIF first')
    cases = bench.select(None, args.split)
    rows = bench_v0.score(cases, methods, bench.root)
    summary = bench_v0.summarize(rows)
    output.mkdir(parents=True, exist_ok=False)
    report = {'schema_version': 1, 'case_files_sha256': {c['id']: sha256(bench.case_dir(c) / 'case.json') for c in cases},
              'summary': summary, 'rows': rows,
              'limitations': ['A path through a labelled function is a location proxy, not a confirmed vulnerability.',
                              'Runs that are missing, failed or unlabelled are excluded from denominators.',
                              'Imported SARIF was not produced by this tool and its origin is not verified.']}
    (output / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    (output / 'report.md').write_text(bench_v0.markdown(rows, summary), encoding='utf-8')
    print(output / 'report.md')
    return 2 if any(row[v]['status'] in ('failed', 'invalid_evidence') for row in rows for v in bench_v0.VERSIONS) else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=ROOT)
    parser.add_argument('--bench-dir', default='benchmarks/v0')
    parser.add_argument('--work-dir', default='.cache/v0')
    parser.add_argument('--codeql', default=str(ROOT.parent / 'codeql/codeql'))
    parser.add_argument('--threads', type=int, default=4)
    parser.add_argument('--ram', type=int, default=6144, help='CodeQL memory limit in MB')
    parser.add_argument('--timeout', type=int, default=3600, help='seconds per external command')
    sub = parser.add_subparsers(dest='command', required=True)

    def selection(p):
        p.add_argument('--case', action='append', default=[])
        p.add_argument('--split', choices=sorted(bench_v0.SPLITS))

    sub.add_parser('validate', help='check every case.json and the cross-case rules')
    sub.add_parser('list', help='print the case table')
    p = sub.add_parser('validate-candidates', help='check stage-1 candidate files')
    p.add_argument('files', nargs='+')
    p = sub.add_parser('promote', help='create case directories from accepted candidates')
    p.add_argument('ids', nargs='+')
    p = sub.add_parser('summarize-candidates', help='print a Markdown overview of candidate files')
    p.add_argument('files', nargs='+')
    p.add_argument('--split-file', help='split.json; adds the assigned split of each accepted candidate')
    selection(sub.add_parser('resolve-labels', help='derive label line regions from the databases'))
    p = sub.add_parser('build', help='check out, build and create databases for scripted cases')
    selection(p)
    p.add_argument('--version', choices=bench_v0.VERSIONS)
    p.add_argument('--overwrite', action='store_true')
    p = sub.add_parser('run', help='run a built-in method on the databases')
    selection(p)
    p.add_argument('--method', default='native', choices=['native'])
    p = sub.add_parser('import-run', help='register a SARIF produced by another tool')
    p.add_argument('--method', required=True)
    p.add_argument('--case', required=True)
    p.add_argument('--version', required=True, choices=bench_v0.VERSIONS)
    p.add_argument('--sarif', required=True)
    p.add_argument('--note', default='')
    p = sub.add_parser('score', help='score all recorded runs against the labels')
    p.add_argument('--output', required=True)
    p.add_argument('--method', action='append', default=[])
    p.add_argument('--split', choices=sorted(bench_v0.SPLITS))
    args = parser.parse_args(argv)
    try:
        if args.command == 'validate-candidates':
            return cmd_validate_candidates(args)
        if args.command == 'summarize-candidates':
            return cmd_summarize_candidates(args)
        if args.command == 'promote':
            return cmd_promote(args)
        bench = Bench(args)
        return {'validate': cmd_validate, 'list': cmd_list, 'resolve-labels': cmd_resolve_labels, 'build': cmd_build,
                'run': cmd_run, 'import-run': cmd_import_run, 'score': cmd_score}[args.command](bench, args)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f'iot_bench 失败: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
