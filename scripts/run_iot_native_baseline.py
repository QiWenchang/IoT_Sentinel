#!/usr/bin/env python3
"""Run a pinned subset of built-in C/C++ CodeQL queries without vulnerability labels."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot.benchmark import within_workspace, read_sarif
from iot.evaluation import digest, load_catalog

# Tagged queries in the pinned cpp-queries 1.5.1 pack, including the experimental
# wordexp query. Queries for CWE-122 are location-only, not path-problem queries.
QUERIES = {'CWE-22': ['Security/CWE/CWE-022/TaintedPath.ql'],
           'CWE-78': ['Security/CWE/CWE-078/ExecTainted.ql', 'experimental/Security/CWE/CWE-078/WordexpTainted.ql'],
           'CWE-122': ['Critical/SizeCheck.ql', 'Critical/SizeCheck2.ql',
                       'Security/CWE/CWE-131/NoSpaceForZeroTerminator.ql',
                       'Security/CWE/CWE-119/OverflowBuffer.ql']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--catalog', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--codeql', type=Path, default=ROOT.parent / 'codeql/codeql')
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--jobs', type=int, default=2)
    args = parser.parse_args()
    try:
        root = ROOT.resolve()
        if not 1 <= args.jobs <= 2 or not 1 <= args.timeout <= 3600:
            raise ValueError('jobs or timeout out of bounds')
        catalog_path = within_workspace(root, args.catalog)
        output = within_workspace(root, args.output)
        codeql = args.codeql.resolve(strict=True)
        cases = load_catalog(catalog_path, root)
        unknown = set(args.case) - {c['id'] for c in cases}
        if unknown:
            raise ValueError('unknown case IDs: ' + ', '.join(sorted(unknown)))
        selected = [c for c in cases if not args.case or c['id'] in args.case]
        # Check query pack path explicitly rather than falling back to another version.
        pack = codeql.parent / 'qlpacks/codeql/cpp-queries/1.5.1'
        needed = {c['cwe'] for c in selected} & set(QUERIES)
        if any(not (pack / query).is_file() for cwe in needed for query in QUERIES[cwe]):
            raise ValueError('expected codeql/cpp-queries 1.5.1 query is unavailable')
        for c in selected:
            for version in c['versions'].values():
                for field in ('source_root', 'database'):
                    protected = within_workspace(root, version[field])
                    if output == protected or output.is_relative_to(protected):
                        raise ValueError('output cannot be inside a source tree or database')
        output.mkdir(parents=True, exist_ok=False)
        (output / 'sarif').mkdir()
        (output / 'logs').mkdir()
        # Ensure repeated cases using the same resolved database never run concurrently.
        groups = {}
        for case in selected:
            for version, spec in case['versions'].items():
                db = within_workspace(root, spec['database'])
                groups.setdefault(str(db), []).append((case, version, spec))
        def execute_group(items):
            return [execute_one(*item) for item in items]
        def execute_one(case, version, spec):
            stem = case['id'] + '-' + version
            record = {'case_id': case['id'], 'version': version, 'status': 'not_run', 'sarif': None, 'origin': 'current_execution'}
            detail = {'case_id': case['id'], 'version': version, 'database': spec['database'], 'source_root': spec['source_root'], 'commit_declared': spec['commit']}
            if case['cwe'] not in QUERIES:
                detail['reason'] = 'no pinned native baseline selected for this CWE'
                return record, detail
            db = within_workspace(root, spec['database'])
            queries = [pack / name for name in QUERIES[case['cwe']]]
            detail['queries'] = [{'path': str(query), 'sha256': digest(query)} for query in queries]
            archive = db / 'src.zip'
            if not (db / 'codeql-database.yml').is_file() or not archive.is_file():
                record['status'] = 'failed'
                detail['reason'] = 'missing database or source archive'
                return record, detail
            detail['database_source_archive_sha256'] = digest(archive)
            sarif = output / 'sarif' / (stem + '.sarif')
            log = output / 'logs' / (stem + '.log')
            cmd = [str(codeql), 'database', 'analyze', '--rerun', '--format=sarifv2.1.0', '--threads=2', '--ram=2048', '--output', str(sarif), str(db), *map(str, queries)]
            detail['command'] = cmd
            print('开始', stem, flush=True)
            start = time.monotonic()
            try:
                with log.open('w', encoding='utf-8') as f:
                    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, timeout=args.timeout, check=False)
                detail['exit_code'] = proc.returncode
                if proc.returncode:
                    record['status'] = 'failed'
                    detail['reason'] = 'CodeQL exited nonzero'
                else:
                    read_sarif(sarif)
                    record.update(status='succeeded', sarif=sarif.relative_to(root).as_posix())
                    detail['sarif_sha256'] = digest(sarif)
            except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, subprocess.TimeoutExpired) as exc:
                record['status'] = 'failed'
                detail['reason'] = str(exc)
            detail['elapsed_seconds'] = round(time.monotonic() - start, 3)
            detail['log'] = log.relative_to(root).as_posix()
            print('完成', stem, record['status'], flush=True)
            return record, detail
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            all_rows = [item for group in pool.map(execute_group, groups.values()) for item in group]
        records, details = zip(*all_rows)
        (output / 'runs.json').write_text(json.dumps({'schema_version': 1, 'methods': {'native_codeql': records}}, indent=2) + '\n')
        meta = {'schema_version': 1, 'catalog_sha256': digest(catalog_path), 'query_pack': 'codeql/cpp-queries 1.5.1', 'codeql_path': str(codeql), 'details': details,
                'limitations': ['Queries tagged with the selected CWE in the pinned cpp-queries 1.5.1 pack; other versions and models may differ.', 'CWE-122 queries return location-only problems and are not equivalent to path queries.', 'Database source-archive hash does not prove complete build or checkout consistency.', 'A run record alone is not tamper-proof; inspect logs and hashes.']}
        (output / 'run-details.json').write_text(json.dumps(meta, indent=2) + '\n')
        return 2 if any(r['status'] == 'failed' for r in records) else 0
    except (ValueError, OSError, TypeError, KeyError) as exc:
        print('Native baseline failed:', exc, file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
