#!/usr/bin/env python3
"""Extract and report guard evidence for existing SARIF paths without suppressing findings."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))
from build_iot_codeql_db import find_codeql
from iot.context_validator import collect_paths, verify_database_snapshot
from iot.guard_evidence import (attach_guard_evidence, read_guard_index, read_argument_index,
                                join_guard_arguments, render_guard_report, read_write_index, attach_write_evidence)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sarif', type=Path, required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='new output directory')
    parser.add_argument('--codeql-path')
    parser.add_argument('--check-writes', action='store_true', help='look for direct writes and potentially mutating pointer calls between the check and use')
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--max-paths', type=int, default=50)
    args = parser.parse_args()
    try:
        if not 1 <= args.max_paths <= 50 or args.timeout < 1:
            raise ValueError('invalid path limit or timeout')
        source_root = args.source_root.resolve(strict=True)
        database = args.database.resolve(strict=True)
        sarif = args.sarif.resolve(strict=True)
        output = args.output.resolve()
        if output.exists():
            raise ValueError('output must be a new directory')
        if output == source_root or output == database or output in source_root.parents or output in database.parents:
            raise ValueError('output must not replace source or database directories')
        digest, entries = collect_paths(sarif, source_root, max_paths=args.max_paths, include_columns=True)
        snapshot = verify_database_snapshot(entries, source_root, database)
        codeql = Path(find_codeql(args.codeql_path))
        packs = codeql.parent / 'qlpacks'
        queries = {'guards': ROOT / 'src/queries_cpp/fetch_guarded_calls.ql',
                   'arguments': ROOT / 'src/queries_cpp/fetch_argument_locations.ql'}
        if args.check_writes:
            queries['writes'] = ROOT / 'src/queries_cpp/fetch_guard_writes.ql'
            queries['writes_branch'] = ROOT / 'src/queries_cpp/fetch_guard_writes_branch.ql'
        hashes = {name: hashlib.sha256(query.read_bytes()).hexdigest() for name, query in queries.items()}
        output.mkdir(parents=True, exist_ok=False)
        for name, query in queries.items():
            bqrs, index = output / f'{name}.bqrs', output / f'{name}.csv'
            subprocess.run([str(codeql), 'query', 'run', '--additional-packs', str(packs), '--threads=2', '--ram=2048',
                            '--database', str(database), '--output', str(bqrs), str(query)], check=True, timeout=args.timeout)
            subprocess.run([str(codeql), 'bqrs', 'decode', '--format=csv', '--output', str(index), str(bqrs)],
                           check=True, timeout=args.timeout)
            if hashlib.sha256(query.read_bytes()).hexdigest() != hashes[name]:
                raise ValueError('evidence query changed during extraction')
        if hashlib.sha256(sarif.read_bytes()).hexdigest() != digest:
            raise ValueError('SARIF changed during evidence extraction')
        guards = read_guard_index(output / 'guards.csv')
        arguments = read_argument_index(output / 'arguments.csv')
        rows, joining = join_guard_arguments(guards, arguments)
        auxiliary = attach_guard_evidence(entries, rows, source_root)
        writes = read_write_index(output / 'writes.csv') if args.check_writes else []
        branch_writes = read_write_index(output / 'writes_branch.csv') if args.check_writes else []
        if args.check_writes:
            auxiliary.extend(attach_write_evidence(entries, writes, source_root))
            auxiliary.extend(attach_write_evidence(entries, branch_writes, source_root, analysis_key='same_branch_analysis'))
        second_snapshot = verify_database_snapshot(auxiliary, source_root, database)
        if second_snapshot != snapshot:
            raise ValueError('database source archive changed during evidence extraction')
        for item in auxiliary:
            if not item['context_error']:
                item['status'] = 'snapshot_verified'
        document = {'schema_version': 1, 'sarif_sha256': digest,
                    'database_source_archive_sha256': snapshot,
                    'query_sha256': hashes,
                    'index_sha256': {name: hashlib.sha256((output / f'{name}.csv').read_bytes()).hexdigest() for name in queries},
                    'index_rows': {'guards': len(guards), 'arguments': len(arguments),
                                   **({'writes': len(writes), 'writes_branch': len(branch_writes)} if args.check_writes else {})},
                    'write_check_enabled': args.check_writes,
                    'argument_join': joining, 'entries': entries,
                    'note': 'Guard evidence is advisory and cannot establish sanitizer effectiveness or suppress findings.'}
        (output / 'report.json').write_text(json.dumps(document, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        (output / 'report.md').write_text(render_guard_report(document), encoding='utf-8')
        print(f"Reported {sum(len(e['guard_evidence']) for e in entries)} guard record(s) for {len(entries)} paths; raw SARIF unchanged.")
    except (OSError, ValueError, KeyError, json.JSONDecodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f'Guard report failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
