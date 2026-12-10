#!/usr/bin/env python3
"""Compare existing SARIF or rerun trusted CodeQL queries from a case manifest.

Examples (output directory must not exist):
  python3 scripts/run_iot_benchmark.py --manifest benchmarks/benchmark-manifest.example.json --output .cache/benchmark-report-1
  python3 scripts/run_iot_benchmark.py --manifest benchmarks/benchmark-manifest.example.json --output .cache/benchmark-report-2 --execute

This does not build projects or call a model. A matching count is not a CVE verdict.
Only run --execute with trusted source, CodeQL database and query files.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'src'))
from iot.benchmark import read_manifest, run_cases, markdown_report, within_workspace


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--manifest', required=True, help='workspace-relative JSON case manifest')
    parser.add_argument('--output', required=True, help='new workspace-relative report directory')
    parser.add_argument('--workspace', type=Path, default=ROOT, help='workspace root for relative paths')
    parser.add_argument('--execute', action='store_true', help='run trusted queries against existing databases')
    parser.add_argument('--codeql', type=Path, help='CodeQL executable; defaults to CODEQL_PATH or local bundle')
    parser.add_argument('--case', action='append', default=[], help='restrict to this case ID (repeatable)')
    parser.add_argument('--timeout', type=int, default=600, help='per-query timeout, 1–3600 seconds')
    parser.add_argument('--threads', type=int, default=2)
    parser.add_argument('--ram', type=int, default=2048, help='CodeQL memory limit in MB')
    parser.add_argument('--jobs', type=int, default=1, help='parallel databases, 1–4; cases sharing a database run sequentially')
    args = parser.parse_args()
    try:
        root = args.workspace.resolve(strict=True)
        if not root.is_dir():
            raise ValueError('workspace must be a directory')
        if (not 1 <= args.timeout <= 3600 or not 1 <= args.threads <= 8 or not 256 <= args.ram <= 8192
                or not 1 <= args.jobs <= 4 or args.jobs * args.ram > 8192 or args.jobs * args.threads > 8):
            raise ValueError('timeout, threads, jobs or aggregate RAM outside supported bounds')
        manifest_path = within_workspace(root, args.manifest)
        output = within_workspace(root, args.output)
        if '.git' in output.relative_to(root).parts:
            raise ValueError('output cannot be placed inside .git')
        manifest_sha, cases = read_manifest(manifest_path, root)
        if args.case:
            requested = set(args.case)
            unknown = requested - {item['id'] for item in cases}
            if unknown:
                raise ValueError('unknown case IDs: ' + ', '.join(sorted(unknown)))
            cases = [item for item in cases if item['id'] in requested]
        codeql = None
        if args.execute:
            from scripts.build_iot_codeql_db import find_codeql
            codeql = Path(find_codeql(str(args.codeql) if args.codeql else None))
        report = run_cases(root, cases, output, execute=args.execute, codeql=codeql,
                           timeout=args.timeout, threads=args.threads, ram=args.ram, jobs=args.jobs)
        report['manifest'] = {'path': args.manifest, 'sha256': manifest_sha}
        (output / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        (output / 'report.md').write_text(markdown_report(report), encoding='utf-8')
        counts = report['summary']
        print('Cases: ' + ', '.join(f'{name}={value}' for name, value in counts.items()))
        print(f'Report: {output / "report.md"}')
        return 2 if any(counts[name] for name in ('failed', 'missing', 'error')) else 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'Benchmark failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
