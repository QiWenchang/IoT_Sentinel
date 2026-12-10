#!/usr/bin/env python3
"""Check a CodeQL direct-call CSV for a required source before evidence queries."""
import argparse
import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from iot.entry_preflight import check_source_calls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--calls', required=True, type=Path, help='CSV from fetch_call_sites.ql')
    parser.add_argument('--source', default='recv', help='exact direct target name (default: recv)')
    parser.add_argument('--argument-index', type=int, default=1, help='required zero-based source argument index (default: 1)')
    args = parser.parse_args()
    try:
        report = check_source_calls(args.calls, args.source, args.argument_index)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report['status'] == 'observed' else 2
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        print(f'Source preflight failed: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
