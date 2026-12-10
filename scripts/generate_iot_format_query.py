#!/usr/bin/env python3
"""Generate a query with explicitly assumed, observed literal-format summaries."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import candidates_from_csv
from iot.format_models import prepare_models
from iot.query_generator import generate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--specifications', type=Path, required=True)
    parser.add_argument('--calls', type=Path, required=True)
    parser.add_argument('--format-calls', type=Path, required=True)
    parser.add_argument('--model', type=Path, required=True)
    parser.add_argument('--cwe', choices=['CWE-22', 'CWE-78', 'CWE-122'], required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.output.exists():
            raise ValueError('output must be a new directory')
        candidates = candidates_from_csv(args.calls)
        specifications = json.loads(args.specifications.read_text())
        document = json.loads(args.model.read_text())
        prepared = prepare_models(document, args.format_calls, candidates)
        query = generate(specifications, candidates, args.cwe, args.output, format_models=prepared)
        print(f'Generated manual-assumption query at {query}')
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'Format query generation failed: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
