#!/usr/bin/env python3
"""Add conservative effective verdicts to an existing advisory review report."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import VERDICTS, apply_review_policy


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args()
    try:
        if args.input.resolve() == args.output.resolve():
            raise ValueError('output must not overwrite the source report')
        if args.output.exists() and not args.overwrite:
            raise ValueError('output exists; use --overwrite to replace it')
        raw = args.input.read_bytes()
        document = json.loads(raw)
        reviews = document.get('reviews')
        if not isinstance(reviews, list):
            raise ValueError('invalid review report')
        for item in reviews:
            if not isinstance(item, dict) or not isinstance(item.get('review'), dict) or item['review'].get('verdict') not in VERDICTS:
                raise ValueError('invalid review verdict')
            item['policy_result'] = apply_review_policy(item['review'])
        document['source_review_sha256'] = hashlib.sha256(raw).hexdigest()
        document['policy'] = 'advisory only; effective verdict uncertain pending independent review; no automatic suppression'
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(document, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        print(f'Wrote {len(reviews)} policy records to {args.output}')
    except (ValueError, TypeError, OSError) as exc:
        print(f'Applying review policy failed: {exc}', file=sys.stderr)
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
