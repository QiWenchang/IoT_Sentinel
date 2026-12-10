#!/usr/bin/env python3
"""Score saved SARIF paths against separate location labels; never runs a model."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))
from iot.evaluation import digest, evaluate, load_catalog, load_labels, markdown
from iot.benchmark import within_workspace


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--catalog', required=True)
    p.add_argument('--labels', required=True)
    p.add_argument('--runs', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--workspace', type=Path, default=ROOT)
    args = p.parse_args()
    try:
        root = args.workspace.resolve(strict=True)
        catalog, labels, runs, output = [within_workspace(root, x) for x in (args.catalog, args.labels, args.runs, args.output)]
        cases = load_catalog(catalog, root)
        truth = load_labels(labels, cases)
        doc = json.loads(runs.read_text(encoding='utf-8'))
        if not isinstance(doc, dict) or set(doc) != {'schema_version', 'methods'} or doc['schema_version'] != 1 or type(doc['schema_version']) is not int:
            raise ValueError('invalid run manifest')
        rows = evaluate(cases, truth, doc['methods'], root)
        output.mkdir(parents=True, exist_ok=False)
        report = {'schema_version': 1, 'inputs_sha256': {'catalog': digest(catalog), 'labels': digest(labels), 'runs': digest(runs)}, 'rows': rows,
                  'limitations': ['Location matching is a coarse proxy, not confirmation of vulnerability.', 'Historical SARIF origin is unverified.', 'Holdout isolation is based on declared family and CVE, and does not prove absence of model training contamination.', 'After-version results are not scored as safe or unsafe.', 'Non-matching paths are not automatically false positives.']}
        (output / 'report.json').write_text(json.dumps(report, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
        (output / 'report.md').write_text(markdown(rows), encoding='utf-8')
        print(output / 'report.md')
        return 2 if any(row['status'] in ('failed', 'invalid_evidence') for row in rows) else 0
    except (ValueError, OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f'Evaluation failed: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
