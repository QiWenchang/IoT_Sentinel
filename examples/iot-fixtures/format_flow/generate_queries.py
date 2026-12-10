#!/usr/bin/env python3
"""Create unique baseline and assumed-formatter queries for the fixture."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import candidates_from_csv
from iot.format_models import prepare_models
from iot.query_generator import generate

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--calls', type=Path, required=True)
parser.add_argument('--format-calls', type=Path, required=True)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False)
candidates = candidates_from_csv(args.calls)
specs = json.loads((Path(__file__).parent / 'specifications.json').read_text())
assumption = json.loads((Path(__file__).parent / 'assumption.json').read_text())
model = prepare_models(assumption, args.format_calls, candidates)
suite = args.output / 'suite'
suite.mkdir()
(suite / 'qlpack.yml').write_text('name: iot-iris/format-fixture\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: "5.6.1"\n')
for label, selected in [('baseline', None), ('modeled', model)]:
    query = generate(specs, candidates, 'CWE-22', args.output / label, format_models=selected)
    content = query.read_text().replace('@id iot/cpp-seed-path-traversal',
                                        '@id iot/cpp-format-fixture-' + label)
    (suite / (label + '.ql')).write_text(content)
