#!/usr/bin/env python3
"""Generate a controlled scalar-source/path-sink query in a new directory."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from iot.query_generator import generate

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False)
common = {'cwe_ids': ['CWE-22'], 'origin': 'manual', 'confidence': 1.0}
specs = [
    {**common, 'id': 'fixture.byte', 'function': 'iot_read_byte', 'role': 'source',
     'access': {'kind': 'return', 'direction': 'output', 'indirection': 0},
     'evidence': ['The fixture designates this returned byte as input.'], 'trust_boundary': 'fixture'},
    {**common, 'id': 'fixture.path', 'function': 'fopen', 'role': 'sink',
     'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1},
     'evidence': ['fopen reads a path argument.'], 'trust_boundary': 'not_applicable'},
]
(args.output / 'specifications.json').write_text(json.dumps(specs, indent=2) + '\n')
generate(specs, {'iot_read_byte': {0}, 'fopen': {0, 1}}, 'CWE-22', args.output / 'generated')
