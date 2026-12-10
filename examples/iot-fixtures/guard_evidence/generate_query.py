#!/usr/bin/env python3
"""Generate a fixture query that reports each use of the designated path."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from iot.query_generator import generate

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
if args.output.exists():
    parser.error('output must be a new directory')
common = {'cwe_ids': ['CWE-22'], 'origin': 'manual', 'confidence': 1.0}
specs = [
    {**common, 'id': 'fixture.source', 'function': 'fixture_input', 'role': 'source',
     'access': {'kind': 'return', 'direction': 'output', 'indirection': 1},
     'evidence': ['Input is designated by the fixture.'], 'trust_boundary': 'fixture'},
    {**common, 'id': 'fixture.use', 'function': 'consume', 'role': 'sink',
     'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1},
     'evidence': ['Fixture consume passes the path to fopen.'], 'trust_boundary': 'not_applicable'},
]
generate(specs, {'fixture_input': {0}, 'consume': {0}}, 'CWE-22', args.output)
