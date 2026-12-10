#!/usr/bin/env python3
"""Create manually designated pointer-depth fixture queries in a new directory."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from iot.query_generator import generate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path, help='new query output directory')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    suite = args.output / 'suite'
    suite.mkdir()
    (suite / 'qlpack.yml').write_text('name: iot-iris/pointer-depth-fixture\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: "5.6.1"\n')
    candidates = {'iot_set_cursor': {0, 1}, 'iot_set_byte': {0}, 'memcpy': {0, 1, 2}}
    manifest = []
    for name, function, depth in [('cursor-depth1', 'iot_set_cursor', 1),
                                  ('cursor-depth2', 'iot_set_cursor', 2),
                                  ('byte-depth1', 'iot_set_byte', 1),
                                  ('byte-depth2', 'iot_set_byte', 2)]:
        common = {'cwe_ids': ['CWE-122'], 'origin': 'manual', 'confidence': 1.0}
        source = {**common, 'id': 'fixture.source', 'function': function, 'role': 'source',
                  'access': {'kind': 'argument', 'index': 0, 'direction': 'output', 'indirection': depth},
                  'evidence': ['Deliberate fixture designation; not evidence of network input.'],
                  'trust_boundary': 'fixture'}
        sink = {**common, 'id': 'libc.copy-size', 'function': 'memcpy', 'role': 'sink',
                'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0},
                'evidence': ['memcpy reads a length at argument 2.'], 'trust_boundary': 'not_applicable'}
        query = generate([source, sink], candidates, 'CWE-122', args.output / name)
        # Give each otherwise-identical generated pack a distinct query path and
        # result id, so all four can run together without CodeQL cache aliasing.
        content = query.read_text().replace('@id iot/cpp-candidate-copy-length',
                                            f'@id iot/cpp-candidate-copy-length-{name}')
        suite_query = suite / f'{name}.ql'
        suite_query.write_text(content)
        manifest.append({'name': name, 'query': str(query), 'suite_query': str(suite_query),
                         'source': source, 'sink': sink})
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')


if __name__ == '__main__':
    main()
