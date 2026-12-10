#!/usr/bin/env python3
"""Select the shortest recorded path to the known copy site for optional review."""
import argparse
import json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.input.resolve() == args.output.resolve() or args.output.exists():
        parser.error('output must be a new file, distinct from the source SARIF')
    doc = json.loads(args.input.read_text(encoding='utf-8'))
    if len(doc['runs']) != 1:
        raise ValueError('expected one analysis run')
    run = doc['runs'][0]
    matches = []
    for result in run['results']:
        physical = result['locations'][0]['physicalLocation']
        if physical['artifactLocation']['uri'] == 'src/dnssec.c' and physical['region']['startLine'] == 261:
            matches.append(result)
    if len(matches) != 1:
        raise ValueError('expected exactly one candidate at src/dnssec.c:261')
    result = matches[0]
    flows = [flow for code_flow in result['codeFlows'] for flow in code_flow['threadFlows']]
    if not flows:
        raise ValueError('candidate has no paths')
    result['codeFlows'] = [{'threadFlows': [min(flows, key=lambda flow: len(flow['locations']))]}]
    run['results'] = [result]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('x', encoding='utf-8') as stream:
        json.dump(doc, stream, ensure_ascii=False, indent=2)
        stream.write('\n')


if __name__ == '__main__':
    main()
