#!/usr/bin/env python3
"""Select the recorded multipart path without modifying the full SARIF outputs."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1] / '.cache/civetweb-analysis'


def main():
    for version in ('1.14', '1.15'):
        source = BASE / f'{version}-modeled-final.sarif'
        raw = source.read_bytes()
        document = json.loads(raw)
        run = document['runs'][0]
        result = deepcopy(run['results'][2])
        flow = deepcopy(result['codeFlows'][0])
        flow['threadFlows'] = [flow['threadFlows'][0]]
        result['codeFlows'] = [flow]
        run['results'] = [result]
        document['runs'] = [run]
        document.setdefault('properties', {})['iot_selection'] = {
            'source_sha256': sha256(raw).hexdigest(), 'run': 0, 'result': 2, 'flow': 0, 'thread': 0}
        with (BASE / f'{version}-multipart-one-path.sarif').open('x', encoding='utf-8') as output:
            json.dump(document, output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    main()
