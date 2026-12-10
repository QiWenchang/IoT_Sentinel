#!/usr/bin/env python3
"""Fingerprint existing entry-flow outputs after checking the fixture database archive.

This does not run queries or prove how the outputs were produced.
"""
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / '.cache/entry-flow-record-v2.json'
FILES = (
    'examples/iot-fixtures/entry_flow/api.c',
    'examples/iot-fixtures/entry_flow/api.h',
    'src/queries_cpp/fetch_buffer_direction_evidence_v2.ql',
    'src/queries_cpp/fetch_recv_callback_input_evidence.ql',
    'src/queries_cpp/fetch_recv_callback_relay_evidence.ql',
    '.cache/entry-flow-direction-v2.csv',
    '.cache/entry-flow-recv-v2.csv',
    '.cache/entry-flow-relay-v2.csv',
)


def main():
    if OUTPUT.exists():
        raise ValueError(f'{OUTPUT} already exists; preserve it and record a new run separately')
    with ZipFile(ROOT / '.cache/codeql/iot-entry-flow-v2/src.zip') as archive:
        for name in ('api.c', 'api.h'):
            hits = [p for p in archive.namelist() if p == name or p.endswith('/' + name)]
            if len(hits) != 1 or archive.read(hits[0]) != (ROOT / 'examples/iot-fixtures/entry_flow' / name).read_bytes():
                raise ValueError(f'database archive does not match the fixture: {name}')
    hashes = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in FILES}
    OUTPUT.write_text(json.dumps({'sha256': hashes}, indent=2) + '\n')
    print(f'Wrote {OUTPUT}; fingerprints alone do not prove execution provenance.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        print(f'Could not record evidence: {exc}', file=sys.stderr)
        sys.exit(1)
