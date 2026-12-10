#!/usr/bin/env python3
"""Record existing callback-input fixture artifacts; does not run or attest queries."""
import hashlib
import json
from pathlib import Path
import sys
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / '.cache/callback-input-mutation-v1-record.json'
SOURCE = ROOT / 'examples/iot-fixtures/callback_input_mutation'
DATABASE = ROOT / '.cache/codeql/iot-callback-input-mutation-v1/src.zip'
FILES = (
    'src/queries_cpp/fetch_recv_callback_mutation_evidence.ql',
    'src/queries_cpp/fetch_recv_callback_mutation_unpaired_evidence.ql',
    'src/queries_cpp/fetch_recv_indirect_argument_flow.ql',
    'examples/iot-fixtures/callback_input_mutation/api.c',
    'examples/iot-fixtures/callback_input_mutation/api.h',
    '.cache/callback-input-mutation-v1.bqrs',
    '.cache/callback-input-mutation-v1.csv',
    '.cache/callback-input-mutation-unpaired-v1.bqrs',
    '.cache/callback-input-mutation-unpaired-v1.csv',
    '.cache/callback-input-indirect-flow-v1.bqrs',
    '.cache/callback-input-indirect-flow-v1.csv',
    '.cache/codeql/iot-callback-input-mutation-v1/src.zip',
)


def main():
    with ZipFile(DATABASE) as archive:
        for name in ('api.c', 'api.h'):
            matches = [p for p in archive.namelist() if p == name or p.endswith('/' + name)]
            if len(matches) != 1 or archive.read(matches[0]) != (SOURCE / name).read_bytes():
                raise ValueError(f'fixture archive does not match source: {name}')
    hashes = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in FILES}
    with OUTPUT.open('x', encoding='utf-8') as stream:
        json.dump({'sha256': hashes, 'note': 'Post-run fingerprints; not execution provenance.'}, stream, indent=2)
    print(f'Wrote {OUTPUT}; hashes do not prove query execution provenance.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, BadZipFile) as exc:
        print(f'Could not record callback input evidence: {exc}', file=sys.stderr)
        sys.exit(1)
