"""Check whether an extracted direct-call inventory contains a required source.

The inventory is an input artifact, not proof of which database produced it.
"""
import csv
import hashlib
import io
from pathlib import Path


def check_source_calls(path: Path, source: str = 'recv', required_argument_index: int = 1) -> dict:
    if not source or not source.isidentifier() or not source.isascii():
        raise ValueError('source must be an ASCII function identifier')
    if isinstance(required_argument_index, bool) or not isinstance(required_argument_index, int) or required_argument_index < 0:
        raise ValueError('required argument index must be a nonnegative integer')
    raw = path.read_bytes()
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    required = {'callee', 'file', 'line', 'argument_index'}
    if reader.fieldnames is None or not required.issubset(reader.fieldnames) or len(reader.fieldnames) != len(set(reader.fieldnames)):
        raise ValueError('direct-call inventory is missing required or has duplicate columns')
    sites = set()
    matching_argument_sites = set()
    rows = 0
    for row in reader:
        if None in row or any(row.get(k) is None for k in required):
            raise ValueError('malformed inventory row')
        try:
            line = int(row['line'])
            argument_index = int(row['argument_index'])
        except ValueError as exc:
            raise ValueError('invalid line or argument index in inventory') from exc
        if line < 1 or argument_index < 0 or not row['file'] or not row['callee']:
            raise ValueError('invalid direct-call location in inventory')
        rows += 1
        if row['callee'] == source:
            sites.add((row['file'], line))
            if argument_index == required_argument_index:
                matching_argument_sites.add((row['file'], line))
    return {
        'schema_version': 1,
        'source_name': source,
        'status': 'observed' if matching_argument_sites else 'not_observed',
        'distinct_direct_call_locations': len(sites),
        'required_argument_index': required_argument_index,
        'locations_with_required_argument': len(matching_argument_sites),
        'inventory_argument_rows': rows,
        'inventory_sha256': hashlib.sha256(raw).hexdigest(),
        'note': ('The supplied CSV is not authenticated to a database; name matching does not prove the '
                 'target is global. No observed matching direct call and argument does not exclude macros, '
                 'wrappers, indirect calls, uncompiled code or other source APIs.'),
    }
