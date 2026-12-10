"""Recorded CodeQL evidence results, including known precision limitations."""
import csv
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / '.cache/entry-flow-record-v2.json'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_record():
    if not RECORD.is_file():
        raise unittest.SkipTest('Recorded evidence is missing; see benchmarks/ENTRY_FLOW_DEVELOPMENT.md')
    return json.loads(RECORD.read_text())


def load_rows(path):
    with (ROOT / path).open(newline='', encoding='utf-8') as stream:
        return list(csv.DictReader(stream))


class EntryFlowEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = load_record()

    def test_fingerprints_and_database_source(self):
        for name, expected in self.record['sha256'].items():
            with self.subTest(name=name):
                self.assertEqual(expected, digest(ROOT / name))
        with ZipFile(ROOT / '.cache/codeql/iot-entry-flow-v2/src.zip') as archive:
            for name in ('api.c', 'api.h'):
                matches = [p for p in archive.namelist() if p == name or p.endswith('/' + name)]
                self.assertEqual(len(matches), 1)
                self.assertEqual(archive.read(matches[0]),
                                 (ROOT / 'examples/iot-fixtures/entry_flow' / name).read_bytes())

    def test_local_alias_and_compound_assignment_observations(self):
        data = load_rows('.cache/entry-flow-direction-v2.csv')
        kinds = lambda function: {r['observation'] for r in data if r['function_name'] == function}
        self.assertIn('possible_alias_write', kinds('alias_write'))
        self.assertNotIn('possible_alias_write', kinds('alias_overwritten'))
        self.assertIn('direct_write', kinds('compound_update'))
        self.assertIn('possible_value_read', kinds('compound_update'))

    def test_unrestricted_join_exposes_object_and_context_gaps(self):
        data = load_rows('.cache/entry-flow-recv-v2.csv')
        callbacks = {r['callback'] for r in data}
        self.assertIn('connected_callback', callbacks)
        self.assertNotIn('constant_callback', callbacks)
        # These are documented false associations, not detections to retain in a future model.
        self.assertIn('original_callback', callbacks)
        self.assertIn('shared_constant_callback', callbacks)
        self.assertNotIn('replacement_callback', callbacks)
        self.assertNotIn('alias_callback', callbacks)

    def test_relay_constraint_and_remaining_gaps(self):
        data = load_rows('.cache/entry-flow-relay-v2.csv')
        callbacks = {r['callback'] for r in data}
        self.assertIn('connected_callback', callbacks)
        self.assertIn('shared_input_callback', callbacks)
        self.assertNotIn('constant_callback', callbacks)
        self.assertNotIn('shared_constant_callback', callbacks)
        self.assertIn('original_callback', callbacks)
        self.assertNotIn('replacement_callback', callbacks)
        self.assertNotIn('alias_callback', callbacks)


if __name__ == '__main__':
    unittest.main()
