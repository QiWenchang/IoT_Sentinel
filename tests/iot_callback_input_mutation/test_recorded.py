"""Validate recorded callback mutation and alias evidence on the compiled fixture."""
import csv
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / '.cache/callback-input-mutation-v1-record.json'


class CallbackInputMutationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not RECORD.is_file():
            raise unittest.SkipTest('Recorded CodeQL results are missing; see CALLBACK_INPUT_MUTATION.md')
        cls.record = json.loads(RECORD.read_text())
        with (ROOT / '.cache/callback-input-mutation-v1.csv').open(newline='', encoding='utf-8') as stream:
            cls.rows = list(csv.DictReader(stream))

    def associations(self, case):
        return {(row['callback'], row['assignment_evidence']) for row in self.rows
                if row['registration_enclosing_function'] == case}

    def test_hashes_and_fixture_archive(self):
        for filename, expected in self.record['sha256'].items():
            with self.subTest(filename=filename):
                actual = hashlib.sha256((ROOT / filename).read_bytes()).hexdigest()
                self.assertEqual(actual, expected)
        with ZipFile(ROOT / '.cache/codeql/iot-callback-input-mutation-v1/src.zip') as archive:
            for name in ('api.c', 'api.h'):
                entries = [p for p in archive.namelist() if p == name or p.endswith('/' + name)]
                self.assertEqual(len(entries), 1)
                self.assertEqual(archive.read(entries[0]),
                                 (ROOT / 'examples/iot-fixtures/callback_input_mutation' / name).read_bytes())

    def test_reassignment_and_conditional_candidates(self):
        self.assertIn(('original_callback', 'initializer'), self.associations('overwritten_case'))
        self.assertIn(('replacement_callback', 'assignment_dominates_registration'),
                      self.associations('overwritten_case'))
        self.assertIn(('conditional_original', 'initializer'), self.associations('conditional_case'))
        self.assertIn(('conditional_replacement', 'assignment_may_reach_registration'),
                      self.associations('conditional_case'))
        self.assertIn(('after_original', 'initializer'), self.associations('after_case'))
        self.assertFalse(any(name == 'after_late' for name, _ in self.associations('after_case')))

    def test_object_alias_and_reassignment(self):
        self.assertIn(('alias_callback', 'initializer'), self.associations('alias_case'))
        self.assertIn(('alias_current', 'initializer'), self.associations('alias_reassigned_case'))
        self.assertFalse(any(name == 'alias_old' for name, _ in self.associations('alias_reassigned_case')))

    def test_callee_assignment_and_existing_negative_controls(self):
        self.assertIn(('callee_initial', 'initializer'), self.associations('callee_mutation_case'))
        self.assertIn(('callee_replacement', 'callee_assignment_may_reach_dispatch'),
                      self.associations('callee_mutation_case'))
        self.assertIn(('connected_callback', 'initializer'), self.associations('source_case'))
        self.assertIn(('shared_input_callback', 'initializer'), self.associations('shared_case'))
        self.assertFalse(any(name == 'shared_constant_callback' for name, _ in self.associations('shared_case')))
        self.assertEqual(set(), self.associations('constant_case'))

    def test_raw_recv_to_indirect_argument_flow(self):
        with (ROOT / '.cache/callback-input-indirect-flow-v1.csv').open(newline='', encoding='utf-8') as stream:
            rows = list(csv.DictReader(stream))
        dispatches = {r['call_enclosing_function'] for r in rows}
        self.assertIn('dispatch_input', dispatches)
        self.assertIn('dispatch_alias', dispatches)
        self.assertIn('dispatch_shared', dispatches)
        self.assertNotIn('dispatch_constant', dispatches)
        self.assertTrue(all(r['argument_index'] == '0' for r in rows))

    def test_unpaired_mode_keeps_known_context_ambiguity(self):
        with (ROOT / '.cache/callback-input-mutation-unpaired-v1.csv').open(newline='', encoding='utf-8') as stream:
            rows = list(csv.DictReader(stream))
        cases = {(r['registration_enclosing_function'], r['callback']) for r in rows}
        self.assertIn(('alias_case', 'alias_callback'), cases)
        self.assertIn(('overwritten_case', 'replacement_callback'), cases)
        self.assertIn(('shared_case', 'shared_constant_callback'), cases)
        self.assertTrue(all(r['flow_evidence'] == 'unpaired_source_and_object_flows' for r in rows))


if __name__ == '__main__':
    unittest.main()
