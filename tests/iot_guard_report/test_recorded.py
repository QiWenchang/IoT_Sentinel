"""Check local guard-report recordings; tests skip when the artifacts are absent."""
import csv
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / '.cache/iot-guard-report-v2'
MONGOOSE_BEFORE = ROOT / '.cache/mongoose-guard-report-before-v3'
MONGOOSE_AFTER = ROOT / '.cache/mongoose-guard-report-after-v3'
SARIFS = ROOT / '.cache/mongoose-format-flow-v2'


def read(directory):
    return json.loads((directory / 'report.json').read_text())


@unittest.skipUnless((FIXTURE / 'report.json').is_file(), 'rebuild the guard evidence fixture report')
class GuardFixtureReportTests(unittest.TestCase):
    def test_branch_polarity_wrapper_and_non_guard_cases(self):
        entries = read(FIXTURE)['entries']
        by_line = {entry['path'][-1]['line']: entry for entry in entries}
        for line, function, polarity, relationship in [(15, 'check_path', 'true', 'direct'),
                                                         (16, 'check_path', 'false', 'direct'),
                                                         (19, 'always_true', 'true', 'direct'),
                                                         (20, 'check_view', 'true', 'one_call_wrapper')]:
            with self.subTest(line=line):
                evidence = by_line[line]['guard_evidence']
                self.assertEqual(len(evidence), 1)
                self.assertEqual(evidence[0]['status'], 'snapshot_verified')
                self.assertEqual(evidence[0]['effective_verdict'], 'uncertain')
                self.assertEqual((evidence[0]['relation']['guard_function'],
                                  evidence[0]['relation']['controlling_result'],
                                  evidence[0]['relation']['argument_relation']),
                                 (function, polarity, relationship))
        for line in (17, 18):
            self.assertEqual(by_line[line]['guard_evidence'], [])

    def test_possible_mutation_remains_an_uncertainty(self):
        with (FIXTURE / 'guards.csv').open(newline='') as stream:
            rows = list(csv.DictReader(stream))
        self.assertTrue(any(row['call_line'] == '22' and row['shared_variable'] == 'changing' for row in rows))
        self.assertTrue(all(item['effective_verdict'] == 'uncertain'
                            for entry in read(FIXTURE)['entries'] for item in entry['guard_evidence']))


@unittest.skipUnless((MONGOOSE_BEFORE / 'report.json').is_file() and (MONGOOSE_AFTER / 'report.json').is_file(),
                     'rebuild the Mongoose guard reports')
class MongooseGuardReportTests(unittest.TestCase):
    def test_guard_evidence_does_not_suppress_paths(self):
        for name, directory in [('before', MONGOOSE_BEFORE), ('after', MONGOOSE_AFTER)]:
            report = read(directory)
            self.assertEqual(report['sarif_sha256'], hashlib.sha256((SARIFS / (name + '.sarif')).read_bytes()).hexdigest())
            self.assertEqual(len(report['entries']), 4)
            for entry in report['entries']:
                self.assertIsNone(entry['context_error'])
                if name == 'before':
                    self.assertEqual(entry['guard_evidence'], [])
                else:
                    self.assertEqual(len(entry['guard_evidence']), 1)
                    evidence = entry['guard_evidence'][0]
                    self.assertEqual(evidence['status'], 'snapshot_verified')
                    self.assertEqual(evidence['effective_verdict'], 'uncertain')
                    self.assertEqual(evidence['relation']['guard_function'], 'mg_path_is_sane')
                    self.assertEqual(evidence['relation']['controlling_result'], 'true')
                    self.assertTrue(evidence['definition_complete'])
