"""Verify existing CodeQL recordings; recreate them before running if absent."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / '.cache/iot-format-fixture-queries-v1/results.sarif'
MONGOOSE = ROOT / '.cache/mongoose-format-flow-v2'


def results(path):
    sarif = json.loads(path.read_text())
    return [result for run in sarif['runs'] for result in run.get('results', [])]


@unittest.skipUnless(FIXTURE.is_file(), 'rebuild the format fixture and recorded SARIF first')
class FormatFixtureTests(unittest.TestCase):
    def test_only_literal_string_conversions_reach_file_paths(self):
        recorded = results(FIXTURE)
        self.assertEqual({item['ruleId'] for item in recorded}, {'iot/cpp-format-fixture-modeled'})
        sinks = {item['locations'][0]['physicalLocation']['region']['startLine'] for item in recorded}
        self.assertEqual(sinks, {37, 38})
        self.assertTrue(sinks.isdisjoint({39, 40}))


@unittest.skipUnless((MONGOOSE / 'before.sarif').is_file() and (MONGOOSE / 'after.sarif').is_file(),
                     'rebuild the Mongoose formatter comparison first')
class MongooseFormatTests(unittest.TestCase):
    def test_same_manual_summary_finds_a_candidate_in_each_version(self):
        for version, expected_sink in [('before', 11235), ('after', 14410)]:
            with self.subTest(version=version):
                recorded = results(MONGOOSE / (version + '.sarif'))
                self.assertEqual(len(recorded), 1)
                self.assertEqual(recorded[0]['locations'][0]['physicalLocation']['region']['startLine'], expected_sink)
                self.assertEqual(recorded[0]['ruleId'], 'iot/cpp-seed-path-traversal-assumed-format')
                self.assertEqual(sum(len(cf['threadFlows']) for cf in recorded[0]['codeFlows']), 4)


CLI_OUTPUT = ROOT / '.cache/iot-format-cli-v1/results.json'


@unittest.skipUnless(CLI_OUTPUT.is_file(), 'run the manual-spec format fixture CLI first')
class FormatCliTests(unittest.TestCase):
    def test_manual_specs_and_format_assumption_are_recorded(self):
        report = json.loads(CLI_OUTPUT.read_text())
        self.assertEqual(report['spec_mode'], 'manual')
        self.assertEqual(report['format_model'], 'manual_assumption')
        self.assertEqual({finding['location'][0]['physicalLocation']['region']['startLine']
                          for finding in report['findings']}, {37, 38})
        self.assertTrue(all(finding['rule_id'] == 'iot/cpp-seed-path-traversal-assumed-format'
                            for finding in report['findings']))
