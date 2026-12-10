"""Recorded end-to-end registration-correlation controls."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
MODEL = ROOT / '.cache/callback-targets-correlated-v1'
CLI = ROOT / '.cache/callback-targets-cli-correlated-v1'
CONTEXT = ROOT / '.cache/callback-context-correlated-v1.sarif'
FIXTURE = ROOT / 'examples/iot-fixtures/callback_targets_flow/main.c'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def results(path):
    return json.loads(path.read_text())['runs'][0]['results']


def labels(path):
    lines = FIXTURE.read_text().splitlines()
    return {lines[r['locations'][0]['physicalLocation']['region']['startLine'] - 1]
            .split('/*', 1)[1].split('*/', 1)[0].strip() for r in results(path)}


class CorrelatedCallbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(p.is_file() for p in (MODEL / 'results.sarif', CLI / 'results.sarif', CONTEXT)):
            raise unittest.SkipTest('Recorded correlation results are missing; see callback target flow notes')

    def test_five_expected_paths_and_four_controls(self):
        self.assertEqual(labels(MODEL / 'results.sarif'), {'EXPECT_DIRECT', 'EXPECT_REPLACED',
                         'EXPECT_ALIAS', 'EXPECT_CONDITIONAL', 'EXPECT_CALLEE'})
        self.assertEqual(labels(CLI / 'results.sarif'), labels(MODEL / 'results.sarif'))

    def test_known_cross_call_false_association_is_absent(self):
        self.assertEqual(results(CONTEXT), [])

    def test_cli_records_distinct_query_and_library(self):
        report = json.loads((CLI / 'results.json').read_text())
        model = json.loads((CLI / 'generated/callback-model.json').read_text())
        self.assertEqual(report['callback_model'], 'registration_correlated_may_flow_v1')
        self.assertEqual(model['mode'], 'registration_correlated_may_flow_v1')
        self.assertEqual(model['library_sha256'], digest(ROOT / 'src/cwe-queries-cpp/cwe-022/CallbackEvidenceCorrelated.qll'))
        self.assertEqual(model['library_sha256'], digest(CLI / 'generated/CallbackEvidenceExtended.qll'))
        self.assertEqual(digest(MODEL / 'mapping.json'),
                         digest(ROOT / '.cache/callback-targets-old-v1/mapping.json'))


if __name__ == '__main__':
    unittest.main()
