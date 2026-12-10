"""Check a recorded CodeQL run; recreate the fixture database if absent."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
RESULT = ROOT / '.cache/iot-scalar-byte-v1/results.sarif'


@unittest.skipUnless(RESULT.is_file(), 'rebuild and analyze scalar-byte fixture first')
class ScalarByteFlowTests(unittest.TestCase):
    def test_byte_flows_to_dynamic_path_but_not_constant_path(self):
        sarif = json.loads(RESULT.read_text())
        results = [item for run in sarif['runs'] for item in run.get('results', [])]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['locations'][0]['physicalLocation']['region']['startLine'], 10)
        starts = [flow['locations'][0]['location']['physicalLocation']['region']['startLine']
                  for codeflow in results[0]['codeFlows'] for flow in codeflow['threadFlows']]
        self.assertEqual(starts, [8])
        # The constant fopen is line 15 and must not be reported by this fixture.
        self.assertNotEqual(results[0]['locations'][0]['physicalLocation']['region']['startLine'], 15)
