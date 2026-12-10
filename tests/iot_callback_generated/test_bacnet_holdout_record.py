"""Verify the recorded comparison retains the independent miss."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.evaluation import score_sarif

NATIVE = ROOT / '.cache/bacnet-native-holdout-v1/sarif/bacnet-before.sarif'
PLAIN = ROOT / '.cache/bacnet-auto-holdout-v1/results.sarif'
CALLBACK = ROOT / '.cache/bacnet-callback-holdout-v1/before.sarif'
LABELS = ROOT / 'benchmarks/iot-evaluation-labels.two-holdouts.json'
PLAIN_MAPPING = ROOT / '.cache/bacnet-auto-holdout-v1/generated/mapping.json'
CALLBACK_MAPPING = ROOT / '.cache/bacnet-callback-holdout-v1/generated/mapping.json'


class BacnetHoldoutRecordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(p.exists() for p in (NATIVE, PLAIN, CALLBACK, LABELS, PLAIN_MAPPING, CALLBACK_MAPPING)):
            raise unittest.SkipTest('requires the documented BACnet holdout run')

    def test_same_specs_and_recorded_miss(self):
        self.assertEqual(json.loads(PLAIN_MAPPING.read_text()), json.loads(CALLBACK_MAPPING.read_text()))
        regions = json.loads(LABELS.read_text())['labels']['bacnet']['regions']
        native = score_sarif(NATIVE, regions)
        plain = score_sarif(PLAIN, regions)
        callback = score_sarif(CALLBACK, regions)
        self.assertEqual((native['result_count'], native['path_count'], native['location_match']), (2, 2, True))
        self.assertEqual((plain['result_count'], plain['path_count'], plain['location_match']), (0, 0, False))
        self.assertEqual((callback['result_count'], callback['path_count'], callback['location_match']), (0, 0, False))

if __name__ == '__main__':
    unittest.main()
