"""Check the recorded development comparison without judging exploitability."""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.evaluation import score_sarif

BASE = ROOT / '.cache/civetweb-auto-eval-v2/results.sarif'
AWARE = ROOT / '.cache/civetweb-auto-callback-v1/results.sarif'
AFTER = ROOT / '.cache/civetweb-auto-callback-v1/after.sarif'
LABELS = ROOT / 'benchmarks/iot-evaluation-labels.dev.json'


def results(file):
    return [x for run in json.loads(file.read_text())['runs'] for x in run['results']]


def endpoints(file):
    return {(x['locations'][0]['physicalLocation']['artifactLocation']['uri'],
             x['locations'][0]['physicalLocation']['region']['startLine']) for x in results(file)}


class CivetWebCallbackRecord(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(p.exists() for p in (BASE, AWARE, AFTER, LABELS)):
            raise unittest.SkipTest('requires the documented CivetWeb run')

    def test_existing_candidates_are_preserved_and_new_paths_hit_development_label(self):
        labels = json.loads(LABELS.read_text())['labels']['civetweb']['regions']
        before = score_sarif(BASE, labels)
        enhanced = score_sarif(AWARE, labels)
        self.assertFalse(before['location_match'])
        self.assertTrue(enhanced['location_match'])
        self.assertTrue(endpoints(BASE) <= endpoints(AWARE))
        self.assertIn(('src/handle_form.inl', 876), endpoints(AWARE))
        self.assertEqual((enhanced['result_count'], enhanced['path_count']), (9, 36))
        self.assertEqual(len(results(AFTER)), 9)

if __name__ == '__main__':
    unittest.main()
