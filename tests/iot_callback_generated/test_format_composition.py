"""Check recorded coexistence of formatter and callback propagation."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / '.cache/iot-format-cli-v1/results.sarif'
COMBINED = ROOT / '.cache/iot-format-callback-combined-v1/results.sarif'


def locations(path):
    doc = json.loads(path.read_text())
    return {(r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
             r['locations'][0]['physicalLocation']['region']['startLine'])
            for run in doc['runs'] for r in run['results']}


class FormatCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(p.exists() for p in (BASE, COMBINED)):
            raise unittest.SkipTest('requires the documented local combined-query run')

    def test_format_paths_remain_available(self):
        self.assertEqual(locations(BASE), {('main.c', 37), ('main.c', 38)})
        self.assertEqual(locations(COMBINED), locations(BASE))

if __name__ == '__main__':
    unittest.main()
