"""Recorded generated-query behavior for connected and control callbacks."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/callback_generated/main.c'
BASE = ROOT / '.cache/callback-generated-base-v1/results.sarif'
AWARE = ROOT / '.cache/callback-generated-aware-v1/results.sarif'
DATABASE = ROOT / '.cache/codeql/iot-callback-generated-v1/src.zip'


def line(fragment):
    return next(i for i, row in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in row)


def findings(path):
    data = json.loads(path.read_text())
    return [item for run in data['runs'] for item in run['results']]


class GeneratedCallbackFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(p.exists() for p in (BASE, AWARE, DATABASE)):
            raise unittest.SkipTest('requires the documented local CodeQL fixture run')

    def test_snapshot_and_positive_negative_controls(self):
        with ZipFile(DATABASE) as archive:
            names = [name for name in archive.namelist() if name.endswith('/callback_generated/main.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(archive.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())
        self.assertEqual(findings(BASE), [])
        found = findings(AWARE)
        lines = {item['locations'][0]['physicalLocation']['region']['startLine'] for item in found}
        self.assertEqual(lines, {line('direct candidate'), line('helper candidate')})
        self.assertNotIn(line('fixed control'), lines)
        self.assertNotIn(line('later assignment control'), lines)
        self.assertTrue(all(item['ruleId'].endswith('-callback-evidence') for item in found))

if __name__ == '__main__':
    unittest.main()
