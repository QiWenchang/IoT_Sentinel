"""The recorded run of the out-of-bounds read fixture reports exactly the lines marked `expect:`."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/read_bounds/main.c'
ARCHIVE = ROOT / '.cache/codeql/iot-read-bounds-v1/src.zip'
OUTPUT = ROOT / '.cache/iot-read-bounds-cwe125-v1'


class ReadBoundsFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not (OUTPUT / 'results.sarif').exists():
            raise unittest.SkipTest('requires the recorded CodeQL read-bounds fixture')

    def test_recorded_database_is_of_this_source(self):
        with ZipFile(ARCHIVE) as archive:
            names = [n for n in archive.namelist() if n.endswith('/read_bounds/main.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(archive.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())

    def test_unchecked_forms_are_reported_and_checked_forms_are_not(self):
        lines = SOURCE.read_text().splitlines()
        expected = {number for number, text in enumerate(lines, 1) if 'expect:' in text}
        sarif = json.loads((OUTPUT / 'results.sarif').read_text())
        reported = {result['locations'][0]['physicalLocation']['region']['startLine']
                    for run in sarif['runs'] for result in run['results']}
        self.assertEqual(len(expected), 9)
        self.assertEqual(reported, expected)
        model = json.loads((OUTPUT / 'generated/memory-sink-model.json').read_text())
        self.assertEqual(model['mode'], 'memory-read-sinks-v1')


if __name__ == '__main__':
    unittest.main()
