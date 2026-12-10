"""Recorded structural results must preserve guarded and unrelated controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/narrowed_heap_copy/fixture.c'
ARCHIVE = ROOT / '.cache/codeql/iot-narrowed-heap-fixture-v1/src.zip'
OUTPUT = ROOT / '.cache/iot-narrowed-heap-cli-v2/results.json'


def line(fragment):
    return next(i for i, value in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in value)


class NarrowedHeapFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not OUTPUT.exists():
            raise unittest.SkipTest('requires the recorded CodeQL narrowed-heap fixture')

    def test_source_snapshot_and_candidate_locations(self):
        with ZipFile(ARCHIVE) as archive:
            matches = [name for name in archive.namelist() if name.endswith('/narrowed_heap_copy/fixture.c')]
            self.assertEqual(len(matches), 1)
            self.assertEqual(hashlib.sha256(archive.read(matches[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())
        report = json.loads(OUTPUT.read_text())
        self.assertEqual(report['analysis_kind'], 'structural_evidence')
        results = {f['location'][0]['physicalLocation']['region']['startLine']: f for f in report['findings']}
        self.assertEqual(set(results), {line('unchecked'), line('bounded')})
        for result in results.values():
            self.assertEqual(result['paths'], [])
            self.assertEqual(len(result['related_locations']), 4)
        self.assertNotIn(line('narrowed copy'), results)
        self.assertNotIn(line('different object'), results)
        self.assertNotIn(line('different destination'), results)


if __name__ == '__main__':
    unittest.main()
