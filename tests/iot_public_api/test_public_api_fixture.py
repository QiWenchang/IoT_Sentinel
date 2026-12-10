"""Check real CodeQL entry-flow results and the deliberately bounded control."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/public_api_size/public_api.c'
HEADER = ROOT / 'examples/iot-fixtures/public_api_size/public_api.h'
ARCHIVE = ROOT / '.cache/codeql/iot-public-api-size-v1/src.zip'
MOCK = ROOT / '.cache/iot-public-api-mock-v1/results.json'
LIVE = ROOT / '.cache/iot-public-api-deepseek-v1/results.json'


def line(fragment):
    return next(i for i, value in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in value)


class PublicApiFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not MOCK.exists():
            raise unittest.SkipTest('requires the recorded CodeQL public API fixture')

    def check_results(self, path):
        result = json.loads(path.read_text())
        self.assertEqual(result['public_api_model'], 'public-api-integer-v1')
        entries = {(p['function_name'], p['parameter_name']) for p in result['public_api_entries']}
        self.assertEqual(entries, {('copy_packet', 'length'), ('copy_bounded', 'length'), ('copy_fixed', 'ignored')})
        locations = {f['location'][0]['physicalLocation']['region']['startLine'] for f in result['findings']}
        self.assertEqual(locations, {line('variable length'), line('bounded length')})
        self.assertNotIn(line('fixed length'), locations)
        self.assertNotIn(line('private, uncalled'), locations)
        self.assertNotIn(line('no header declaration'), locations)

    def test_mock_query_and_archive(self):
        with ZipFile(ARCHIVE) as archive:
            for source in (SOURCE, HEADER):
                matches = [name for name in archive.namelist() if name.endswith('/public_api_size/' + source.name)]
                self.assertEqual(len(matches), 1)
                self.assertEqual(hashlib.sha256(archive.read(matches[0])).digest(), hashlib.sha256(source.read_bytes()).digest())
        self.check_results(MOCK)

    def test_live_model_query(self):
        if not LIVE.exists():
            self.skipTest('requires the recorded DeepSeek public API run')
        self.check_results(LIVE)


if __name__ == '__main__':
    unittest.main()
