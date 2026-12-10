"""Check callback-size data flow against compiled positive and negative controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/callback_size/callbacks.c'
ARCHIVE = ROOT / '.cache/codeql/iot-callback-size-v1/src.zip'
MOCK = ROOT / '.cache/iot-callback-size-mock-v1/results.json'
LIVE = ROOT / '.cache/iot-callback-size-deepseek-v1/results.json'


def line(fragment):
    return next(i for i, value in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in value)


class CallbackSizeFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not MOCK.exists():
            raise unittest.SkipTest('requires the recorded callback-size CodeQL fixture')

    def check_results(self, path):
        report = json.loads(path.read_text())
        self.assertEqual(report['callback_size_model'], 'address-taken-integer-v1')
        entries = {(p['function_name'], p['parameter_name']) for p in report['callback_size_entries']}
        self.assertEqual(entries, {('receive_length', 'length'), ('receive_bounded', 'length'), ('receive_fixed', 'length')})
        locations = {r['location'][0]['physicalLocation']['region']['startLine'] for r in report['findings']}
        self.assertEqual(locations, {line('callback variable length'), line('callback bounded length')})
        self.assertNotIn(line('callback fixed length'), locations)
        self.assertNotIn(line('direct call only'), locations)

    def test_mock_query_and_source_archive(self):
        with ZipFile(ARCHIVE) as archive:
            names = [n for n in archive.namelist() if n.endswith('/callback_size/callbacks.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(archive.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())
        self.check_results(MOCK)

    def test_live_model_query(self):
        if not LIVE.exists():
            self.skipTest('requires the recorded DeepSeek callback-size run')
        self.check_results(LIVE)


if __name__ == '__main__':
    unittest.main()
