"""Check compiled header-declared inputs against shell and non-shell controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/public_api_buffer/api.c'
HEADER = ROOT / 'examples/iot-fixtures/public_api_buffer/api.h'
ARCHIVE = ROOT / '.cache/codeql/iot-public-api-buffer-v1/src.zip'


def line(fragment):
    return next(i for i, text in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in text)


class PublicApiBufferFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists():
            raise unittest.SkipTest('requires the recorded public-API buffer database')

    def check_report(self, mode):
        folder = ROOT / f'.cache/iot-public-api-buffer-{mode}-v1'
        if not (folder / 'results.json').exists():
            self.skipTest(f'requires the recorded {mode} run')
        report = json.loads((folder / 'results.json').read_text())
        self.assertEqual(report['public_api_buffer_model'], 'public-api-string-v1')
        entries = {(x['function_name'], x['parameter_name']) for x in report['public_api_buffer_entries']}
        self.assertEqual(entries, {('api_shell', 'input'), ('api_ordinary', 'input'), ('api_fixed', 'input')})
        lines = {f['location'][0]['physicalLocation']['region']['startLine'] for f in report['findings']}
        self.assertEqual(lines, {line('API shell input')})
        self.assertNotIn(line('API ordinary argument'), lines)
        self.assertNotIn(line('API fixed command'), lines)
        self.assertNotIn(line('internal-only shell'), lines)

    def test_source_archive_matches_fixture(self):
        with ZipFile(ARCHIVE) as archive:
            for path in (SOURCE, HEADER):
                matches = [n for n in archive.namelist() if n.endswith('/public_api_buffer/' + path.name)]
                self.assertEqual(len(matches), 1)
                self.assertEqual(hashlib.sha256(archive.read(matches[0])).digest(), hashlib.sha256(path.read_bytes()).digest())

    def test_manual_guarded_sink(self):
        self.check_report('manual')

    def test_live_model_guarded_sink(self):
        self.check_report('deepseek')


if __name__ == '__main__':
    unittest.main()
