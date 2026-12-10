"""Check the recorded shell-qualified sink against compiled controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/process_execution/fixture.c'
ARCHIVE = ROOT / '.cache/codeql/iot-process-execution-v1/src.zip'


def line(fragment):
    return next(i for i, text in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in text)


class ProcessExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists():
            raise unittest.SkipTest('requires the recorded process-execution database')

    def test_source_archive_matches_fixture(self):
        with ZipFile(ARCHIVE) as archive:
            matches = [n for n in archive.namelist() if n.endswith('/process_execution/fixture.c')]
            self.assertEqual(len(matches), 1)
            self.assertEqual(hashlib.sha256(archive.read(matches[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())

    def test_unqualified_manual_sink_includes_ordinary_argument(self):
        path = ROOT / '.cache/iot-process-execution-manual-v1/results.json'
        if not path.exists():
            self.skipTest('requires the recorded broad manual query')
        findings = json.loads(path.read_text())['findings']
        lines = {f['location'][0]['physicalLocation']['region']['startLine'] for f in findings}
        self.assertEqual(lines, {line('shell input'), line('ordinary argument')})

    def test_live_model_qualified_sink_excludes_ordinary_and_fixed_controls(self):
        folder = ROOT / '.cache/iot-process-execution-deepseek-v1'
        if not (folder / 'results.json').exists():
            self.skipTest('requires the recorded qualified model query')
        specs = json.loads((folder / 'specifications.json').read_text())
        self.assertTrue(any(s['function'] == 'execl' and s.get('call_condition') == 'shell_execl_dash_c' for s in specs))
        findings = json.loads((folder / 'results.json').read_text())['findings']
        lines = {f['location'][0]['physicalLocation']['region']['startLine'] for f in findings}
        self.assertEqual(lines, {line('shell input')})
        self.assertNotIn(line('ordinary argument'), lines)
        self.assertNotIn(line('fixed shell command'), lines)


if __name__ == '__main__':
    unittest.main()
