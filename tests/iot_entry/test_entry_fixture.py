"""Verify separately compiled entry-source fixture results and controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/entry_parameters/main.c'
ARCHIVE = ROOT / '.cache/codeql/iot-entry-parameters-v1/src.zip'
OUTPUTS = {'CWE-22': ROOT / '.cache/iot-entry-cwe22-v2', 'CWE-78': ROOT / '.cache/iot-entry-cwe78-v2'}


def line(fragment):
    return next(i for i, value in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in value)


class EntryFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not all((p / 'results.json').exists() for p in OUTPUTS.values()):
            raise unittest.SkipTest('requires the recorded CodeQL entry fixture')

    def test_source_archive_and_expected_positive_and_constant_controls(self):
        with ZipFile(ARCHIVE) as z:
            names = [n for n in z.namelist() if n.endswith('/entry_parameters/main.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(z.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())
        for cwe, directory in OUTPUTS.items():
            doc = json.loads((directory / 'results.json').read_text())
            self.assertEqual(doc['argv_model'], 'main-argv-v1')
            self.assertTrue(any(x['function_name'] == 'main' and x['parameter_type'] == 'char **' for x in doc['argv_entries']))
            self.assertEqual(len(doc['findings']), 1)
            finding = doc['findings'][0]
            self.assertEqual(finding['status'], 'candidate')
            expected = line('path sink') if cwe == 'CWE-22' else line('command sink')
            self.assertEqual(finding['location'][0]['physicalLocation']['region']['startLine'], expected)
            path_lines = {loc.get('region', {}).get('startLine') for path in finding['paths'] for loc in path}
            self.assertIn(line('int main('), path_lines)
            self.assertNotIn(line('fixed path'), path_lines)
            self.assertNotIn(line('fixed command'), path_lines)

    def test_live_model_combines_sink_only_with_entry_source(self):
        directory = ROOT / '.cache/iot-entry-deepseek-cwe78-v1'
        if not (directory / 'results.json').exists():
            self.skipTest('requires the recorded DeepSeek entry fixture')
        specs = json.loads((directory / 'specifications.json').read_text())
        self.assertEqual({s['role'] for s in specs}, {'sink'})
        result = json.loads((directory / 'results.json').read_text())
        self.assertEqual(result['argv_model'], 'main-argv-v1')
        self.assertEqual(len(result['findings']), 1)
        self.assertEqual(result['findings'][0]['location'][0]['physicalLocation']['region']['startLine'], line('command sink'))

if __name__ == '__main__':
    unittest.main()
