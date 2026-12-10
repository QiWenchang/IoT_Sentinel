"""Check recorded callback-buffer flows against compiled positive and negative controls."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/callback_buffer/callbacks.c'
ARCHIVE = ROOT / '.cache/codeql/iot-callback-buffer-v1/src.zip'


def line(fragment):
    return next(i for i, value in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in value)


class CallbackBufferFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists():
            raise unittest.SkipTest('requires the recorded callback-buffer CodeQL fixture')

    def check_results(self, mode, cwe, expected):
        path = ROOT / f'.cache/iot-callback-buffer-{cwe}-{mode}-v1/results.json'
        if not path.exists():
            self.skipTest(f'requires the recorded {mode} {cwe} run')
        report = json.loads(path.read_text())
        self.assertEqual(report['callback_buffer_model'], 'address-taken-string-v1')
        entries = {(p['function_name'], p['parameter_name']) for p in report['callback_buffer_entries']}
        self.assertEqual(entries, {('open_request', 'input'), ('run_request', 'input'), ('use_constants', 'input')})
        locations = {r['location'][0]['physicalLocation']['region']['startLine'] for r in report['findings']}
        self.assertEqual(locations, {line(expected)})
        self.assertNotIn(line('callback fixed path'), locations)
        self.assertNotIn(line('callback fixed command'), locations)
        self.assertNotIn(line('direct-only path'), locations)

    def test_source_archive_matches(self):
        with ZipFile(ARCHIVE) as archive:
            names = [n for n in archive.namelist() if n.endswith('/callback_buffer/callbacks.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(archive.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())

    def test_mock_path(self):
        self.check_results('mock', 'cwe22', 'callback dynamic path')

    def test_mock_command(self):
        self.check_results('mock', 'cwe78', 'callback dynamic command')

    def test_live_path(self):
        self.check_results('deepseek', 'cwe22', 'callback dynamic path')

    def test_live_command(self):
        self.check_results('deepseek', 'cwe78', 'callback dynamic command')

    def test_empty_entry_control_stops_before_model_or_credentials(self):
        log = ROOT / '.cache/iot-callback-buffer-empty-control-v1.log'
        output = ROOT / '.cache/iot-callback-buffer-empty-control-v1'
        if not log.exists():
            self.skipTest('requires the recorded empty-entry control')
        self.assertIn('requires a compiled address-taken function with a character-buffer parameter', log.read_text())
        self.assertFalse((output / 'request-preview.json').exists())
        self.assertFalse((output / 'model-attempts.json').exists())

    def test_batched_model_retry_and_end_to_end_query(self):
        original = ROOT / '.cache/iot-callback-buffer-cwe22-batched-v1/preclassification.json'
        folder = ROOT / '.cache/iot-callback-buffer-cwe22-batched-v3'
        required = [original, folder / 'preclassification.json', folder / 'prebatch-attempts.json', folder / 'results.json']
        if any(not p.exists() for p in required):
            self.skipTest('requires recorded batched model and CodeQL runs')
        old = json.loads(original.read_text())['specifications']
        current = json.loads((folder / 'preclassification.json').read_text())['specifications']
        attempts = json.loads((folder / 'prebatch-attempts.json').read_text())
        self.assertIn(('system', 'sink'), {(s['function'], s['role']) for s in old})
        self.assertEqual({(s['function'], s['role']) for s in current}, {('fopen', 'sink')})
        self.assertTrue(any('shell command string' in (a.get('validation_feedback') or '') for a in attempts))
        report = json.loads((folder / 'results.json').read_text())
        locations = {r['location'][0]['physicalLocation']['region']['startLine'] for r in report['findings']}
        self.assertEqual(locations, {line('callback dynamic path')})


if __name__ == '__main__':
    unittest.main()
