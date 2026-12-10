import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import collect_narrowing_candidates, verify_database_snapshot

spec = importlib.util.spec_from_file_location('structural_review_tool', ROOT / 'scripts/review_iot_paths.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def location(line, uri='fixture.c'):
    return {'physicalLocation': {'artifactLocation': {'uri': uri}, 'region': {'startLine': line}}}


class StructuralReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / 'fixture.c'
        self.source.write_text('void f(void) {\n  if (n > 100) return;\n  small = n;\n  p = malloc(small);\n  memcpy(p, src, n);\n}\n')
        self.db = self.root / 'db'
        self.db.mkdir()
        with ZipFile(self.db / 'src.zip', 'w') as archive:
            archive.write(self.source, self.source.as_posix().lstrip('/'))
        self.sarif = self.root / 'evidence.sarif'
        self.data = {'version': '2.1.0', 'runs': [{'results': [{
            'ruleId': 'iot/cpp-heap-narrowed-copy-candidate',
            'locations': [location(5)], 'relatedLocations': [location(3), location(4)]}]}]}
        self.sarif.write_text(json.dumps(self.data))

    def test_evidence_is_anchored_not_fabricated_as_path(self):
        _, entries = collect_narrowing_candidates(self.sarif, self.root)
        entry = entries[0]
        self.assertIsNone(entry['context_error'])
        self.assertEqual(entry['path'], [])
        self.assertEqual({a['line'] for a in entry['anchors']}, {3, 4, 5})
        self.assertIn('if (n > 100)', str(entry['context']))
        self.assertEqual(len(verify_database_snapshot(entries, self.root, self.db)), 64)
        body = tool.request_body(entry, 'CWE-122', 'deepseek-flash')
        payload = json.loads(body['messages'][1]['content'])
        self.assertIn('structural_anchors', payload)
        self.assertNotIn('path', payload)
        self.assertIn('not a verified control-flow or taint path', body['messages'][0]['content'])

    def test_outside_source_and_changed_preview_fail_closed(self):
        self.data['runs'][0]['results'][0]['relatedLocations'][0] = location(1, '/etc/passwd')
        self.sarif.write_text(json.dumps(self.data))
        _, entries = collect_narrowing_candidates(self.sarif, self.root)
        self.assertIsNotNone(entries[0]['context_error'])
        self.data['runs'][0]['results'][0]['relatedLocations'][0] = location(3)
        self.sarif.write_text(json.dumps(self.data))
        preview = self.root / 'preview.json'
        args = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.db), '--cwe', 'CWE-122', '--structural-evidence']
        with patch.object(sys, 'argv', args + ['--output', str(preview), '--preview']):
            self.assertEqual(tool.main(), 0)
        self.source.write_text(self.source.read_text() + '/* changed */\n')
        with patch.object(sys, 'argv', args + ['--output', str(self.root / 'result.json'), '--approved-preview', str(preview)]), \
             patch.object(tool, 'read_api_key', side_effect=AssertionError('key read')):
            self.assertEqual(tool.main(), 1)


if __name__ == '__main__':
    unittest.main()
