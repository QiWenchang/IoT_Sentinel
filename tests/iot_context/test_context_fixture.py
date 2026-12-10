"""Offline replay checks using the real fixture SARIF, without any model calls."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SARIF = ROOT / '.cache/iot-context-seed/results.sarif'
SOURCE = ROOT / 'examples/iot-fixtures/context_review'
spec = importlib.util.spec_from_file_location('review_fixture_tool', ROOT / 'scripts/review_iot_paths.py')
review_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review_tool)


class ContextFixtureTests(unittest.TestCase):
    def test_context_review_preserves_both_paths_with_grounded_evidence(self):
        original = SARIF.read_bytes()
        def offline_response(_key, body):
            request = json.loads(body['messages'][1]['content'])
            sink_line = request['path'][-1]['line']
            if sink_line == 17:
                review = {'verdict': 'not_vulnerable', 'reason': 'Exact allowlist guards this fixture command.',
                          'evidence': [{'file': 'main.c', 'line': 16, 'quote': 'strcmp(command, "/bin/true") == 0'}],
                          'missing_evidence': []}
            elif sink_line == 11:
                review = {'verdict': 'vulnerable', 'reason': 'The designated request value reaches the shell command.',
                          'evidence': [{'file': 'main.c', 'line': 10, 'quote': 'iot_get_request_param(request)'},
                                       {'file': 'main.c', 'line': 11, 'quote': 'system(command);'}],
                          'missing_evidence': []}
            else:
                raise AssertionError(f'unexpected sink line: {sink_line}')
            return {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(review)}}], 'usage': {}}
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / 'review.json'
            preview = Path(directory) / 'preview.json'
            preview_argv = ['review_iot_paths.py', '--sarif', str(SARIF), '--source-root', str(SOURCE),
                            '--database', str(ROOT / '.cache/codeql/iot-context-review'), '--cwe', 'CWE-78', '--output', str(preview), '--preview']
            with patch.object(sys, 'argv', preview_argv):
                self.assertEqual(review_tool.main(), 0)
            argv = ['review_iot_paths.py', '--sarif', str(SARIF), '--source-root', str(SOURCE),
                    '--database', str(ROOT / '.cache/codeql/iot-context-review'), '--cwe', 'CWE-78', '--output', str(out), '--approved-preview', str(preview)]
            with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', return_value='dummy'), \
                 patch.object(review_tool, 'request_json', side_effect=offline_response) as request:
                self.assertEqual(review_tool.main(), 0)
            report = json.loads(out.read_text())
            self.assertEqual(request.call_count, 2)
            self.assertEqual(len(report['reviews']), 2)
            self.assertEqual({r['review']['verdict'] for r in report['reviews']}, {'vulnerable', 'not_vulnerable'})
            self.assertEqual(report['failed_count'], 0)
            self.assertIn('no automatic suppression', report['policy'])
        self.assertEqual(SARIF.read_bytes(), original)
