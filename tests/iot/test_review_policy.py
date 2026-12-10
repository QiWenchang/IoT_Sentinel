import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'scripts/apply_iot_review_policy.py'


class ReviewPolicyTests(unittest.TestCase):
    def test_policy_preserves_original_and_keeps_all_suggestions(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'source.json'
            target = Path(directory) / 'output.json'
            source.write_text(json.dumps({'reviews': [{'review': {'verdict': 'vulnerable'}},
                                                      {'review': {'verdict': 'not_vulnerable'}}]}))
            raw = source.read_bytes()
            result = subprocess.run([sys.executable, str(SCRIPT), '--input', str(source), '--output', str(target)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(target.read_text())
            self.assertEqual(source.read_bytes(), raw)
            self.assertEqual(report['source_review_sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(len(report['reviews']), 2)
            self.assertTrue(all(item['policy_result']['effective_verdict'] == 'uncertain' for item in report['reviews']))

    def test_invalid_report_never_creates_policy_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'source.json'
            target = Path(directory) / 'output.json'
            source.write_text('{"reviews":[{"review":{"verdict":"verified"}}]}')
            result = subprocess.run([sys.executable, str(SCRIPT), '--input', str(source), '--output', str(target)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(target.exists())
