"""Regression checks over real, already-recorded DeepSeek fixture reviews."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import collect_paths, validate_review, verify_database_snapshot


class ActualContextReviews(unittest.TestCase):
    def test_both_grounded_reviews_preserve_original_paths(self):
        sarif = ROOT / '.cache/evidence/context-review-v1/results.sarif'
        root = ROOT / 'examples/iot-fixtures/context_review'
        report = json.loads((ROOT / '.cache/evidence/context-review-v1/review.json').read_text())
        digest, entries = collect_paths(sarif, root)
        self.assertEqual(report['sarif_sha256'], hashlib.sha256(sarif.read_bytes()).hexdigest())
        self.assertEqual(report['sarif_sha256'], digest)
        snapshot = verify_database_snapshot(entries, root, ROOT / '.cache/evidence/context-review-v1/database')
        self.assertEqual(report['database_source_archive_sha256'], snapshot)
        self.assertTrue(all(entry['context_error'] is None for entry in entries))
        self.assertEqual(report['failed_count'], 0)
        self.assertEqual(len(entries), 2)
        self.assertEqual(len(report['reviews']), 2)
        entry_by_id = {entry['id']: entry for entry in entries}
        verdicts = {}
        for review in report['reviews']:
            self.assertEqual(review['review_status'], 'complete')
            self.assertEqual(review['model'], 'deepseek-flash')
            self.assertEqual(validate_review(review['review'], entry_by_id[review['path_id']]), review['review'])
            verdicts[review['path'][-1]['line']] = review['review']['verdict']
        self.assertEqual(verdicts, {11: 'vulnerable', 17: 'not_vulnerable'})
        self.assertIn('no automatic suppression', report['policy'])
        policy = json.loads((ROOT / '.cache/evidence/context-review-v1/review-policy.json').read_text())
        self.assertTrue(all(r['policy_result']['effective_verdict'] == 'uncertain' for r in policy['reviews']))
        self.assertEqual(policy['source_review_sha256'], hashlib.sha256((ROOT / '.cache/evidence/context-review-v1/review.json').read_bytes()).hexdigest())
