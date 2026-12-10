"""Checks on recorded local Mongoose benchmark artifacts, not a blind accuracy claim."""
import csv
import json
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]


def counts(name):
    sarif = json.loads((ROOT / '.cache/mongoose-analysis' / f'{name}.sarif').read_text())
    results = [result for run in sarif['runs'] for result in run.get('results', [])]
    paths = sum(bool(thread.get('locations')) for result in results
                for flow in result.get('codeFlows', []) for thread in flow.get('threadFlows', []))
    return len(results), paths


class MongooseBenchmarkTests(unittest.TestCase):
    def test_expected_revisions_and_extracted_function(self):
        metadata = json.loads((ROOT / 'benchmarks/mongoose-cve-2026-73255.json').read_text())
        for version, label in [('7.21', 'vulnerable'), ('7.22', 'fixed')]:
            source = ROOT / '.cache/benchmarks' / f'mongoose-{version}'
            commit = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
            self.assertEqual(commit, metadata['versions'][label]['commit'])
            with (ROOT / '.cache' / f'mongoose-functions-{version}.csv').open(newline='') as file:
                functions = list(csv.DictReader(file))
            self.assertTrue(any(f['function_name'] == 'mg_ssi' and f['file'] == 'mongoose.c' for f in functions))

    def test_raw_query_and_known_fix_guard_comparison(self):
        self.assertEqual(counts('7.21'), (1, 4))
        self.assertEqual(counts('7.22'), (1, 4))
        self.assertEqual(counts('7.21-guarded'), (1, 4))
        self.assertEqual(counts('7.22-guarded'), (0, 0))

    def test_model_review_remains_advisory_and_supporting_evidence_is_grounded(self):
        from hashlib import sha256
        import sys
        sys.path.insert(0, str(ROOT / 'src'))
        from iot.context_validator import validate_review, collect_paths, add_supporting_context, verify_database_snapshot
        for version in ('7.21', '7.22'):
            report = json.loads((ROOT / '.cache/mongoose-analysis' / f'{version}-review-policy.json').read_text())
            sarif = (ROOT / '.cache/mongoose-analysis' / f'{version}.sarif').read_bytes()
            self.assertEqual(report['sarif_sha256'], sha256(sarif).hexdigest())
            self.assertEqual(len(report['reviews']), 4)
            self.assertTrue(all(r['policy_result']['effective_verdict'] == 'uncertain' for r in report['reviews']))
        report = json.loads((ROOT / '.cache/mongoose-analysis/7.22-review-with-guard.json').read_text())
        preview = json.loads((ROOT / '.cache/mongoose-analysis/7.22-review-with-guard-preview.json').read_text())
        source = ROOT / '.cache/benchmarks/mongoose-7.22'
        database = ROOT / '.cache/codeql/mongoose-7.22'
        sarif_sha, fresh = collect_paths(ROOT / '.cache/mongoose-analysis/7.22.sarif', source)
        add_supporting_context(fresh, source, ['mongoose.c:25510'])
        snapshot_sha = verify_database_snapshot(fresh, source, database)
        self.assertEqual(sarif_sha, preview['sarif_sha256'])
        self.assertEqual(snapshot_sha, preview['database_source_archive_sha256'])
        self.assertEqual(snapshot_sha, report['database_source_archive_sha256'])
        self.assertEqual(fresh, preview['entries'])
        entries = {item['id']: item for item in fresh}
        self.assertEqual(report['failed_count'], 0)
        self.assertEqual(len(report['reviews']), 4)
        for result in report['reviews']:
            self.assertEqual(result['review']['verdict'], 'not_vulnerable')
            self.assertEqual(result['policy_result']['effective_verdict'], 'uncertain')
            self.assertTrue(any(25510 <= evidence['line'] <= 25535 for evidence in result['review']['evidence']))
            self.assertEqual(validate_review(result['review'], entries[result['path_id']]), result['review'])

    def test_automatic_direct_callee_context_and_recorded_review(self):
        import sys
        sys.path.insert(0, str(ROOT / 'src'))
        from iot.context_validator import collect_paths, add_direct_callee_context, verify_database_snapshot, validate_review
        for version in ('7.21', '7.22'):
            base = ROOT / '.cache/mongoose-analysis'
            preview = json.loads((base / f'{version}-auto-callee-preview.json').read_text())
            report = json.loads((base / f'{version}-auto-callee-review.json').read_text())
            sha, entries = collect_paths(base / f'{version}.sarif', ROOT / f'.cache/benchmarks/mongoose-{version}')
            add_direct_callee_context(entries, ROOT / f'.cache/benchmarks/mongoose-{version}', base / f'{version}-direct-callees.csv')
            snapshot = verify_database_snapshot(entries, ROOT / f'.cache/benchmarks/mongoose-{version}', ROOT / f'.cache/codeql/mongoose-{version}')
            self.assertEqual(entries, preview['entries'])
            self.assertEqual((sha, snapshot), (report['sarif_sha256'], report['database_source_archive_sha256']))
            self.assertEqual(report['failed_count'], 0)
            self.assertEqual(len(report['reviews']), 4)
            indexed = {item['id']: item for item in entries}
            for review in report['reviews']:
                entry = indexed[review['path_id']]
                self.assertEqual(validate_review(review['review'], entry), review['review'])
                self.assertEqual(review['policy_result']['effective_verdict'], 'uncertain')
                callees = [c for c in entry['context'] if c.get('origin') == 'nearby_direct_callee']
                self.assertFalse(any(c.get('origin') == 'explicit_supporting_location' for c in entry['context']))
                if version == '7.22':
                    guard = next(c for c in callees if c['callee'] == 'mg_path_is_sane')
                    self.assertEqual((guard['lines'][0]['line'], guard['lines'][-1]['line']), (25510, 25524))
