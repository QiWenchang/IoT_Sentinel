"""Independent case identity, split, path matching and failure handling."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.evaluation import evaluate, load_catalog, load_labels, score_sarif


def location(file, line, base='%SRCROOT%'):
    return {'physicalLocation': {'artifactLocation': {'uri': file, 'uriBaseId': base}, 'region': {'startLine': line}}}


def sarif(path_locations, primary=None):
    result = {'locations': [primary] if primary else [], 'codeFlows': [{'threadFlows': [
        {'locations': [{'location': loc} for loc in path_locations]}]}]}
    return {'version': '2.1.0', 'runs': [{'results': [result]}]}


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.case = {'id': 'one', 'project': 'Example', 'family': 'family-a', 'cve': 'CVE-2020-1234', 'cwe': 'CWE-22', 'split': 'development', 'versions': {
            'before': {'database': 'db-before', 'source_root': 'src-before', 'commit': 'a' * 40},
            'after': {'database': 'db-after', 'source_root': 'src-after', 'commit': 'b' * 40}}}
        self.regions = [{'file': 'src/target.c', 'start_line': 5, 'end_line': 8}]
        self.labels = {'one': {'regions': self.regions, 'basis': 'patch function'}}
        self.file = self.root / 'result.sarif'
        self.file.write_text(json.dumps(sarif([location('src/target.c', 6)])))

    def catalog(self, cases):
        p = self.root / 'catalog.json'
        p.write_text(json.dumps({'schema_version': 1, 'cases': cases}))
        return load_catalog(p, self.root)

    def test_split_rejects_same_family_and_duplicate_cve(self):
        second = copy.deepcopy(self.case)
        second.update(id='two', cve='CVE-2021-5678', split='holdout', family=' FAMILY-A ')
        with self.assertRaisesRegex(ValueError, 'family overlaps'):
            self.catalog([self.case, second])
        second.update(family='other', cve=self.case['cve'])
        with self.assertRaisesRegex(ValueError, 'duplicate CVE'):
            self.catalog([self.case, second])
        second['cve'] = 'CVE-2021-5678'
        with self.assertRaisesRegex(ValueError, 'project overlaps'):
            self.catalog([self.case, second])
        second['project'] = 'Different project'
        self.assertEqual(len(self.catalog([self.case, second])), 2)

    def test_match_requires_path_not_primary_location(self):
        self.file.write_text(json.dumps(sarif([location('src/other.c', 6)], location('src/target.c', 6))))
        self.assertFalse(score_sarif(self.file, self.regions)['location_match'])
        self.file.write_text(json.dumps(sarif([location('src/target.c', 6)])))
        self.assertTrue(score_sarif(self.file, self.regions)['location_match'])

    def test_uri_escape_or_different_source_base_does_not_match(self):
        for file, base in [('src/../src/target.c', '%SRCROOT%'), ('file:///src/target.c', '%SRCROOT%'), ('src/target.c', '%OTHER%')]:
            self.file.write_text(json.dumps(sarif([location(file, 6, base)])))
            self.assertFalse(score_sarif(self.file, self.regions)['location_match'])

    def test_location_only_result_is_not_a_path_miss(self):
        doc = {'version': '2.1.0', 'runs': [{'results': [{'locations': [location('src/target.c', 6)]}]}]}
        self.file.write_text(json.dumps(doc))
        scored = score_sarif(self.file, self.regions)
        self.assertIsNone(scored['location_match'])
        self.assertTrue(scored['primary_location_match'])
        self.assertEqual(scored['location_only_results'], 1)

    def test_missing_failed_and_fixed_results_are_not_misses(self):
        runs = {'test': [
            {'case_id': 'one', 'version': 'before', 'status': 'failed', 'sarif': 'result.sarif', 'origin': 'current_execution'},
            {'case_id': 'one', 'version': 'after', 'status': 'succeeded', 'sarif': 'result.sarif', 'origin': 'historical_unverified'}]}
        rows = evaluate([self.case], self.labels, runs, self.root)
        self.assertIsNone(rows[0]['observed'])
        self.assertEqual(rows[0]['status'], 'failed')
        self.assertIsNone(rows[1]['observed']['location_match'])
        missing = evaluate([self.case], self.labels, {'test': []}, self.root)
        self.assertTrue(all(r['status'] == 'not_run' and r['observed'] is None for r in missing))

    def test_success_with_missing_or_malformed_sarif_is_invalid(self):
        row = {'case_id': 'one', 'version': 'before', 'status': 'succeeded', 'sarif': 'missing.sarif', 'origin': 'current_execution'}
        self.assertEqual(evaluate([self.case], self.labels, {'m': [row]}, self.root)[0]['status'], 'invalid_evidence')
        self.file.write_text('{}')
        row['sarif'] = 'result.sarif'
        self.assertEqual(evaluate([self.case], self.labels, {'m': [row]}, self.root)[0]['status'], 'invalid_evidence')

    def test_no_label_produces_unknown_not_miss(self):
        row = {'case_id': 'one', 'version': 'before', 'status': 'succeeded', 'sarif': 'result.sarif', 'origin': 'historical_unverified'}
        result = evaluate([self.case], {}, {'m': [row]}, self.root)[0]
        self.assertIsNone(result['observed']['location_match'])

    def test_label_validates_exact_relative_paths_and_unknown_case(self):
        path = self.root / 'labels.json'
        self.labels['one']['regions'][0]['file'] = '../target.c'
        path.write_text(json.dumps({'schema_version': 1, 'labels': self.labels}))
        with self.assertRaises(ValueError):
            load_labels(path, [self.case])
        path.write_text(json.dumps({'schema_version': 1, 'labels': {'unknown': {}}}))
        with self.assertRaises(ValueError):
            load_labels(path, [self.case])

    def test_duplicate_run_is_rejected(self):
        row = {'case_id': 'one', 'version': 'before', 'status': 'succeeded', 'sarif': 'result.sarif', 'origin': 'current_execution'}
        with self.assertRaises(ValueError):
            evaluate([self.case], self.labels, {'m': [row, row]}, self.root)

if __name__ == '__main__':
    unittest.main()
