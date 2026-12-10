"""Behavior and safety checks for the offline multi-case runner."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.benchmark import inspect_case, markdown_report, read_manifest, read_sarif, run_cases, within_workspace


def sarif(result_count=1, path_count=1):
    result = {'ruleId': 'candidate/test', 'codeFlows': [{'threadFlows': [
        {'locations': [{'location': {}}, {'location': {}}]} for _ in range(path_count)]}]}
    return {'version': '2.1.0', 'runs': [{'results': [copy.deepcopy(result) for _ in range(result_count)]}]}


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        (self.root / 'db').mkdir()
        (self.root / 'db/codeql-database.yml').write_text('name: test\n')
        with ZipFile(self.root / 'db/src.zip', 'w') as archive:
            archive.writestr('a.c', 'void f(void) {}\n')
        (self.root / 'query.ql').write_text('select 1\n')
        (self.root / 'old.sarif').write_text(json.dumps(sarif()))
        self.case = {'id': 'case-1', 'project': 'test-project', 'cve': 'CVE-2020-1234', 'cwe': 'CWE-22',
                     'version': '1.0', 'database': 'db', 'query': 'query.ql', 'sarif': 'old.sarif',
                     'analysis_kind': 'manually_targeted', 'expected': {'result_count': 1, 'path_count': 1}}
        self.manifest = self.root / 'manifest.json'

    def write_manifest(self, cases):
        self.manifest.write_text(json.dumps({'schema_version': 1, 'cases': cases}))

    def test_pass_missing_unlabeled_and_failed_are_distinct(self):
        self.assertEqual(inspect_case(self.root, self.case, self.root / 'old.sarif')['status'], 'passed')
        unknown = {**self.case, 'expected': {}}
        self.assertEqual(inspect_case(self.root, unknown, self.root / 'old.sarif')['status'], 'unlabeled')
        bad = {**self.case, 'expected': {'path_count': 2}}
        self.assertEqual(inspect_case(self.root, bad, self.root / 'old.sarif')['status'], 'failed')
        missing = {**self.case, 'database': 'missing-db'}
        item = inspect_case(self.root, missing, self.root / 'old.sarif')
        self.assertEqual(item['status'], 'missing')
        self.assertEqual(item['observed']['result_count'], 1)
        self.assertEqual(item['sarif_origin'], 'unverified_existing')
        self.assertEqual(item['provenance']['status'], 'unverified')

    def test_reject_invalid_sarif_and_failed_invocation(self):
        bad = self.root / 'bad.sarif'
        for value in ({'version': '2.1.0', 'runs': [{}]},
                      {'version': '2.1.0', 'runs': [{'results': [], 'invocations': [{'executionSuccessful': False}]}]},
                      {'version': '2.1.0', 'runs': [{'results': [{'codeFlows': [{'threadFlows': [{'locations': []}]}]}]}]}):
            bad.write_text(json.dumps(value))
            self.assertEqual(inspect_case(self.root, self.case, bad)['status'], 'error')

    def test_manifest_rejects_duplicate_ids_escapes_and_bad_counts(self):
        variants = [
            [self.case, self.case],
            [{**self.case, 'id': 'bad;touch-pwn'}],
            [{**self.case, 'query': '../outside.ql'}],
            [{**self.case, 'sarif': '/tmp/outside.sarif'}],
            [{**self.case, 'expected': {'result_count': True}}],
            [{**self.case, 'expected': {'result_count': -1}}],
            [{**self.case, 'commit': 'bad'}],
        ]
        for cases in variants:
            self.write_manifest(cases)
            with self.assertRaises(ValueError):
                read_manifest(self.manifest, self.root)

    def test_symlink_escape_is_rejected(self):
        (self.root / 'outside').symlink_to('/tmp', target_is_directory=True)
        with self.assertRaises(ValueError):
            within_workspace(self.root, 'outside/example.sarif')

    def test_execution_uses_new_output_and_never_old_sarif(self):
        before = (self.root / 'old.sarif').read_bytes()
        def successful(cmd, **kwargs):
            self.assertIsInstance(cmd, list)
            self.assertNotIn('shell', kwargs)
            self.assertIn('--rerun', cmd)
            Path(cmd[cmd.index('--output') + 1]).write_text(json.dumps(sarif(0, 0)))
            return type('Proc', (), {'returncode': 0})()
        with patch('iot.benchmark.subprocess.run', side_effect=successful):
            report = run_cases(self.root, [self.case], self.root / 'new', execute=True, codeql=Path('/tmp/codeql'))
        case = report['cases'][0]
        self.assertEqual(case['status'], 'failed')
        self.assertEqual(case['execution']['status'], 'succeeded')
        self.assertEqual(case['sarif_origin'], 'current_execution')
        self.assertEqual(case['observed']['result_count'], 0)
        self.assertEqual((self.root / 'old.sarif').read_bytes(), before)
        self.assertTrue((self.root / 'new/logs/case-1.log').is_file())
        with self.assertRaises(FileExistsError):
            run_cases(self.root, [self.case], self.root / 'new')

    def test_failed_execution_does_not_use_partial_or_old_sarif(self):
        def failed(cmd, **kwargs):
            Path(cmd[cmd.index('--output') + 1]).write_text(json.dumps(sarif()))
            return type('Proc', (), {'returncode': 7})()
        with patch('iot.benchmark.subprocess.run', side_effect=failed):
            item = run_cases(self.root, [self.case], self.root / 'failed', execute=True, codeql=Path('/tmp/codeql'))['cases'][0]
        self.assertEqual(item['status'], 'error')
        self.assertEqual(item['execution']['exit_code'], 7)
        self.assertIsNone(item['observed'])
        self.assertEqual(item['sarif_origin'], 'none')

    def test_missing_execution_input_does_not_reuse_old_sarif(self):
        case = {**self.case, 'database': 'missing-db'}
        with patch('iot.benchmark.subprocess.run', side_effect=AssertionError('should not execute')):
            item = run_cases(self.root, [case], self.root / 'missing', execute=True, codeql=Path('/tmp/codeql'))['cases'][0]
        self.assertEqual(item['execution']['status'], 'missing_input')
        self.assertEqual(item['status'], 'missing')
        self.assertIsNone(item['observed'])

    def test_source_verification_is_separate_from_sarif_origin(self):
        (self.root / 'source').mkdir()
        case = {**self.case, 'source_root': 'source', 'commit': 'a' * 40}
        proof = {'status': 'verified', 'files_checked': 1, 'errors': [], 'coverage': 'partial'}
        with patch('iot.provenance.verify_source_snapshot', return_value=proof) as verify:
            item = inspect_case(self.root, case, self.root / 'old.sarif')
        verify.assert_called_once()
        self.assertEqual(item['provenance']['status'], 'verified')
        self.assertEqual(item['sarif_origin'], 'unverified_existing')

    def test_report_escapes_table_content_and_output_not_in_database(self):
        report = run_cases(self.root, [{**self.case, 'project': 'name | injected'}], self.root / 'report')
        self.assertIn('name \\| injected', markdown_report(report))
        with self.assertRaises(ValueError):
            run_cases(self.root, [self.case], self.root / 'db/subdir')

    def test_parallel_execution_serializes_shared_database_and_preserves_case_order(self):
        import shutil
        shutil.copytree(self.root / 'db', self.root / 'db2')
        first = {**self.case, 'id': 'first'}
        second = {**self.case, 'id': 'second'}
        third = {**self.case, 'id': 'third', 'database': 'db2'}
        active, first_seen = set(), set()
        lock, rendezvous = threading.Lock(), threading.Barrier(2)
        def execute(cmd, **kwargs):
            database = cmd[-2]
            with lock:
                self.assertNotIn(database, active)
                active.add(database)
                first_for_db = database not in first_seen
                first_seen.add(database)
            if first_for_db:
                rendezvous.wait(timeout=5)
            Path(cmd[cmd.index('--output') + 1]).write_text(json.dumps(sarif()))
            with lock:
                active.remove(database)
            return type('Proc', (), {'returncode': 0})()
        with patch('iot.benchmark.subprocess.run', side_effect=execute):
            report = run_cases(self.root, [first, second, third], self.root / 'parallel',
                               execute=True, codeql=Path('/tmp/codeql'), jobs=2)
        self.assertEqual([case['id'] for case in report['cases']], ['first', 'second', 'third'])
        self.assertTrue(all(case['status'] == 'passed' for case in report['cases']))


if __name__ == '__main__':
    unittest.main()
