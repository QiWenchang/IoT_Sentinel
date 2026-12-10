"""Check native runner failure isolation and same-database serialization."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('native_runner', ROOT / 'scripts/run_iot_native_baseline.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class NativeRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.db = self.root / 'db'
        self.db.mkdir()
        (self.db / 'codeql-database.yml').write_text('db: test\n')
        (self.db / 'src.zip').write_bytes(b'placeholder archive')
        self.codeql = self.root / 'bundle/codeql'
        self.codeql.parent.mkdir()
        self.codeql.write_text('placeholder')
        pack = self.codeql.parent / 'qlpacks/codeql/cpp-queries/1.5.1'
        query = pack / runner.QUERIES['CWE-22'][0]
        query.parent.mkdir(parents=True)
        query.write_text('placeholder')
        case = {'id': 'one', 'project': 'test', 'family': 'test', 'cve': 'CVE-2020-1234', 'cwe': 'CWE-22', 'split': 'development',
                'versions': {v: {'database': 'db', 'source_root': 'source', 'commit': 'a' * 40} for v in ('before', 'after')}}
        (self.root / 'catalog.json').write_text(json.dumps({'schema_version': 1, 'cases': [case]}))

    def call(self, fake_run, output='output'):
        args = ['run_iot_native_baseline', '--catalog', 'catalog.json', '--output', output, '--codeql', str(self.codeql), '--jobs', '2']
        with patch.object(runner, 'ROOT', self.root), patch.object(sys, 'argv', args), patch.object(runner.subprocess, 'run', side_effect=fake_run), contextlib.redirect_stdout(io.StringIO()):
            status = runner.main()
        return status, json.loads((self.root / output / 'runs.json').read_text())['methods']['native_codeql']

    def test_failure_does_not_promote_partial_sarif_to_success(self):
        def fail(cmd, **kwargs):
            Path(cmd[cmd.index('--output') + 1]).write_text('{}')
            return type('Proc', (), {'returncode': 2})()
        status, records = self.call(fail)
        self.assertEqual(status, 2)
        self.assertTrue(all(r['status'] == 'failed' and r['sarif'] is None for r in records))

    def test_same_database_runs_serially_and_returns_two_results(self):
        import threading
        import time
        lock, active = threading.Lock(), set()
        def run(cmd, **kwargs):
            db = cmd[-2]
            with lock:
                if db in active:
                    raise AssertionError('concurrent query on the same database')
                active.add(db)
            time.sleep(.02)
            Path(cmd[cmd.index('--output') + 1]).write_text(json.dumps({'version': '2.1.0', 'runs': [{'results': []}]}))
            with lock:
                active.remove(db)
            return type('Proc', (), {'returncode': 0})()
        status, records = self.call(run)
        self.assertEqual(status, 0)
        self.assertEqual([r['status'] for r in records], ['succeeded', 'succeeded'])

if __name__ == '__main__':
    unittest.main()
