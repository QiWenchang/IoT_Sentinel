import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.entry_preflight import check_source_calls


class EntryPreflightTests(unittest.TestCase):
    def test_distinct_calls_and_multiline_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'calls.csv'
            with path.open('w', newline='') as stream:
                writer = csv.writer(stream)
                writer.writerow(['callee', 'file', 'line', 'argument_index', 'argument'])
                writer.writerow(['recv', 'api.c', 12, 0, 'fd'])
                writer.writerow(['recv', 'api.c', 12, 1, 'buffer\ncontinued'])
                writer.writerow(['recv', 'api.c', 24, 0, 'fd'])
                writer.writerow(['recvfrom', 'api.c', 32, 0, 'fd'])
            report = check_source_calls(path)
            self.assertEqual(report['status'], 'observed')
            self.assertEqual(report['distinct_direct_call_locations'], 2)
            self.assertEqual(report['locations_with_required_argument'], 1)
            self.assertEqual(report['inventory_argument_rows'], 4)
            self.assertEqual(check_source_calls(path, 'fopen')['status'], 'not_observed')
            self.assertEqual(check_source_calls(path, 'recvfrom')['status'], 'not_observed')
            self.assertEqual(check_source_calls(path, 'recvfrom', 0)['status'], 'observed')

    def test_invalid_input_is_not_a_missing_source(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'calls.csv'
            for contents in ('bad,header\nx,y\n',
                             'callee,file,line,argument_index\nrecv,a.c,no,0\n',
                             'callee,file,line,argument_index\nrecv,a.c,1,-1\n',
                             'callee,file,line,argument_index\nrecv,a.c,1,0,extra\n'):
                path.write_text(contents)
                with self.subTest(contents=contents), self.assertRaises(ValueError):
                    check_source_calls(path)
            with self.assertRaises(ValueError):
                check_source_calls(path, 'bad-name')

    def test_cli_exit_status_distinguishes_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'calls.csv'
            command = [sys.executable, str(ROOT / 'scripts/preflight_iot_source.py'), '--calls', str(path)]
            path.write_text('callee,file,line,argument_index\nrecv,a.c,10,1\n')
            observed = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(observed.returncode, 0)
            self.assertEqual(json.loads(observed.stdout)['status'], 'observed')
            path.write_text('callee,file,line,argument_index\nrecv,a.c,10,0\n')
            missing = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 2)
            self.assertEqual(json.loads(missing.stdout)['status'], 'not_observed')
            path.write_text('not,a,valid,header\n')
            invalid = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 1)


if __name__ == '__main__':
    unittest.main()
