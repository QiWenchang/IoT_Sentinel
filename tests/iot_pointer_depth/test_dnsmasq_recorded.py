"""Recorded manually designated dnsmasq experiment; not a vulnerability verdict."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def read(name):
    path = ROOT / f'.cache/dnsmasq-cursor-mayflow-v1/{name}.sarif'
    return json.loads(path.read_text())['runs'][0]['results']


class DnsmasqCursorTests(unittest.TestCase):
    def test_manifest_rerun_binds_persistent_query_and_reports_provenance(self):
        report = json.loads((ROOT / '.cache/iot-cve-cursor-execute-v1/report.json').read_text())
        cases = {case['id']: case for case in report['cases']}
        for name, count, paths in [('dnsmasq-cursor-before', 4, 16), ('dnsmasq-cursor-after', 0, 0)]:
            with self.subTest(name=name):
                case = cases[name]
                self.assertEqual(case['execution']['status'], 'succeeded')
                self.assertEqual(case['sarif_origin'], 'current_execution')
                self.assertEqual(case['provenance']['status'], 'verified')
                self.assertEqual(case['observed']['result_count'], count)
                self.assertEqual(case['observed']['path_count'], paths)

    def test_recorded_cursor_flow_includes_selected_copy_site(self):
        before, after = read('before'), read('after')
        self.assertEqual(len(before), 4)
        self.assertEqual(len(after), 0)
        by_line = {r['locations'][0]['physicalLocation']['region']['startLine']: r for r in before}
        self.assertIn(261, by_line)
        paths = [{(n['location']['physicalLocation']['artifactLocation']['uri'],
                   n['location']['physicalLocation']['region']['startLine']) for n in f['locations']}
                 for c in by_line[261]['codeFlows'] for f in c['threadFlows']]
        self.assertTrue(any({('src/dnssec.c', 250), ('src/dnssec.c', 257),
                             ('src/dnssec.c', 261)} <= path for path in paths))

    def test_recorded_model_format_improved_but_source_missing(self):
        old = json.loads((ROOT / '.cache/dnsmasq-25683-depth2-model-v1/unvalidated-response.json').read_text())
        new_dir = ROOT / '.cache/dnsmasq-25683-explicit-schema-v1'
        new = json.loads((new_dir / 'unvalidated-response.json').read_text())
        self.assertTrue(any(s['access']['kind'] == 'index' for s in old))
        self.assertTrue(all(s['access']['kind'] in ('argument', 'return') for s in new))
        self.assertFalse(any(s['role'] == 'source' for s in new))
        self.assertIn('at least one source and one sink are required', (new_dir / 'diagnostic-error.txt').read_text())
        self.assertFalse((new_dir / 'validated-specifications.json').exists())


if __name__ == '__main__':
    unittest.main()
