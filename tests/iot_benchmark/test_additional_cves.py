"""Checks recorded WPA and BusyBox experiments; not accuracy or exploit tests."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.provenance import verify_source_snapshot


def results(path):
    return json.loads((ROOT / path).read_text())['runs'][0]['results']


def counts(rows):
    return len(rows), sum(len(f['threadFlows']) for r in rows for f in r.get('codeFlows', []))


class AdditionalCveTests(unittest.TestCase):
    def test_dnsmasq_pointer_difference_case(self):
        before = 'a2a7e040b128a8ec369ba8f22beca2705435b85b'
        after = '4e96a4be685c9e4445f6ee79ad0b36b9119b502a'
        for label, commit in [('before', before), ('after', after)]:
            source = ROOT / f'.cache/benchmarks/dnsmasq-25683-{label}'
            database = ROOT / f'.cache/codeql/dnsmasq-25683-{label}'
            provenance = verify_source_snapshot(source, database, commit)
            self.assertEqual(provenance['status'], 'verified')
            self.assertGreaterEqual(provenance['files_checked'], 2)
        parent = subprocess.check_output(['git', '-C', str(ROOT / '.cache/benchmarks/dnsmasq-25683-after'),
                                          'rev-parse', 'HEAD^'], text=True).strip()
        self.assertEqual(parent, before)
        prior = results('.cache/dnsmasq-25683-analysis/before.sarif')
        self.assertEqual(counts(prior), (2, 8))
        self.assertEqual(counts(results('.cache/dnsmasq-25683-analysis/after.sarif')), (0, 0))
        endpoints = {(r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                      r['locations'][0]['physicalLocation']['region']['startLine']) for r in prior}
        self.assertEqual(endpoints, {('src/dnssec.c', 240), ('src/dnssec.c', 261)})

    def test_wpa_pre_and_post_patch_sources_and_candidates(self):
        pre = '376e1c49a92868fb0f2785ff01da2f5954341474'
        fixed = '772e12cfed81754a9fd890be7bc77bc602a549b5'
        for label, commit in [('vulnerable', pre), ('fixed', fixed)]:
            source = ROOT / f'.cache/benchmarks/wpa-2014-{label}'
            database = ROOT / f'.cache/codeql/wpa-cve-2014-3686-{label}'
            provenance = verify_source_snapshot(source, database, commit)
            self.assertEqual(provenance['status'], 'verified')
            self.assertGreaterEqual(provenance['files_checked'], 3)
        parent = subprocess.check_output(['git', '-C', str(ROOT / '.cache/benchmarks/wpa-2014-fixed'),
                                          'rev-parse', 'HEAD^'], text=True).strip()
        self.assertEqual(parent, pre)
        before = results('.cache/wpa-cve-2014-3686-analysis/vulnerable.sarif')
        after = results('.cache/wpa-cve-2014-3686-analysis/fixed.sarif')
        self.assertEqual(counts(before), (2, 7))
        self.assertEqual(counts(after), (0, 0))
        endpoints = {(r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
                      r['locations'][0]['physicalLocation']['region']['startLine']) for r in before}
        self.assertEqual(endpoints, {('hostapd/hostapd_cli.c', 257), ('wpa_supplicant/wpa_cli.c', 3168)})

    def test_busybox_config_and_known_unverified_provenance(self):
        pre = 'fc466720b5e8611f485bc574c0114d5037525f92'
        fixed = '9a8796436b9b0641e13480811902ea2ac57881d3'
        subprocess.run([sys.executable, str(ROOT / 'benchmarks/busybox_39810_config.py'),
                        '--before', str(ROOT / '.cache/benchmarks/busybox-39810-before'),
                        '--after', str(ROOT / '.cache/benchmarks/busybox-39810-after'), '--check'],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        for label, commit in [('before', pre), ('after', fixed)]:
            source = ROOT / f'.cache/benchmarks/busybox-39810-{label}'
            database = ROOT / f'.cache/codeql/busybox-39810-{label}'
            proof = verify_source_snapshot(source, database, commit)
            self.assertEqual(proof['status'], 'unverified')
            self.assertGreaterEqual(proof['files_checked'], 2)
            self.assertIn('iot-analysis-config.h', proof['untracked_archived_files'])
        self.assertEqual(counts(results('.cache/busybox-39810/before.sarif')), (1, 2))
        self.assertEqual(counts(results('.cache/busybox-39810/after.sarif')), (1, 4))


if __name__ == '__main__':
    unittest.main()
