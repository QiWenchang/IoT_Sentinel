"""Compare actual DeepSeek-derived results to the manual fixture baselines."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def endpoints(report):
    output = set()
    for finding in report['findings']:
        for path in finding['paths']:
            if not path:
                raise AssertionError('empty flow path')
            def location(node):
                return node.get('artifactLocation', {}).get('uri'), node.get('region', {}).get('startLine')
            output.add((location(path[0]), location(path[-1])))
    return output


class ActualDeepSeekTests(unittest.TestCase):
    def check_case(self, baseline_dir, model_dir, cwe, count, expected):
        base = json.loads((ROOT / '.cache' / baseline_dir / 'results.json').read_text())
        root = ROOT / '.cache' / model_dir
        actual = json.loads((root / 'results.json').read_text())
        sarif = json.loads((root / 'results.sarif').read_text())
        specs = json.loads((root / 'specifications.json').read_text())
        classification = json.loads((root / 'classification.json').read_text())
        self.assertEqual(actual['spec_mode'], 'deepseek')
        self.assertEqual(actual['cwe'], cwe)
        self.assertEqual(sarif['version'], '2.1.0')
        self.assertEqual(classification['classifier'], 'deepseek')
        self.assertEqual(classification['model'], 'deepseek-flash')
        self.assertTrue(all(item['origin'] == 'llm' for item in specs))
        self.assertEqual({(s['function'], s['role']) for s in specs}, expected)
        self.assertEqual(len(base['findings']), count)
        self.assertEqual(len(actual['findings']), count)
        self.assertEqual(endpoints(actual), endpoints(base))

    def test_cwe_78(self):
        self.check_case('iot-smoke', 'iot-deepseek-command', 'CWE-78', 2,
                        {('iot_get_request_param', 'source'), ('recv', 'source'), ('system', 'sink')})

    def test_cwe_22(self):
        self.check_case('iot-path-smoke', 'iot-deepseek-path', 'CWE-22', 1,
                        {('iot_get_request_param', 'source'), ('fopen', 'sink')})
