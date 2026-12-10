"""Compare actual seed and mock-generated CodeQL paths, not just query text."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def endpoints(result):
    found = set()
    for finding in result['findings']:
        for path in finding['paths']:
            if not path:
                raise AssertionError('finding has an empty path')
            def location(node):
                return (node.get('artifactLocation', {}).get('uri'), node.get('region', {}).get('startLine'))
            found.add((location(path[0]), location(path[-1])))
    return found


class MockPipelineTests(unittest.TestCase):
    def test_generated_paths_match_manual_seed(self):
        seed = json.loads((ROOT / '.cache/iot-smoke/results.json').read_text())
        mock = json.loads((ROOT / '.cache/iot-mock-smoke/results.json').read_text())
        self.assertEqual(mock['spec_mode'], 'mock')
        self.assertEqual(mock['cwe'], seed['cwe'])
        self.assertEqual(len(seed['findings']), 2)
        self.assertEqual(endpoints(mock), endpoints(seed))
        specs = json.loads((ROOT / '.cache/iot-mock-smoke/specifications.json').read_text())
        self.assertEqual({s['function'] for s in specs}, {'iot_get_request_param', 'recv', 'system'})
        self.assertTrue(all(s['origin'] == 'mock' for s in specs))
        mapping = json.loads((ROOT / '.cache/iot-mock-smoke/generated/mapping.json').read_text())
        self.assertEqual(len(mapping), len(specs))
        self.assertTrue(all(entry['mapped'] for entry in mapping))

    def test_generated_path_traversal_matches_manual_seed(self):
        seed = json.loads((ROOT / '.cache/iot-path-smoke/results.json').read_text())
        mock = json.loads((ROOT / '.cache/iot-path-mock-smoke/results.json').read_text())
        self.assertEqual(mock['spec_mode'], 'mock')
        self.assertEqual(mock['cwe'], 'CWE-22')
        self.assertEqual(len(seed['findings']), 1)
        self.assertEqual(endpoints(mock), endpoints(seed))
        specs = json.loads((ROOT / '.cache/iot-path-mock-smoke/specifications.json').read_text())
        self.assertEqual({s['function'] for s in specs}, {'iot_get_request_param', 'fopen'})
        self.assertTrue(all(s['origin'] == 'mock' for s in specs))
        mapping = json.loads((ROOT / '.cache/iot-path-mock-smoke/generated/mapping.json').read_text())
        self.assertEqual(len(mapping), len(specs))
        self.assertTrue(all(entry['mapped'] for entry in mapping))
