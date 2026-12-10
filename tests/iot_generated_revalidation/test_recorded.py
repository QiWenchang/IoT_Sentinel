"""Compare stored historical reruns and strict-depth fixture endpoints."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


def endpoints(path):
    doc = json.loads((ROOT / path).read_text())
    found = set()
    for run in doc['runs']:
        for result in run.get('results', []):
            for flow in result.get('codeFlows', []):
                for thread in flow['threadFlows']:
                    locations = [item['location']['physicalLocation'] for item in thread['locations']]
                    found.add(tuple((item['artifactLocation']['uri'], item['region']['startLine'])
                                    for item in (locations[0], locations[-1])))
    return found


class RevalidationTests(unittest.TestCase):
    def test_historical_forced_reruns_match_recorded_endpoints(self):
        for name, original, expected in [('mock-78', 'iot-mock-smoke', 2),
                                         ('deepseek-78', 'iot-deepseek-command', 2),
                                         ('mock-22', 'iot-path-mock-smoke', 1),
                                         ('deepseek-22', 'iot-deepseek-path', 1)]:
            with self.subTest(name=name):
                old = endpoints(f'.cache/{original}/results.sarif')
                rerun = endpoints(f'.cache/generated-revalidation-v1/{name}.sarif')
                self.assertEqual(len(old), expected)
                self.assertEqual(rerun, old)

    def test_strict_depth_fixture_endpoints_match_historical(self):
        for cwe, original in [('78', 'iot-mock-smoke'), ('22', 'iot-path-mock-smoke'),
                              ('122', 'iot-heap-mock-v1')]:
            with self.subTest(cwe=cwe):
                self.assertEqual(endpoints(f'.cache/generated-revalidation-v1/strict-{cwe}.sarif'),
                                 endpoints(f'.cache/{original}/results.sarif'))


if __name__ == '__main__':
    unittest.main()
