"""Checks over recorded CodeQL callback-taint fixture artifacts."""
import csv
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / '.cache/callback-taint-eval-v1'


def read_csv(name):
    with (RESULTS / name).open(newline='', encoding='utf-8') as source:
        return list(csv.DictReader(source))


def read_sarif(name):
    return json.loads((RESULTS / name).read_text(encoding='utf-8'))


class CallbackTaintTests(unittest.TestCase):
    def test_local_summary_separates_copy_from_constant(self):
        summaries = read_csv('fixture-summaries.csv')
        self.assertEqual([(r['callback'], r['input_index'], r['output_index']) for r in summaries],
                         [('copy_callback', '0', '1')])
        edges = read_csv('fixture-edges.csv')
        self.assertEqual([(r['call_line'], r['callback'], r['input_index'], r['output_index']) for r in edges],
                         [('21', 'copy_callback', '0', '1')])

    def test_evidenced_path_has_correct_source_and_sink(self):
        results = read_sarif('fixture-evidenced.sarif')['runs'][0]['results']
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]['locations'][0]['physicalLocation']['region']['startLine'], 22)
        paths = [thread['locations'] for flow in results[0]['codeFlows'] for thread in flow['threadFlows']]
        self.assertEqual(len(paths), 1)
        self.assertEqual(paths[0][0]['location']['physicalLocation']['region']['startLine'], 33)
        self.assertEqual(paths[0][-1]['location']['physicalLocation']['region']['startLine'], 22)
        self.assertNotEqual(results[0]['locations'][0]['physicalLocation']['region']['startLine'], 28)

    def test_unmodeled_baseline_has_no_path(self):
        self.assertEqual(read_sarif('fixture-unmodeled.sarif')['runs'][0]['results'], [])


if __name__ == '__main__':
    unittest.main()
