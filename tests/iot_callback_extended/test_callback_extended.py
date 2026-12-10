"""Checks recorded experiments and explicit limitations, not a precision benchmark."""
import csv
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / '.cache'


def csv_rows(relative):
    with (CACHE / relative).open(newline='', encoding='utf-8') as source:
        return list(csv.DictReader(source))


def results(relative):
    return json.loads((CACHE / relative).read_text(encoding='utf-8'))['runs'][0]['results']


def sink_lines(rows):
    return sorted(r['locations'][0]['physicalLocation']['region']['startLine'] for r in rows)


class ExtendedCallbackTests(unittest.TestCase):
    def test_cross_function_summary_adds_helper_and_preserves_fixed_control(self):
        local = csv_rows('callback-extended-v1/local-summaries.csv')
        cross = csv_rows('callback-extended-v1/cross-summaries.csv')
        self.assertEqual({r['callback'] for r in local}, {'direct_copy'})
        self.assertEqual({r['callback'] for r in cross}, {'direct_copy', 'wrapped_copy'})
        self.assertTrue(all((r['input_index'], r['output_index']) == ('0', '1') for r in cross))

    def test_field_assignment_and_helper_add_expected_paths(self):
        self.assertEqual(results('callback-extended-v1/baseline.sarif'), [])
        paths = results('callback-extended-v1/extended.sarif')
        self.assertEqual(sink_lines(paths), [31, 37])
        edges = csv_rows('callback-extended-v1/extended-edges.csv')
        self.assertEqual({(r['call_line'], r['callback']) for r in edges},
                         {('30', 'wrapped_copy'), ('36', 'direct_copy')})
        self.assertEqual(sink_lines(results('callback-extended-v1/reaching.sarif')), [31, 37])
        self.assertEqual(sink_lines(results('callback-taint-eval-v1/reaching.sarif')), [22])

    def test_overwrite_experiment_and_uncertain_controls(self):
        self.assertEqual(sink_lines(results('callback-overwrite-v1/before.sarif')), [22])
        self.assertEqual(results('callback-overwrite-v1/reaching.sarif'), [])
        self.assertEqual(sink_lines(results('callback-uncertain-v1/reaching.sarif')), [21, 26])

    def test_overwrite_pruning_has_known_false_negative_and_is_not_a_safety_verdict(self):
        self.assertEqual(sink_lines(results('callback-callee-mutation-v1/extended.sarif')), [21])
        self.assertEqual(results('callback-callee-mutation-v1/reaching.sarif'), [])

    def test_callback_set_by_callee_is_a_new_candidate(self):
        self.assertEqual(results('callback-set-in-callee-v1/baseline.sarif'), [])
        self.assertEqual(sink_lines(results('callback-set-in-callee-v1/aware.sarif')), [20])

    def test_mutation_aware_model_preserves_previous_candidates(self):
        self.assertEqual(sink_lines(results('callback-extended-v1/aware.sarif')), [31, 37])
        self.assertEqual(sink_lines(results('callback-taint-eval-v1/aware.sarif')), [22])
        self.assertEqual(sink_lines(results('callback-callee-mutation-v1/aware.sarif')), [21])
        self.assertEqual(sink_lines(results('callback-overwrite-v1/aware.sarif')), [22])

    def test_real_project_extended_query_preserves_candidate_endpoints(self):
        for version in ('1.14', '1.15'):
            old = results(f'callback-taint-eval-v1/civet-{version}-evidenced.sarif')
            extended = results(f'callback-extended-v1/civet-{version}-extended.sarif')
            self.assertEqual(sink_lines(extended), sink_lines(old))
            self.assertEqual(len(extended), 3)
            self.assertEqual(sum(len(flow['threadFlows']) for row in extended for flow in row['codeFlows']), 6)


if __name__ == '__main__':
    unittest.main()
