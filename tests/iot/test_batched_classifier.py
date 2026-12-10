import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from iot.api_classifier import classify, mock_response
from iot.batched_classifier import classify_batches, plan_batches
from iot.deepseek import DeepSeekClassifier, focused_context
from iot.taint_spec import validate_specs


class BatchedClassificationTests(unittest.TestCase):
    def test_plan_is_deterministic_complete_and_limited_before_requests(self):
        candidates = {'system': {0}, 'unused': {0}, 'iot_get_request_param': {0}}
        plan = plan_batches(candidates, 1, 3)
        self.assertEqual([list(batch) for batch in plan], [['iot_get_request_param'], ['system'], ['unused']])
        self.assertEqual({k: v for batch in plan for k, v in batch.items()}, candidates)
        with self.assertRaisesRegex(ValueError, 'no request was sent'):
            plan_batches(candidates, 1, 2)
        for size in (0, 257, True):
            with self.assertRaises(ValueError):
                plan_batches(candidates, size, 3)

    def test_partial_validation_does_not_weaken_final_validation(self):
        candidates = {'system': {0}}
        sink = json.loads(mock_response(candidates, 'CWE-78'))
        self.assertEqual(validate_specs([], candidates, 'CWE-78', allow_partial=True), [])
        self.assertEqual(validate_specs(sink, candidates, 'CWE-78', allow_partial=True), sink)
        with self.assertRaises(ValueError):
            validate_specs(sink, candidates, 'CWE-78')
        invalid = [{**sink[0], 'function': 'not_observed'}]
        with self.assertRaises(ValueError):
            validate_specs(invalid, candidates, 'CWE-78', allow_partial=True)

    def test_complete_aggregate_and_partial_cache_are_separate(self):
        batches = plan_batches({'system': {0}, 'unused': {0}, 'iot_get_request_param': {0}}, 1, 3)
        def provider_factory(_):
            def provider(candidates, cwe):
                values = json.loads(mock_response(candidates, cwe))
                for value in values:
                    value['id'] = 'shared'
                return json.dumps(values)
            return provider
        progress = []
        with tempfile.TemporaryDirectory() as folder:
            specs, info = classify_batches(batches, 'CWE-78', folder, provider_factory,
                on_batch=lambda records, attempts: progress.append((len(records), len(attempts))))
            self.assertTrue(info['complete'])
            self.assertEqual([s['id'] for s in specs], ['batch.001.shared', 'batch.002.shared'])
            self.assertEqual({s['role'] for s in specs}, {'source', 'sink'})
            self.assertEqual(progress, [(1, 0), (2, 0), (3, 0)])
            second, cached = classify_batches(batches, 'CWE-78', folder, provider_factory)
            self.assertEqual(second, specs)
            self.assertTrue(all(r['metadata']['cache'] == 'hit' for r in cached['batches']))

    def test_failed_batch_and_incomplete_aggregate_fail_closed(self):
        batches = plan_batches({'system': {0}, 'unused': {0}}, 1, 2)
        progress = []
        def factory(batch):
            if 'unused' in batch:
                return lambda *_: '{invalid json'
            return mock_response
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, 'classification failed'):
                classify_batches(batches, 'CWE-78', folder, factory,
                    on_batch=lambda records, attempts: progress.append(list(records)))
            self.assertEqual([r['status'] for r in progress[-1]], ['succeeded', 'failed'])
            with self.assertRaisesRegex(ValueError, 'at least one source'):
                classify_batches(batches, 'CWE-78', folder, lambda _: mock_response,
                    on_batch=lambda records, attempts: progress.append(list(records)))
            self.assertEqual(progress[-1][-1]['status'], 'aggregate_failed')

    def test_batch_context_and_prompt_are_scoped(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'a.c').write_text('system(command);\n')
            (root / 'b.c').write_text('fopen(path, mode);\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index\na.c,1,system,0\nb.c,1,fopen,0\n')
            (root / 'functions.csv').write_text('file,line\nb.c,1\n')
            context = focused_context(root, root / 'calls.csv', root / 'functions.csv', candidate_names={'system'})
            self.assertIn('system(command)', json.dumps(context))
            self.assertNotIn('fopen(path', json.dumps(context))
            provider = DeepSeekClassifier('dummy', context, partial_classification=True)
            request = json.loads(provider.build_body({'system': {0}}, 'CWE-78')['messages'][1]['content'])
            self.assertIn('empty specifications', request['batch_instruction'])
            self.assertEqual(provider.cache_identity['classification_scope'], 'partial-candidate-batch-v2')

    def test_third_attempt_receives_both_prior_validation_errors(self):
        class Provider:
            cache_identity = {'provider': 'test-feedback'}
            def __init__(self):
                self.feedback = None
                self.seen = []
            def set_validation_feedback(self, feedback):
                self.feedback = feedback
            def __call__(self, candidates, cwe):
                self.seen.append(self.feedback)
                specs = json.loads(mock_response(candidates, cwe))
                if len(self.seen) == 1:
                    return '{bad'
                if len(self.seen) == 2:
                    specs[0]['access']['index'] = 9
                return json.dumps(specs)
        provider = Provider()
        with tempfile.TemporaryDirectory() as folder:
            specs, info = classify({'system': {0}}, 'CWE-78', folder, provider=provider,
                                   attempts=3, allow_partial=True)
        self.assertEqual(info['attempts'], 3)
        self.assertEqual(specs[0]['function'], 'system')
        self.assertIn('Expecting property name', provider.seen[2])
        self.assertIn('argument index was not observed', provider.seen[2])


if __name__ == '__main__':
    unittest.main()
