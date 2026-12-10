import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import NoUsableSelection, classify, mock_response
from iot.type_evidence import TypeEvidence

CANDIDATES = {'iot_get_request_param': {0}, 'recv': {0, 1, 2, 3}, 'system': {0}}


class TypeEvidenceTests(unittest.TestCase):
    def write_calls(self, root, rows):
        path = root / 'calls.csv'
        with path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=['callee', 'argument_index', 'argument_base_type'])
            writer.writeheader()
            writer.writerows(rows)
        return path

    def test_model_command_sink_is_not_a_direct_path_sink(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_calls(Path(directory), [{'callee': 'system', 'argument_index': 0,
                                                       'argument_base_type': 'char'}])
            evidence = TypeEvidence(path)
            sink = next(s for s in json.loads(mock_response(CANDIDATES, 'CWE-78')) if s['function'] == 'system')
            sink['origin'] = 'llm'
            sink['cwe_ids'] = ['CWE-22']
            with self.assertRaisesRegex(ValueError, 'shell command string'):
                evidence.validate([sink], 'CWE-22')
            evidence.validate([sink], 'CWE-78')
            sink['origin'] = 'manual'
            evidence.validate([sink], 'CWE-22')

    def test_rejects_structure_buffer_and_prevents_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1,
                                             'argument_base_type': 'mg_http_message'}])
            evidence = TypeEvidence(calls)
            with self.assertRaisesRegex(ValueError, 'no observed character-buffer type'):
                classify(CANDIDATES, 'CWE-78', root / 'cache', attempts=1,
                         post_validate=evidence.validate, validation_identity=evidence.identity)
            self.assertFalse((root / 'cache').exists())

    def test_one_invalid_selection_is_dropped_instead_of_failing_the_classification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'char'},
                                            {'callee': 'system', 'argument_index': 0, 'argument_base_type': 'char'}])
            evidence = TypeEvidence(calls)
            def provider(candidates, cwe):
                specs = json.loads(mock_response(candidates, cwe))
                unknown = json.loads(json.dumps(next(s for s in specs if s['function'] == 'system')))
                unknown.update(id='x.unknown', function='not_called_here')
                deep = json.loads(json.dumps(next(s for s in specs if s['function'] == 'system')))
                deep['id'] = 'x.deep'
                deep['access']['indirection'] = 2
                return json.dumps(specs + [unknown, deep])
            with self.assertRaisesRegex(ValueError, 'observed direct call target'):
                classify(CANDIDATES, 'CWE-78', root / 'strict', provider=provider, attempts=1,
                         post_validate=evidence.validate, validation_identity=evidence.identity)
            specs, info = classify(CANDIDATES, 'CWE-78', root / 'cache', provider=provider, attempts=1,
                                   post_validate=evidence.validate, validation_identity=evidence.identity,
                                   post_prune=evidence.prune)
            self.assertEqual({s['function'] for s in specs}, {'iot_get_request_param', 'recv', 'system'})
            self.assertEqual([d['reason'] for d in info['dropped_specifications']],
                             ['function must be a named observed direct call target',
                              'unsupported indirection for selected CWE'])

    def test_prune_keeps_compatible_selections_and_reports_the_rest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'mg_http_message'},
                                            {'callee': 'system', 'argument_index': 0, 'argument_base_type': 'char'}])
            evidence = TypeEvidence(calls)
            specs, info = classify(CANDIDATES, 'CWE-78', root / 'cache', attempts=1, post_validate=evidence.validate,
                                   validation_identity=evidence.identity, post_prune=evidence.prune,
                                   allow_missing_source=True)
            self.assertNotIn('recv', {s['function'] for s in specs})
            self.assertIn('system', {s['function'] for s in specs})
            self.assertEqual([d['function'] for d in info['dropped_specifications']], ['recv'])
            self.assertIn('no observed character-buffer type', info['previous_errors'][0])

    def test_selection_with_nothing_usable_is_an_outcome_not_a_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = self.write_calls(root, [{'callee': 'system', 'argument_index': 0, 'argument_base_type': 'char'}])
            evidence = TypeEvidence(calls)
            def provider(candidates, cwe):
                unknown = next(s for s in json.loads(mock_response(CANDIDATES, 'CWE-78')) if s['function'] == 'system')
                unknown.update(id='x.unknown', function='not_called_here', cwe_ids=[cwe])
                return json.dumps([unknown])
            options = dict(provider=provider, attempts=2, post_validate=evidence.validate,
                           validation_identity=evidence.identity, post_prune=evidence.prune, allow_missing_source=True)
            # The query brings its own sinks: the analysis goes on without library specifications.
            specs, info = classify(CANDIDATES, 'CWE-122', root / 'builtin', allow_missing_sink=True, **options)
            self.assertEqual(specs, [])
            self.assertEqual([d['function'] for d in info['dropped_specifications']], ['not_called_here'])
            again, hit = classify(CANDIDATES, 'CWE-122', root / 'builtin', allow_missing_sink=True, **options)
            self.assertEqual((again, hit['cache']), ([], 'hit'))
            # No sink from anywhere: reported as such, with what was dropped.
            with self.assertRaises(NoUsableSelection) as caught:
                classify(CANDIDATES, 'CWE-78', root / 'none', **options)
            self.assertEqual([d['function'] for d in caught.exception.dropped], ['not_called_here'])
            # An answer that is not a selection list stays an ordinary failure.
            with self.assertRaises(ValueError) as failed:
                classify(CANDIDATES, 'CWE-78', root / 'broken', **{**options, 'provider': lambda c, w: 'not json'})
            self.assertNotIsInstance(failed.exception, NoUsableSelection)

    def test_missing_sink_is_retried_before_it_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            calls = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'char'}])
            evidence = TypeEvidence(calls)
            asked = []
            def provider(candidates, cwe):
                asked.append(cwe)
                source = next(s for s in json.loads(mock_response(CANDIDATES, 'CWE-78')) if s['role'] == 'source' and s['function'] == 'recv')
                source['cwe_ids'] = [cwe]
                return json.dumps([source])
            specs, info = classify(CANDIDATES, 'CWE-122', root / 'cache', provider=provider, attempts=2,
                                   post_validate=evidence.validate, validation_identity=evidence.identity,
                                   post_prune=evidence.prune, allow_missing_source=True, allow_missing_sink=True)
            self.assertEqual(len(asked), 2)
            self.assertEqual([s['function'] for s in specs], ['recv'])

    def test_mixed_or_missing_types_are_inconclusive(self):
        specs = json.loads(mock_response(CANDIDATES, 'CWE-78'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.write_calls(root, [
                {'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'mg_http_message'},
                {'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'char'},
                {'callee': 'system', 'argument_index': 0, 'argument_base_type': ''},
            ])
            TypeEvidence(path).validate(specs, 'CWE-78')

    def test_validation_identity_is_bound_to_calls_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'char'}])
            first = TypeEvidence(path)
            _, info = classify(CANDIDATES, 'CWE-78', root / 'cache',
                               post_validate=first.validate, validation_identity=first.identity)
            self.assertEqual(info['cache'], 'miss')
            path = self.write_calls(root, [{'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'void'}])
            second = TypeEvidence(path)
            _, info = classify(CANDIDATES, 'CWE-78', root / 'cache',
                               post_validate=second.validate, validation_identity=second.identity)
            self.assertEqual(info['cache'], 'miss')
            self.assertNotEqual(first.identity, second.identity)
            with self.assertRaisesRegex(ValueError, 'requires a cache identity'):
                classify(CANDIDATES, 'CWE-78', root / 'cache', post_validate=first.validate)

    def test_retry_uses_aggregated_type_feedback_and_caches_valid_response(self):
        from unittest.mock import patch
        from iot.deepseek import DeepSeekClassifier
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = self.write_calls(root, [
                {'callee': 'recv', 'argument_index': 1, 'argument_base_type': 'mg_http_message'},
                {'callee': 'recv', 'argument_index': 2, 'argument_base_type': 'char'},
            ])
            evidence = TypeEvidence(path)
            first = json.loads(mock_response(CANDIDATES, 'CWE-78'))
            for spec in first:
                spec['origin'] = 'llm'
            second = json.loads(json.dumps(first))
            next(s for s in second if s['function'] == 'recv')['access']['index'] = 2
            def response(specs):
                return {'model': 'deepseek-flash', 'usage': {'total_tokens': 10},
                        'choices': [{'finish_reason': 'stop', 'message': {
                            'content': json.dumps({'specifications': specs})}}]}
            requests = []
            def fake_request(key, body, timeout):
                requests.append(body)
                return response(first if len(requests) == 1 else second)
            provider = DeepSeekClassifier('dummy-key', [])
            with patch('iot.deepseek.request_json', side_effect=fake_request):
                specs, info = classify(CANDIDATES, 'CWE-78', root / 'cache', provider=provider,
                                       post_validate=evidence.validate, validation_identity=evidence.identity)
            self.assertEqual(info['attempts'], 2)
            self.assertEqual(next(s for s in specs if s['function'] == 'recv')['access']['index'], 2)
            followup = json.loads(requests[1]['messages'][1]['content'])
            self.assertIn('recv argument 1', followup['previous_validation_error'])
            self.assertIn('recv: 2', followup['previous_validation_error'])
            self.assertIn('not proof of source/sink role', followup['previous_validation_error'])
            self.assertEqual(provider.attempt_records[1]['validation_feedback'], followup['previous_validation_error'])
            self.assertEqual(len(list((root / 'cache').glob('*.json'))), 1)
