"""Conditional public API sources must be explicit, bounded and reproducible."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import classify, mock_response
from iot.deepseek import DeepSeekClassifier
from iot.query_generator import generate
from iot.taint_spec import validate_specs


class PublicApiSourceTests(unittest.TestCase):
    def setUp(self):
        self.candidates = {'memcpy': {0, 1, 2}}
        self.sinks = json.loads(mock_response(self.candidates, 'CWE-122'))

    def test_conditional_source_is_required_for_sink_only_specifications(self):
        with self.assertRaises(ValueError):
            validate_specs(self.sinks, self.candidates, 'CWE-122')
        self.assertEqual(validate_specs(self.sinks, self.candidates, 'CWE-122', allow_missing_source=True), self.sinks)
        with self.assertRaises(ValueError):
            validate_specs([], self.candidates, 'CWE-122', allow_missing_source=True)

    def test_generated_rule_is_labeled_and_copies_the_model(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            query = generate(self.sinks, self.candidates, 'CWE-122', output, public_api_source=True).read_text()
            self.assertIn('import PublicApiSize', query)
            self.assertIn('publicApiSizeParameter(entry, parameter)', query)
            self.assertIn('node.asParameter(0) = parameter', query)
            self.assertIn('-public-api-source', query)
            self.assertIn('@precision low', query)
            model = json.loads((output / 'public-api-model.json').read_text())
            self.assertEqual(model['library_sha256'], hashlib.sha256((output / 'PublicApiSize.qll').read_bytes()).hexdigest())
            self.assertIn('External control', model['warning'])
            with self.assertRaises(ValueError):
                generate(self.sinks, self.candidates, 'CWE-78', output, public_api_source=True)

    def test_reused_output_does_not_keep_a_previous_model(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            generate(self.sinks, self.candidates, 'CWE-122', output, public_api_source=True)
            self.assertTrue((output / 'public-api-model.json').exists())
            other_candidates = {'system': {0}}
            other_sinks = json.loads(mock_response(other_candidates, 'CWE-78'))
            generate(other_sinks, other_candidates, 'CWE-78', output, argv_source=True)
            self.assertFalse((output / 'public-api-model.json').exists())
            self.assertFalse((output / 'PublicApiSize.qll').exists())
            self.assertTrue((output / 'argv-model.json').exists())

    def test_requests_and_cache_separate_conditional_sources(self):
        provider = DeepSeekClassifier('dummy', [], public_api_source=True)
        data = json.loads(provider.build_body(self.candidates, 'CWE-122')['messages'][1]['content'])
        self.assertIn('integer parameters', data['additional_source_model'])
        self.assertEqual(provider.cache_identity['additional_source'], 'public-api-integer-v1')
        with self.assertRaises(ValueError):
            provider.build_body(self.candidates, 'CWE-22')
        with self.assertRaises(ValueError):
            DeepSeekClassifier('dummy', [], argv_source=True, public_api_source=True)
        with tempfile.TemporaryDirectory() as folder:
            _, info = classify(self.candidates, 'CWE-122', folder, allow_missing_source=True)
            self.assertEqual(info['cache'], 'miss')
            with self.assertRaises(ValueError):
                classify(self.candidates, 'CWE-122', folder, attempts=1)


if __name__ == '__main__':
    unittest.main()
