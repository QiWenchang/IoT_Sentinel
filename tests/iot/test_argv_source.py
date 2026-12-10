"""Conditional command-line sources must remain explicit and fail closed."""
import copy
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


class ArgvSourceTests(unittest.TestCase):
    def setUp(self):
        self.candidates = {'system': {0}, 'fopen': {0, 1}}
        self.sink = json.loads(mock_response(self.candidates, 'CWE-78'))

    def test_sink_only_requires_explicit_conditional_source(self):
        with self.assertRaisesRegex(ValueError, 'source and one sink'):
            validate_specs(self.sink, self.candidates, 'CWE-78')
        self.assertEqual(validate_specs(self.sink, self.candidates, 'CWE-78', allow_missing_source=True), self.sink)
        with self.assertRaises(ValueError):
            validate_specs([], self.candidates, 'CWE-78', allow_missing_source=True)
        source_only = copy.deepcopy(self.sink)
        source_only[0]['role'] = 'source'
        source_only[0]['access']['direction'] = 'output'
        with self.assertRaises(ValueError):
            validate_specs(source_only, self.candidates, 'CWE-78', allow_missing_source=True)

    def test_generated_query_is_explicitly_marked_and_limited(self):
        with tempfile.TemporaryDirectory() as directory:
            query = generate(self.sink, self.candidates, 'CWE-78', directory, argv_source=True).read_text()
            self.assertIn('asParameter(2)', query)
            self.assertIn('hasGlobalName("main")', query)
            self.assertIn('getPointerIndirectionLevel() = 2', query)
            self.assertIn('-argv-source', query)
            self.assertIn('@precision low', query)
            self.assertNotIn('@security-severity', query)
            mapping = json.loads((Path(directory) / 'mapping.json').read_text())
            self.assertIn('builtin.main.argv', {item['id'] for item in mapping})
            with self.assertRaises(ValueError):
                generate(self.sink, self.candidates, 'CWE-122', directory, argv_source=True)

    def test_cache_and_request_are_separated_by_source_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            _, info = classify(self.candidates, 'CWE-78', directory, allow_missing_source=True)
            self.assertEqual(info['cache'], 'miss')
            with self.assertRaises(ValueError):
                classify(self.candidates, 'CWE-78', directory, attempts=1)
            self.assertEqual(len(list(Path(directory).glob('*.json'))), 1)
        plain = DeepSeekClassifier('dummy', []).build_body(self.candidates, 'CWE-78')
        modeled = DeepSeekClassifier('dummy', [], argv_source=True).build_body(self.candidates, 'CWE-78')
        self.assertNotIn('additional_source_model', json.loads(plain['messages'][1]['content']))
        self.assertIn('additional_source_model', json.loads(modeled['messages'][1]['content']))

if __name__ == '__main__':
    unittest.main()
