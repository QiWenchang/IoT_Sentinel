import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import mock_response
from iot.deepseek import DeepSeekClassifier
from iot.query_generator import generate


class CallbackSizeSourceTests(unittest.TestCase):
    def setUp(self):
        self.candidates = {'memcpy': {0, 1, 2}}
        self.sinks = json.loads(mock_response(self.candidates, 'CWE-122'))

    def test_conditional_source_query_is_low_precision_and_reproducible(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            query = generate(self.sinks, self.candidates, 'CWE-122', output, callback_size_source=True).read_text()
            self.assertIn('callbackSizeParameter(entry, parameter)', query)
            self.assertIn('node.asParameter(0) = parameter', query)
            self.assertIn('-callback-size-source', query)
            self.assertIn('@precision low', query)
            model = json.loads((output / 'callback-size-model.json').read_text())
            self.assertEqual(model['library_sha256'], hashlib.sha256((output / 'CallbackSize.qll').read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                generate(self.sinks, self.candidates, 'CWE-22', output, callback_size_source=True)
            with self.assertRaises(ValueError):
                generate(self.sinks, self.candidates, 'CWE-122', output, callback_size_source=True, public_api_source=True)

    def test_request_and_cache_identity_explain_uncertain_dispatch(self):
        provider = DeepSeekClassifier('dummy', [], callback_size_source=True)
        self.assertEqual(provider.cache_identity['additional_source'], 'address-taken-integer-v1')
        data = json.loads(provider.build_body(self.candidates, 'CWE-122')['messages'][1]['content'])
        self.assertIn('Dispatch, input control and heap bounds are unknown', data['additional_source_model'])
        with self.assertRaises(ValueError):
            provider.build_body(self.candidates, 'CWE-22')
        with self.assertRaises(ValueError):
            DeepSeekClassifier('dummy', [], callback_size_source=True, public_api_source=True)


if __name__ == '__main__':
    unittest.main()
