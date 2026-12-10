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


class CallbackBufferSourceTests(unittest.TestCase):
    def test_sink_only_query_is_distinct_low_precision_and_reproducible(self):
        for cwe, sink in [('CWE-22', 'fopen'), ('CWE-78', 'system')]:
            with self.subTest(cwe=cwe), tempfile.TemporaryDirectory() as folder:
                output = Path(folder)
                candidates = {sink: {0, 1} if sink == 'fopen' else {0}}
                specs = json.loads(mock_response(candidates, cwe))
                query = generate(specs, candidates, cwe, output, callback_buffer_source=True).read_text()
                self.assertIn('callbackBufferParameter(entry, parameter)', query)
                self.assertIn('node.asParameter(1) = parameter', query)
                self.assertIn('-callback-buffer-source', query)
                self.assertIn('@precision low', query)
                self.assertNotIn('@security-severity', query)
                model = json.loads((output / 'callback-buffer-model.json').read_text())
                self.assertEqual(model['library_sha256'], hashlib.sha256((output / 'CallbackBuffer.qll').read_bytes()).hexdigest())
                self.assertIn('not established', model['warning'])
                with self.assertRaises(ValueError):
                    generate(specs, candidates, 'CWE-122', output, callback_buffer_source=True)
                with self.assertRaises(ValueError):
                    generate(specs, candidates, cwe, output, callback_buffer_source=True, argv_source=True)
                with self.assertRaises(ValueError):
                    generate(specs, candidates, cwe, output, callback_buffer_source='yes')
                generate(specs, candidates, cwe, output, argv_source=True)
                self.assertFalse((output / 'callback-buffer-model.json').exists())
                self.assertFalse((output / 'CallbackBuffer.qll').exists())

    def test_request_cache_identity_and_incompatible_modes(self):
        provider = DeepSeekClassifier('dummy', [], callback_buffer_source=True)
        self.assertEqual(provider.cache_identity['additional_source'], 'address-taken-string-v1')
        data = json.loads(provider.build_body({'system': {0}}, 'CWE-78')['messages'][1]['content'])
        self.assertIn('Dispatch, input control and sanitization are unknown', data['additional_source_model'])
        with self.assertRaises(ValueError):
            provider.build_body({'memcpy': {0, 1, 2}}, 'CWE-122')
        with self.assertRaises(ValueError):
            DeepSeekClassifier('dummy', [], callback_buffer_source=True, argv_source=True)

    def test_source_can_be_combined_with_optional_callback_propagation(self):
        candidates = {'fopen': {0, 1}}
        specs = json.loads(mock_response(candidates, 'CWE-22'))
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            query = generate(specs, candidates, 'CWE-22', output,
                             callback_buffer_source=True, callback_evidence=True).read_text()
            self.assertIn('import CallbackBuffer', query)
            self.assertIn('import CallbackEvidenceExtended', query)
            self.assertIn('evidencedCallbackStep(input, output)', query)
            self.assertTrue((output / 'callback-model.json').exists())
            self.assertTrue((output / 'callback-buffer-model.json').exists())


if __name__ == '__main__':
    unittest.main()
