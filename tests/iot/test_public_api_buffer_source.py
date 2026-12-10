import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.deepseek import DeepSeekClassifier
from iot.query_generator import generate


def shell_spec():
    return {'id': 'shell.execl', 'function': 'execl', 'role': 'sink', 'cwe_ids': ['CWE-78'],
            'access': {'kind': 'argument', 'index': 3, 'direction': 'input', 'indirection': 1},
            'call_condition': 'shell_execl_dash_c', 'origin': 'manual', 'trust_boundary': 'unknown',
            'evidence': ['A literal shell is invoked with -c and its command is argument 3.'], 'confidence': 0.5}


class PublicApiBufferSourceTests(unittest.TestCase):
    def test_generation_and_input_scope(self):
        candidates = {'execl': {0, 1, 2, 3, 4}}
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            query = generate([shell_spec()], candidates, 'CWE-78', p, public_api_buffer_source=True).read_text()
            self.assertIn('publicApiBufferParameter(entry, parameter)', query)
            self.assertIn('node.asParameter(1) = parameter', query)
            self.assertIn('@precision low', query)
            model = json.loads((p / 'public-api-buffer-model.json').read_text())
            self.assertEqual(model['library_sha256'], hashlib.sha256((p / 'PublicApiBuffer.qll').read_bytes()).hexdigest())
            self.assertIn('not established', model['warning'])
            with self.assertRaises(ValueError):
                generate([shell_spec()], candidates, 'CWE-78', p, public_api_buffer_source=True, callback_buffer_source=True)
            with self.assertRaises(ValueError):
                generate([shell_spec()], candidates, 'CWE-122', p, public_api_buffer_source=True)
            generate([shell_spec()], candidates, 'CWE-78', p, argv_source=True)
            self.assertFalse((p / 'PublicApiBuffer.qll').exists())

    def test_request_identity_and_mode_checks(self):
        provider = DeepSeekClassifier('dummy', [], public_api_buffer_source=True)
        self.assertEqual(provider.cache_identity['additional_source'], 'public-api-string-v1')
        data = json.loads(provider.build_body({'execl': {0, 1, 2, 3}}, 'CWE-78')['messages'][1]['content'])
        self.assertIn('input control and sanitization are unknown', data['additional_source_model'])
        with self.assertRaises(ValueError):
            provider.build_body({'memcpy': {0, 1, 2}}, 'CWE-122')
        with self.assertRaises(ValueError):
            DeepSeekClassifier('dummy', [], public_api_buffer_source=True, argv_source=True)


if __name__ == '__main__':
    unittest.main()
