import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import mock_response
from iot.query_generator import generate
from iot.taint_spec import validate_specs

CANDIDATES = {'recv': {0, 1, 2, 3}, 'iot_get_request_param': {0}, 'log_text': {0, 1}}


def spec(function, role, index, origin='manual'):
    return {'id': f'{function}.{role}', 'function': function, 'role': role, 'cwe_ids': ['CWE-134'],
            'access': {'kind': 'argument', 'index': index, 'direction': 'input' if role == 'sink' else 'output', 'indirection': 1},
            'origin': origin, 'evidence': ['fixture'], 'confidence': 1.0,
            'trust_boundary': 'network' if role == 'source' else 'not_applicable'}


class FormatStringTests(unittest.TestCase):
    def test_sources_alone_are_a_valid_specification(self):
        specs = validate_specs([spec('recv', 'source', 1)], CANDIDATES, 'CWE-134')
        self.assertEqual([s['function'] for s in specs], ['recv'])
        self.assertEqual(validate_specs([], CANDIDATES, 'CWE-134', allow_missing_source=True), [])
        with self.assertRaises(ValueError):
            validate_specs([], CANDIDATES, 'CWE-134')
        with self.assertRaisesRegex(ValueError, 'at least one source and one sink'):
            validate_specs([spec('log_text', 'sink', 1)], CANDIDATES, 'CWE-134')
        with self.assertRaisesRegex(ValueError, 'unsupported indirection'):
            bad = spec('recv', 'source', 1)
            bad['access']['indirection'] = 2
            validate_specs([bad], CANDIDATES, 'CWE-134')

    def test_other_weaknesses_still_need_a_sink(self):
        other = spec('recv', 'source', 1)
        other['cwe_ids'] = ['CWE-78']
        with self.assertRaisesRegex(ValueError, 'at least one source and one sink'):
            validate_specs([other], CANDIDATES, 'CWE-78')

    def test_query_has_the_built_in_format_sink(self):
        with tempfile.TemporaryDirectory() as directory:
            query = generate([spec('recv', 'source', 1), spec('log_text', 'sink', 1)], CANDIDATES, 'CWE-134', directory).read_text()
            self.assertIn('import semmle.code.cpp.commons.Printf', query)
            self.assertIn('FormattingFunctionCall call', query)
            self.assertIn('call.getArgument(call.getFormatParameterIndex())', query)
            self.assertIn('hasGlobalName("log_text")', query)
            self.assertIn('@id iot/cpp-candidate-format-string', query)
            self.assertIn('external/cwe/cwe-134', query)
            mapping = json.loads((Path(directory) / 'mapping.json').read_text())
            self.assertIn('builtin.format.argument', {m['id'] for m in mapping})

    def test_mock_classifier_returns_sources_only(self):
        specs = validate_specs(json.loads(mock_response(CANDIDATES, 'CWE-134')), CANDIDATES, 'CWE-134')
        self.assertEqual({s['role'] for s in specs}, {'source'})


if __name__ == '__main__':
    unittest.main()
