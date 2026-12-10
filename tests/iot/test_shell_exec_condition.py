import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.deepseek import DeepSeekClassifier
from iot.query_generator import generate
from iot.taint_spec import validate_specs


def shell_spec(origin='llm'):
    return {'id': 'shell.exec', 'function': 'execl', 'role': 'sink', 'cwe_ids': ['CWE-78'],
            'access': {'kind': 'argument', 'index': 3, 'direction': 'input', 'indirection': 1},
            'call_condition': 'shell_execl_dash_c', 'origin': origin, 'trust_boundary': 'unknown',
            'evidence': ['A literal shell is invoked with -c and its command is argument 3.'], 'confidence': 0.5}


class ShellExecConditionTests(unittest.TestCase):
    def test_only_supported_model_condition_is_accepted(self):
        candidates = {'execl': {0, 1, 2, 3, 4}}
        spec = shell_spec()
        self.assertEqual(validate_specs([spec], candidates, 'CWE-78', allow_missing_source=True), [spec])
        generic = {k: v for k, v in spec.items() if k != 'call_condition'}
        with self.assertRaisesRegex(ValueError, 'require the supported'):
            validate_specs([generic], candidates, 'CWE-78', allow_missing_source=True)
        generic['origin'] = 'manual'
        validate_specs([generic], candidates, 'CWE-78', allow_missing_source=True)
        for change in ({'call_condition': 'unknown'}, {'call_condition': None}, {'function': 'other'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_specs([{**spec, **change}], candidates, 'CWE-78', allow_missing_source=True)
        wrong_index = {**spec, 'access': {**spec['access'], 'index': 0}}
        with self.assertRaises(ValueError):
            validate_specs([wrong_index], candidates, 'CWE-78', allow_missing_source=True)

    def test_generated_query_keeps_condition_and_uses_fixed_shell_literals(self):
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder)
            query = generate([shell_spec()], {'execl': {0, 1, 2, 3, 4}}, 'CWE-78', p, argv_source=True).read_text()
            self.assertIn('call.getArgument(0).getUnconverted().(StringLiteral).getValue()', query)
            self.assertIn('call.getArgument(2).getUnconverted().(StringLiteral).getValue() = "-c"', query)
            self.assertEqual(json.loads((p / 'mapping.json').read_text())[0]['call_condition'], 'shell_execl_dash_c')
        body = DeepSeekClassifier('dummy', []).build_body({'execl': {0, 1, 2, 3, 4}}, 'CWE-78')
        self.assertIn('shell_execl_dash_c', body['messages'][0]['content'])


if __name__ == '__main__':
    unittest.main()
