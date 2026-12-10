import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import classify, mock_response
from iot.query_generator import generate
from iot.taint_spec import validate_specs

CANDIDATES = {'iot_get_request_param': {0}, 'recv': {0, 1, 2, 3}, 'system': {0}}


class SpecificationTests(unittest.TestCase):
    def setUp(self):
        self.specs = json.loads(mock_response(CANDIDATES, 'CWE-78'))

    def test_valid_mock_specs_and_generated_query(self):
        valid = validate_specs(self.specs, CANDIDATES, 'CWE-78')
        self.assertEqual(len(valid), 3)
        with tempfile.TemporaryDirectory() as directory:
            query = generate(valid, CANDIDATES, 'CWE-78', directory)
            contents = query.read_text()
            self.assertIn('node.asDefiningArgument(1) = call.getArgument(1)', contents)
            self.assertIn('node.asIndirectExpr(1) = call.getArgument(0)', contents)
            self.assertEqual(len(json.loads((Path(directory) / 'mapping.json').read_text())), 3)

    def test_llm_cannot_promote_format_operation_to_input_source(self):
        specs = copy.deepcopy(self.specs)
        source = next(s for s in specs if s['function'] == 'recv')
        source['function'] = 'snprintf'
        source['origin'] = 'llm'
        source['access']['index'] = 0
        with self.assertRaisesRegex(ValueError, 'propagation'):
            validate_specs(specs, {**CANDIDATES, 'snprintf': {0, 1, 2}}, 'CWE-78')
        # Explicit manual intermediate assumptions remain possible.
        source['origin'] = 'manual'
        validate_specs(specs, {**CANDIDATES, 'snprintf': {0, 1, 2}}, 'CWE-78')

    def test_nested_network_buffer_sources_are_not_flat_pointer_accesses(self):
        for name in ('recvmsg', 'recvmmsg'):
            specs = copy.deepcopy(self.specs)
            next(s for s in specs if s['function'] == 'recv')['function'] = name
            candidates = {**CANDIDATES, name: {0, 1, 2}}
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, 'nested-field'):
                validate_specs(specs, candidates, 'CWE-78')

    def test_invalid_specs_rejected(self):
        cases = []
        invalid = copy.deepcopy(self.specs)
        next(s for s in invalid if s['function'] == 'recv')['access']['index'] = 99
        cases.append(invalid)
        invalid = copy.deepcopy(self.specs)
        invalid[0]['function'] = 'system") or any()'
        cases.append(invalid)
        invalid = copy.deepcopy(self.specs)
        invalid[0]['access']['direction'] = 'input'
        cases.append(invalid)
        invalid = copy.deepcopy(self.specs)
        invalid.append(copy.deepcopy(invalid[0]))
        cases.append(invalid)
        invalid = copy.deepcopy(self.specs)
        invalid[0]['trust_boundary'] = 'verified-safe'
        cases.append(invalid)
        invalid = copy.deepcopy(self.specs)
        invalid[0]['unrecognized'] = 'field'
        cases.append(invalid)
        for case in cases:
            with self.subTest(case=case), self.assertRaises(ValueError):
                validate_specs(case, CANDIDATES, 'CWE-78')

    def test_invalid_spec_never_generates_query(self):
        invalid = copy.deepcopy(self.specs)
        next(s for s in invalid if s['function'] == 'recv')['access']['index'] = 99
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                generate(invalid, CANDIDATES, 'CWE-78', directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_scalar_copy_length_spec_and_invalid_scalar_output_argument(self):
        candidates = {'iot_get_request_length': {0}, 'recv': {0, 1, 2, 3}, 'memcpy': {0, 1, 2}}
        specs = json.loads(mock_response(candidates, 'CWE-122'))
        with tempfile.TemporaryDirectory() as directory:
            query = generate(specs, candidates, 'CWE-122', directory).read_text()
            self.assertIn('node.asExpr() = call\n', query)
            self.assertIn('node.asExpr() = call.getArgument(2)', query)
            self.assertIn('node.asDefiningArgument(1) = call.getArgument(1)', query)
        invalid = copy.deepcopy(specs)
        next(s for s in invalid if s['function'] == 'recv')['access']['indirection'] = 0
        with self.assertRaisesRegex(ValueError, 'output arguments require'):
            validate_specs(invalid, candidates, 'CWE-122')

    def test_exact_second_indirection_is_rendered_and_three_is_rejected(self):
        candidates = {'iot_get_request_length': {0}, 'recv': {0, 1, 2, 3}, 'memcpy': {0, 1, 2}}
        specs = json.loads(mock_response(candidates, 'CWE-122'))
        source = next(s for s in specs if s['function'] == 'recv')
        source['access']['indirection'] = 2
        with tempfile.TemporaryDirectory() as directory:
            query = generate(specs, candidates, 'CWE-122', directory).read_text()
            self.assertIn('node.asDefiningArgument(2) = call.getArgument(1)', query)
            self.assertNotIn('node.asDefiningArgument() = call.getArgument(1)', query)
        source['access']['indirection'] = 3
        with self.assertRaisesRegex(ValueError, 'unsupported indirection'):
            validate_specs(specs, candidates, 'CWE-122')

    def test_scalar_return_sources_work_for_command_and_path_rules(self):
        for cwe in ('CWE-22', 'CWE-78'):
            specs = copy.deepcopy(self.specs)
            source = next(s for s in specs if s['function'] == 'iot_get_request_param')
            source['access']['indirection'] = 0
            for spec in specs:
                spec['cwe_ids'] = [cwe]
            with self.subTest(cwe=cwe), tempfile.TemporaryDirectory() as directory:
                query = generate(specs, CANDIDATES, cwe, directory).read_text()
                self.assertIn('node.asExpr() = call\n', query)

    def test_other_cwes_still_reject_direct_scalar_access(self):
        invalid = copy.deepcopy(self.specs)
        next(s for s in invalid if s['function'] == 'system')['access']['indirection'] = 0
        with self.assertRaisesRegex(ValueError, 'unsupported indirection'):
            validate_specs(invalid, CANDIDATES, 'CWE-78')

    def test_classifier_retries_and_cache(self):
        calls = []
        def provider(candidates, cwe):
            calls.append(1)
            return 'not json' if len(calls) == 1 else mock_response(candidates, cwe)
        with tempfile.TemporaryDirectory() as directory:
            first, info = classify(CANDIDATES, 'CWE-78', directory, provider=provider)
            self.assertEqual(info['attempts'], 2)
            self.assertEqual(len(info['previous_errors']), 1)
            second, cached = classify(CANDIDATES, 'CWE-78', directory, provider=provider)
            self.assertEqual(first, second)
            self.assertEqual(cached['cache'], 'hit')
            self.assertEqual(len(calls), 2)

    def test_no_library_selection_is_valid_only_where_the_query_has_its_own_sinks(self):
        with self.assertRaisesRegex(ValueError, 'nonempty spec list'):
            validate_specs([], CANDIDATES, 'CWE-122', allow_missing_source=True)
        with self.assertRaisesRegex(ValueError, 'nonempty spec list'):
            validate_specs([], CANDIDATES, 'CWE-122', allow_missing_sink=True)
        self.assertEqual(validate_specs([], CANDIDATES, 'CWE-122', allow_missing_source=True, allow_missing_sink=True), [])
        with tempfile.TemporaryDirectory() as directory:
            query = generate([], CANDIDATES, 'CWE-122', directory, memory_sinks=True, iot_models=True)
            self.assertIn('hasGlobalName', query.read_text())
            # the command class has its own sink (input of a started process) only with the device models
            command = generate([], CANDIDATES, 'CWE-78', Path(directory) / 'command', iot_models=True)
            self.assertIn('"_popen"', command.read_text())
            with self.assertRaisesRegex(ValueError, 'nonempty spec list'):
                generate([], CANDIDATES, 'CWE-78', Path(directory) / 'plain')

    def test_read_class_shares_the_scalar_length_rules_of_the_write_class(self):
        sink = {'id': 'r', 'function': 'memcpy', 'role': 'sink', 'cwe_ids': ['CWE-125'],
                'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'origin': 'llm',
                'evidence': ['reads that many bytes'], 'confidence': 0.8, 'trust_boundary': 'not_applicable'}
        self.assertEqual(validate_specs([sink], {'memcpy': {0, 1, 2}}, 'CWE-125', allow_missing_source=True), [sink])
        with self.assertRaisesRegex(ValueError, 'exactly the selected CWE'):
            validate_specs([sink], {'memcpy': {0, 1, 2}}, 'CWE-122', allow_missing_source=True)
        pointer = {**sink, 'access': {**sink['access'], 'index': 1, 'indirection': 1}}
        with self.assertRaisesRegex(ValueError, 'scalar length, count or offset'):
            validate_specs([pointer], {'memcpy': {0, 1, 2}}, 'CWE-125', allow_missing_source=True)
        with self.assertRaisesRegex(ValueError, 'unsupported indirection'):
            validate_specs([{**sink, 'cwe_ids': ['CWE-78']}], {'memcpy': {0, 1, 2}}, 'CWE-78', allow_missing_source=True)

    def test_classifier_failure_does_not_cache_invalid_data(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'failed after 2 attempts'):
                classify(CANDIDATES, 'CWE-78', directory, provider=lambda *_: '{bad json')
            self.assertEqual(list(Path(directory).iterdir()), [])
