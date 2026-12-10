"""Opt-in barriers: the sanitizer role and the generated barrier predicates. Needs no CodeQL."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.query_generator import generate
from iot.taint_spec import validate_specs
from iot.deepseek import DeepSeekClassifier

CANDIDATES = {'recv': {0, 1, 2, 3}, 'fopen': {0, 1}, 'clean_path': {0}, 'memcpy': {0, 1, 2}, 'get_len': set(),
              'snprintf': {0, 1, 2}}


def spec(ident, function, role, access, cwe='CWE-22'):
    return {'id': ident, 'function': function, 'role': role, 'cwe_ids': [cwe], 'access': access, 'origin': 'llm',
            'evidence': ['observed'], 'confidence': 0.9,
            'trust_boundary': 'network' if role == 'source' else 'not_applicable'}


SOURCE = spec('src', 'recv', 'source', {'kind': 'argument', 'index': 1, 'direction': 'output', 'indirection': 1})
SINK = spec('snk', 'fopen', 'sink', {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1})
CLEAN = spec('san', 'clean_path', 'sanitizer', {'kind': 'argument', 'index': 0, 'direction': 'output', 'indirection': 1})


class SanitizerSchemaTests(unittest.TestCase):
    def test_sanitizer_requires_barrier_mode(self):
        with self.assertRaisesRegex(ValueError, 'require the barrier mode'):
            validate_specs([SOURCE, SINK, CLEAN], CANDIDATES, 'CWE-22')
        roles = [s['role'] for s in validate_specs([SOURCE, SINK, CLEAN], CANDIDATES, 'CWE-22', allow_sanitizer=True)]
        self.assertEqual(sorted(roles), ['sanitizer', 'sink', 'source'])

    def test_sanitizer_does_not_replace_a_source_or_sink(self):
        with self.assertRaisesRegex(ValueError, 'at least one source and one sink'):
            validate_specs([SINK, CLEAN], CANDIDATES, 'CWE-22', allow_sanitizer=True)
        with self.assertRaisesRegex(ValueError, 'at least one source and one sink'):
            validate_specs([SOURCE, CLEAN], CANDIDATES, 'CWE-22', allow_sanitizer=True)

    def test_sanitizer_shape_is_restricted(self):
        bad = [
            {**CLEAN, 'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}},
            {**CLEAN, 'access': {'kind': 'return', 'direction': 'output', 'indirection': 1}},
            {**CLEAN, 'access': {'kind': 'argument', 'index': 3, 'direction': 'output', 'indirection': 1}},
            {**CLEAN, 'function': 'snprintf'},
            {**CLEAN, 'function': 'not_observed'},
        ]
        for item in bad:
            with self.assertRaises(ValueError, msg=item):
                validate_specs([SOURCE, SINK, item], CANDIDATES, 'CWE-22', allow_sanitizer=True)

    def test_sanitizer_is_not_supported_for_copy_length(self):
        source = spec('src', 'get_len', 'source', {'kind': 'return', 'direction': 'output', 'indirection': 0}, 'CWE-122')
        sink = spec('snk', 'memcpy', 'sink', {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'CWE-122')
        clean = {**CLEAN, 'cwe_ids': ['CWE-122']}
        with self.assertRaisesRegex(ValueError, 'only for CWE-22 and CWE-78'):
            validate_specs([source, sink, clean], CANDIDATES, 'CWE-122', allow_sanitizer=True)


class BarrierGeneratorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)

    def test_default_query_has_no_barrier(self):
        query = generate([SOURCE, SINK], CANDIDATES, 'CWE-22', self.out).read_text()
        self.assertNotIn('sanitizedBefore', query)
        self.assertNotIn('isBarrier', query)
        self.assertNotIn('-barriers', query)
        self.assertFalse((self.out / 'barrier-model.json').exists())
        with self.assertRaisesRegex(ValueError, 'require the barrier mode'):
            generate([SOURCE, SINK, CLEAN], CANDIDATES, 'CWE-22', self.out)

    def test_sanitizer_becomes_sink_filter_and_node_barrier(self):
        query = generate([SOURCE, SINK, CLEAN], CANDIDATES, 'CWE-22', self.out, barriers=True).read_text()
        self.assertIn('call.getTarget().hasGlobalName("clean_path") and index = 0', query)
        self.assertIn('not sanitizedBefore(call, 0)', query)
        self.assertIn('predicate isBarrier(DataFlow::Node node)', query)
        self.assertIn('strictlyDominates(clean, sink)', query)
        self.assertIn('@id iot/cpp-seed-path-traversal-barriers', query)
        self.assertIn('@precision low', query)
        model = json.loads((self.out / 'barrier-model.json').read_text())
        self.assertEqual(model['sanitizers'], [{'function': 'clean_path', 'argument': 0}])
        roles = {m['role'] for m in json.loads((self.out / 'mapping.json').read_text())}
        self.assertEqual(roles, {'source', 'sink', 'sanitizer'})

    def test_barrier_mode_without_a_sanitizer_leaves_string_flow_unfiltered(self):
        query = generate([SOURCE, SINK], CANDIDATES, 'CWE-22', self.out, barriers=True).read_text()
        self.assertNotIn('sanitizedBefore', query)
        self.assertNotIn('isBarrier', query)
        self.assertIn('-barriers', query)

    def test_copy_length_sink_gets_the_length_guard(self):
        source = spec('src', 'get_len', 'source', {'kind': 'return', 'direction': 'output', 'indirection': 0}, 'CWE-122')
        sink = spec('snk', 'memcpy', 'sink', {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'CWE-122')
        query = generate([source, sink], CANDIDATES, 'CWE-122', self.out, barriers=True).read_text()
        self.assertIn('import LengthGuard', query)
        self.assertIn('not guardedLength(call.getArgument(2))', query)
        self.assertTrue((self.out / 'LengthGuard.qll').is_file())
        self.assertEqual(json.loads((self.out / 'barrier-model.json').read_text())['mode'], 'length-guard-v1')
        plain = generate([source, sink], CANDIDATES, 'CWE-122', self.out).read_text()
        self.assertNotIn('guardedLength', plain)
        self.assertFalse((self.out / 'LengthGuard.qll').exists())

    def test_pointer_sink_is_not_length_guarded(self):
        source = spec('src', 'get_len', 'source', {'kind': 'return', 'direction': 'output', 'indirection': 0}, 'CWE-122')
        sink = spec('snk', 'memcpy', 'sink', {'kind': 'argument', 'index': 1, 'direction': 'input', 'indirection': 1}, 'CWE-122')
        self.assertNotIn('guardedLength(call', generate([source, sink], CANDIDATES, 'CWE-122', self.out, barriers=True).read_text())


class SanitizerRequestTests(unittest.TestCase):
    CONTEXT = {'priority_calls': [], 'general_context': []}

    def test_instruction_is_sent_only_in_barrier_mode_for_string_cwes(self):
        plain = DeepSeekClassifier('', self.CONTEXT)
        with_barriers = DeepSeekClassifier('', self.CONTEXT, sanitizers=True)
        self.assertNotIn('sanitizer_instruction', plain.build_body(CANDIDATES, 'CWE-22')['messages'][1]['content'])
        self.assertIn('sanitizer_instruction', with_barriers.build_body(CANDIDATES, 'CWE-22')['messages'][1]['content'])
        self.assertNotIn('sanitizer_instruction', with_barriers.build_body(CANDIDATES, 'CWE-122')['messages'][1]['content'])
        self.assertNotEqual(plain.cache_identity, with_barriers.cache_identity)


if __name__ == '__main__':
    unittest.main()
