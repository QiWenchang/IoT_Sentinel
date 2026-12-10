"""Model-selected entry parameters and memory-write sinks. Needs no CodeQL and no network."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import entry_labels
from iot.deepseek import DeepSeekClassifier, NonRetryableError
from iot.query_generator import generate

ROWS = [
    ('on_packet', 'src/net.c', 10, 'callback', 0, 'context', 'void *', 1, 'pointer', 0, 1),
    ('on_packet', 'src/net.c', 10, 'callback', 1, 'data', 'const unsigned char *', 1, 'pointer', 0, 1),
    ('on_packet', 'src/net.c', 10, 'callback', 2, 'length', 'int', 0, 'integer', 0, 0),
    ('api_parse', 'src/api.c', 5, 'api', 0, 'argv', 'char **', 2, 'pointer', 0, 0),
    ('api_mode', 'src/api.c', 40, 'api', 0, 'mode', 'struct mode', 0, 'other', 0, 0),
    ('main', 'src/main.c', 3, 'main', 1, 'argv', 'char **', 2, 'pointer', 0, 0),
    ('weird name', 'src/x.c', 1, 'api', 0, 'p', 'char *', 1, 'pointer', 0, 1),
    ('escape', '../outside.c', 1, 'api', 0, 'p', 'char *', 1, 'pointer', 0, 1),
    ('main', 'build/CMakeFiles/CMakeScratch/TryCompile-ab12/CheckSymbolExists.c', 8, 'main', 1, 'argv', 'char **', 2, 'pointer', 0, 0),
    ('main', 'conftest.c', 20, 'main', 0, 'argc', 'int', 0, 'integer', 0, 0),
]
HEADER = ['function_name', 'file', 'line', 'kind', 'parameter_index', 'parameter_name', 'parameter_type',
          'pointer_depth', 'shape', 'internal_callers', 'byte_pointer']
SINK = {'id': 'snk', 'function': 'memcpy', 'role': 'sink', 'cwe_ids': ['CWE-122'],
        'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'origin': 'llm',
        'evidence': ['length'], 'confidence': 0.9, 'trust_boundary': 'not_applicable'}
CALLS = {'memcpy': {0, 1, 2}}


def reply(entries, tokens=100, finish='stop'):
    return {'usage': {'total_tokens': tokens},
            'choices': [{'finish_reason': finish, 'message': {'content': json.dumps({'entries': entries})}}]}


class EntryLabelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        with (self.dir / 'candidates.csv').open('w', newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(HEADER)
            writer.writerows(ROWS)
        self.candidates = entry_labels.load_candidates(self.dir / 'candidates.csv')

    def test_candidates_drop_unsafe_names_and_paths(self):
        self.assertEqual(set(self.candidates), {('on_packet', 'src/net.c'), ('api_parse', 'src/api.c'),
                                                ('api_mode', 'src/api.c'), ('main', 'src/main.c')})

    def test_build_system_probe_programs_are_not_candidates(self):
        for file in ('build/CMakeFiles/3.28.3/CompilerIdC/CMakeCCompilerId.c', 'CMakeFiles/CMakeTmp/src.c',
                     'out/meson-private/sanitycheckc.c', 'conftest.c', 'sub/conftest.cpp'):
            self.assertTrue(entry_labels.is_build_probe(file), file)
        for file in ('src/cmake_helper.c', 'src/conftest_parser/input.c', 'lib/CMakeFilesReader.c'):
            self.assertFalse(entry_labels.is_build_probe(file), file)

    def test_signature_shape_ranks_before_function_kind(self):
        def function(kind, callers, *parameters):
            return {'kind': kind, 'line': 1, 'callers': callers,
                    'parameters': {i: {'name': f'p{i}', 'type': t, 'depth': int(shape == 'pointer'), 'shape': shape, 'bytes': raw}
                                   for i, (t, shape, raw) in enumerate(parameters)}}
        rows = {('timer_cb', 'a.c'): function('callback', 0, ('int', 'integer', False)),
                ('state_cb', 'b.c'): function('callback', 0, ('struct state *', 'pointer', False)),
                ('send_cb', 'c.c'): function('callback', 0, ('struct state *', 'pointer', False), ('int', 'integer', False)),
                ('parse_packet', 'd.c'): function('api', 3, ('uint8_t *', 'pointer', True), ('size_t', 'integer', False))}
        batches, omitted = entry_labels.plan_batches(rows, batch_size=4, max_batches=1)
        self.assertEqual(batches, [[('parse_packet', 'd.c'), ('send_cb', 'c.c'), ('state_cb', 'b.c'), ('timer_cb', 'a.c')]])
        self.assertEqual(omitted, 0)

    def test_batches_put_callbacks_first_and_report_the_cap(self):
        batches, omitted = entry_labels.plan_batches(self.candidates, batch_size=2, max_batches=1)
        self.assertEqual(batches, [[('on_packet', 'src/net.c'), ('main', 'src/main.c')]])  # both shape rank 0
        self.assertEqual(omitted, 1)  # api_parse; api_mode has no pointer or integer parameter
        self.assertIn('callback callers=0 | src/net.c | on_packet(0: void * context [pointer]',
                      entry_labels.signature(('on_packet', 'src/net.c'), self.candidates[('on_packet', 'src/net.c')]))

    def test_validation_enforces_listed_parameters_and_role_shape(self):
        good = [{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'data', 'evidence': 'packet'},
                {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 2, 'role': 'length'},
                {'function': 'api_parse', 'file': 'src/api.c', 'parameter': 0, 'role': 'data'}]
        entries, dropped = entry_labels.validate_entries(good + good[:1], self.candidates)
        self.assertEqual([(e['function'], e['parameter'], e['role'], e['depth']) for e in entries],
                         [('api_parse', 0, 'data', 2), ('on_packet', 1, 'data', 1), ('on_packet', 2, 'length', 0)])
        self.assertEqual(dropped, [])
        for bad in ({'function': 'on_packet', 'file': 'src/net.c', 'parameter': 2, 'role': 'data'},
                    {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'length'},
                    {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 9, 'role': 'data'},
                    {'function': 'unknown', 'file': 'src/net.c', 'parameter': 0, 'role': 'data'},
                    {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'sink'},
                    {'function': 'x") or any()', 'file': 'src/net.c', 'parameter': 1, 'role': 'data'}):
            with self.assertRaises(ValueError, msg=bad):
                entry_labels.validate_entries([bad], self.candidates)

    def test_reuse_on_another_snapshot_drops_missing_functions(self):
        entries, dropped = entry_labels.validate_entries(
            [{'function': 'gone', 'file': 'src/net.c', 'parameter': 0, 'role': 'data'},
             {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'data'}],
            self.candidates, drop_missing=True)
        self.assertEqual(len(entries), 1)
        self.assertEqual(dropped[0]['function'], 'gone')

    def test_one_bad_selection_does_not_discard_the_batch(self):
        answer = reply([{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 0, 'role': 'length'},
                        {'function': 'nowhere', 'file': 'src/net.c', 'parameter': 0, 'role': 'data'},
                        {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'data'}])
        entries, meta = entry_labels.label(self.candidates, self.dir / 'cache', 'sk-secret-test', request=lambda *a: answer)
        self.assertEqual([(e['function'], e['parameter']) for e in entries], [('on_packet', 1)])
        self.assertEqual(meta['failed_batches'], 0)
        self.assertEqual(len(meta['batches'][0]['rejected_selections']), 2)

    def test_truncated_answer_splits_the_batch_instead_of_losing_it(self):
        rows = {(f'handler_{i}', 'src/h.c'): {'kind': 'callback', 'line': i, 'callers': 0,
                 'parameters': {0: {'name': 'data', 'type': 'char *', 'depth': 1, 'shape': 'pointer'}}} for i in range(24)}
        sizes = []

        def request(key, body):
            listed = json.loads(body['messages'][1]['content'])['functions']
            sizes.append(len(listed))
            if len(listed) > 12:
                return reply([], finish='length')
            names = [line.split(' | ')[2].split('(')[0] for line in listed]
            return reply([{'function': n, 'file': 'src/h.c', 'parameter': 0, 'role': 'data'} for n in names])
        entries, meta = entry_labels.label(rows, self.dir / 'split', 'k', request=request)
        self.assertEqual(len(entries), 24)
        self.assertEqual(meta['failed_batches'], 0)
        self.assertEqual([b['status'] for b in meta['batches']], ['split', 'succeeded', 'succeeded'])
        self.assertEqual(sizes, [24, 24, 12, 12])

    def test_uncalled_api_functions_rank_before_called_ones(self):
        rows = {('helper', 'a.c'): {'kind': 'api', 'line': 1, 'callers': 5, 'parameters': {0: {'name': 'p', 'type': 'char *', 'depth': 1, 'shape': 'pointer'}}},
                ('parse', 'z.c'): {'kind': 'api', 'line': 9, 'callers': 0, 'parameters': {0: {'name': 'p', 'type': 'char *', 'depth': 1, 'shape': 'pointer'}}}}
        batches, omitted = entry_labels.plan_batches(rows, batch_size=1, max_batches=1)
        self.assertEqual((batches, omitted), ([[('parse', 'z.c')]], 1))

    def test_label_retries_with_feedback_caches_and_counts_tokens(self):
        answers = [reply([{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'sink'}]),
                   reply([{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'data'}])]
        bodies = []

        def request(key, body):
            bodies.append(body)
            return answers[len(bodies) - 1]
        entries, meta = entry_labels.label(self.candidates, self.dir / 'cache', 'sk-secret-test', request=request)
        self.assertEqual([(e['function'], e['parameter']) for e in entries], [('on_packet', 1)])
        self.assertEqual((meta['total_tokens'], meta['failed_batches'], len(bodies)), (200, 0, 2))
        self.assertIn('rejected', bodies[1]['messages'][-1]['content'])
        self.assertNotIn('sk-secret-test', json.dumps(bodies))
        again, meta = entry_labels.label(self.candidates, self.dir / 'cache', 'key',
                                         request=lambda *a: self.fail('cache was not used'))
        self.assertEqual(again, entries)
        self.assertEqual(meta['batches'][0]['cache'], 'hit')

    def test_failed_batch_is_recorded_and_auth_errors_stop(self):
        entries, meta = entry_labels.label(self.candidates, self.dir / 'cache', 'key',
                                           request=lambda *a: reply([], finish='length'))
        self.assertEqual((entries, meta['failed_batches']), ([], 1))

        def denied(*a):
            raise NonRetryableError('DeepSeek API HTTP 401')
        with self.assertRaises(NonRetryableError):
            entry_labels.label(self.candidates, self.dir / 'cache2', 'key', request=denied)


class EntryGeneratorTests(unittest.TestCase):
    ENTRIES = [{'function': 'on_packet', 'file': 'src/net.c', 'parameter': 1, 'role': 'data', 'kind': 'callback', 'depth': 1, 'evidence': ''},
               {'function': 'on_packet', 'file': 'src/net.c', 'parameter': 2, 'role': 'length', 'kind': 'callback', 'depth': 0, 'evidence': ''}]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.out = Path(self.temp.name)

    def test_entries_become_parameter_sources(self):
        query = generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=self.ENTRIES).read_text()
        self.assertIn('name = "on_packet" and file = "src/net.c" and index = 1 and depth = 1', query)
        self.assertIn('name = "on_packet" and file = "src/net.c" and index = 2 and depth = 0', query)
        self.assertIn('node.asParameter(depth) = entry.getParameter(index)', query)
        self.assertEqual(query.count('exists(Function entry'), 1)   # one clause for all entries of a surface
        self.assertIn('-model-entries', query)
        self.assertEqual(len(json.loads((self.out / 'entry-model.json').read_text())['entries']), 2)

    def test_length_entries_are_ignored_for_string_cwes_and_empty_selection_yields_none(self):
        sink = {**SINK, 'function': 'fopen', 'cwe_ids': ['CWE-22'],
                'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}}
        query = generate([sink], {'fopen': {0, 1}}, 'CWE-22', self.out, entry_sources=self.ENTRIES).read_text()
        self.assertIn('index = 1 and depth = 1', query)
        self.assertNotIn('index = 2', query)
        empty = generate([sink], {'fopen': {0, 1}}, 'CWE-22', self.out, entry_sources=[]).read_text()
        self.assertIn('predicate isSource(DataFlow::Node node) {\n    none()\n  }', empty)

    def test_entries_exclude_static_source_models(self):
        with self.assertRaisesRegex(ValueError, 'replace the static'):
            generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=[], callback_size_source=True)

    def test_memory_sinks_and_their_guards(self):
        plain = generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=self.ENTRIES, memory_sinks=True).read_text()
        self.assertIn('hasGlobalName(["strcpy", "strcat"])', plain)
        self.assertIn('node.asExpr() = write.getArrayOffset()', plain)
        self.assertIn('loopBoundedWrite(bound) and node.asExpr() = bound', plain)
        self.assertIn('"bcopy"', plain)
        self.assertIn('position = 2 and\n      node.asExpr() = call.getArgument(position)', plain)
        self.assertIn('import LoopWrite', plain)
        self.assertTrue((self.out / 'LoopWrite.qll').is_file())
        self.assertNotIn('guarded', plain)
        self.assertIn('-memory-sinks', plain)
        guarded = generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=self.ENTRIES, memory_sinks=True,
                           barriers=True).read_text()
        self.assertIn('not guardedStringLength(call.getArgument(1))', guarded)
        self.assertIn('not guardedStringLength(call.getArgument(position))', guarded)
        self.assertIn('not guardedLength(write.getArrayOffset())', guarded)
        self.assertIn('not guardedBound(bound)', guarded)
        self.assertIn('not guardedLength(call.getArgument(position))', guarded)
        self.assertIn('import LengthGuard', guarded)
        with self.assertRaisesRegex(ValueError, 'only for CWE-122'):  # and CWE-125
            generate([{**SINK, 'cwe_ids': ['CWE-22']}], CALLS, 'CWE-22', self.out, memory_sinks=True)

    def test_read_sinks_guards_and_short_message_sources(self):
        plain = generate([], CALLS, 'CWE-125', self.out, entry_sources=self.ENTRIES, memory_sinks=True).read_text()
        for shape in ('indexedRead(value)', 'pointerOffset(value)', 'loopBoundedRead(value)', 'sentinelScan(value)'):
            self.assertIn(shape + ' and node.asExpr() = value', plain)
        self.assertIn('"memcmp"', plain)
        self.assertIn('node.asExpr() = call.getArgument(2)', plain)
        self.assertIn('import ReadBounds', plain)
        self.assertNotIn('import LoopWrite', plain)
        self.assertNotIn('strcpy', plain)
        self.assertNotIn('guarded', plain)
        self.assertIn('external/cwe/cwe-125', plain)
        self.assertIn('@id iot/cpp-candidate-read-bounds-model-entries-memory-sinks', plain)
        self.assertTrue((self.out / 'ReadBounds.qll').is_file())
        self.assertFalse((self.out / 'LoopWrite.qll').exists())
        self.assertEqual(json.loads((self.out / 'memory-sink-model.json').read_text())['mode'], 'memory-read-sinks-v1')
        # The received length is not a source as it stands, only what is left after subtracting from it.
        self.assertIn('shortfall(length, difference) and node.asExpr() = difference', plain)
        self.assertNotIn('index = 2 and depth = 0', plain)
        mapping = json.loads((self.out / 'mapping.json').read_text())
        self.assertTrue(any(item['id'].endswith('.shortfall') and item['access'].get('derived') == 'difference' for item in mapping))
        guarded = generate([], CALLS, 'CWE-125', self.out, entry_sources=self.ENTRIES, memory_sinks=True, barriers=True).read_text()
        # A read is bounded by a runtime quantity, not by a constant; the received length keeps the plain guard.
        self.assertIn('not guardedByQuantity(call.getArgument(2))', guarded)
        self.assertIn('not guardedByQuantity(value)', guarded)
        self.assertIn('not guardedByQuantity(value) and\n      not positionChecked(value)', guarded)
        self.assertIn('not guardedBoundByQuantity(value)', guarded)
        self.assertNotIn('guardedLength(value)', guarded)
        self.assertIn('node.asExpr() = difference and\n      not guardedLength(length)', guarded)
        self.assertIn('import LengthGuard', guarded)
        # A model-selected length sink of a project function gets the same guard.
        sink = {**SINK, 'cwe_ids': ['CWE-125']}
        selected = generate([sink], CALLS, 'CWE-125', self.out, entry_sources=self.ENTRIES, barriers=True).read_text()
        self.assertIn('not guardedByQuantity(call.getArgument(2))', selected)
        written = generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=self.ENTRIES, barriers=True).read_text()
        self.assertIn('not guardedLength(call.getArgument(2))', written)
        self.assertNotIn('guardedByQuantity', written)
        # The write query is not affected.
        write = generate([SINK], CALLS, 'CWE-122', self.out, entry_sources=self.ENTRIES, memory_sinks=True).read_text()
        self.assertNotIn('ReadBounds', write)
        self.assertNotIn('shortfall', write)
        self.assertFalse((self.out / 'ReadBounds.qll').exists())

    def test_built_in_length_models_for_reads(self):
        query = generate([], CALLS, 'CWE-125', self.out, memory_sinks=True, iot_models=True, barriers=True).read_text()
        self.assertIn('exists(Expr difference | shortfall(access, difference) and node.asExpr() = difference) and\n'
                      '      not guardedLength(access)', query)
        write = generate([], CALLS, 'CWE-122', self.out, memory_sinks=True, iot_models=True, barriers=True).read_text()
        self.assertNotIn('shortfall', write)

    def test_default_query_is_unchanged_by_the_new_options(self):
        source = {**SINK, 'id': 'src', 'function': 'get_len', 'role': 'source',
                  'access': {'kind': 'return', 'direction': 'output', 'indirection': 0}, 'trust_boundary': 'unknown'}
        query = generate([source, SINK], {**CALLS, 'get_len': set()}, 'CWE-122', self.out).read_text()
        for text in ('entry.hasName', 'strcpy', 'getArrayOffset', 'none()', '-model-entries', '-memory-sinks'):
            self.assertNotIn(text, query)
        self.assertFalse((self.out / 'entry-model.json').exists())

    def test_request_note_and_cache_identity(self):
        context = {'priority_calls': [], 'general_context': []}
        body = DeepSeekClassifier('', context, model_entries=True).build_body(CALLS, 'CWE-122')
        self.assertIn('selects entry-point parameters', body['messages'][1]['content'])
        self.assertNotEqual(DeepSeekClassifier('', context).cache_identity,
                            DeepSeekClassifier('', context, model_entries=True).cache_identity)


if __name__ == '__main__':
    unittest.main()
