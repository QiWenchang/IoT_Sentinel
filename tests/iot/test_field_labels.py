"""Model-selected request fields. Needs no CodeQL and no network."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import field_labels
from iot.deepseek import NonRetryableError
from iot.query_generator import generate

ROWS = [('request', 'src/http.h', 'query', 'const char *', 20), ('request', 'src/http.h', 'host', 'char[64]', 3),
        ('config', 'src/conf.h', 'root', 'const char *', 9), ('(unnamed class/struct/union)', 'src/x.h', 'buf', 'char[8]', 50)]
SINK = {'id': 'snk', 'function': 'fopen', 'role': 'sink', 'cwe_ids': ['CWE-22'],
        'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'origin': 'llm',
        'evidence': ['path'], 'confidence': 0.9, 'trust_boundary': 'not_applicable'}


def reply(fields, tokens=40, finish='stop'):
    return {'usage': {'total_tokens': tokens},
            'choices': [{'finish_reason': finish, 'message': {'content': json.dumps({'fields': fields})}}]}


class FieldLabelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        with (self.dir / 'fields.csv').open('w', newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(['struct_name', 'file', 'field_name', 'field_type', 'reads'])
            writer.writerows(ROWS)
        self.candidates = field_labels.load_candidates(self.dir / 'fields.csv')

    def test_unnamed_structs_are_skipped_and_busiest_structs_come_first(self):
        self.assertEqual(set(self.candidates), {'request', 'config'})
        batches, omitted = field_labels.plan_batches(self.candidates, batch_size=1, max_batches=1)
        self.assertEqual((batches, omitted), ([['request']], 1))
        self.assertEqual(field_labels.describe('request', self.candidates['request']),
                         'struct request [src/http.h] { host: char[64] (reads=3), query: const char * (reads=20) }')

    def test_validation_and_reuse_on_another_snapshot(self):
        good = [{'struct': 'request', 'field': 'query', 'evidence': 'query string'}, {'struct': 'request', 'field': 'query'}]
        fields, dropped = field_labels.validate_fields(good, self.candidates)
        self.assertEqual([(f['struct'], f['field']) for f in fields], [('request', 'query')])
        with self.assertRaisesRegex(ValueError, 'not a listed candidate'):
            field_labels.validate_fields([{'struct': 'request', 'field': 'gone'}], self.candidates)
        with self.assertRaisesRegex(ValueError, 'plain identifier'):
            field_labels.validate_fields([{'struct': 'request") or any()', 'field': 'query'}], self.candidates)
        fields, dropped = field_labels.validate_fields(good + [{'struct': 'old', 'field': 'x'}], self.candidates, drop_unlisted=True)
        self.assertEqual((len(fields), dropped[0]['struct']), (1, 'old'))
        spelled = [{'struct': 'struct request [src/http.h]', 'field': 'request.host'}, {'struct': 'request (unnamed)', 'field': 'query'}]
        fields, dropped = field_labels.validate_fields(spelled, self.candidates, drop_unlisted=True)
        self.assertEqual([(f['struct'], f['field']) for f in fields], [('request', 'host')])
        self.assertEqual(dropped[0]['reason'], 'not a plain identifier')

    def test_label_drops_unlisted_selections_caches_and_records_failures(self):
        answer = reply([{'struct': 'request', 'field': 'query'}, {'struct': 'request', 'field': 'made_up'}])
        bodies = []

        def request(key, body):
            bodies.append(body)
            return answer
        fields, meta = field_labels.label(self.candidates, self.dir / 'cache', 'sk-secret-test', request=request)
        self.assertEqual([(f['struct'], f['field']) for f in fields], [('request', 'query')])
        self.assertEqual((meta['total_tokens'], meta['failed_batches'], meta['candidate_fields']), (40, 0, 3))
        self.assertEqual(len(meta['batches'][0]['rejected_selections']), 1)
        self.assertNotIn('sk-secret-test', json.dumps(bodies))
        again, meta = field_labels.label(self.candidates, self.dir / 'cache', 'k', request=lambda *a: self.fail('cache was not used'))
        self.assertEqual((again, meta['batches'][0]['cache']), (fields, 'hit'))
        fields, meta = field_labels.label(self.candidates, self.dir / 'cache2', 'k', request=lambda *a: reply([], finish='length'))
        self.assertEqual((fields, meta['failed_batches']), ([], 1))

        def denied(*a):
            raise NonRetryableError('DeepSeek API HTTP 401')
        with self.assertRaises(NonRetryableError):
            field_labels.label(self.candidates, self.dir / 'cache3', 'k', request=denied)

    def test_generator_renders_field_reads_as_sources(self):
        fields = [{'struct': 'request', 'field': 'query', 'evidence': ''}]
        query = generate([SINK], {'fopen': {0, 1}}, 'CWE-22', self.dir / 'q', field_sources=fields).read_text()
        self.assertIn('structName = "request" and fieldName = "query"', query)
        self.assertIn('exists(TypedefType alias | alias.hasName(structName) and alias.getBaseType() = owner)', query)
        self.assertIn('not exists(Assignment store | store.getLValue() = access)', query)
        self.assertIn('node.asIndirectExpr(1) = access', query)
        self.assertIn('-model-fields', query)
        self.assertEqual(json.loads((self.dir / 'q/field-model.json').read_text())['fields'], fields)
        empty = generate([SINK], {'fopen': {0, 1}}, 'CWE-22', self.dir / 'q', field_sources=[]).read_text()
        self.assertIn('none()', empty)
        plain_source = {**SINK, 'id': 'src', 'function': 'recv', 'role': 'source', 'trust_boundary': 'network',
                        'access': {'kind': 'argument', 'index': 1, 'direction': 'output', 'indirection': 1}}
        plain = generate([plain_source, SINK], {'fopen': {0, 1}, 'recv': {0, 1, 2, 3}}, 'CWE-22', self.dir / 'q').read_text()
        self.assertNotIn('FieldAccess', plain)
        self.assertFalse((self.dir / 'q/field-model.json').exists())


class StringContainerFieldTests(unittest.TestCase):
    def test_container_field_is_listed_marked_and_rendered_through_the_wrapped_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'fields.csv'
            with path.open('w', newline='') as stream:
                writer = csv.writer(stream)
                writer.writerow(['struct_name', 'file', 'field_name', 'field_type', 'reads', 'container_data_field'])
                writer.writerow(['request', 'src/http.h', 'authority', 'buffer *', 12, 'ptr'])
                writer.writerow(['request', 'src/http.h', 'query', 'const char *', 4, ''])
            candidates = field_labels.load_candidates(path)
        self.assertEqual(candidates['request']['fields']['authority']['container'], 'ptr')
        body = field_labels.build_body(['request'], candidates, 'deepseek-flash')
        self.assertIn('buffer * (project string type)', body['messages'][1]['content'])
        chosen, _ = field_labels.validate_fields([{'struct': 'request', 'field': 'authority'},
                                                  {'struct': 'request', 'field': 'query'}], candidates)
        clauses, mapping, surfaces = field_labels.render_sources(chosen)
        self.assertEqual(surfaces, ['other', 'other'])
        clauses = [next(c for c in clauses if 'inner' in c), next(c for c in clauses if 'inner' not in c)]
        self.assertIn('inner.getQualifier() = access and', clauses[0])
        self.assertIn('node.asExpr() = access and access.getType().getUnspecifiedType() instanceof PointerType', clauses[0])
        # The address of a container field points at the same external object.
        self.assertIn('node.asExpr().(AddressOfExpr).getOperand() = access', clauses[0])
        self.assertNotIn('AddressOfExpr', clauses[1])
        self.assertEqual(mapping[0]['string_container_data_field'], 'ptr')
        self.assertNotIn('inner', clauses[1])
        # For reads, the integer members of a selected buffer object stop the flow; plain fields have none.
        barrier = field_labels.render_extent_barrier(chosen)
        self.assertIn('structName = "request" and fieldName = "authority"', barrier)
        self.assertNotIn('fieldName = "query"', barrier)
        self.assertIn('extent.getTarget().getDeclaringType() = holder.getType().stripType()', barrier)
        self.assertIsNone(field_labels.render_extent_barrier([item for item in chosen if not item.get('container')]))
        self.assertNotIn('string_container_data_field', mapping[1])


if __name__ == '__main__':
    unittest.main()
