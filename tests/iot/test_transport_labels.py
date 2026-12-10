"""Model-selected transport receive callbacks. Needs no CodeQL and no network."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import transport_labels
from iot.query_generator import generate

ROWS = [('Network', 'net.h', 'mqttread', 6, 0, 'Network *', 'pointer'), ('Network', 'net.h', 'mqttread', 6, 1, 'unsigned char *', 'pointer'),
        ('Network', 'net.h', 'mqttread', 6, 2, 'int', 'integer'), ('Network', 'net.h', 'mqttwrite', 2, 1, 'unsigned char *', 'pointer'),
        ('Timer', 'port.h', 'expired', 9, 0, 'int', 'integer'), ('(unnamed class/struct/union)', 'x.h', 'read', 3, 0, 'char *', 'pointer')]
SINK = {'id': 'snk', 'function': 'memcpy', 'role': 'sink', 'cwe_ids': ['CWE-122'],
        'access': {'kind': 'argument', 'index': 2, 'direction': 'input', 'indirection': 0}, 'origin': 'manual',
        'evidence': ['length'], 'confidence': 1.0, 'trust_boundary': 'not_applicable'}


def reply(callbacks, finish='stop'):
    return {'usage': {'total_tokens': 11}, 'choices': [{'finish_reason': finish, 'message': {'content': json.dumps({'callbacks': callbacks})}}]}


class TransportLabelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        path = self.dir / 'transport.csv'
        with path.open('w', newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(['struct_name', 'file', 'field_name', 'calls', 'parameter_index', 'parameter_type', 'parameter_shape'])
            writer.writerows(ROWS)
        self.candidates = transport_labels.load_candidates(path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_candidates_skip_unnamed_structs_and_callbacks_without_a_pointer(self):
        self.assertEqual(set(self.candidates), {('Network', 'mqttread'), ('Network', 'mqttwrite'), ('Timer', 'expired')})
        self.assertEqual(transport_labels.relevant(self.candidates), [('Network', 'mqttread'), ('Network', 'mqttwrite')])

    def test_validation_checks_parameter_shapes(self):
        good = {'struct': 'struct Network', 'field': 'mqttread', 'buffer': 1, 'length': 2, 'surface': 'network.service'}
        chosen, dropped = transport_labels.validate_callbacks(
            [good, {'struct': 'Network', 'field': 'mqttread', 'buffer': 2, 'length': 2},
             {'struct': 'Network', 'field': 'mqttwrite', 'buffer': 1, 'length': 1}, {'struct': 'Gone', 'field': 'x', 'buffer': 0}],
            self.candidates, drop_unlisted=True)
        self.assertEqual([(c['struct'], c['field'], c['buffer'], c['length'], c['surface']) for c in chosen],
                         [('Network', 'mqttread', 1, 2, 'network.service')])
        self.assertEqual(len(dropped), 3)   # wrong buffer, wrong length and unknown struct are each reported
        with self.assertRaisesRegex(ValueError, 'not a listed callback'):
            transport_labels.validate_callbacks([{'struct': 'Gone', 'field': 'x', 'buffer': 0}], self.candidates)

    def test_label_caches_and_reports(self):
        calls = []
        def request(key, body):
            calls.append(body)
            return reply([{'struct': 'Network', 'field': 'mqttread', 'buffer': 1, 'length': 2, 'surface': 'network.service'},
                          {'struct': 'Network', 'field': 'invented', 'buffer': 0, 'length': None}])
        chosen, meta = transport_labels.label(self.candidates, self.dir / 'cache', 'k', request=request)
        self.assertEqual(len(chosen), 1)
        self.assertEqual(meta['total_tokens'], 11)
        self.assertEqual(meta['batches'][0]['rejected_selections'][0]['field'], 'invented')
        self.assertIn('"kind": "pointer"', calls[0]['messages'][1]['content'])
        again, meta = transport_labels.label(self.candidates, self.dir / 'cache', 'k', request=request)
        self.assertEqual((again, meta['batches'][0]['cache'], len(calls)), (chosen, 'hit', 1))

    def test_generated_query_has_buffer_source_and_guarded_length_sink(self):
        chosen, _ = transport_labels.validate_callbacks(
            [{'struct': 'Network', 'field': 'mqttread', 'buffer': 1, 'length': 2, 'surface': 'network.service'}], self.candidates)
        query = generate([SINK], {'memcpy': {0, 1, 2}}, 'CWE-122', self.dir / 'q', transport_sources=chosen, barriers=True).read_text()
        self.assertIn('node.asDefiningArgument(1) = call.getArgument(1)', query)
        self.assertIn('node.asExpr() = call.getArgument(2) and\n      not guardedLength(call.getArgument(2))', query)
        self.assertIn('-model-transports', query)
        self.assertEqual(json.loads((self.dir / 'q/transport-model.json').read_text())['callbacks'], chosen)
        sources, sinks, _ = transport_labels.render(chosen, 'CWE-78')
        self.assertEqual((len(sources), sinks), (1, []))


if __name__ == '__main__':
    unittest.main()
