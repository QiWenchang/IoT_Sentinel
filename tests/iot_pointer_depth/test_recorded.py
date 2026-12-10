"""Recorded pointer-depth fixture controls; not a general soundness guarantee."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/pointer_depth/main.c'
OUTPUT = ROOT / '.cache/iot-pointer-depth-queries-v2'


def line(fragment):
    return next(n for n, text in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in text)


def flows(name):
    doc = json.loads((OUTPUT / f'{name}.sarif').read_text())
    return [[item['location']['physicalLocation']['region']['startLine'] for item in thread['locations']]
            for run in doc['runs'] for result in run.get('results', [])
            for flow in result.get('codeFlows', []) for thread in flow['threadFlows']]


class PointerDepthTests(unittest.TestCase):
    def test_cursor_pointer_difference_and_depth_control(self):
        paths = flows('cursor-depth1')
        self.assertTrue(any({line('iot_set_cursor(&cursor'), line('size_t length = end - cursor;'),
                             line('memcpy(dest, packet, length);')} <= set(p) for p in paths))
        self.assertEqual(flows('cursor-depth2'), [])

    def test_nested_byte_is_reported_at_both_source_depths(self):
        # Exact source nodes do not make downstream taint depth-exclusive.
        expected_source = line('iot_set_byte(&cursor);')
        sink = [n for n, text in enumerate(SOURCE.read_text().splitlines(), 1)
                if 'memcpy(dest, packet, length);' in text][-1]
        for name in ('byte-depth1', 'byte-depth2'):
            with self.subTest(name=name):
                self.assertTrue(any({expected_source, sink} <= set(path) for path in flows(name)))

    def test_constant_length_control_not_reported(self):
        control = line('memcpy(dest, packet, 4);')
        for name in ('cursor-depth1', 'cursor-depth2', 'byte-depth1', 'byte-depth2'):
            self.assertTrue(all(control not in path for path in flows(name)))


if __name__ == '__main__':
    unittest.main()
