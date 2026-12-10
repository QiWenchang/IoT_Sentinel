"""Checks recorded fixture and dnsmasq runs, not accuracy or exploitability."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/heap_copy_length/main.c'


def line(fragment):
    return next(n for n, text in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in text)


def lines(fragment):
    return [n for n, text in enumerate(SOURCE.read_text().splitlines(), 1) if fragment in text]


def paths_for(output):
    report = json.loads((ROOT / output / 'results.json').read_text())
    return [{node.get('region', {}).get('startLine') for node in path}
            for finding in report['findings'] for path in finding['paths']]


class RecordedHeapTests(unittest.TestCase):
    def test_seed_and_mock_find_both_flows_but_not_constant_control(self):
        for output in ('.cache/iot-heap-seed-v1', '.cache/iot-heap-mock-v1'):
            with self.subTest(output=output):
                paths = paths_for(output)
                self.assertTrue(any({line('iot_get_request_length(packet);'),
                                     line('memcpy(output, packet + 1, length);')} <= p for p in paths))
                self.assertTrue(any({line('recv(socket_fd, packet'),
                                     lines('memcpy(output, packet + 1, length);')[-1]} <= p for p in paths))
                self.assertTrue(all(line('memcpy(output, packet + 1, 4);') not in p for p in paths))

    def test_recorded_model_omitted_network_source(self):
        data = json.loads((ROOT / '.cache/iot-heap-deepseek-v1/classification-initial.json').read_text())
        sources = {s['function'] for s in data['specifications'] if s['role'] == 'source'}
        self.assertIn('iot_get_request_length', sources)
        self.assertNotIn('recv', sources)
        paths = paths_for('.cache/iot-heap-deepseek-v1')
        self.assertTrue(any({line('iot_get_request_length(packet);'),
                             line('memcpy(output, packet + 1, length);')} <= p for p in paths))
        self.assertTrue(all(line('recv(socket_fd, packet') not in p for p in paths))
        self.assertTrue(all(lines('memcpy(output, packet + 1, length);')[-1] not in p for p in paths))

    def test_recorded_dnsmasq_classification_failed_closed(self):
        for output in ('.cache/dnsmasq-25683-generic-deepseek-v1', '.cache/dnsmasq-25683-balanced-v1'):
            with self.subTest(output=output):
                error = (ROOT / output / 'classification-error.txt').read_text()
                self.assertIn('at least one source and one sink are required', error)
                self.assertFalse((ROOT / output / 'spec-cache').exists())
        self.assertEqual(paths_for('.cache/dnsmasq-25683-generic-seed-v1'), [])


if __name__ == '__main__':
    unittest.main()
