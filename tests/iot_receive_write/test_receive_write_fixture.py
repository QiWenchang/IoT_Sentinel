"""The recorded runs of the receive/write fixture report exactly the lines marked `expect-write:` and `expect-command:`."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/receive_write/main.c'
ARCHIVE = ROOT / '.cache/codeql/iot-receive-write-v1/src.zip'
OUTPUTS = {'write': ROOT / '.cache/iot-receive-write-write-v1', 'command': ROOT / '.cache/iot-receive-write-command-v1'}


def reported_lines(output):
    sarif = json.loads((output / 'results.sarif').read_text())
    return {result['locations'][0]['physicalLocation']['region']['startLine']
            for run in sarif['runs'] for result in run['results']}


class ReceiveWriteFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ARCHIVE.exists() or not all((output / 'results.sarif').exists() for output in OUTPUTS.values()):
            raise unittest.SkipTest('requires the recorded CodeQL receive/write fixture')

    def expected(self, kind):
        return {number for number, text in enumerate(SOURCE.read_text().splitlines(), 1) if f'expect-{kind}:' in text}

    def test_recorded_database_is_of_this_source(self):
        with ZipFile(ARCHIVE) as archive:
            names = [n for n in archive.namelist() if n.endswith('/receive_write/main.c')]
            self.assertEqual(len(names), 1)
            self.assertEqual(hashlib.sha256(archive.read(names[0])).digest(), hashlib.sha256(SOURCE.read_bytes()).digest())

    def test_memory_write_query_reports_the_marked_lines_only(self):
        # received length, receive-buffer member, length of received text, variable arguments, copy loop
        self.assertEqual(len(self.expected('write')), 5)
        self.assertEqual(reported_lines(OUTPUTS['write']), self.expected('write'))
        mapping = json.loads((OUTPUTS['write'] / 'generated/mapping.json').read_text()) \
            if (OUTPUTS['write'] / 'generated/mapping.json').exists() else None
        if mapping is not None:
            ids = {item['id'] for item in mapping}
            self.assertIn('builtin.memory.terminated_copy', ids)
            self.assertIn('iot.receive.call.network.service', ids)

    def test_command_query_reports_text_written_to_a_started_process_only(self):
        self.assertEqual(len(self.expected('command')), 1)
        self.assertEqual(reported_lines(OUTPUTS['command']), self.expected('command'))


if __name__ == '__main__':
    unittest.main()
