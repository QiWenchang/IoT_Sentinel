"""End-to-end comparison of old and enhanced callback models on a compiled fixture."""
import hashlib
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'examples/iot-fixtures/callback_targets_flow/main.c'
OLD = ROOT / '.cache/callback-targets-old-v1'
NEW = ROOT / '.cache/callback-targets-new-v1'
CLI = ROOT / '.cache/callback-targets-cli-v2'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def labels(path):
    source_lines = SOURCE.read_text().splitlines()
    results = json.loads(path.read_text())['runs'][0]['results']
    output = set()
    for result in results:
        loc = result['locations'][0]['physicalLocation']
        if loc['artifactLocation']['uri'] != 'main.c':
            raise AssertionError('unexpected source location')
        line = source_lines[loc['region']['startLine'] - 1]
        output.add(line.split('/*', 1)[1].split('*/', 1)[0].strip())
    return output


class CallbackTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all((p / 'results.sarif').is_file() for p in (OLD, NEW, CLI)):
            raise unittest.SkipTest('Run callback target comparison; see CALLBACK_TARGET_FLOW_DEVELOPMENT.md')

    def test_source_and_query_inputs_match(self):
        with ZipFile(ROOT / '.cache/codeql/iot-callback-targets-v1/src.zip') as archive:
            paths = [p for p in archive.namelist() if p == 'main.c' or p.endswith('/main.c')]
            self.assertEqual(len(paths), 1)
            self.assertEqual(archive.read(paths[0]), SOURCE.read_bytes())
        self.assertEqual(sha(OLD / 'generated.ql'), sha(NEW / 'generated.ql'))
        self.assertEqual(sha(OLD / 'mapping.json'), sha(NEW / 'mapping.json'))
        self.assertNotEqual(sha(OLD / 'CallbackEvidenceExtended.qll'),
                            sha(NEW / 'CallbackEvidenceExtended.qll'))
        self.assertEqual(sha(NEW / 'CallbackEvidenceExtended.qll'),
                         sha(ROOT / 'src/cwe-queries-cpp/cwe-022/CallbackEvidenceExpanded.qll'))

    def test_new_model_increases_controlled_coverage(self):
        old = labels(OLD / 'results.sarif')
        new = labels(NEW / 'results.sarif')
        self.assertEqual(old, {'EXPECT_DIRECT', 'EXPECT_REPLACED'})
        self.assertEqual(new, {'EXPECT_DIRECT', 'EXPECT_REPLACED', 'EXPECT_ALIAS',
                               'EXPECT_CONDITIONAL', 'EXPECT_CALLEE'})
        self.assertTrue(old.issubset(new))
        self.assertFalse(any(label.startswith('CONTROL_') for label in new))

    def test_main_cli_uses_enhanced_model(self):
        self.assertEqual(labels(CLI / 'results.sarif'), labels(NEW / 'results.sarif'))
        report = json.loads((CLI / 'results.json').read_text())
        self.assertEqual(report['callback_model'], 'expanded_may_flow_v1')
        model = json.loads((CLI / 'generated/callback-model.json').read_text())
        self.assertEqual(model['mode'], 'expanded_may_flow_v1')
        self.assertEqual(model['library_sha256'], sha(CLI / 'generated/CallbackEvidenceExtended.qll'))
        self.assertEqual(model['library_sha256'], sha(NEW / 'CallbackEvidenceExtended.qll'))

    def test_expanded_mode_exposes_known_cross_context_false_association(self):
        paths = [ROOT / '.cache/callback-context-old-v1.sarif', ROOT / '.cache/callback-context-new-v1.sarif']
        if not all(path.exists() for path in paths):
            self.skipTest('Cross-context results not recorded')
        counts = [len(json.loads(path.read_text())['runs'][0]['results']) for path in paths]
        self.assertEqual(counts, [0, 1])
        with ZipFile(ROOT / '.cache/codeql/iot-callback-context-v1/src.zip') as archive:
            entries = [p for p in archive.namelist() if p == 'main.c' or p.endswith('/main.c')]
            self.assertEqual(len(entries), 1)
            self.assertEqual(archive.read(entries[0]),
                             (ROOT / 'examples/iot-fixtures/callback_targets_context/main.c').read_bytes())


if __name__ == '__main__':
    unittest.main()
