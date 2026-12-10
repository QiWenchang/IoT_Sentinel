import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('iot_sentinel', ROOT / 'src/iot_sentinel.py')
sentinel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sentinel)
EXAMPLE = ROOT / 'examples/findings/paho-mqtt-cve-2021-41036'


def location(file, line):
    return {'physicalLocation': {'artifactLocation': {'uri': file}, 'region': {'startLine': line}}}


def write_results(directory, root, alerts):
    """alerts: (sink file, sink line, source file, source line)."""
    directory.mkdir(parents=True)
    results = [{'locations': [location(sink, sink_line)],
                'codeFlows': [{'threadFlows': [{'locations': [{'location': location(source, source_line)}, {'location': location(sink, sink_line)}]}]}]}
               for sink, sink_line, source, source_line in alerts]
    (directory / 'results.sarif').write_text(json.dumps({'runs': [{'results': results}]}))
    (directory / 'results.json').write_text(json.dumps({'source_root': str(root)}))


def run(*arguments):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = sentinel.main(['compare', *arguments])
    return code, out.getvalue()


class CompareTest(unittest.TestCase):
    def test_recorded_fix_removes_one_alert(self):
        code, out = run(str(EXAMPLE / 'before.sarif'), str(EXAMPLE / 'after.sarif'), '--json')
        report = json.loads(out)['results']
        self.assertEqual(code, 0)
        self.assertEqual((report['alerts_old'], report['alerts_new'], report['kept']), (11, 10, 10))
        self.assertEqual(len(report['gone']), 1)
        self.assertIn('MQTTClient-C/src/MQTTClient.c:121', report['gone'][0])
        self.assertEqual(report['new'], [])

    def test_new_alert_fails_only_when_asked(self):
        code, _ = run(str(EXAMPLE / 'after.sarif'), str(EXAMPLE / 'before.sarif'))
        self.assertEqual(code, 0)
        code, out = run(str(EXAMPLE / 'after.sarif'), str(EXAMPLE / 'before.sarif'), '--fail-on-new')
        self.assertEqual(code, 1)
        self.assertIn('new  MQTTClient-C/src/MQTTClient.c:121', out)

    def test_moved_lines_are_not_a_change(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            for version, pad in (('old', 0), ('new', 3)):
                tree = base / version / 'src'
                tree.mkdir(parents=True)
                (tree / 'a.c').write_text('\n' * pad + 'n = read_length(p);\nmemcpy(dst, p, n);\n')
                write_results(base / version / 'out', tree, [('a.c', pad + 2, 'a.c', pad + 1)])
            code, out = run(str(base / 'old/out'), str(base / 'new/out'), '--json', '--fail-on-new')
            report = json.loads(out)['results']
            self.assertEqual(code, 0)
            self.assertEqual((report['gone'], report['new'], report['kept']), ([], [], 1))

    def test_analysis_directories_are_compared_per_class(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            tree = base / 'src'
            tree.mkdir()
            (tree / 'a.c').write_text('x = get();\nsystem(x);\ny = get();\nsystem(y);\n')
            write_results(base / 'analyses/v1/CWE-78/barrier/before', tree, [('a.c', 2, 'a.c', 1)])
            write_results(base / 'analyses/v2/CWE-78/barrier/before', tree, [('a.c', 2, 'a.c', 1), ('a.c', 4, 'a.c', 3)])
            code, out = run('v1', 'v2', '--workspace', str(base), '--json', '--fail-on-new')
            report = json.loads(out)
            self.assertEqual(code, 1)
            self.assertEqual(len(report['CWE-78']['new']), 1)

    def test_missing_side_is_an_error(self):
        code, _ = run(str(EXAMPLE / 'before.sarif'), '/nonexistent/analysis')
        self.assertNotEqual(code, 0)


if __name__ == '__main__':
    unittest.main()
