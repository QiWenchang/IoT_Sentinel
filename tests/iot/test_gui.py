"""The local web interface: reading recorded runs, source excerpts and the checks before a job starts. No network."""
import json
from pathlib import Path
import sys
import tempfile
import re
import shutil
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
import iot_gui


def sarif(results):
    return {'version': '2.1.0', 'runs': [{'results': results}]}


def at(file, line, text=''):
    return {'physicalLocation': {'artifactLocation': {'uri': file}, 'region': {'startLine': line, 'startColumn': 1}}, 'message': {'text': text}}


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.source = root / 'tree'
        (self.source / 'src').mkdir(parents=True)
        (self.source / 'src/net.c').write_text('\n'.join(f'line {n}' for n in range(1, 41)) + '\n')
        (root / 'secret.txt').write_text('not part of the tree\n')
        case = root / 'bench/demo-case'
        case.mkdir(parents=True)
        (case / 'case.json').write_text(json.dumps({
            'project': 'Demo', 'cwe': 'CWE-122', 'advisory_ids': ['CVE-0000-0001'],
            'label': {'regions': {'before': [{'file': 'src/net.c', 'function': 'parse', 'start_line': 10, 'end_line': 20}]}}}))
        before = root / 'results/run-a/demo-case/barrier/before'
        before.mkdir(parents=True)
        flow = {'threadFlows': [{'locations': [{'location': at('src/net.c', 12, 'buf')}, {'location': at('src/net.c', 12, 'len')},
                                               {'location': at('src/net.c', 30, 'len')}]}]}
        (before / 'results.sarif').write_text(json.dumps(sarif([
            {'message': {'text': 'A source may decide the length. Attack surface: network.service, other;'},
             'locations': [at('src/net.c', 30)], 'codeFlows': [flow]},
            {'message': {'text': 'Elsewhere.'}, 'locations': [at('src/net.c', 35)]}])))
        (before / 'results.json').write_text(json.dumps({'cwe': 'CWE-122', 'source_root': str(self.source)}))
        (before / 'entry-specifications.json').write_text(json.dumps([{'function': 'parse', 'file': 'src/net.c', 'parameter': 0,
                                                                       'role': 'data', 'surface': 'network.service'}]))
        after = root / 'results/run-a/demo-case/barrier/after'
        after.mkdir(parents=True)
        (after / 'results.sarif').write_text(json.dumps(sarif([])))
        iot_gui.settings.update({'host': '127.0.0.1', 'results': root / 'results', 'benchmark': root / 'bench',
                                 'workspace': root / 'work', 'codeql': None})
        iot_gui.jobs.clear()
        iot_gui._cache.clear()

    def test_run_table_counts_detection_the_way_the_report_does(self):
        self.assertEqual([r['run'] for r in iot_gui.list_runs()], ['run-a'])
        row = iot_gui.run_table('run-a')['rows'][0]
        self.assertEqual((row['alerts'], row['alerts_after']), (2, 0))
        self.assertTrue(row['detected'])          # a path passes through the changed function
        self.assertFalse(row['in_function'])      # but no alert is located in it
        self.assertTrue(row['apart'])             # nothing is reported after the fix
        self.assertIsNone(iot_gui.run_table('../results'))

    def test_case_detail_and_path_steps(self):
        detail = iot_gui.case_detail('run-a', 'demo-case', 'before')
        first = detail['alerts'][0]
        self.assertEqual((first['line'], first['surfaces'], first['through_label']), (30, ['network.service', 'other'], True))
        self.assertEqual(len(detail['selections']['entries']), 1)
        paths = iot_gui.alert_paths('run-a', 'demo-case', 'before', first['index'])
        steps = paths['paths'][0]
        self.assertEqual([(s['line'], s['notes'], s['in_label']) for s in steps], [(12, ['buf', 'len'], True), (30, ['len'], False)])
        self.assertEqual([l['n'] for l in steps[0]['code']], [11, 12, 13])
        self.assertIsNone(iot_gui.alert_paths('run-a', 'demo-case', 'before', 7))
        self.assertIsNone(iot_gui.case_detail('run-a', '../x', 'before'))

    def test_source_excerpts_stay_inside_the_source_tree(self):
        self.assertEqual(iot_gui.snippet(self.source, 'src/net.c', 1, 1)[0], {'n': 1, 'text': 'line 1'})
        self.assertIsNone(iot_gui.snippet(self.source, '../secret.txt', 1))
        self.assertIsNone(iot_gui.snippet(self.source, '/etc/hostname', 1))
        self.assertIsNone(iot_gui.snippet(None, 'src/net.c', 1))

    def test_a_job_is_checked_before_anything_runs(self):
        good = {'name': 'mine-1', 'source': str(self.source), 'classes': ['CWE-122'], 'model': 'some/model', 'api_base': 'https://host/v1'}
        for change, reason in (({'name': 'a b'}, '名称'), ({'source': str(self.source / 'missing')}, '仓库目录'),
                               ({'classes': ['CWE-9999']}, '类别'), ({'model': 'bad name'}, '模型名'),
                               ({'api_base': 'file:///etc'}, 'API 地址'), ({'api_extra': '[1]'}, 'JSON'),
                               ({'database': str(self.source)}, 'codeql-database.yml')):
            with mock.patch.object(iot_gui.shutil, 'which', return_value='/opt/codeql/codeql'):
                job, error = iot_gui.start_job({**good, **change})
            self.assertIsNone(job)
            self.assertIn(reason, error)
        with mock.patch.object(iot_gui.shutil, 'which', return_value=None):
            job, error = iot_gui.start_job(good)
        self.assertIsNone(job)
        self.assertIn('CodeQL', error)
        self.assertEqual(iot_gui.jobs, {})

    def test_a_repository_address_is_accepted_in_place_of_a_directory(self):
        good = {'name': 'remote-1', 'source': 'https://github.com/o/r/tree/main', 'classes': ['CWE-122'], 'model': 'm'}
        with mock.patch.object(iot_gui.shutil, 'which', return_value='/opt/codeql/codeql'), mock.patch.object(iot_gui.threading, 'Thread'):
            self.assertIn('仓库地址', iot_gui.start_job({**good, 'source': 'https://github.com/o/r@--x'})[1])
            self.assertIn('构建方式', iot_gui.start_job({**good, 'build_mode': 'fast'})[1])
            job, error = iot_gui.start_job(good)
        self.assertEqual((error, job['remote'], job['source'], job['build_mode']), ('', True, 'https://github.com/o/r/tree/main', 'auto'))

    def test_benchmark_page_data_comes_from_the_recorded_results(self):
        root = Path(self.temp.name)        # the results file lies beside the case descriptions: <benchmark>/../results/results.json
        recorded = {'demo-case': {'cwe': 'CWE-122', 'project': 'demo', 'class': 'memory write',
                                  'codeql': {'detected': False, 'in_function': False, 'apart': False, 'alerts': 3, 'alerts_after': 3},
                                  'deepseek': {'detected': True, 'in_function': True, 'apart': False, 'alerts': 2, 'alerts_after': 2}}}
        (root / 'results/results.json').write_text(json.dumps(recorded))
        data = iot_gui.benchmark()
        self.assertEqual([m['key'] for m in data['methods']], ['codeql', 'deepseek'])
        self.assertEqual([m['run'] for m in data['methods']], ['', ''])        # no detailed run of that name on this machine
        row = data['rows'][0]
        self.assertEqual((row['case'], row['project'], row['advisory'], row['group']), ('demo-case', 'Demo', 'CVE-0000-0001', '内存写'))
        self.assertEqual(row['results']['deepseek'], {'detected': True, 'in_function': True, 'apart': False, 'alerts': 2, 'alerts_after': 2, 'paths': False})
        self.assertTrue(all(run['kind'] == 'recorded' for run in data['runs']))

    def test_a_benchmark_case_opens_for_every_method(self):
        root = Path(self.temp.name)
        recorded = {'demo-case': {'cwe': 'CWE-122', 'codeql': {'detected': False, 'alerts': 1, 'alerts_after': 0},
                                  'deepseek': {'detected': True, 'alerts': 2, 'alerts_after': 0}}}
        (root / 'results/results.json').write_text(json.dumps(recorded))
        # without any output on this machine the case still opens: description and changed functions, no alerts
        detail = iot_gui.method_detail('deepseek', 'demo-case', 'before')
        self.assertEqual((detail['analysed'], detail['alerts'], detail['other_version']), (False, [], False))
        self.assertEqual(detail['label'][0]['function'], 'parse')
        self.assertFalse(iot_gui.benchmark()['rows'][0]['results']['codeql']['paths'])
        # the CodeQL baseline is read from the files `iot_bench.py run --method native` writes, sources from the default place
        baseline = root / 'results' / iot_gui.BASELINE
        baseline.mkdir(parents=True)
        (baseline / 'demo-case-before.sarif').write_text(json.dumps({'runs': [{'results': [
            {'ruleId': 'cpp/unbounded-write', 'message': {'text': 'unbounded'}, 'locations': [at('src/net.c', 12)]}]}]}))
        shutil.copytree(self.source, root / 'results/src/demo-case/before')
        self.assertTrue(iot_gui.benchmark()['rows'][0]['results']['codeql']['paths'])
        detail = iot_gui.method_detail('codeql', 'demo-case', 'before')
        self.assertEqual([(a['rule'], a['line'], a['in_label']) for a in detail['alerts']], [('cpp/unbounded-write', 12, True)])
        self.assertEqual(detail['selections']['entries'], [])
        paths = iot_gui.paths_of(iot_gui.method_snapshot('codeql', 'demo-case', 'before'), 'demo-case', 'before', 0)
        self.assertEqual([line['n'] for line in paths['sink']['code']][:2], [8, 9])
        for method, case, version in (('nobody', 'demo-case', 'before'), ('codeql', '../x', 'before'), ('codeql', 'demo-case', 'now'), ('codeql', 'other-case', 'before')):
            self.assertIsNone(iot_gui.method_detail(method, case, version))

    def test_two_analyses_started_from_the_page_are_compared(self):
        workspace = Path(self.temp.name) / 'work'
        for name, lines in (('v1', (30, 35)), ('v2', (35, 38))):
            directory = workspace / 'analyses' / name / 'CWE-122/barrier/before'
            directory.mkdir(parents=True)
            (directory / 'results.sarif').write_text(json.dumps(sarif([{'message': {'text': 'x'}, 'locations': [at('src/net.c', n)]} for n in lines])))
            (directory / 'results.json').write_text(json.dumps({'cwe': 'CWE-122', 'source_root': str(self.source)}))
        with mock.patch.dict(iot_gui.settings, {'workspace': workspace}):
            report = iot_gui.compare_runs('v1', 'v2')
            self.assertIsNone(iot_gui.compare_runs('v1', 'v1'))
            self.assertIsNone(iot_gui.compare_runs('v1', '../v2'))
            self.assertIsNone(iot_gui.compare_runs('v1', 'missing'))
        entry = report['classes'][0]
        self.assertEqual((entry['cwe'], entry['alerts_old'], entry['alerts_new'], entry['kept']), ('CWE-122', 2, 2, 1))
        self.assertEqual((entry['gone'], entry['new']), (['src/net.c:30'], ['src/net.c:38']))

    def test_every_chinese_text_of_the_page_has_an_english_form(self):
        root = Path(iot_gui.__file__).resolve().parent
        page = (root / 'iot/gui/index.html').read_text(encoding='utf-8')
        table = json.loads(re.search(r'<script type="application/json" id="en">(.*?)</script>', page, re.S).group(1))
        shown = page.replace(re.search(r'<script type="application/json" id="en">.*?</script>', page, re.S).group(0), '')
        self.assertNotIn('lang-button', page)        # the page is English only: there is no language switch
        self.assertNotRegex(page, r'<option \$\{')
        self.assertIn("addEventListener('popstate'", page)                # the browser's Back and Forward show the page of the address
        for part in ('id="f-example"', 'data-preset=', 'id="f-advanced"', 'Step 1: enter a repository'):      # the guided form for a new analysis
            self.assertIn(part, page)
        self.assertIn('tr class="click" tabindex="0" data-case=', page)      # a whole row of the benchmark list opens the case        # an option without a value would send its translated text
        shown += (root / 'iot_gui.py').read_text(encoding='utf-8')
        missing = set()
        for run in re.findall(r'[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef\u201c\u201d\u2026]+', shown):
            if run not in table:
                missing.update(part for part in re.split(r'[（）、：。；，]', run) if part and part not in table)
        self.assertEqual(missing, set())

if __name__ == '__main__':
    unittest.main()
