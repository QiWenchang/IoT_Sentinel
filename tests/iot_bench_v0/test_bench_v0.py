"""Benchmark v0 schema, split rules, label resolution and scoring; needs no CodeQL or recorded results."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import bench_v0

spec = importlib.util.spec_from_file_location('iot_bench_cli', ROOT / 'scripts/iot_bench.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


def candidate(**changes):
    record = {
        'id': 'demo-cve-2020-0001', 'project': 'demo', 'family': 'demo', 'advisory_ids': ['CVE-2020-0001'],
        'advisory_urls': ['https://example.org/advisory'], 'repo_url': 'https://example.org/demo.git',
        'fix_commits': ['b' * 40], 'before_commit': 'a' * 40, 'cwe': 'CWE-121', 'language': 'C',
        'vulnerable_functions': [{'file': 'src/parse.c', 'function': 'parse'}], 'source_kind': 'network_recv',
        'source_detail': 'packet', 'sink_kind': 'memory_copy', 'sink_detail': 'memcpy', 'wrapper_involved': 'no',
        'taint_shape': 'yes', 'fix_kind': 'bounds check', 'build_system': 'make', 'build_risk': 'low',
        'build_notes': '', 'decision': 'accept', 'decision_reason': 'length reaches copy',
        'verification': {'advisory_checked': True, 'fix_commit_checked': True, 'patch_read': True}, 'notes': ''}
    record.update(changes)
    return record


def case(**changes):
    doc = {
        'schema_version': 1, 'id': 'demo-cve-2020-0001', 'project': 'demo', 'family': 'demo',
        'advisory_ids': ['CVE-2020-0001'], 'advisory_urls': [], 'repo_url': 'https://example.org/demo.git',
        'cwe': 'CWE-121', 'language': 'C', 'split': 'development', 'tier': 'A',
        'versions': {'before': {'commit': 'a' * 40}, 'after': {'commit': 'b' * 40}},
        'build': {'status': 'scripted', 'script': 'build.sh', 'submodules': False, 'notes': ''},
        'label': {'functions': [{'file': 'src/parse.c', 'function': 'parse'}],
                  'regions': {'before': [{'file': 'src/parse.c', 'function': 'parse', 'start_line': 10, 'end_line': 20}],
                              'after': [{'file': 'src/parse.c', 'function': 'parse', 'start_line': 12, 'end_line': 25}]},
                  'basis': 'function changed by the fix'},
        'source_kind': 'network_recv', 'source_detail': '', 'sink_kind': 'memory_copy', 'sink_detail': '',
        'wrapper_involved': 'no', 'oracle': {'status': 'pending', 'models': None, 'notes': ''},
        'observed_in_development': False, 'notes': ''}
    doc.update(changes)
    return doc


def sarif(path_lines, primary_line=None, file='src/parse.c', rule='demo/overflow', tags=('external/cwe/cwe-121',),
          in_extension=False):
    def loc(line):
        return {'physicalLocation': {'artifactLocation': {'uri': file, 'uriBaseId': '%SRCROOT%'},
                                     'region': {'startLine': line}}}
    result = {'ruleId': rule, 'locations': [loc(primary_line)] if primary_line else [],
              'codeFlows': [{'threadFlows': [{'locations': [{'location': loc(line)} for line in path_lines]}]}]}
    rules = [{'id': rule, 'properties': {'tags': ['security', *tags]}}]
    tool = {'driver': {'name': 'CodeQL', 'rules': [] if in_extension else rules},
            'extensions': [{'name': 'pack', 'rules': rules}] if in_extension else []}
    return {'version': '2.1.0', 'runs': [{'tool': tool, 'results': [result]}]}


class CandidateTests(unittest.TestCase):
    def test_accepts_a_fully_verified_record(self):
        self.assertEqual(bench_v0.validate_candidate(candidate())['decision'], 'accept')

    def test_accept_requires_every_verification_flag(self):
        for flag in ('advisory_checked', 'fix_commit_checked', 'patch_read'):
            verification = {'advisory_checked': True, 'fix_commit_checked': True, 'patch_read': True, flag: False}
            with self.assertRaisesRegex(ValueError, 'verification flag'):
                bench_v0.validate_candidate(candidate(verification=verification))

    def test_accept_requires_commits_functions_and_taint_shape(self):
        for changes in ({'fix_commits': []}, {'before_commit': None}, {'vulnerable_functions': []},
                        {'taint_shape': 'no'}, {'repo_url': None}, {'before_commit': 'b' * 40}):
            with self.assertRaises(ValueError, msg=changes):
                bench_v0.validate_candidate(candidate(**changes))

    def test_rejected_record_may_lack_commits(self):
        record = candidate(decision='reject', fix_commits=[], before_commit=None, vulnerable_functions=[],
                           repo_url=None, taint_shape='no',
                           verification={'advisory_checked': True, 'fix_commit_checked': False, 'patch_read': False})
        self.assertEqual(bench_v0.validate_candidate(record)['decision'], 'reject')

    def test_rejects_short_sha_bad_identifier_and_unknown_field(self):
        for changes in ({'fix_commits': ['abc123']}, {'advisory_ids': ['CVE-20-1']}, {'advisory_ids': []},
                        {'cwe': 'CWE-416'}, {'id': 'Demo_1'}, {'extra': 1},
                        {'vulnerable_functions': [{'file': '/abs/x.c', 'function': 'f'}]}):
            with self.assertRaises(ValueError, msg=changes):
                bench_v0.validate_candidate(candidate(**changes))

    def test_ghsa_identifier_is_accepted(self):
        bench_v0.validate_candidate(candidate(advisory_ids=['GHSA-9vjj-v46c-c5qf']))

    def test_candidate_file_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'group.json'
            path.write_text(json.dumps({'schema_version': 1, 'group': 'g', 'candidates': [candidate(), candidate()]}))
            with self.assertRaisesRegex(ValueError, 'duplicate candidate id'):
                bench_v0.load_candidates(path)
            path.write_text(json.dumps({'schema_version': 1, 'group': 'g', 'candidates': [candidate()]}))
            self.assertEqual(len(bench_v0.load_candidates(path)['candidates']), 1)
            self.assertEqual(cli.main(['validate-candidates', str(path)]), 0)


class CaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

    def write(self, *cases, script=True):
        for doc in cases:
            directory = self.root / 'bench/cases' / doc['id']
            directory.mkdir(parents=True, exist_ok=True)
            (directory / 'case.json').write_text(json.dumps(doc))
            if script:
                (directory / 'build.sh').write_text('true\n')
        return bench_v0.load_cases(self.root / 'bench', self.root)

    def test_valid_case_loads(self):
        self.assertEqual([c['id'] for c in self.write(case())], ['demo-cve-2020-0001'])

    def test_observed_case_cannot_be_test_split(self):
        with self.assertRaisesRegex(ValueError, 'already observed'):
            bench_v0.validate_case(case(split='test', observed_in_development=True), self.root)

    def test_scripted_build_needs_script_file_and_repo(self):
        with self.assertRaisesRegex(ValueError, 'missing file build.sh'):
            self.write(case(), script=False)
        with self.assertRaisesRegex(ValueError, 'needs repo_url'):
            bench_v0.validate_case(case(repo_url=None), self.root)

    def test_unscripted_build_needs_artifacts_inside_workspace(self):
        build = {'status': 'legacy_unscripted', 'script': None, 'submodules': False, 'notes': ''}
        with self.assertRaisesRegex(ValueError, 'existing artifacts'):
            bench_v0.validate_case(case(build=build), self.root)
        artifacts = {v: {'database': f'db/{v}', 'source_root': f'src/{v}'} for v in ('before', 'after')}
        doc = bench_v0.validate_case(case(build=build, artifacts=artifacts), self.root)
        paths = bench_v0.artifact_paths(doc, self.root, self.root / 'work')
        self.assertEqual(paths['after']['database'], self.root / 'db/after')
        artifacts['before']['database'] = '../outside'
        with self.assertRaises(ValueError):
            bench_v0.validate_case(case(build=build, artifacts=artifacts), self.root)

    def test_default_artifacts_live_in_work_directory(self):
        paths = bench_v0.artifact_paths(case(), self.root, self.root / 'work')
        self.assertEqual(paths['before']['database'], self.root / 'work/db/demo-cve-2020-0001/before')
        self.assertEqual(paths['before']['source_root'], self.root / 'work/src/demo-cve-2020-0001/before')

    def test_regions_must_name_labelled_functions(self):
        doc = case()
        doc['label']['regions']['before'][0]['function'] = 'other'
        with self.assertRaisesRegex(ValueError, 'not in label.functions'):
            bench_v0.validate_case(doc, self.root)

    def test_identical_commits_and_detectable_without_model_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'identical'):
            bench_v0.validate_case(case(versions={'before': {'commit': 'a' * 40}, 'after': {'commit': 'a' * 40}}), self.root)
        with self.assertRaisesRegex(ValueError, 'model file'):
            bench_v0.validate_case(case(oracle={'status': 'detectable', 'models': None, 'notes': ''}), self.root)

    def test_family_and_advisory_cannot_span_cases_or_splits(self):
        other = case(id='demo-cve-2020-0002', advisory_ids=['CVE-2020-0002'], split='test')
        with self.assertRaisesRegex(ValueError, 'both development and test'):
            self.write(case(), other)
        duplicate = case(id='demo-cve-2020-0003')
        (self.root / 'bench/cases/demo-cve-2020-0002/case.json').unlink()
        with self.assertRaisesRegex(ValueError, 'appears in both'):
            self.write(case(), duplicate)

    def split_file(self, families, observed=()):
        path = self.root / 'bench/split.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'schema_version': 1, 'rule': 'test', 'observed_families': list(observed),
                                    'families': families}))
        return path

    def test_split_rule_is_deterministic_and_observed_families_are_development(self):
        self.assertEqual(bench_v0.split_for('Demo', {'demo'}), 'development')
        self.assertEqual(bench_v0.split_for('tomato', set()), 'development')
        self.assertEqual(bench_v0.split_for('ppp', set()), 'test')
        self.assertEqual(bench_v0.split_for(' PPP ', set()), 'test')

    def test_split_file_must_agree_with_the_rule(self):
        self.assertEqual(bench_v0.load_split(self.split_file({'ppp': 'test', 'demo': 'development'}, ['demo'])),
                         {'ppp': 'test', 'demo': 'development'})
        with self.assertRaisesRegex(ValueError, 'the rule assigns test'):
            bench_v0.load_split(self.split_file({'ppp': 'development'}))
        with self.assertRaisesRegex(ValueError, 'observed families missing'):
            bench_v0.load_split(self.split_file({'ppp': 'test'}, ['demo']))
        with self.assertRaisesRegex(ValueError, 'invalid split entry'):
            bench_v0.load_split(self.split_file({'PPP': 'test'}))

    def test_cases_must_follow_the_split_file(self):
        self.split_file({'demo': 'development'}, ['demo'])
        self.assertEqual(len(self.write(case())), 1)
        self.split_file({'ppp': 'test'})
        with self.assertRaisesRegex(ValueError, 'no entry in split.json'):
            self.write(case())
        self.split_file({'ppp': 'test'})
        with self.assertRaisesRegex(ValueError, 'assigns family'):
            self.write(case(family='ppp', project='ppp'))

    def test_directory_name_must_match_id(self):
        directory = self.root / 'bench/cases/wrong-name'
        directory.mkdir(parents=True)
        (directory / 'case.json').write_text(json.dumps(case()))
        (directory / 'build.sh').write_text('true\n')
        with self.assertRaisesRegex(ValueError, 'directory name'):
            bench_v0.load_cases(self.root / 'bench', self.root)


class LabelTests(unittest.TestCase):
    RANGES = [{'function': 'parse', 'file': 'src/parse.c', 'start_line': 10, 'end_line': 20},
              {'function': 'parse', 'file': 'src/other.c', 'start_line': 1, 'end_line': 5},
              {'function': 'helper', 'file': 'src/parse.c', 'start_line': 30, 'end_line': 40},
              {'function': 'variant', 'file': 'src/parse.c', 'start_line': 50, 'end_line': 55},
              {'function': 'variant', 'file': 'src/parse.c', 'start_line': 60, 'end_line': 66}]

    def test_regions_match_file_and_name_and_report_missing(self):
        functions = [{'file': 'src/parse.c', 'function': 'parse'}, {'file': 'src/parse.c', 'function': 'gone'}]
        regions, missing = bench_v0.regions_for(functions, self.RANGES)
        self.assertEqual(regions, [{'file': 'src/parse.c', 'function': 'parse', 'start_line': 10, 'end_line': 20}])
        self.assertEqual(missing, [{'file': 'src/parse.c', 'function': 'gone'}])

    def test_cpp_method_label_matches_the_qualified_name(self):
        ranges = [{'function': 'measure', 'qualified': 'Watch::measure', 'file': 'src/w.cpp', 'start_line': 3, 'end_line': 9}]
        for name in ('Watch::measure', 'measure'):
            regions, missing = bench_v0.regions_for([{'file': 'src/w.cpp', 'function': name}], ranges)
            self.assertEqual([(r['function'], r['start_line']) for r in regions], [(name, 3)])
            self.assertEqual(missing, [])
        self.assertEqual(bench_v0.regions_for([{'file': 'src/w.cpp', 'function': 'Other::measure'}], ranges)[1],
                         [{'file': 'src/w.cpp', 'function': 'Other::measure'}])

    def test_every_definition_of_a_function_becomes_a_region(self):
        regions, missing = bench_v0.regions_for([{'file': 'src/parse.c', 'function': 'variant'}], self.RANGES)
        self.assertEqual([(r['start_line'], r['end_line']) for r in regions], [(50, 55), (60, 66)])
        self.assertEqual(missing, [])

    def test_line_regions_map_back_to_overlapping_functions(self):
        legacy = [{'file': 'src/parse.c', 'start_line': 18, 'end_line': 32}]
        self.assertEqual(bench_v0.functions_in(legacy, self.RANGES),
                         [{'file': 'src/parse.c', 'function': 'parse'}, {'file': 'src/parse.c', 'function': 'helper'}])
        self.assertEqual(bench_v0.functions_in([{'file': 'src/parse.c', 'start_line': 21, 'end_line': 29}], self.RANGES), [])


class ScoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.work = self.root / 'work'
        self.case = case()

    def add(self, method, version, document, case_id=None):
        path = self.root / f'{method}-{case_id or self.case["id"]}-{version}.sarif'
        path.write_text(json.dumps(document))
        bench_v0.record_run(self.work, method, {'case_id': case_id or self.case['id'], 'version': version,
                                                'status': 'succeeded', 'sarif': path.name, 'origin': 'imported'})

    def rows(self, cases=None):
        return bench_v0.score(cases or [self.case], bench_v0.load_runs(self.work, self.root), self.root)

    def test_detected_and_discriminated(self):
        self.add('tool', 'before', sarif([3, 15], primary_line=15))
        self.add('tool', 'after', sarif([3, 5]))
        row = self.rows()[0]
        self.assertTrue(row['detected'])
        self.assertTrue(row['primary_hit'])
        self.assertFalse(row['after_hit'])
        self.assertTrue(row['discriminated'])
        self.assertEqual((row['before']['results'], row['before']['paths']), (1, 1))

    def test_unrelated_rule_through_the_label_is_not_a_same_class_detection(self):
        self.add('tool', 'before', sarif([15], rule='demo/path', tags=('external/cwe/cwe-022',)))
        self.add('tool', 'after', sarif([1]))
        row = self.rows()[0]
        self.assertTrue(row['detected'])
        self.assertIs(row['detected_same_class'], False)
        self.assertIs(row['discriminated_same_class'], False)
        self.assertTrue(row['discriminated'])

    def test_same_class_uses_the_weakness_family_and_extension_rules(self):
        # The case is CWE-121; a rule tagged CWE-787 from an extension pack is the same class.
        self.add('tool', 'before', sarif([15], tags=('external/cwe/cwe-787',), in_extension=True))
        self.add('tool', 'after', sarif([22], tags=('external/cwe/cwe-078',)))
        row = self.rows()[0]
        self.assertTrue(row['detected_same_class'])
        self.assertTrue(row['after_hit'])
        self.assertIs(row['after_hit_same_class'], False)
        self.assertTrue(row['discriminated_same_class'])
        self.assertIs(row['discriminated'], False)
        self.assertEqual(row['before']['matched_paths_same_class'], 1)

    def test_every_supported_cwe_has_a_family(self):
        self.assertEqual(set(bench_v0.CWE_FAMILIES), bench_v0.CWES)

    def test_after_uses_its_own_line_regions(self):
        # Line 22 is outside the before region (10-20) but inside the after region (12-25).
        self.add('tool', 'before', sarif([15]))
        self.add('tool', 'after', sarif([22]))
        row = self.rows()[0]
        self.assertTrue(row['after_hit'])
        self.assertFalse(row['discriminated'])

    def test_miss_is_false_but_missing_run_is_none(self):
        self.add('tool', 'before', sarif([3]))
        row = self.rows()[0]
        self.assertIs(row['detected'], False)
        self.assertIsNone(row['after_hit'])
        self.assertIsNone(row['discriminated'])
        self.assertEqual(row['after']['status'], 'not_run')

    def test_unlabelled_version_is_not_scored(self):
        self.case['label']['regions'] = {}
        self.add('tool', 'before', sarif([15]))
        row = self.rows()[0]
        self.assertIsNone(row['detected'])
        self.assertEqual(row['before']['results'], 1)
        self.assertIn('no label regions', row['before']['diagnostic'])

    def test_invalid_sarif_becomes_invalid_evidence(self):
        self.add('tool', 'before', {'version': '1.0'})
        row = self.rows()[0]
        self.assertEqual(row['before']['status'], 'invalid_evidence')
        self.assertIsNone(row['detected'])

    def test_summary_excludes_unscored_cases_from_denominators(self):
        second = case(id='other-cve-2020-0002', project='other', family='other', advisory_ids=['CVE-2020-0002'],
                      cwe='CWE-78')
        self.add('tool', 'before', sarif([15]))
        self.add('tool', 'after', sarif([1]))
        summary = bench_v0.summarize(self.rows([self.case, second]))
        overall = next(s for s in summary if s['cwe'] == 'all')
        self.assertEqual((overall['cases'], overall['scored'], overall['detected']), (2, 1, 1))
        self.assertEqual((overall['discrimination_scored'], overall['discriminated']), (1, 1))
        self.assertEqual({s['cwe'] for s in summary}, {'all', 'CWE-121', 'CWE-78'})
        report = bench_v0.markdown(self.rows([self.case, second]), summary)
        self.assertIn('| tool | development | all | 2 | 1 | 1 | 1 / 1 | 1 | 1 / 1 |', report)

    def test_record_run_replaces_the_same_case_and_version(self):
        self.add('tool', 'before', sarif([3]))
        self.add('tool', 'before', sarif([15]))
        records = bench_v0.load_runs(self.work, self.root)['tool']
        self.assertEqual(len(records), 1)
        self.assertTrue(self.rows()[0]['detected'])

    def test_run_file_rejects_sarif_outside_workspace(self):
        bench_v0.record_run(self.work, 'tool', {'case_id': 'x', 'version': 'before', 'status': 'succeeded',
                                                'sarif': '../escape.sarif', 'origin': 'imported'})
        with self.assertRaises(ValueError):
            bench_v0.load_runs(self.work, self.root)


if __name__ == '__main__':
    unittest.main()
