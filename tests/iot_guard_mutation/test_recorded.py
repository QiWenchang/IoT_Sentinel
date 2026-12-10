"""Check local CodeQL write-index recordings; rebuild when unavailable."""
import csv
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
INDEX = ROOT / '.cache/iot-guard-mutation-index-v1/writes.csv'
SOURCE = ROOT / 'examples/iot-fixtures/guard_mutation/main.c'
ARCHIVE = ROOT / '.cache/codeql/iot-guard-mutation-v1/src.zip'


@unittest.skipUnless(INDEX.is_file() and ARCHIVE.is_file(), 'rebuild the guard mutation index first')
class GuardMutationIndexTests(unittest.TestCase):
    def test_direct_writes_and_control_flow_negatives(self):
        with ZipFile(ARCHIVE) as archive:
            self.assertEqual(archive.read(SOURCE.as_posix().lstrip('/')), SOURCE.read_bytes())
        with INDEX.open(newline='') as stream:
            rows = [row for row in csv.DictReader(stream)
                    if row['guard_function'] == 'check_path' and row['call_function'] == 'consume']
        self.assertEqual({(int(row['call_line']), row['write_kind']) for row in rows},
                         {(9, 'variable'), (12, 'pointee_or_element'), (15, 'pointee_or_element')})
        self.assertTrue({int(row['call_line']) for row in rows}.isdisjoint({18, 21, 24, 27, 30}))
        # The last two deliberately mutate through an alias or a helper. Their
        # absence demonstrates the scope limit; it is never a safety verdict.


INDEX_V2 = ROOT / '.cache/iot-guard-mutation-index-v2/writes.csv'


@unittest.skipUnless(INDEX_V2.is_file(), 'rebuild the guard mutation side-effect index first')
class GuardMutationCallTests(unittest.TestCase):
    def test_pointer_helper_is_a_possible_side_effect_not_a_confirmed_write(self):
        with INDEX_V2.open(newline='') as stream:
            rows = [row for row in csv.DictReader(stream)
                    if row['guard_function'] == 'check_path' and row['call_function'] == 'consume']
        self.assertEqual({(int(row['call_line']), row['write_kind']) for row in rows},
                         {(9, 'variable'), (12, 'pointee_or_element'), (15, 'pointee_or_element'),
                          (30, 'possible_call_side_effect')})
        # The alias case is intentionally outside the model and is not proof of stability.
        self.assertFalse(any(int(row['call_line']) == 27 for row in rows))


BRANCH_INDEX = ROOT / '.cache/iot-guard-mutation-index-v2/writes-branch.csv'
NEGATED_INDEX = ROOT / '.cache/iot-guard-mutation-negated-index-v1/writes.csv'
NEGATED_SOURCE = ROOT / 'examples/iot-fixtures/guard_mutation_negated/main.c'
NEGATED_ARCHIVE = ROOT / '.cache/codeql/iot-guard-mutation-negated-v1/src.zip'


@unittest.skipUnless(BRANCH_INDEX.is_file() and NEGATED_INDEX.is_file() and NEGATED_ARCHIVE.is_file(),
                     'rebuild the same-branch write indexes first')
class GuardMutationBranchTests(unittest.TestCase):
    def test_same_branch_retains_direct_and_helper_cases(self):
        with BRANCH_INDEX.open(newline='') as stream:
            rows = [row for row in csv.DictReader(stream)
                    if row['guard_function'] == 'check_path' and row['call_function'] == 'consume']
        self.assertEqual({(int(row['call_line']), row['write_kind']) for row in rows},
                         {(9, 'variable'), (12, 'pointee_or_element'), (15, 'pointee_or_element'),
                          (30, 'possible_call_side_effect')})

    def test_negation_and_early_return_preserve_branch_and_disjoint_case(self):
        with ZipFile(NEGATED_ARCHIVE) as archive:
            self.assertEqual(archive.read(NEGATED_SOURCE.as_posix().lstrip('/')), NEGATED_SOURCE.read_bytes())
        with NEGATED_INDEX.open(newline='') as stream:
            rows = [row for row in csv.DictReader(stream)
                    if row['guard_function'] == 'check_path' and row['call_function'] == 'consume']
        self.assertEqual({(int(row['call_line']), row['write_kind']) for row in rows},
                         {(8, 'pointee_or_element'), (13, 'possible_call_side_effect')})
        self.assertFalse(any(int(row['call_line']) == 16 for row in rows))


FLOW_REPORT = ROOT / '.cache/iot-guard-mutation-report-v3/report.json'
MONGOOSE_REPORT = ROOT / '.cache/mongoose-guard-writes-after-v3/report.json'


@unittest.skipUnless(FLOW_REPORT.is_file(), 'rebuild the full guard mutation flow report')
class GuardMutationFlowReportTests(unittest.TestCase):
    def test_paths_keep_broad_and_same_branch_evidence_separate(self):
        import hashlib
        import json
        report = json.loads(FLOW_REPORT.read_text())
        source_sarif = ROOT / '.cache/iot-guard-mutation-flow-query-v1/results.sarif'
        self.assertEqual(report['sarif_sha256'], hashlib.sha256(source_sarif.read_bytes()).hexdigest())
        self.assertTrue(report['write_check_enabled'])
        self.assertEqual(len(report['entries']), 28)
        expected = {9: 'possible_direct_write', 12: 'possible_direct_write', 15: 'possible_direct_write',
                    18: 'no_direct_write_observed', 21: 'no_direct_write_observed',
                    24: 'no_direct_write_observed', 27: 'no_direct_write_observed',
                    30: 'possible_call_side_effect'}
        for entry in report['entries']:
            line = entry['path'][-1]['line']
            guards = [g for g in entry['guard_evidence'] if g['relation']['call_function'] == 'consume']
            self.assertEqual(len(guards), 1, (line, entry['id']))
            guard = guards[0]
            self.assertEqual(guard['write_analysis']['status'], expected[line])
            self.assertEqual(guard['same_branch_analysis']['status'], expected[line])
            self.assertEqual(guard['effective_verdict'], 'uncertain')
            for analysis in ('write_analysis', 'same_branch_analysis'):
                self.assertTrue(all(item['status'] == 'snapshot_verified'
                                    for item in guard[analysis]['writes']))


@unittest.skipUnless(MONGOOSE_REPORT.is_file(), 'rebuild the Mongoose write evidence report')
class MongooseMutationReportTests(unittest.TestCase):
    def test_broad_loop_candidates_and_same_branch_results_do_not_suppress(self):
        import hashlib
        import json
        report = json.loads(MONGOOSE_REPORT.read_text())
        source_sarif = ROOT / '.cache/mongoose-format-flow-v2/after.sarif'
        self.assertEqual(report['sarif_sha256'], hashlib.sha256(source_sarif.read_bytes()).hexdigest())
        self.assertEqual(len(report['entries']), 4)
        for entry in report['entries']:
            guard = entry['guard_evidence'][0]
            self.assertEqual(guard['relation']['guard_function'], 'mg_path_is_sane')
            self.assertEqual(guard['write_analysis']['status'], 'possible_call_side_effect')
            self.assertEqual(guard['same_branch_analysis']['status'], 'no_direct_write_observed')
            self.assertEqual(guard['effective_verdict'], 'uncertain')
            self.assertTrue(all(item['status'] == 'snapshot_verified' for item in guard['write_analysis']['writes']))
