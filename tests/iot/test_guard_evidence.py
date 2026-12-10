import csv
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.guard_evidence import attach_guard_evidence, read_guard_index, join_guard_arguments, render_guard_report
from iot.context_validator import verify_database_snapshot


def row(**changes):
    value = {'guard_file': 'main.c', 'guard_line': 3, 'guard_function': 'check',
             'controlling_result': 'true', 'shared_variable': 'value', 'argument_relation': 'direct',
             'call_file': 'main.c', 'call_line': 3, 'call_column': 25, 'call_end_line': 3,
             'call_end_column': 37, 'call_function': 'use', 'call_argument_index': 0,
             'argument_file': 'main.c', 'argument_line': 3, 'argument_column': 29,
             'argument_end_line': 3, 'argument_end_column': 33,
             'definition_file': 'main.c', 'definition_start': 1, 'definition_end': 1}
    return {**value, **changes}


class GuardEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'main.c').write_text('int check(char *p) { return 1; }\nvoid test(char *value) {\n  if (check(value))      use(value);\n}\n')
        self.db = self.root / 'db'
        self.db.mkdir()
        with ZipFile(self.db / 'src.zip', 'w') as archive:
            archive.write(self.root / 'main.c', (self.root / 'main.c').as_posix().lstrip('/'))

    def test_guard_matches_call_span_but_never_decides_safety(self):
        entries = [{'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        auxiliary = attach_guard_evidence(entries, [row(controlling_result='false')], self.root)
        self.assertEqual(len(auxiliary), 1)
        item = entries[0]['guard_evidence'][0]
        self.assertEqual(item['relation']['controlling_result'], 'false')
        self.assertEqual(item['effective_verdict'], 'uncertain')
        self.assertTrue(item['definition_complete'])
        self.assertTrue(any('modified' in limitation for limitation in item['limitations']))
        verify_database_snapshot(auxiliary, self.root, self.db)
        self.assertIsNone(item['context_error'])

    def test_missing_or_different_column_is_not_joined(self):
        entries = [{'path': [{'file': 'main.c', 'line': 3}], 'context_error': None},
                   {'path': [{'file': 'main.c', 'line': 3, 'column': 12}], 'context_error': None},
                   {'path': [{'file': 'main.c', 'line': 3, 'column': 26}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        self.assertTrue(all(not item['guard_evidence'] for item in entries))

    def test_changed_source_is_not_snapshot_verified(self):
        entries = [{'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        (self.root / 'main.c').write_text('int check(char *p) { return 0; }\nvoid test(char *value) {\n  if (check(value))      use(value);\n}\n')
        auxiliary = attach_guard_evidence(entries, [row()], self.root)
        verify_database_snapshot(auxiliary, self.root, self.db)
        self.assertIn('differs', auxiliary[0]['context_error'])
        self.assertEqual(auxiliary[0]['context'], [])
        self.assertEqual(auxiliary[0]['status'], 'unverified')

    def test_outside_source_and_malformed_indexes_fail_closed(self):
        entries = [{'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row(definition_file='../private.c')], self.root)
        self.assertTrue(entries[0]['guard_evidence'][0]['context_error'])
        self.assertEqual(entries[0]['guard_evidence'][0]['context'], [])
        path = self.root / 'bad.csv'
        path.write_text('guard_file,guard_line\nmain.c,1\n')
        with self.assertRaisesRegex(ValueError, 'missing required columns'):
            read_guard_index(path)

    def test_markdown_reports_evidence_without_safe_verdict(self):
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        entries[0]['guard_evidence'][0]['status'] = 'snapshot_verified'
        markdown = render_guard_report({'entries': entries})
        self.assertIn('check (main.c:3)', markdown)
        self.assertIn('不能证明检查有效', markdown)
        self.assertNotIn('已确认安全', markdown)

    def test_valid_index_and_duplicate_rows(self):
        path = self.root / 'valid.csv'
        r = row()
        with path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(r))
            writer.writeheader()
            writer.writerows([r, r])
        guards = read_guard_index(path)
        rows, stats = join_guard_arguments(guards, [r])
        self.assertEqual(stats['matched'], 2)
        entries = [{'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, rows, self.root)
        self.assertEqual(len(entries[0]['guard_evidence']), 1)

    def test_ambiguous_call_locations_are_not_associated(self):
        guard = row()
        joined, stats = join_guard_arguments([guard], [row(), row(argument_column=40)])
        self.assertEqual(joined, [])
        self.assertEqual(stats['ambiguous'], 1)

    def test_possible_write_keeps_uncertain_verdict_and_snapshot_context(self):
        from iot.guard_evidence import attach_write_evidence, read_write_index
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        guard_aux = attach_guard_evidence(entries, [row()], self.root)
        mutation = {key: row()[key] for key in ('guard_file', 'guard_line', 'guard_function',
                    'call_file', 'call_line', 'call_function', 'call_argument_index', 'shared_variable')}
        mutation.update(write_file='main.c', write_line=3, write_column=20, write_kind='variable')
        index = self.root / 'writes.csv'
        with index.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(mutation))
            writer.writeheader()
            writer.writerows([mutation, mutation])
        write_aux = attach_write_evidence(entries, read_write_index(index), self.root)
        verify_database_snapshot(guard_aux + write_aux, self.root, self.db)
        evidence = entries[0]['guard_evidence'][0]
        self.assertEqual(evidence['write_analysis']['status'], 'possible_direct_write')
        self.assertEqual(len(evidence['write_analysis']['writes']), 1)
        self.assertIsNone(write_aux[0]['context_error'])
        self.assertEqual(evidence['effective_verdict'], 'uncertain')
        self.assertIn('可能写入', render_guard_report({'entries': entries}))

    def test_no_observed_write_does_not_prove_stability(self):
        from iot.guard_evidence import attach_write_evidence
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        self.assertEqual(attach_write_evidence(entries, [], self.root), [])
        evidence = entries[0]['guard_evidence'][0]
        self.assertEqual(evidence['write_analysis']['status'], 'no_direct_write_observed')
        self.assertTrue(any('does not prove' in x for x in evidence['write_analysis']['limitations']))
        self.assertEqual(evidence['effective_verdict'], 'uncertain')
        self.assertIn('不证明数据未变化', render_guard_report({'entries': entries}))

    def test_write_index_rejects_invalid_kind(self):
        from iot.guard_evidence import read_write_index
        index = self.root / 'bad-writes.csv'
        index.write_text('guard_file,guard_line,guard_function,call_file,call_line,call_function,call_argument_index,shared_variable,write_file,write_line,write_column,write_kind\nmain.c,3,check,main.c,3,use,0,value,main.c,3,4,unexpected\n')
        with self.assertRaisesRegex(ValueError, 'invalid values'):
            read_write_index(index)

    def test_intervening_pointer_call_is_uncertain_not_a_confirmed_write(self):
        from iot.guard_evidence import attach_write_evidence
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        evidence = {key: row()[key] for key in ('guard_file', 'guard_line', 'guard_function',
                    'call_file', 'call_line', 'call_function', 'call_argument_index', 'shared_variable')}
        evidence.update(write_file='main.c', write_line=3, write_column=20, write_kind='possible_call_side_effect')
        attach_write_evidence(entries, [evidence], self.root)
        guard = entries[0]['guard_evidence'][0]
        self.assertEqual(guard['write_analysis']['status'], 'possible_call_side_effect')
        self.assertEqual(guard['effective_verdict'], 'uncertain')
        markdown = render_guard_report({'entries': entries})
        self.assertIn('可能产生副作用的调用', markdown)
        self.assertIn('不一定改变数据', markdown)

    def test_direct_write_and_possible_call_are_both_reported(self):
        from iot.guard_evidence import attach_write_evidence
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        base = {key: row()[key] for key in ('guard_file', 'guard_line', 'guard_function',
                'call_file', 'call_line', 'call_function', 'call_argument_index', 'shared_variable')}
        direct = {**base, 'write_file': 'main.c', 'write_line': 3, 'write_column': 20, 'write_kind': 'variable'}
        call = {**base, 'write_file': 'main.c', 'write_line': 3, 'write_column': 22, 'write_kind': 'possible_call_side_effect'}
        attach_write_evidence(entries, [direct, call], self.root)
        markdown = render_guard_report({'entries': entries})
        self.assertIn('发现可能写入及可能副作用调用', markdown)

    def test_broad_and_same_branch_results_are_kept_separate(self):
        from iot.guard_evidence import attach_write_evidence
        entries = [{'id': '0:0:0', 'path': [{'file': 'main.c', 'line': 3, 'column': 30}], 'context_error': None}]
        attach_guard_evidence(entries, [row()], self.root)
        base = {key: row()[key] for key in ('guard_file', 'guard_line', 'guard_function',
                'call_file', 'call_line', 'call_function', 'call_argument_index', 'shared_variable')}
        call = {**base, 'write_file': 'main.c', 'write_line': 3, 'write_column': 20, 'write_kind': 'possible_call_side_effect'}
        attach_write_evidence(entries, [call], self.root)
        attach_write_evidence(entries, [], self.root, analysis_key='same_branch_analysis')
        item = entries[0]['guard_evidence'][0]
        self.assertEqual(item['write_analysis']['status'], 'possible_call_side_effect')
        self.assertEqual(item['same_branch_analysis']['status'], 'no_direct_write_observed')
        self.assertTrue(any('omitted' in value for value in item['same_branch_analysis']['limitations']))
        self.assertEqual(item['effective_verdict'], 'uncertain')
        with self.assertRaisesRegex(ValueError, 'unsupported'):
            attach_write_evidence(entries, [], self.root, analysis_key='invented')
