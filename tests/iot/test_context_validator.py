import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.context_validator import collect_paths, validate_review, verify_database_snapshot, add_supporting_context, add_direct_callee_context, add_second_hop_callee_context, apply_review_policy

spec = importlib.util.spec_from_file_location('review_iot_paths', ROOT / 'scripts/review_iot_paths.py')
review_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review_tool)


def make_sarif(uri='main.c', include_flow=True):
    result = {'ruleId': 'iot/test'}
    if include_flow:
        result['codeFlows'] = [{'threadFlows': [{'locations': [
            {'location': {'physicalLocation': {'artifactLocation': {'uri': uri}, 'region': {'startLine': 1}}}},
            {'location': {'physicalLocation': {'artifactLocation': {'uri': uri}, 'region': {'startLine': 3}}}}]}]}]
    return {'version': '2.1.0', 'runs': [{'results': [result]}]}


class ContextReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'main.c').write_text('char *source(void);\nvoid check(char *p) {\n  system(p);\n}\n')
        self.database = self.root / 'db'
        self.database.mkdir()
        with ZipFile(self.database / 'src.zip', 'w') as archive:
            archive.write(self.root / 'main.c', (self.root / 'main.c').as_posix().lstrip('/'))
        self.sarif = self.root / 'in.sarif'
        self.sarif.write_text(json.dumps(make_sarif()))

    def test_valid_evidence_and_uncertain_are_accepted(self):
        _, entries = collect_paths(self.sarif, self.root)
        valid = {'verdict': 'vulnerable', 'reason': 'source reaches command',
                 'evidence': [{'file': 'main.c', 'line': 3, 'quote': 'system(p);'}], 'missing_evidence': []}
        self.assertEqual(validate_review(valid, entries[0]), valid)
        uncertain = {'verdict': 'uncertain', 'reason': 'missing trust boundary', 'evidence': [], 'missing_evidence': ['entry']}
        self.assertEqual(validate_review(uncertain, entries[0]), uncertain)
        uncertain['missing_evidence'] = []
        with self.assertRaises(ValueError):
            validate_review(uncertain, entries[0])

    def test_invented_evidence_or_decisive_without_evidence_is_rejected(self):
        _, entries = collect_paths(self.sarif, self.root)
        bad = {'verdict': 'not_vulnerable', 'reason': 'safe',
               'evidence': [{'file': 'main.c', 'line': 3, 'quote': 'if safe'}], 'missing_evidence': []}
        with self.assertRaises(ValueError):
            validate_review(bad, entries[0])
        bad['evidence'] = []
        with self.assertRaises(ValueError):
            validate_review(bad, entries[0])

    def test_outside_or_missing_path_is_retained_as_uncertain(self):
        for data in (make_sarif('../secret.c'), make_sarif(include_flow=False)):
            self.sarif.write_text(json.dumps(data))
            _, entries = collect_paths(self.sarif, self.root)
            self.assertEqual(len(entries), 1)
            self.assertIsNotNone(entries[0]['context_error'])
            self.assertEqual(entries[0]['context'], [])

    def test_included_cpp_implementation_is_accepted_and_snapshot_checked(self):
        source = self.root / 'form.inl'
        source.write_text('void start(void);\nvoid handle(void) {\n  start();\n}\n')
        self.sarif.write_text(json.dumps(make_sarif('form.inl')))
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.write(source, source.as_posix().lstrip('/'))
        _, entries = collect_paths(self.sarif, self.root)
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIsNone(entries[0]['context_error'])
        self.assertEqual(entries[0]['context'][0]['file'], 'form.inl')

    def test_failed_review_is_uncertain_and_preserves_sarif(self):
        original = self.sarif.read_bytes()
        output = self.root / 'review.json'
        preview = self.root / 'approved.json'
        preview_argv = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                        '--database', str(self.database), '--cwe', 'CWE-78', '--output', str(preview), '--preview']
        with patch.object(sys, 'argv', preview_argv):
            self.assertEqual(review_tool.main(), 0)
        argv = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78', '--output', str(output), '--approved-preview', str(preview)]
        fake = {'choices': [{'finish_reason': 'stop', 'message': {'content': '{invalid'}}]}
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', return_value='dummy'), \
             patch.object(review_tool, 'request_json', return_value=fake) as call:
            self.assertEqual(review_tool.main(), 2)
        self.assertEqual(call.call_count, 2)
        result = json.loads(output.read_text())
        self.assertEqual(result['reviews'][0]['review']['verdict'], 'uncertain')
        self.assertEqual(result['failed_count'], 1)
        self.assertEqual(result['reviews'][0]['attempts'], 2)
        self.assertEqual(self.sarif.read_bytes(), original)

    def test_preview_requires_no_key_and_cannot_overwrite_sarif(self):
        output = self.root / 'preview.json'
        argv = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78', '--output', str(output), '--preview']
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key requested')):
            self.assertEqual(review_tool.main(), 0)
        self.assertEqual(len(json.loads(output.read_text())['requests']), 1)
        argv[argv.index(str(output))] = str(self.sarif)
        with patch.object(sys, 'argv', argv):
            self.assertEqual(review_tool.main(), 1)

    def test_heap_overflow_preview_keeps_memory_checks_and_source_binding(self):
        output = self.root / 'heap-preview.json'
        argv = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-122', '--output', str(output), '--preview']
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key requested')):
            self.assertEqual(review_tool.main(), 0)
        preview = json.loads(output.read_text())
        self.assertEqual(preview['cwe'], 'CWE-122')
        body = preview['requests'][0]['body']
        self.assertIn('signed-to-unsigned', body['messages'][0]['content'])
        self.assertEqual(json.loads(body['messages'][1]['content'])['cwe'], 'CWE-122')
        self.assertEqual(len(preview['database_source_archive_sha256']), 64)

    def test_analysis_note_is_previewed_and_bound_to_request(self):
        preview = self.root / 'note-preview.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78']
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview', '--analysis-note', 'Callback flow is an assumption']):
            self.assertEqual(review_tool.main(), 0)
        body = json.loads(preview.read_text())['requests'][0]['body']
        payload = json.loads(body['messages'][1]['content'])
        self.assertEqual(payload['analysis_note_untrusted'], 'Callback flow is an assumption')
        argv = base + ['--output', str(self.root / 'review.json'), '--approved-preview', str(preview), '--analysis-note', 'Changed assumption']
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')):
            self.assertEqual(review_tool.main(), 1)

    def test_modified_source_is_rejected_before_key_or_network(self):
        preview = self.root / 'preview.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root), '--database', str(self.database), '--cwe', 'CWE-78']
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        (self.root / 'main.c').write_text('char *source(void);\nvoid check(char *p) {\n  system(p); /* changed */\n}\n')
        argv = base + ['--output', str(self.root / 'review.json'), '--approved-preview', str(preview)]
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')), \
             patch.object(review_tool, 'request_json', side_effect=AssertionError('network called')):
            self.assertEqual(review_tool.main(), 1)
        self.assertFalse((self.root / 'review.json').exists())

    def test_database_snapshot_mismatch_fails_closed(self):
        (self.root / 'main.c').write_text('char *source(void);\nvoid check(char *p) {\n  system(p); /* changed */\n}\n')
        _, entries = collect_paths(self.sarif, self.root)
        snapshot_sha = verify_database_snapshot(entries, self.root, self.database)
        self.assertEqual(len(snapshot_sha), 64)
        self.assertIn('differs', entries[0]['context_error'])
        self.assertEqual(entries[0]['context'], [])

    def test_changed_database_archive_is_rejected_before_network(self):
        preview = self.root / 'preview.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78']
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.writestr('another.c', '/* different database */')
        argv = base + ['--output', str(self.root / 'review.json'), '--approved-preview', str(preview)]
        with patch.object(sys, 'argv', argv), patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')), \
             patch.object(review_tool, 'request_json', side_effect=AssertionError('network called')):
            self.assertEqual(review_tool.main(), 1)

    def test_supporting_context_is_explicit_and_confined(self):
        _, entries = collect_paths(self.sarif, self.root)
        add_supporting_context(entries, self.root, ['main.c:3'])
        self.assertEqual(entries[0]['context'][-1]['origin'], 'explicit_supporting_location')
        self.assertTrue(any(line['line'] == 3 for line in entries[0]['context'][-1]['lines']))
        self.assertIsNone(entries[0]['context_error'])
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIsNone(entries[0]['context_error'])
        with self.assertRaises(ValueError):
            add_supporting_context(entries, self.root, ['../secret.c:1'])

    def test_nearby_callee_collection_is_bounded_and_confined(self):
        helper = self.root / 'helper.c'
        helper.write_text('int safe(int p) {\n  return p == 1;\n}\n')
        index = self.root / 'callees.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,3,safe,helper.c,1,3\n'
                         'main.c,3,duplicate,helper.c,1,3\n'
                         'main.c,3,escape,../secret.c,1,2\n'
                         'main.c,100,distant,helper.c,1,3\n'
                         'main.c,3,oversize,helper.c,1,1000\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index)
        contexts = [c for c in entries[0]['context'] if c.get('origin') == 'nearby_direct_callee']
        self.assertEqual(len(contexts), 1)
        self.assertEqual(contexts[0]['file'], 'helper.c')
        self.assertEqual([line['line'] for line in contexts[0]['lines']], [1, 2, 3])
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIn('not uniquely present', entries[0]['context_error'])

    def test_callee_context_changes_invalidate_approved_preview(self):
        helper = self.root / 'helper.c'
        helper.write_text('int safe(int p) { return p == 1; }\n')
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.write(helper, helper.as_posix().lstrip('/'))
        index = self.root / 'callees.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,3,safe,helper.c,1,1\n')
        preview = self.root / 'preview-callee.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78', '--direct-callee-index', str(index)]
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n')
        with patch.object(sys, 'argv', base + ['--output', str(self.root / 'review.json'), '--approved-preview', str(preview)]), \
             patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')):
            self.assertEqual(review_tool.main(), 1)

    def test_indirect_candidates_are_labeled_bounded_and_preview_bound(self):
        helper = self.root / 'helper.c'
        helper.write_text('int callback(int p) {\n  return p;\n}\n')
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.write(helper, helper.as_posix().lstrip('/'))
        index = self.root / 'indirect.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,3,callback,helper.c,1,3\n')
        preview = self.root / 'indirect-preview.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78', '--indirect-callee-index', str(index)]
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        data = json.loads(preview.read_text())
        helper_context = next(c for c in data['entries'][0]['context'] if c.get('callee') == 'callback')
        self.assertEqual(helper_context['origin'], 'possible_indirect_callee')
        self.assertEqual([line['line'] for line in helper_context['lines']], [1, 2, 3])
        with patch.object(sys, 'argv', base + ['--output', str(self.root / 'out.json'), '--approved-preview', str(preview), '--callee-max-lines', '2']), \
             patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')):
            self.assertEqual(review_tool.main(), 1)
        with patch.object(sys, 'argv', base + ['--output', str(self.root / 'bad.json'), '--preview', '--callee-distance', '13']):
            self.assertEqual(review_tool.main(), 1)

    def test_expanded_callee_window_includes_only_complete_definitions(self):
        helper = self.root / 'helper.c'
        helper.write_text('\n'.join('line ' + str(i) for i in range(1, 101)) + '\n')
        index = self.root / 'nearby.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,10,helper,helper.c,1,100\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index)
        self.assertEqual(len(entries[0]['context']), 1)
        add_direct_callee_context(entries, self.root, index, distance=8, max_function_lines=100)
        self.assertEqual(len(entries[0]['context'][-1]['lines']), 100)

    def test_field_callback_requires_registration_and_verifies_snapshot(self):
        helper = self.root / 'helper.c'
        helper.write_text('int callback(int p) { return p; }\nint (*registration)(int) = callback;\n')
        index = self.root / 'field.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end,assignment_file,assignment_line\n'
                         'main.c,3,callback,helper.c,1,1,helper.c,2\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index, origin='field_assignment_candidate', require_assignment=True)
        self.assertEqual([c['origin'] for c in entries[0]['context'][1:]],
                         ['field_assignment_candidate', 'possible_callback_assignment'])
        self.assertTrue(any('registration' in line['text'] for line in entries[0]['context'][-1]['lines']))
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIsNotNone(entries[0]['context_error'])
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end,assignment_file,assignment_line\n'
                         'main.c,3,callback,helper.c,1,1,../outside.c,1\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index, require_assignment=True)
        self.assertEqual(len(entries[0]['context']), 1)
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n')
        with self.assertRaises(ValueError):
            add_direct_callee_context(entries, self.root, index, require_assignment=True)

    def test_second_hop_is_bounded_deduplicated_and_does_not_recurse(self):
        (self.root / 'helper.c').write_text('void helper(void) {\n  check();\n  helper();\n}\n')
        (self.root / 'check.c').write_text('void check(void) {\n  deeper();\n}\n')
        (self.root / 'deep.c').write_text('void deeper(void) {}\n')
        index = self.root / 'direct.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,3,helper,helper.c,1,4\n'
                         'helper.c,2,check,check.c,1,3\n'
                         'helper.c,3,helper,helper.c,1,4\n'
                         'check.c,2,deeper,deep.c,1,1\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index)
        add_second_hop_callee_context(entries, self.root, index)
        contexts = entries[0]['context']
        self.assertEqual([c['callee'] for c in contexts if c.get('origin') == 'second_hop_direct_callee'], ['check'])
        self.assertEqual(contexts[-1]['possible_callers'][0]['callee'], 'helper')
        self.assertEqual(sum(c.get('callee') == 'helper' for c in contexts), 1)
        self.assertFalse(any(c.get('callee') == 'deeper' for c in contexts))
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIsNotNone(entries[0]['context_error'])

    def test_second_hop_preview_binds_all_selected_source(self):
        helper = self.root / 'helper.c'
        helper.write_text('void helper(void) {\n  check();\n}\nvoid check(void) {}\n')
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.write(helper, helper.as_posix().lstrip('/'))
        index = self.root / 'direct.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end\n'
                         'main.c,3,helper,helper.c,1,3\nhelper.c,2,check,helper.c,4,4\n')
        preview = self.root / 'preview-second.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78', '--direct-callee-index', str(index), '--second-hop']
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        self.assertTrue(any(c.get('origin') == 'second_hop_direct_callee'
                            for c in json.loads(preview.read_text())['entries'][0]['context']))
        helper.write_text('void helper(void) {\n  check();\n}\nvoid check(void) { /* changed */ }\n')
        with patch.object(sys, 'argv', base + ['--output', str(self.root / 'review.json'), '--approved-preview', str(preview)]), \
             patch.object(review_tool, 'read_api_key', side_effect=AssertionError('key read')):
            self.assertEqual(review_tool.main(), 1)

    def test_callback_object_flow_requires_both_local_evidence_locations(self):
        helper = self.root / 'callback.c'
        helper.write_text('void callback(void) {}\nvoid (*p)(void) = callback;\nvoid run(void) { call(&p); }\n')
        with ZipFile(self.database / 'src.zip', 'a') as archive:
            archive.write(helper, helper.as_posix().lstrip('/'))
        index = self.root / 'object.csv'
        index.write_text('call_file,call_line,callee,definition_file,definition_start,definition_end,assignment_file,assignment_line,registration_file,registration_line\n'
                         'main.c,3,callback,callback.c,1,1,callback.c,2,callback.c,3\n')
        _, entries = collect_paths(self.sarif, self.root)
        add_direct_callee_context(entries, self.root, index, origin='callback_object_flow_candidate',
                                  require_assignment=True, require_registration=True)
        self.assertEqual([c['origin'] for c in entries[0]['context'][1:]],
                         ['callback_object_flow_candidate', 'possible_callback_assignment', 'possible_callback_object_flow_source'])
        verify_database_snapshot(entries, self.root, self.database)
        self.assertIsNone(entries[0]['context_error'])
        helper.write_text('void callback(void) {}\nvoid (*p)(void) = callback;\nvoid run(void) { /* changed */ }\n')
        verify_database_snapshot(entries, self.root, self.database)
        # Entries bind the content hash captured at collection time; a new collection detects mutations.
        _, fresh = collect_paths(self.sarif, self.root)
        add_direct_callee_context(fresh, self.root, index, origin='callback_object_flow_candidate',
                                  require_assignment=True, require_registration=True)
        verify_database_snapshot(fresh, self.root, self.database)
        self.assertIn('differs', fresh[0]['context_error'])

    def test_model_suggestion_never_becomes_automatic_verdict(self):
        for suggested in ('vulnerable', 'not_vulnerable', 'uncertain'):
            policy = apply_review_policy({'verdict': suggested})
            self.assertEqual(policy['model_suggestion'], suggested)
            self.assertEqual(policy['effective_verdict'], 'uncertain')
            self.assertIn('no automatic suppression', policy['verification'])

    def test_retry_usage_is_counted_without_losing_candidate(self):
        preview = self.root / 'preview.json'
        base = ['review_iot_paths.py', '--sarif', str(self.sarif), '--source-root', str(self.root),
                '--database', str(self.database), '--cwe', 'CWE-78']
        with patch.object(sys, 'argv', base + ['--output', str(preview), '--preview']):
            self.assertEqual(review_tool.main(), 0)
        verdict = {'verdict': 'uncertain', 'reason': 'entry not established', 'evidence': [],
                   'missing_evidence': ['trusted entry']}
        responses = [
            {'choices': [{'finish_reason': 'stop', 'message': {'content': '{bad'}}],
             'usage': {'prompt_tokens': 6, 'completion_tokens': 4, 'total_tokens': 10}},
            {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(verdict)}}],
             'usage': {'prompt_tokens': 12, 'completion_tokens': 8, 'total_tokens': 20}},
        ]
        out = self.root / 'review.json'
        with patch.object(sys, 'argv', base + ['--output', str(out), '--approved-preview', str(preview)]), \
             patch.object(review_tool, 'read_api_key', return_value='dummy'), \
             patch.object(review_tool, 'request_json', side_effect=responses):
            self.assertEqual(review_tool.main(), 0)
        entry = json.loads(out.read_text())['reviews'][0]
        self.assertEqual(entry['attempts'], 2)
        self.assertEqual(entry['usage']['total_tokens'], 30)
        self.assertEqual(entry['policy_result']['effective_verdict'], 'uncertain')

    def test_long_path_node_is_not_sent_without_visible_source(self):
        (self.root / 'main.c').write_text('char *source(void);\nvoid check(char *p) {\n  ' + 'x' * 20000 + '\n}\n')
        _, entries = collect_paths(self.sarif, self.root)
        self.assertIn('does not contain every path node', entries[0]['context_error'])
        self.assertEqual(entries[0]['context'], [])
