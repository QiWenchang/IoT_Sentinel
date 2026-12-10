import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
from iot.deepseek import focused_context


class FocusedContextTests(unittest.TestCase):
    def test_metadata_and_site_count_are_bounded_with_coverage_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lines = [f'read_wrap_{i}(buf);' for i in range(100)] + ['recvfrom(fd, buf, n, 0, addr, len);']
            (root / 'main.c').write_text('\n'.join(lines) + '\n')
            rows = ['file,line,callee,argument_index,argument_type,argument_base_type,argument_depth']
            for index in range(100):
                rows.append(f'main.c,{index + 1},read_wrap_{index},0,' + 'x' * 300 + ',char,1')
            rows.append('main.c,101,recvfrom,1,char *,char,1')
            (root / 'calls.csv').write_text('\n'.join(rows) + '\n')
            (root / 'functions.csv').write_text('file,line\nmain.c,1\n')
            context = focused_context(root, root / 'calls.csv', root / 'functions.csv',
                                      max_chars=5000, max_context_bytes=8000, max_priority_sites=12)
            self.assertLessEqual(len(json.dumps(context, ensure_ascii=False, sort_keys=True).encode()), 8000)
            self.assertLessEqual(context['priority_sites_included'], 12)
            self.assertEqual(context['priority_sites_observed'], 101)
            self.assertEqual(context['priority_sites_omitted'], 101 - context['priority_sites_included'])
            self.assertIn('recvfrom', [site['callee'] for site in context['priority_calls']])
            self.assertTrue(context['context_is_incomplete'])

    def test_late_network_call_and_types_survive_early_noise(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.c').write_text('noise();\n' * 999 + 'recvfrom(fd, packet, size, 0, addr, len);\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index,argument_type,argument_depth\n' +
                ''.join(f'main.c,{i},noise,0,int,0\n' for i in range(1, 900)) +
                'main.c,1000,recvfrom,1,char *,1\n')
            (root / 'functions.csv').write_text('file,line\nmain.c,1\n')
            context = focused_context(root, root / 'calls.csv', root / 'functions.csv', 500)
            self.assertIn('1000: recvfrom', json.dumps(context['priority_calls']))
            self.assertEqual(context['priority_calls'][0]['observed_arguments'][0]['argument_depth'], '1')
            entries = context['priority_calls'] + context['general_context']
            self.assertLessEqual(sum(len(line) + 1 for entry in entries for line in entry['lines']), 500)

    def test_scalar_file_read_is_scheduled_without_labeling_trust(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.c').write_text('int c = fgetc(file);\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index,return_type,return_depth\nmain.c,1,fgetc,0,int,0\n')
            (root / 'functions.csv').write_text('file,line\n')
            result = focused_context(root, root / 'calls.csv', root / 'functions.csv')
            self.assertEqual(result['priority_calls'][0]['callee'], 'fgetc')
            self.assertEqual(result['priority_calls'][0]['observed_arguments'][0]['return_depth'], '0')
            self.assertTrue(result['scheduling_hints_are_not_role_labels'])

    def test_receive_wrapper_scheduled_without_source_assignment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.c').write_text('ctrl_recv(ctrl, buf, &len);\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index\nmain.c,1,ctrl_recv,1\n')
            (root / 'functions.csv').write_text('file,line\n')
            result = focused_context(root, root / 'calls.csv', root / 'functions.csv')
            self.assertEqual(result['priority_calls'][0]['callee'], 'ctrl_recv')
            self.assertTrue(result['scheduling_hints_are_not_role_labels'])

    def test_process_execution_sites_are_scheduled_without_assigning_a_sink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'main.c').write_text('noise();\n' * 900 +
                'execl("/bin/sh", "sh", "-c", command, (char *)0);\n' +
                'posix_spawn(&pid, program, 0, 0, args, env);\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index\n' +
                ''.join(f'main.c,{i},noise,0\n' for i in range(1, 900)) +
                'main.c,901,execl,3\nmain.c,902,posix_spawn,1\n')
            (root / 'functions.csv').write_text('file,line\nmain.c,1\n')
            context = focused_context(root, root / 'calls.csv', root / 'functions.csv',
                                      max_chars=1200, max_priority_sites=2)
            self.assertEqual({site['callee'] for site in context['priority_calls']}, {'execl', 'posix_spawn'})
            self.assertIn('execl(', json.dumps(context))
            self.assertTrue(context['scheduling_hints_are_not_role_labels'])

    def test_priority_cannot_read_outside_source_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            root.mkdir()
            (root.parent / 'outside.c').write_text('private content\n')
            (root / 'calls.csv').write_text('file,line,callee,argument_index\n../outside.c,1,recv,1\n')
            (root / 'functions.csv').write_text('file,line\n')
            context = focused_context(root, root / 'calls.csv', root / 'functions.csv')
            self.assertNotIn('private content', json.dumps(context))
            self.assertEqual(context['priority_sites_included'], 0)

    def test_failed_model_format_keeps_usage_without_credentials(self):
        from unittest.mock import patch
        from iot.deepseek import DeepSeekClassifier
        provider = DeepSeekClassifier('secret-key', [])
        response = {'model': 'test-model', 'usage': {'total_tokens': 12},
                    'choices': [{'finish_reason': 'stop', 'message': {'content': '{}'}}]}
        with patch('iot.deepseek.request_json', return_value=response):
            with self.assertRaises(ValueError):
                provider({}, 'CWE-122')
        self.assertEqual(provider.attempt_records[0]['usage']['total_tokens'], 12)
        self.assertNotIn('secret-key', json.dumps(provider.attempt_records))
