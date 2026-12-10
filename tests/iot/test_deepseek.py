import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot.api_classifier import classify, mock_response
from iot.deepseek import DeepSeekClassifier, NonRetryableError, candidate_context, read_api_key

CANDIDATES = {'iot_get_request_param': {0}, 'recv': {0, 1, 2, 3}, 'system': {0}}
DUMMY_KEY = 'sk-' + 'A' * 32


def valid_response():
    specs = json.loads(mock_response(CANDIDATES, 'CWE-78'))
    for spec in specs:
        spec['origin'] = 'llm'
    return {'model': 'deepseek-flash', 'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps({'specifications': specs})}}],
            'usage': {'prompt_tokens': 100, 'completion_tokens': 40, 'total_tokens': 140}}


class DeepSeekTests(unittest.TestCase):
    def test_prompt_distinguishes_argument_kind_from_index_field(self):
        provider = DeepSeekClassifier(DUMMY_KEY, [])
        body = provider.build_body({'memcpy': {0, 1, 2}}, 'CWE-122')
        system = body['messages'][0]['content']
        self.assertIn('"kind":"argument","index":2', system)
        self.assertIn('never a kind', system)

    def test_credentials_from_file_never_enter_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'key.md'
            path.write_text('API key: ' + DUMMY_KEY)
            with patch.dict('os.environ', {}, clear=True):
                key = read_api_key(path)
            provider = DeepSeekClassifier(key, [{'file': 'fixture.c', 'lines': ['1: return 0;']}])
            response = json.dumps(valid_response()).encode()
            with patch('urllib.request.urlopen', return_value=io.BytesIO(response)) as request_mock:
                specs, info = classify(CANDIDATES, 'CWE-78', Path(directory) / 'cache', provider=provider)
            request = request_mock.call_args.args[0]
            body = json.loads(request.data)
            self.assertEqual(body['model'], 'deepseek-flash')
            self.assertEqual(body['response_format']['type'], 'json_object')
            self.assertEqual(body['thinking']['type'], 'disabled')
            self.assertNotIn(DUMMY_KEY, request.data.decode())
            self.assertEqual(request.get_header('Authorization'), 'Bearer ' + DUMMY_KEY)
            self.assertEqual(info['usage']['total_tokens'], 140)
            self.assertTrue(all(spec['origin'] == 'llm' for spec in specs))
            for file in (Path(directory) / 'cache').iterdir():
                self.assertNotIn(DUMMY_KEY, file.read_text())

    def test_http_auth_failure_does_not_retry_or_expose_body(self):
        provider = DeepSeekClassifier(DUMMY_KEY, [])
        failure = urllib.error.HTTPError('https://api.deepseek.com', 401, 'bad token', {}, io.BytesIO(DUMMY_KEY.encode()))
        with tempfile.TemporaryDirectory() as directory, patch('urllib.request.urlopen', side_effect=failure) as request_mock:
            with self.assertRaises(NonRetryableError) as error:
                classify(CANDIDATES, 'CWE-78', directory, provider=provider)
            self.assertNotIn(DUMMY_KEY, str(error.exception))
            self.assertEqual(request_mock.call_count, 1)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_cache_isolated_by_provider_model_and_context(self):
        context = [{'file': 'a.c', 'lines': ['1: a'] }]
        with tempfile.TemporaryDirectory() as directory:
            for provider in [DeepSeekClassifier(DUMMY_KEY, context),
                             DeepSeekClassifier(DUMMY_KEY, context, model='deepseek-v4-pro'),
                             DeepSeekClassifier(DUMMY_KEY, [{'file': 'b.c', 'lines': ['1: b']}])]:
                with patch('urllib.request.urlopen', return_value=io.BytesIO(json.dumps(valid_response()).encode())):
                    _, info = classify(CANDIDATES, 'CWE-78', directory, provider=provider)
                self.assertEqual(info['cache'], 'miss')
            self.assertEqual(len(list(Path(directory).glob('*.json'))), 3)

    def test_context_accepts_bounded_amalgamated_c_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'main.c'
            source.write_text('/*' + 'x' * 1_050_000 + '*/\nint main(void) { return 0; }\n')
            calls = root / 'calls.csv'
            functions = root / 'functions.csv'
            calls.write_text('file,line\nmain.c,2\n')
            functions.write_text('file,line\nmain.c,2\n')
            context = candidate_context(root, calls, functions)
            self.assertEqual([entry['file'] for entry in context], ['main.c'])
            self.assertTrue(any('int main' in line for line in context[0]['lines']))

    def test_context_is_limited_to_source_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'source'
            root.mkdir()
            (root / 'main.c').write_text('int main(void) { return 0; }\n')
            (Path(directory) / 'secret.c').write_text(DUMMY_KEY)
            calls = Path(directory) / 'calls.csv'
            functions = Path(directory) / 'functions.csv'
            calls.write_text('file,line\nmain.c,1\n../secret.c,1\n')
            functions.write_text('file,line\nmain.c,1\n')
            context = candidate_context(root, calls, functions)
            self.assertEqual([entry['file'] for entry in context], ['main.c'])
            self.assertNotIn(DUMMY_KEY, json.dumps(context))

    def test_context_budget_reserves_space_for_later_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'a.c').write_text(('int a = 123456789;\n' * 30))
            (root / 'b.c').write_text(('int b = 123456789;\n' * 30))
            calls = root / 'calls.csv'
            functions = root / 'functions.csv'
            calls.write_text('file,line\na.c,10\nb.c,10\n')
            functions.write_text('file,line\n')
            context = candidate_context(root, calls, functions, max_chars=120)
            self.assertEqual([entry['file'] for entry in context], ['a.c', 'b.c'])
            self.assertTrue(all(entry['lines'] for entry in context))
            self.assertLessEqual(sum(len(line) + 1 for entry in context for line in entry['lines']), 120)

    def test_workflow_without_key_fails_before_creating_database(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ', {}, clear=True):
            target = Path(directory) / 'database'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/run_iot_deepseek.py'),
                '--source-root', directory, '--database', str(target), '--build-command', 'false',
                '--cwe', 'CWE-78', '--output', str(Path(directory) / 'output')],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('DEEPSEEK_API_KEY', result.stderr)
            self.assertFalse(target.exists())
