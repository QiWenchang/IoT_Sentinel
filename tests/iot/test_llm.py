import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import llm

BODY = {'model': 'some/model:7b', 'messages': [{'role': 'user', 'content': 'x'}], 'response_format': {'type': 'json_object'},
        'thinking': {'type': 'disabled'}, 'temperature': 0, 'max_tokens': 100, 'stream': False}


def answer(content, reason='stop'):
    return io.BytesIO(json.dumps({'choices': [{'finish_reason': reason, 'message': {'content': content}}]}).encode())


def rejected(code=400):
    return urllib.error.HTTPError('u', code, 'bad', {}, None)


class RequestLayerTests(unittest.TestCase):
    def setUp(self):
        llm.configure()
        self.addCleanup(llm.configure)

    def test_endpoint_from_base_url(self):
        self.assertEqual(llm.endpoint_for('http://localhost:11434/v1/'), 'http://localhost:11434/v1/chat/completions')
        self.assertEqual(llm.endpoint_for('https://h/v1/chat/completions'), 'https://h/v1/chat/completions')
        for bad in ('', 'ftp://h/v1', 'h/v1', 'https://h/v1?key=1'):
            with self.assertRaises(llm.NonRetryableError):
                llm.endpoint_for(bad)

    def test_model_name_is_free_but_checked(self):
        for name in ('deepseek-flash', 'gpt-x', 'qwen2.5-coder:32b', 'org/model@v1'):
            self.assertEqual(llm.check_model(name), name)
        for bad in ('', 'two words', 'a\nb', None):
            with self.assertRaises(llm.NonRetryableError):
                llm.check_model(bad)

    def test_default_endpoint_gets_the_request_as_written(self):
        with patch('urllib.request.urlopen', return_value=answer('{"a": 1}')) as sent:
            llm.request_json('key-12345678', BODY)
        request = sent.call_args[0][0]
        self.assertEqual(request.full_url, llm.DEFAULT_ENDPOINT)
        self.assertEqual(json.loads(request.data), BODY)

    def test_other_endpoint_falls_back_to_plainer_forms_and_remembers(self):
        llm.configure('https://example.invalid/v1')
        replies = [rejected(), rejected(), rejected(422), answer('{"a": 1}'), answer('{"a": 2}')]
        with patch('urllib.request.urlopen', side_effect=replies) as sent:
            llm.request_json('', BODY)
            llm.request_json('', BODY)
        bodies = [json.loads(call[0][0].data) for call in sent.call_args_list]
        self.assertEqual(bodies[0], BODY)               # reasoning is switched off for every endpoint first
        self.assertNotIn('thinking', bodies[1])
        self.assertIn('max_tokens', bodies[1])
        self.assertEqual(bodies[2].get('max_completion_tokens'), 100)
        self.assertNotIn('temperature', bodies[2])
        self.assertIn('response_format', bodies[2])
        self.assertNotIn('response_format', bodies[3])
        self.assertEqual(bodies[4], bodies[3])          # the accepted form is used directly afterwards
        self.assertIsNone(sent.call_args_list[0][0][0].get_header('Authorization'))
        self.assertEqual(sent.call_args_list[0][0][0].full_url, 'https://example.invalid/v1/chat/completions')

    def test_rejection_of_every_form_and_bad_credentials_do_not_retry_forever(self):
        llm.configure('https://example.invalid/v1')
        with patch('urllib.request.urlopen', side_effect=[rejected() for _ in range(4)]) as sent:
            with self.assertRaisesRegex(llm.NonRetryableError, 'HTTP 400'):
                llm.request_json('k' * 8, BODY)
        self.assertEqual(sent.call_count, 4)
        with patch('urllib.request.urlopen', side_effect=[rejected(401)]) as sent:
            with self.assertRaisesRegex(llm.NonRetryableError, 'HTTP 401'):
                llm.request_json('k' * 8, BODY)
        self.assertEqual(sent.call_count, 1)
        with patch('urllib.request.urlopen', side_effect=[rejected(503)]):
            with self.assertRaises(ValueError) as failed:
                llm.request_json('k' * 8, BODY)
        self.assertNotIsInstance(failed.exception, llm.NonRetryableError)

    def test_answers_are_brought_to_one_shape(self):
        cases = {'{"a": 1}': '{"a": 1}',
                 '```json\n{"a": 1}\n```': '{"a": 1}',
                 '<think>is it {x}?</think>\nHere it is: {"a": [1, 2]} Done.': '{"a": [1, 2]}',
                 '[{"a": 1}]': '[{"a": 1}]',
                 # a complete document followed by more text: the first document is the answer
                 '{"a": [1]}\n\n{"a": [1, 2]}': '{"a": [1]}',
                 '{"a": 1}\n\nNote: `{x}` was left out.': '{"a": 1}',
                 '{"a": 1': '{"a": 1',
                 'no json here': 'no json here'}
        for raw, expected in cases.items():
            self.assertEqual(llm.json_text(raw), expected)
        with patch('urllib.request.urlopen', return_value=answer('```\n{"a": 1}\n```', 'end_turn')):
            choice = llm.request_json('k' * 8, BODY)['choices'][0]
        self.assertEqual((choice['finish_reason'], choice['message']['content']), ('stop', '{"a": 1}'))
        with patch('urllib.request.urlopen', return_value=answer('{"a": 1', 'length')):
            unlimited = {key: value for key, value in BODY.items() if key != 'max_tokens'}
            self.assertEqual(llm.request_json('k' * 8, unlimited)['choices'][0]['finish_reason'], 'length')
        parts = io.BytesIO(json.dumps({'choices': [{'finish_reason': 'stop', 'message': {'content': [{'type': 'text', 'text': '{"a": 1}'}]}}]}).encode())
        with patch('urllib.request.urlopen', return_value=parts):
            self.assertEqual(llm.request_json('k' * 8, BODY)['choices'][0]['message']['content'], '{"a": 1}')

    def test_answer_cut_at_the_output_limit_gets_more_room(self):
        llm.configure('https://example.invalid/v1')
        replies = [answer('', 'length'), answer('{"a": 1}'), answer('{"a": 2}')]
        with patch('urllib.request.urlopen', side_effect=replies) as sent:
            first = llm.request_json('', BODY)
            llm.request_json('', BODY)
        limits = [json.loads(call[0][0].data)['max_tokens'] for call in sent.call_args_list]
        self.assertEqual(limits, [100, 400, 400])        # the model keeps the room it needed
        self.assertEqual(first['choices'][0]['message']['content'], '{"a": 1}')
        llm.configure('https://example.invalid/v1')
        with patch('urllib.request.urlopen', side_effect=[answer('', 'length') for _ in range(3)]) as sent:
            self.assertEqual(llm.request_json('', BODY)['choices'][0]['finish_reason'], 'length')
        self.assertEqual([json.loads(call[0][0].data)['max_tokens'] for call in sent.call_args_list], [100, 400, 1600])

    def test_extra_fields_reach_every_form(self):
        llm.configure('https://example.invalid/v1', extra='{"enable_thinking": false, "temperature": 1}')
        forms = llm.request_forms(BODY)
        self.assertTrue(all(form['enable_thinking'] is False and form['temperature'] == 1 for form in forms))
        for bad in ('[1]', 'x', '{"model": "other"}'):
            with self.assertRaises(llm.NonRetryableError):
                llm.configure(extra=bad)

    def test_api_key_sources(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {}, clear=True):
            note, bare, two = (Path(directory) / name for name in ('note.md', 'bare', 'two'))
            note.write_text('my key: sk-abcdefghijklmnop1234 (do not share)\n')
            bare.write_text('  AIzaSomethingElse-123\n')
            two.write_text('first second\n')
            self.assertEqual(llm.read_api_key(note), 'sk-abcdefghijklmnop1234')
            self.assertEqual(llm.read_api_key(bare), 'AIzaSomethingElse-123')
            with self.assertRaises(llm.NonRetryableError):
                llm.read_api_key(two)
            with self.assertRaises(llm.NonRetryableError):
                llm.read_api_key()
            llm.configure('http://localhost:8000/v1')
            self.assertEqual(llm.read_api_key(), '')       # a local server may need no key
            with patch.dict(os.environ, {'IOT_LLM_API_KEY': 'key-from-env'}):
                self.assertEqual(llm.read_api_key(), 'key-from-env')


if __name__ == '__main__':
    unittest.main()
