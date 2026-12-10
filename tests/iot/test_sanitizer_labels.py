"""Sanitizers judged from function bodies: candidate loading, evidence checks and caching. No network."""
import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import sanitizer_labels
from iot.deepseek import NonRetryableError
from iot.taint_spec import validate_specs

SOURCE = '''static void remove_dots(char *s) {
  char *p = s;
  while (*s != 0) {
    if (s[0] == '.' && s[1] == '.') s += 2;
    *p++ = *s++;
  }
  *p = 0;
}

static void lower(char *s) {
  for (; *s; s++) *s = (char) tolower(*s);
}
'''


def reply(items, tokens=50, finish='stop'):
    return {'usage': {'total_tokens': tokens},
            'choices': [{'finish_reason': finish, 'message': {'content': json.dumps({'sanitizers': items})}}]}


class SanitizerLabelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / 'src').mkdir()
        (self.root / 'src/a.c').write_text(SOURCE)
        with (self.root / 'candidates.csv').open('w', newline='') as stream:
            writer = csv.writer(stream)
            writer.writerow(['function_name', 'argument_index', 'file', 'start_line', 'end_line', 'callers'])
            writer.writerows([('remove_dots', 0, 'src/a.c', 1, 8, 1), ('lower', 0, 'src/a.c', 10, 12, 4),
                              ('never_called', 0, 'src/a.c', 1, 8, 0), ('outside', 0, '../x.c', 1, 2, 3),
                              ('huge', 0, 'src/a.c', 1, 500, 2)])
        self.calls = {'remove_dots': {0}, 'lower': {0}, 'outside': {0}, 'huge': {0}, 'fopen': {0, 1}}
        self.candidates, self.omitted = sanitizer_labels.load_candidates(self.root / 'candidates.csv', self.calls, self.root)

    def test_candidates_need_a_call_a_body_inside_the_tree_and_a_bounded_size(self):
        self.assertEqual([c['function'] for c in self.candidates], ['lower', 'remove_dots'])
        self.assertEqual(self.omitted, 0)
        self.assertIn('*p++ = *s++;', self.candidates[1]['body'])

    def test_evidence_must_be_a_line_of_the_body(self):
        accepted, rejected = sanitizer_labels.validate_answer({'sanitizers': [
            {'function': 'remove_dots', 'argument': 0, 'evidence': "if (s[0] == '.'  &&  s[1] == '.') s += 2;"},
            {'function': 'lower', 'argument': 0, 'evidence': 'it lowercases the string'},
            {'function': 'fopen', 'argument': 0, 'evidence': 'x'}]}, self.candidates)
        self.assertEqual([a['function'] for a in accepted], ['remove_dots'])
        self.assertEqual(sorted(r['reason'] for r in rejected), ['evidence is not a line of the body', 'not a listed candidate'])
        with self.assertRaises(ValueError):
            sanitizer_labels.validate_answer({'sanitizers': [], 'extra': 1}, self.candidates)

    def test_label_builds_valid_specifications_and_caches(self):
        bodies = []

        def request(key, body):
            bodies.append(body)
            return reply([{'function': 'remove_dots', 'argument': 0, 'evidence': '*p++ = *s++;'}])
        specs, meta = sanitizer_labels.label(self.candidates, 'CWE-22', self.root / 'cache', 'sk-secret-test', request=request)
        self.assertEqual((meta['status'], meta['total_tokens'], meta['selected']), ('succeeded', 50, ['remove_dots']))
        self.assertNotIn('sk-secret-test', json.dumps(bodies))
        self.assertIn('escape its base directory', bodies[0]['messages'][1]['content'])
        sink = {'id': 'snk', 'function': 'fopen', 'role': 'sink', 'cwe_ids': ['CWE-22'],
                'access': {'kind': 'argument', 'index': 0, 'direction': 'input', 'indirection': 1}, 'origin': 'llm',
                'evidence': ['path'], 'confidence': 0.9, 'trust_boundary': 'not_applicable'}
        merged = validate_specs([sink] + specs, self.calls, 'CWE-22', allow_missing_source=True, allow_sanitizer=True)
        self.assertEqual({s['role'] for s in merged}, {'sink', 'sanitizer'})
        again, meta = sanitizer_labels.label(self.candidates, 'CWE-22', self.root / 'cache', 'k',
                                             request=lambda *a: self.fail('cache was not used'))
        self.assertEqual((again, meta['cache']), (specs, 'hit'))

    def test_no_candidates_means_no_request_and_failures_are_recorded(self):
        specs, meta = sanitizer_labels.label([], 'CWE-78', self.root / 'cache', 'k', request=lambda *a: self.fail('unexpected request'))
        self.assertEqual((specs, meta['status']), ([], 'no_candidates'))
        specs, meta = sanitizer_labels.label(self.candidates, 'CWE-78', self.root / 'cache2', 'k',
                                             request=lambda *a: reply([], finish='length'))
        self.assertEqual((specs, meta['status'], len(meta['errors'])), ([], 'failed', 2))
        with self.assertRaisesRegex(ValueError, 'only for CWE-22 and CWE-78'):
            sanitizer_labels.label(self.candidates, 'CWE-122', self.root / 'cache', 'k')

        def denied(*a):
            raise NonRetryableError('DeepSeek API HTTP 401')
        with self.assertRaises(NonRetryableError):
            sanitizer_labels.label(self.candidates, 'CWE-22', self.root / 'cache3', 'k', request=denied)


if __name__ == '__main__':
    unittest.main()
