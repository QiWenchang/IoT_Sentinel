import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import alert_review

SOURCE = '''#include <string.h>
void helper(char *out, const char *in) {
    strcpy(out, in);
}
void handle(const char *packet, int size) {
    char name[16];
    char other[64];
    if (size < 64)
        memcpy(other, packet, size);
    helper(name, packet);
}
'''


def location(line, file='a.c'):
    return {'physicalLocation': {'artifactLocation': {'uri': file}, 'region': {'startLine': line}}}


def result(sink, steps, surface='network'):
    return {'ruleId': 'r', 'message': {'text': f'Data may reach a sensitive argument. Attack surface: {surface};'},
            'locations': [location(sink)],
            'codeFlows': [{'threadFlows': [{'locations': [{'location': location(n)} for n in steps]}]}]}


class AlertReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / 'a.c').write_text(SOURCE)
        (self.root / 'ranges.csv').write_text('"function_name","file","start_line","end_line","qualified_name"\n'
                                               '"helper","a.c",2,4,"helper"\n"handle","a.c",5,11,"handle"\n')
        self.sarif = self.root / 'results.sarif'
        self.sarif.write_text(json.dumps({'version': '2.1.0', 'runs': [{'results': [
            result(3, [5, 10, 3]), result(9, [5, 9]), result(9, [5, 8, 9], 'bus'), result(40, [5, 40])]}]}))
        self.ranges = alert_review.load_ranges(self.root / 'ranges.csv')

    def tearDown(self):
        self.tmp.cleanup()

    def collect(self):
        return alert_review.collect(self.sarif, self.root, self.ranges)

    def test_groups_by_enclosing_function(self):
        units, unplaced = self.collect()
        self.assertEqual([(u['function'], [a['line'] for a in u['alerts']]) for u in units], [('helper', [3]), ('handle', [9])])
        self.assertEqual(unplaced, [3])
        helper, handle = units
        self.assertEqual(helper['alerts'][0]['origins'][0]['code'], 'void handle(const char *packet, int size) {')
        self.assertEqual([s['line'] for s in helper['alerts'][0]['route']], [10])     # outside helper, so listed
        self.assertEqual(handle['alerts'][0]['results'], [1, 2])
        self.assertEqual(handle['alerts'][0]['route'], [])                            # inside the listing
        self.assertEqual(handle['alerts'][0]['surface'], ['network', 'bus'])

    def test_listing_is_numbered_and_bounded(self):
        units, _ = self.collect()
        text, cut = alert_review.listing(self.root, units[1])
        self.assertFalse(cut)
        self.assertTrue(text.startswith('5: void handle'))
        self.assertIn('9:         memcpy(other, packet, size);', text)
        big = {**units[1], 'start': 1, 'end': 11}
        text, cut = alert_review.listing(self.root, big, max_chars=10)
        self.assertTrue(cut)
        self.assertLessEqual(len(text), 10)

    def answer(self, verdicts):
        def request(key, body):
            ids = [a['id'] for a in json.loads(body['messages'][1]['content'])['alerts']]
            content = verdicts(ids)
            return {'usage': {'total_tokens': 7}, 'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(content)}}]}
        return request

    def test_review_and_filter(self):
        units, _ = self.collect()
        request = self.answer(lambda ids: {'alerts': [{'id': i, 'verdict': 'safe' if i == 'L9' else 'vulnerable', 'reason': 'x'} for i in ids]})
        rows, meta = alert_review.review(units, self.root, 'CWE-122', self.root / 'cache', 'k', request=request)
        self.assertEqual({r['line']: r['verdict'] for r in rows}, {3: 'vulnerable', 9: 'safe'})
        self.assertEqual(meta['total_tokens'], 14)
        doc, removed = alert_review.filtered(self.sarif, rows)
        self.assertEqual(removed, 2)
        self.assertEqual([r['locations'][0]['physicalLocation']['region']['startLine'] for r in doc['runs'][0]['results']], [3, 40])
        # second run is served from the cache
        def fail(key, body):
            raise AssertionError('no request expected')
        rows2, meta2 = alert_review.review(units, self.root, 'CWE-122', self.root / 'cache', 'k', request=fail)
        self.assertEqual(rows2, rows)
        self.assertEqual(meta2['total_tokens'], 0)

    def test_invalid_answers_leave_the_alert_unknown(self):
        units, _ = self.collect()
        for bad in (lambda ids: {'alerts': []},
                    lambda ids: {'alerts': [{'id': i, 'verdict': 'maybe'} for i in ids]},
                    lambda ids: {'alerts': [{'id': 'L999', 'verdict': 'safe'}]},
                    lambda ids: {'alerts': [{'id': i, 'verdict': 'safe'} for i in ids], 'extra': 1}):
            rows, meta = alert_review.review(units, self.root, 'CWE-122', self.root / 'none', 'k', request=self.answer(bad))
            self.assertTrue(all(r['verdict'] == 'unknown' and not r['reviewed'] for r in rows))
            self.assertEqual(meta['failed_requests'], 2)
            _, removed = alert_review.filtered(self.sarif, rows)
            self.assertEqual(removed, 0)

    def test_unsupported_class(self):
        with self.assertRaises(ValueError):
            alert_review.review([], self.root, 'CWE-798', self.root / 'cache', 'k')

    def test_source_text_cannot_leave_the_root(self):
        self.sarif.write_text(json.dumps({'version': '2.1.0', 'runs': [{'results': [result(3, [5, 3])]}]}))
        self.sarif.write_text(self.sarif.read_text().replace('"uri": "a.c"}, "region": {"startLine": 5}', '"uri": "../../etc/passwd"}, "region": {"startLine": 1}'))
        units, _ = self.collect()
        self.assertEqual(units[0]['alerts'][0]['origins'][0]['code'], '')


if __name__ == '__main__':
    unittest.main()
