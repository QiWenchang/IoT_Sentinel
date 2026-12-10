import csv
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from iot import secure_constants as sc

ROWS = [
    ('argument', 'link_set_psk', 'psk', 1, 'const unsigned char *', 'string', '', 2, 'src/link.c'),
    ('argument', 'link_set_psk', 'psk', 1, 'const unsigned char *', 'bytes', '', 1, 'src/link.c'),
    ('argument', 'tls_set_peer_check', 'enabled', 1, 'int', 'integer', '0 1', 3, 'external'),
    ('field', 'device_login', 'admin_password', -1, 'const char *', 'string', '', 1, ''),
    ('comparison', 'check_login', 'password', -1, '', 'string', '', 1, ''),
    ('comparison', 'check_login', 'bad name', -1, '', 'string', '', 1, ''),
]


def slots(directory):
    path = Path(directory) / 'slots.csv'
    with path.open('w', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['slot', 'owner', 'name', 'position', 'type', 'kind', 'values', 'uses', 'file'])
        writer.writerows(ROWS)
    return sc.load_slots(path)


class SecureConstantTests(unittest.TestCase):
    def test_slots_merge_kinds_and_skip_odd_names(self):
        with tempfile.TemporaryDirectory() as directory:
            table = slots(directory)
        self.assertEqual(sorted(table), ['argument:link_set_psk:1', 'argument:tls_set_peer_check:1',
                                         'comparison:check_login:password', 'field:device_login:admin_password'])
        self.assertEqual(table['argument:link_set_psk:1']['kinds'], ['bytes', 'string'])
        self.assertEqual(table['argument:link_set_psk:1']['uses'], 3)
        self.assertEqual(sorted(sc.relevant(table, {'setting'})), ['argument:tls_set_peer_check:1'])
        self.assertNotIn('argument:tls_set_peer_check:1', sc.relevant(table, {'key', 'credential'}))

    def test_validation_checks_category_shape_and_insecure_values(self):
        with tempfile.TemporaryDirectory() as directory:
            table = slots(directory)
        good = [{'id': 'argument:link_set_psk:1', 'category': 'key', 'evidence': 'x'},
                {'id': 'argument:tls_set_peer_check:1', 'category': 'setting', 'insecure': [0, 0], 'evidence': 'x'}]
        kept, dropped = sc.validate(good, table, {'key', 'setting'})
        self.assertEqual([k['id'] for k in kept], ['argument:link_set_psk:1', 'argument:tls_set_peer_check:1'])
        self.assertEqual(kept[1]['insecure'], [0])
        self.assertEqual(dropped, [])
        bad = [{'id': 'argument:unknown:0', 'category': 'key'},
               {'id': 'argument:link_set_psk:1', 'category': 'setting', 'insecure': [0]},
               {'id': 'argument:tls_set_peer_check:1', 'category': 'key'},
               {'id': 'argument:tls_set_peer_check:1', 'category': 'setting'},
               {'id': 'field:device_login:admin_password', 'category': 'credential'}]
        with self.assertRaises(ValueError):
            sc.validate(bad, table, {'key', 'setting'})
        kept, dropped = sc.validate(bad, table, {'key', 'setting'}, drop_unlisted=True)
        self.assertEqual(kept, [])
        self.assertEqual([d['reason'] for d in dropped],
                         ['not a listed slot of this snapshot', 'a setting needs an integer slot', 'a secret needs a text or byte slot',
                          'a setting needs its insecure values', 'category was not requested'])

    def test_request_never_contains_secret_values(self):
        with tempfile.TemporaryDirectory() as directory:
            table = slots(directory)
        body = sc.build_body(sorted(table), table, {'key', 'credential', 'setting'}, 'deepseek-flash')
        data = json.loads(body['messages'][1]['content'])
        self.assertEqual(data['categories'], ['credential', 'key', 'setting'])
        by_id = {item['id']: item for item in data['slots']}
        self.assertEqual(by_id['argument:tls_set_peer_check:1']['integer_values'], '0 1')
        self.assertNotIn('integer_values', by_id['argument:link_set_psk:1'])
        self.assertIn('variable password compared with a constant inside function check_login',
                      by_id['comparison:check_login:password']['slot'])

    def test_label_caches_and_drops_unlisted_answers(self):
        calls = []
        def request(key, body):
            calls.append(body)
            return {'usage': {'total_tokens': 7}, 'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps({'slots': [
                {'id': 'comparison:check_login:password', 'category': 'credential', 'evidence': 'login'},
                {'id': 'comparison:check_login:missing', 'category': 'credential'}]})}}]}
        with tempfile.TemporaryDirectory() as directory:
            table = slots(directory)
            first, meta = sc.label(table, {'credential'}, Path(directory) / 'cache', 'k', request=request)
            second, again = sc.label(table, {'credential'}, Path(directory) / 'cache', 'k', request=request)
        self.assertEqual([s['id'] for s in first], ['comparison:check_login:password'])
        self.assertEqual(first, second)
        self.assertEqual(len(calls), 1)
        self.assertEqual(meta['total_tokens'], 7)
        self.assertEqual(meta['batches'][0]['rejected_selections'][0]['reason'], 'not a listed slot of this snapshot')
        self.assertEqual(again['batches'][0]['cache'], 'hit')

    def test_rendered_queries_hold_catalogue_and_selections(self):
        with tempfile.TemporaryDirectory() as directory:
            table = slots(directory)
            chosen, _ = sc.validate([{'id': 'argument:link_set_psk:1', 'category': 'key'},
                                     {'id': 'comparison:check_login:password', 'category': 'credential'},
                                     {'id': 'field:device_login:admin_password', 'category': 'credential'},
                                     {'id': 'argument:tls_set_peer_check:1', 'category': 'setting', 'insecure': 'nonzero'}],
                                    table, {'key', 'credential', 'setting'})
            key = sc.generate('key', chosen, Path(directory) / 'key').read_text()
            credential, mapping = sc.render('credential', chosen)
            setting, _ = sc.render('setting', chosen)
            self.assertTrue((Path(directory) / 'key/ConstantOrigin.qll').is_file())
        self.assertIn('function = "mbedtls_aes_setkey_enc" and index = 1', key)
        self.assertIn('function = "link_set_psk" and index = 1', key)
        self.assertNotIn('check_login', key)
        self.assertIn('external/cwe/cwe-321', key)
        self.assertIn('scope = "check_login" and name = "password"', credential)
        self.assertIn('owner = "device_login" and field = "admin_password"', credential)
        self.assertIn('call.getArgument(1).getValue().toInt() = [5, 6, 174, 176, 26]', credential)
        self.assertIn({'id': 'comparison:check_login:password', 'slot': 'comparison', 'owner': 'check_login', 'name': 'password',
                       'position': -1, 'origin': 'model'}, mapping)
        self.assertIn('hasGlobalName("mbedtls_ssl_conf_authmode") and e = call.getArgument(1)', setting)
        self.assertIn('settingValue(e) = [0, 1]', setting)
        self.assertIn('hasName("tls_set_peer_check") and e = call.getArgument(1) and\n      settingValue(e) != 0', setting)
        self.assertIn('external/cwe/cwe-295', setting)
        with self.assertRaises(ValueError):
            sc.render('other')

    def test_context_marks_test_and_example_code(self):
        self.assertEqual(sc.context_of('examples/client/main.c'), 'test-or-example')
        self.assertEqual(sc.context_of('src/tests/vectors.c'), 'test-or-example')
        self.assertEqual(sc.context_of('src/net/attest.c'), 'product')


if __name__ == '__main__':
    unittest.main()
