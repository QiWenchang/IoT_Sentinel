"""Check recorded results from both CodeQL evidence queries on the fixture."""
import csv
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / '.cache'


def rows(name):
    path = CACHE / name
    if not path.is_file():
        raise unittest.SkipTest('Run the parameter-evidence fixture first: ' + str(path))
    with path.open(newline='', encoding='utf-8') as stream:
        return list(csv.DictReader(stream))


class EvidenceFixtureTests(unittest.TestCase):
    def test_direction_observations_are_not_direction_verdicts(self):
        data = rows('parameter-direction-fixture-v2.csv')

        def kinds(function):
            return {r['observation'] for r in data if r['function_name'] == function}

        self.assertIn('possible_value_read', kinds('read_input'))
        self.assertNotIn('direct_write', kinds('read_input'))
        self.assertIn('direct_write', kinds('write_output'))
        self.assertNotIn('possible_value_read', kinds('write_output'))
        self.assertIn('direct_write', kinds('update_inout'))
        self.assertIn('possible_value_read', kinds('update_inout'))
        self.assertIn('passed_to_call_arg_0', kinds('forward_unknown'))
        self.assertNotIn('direct_write', kinds('forward_unknown'))
        self.assertNotIn('possible_value_read', kinds('forward_unknown'))
        self.assertEqual(set(), kinds('unused_buffer'))

    def test_callback_object_and_argument_evidence(self):
        data = rows('parameter-callback-fixture-v2.csv')
        self.assertTrue(any(r['callback'] == 'connected_callback' and
                            r['argument_index'] == '0' and
                            r['parameter_name'] == 'value' and
                            r['argument_expression'] == 'message' and
                            r['assignment_file'] == 'api.c' and
                            r['registration_file'] == 'api.c' for r in data), data)
        self.assertFalse(any(r['callback'] == 'unrelated_callback' for r in data), data)


if __name__ == '__main__':
    unittest.main()
