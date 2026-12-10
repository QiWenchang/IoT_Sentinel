"""Regression check for the independently compiled callback object fixture."""
import csv
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]


class CallbackFlowTests(unittest.TestCase):
    def test_connected_object_is_found_and_unrelated_object_is_not(self):
        with (ROOT / '.cache/iot-callback-flow/callback-object.csv').open(newline='') as file:
            rows = list(csv.DictReader(file))
        self.assertEqual({r['callee'] for r in rows}, {'connected_callback'})
        self.assertEqual((rows[0]['assignment_line'], rows[0]['registration_line'], rows[0]['call_line']),
                         ('14', '15', '8'))


if __name__ == '__main__':
    unittest.main()
