import unittest
from unittest.mock import patch

from servershield.units import inventory, parse_units


class Units(unittest.TestCase):
    def test_parsing(self) -> None:
        rows = parse_units(b'[{"unit":"a.timer"},{"unit":"b.service","active":"failed"},'
                           b'{"unit":"c.target"}]')
        self.assertEqual(rows["timers"][0][0], "a.timer")
        self.assertEqual(len(rows["services"]), 1)
        self.assertEqual(rows["services"][0][1], "failed")

    @patch("servershield.units.subprocess.run", side_effect=OSError)
    def test_missing(self, run) -> None:
        self.assertIn("unavailable", inventory()["units_status"])
