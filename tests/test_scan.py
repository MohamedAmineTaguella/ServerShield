import unittest
from pathlib import Path
from unittest.mock import patch

from servershield.scan import scan


class Scan(unittest.TestCase):
    @patch("servershield.scan.subprocess.run")
    def test_status(self, run) -> None:
        for code, expected in ((0, "No detections"), (1, "a detection"), (2, "failed")):
            run.return_value.returncode = code
            self.assertIn(expected, scan(Path(".")))
            self.assertNotIn("--remove", run.call_args.args[0])
        run.side_effect = FileNotFoundError
        self.assertIn("unavailable", scan(Path(".")))
