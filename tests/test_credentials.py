import json
import unittest
from unittest.mock import patch

from servershield.credentials import main


class Credentials(unittest.TestCase):
    @patch("servershield.credentials.sys.platform", "linux")
    @patch("servershield.credentials.sys.stdin.isatty", return_value=True)
    @patch("servershield.credentials.getpass.getpass", return_value="token")
    @patch("builtins.input", side_effect=["server", "n", "y", "1", "", "22", "6", "y"])
    @patch("servershield.credentials.subprocess.run")
    def test_secret_not_in_argv(self, call, answers, password, tty) -> None:
        main()
        self.assertNotIn("token", str(call.call_args.args))
        self.assertEqual(json.loads(call.call_args.kwargs["input"])["quiet_hours"], [22, 6])
