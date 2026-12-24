import subprocess
import unittest
from unittest.mock import patch

from servershield.helper import authorized, control, identity, start_ticks

PEER = (100, 2000, 2000)


class HelperTests(unittest.TestCase):
    def test_stat_parser(self) -> None:
        self.assertEqual(start_ticks(b"100 (bad ) name) S " + b"0 " * 18 + b"42"), 42)
        for raw in (b"", b"100 (abc) S ", b"0 " * 30):
            with self.assertRaises(ValueError):
                start_ticks(raw)

    def test_invalid_peer(self) -> None:
        for peer in ((0, 100, 100), (2, 0, 0)):
            with self.assertRaises(PermissionError):
                identity(peer)

    @patch("servershield.helper.authorized")
    def test_no_arbitrary_actions(self, auth) -> None:
        for method, params in (("apply", {}), ("audit_log_metadata", {"path": 1})):
            with self.assertRaises(PermissionError):
                control(PEER, method, params)
        auth.assert_not_called()

    @patch("servershield.helper.identity")
    @patch("servershield.helper.subprocess.run")
    def test_authorization(self, run, subject) -> None:
        subject.return_value = "100,42,2000"
        run.return_value.returncode = 0
        self.assertTrue(authorized(PEER))
        self.assertIn("100,42,2000", run.call_args.args[0])
        run.return_value.returncode = 1
        self.assertFalse(authorized(PEER))
        run.side_effect = subprocess.TimeoutExpired("pkcheck", 30)
        self.assertFalse(authorized(PEER))

    @patch("servershield.helper.identity", side_effect=["100,42,2000", "100,43,2000"])
    @patch("servershield.helper.subprocess.run")
    def test_reused_pid(self, run, subject) -> None:
        run.return_value.returncode = 0
        self.assertFalse(authorized(PEER))

    @patch("servershield.helper.inspect_audit")
    @patch("servershield.helper.authorized", return_value=False)
    def test_denied(self, auth, inspect) -> None:
        with self.assertRaises(PermissionError):
            control(PEER, "audit_log_metadata", {})
        inspect.assert_not_called()
