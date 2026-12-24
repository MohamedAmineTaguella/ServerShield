import sqlite3
import unittest
from unittest.mock import patch

from servershield.notify import process


class Alerts(unittest.TestCase):
    @patch("servershield.notify.deliver")
    def test_private_dedup(self, send) -> None:
        db = sqlite3.connect(":memory:", autocommit=True)
        self.addCleanup(db.close)
        settings = {"label": "node", "telegram": {}, "email": {}, "quiet_hours": [0, 24]}
        row = {"level": "Critical", "ip": "192.0.2.1", "service": "SSH", "first": 1,
               "last": 2, "evidence": "sensitive"}
        process(db, settings, [row], 2)
        process(db, settings, [row], 3)
        self.assertEqual(send.call_count, 2)
        self.assertNotIn(row["ip"], send.call_args.args[2])
        self.assertNotIn("sensitive", send.call_args.args[2])

    @patch("servershield.notify.deliver")
    def test_retry_and_quiet(self, send) -> None:
        db = sqlite3.connect(":memory:", autocommit=True)
        self.addCleanup(db.close)
        settings = {"label": "node", "email": {}, "minimum": "High", "quiet_hours": [0, 24]}
        row = {"level": "High", "ip": "Local", "service": "Accounts", "first": 1, "last": 2}
        process(db, settings, [row], 3)
        send.assert_not_called()
        settings.pop("quiet_hours")
        send.side_effect = OSError
        with patch("sys.stderr"):
            process(db, settings, [], 5)
        process(db, settings, [], 6)
        self.assertEqual(send.call_count, 1)
        send.side_effect = None
        process(db, settings, [], 306)
        self.assertEqual(send.call_count, 2)
