import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from servershield.health import available_bytes
from servershield.storage import History


class HistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "history.db"
        self.history = History(self.path, 1, rows=3)
        self.addCleanup(self.history.close)

    def add(self, when: int) -> None:
        self.history.record({"observed": when, "available_bytes": None,
                             "free_disk_bytes": 42, "load_one": 0.2})

    def test_persist_and_expire(self) -> None:
        self.add(10)
        self.add(11)
        self.history.close()
        self.history = History(self.path, 1)
        self.addCleanup(self.history.close)
        self.assertEqual(len(self.history.recent()), 2)
        self.add(86411)
        self.assertEqual([x["observed"] for x in self.history.recent()], [86411, 11])

    def test_limit_and_cursor(self) -> None:
        for when in range(10):
            self.add(when)
        self.assertEqual(len(self.history.recent()), 3)
        self.assertEqual([x["id"] for x in self.history.recent(10)], [9, 8])

    def test_low_space(self) -> None:
        self.add(1)
        with patch("servershield.storage.shutil.disk_usage") as usage:
            usage.return_value.free = 0
            with self.assertRaises(OSError):
                self.add(2)
        self.assertEqual(len(self.history.recent()), 1)

    def test_invalid_configuration(self) -> None:
        for days in (0, -1, 366):
            with self.assertRaises(ValueError):
                History(self.path, days)

    def test_memory_parser(self) -> None:
        self.assertEqual(available_bytes("MemAvailable: 64 kB"), 65536)
        for text in ("", "MemAvailable: -1 kB", "MemAvailable: 30 MB"):
            self.assertIsNone(available_bytes(text))
