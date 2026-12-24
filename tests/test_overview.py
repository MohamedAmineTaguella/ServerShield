import sqlite3
import tempfile
import unittest
from pathlib import Path

from servershield.overview import integrity, processes


class Overview(unittest.TestCase):
    def test_baseline(self) -> None:
        db = sqlite3.connect(":memory:", autocommit=True)
        self.addCleanup(db.close)
        with tempfile.TemporaryDirectory(dir=".") as folder:
            path = Path(folder) / "file"
            self.assertIn("Missing", integrity(db, [path])[0][1])
            path.write_text("one")
            self.assertIn("Unchanged", integrity(db, [path])[0][1])
            path.write_text("two")
            self.assertIn("Changed", integrity(db, [path])[0][1])

    def test_process(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as folder:
            path = Path(folder) / "42"
            path.mkdir()
            (path / "status").write_text("Name: process\nUid: 1000 1000\nVmRSS: 200 kB")
            self.assertEqual(processes(Path(folder)), [["42", "process", "1000", "200"]])
