import sqlite3
import unittest

from servershield.events import ingest, prepare, recent


class Events(unittest.TestCase):
    def setUp(self) -> None:
        self.db = sqlite3.connect(":memory:", autocommit=True)
        self.addCleanup(self.db.close)
        prepare(self.db)

    def test_batches(self) -> None:
        msg = "Failed password for test from 192.0.2.1 port 42"
        for batch in range(2):
            ingest(self.db, [(str(i+batch*10), i+batch*10, "sshd", msg)
                             for i in range(10)], 0)
        rows = recent(self.db)
        self.assertEqual(rows[0]["count"], 20)
        self.assertNotIn("windows", rows[0])
        self.assertEqual(self.db.execute("SELECT token FROM checkpoint").fetchone(), ("19",))
        ingest(self.db, [], 100)
        self.assertEqual(recent(self.db), [])

    def test_reader_failure(self) -> None:
        def broken():
            yield ("one", 1, "sshd", "Failed password for test from 192.0.2.1 port 42")
            raise OSError

        with self.assertRaises(OSError):
            ingest(self.db, broken(), 0)
        self.assertFalse(recent(self.db))
        self.assertIsNone(self.db.execute("SELECT 1 FROM checkpoint").fetchone())

    def test_sources_and_later_incident(self) -> None:
        msg = "Failed password for u from 192.0.2.1 port 22"
        ingest(self.db, [("journal", 123, "sshd", msg)], 0)
        ingest(self.db, [("file", 800, "sshd", msg)], 0, 3)
        self.assertEqual(len(recent(self.db)), 2)
        self.assertEqual(dict(self.db.execute("SELECT id,token FROM checkpoint")),
                         {1: "journal", 3: "file"})
