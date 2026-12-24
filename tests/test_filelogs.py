import tempfile
import unittest
from pathlib import Path

from servershield.filelogs import batch, parse_line


class Files(unittest.TestCase):
    def test_resume(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            f = Path(tmp) / "auth"
            msg = "2026-01-01T11:00:00+00:00 host sshd[100]: Failed password for u from ::1 port 1"
            f.write_bytes(msg.encode() + b"\n" + b"partial")
            rows, gap = batch(f, "", 1)
            self.assertFalse(gap)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][2], "sshd")
            self.assertEqual(batch(f, rows[0][0], 1)[0], [])
            f.write_bytes(b"short\n")
            self.assertTrue(batch(f, rows[0][0], 1)[1])

    def test_syslog(self) -> None:
        row = parse_line("Dec 31 23:00:01 host sudo[42]: message", 1767312000)
        self.assertEqual(row[1:], ("sudo", "message"))
        self.assertIsNone(parse_line("bad time sshd: fail", 1))
