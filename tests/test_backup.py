import tempfile
import unittest
import zipfile
from pathlib import Path

from servershield.backup import backup, restore


class Backup(unittest.TestCase):
    def test_restore(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            base = Path(tmp)
            source = base / "files"
            source.mkdir()
            (source / "note").write_text("content")
            archive = base / "test.zip"
            backup(source, archive)
            with self.assertRaises(FileExistsError):
                backup(source, archive)
            restore(archive, base / "copy")
            self.assertEqual((base / "copy/note").read_text(), "content")
            with self.assertRaises(FileExistsError):
                restore(archive, source)

    def test_unsafe_archive(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            base = Path(tmp)
            archive = base / "bad.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("../outside", "bad")
            with self.assertRaises(ValueError):
                restore(archive, base / "copy")
            self.assertFalse((base / "outside").exists())
