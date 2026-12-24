import os
import tempfile
import time
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@unittest.skipUnless(find_spec("PySide6"), "Install the desktop extra")
class Desktop(unittest.TestCase):
    def test_screens(self) -> None:
        from PySide6.QtCore import QSettings, QTimer
        from PySide6.QtWidgets import QApplication

        from servershield.detection import observe
        from servershield.ui import Window
        from servershield.agent import Agent
        from servershield.events import ingest, prepare
        from servershield.client import validate_snapshot

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory(dir=".") as tmp:
            settings = QSettings(str(Path(tmp)/"prefs.ini"), QSettings.Format.IniFormat)
            with patch("servershield.ui.QSettings", return_value=settings):
                w = Window(start=False)
            try:
                w.show()
                app.processEvents()
                self.assertTrue(w.fontMetrics().inFont("A"))
                for i in range(8):
                    w.nav.setCurrentRow(i)
                    self.assertEqual(w.pages.currentIndex(), i)
                group = {}
                observe(group, ("failure", "192.0.2.2", "root"), 1, "<img src='bad'>")
                w.display({"inventory": {"distribution": "test", "release": "1", "machine": "test"},
                           "overview": {"checks": [], "users": [], "files": [], "processes": [],
                                        "restart_marker": False, "docker_socket": False},
                           "ports": {"rows": [], "warnings": []}, "history": [],
                           "journal": "testing", "observed": 1, "incidents": list(group.values())})
                w.feed.selectRow(0)
                self.assertIn("<img", w.evidence.toPlainText())
                self.assertTrue(w.export.isEnabled())
                w.search.setText("no match")
                self.assertEqual(w.feed.rowCount(), 0)
                w.theme.setCurrentText("Dark")
                name = str(Path(tmp)/"snapshot.pdf")
                with patch("servershield.ui.QFileDialog.getSaveFileName", return_value=(name, "")):
                    w.pdf()
                self.assertTrue(Path(name).read_bytes().startswith(b"%PDF"))
                agent = Agent(Path(tmp) / "history.db", 7)
                try:
                    agent.tick()
                    prepare(agent.history.db)
                    now = int(time.time())
                    msg = "Failed password for user from 192.0.2.99 port 40001 ssh2"
                    ingest(agent.history.db, ((str(i), now, "sshd", msg) for i in range(20)), 0)
                    agent.cache = {"inventory": w.data["inventory"],
                                   "overview": w.data["overview"] | {"services": [], "timers": []},
                                   "ports": w.data["ports"], "history": agent.history.recent()}
                    agent.refresh_at = time.monotonic() + 60
                    w.search.clear()
                    w.display(validate_snapshot(agent.snapshot()))
                    self.assertEqual(w.feed.rowCount(), 1)
                    self.assertEqual(w.feed.item(0, 4).text(), "20")
                    for offset in range(20, 10000, 1000):
                        ingest(agent.history.db, ((str(i), now, "sshd", msg)
                               for i in range(offset, min(offset+1000, 10000))), 0)
                    w.display(validate_snapshot(agent.snapshot()))
                    self.assertEqual(w.feed.rowCount(), 1)
                    self.assertEqual(w.feed.item(0, 4).text(), "10000")
                    self.assertEqual(w.feed.item(0, 5).text(), "Allowed")
                    self.assertEqual(w.feed.item(0, 6).text(), "Failed")
                finally:
                    agent.close()
            finally:
                w.close()
                QTimer.singleShot(3000, app.quit)
                app.exec()
                self.assertFalse(w.thread.isRunning())
