import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from servershield.agent import Agent

PEER = (123, 1000, 1000)


class AgentTests(unittest.TestCase):
    def test_background_sampling_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory(dir=".") as folder:
            agent = Agent(Path(folder) / "history.db", 7)
            self.addCleanup(agent.close)
            with patch("servershield.storage.shutil.disk_usage") as usage:
                usage.return_value.free = 1
                agent.tick()
            self.assertIn("failed", agent.storage)
            self.assertIsNotNone(agent.read(PEER, "health", {})["latest"])
            with self.assertRaises(OSError):
                agent.read(PEER, "history", {})
            agent.tick()
            self.assertEqual(agent.storage, "ready")
            self.assertEqual(len(agent.read(PEER, "history", {})["samples"]), 1)
            self.assertTrue(agent.read(PEER, "inventory", {})["read_only"])
            self.assertEqual(agent.read(PEER, "sources", {})["attack_collection"], "unavailable")
            agent.close()
