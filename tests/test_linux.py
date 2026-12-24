"""Run as an unprivileged account in disposable Linux guests."""
import asyncio
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from servershield import protocol, service
from servershield.agent import Agent


@unittest.skipUnless(sys.platform == "linux", "Linux Unix sockets required")
class LinuxTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_monitor_over_unix_stream(self) -> None:
        if os.getuid() == 0:
            self.skipTest("Use an unprivileged account for the monitor test")
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(1) as pool:
            agent = Agent(Path(folder) / "history.db", 1)
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(pool, agent.tick)
            endpoint = service.Endpoint(agent.read, protocol.MONITOR, pool)
            path = str(Path(folder) / "monitor.sock")
            server = await asyncio.start_unix_server(endpoint.connect, path=path)
            try:
                with patch("servershield.service.member", side_effect=lambda uid: uid == os.getuid()):
                    async with server, asyncio.timeout(5):
                        reader, writer = await asyncio.open_unix_connection(path)
                        try:
                            for method in ("hello", "history"):
                                writer.write(protocol.frame({"method": method, "version": 1,
                                                           "request_id": method, "params": {}}))
                                await writer.drain()
                                size = int.from_bytes(await reader.readexactly(4))
                                reply = json.loads(await reader.readexactly(size))
                                self.assertEqual(reply["request_id"], method)
                                self.assertIn("result", reply)
                                if method == "history":
                                    self.assertEqual(len(reply["result"]["samples"]), 1)
                            self.assertEqual(await reader.read(), b"")
                        finally:
                            writer.close()
                            await writer.wait_closed()
            finally:
                await loop.run_in_executor(pool, agent.close)
