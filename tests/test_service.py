import asyncio
import json
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock, Mock, patch

from servershield import protocol, service

PEER = (123, 1000, 1000)
HELLO = {"version": 1, "method": "hello", "request_id": "one", "params": {}}


class ServiceTests(unittest.IsolatedAsyncioTestCase):
    @patch("servershield.service.member", return_value=False)
    def test_denied(self, member) -> None:
        action = Mock()
        result = service.dispatch(action, PEER, HELLO, protocol.CONTROL)
        self.assertEqual(result["error"]["code"], "access_denied")
        action.assert_not_called()

    async def test_handshake_required(self) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(protocol.frame(HELLO | {"method": "health"}))
        with ThreadPoolExecutor(1) as pool:
            endpoint = service.Endpoint(Mock(), protocol.MONITOR, pool)
            with self.assertRaises(ValueError):
                await endpoint.session(reader, Mock(), PEER)

    @patch("servershield.service.member", return_value=True)
    async def test_handshake_and_request(self, member) -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(protocol.frame(HELLO) + protocol.frame(
            HELLO | {"method": "health", "request_id": "two"}))
        writer = Mock(drain=AsyncMock())
        with ThreadPoolExecutor(1) as pool:
            handler = Mock(return_value={"latest": None})
            endpoint = service.Endpoint(handler, protocol.MONITOR, pool)
            await endpoint.session(reader, writer, PEER)
            handler.assert_called_once_with(PEER, "health", {})
            self.assertEqual(writer.write.call_count, 2)
            self.assertEqual(json.loads(writer.write.call_args.args[0][4:])["request_id"], "two")
            self.assertEqual(member.call_count, 2)

    @unittest.skipUnless(sys.platform == "linux", "Requires kernel Unix credentials")
    def test_real_peer(self) -> None:
        import os
        import socket

        left, right = socket.socketpair()
        with left, right:
            if os.getuid() == 0:
                with self.assertRaises(PermissionError):
                    service.peer_of(left)
            else:
                self.assertEqual(service.peer_of(left), (os.getpid(), os.getuid(), os.getgid()))
