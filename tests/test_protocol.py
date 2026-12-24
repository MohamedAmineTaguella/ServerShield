import asyncio
import unittest

from servershield.protocol import CONTROL, LIMIT, MONITOR, decode, frame, receive

BASE = {"version": 1, "request_id": "abc-1", "method": "history", "params": {}}


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_fragmented(self) -> None:
        reader = asyncio.StreamReader()
        data = frame(BASE)
        reader.feed_data(data[:3])
        asyncio.get_running_loop().call_soon(reader.feed_data, data[3:])
        self.assertEqual(await receive(reader, MONITOR), BASE)

    async def test_size_guard(self) -> None:
        for size in (0, LIMIT + 1):
            reader = asyncio.StreamReader()
            reader.feed_data(size.to_bytes(4))
            with self.assertRaises(ValueError):
                await receive(reader, MONITOR)

    def test_schema(self) -> None:
        for change in ({"version": True}, {"version": 2}, {"uid": 0},
                       {"method": "apply"}, {"params": {"before": False}},
                       {"params": {"before": 2**63}}, {"params": {"x": {}}},
                       {"request_id": "\ud800"}, {"request_id": "<img>"}):
            with self.assertRaises(ValueError):
                decode(frame(BASE | change)[4:], MONITOR)
        with self.assertRaises(ValueError):
            decode(frame(BASE)[4:], CONTROL)

    def test_hostile_json(self) -> None:
        data = frame(BASE)[4:]
        for bad in (b"\xff", data + b"0", b'{"version":1,' + data[1:],
                    data.replace(b"1,", b"NaN,"), b"[" * LIMIT):
            with self.assertRaises(ValueError):
                decode(bad, MONITOR)
