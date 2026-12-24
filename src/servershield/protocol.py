"""Bounded API v1. Requests have flat parameters and contain no free text."""
import asyncio
import json
import re
import struct
from typing import Any

LIMIT = 256 * 1024
MONITOR = ("hello", "health", "history", "sources", "inventory", "snapshot")
CONTROL = ("hello", "audit_log_metadata")


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_key")
    return result


def reject_number(_: str) -> None:
    raise ValueError("number")


def decode(data: bytes, methods: tuple[str, ...]) -> dict[str, Any]:
    if not 1 <= len(data) <= LIMIT:
        raise ValueError("size")
    # No arrays or nested parameter objects exist in the v1 request grammar.
    if data.count(b"{") != 2 or b"[" in data:
        raise ValueError("shape")
    obj = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                     parse_constant=reject_number, parse_float=reject_number)
    if not isinstance(obj, dict) or set(obj) != {"version", "request_id", "method", "params"}:
        raise ValueError("envelope")
    if type(obj["version"]) is not int or obj["version"] != 1:
        raise ValueError("version")
    if not isinstance(obj["request_id"], str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,64}", obj["request_id"]):
        raise ValueError("id")
    params = obj["params"]
    if obj["method"] not in methods or not isinstance(params, dict):
        raise ValueError("method")
    if params:
        if obj["method"] != "history" or set(params) != {"before"}:
            raise ValueError("params")
        if type(params["before"]) is not int or not 0 < params["before"] < 2**63:
            raise ValueError("cursor")
    return obj


async def receive(reader: asyncio.StreamReader, methods: tuple[str, ...]) -> dict[str, Any]:
    async with asyncio.timeout(5):
        size, = struct.unpack("!I", await reader.readexactly(4))
        if not 1 <= size <= LIMIT:
            raise ValueError("length")
        return decode(await reader.readexactly(size), methods)


def frame(message: dict[str, Any]) -> bytes:
    raw = json.dumps(message, allow_nan=False, separators=(",", ":")).encode("ascii")
    if len(raw) > LIMIT:
        raise ValueError("response_size")
    return struct.pack("!I", len(raw)) + raw
