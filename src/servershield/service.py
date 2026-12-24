"""Linux systemd socket-activated entry points."""
import asyncio
import os
import socket
import sqlite3
import struct
import sys
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import protocol
from .adapters.distro import boot_id
from .agent import Agent
from .helper import Peer, control

Handler = Callable[[Peer, str, dict[str, int]], dict[str, object]]


def peer_of(client: socket.socket) -> Peer:
    raw = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    pid, uid, gid = struct.unpack("iII", raw)
    if pid <= 0 or uid <= 0:
        raise PermissionError
    return pid, uid, gid


def member(uid: int) -> bool:
    import grp
    import pwd

    try:
        account = pwd.getpwuid(uid)
        group = grp.getgrnam("servershield-view").gr_gid
        return group in os.getgrouplist(account.pw_name, account.pw_gid)
    except (KeyError, OSError, OverflowError):
        return False


def activated(role: str) -> socket.socket:
    if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
        raise RuntimeError("Expected one systemd socket")
    listener = socket.socket(fileno=3)
    if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
            or listener.getsockname() != f"/run/servershield/{role}.sock"
            or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
        listener.close()
        raise RuntimeError("Unexpected socket")
    listener.set_inheritable(False)
    return listener


def dispatch(handler: Handler, peer: Peer, request: dict[str, Any],
             methods: tuple[str, ...]) -> dict[str, Any]:
    reply = {"version": 1, "request_id": request["request_id"]}
    try:
        if not member(peer[1]):
            raise PermissionError
        if request["method"] == "hello":
            result = {"boot_id": boot_id(), "host": socket.gethostname(),
                      "observed": int(time.time()), "methods": methods, "read_only": True}
        else:
            result = handler(peer, request["method"], request["params"])
        return reply | {"result": result}
    except PermissionError:
        code = "access_denied"
    except (OSError, sqlite3.Error):
        code = "source_unavailable"
    return reply | {"error": {"code": code, "message_key": code,
                              "retryable": code == "source_unavailable",
                              "remediation": "check_permissions" if code == "access_denied"
                              else "check_storage_and_service"}}


class Endpoint:
    def __init__(self, handler: Handler, methods: tuple[str, ...],
                 pool: ThreadPoolExecutor) -> None:
        self.handler = handler
        self.methods = methods
        self.pool = pool
        self.active: dict[int, int] = {}

    async def session(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                      peer: Peer) -> None:
        for index in range(2):
            request = await protocol.receive(reader, self.methods)
            if (request["method"] == "hello") != (index == 0):
                raise ValueError("Expected handshake followed by one request")
            reply = await asyncio.get_running_loop().run_in_executor(
                self.pool, dispatch, self.handler, peer, request, self.methods)
            writer.write(protocol.frame(reply))
            async with asyncio.timeout(3):
                await writer.drain()
            if "error" in reply:
                return

    async def connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = peer_of(writer.get_extra_info("socket"))
            uid = peer[1]
            if self.active.get(uid, 0) >= 2 or sum(self.active.values()) >= 8:
                return
            self.active[uid] = self.active.get(uid, 0) + 1
            try:
                await self.session(reader, writer, peer)
            finally:
                self.active[uid] -= 1
                if not self.active[uid]:
                    del self.active[uid]
        except (OSError, ValueError, asyncio.IncompleteReadError):
            return
        finally:
            writer.close()


async def run(role: str, pool: ThreadPoolExecutor) -> None:
    loop = asyncio.get_running_loop()
    agent = None
    if role == "monitor":
        agent = Agent(Path("/var/lib/servershield/history.db"),
                      int(os.environ.get("SERVERSHIELD_RETENTION_DAYS", "30")))
        endpoint = Endpoint(agent.read, protocol.MONITOR, pool)
    else:
        endpoint = Endpoint(control, protocol.CONTROL, pool)
    server = await asyncio.start_unix_server(endpoint.connect, sock=activated(role))
    async with server:
        if agent is None:
            await server.serve_forever()
        else:
            try:
                while True:
                    await loop.run_in_executor(pool, agent.cycle)
                    await asyncio.sleep(3)
            finally:
                await loop.run_in_executor(pool, agent.close)


def main() -> None:
    if sys.platform != "linux" or sys.version_info < (3, 12):
        raise SystemExit("Requires Linux and Python 3.12 or newer")
    if len(sys.argv) != 2 or sys.argv[1] not in {"monitor", "control"}:
        raise SystemExit("Expected monitor or control")
    role = sys.argv[1]
    if (role == "control") != (os.geteuid() == 0):
        raise SystemExit("Unexpected service identity")
    with ThreadPoolExecutor(max_workers=1) as pool:
        asyncio.run(run(role, pool))


if __name__ == "__main__":
    main()
