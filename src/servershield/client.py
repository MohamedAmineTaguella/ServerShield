"""Snapshot transports for the desktop and a fixed remote read command."""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from .agent import Agent
from .protocol import LIMIT, frame, unique

SOCKET = "/run/servershield/monitor.sock"


def validate_snapshot(data: Any) -> dict[str, Any]:
    """Reject unexpected shapes before sending any untrusted fields to Qt."""
    def text(value: Any) -> None:
        if not isinstance(value, str) or len(value) > 2048:
            raise ValueError("Invalid text")
        value.encode("utf8")

    def number(value: Any) -> None:
        if type(value) not in (int, float) or not 0 <= value < 2**63:
            raise ValueError("Invalid metric")

    def stamp(value: Any) -> None:
        if type(value) is not int or not 0 <= value <= 4102444800:
            raise ValueError("Invalid timestamp")

    def rows(value: Any, limit: int) -> list[Any]:
        if not isinstance(value, list) or len(value) > limit:
            raise ValueError("Invalid row count")
        return value

    stamp(data["observed"])
    text(data["journal"])
    inv, info, ports = data["inventory"], data["overview"], data["ports"]
    text(inv["distribution"])
    text(inv["machine"])
    if inv["release"] is not None:
        text(inv["release"])
    for key in ("restart_marker", "docker_socket"):
        if type(info[key]) is not bool:
            raise ValueError("Invalid inventory flag")
    for key, width in (("checks", 4), ("files", 2), ("users", 3), ("processes", 4),
                       ("services", 4), ("timers", 4)):
        for row in rows(info[key], 100):
            if len(rows(row, width)) != width:
                raise ValueError("Invalid table width")
            for item in row:
                text(item)
    for warning in rows(ports["warnings"], 8):
        text(warning)
    for row in rows(ports["rows"], 300):
        for field in ("port", "transport", "address", "service", "process", "owner", "scope"):
            text(row[field])
    for sample in rows(data["history"], 30):
        stamp(sample["observed"])
        for metric in ("load_one", "available_bytes", "free_disk_bytes"):
            if sample[metric] is not None:
                number(sample[metric])
    for sample in rows(data["metrics"], 60):
        for value in sample.values():
            number(value)
    for event in rows(data["incidents"], 100):
        for field in ("level", "ip", "service", "reason", "target", "firewall", "outcome"):
            text(event[field])
        stamp(event["first"])
        stamp(event["last"])
        number(event["count"])
        if event["level"] == "Critical":
            stamp(event["last_success"])
        for at, decision, outcome, message in rows(event["evidence"], 3):
            stamp(at)
            for item in (decision, outcome, message):
                text(item)
    return data


def exact(sock: socket.socket, amount: int) -> bytes:
    if not 0 < amount <= LIMIT:
        raise ValueError("Unexpected response size")
    data = bytearray()
    while len(data) < amount:
        block = sock.recv(amount - len(data))
        if not block:
            raise OSError("Agent closed the connection")
        data.extend(block)
    return bytes(data)


def local() -> dict[str, Any]:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(8)
        sock.connect(SOCKET)
        for method in ("hello", "snapshot"):
            sock.sendall(frame({"version": 1, "method": method, "request_id": method, "params": {}}))
            size, = struct.unpack("!I", exact(sock, 4))
            response = json.loads(exact(sock, size), object_pairs_hook=unique)
            if response.get("request_id") != method or response.get("version") != 1:
                raise ValueError("Agent version or response mismatch")
            if "error" in response:
                raise PermissionError("Check viewer permissions and agent storage")
        return response["result"]


def ssh_command(target: str) -> list[str]:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,63}@[A-Za-z0-9][a-zA-Z0-9.-]{0,252}", target):
        raise ValueError("Use username@hostname or username@IPv4")
    return ["ssh", "-F", "none", "-T", "-a", "-x", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes",
            "-o", "ConnectTimeout=6", "-o", "UpdateHostKeys=no", target,
            "/opt/servershield/bin/python3 -I -B -m servershield.client"]


def remote(target: str) -> dict[str, Any]:
    with subprocess.Popen(ssh_command(target), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        timer = threading.Timer(15, proc.kill)
        timer.start()
        try:
            if not proc.stdout:
                raise OSError("SSH unavailable")
            raw = proc.stdout.read(LIMIT + 1)
            if len(raw) > LIMIT:
                proc.kill()
                raise ValueError("Oversized snapshot")
            if proc.wait() != 0:
                raise OSError("Check SSH key, known hosts, agent and viewer group")
        finally:
            timer.cancel()
    return json.loads(raw, object_pairs_hook=unique)


class Connection:
    def __init__(self) -> None:
        self.agent: Agent | None = None

    def snapshot(self, target: str) -> dict[str, Any]:
        if target:
            return validate_snapshot(remote(target))
        if sys.platform != "linux":
            raise OSError("Choose a Linux host using Remote")
        if Path(SOCKET).exists():
            return validate_snapshot(local())
        if not self.agent:
            folder = Path.home() / ".local/state/servershield"
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            if folder.is_symlink() or folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
                raise PermissionError("The local history directory must be private")
            self.agent = Agent(folder / "history.db", 30)
        self.agent.cycle()
        return self.agent.snapshot() | {"direct": True}

    def close(self) -> None:
        if self.agent:
            self.agent.close()


if __name__ == "__main__":
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("Use an unprivileged Linux viewer account")
    sys.stdout.write(json.dumps(local(), separators=(",", ":")))
