"""Read-only observations. Missing evidence is never treated as a pass."""
import hashlib
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from . import units


def read(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def processes(proc: Path) -> list[list[str]]:
    rows = []
    for item in proc.iterdir():
        if not item.name.isdecimal():
            continue
        data = read(item / "status")
        fields = dict(line.split(":", 1) for line in data.splitlines() if ":" in line)
        if not fields:
            continue
        memory = fields.get("VmRSS", "0").split()[0]
        rows.append([item.name, fields.get("Name", "").strip()[:50],
                     fields.get("Uid", "?").split()[0], memory])
    return sorted(rows, key=lambda r: int(r[3]), reverse=True)[:40]


def integrity(db: sqlite3.Connection, paths: list[Path]) -> list[list[str]]:
    db.execute("CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY, digest TEXT, since INT)")
    rows = []
    for path in paths:
        try:
            with path.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
        except OSError:
            rows.append([str(path), "Missing or unreadable"])
            continue
        db.execute("INSERT OR IGNORE INTO baseline VALUES(?,?,?)",
                   (str(path), digest, int(time.time())))
        old, since = db.execute("SELECT digest,since FROM baseline WHERE path=?", (str(path),)).fetchone()
        state = "Unchanged" if old == digest else "Changed — review"
        rows.append([str(path), state + " since " + time.strftime("%Y-%m-%d", time.localtime(since))])
    return rows


def overview(db: sqlite3.Connection) -> dict[str, Any]:
    proc = Path("/proc")
    checks = []
    for name, key, expected in (
        ("Address space randomization", "kernel/randomize_va_space", "2"),
        ("Protected symbolic links", "fs/protected_symlinks", "1"),
        ("Protected hard links", "fs/protected_hardlinks", "1"),
        ("Ignore broadcast pings", "net/ipv4/icmp_echo_ignore_broadcasts", "1"),
    ):
        value = read(proc / "sys" / key)
        checks.append([name, "Pass" if value == expected else "Review" if value else "Unknown",
                       key + " = " + (value or "unknown"), "Expected " + expected])
    users = []
    for line in read(Path("/etc/passwd")).splitlines():
        parts = line.split(":")
        if len(parts) == 7 and (parts[2] == "0" or not parts[6].endswith(("nologin", "false"))):
            users.append([parts[0][:64], parts[2], parts[6][:80]])
    return {**units.inventory(), "checks": checks, "processes": processes(proc), "users": users[:100],
            "files": integrity(db, [Path(p) for p in (
                "/etc/passwd", "/etc/group", "/etc/ssh/sshd_config", "/etc/hosts", "/etc/crontab")]),
            "restart_marker": os.path.isfile("/run/reboot-required"),
            "docker_socket": Path("/run/docker.sock").is_socket()}
