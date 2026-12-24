"""Read trusted journal fields and commit incident changes with their cursor."""
import ctypes as c
import json
import shutil
import sqlite3
import time
import os
from pathlib import Path
from collections.abc import Iterable, Iterator
from typing import Any

from .detection import observe, parse, service_for
from .storage import RESERVE, History

Entry = tuple[str, int, str, str]


def check(result: int) -> int:
    if result < 0:
        raise OSError(-result, "Journal unavailable")
    return result


def journal(cursor: str, now: int) -> Iterator[Entry]:
    lib = c.CDLL("libsystemd.so.0")
    libc = c.CDLL(None)
    handle = c.c_void_p()
    check(lib.sd_journal_open(c.byref(handle), 1))
    try:
        for name in (b"sshd", b"sshd-session", b"sshd-auth", b"nginx", b"apache2", b"httpd",
                     b"sudo", b"useradd"):
            check(lib.sd_journal_add_match(handle, b"_COMM=" + name, c.c_size_t(0)))
        check(lib.sd_journal_add_disjunction(handle))
        check(lib.sd_journal_add_match(handle, b"_TRANSPORT=kernel", c.c_size_t(0)))
        if cursor:
            check(lib.sd_journal_seek_cursor(handle, cursor.encode()))
            if not check(lib.sd_journal_next(handle)) or not check(
                    lib.sd_journal_test_cursor(handle, cursor.encode())):
                raise LookupError("Journal rotated")
        else:
            check(lib.sd_journal_seek_realtime_usec(handle, c.c_uint64((now-600)*1000000)))

        def field(name: bytes) -> str:
            ptr, size = c.c_void_p(), c.c_size_t()
            if lib.sd_journal_get_data(handle, name, c.byref(ptr), c.byref(size)) < 0:
                return ""
            return c.string_at(ptr, min(size.value, 4096))[len(name)+1:].decode("utf8", "replace")

        for _ in range(2048):
            if not check(lib.sd_journal_next(handle)):
                break
            stamp, token = c.c_uint64(), c.c_char_p()
            check(lib.sd_journal_get_realtime_usec(handle, c.byref(stamp)))
            check(lib.sd_journal_get_cursor(handle, c.byref(token)))
            try:
                checkpoint = (token.value or b"").decode("ascii")
            finally:
                libc.free(token)
            comm = "kernel" if field(b"_TRANSPORT") == "kernel" else field(b"_COMM")
            if comm in ("sshd", "sshd-session", "sshd-auth", "sudo", "useradd") and field(b"_UID") != "0":
                comm = ""
            yield checkpoint, stamp.value // 1000000, comm, field(b"MESSAGE")
    finally:
        lib.sd_journal_close(handle)


def prepare(db: sqlite3.Connection) -> None:
    db.execute("CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY, token TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS incidents (name TEXT PRIMARY KEY, seen INT, data TEXT)")
    db.execute("CREATE INDEX IF NOT EXISTS incident_time ON incidents(seen)")


def ingest(db: sqlite3.Connection, entries: Iterable[Entry], cutoff: int, slot: int = 1) -> None:
    pending: dict[str, Any] = {}
    cursor = ""
    for cursor, when, comm, msg in entries:
        event = parse(comm, msg)
        if not event or when < cutoff:
            continue
        key = service_for(event[0]) + "/" + event[1]
        if key not in pending:
            old = db.execute("SELECT data FROM incidents WHERE name=?", (key,)).fetchone()
            if old:
                pending[key] = json.loads(old[0])
        if key in pending and pending[key]["last"] < when - 600:
            previous = pending.pop(key)
            pending[key + "/" + str(previous["first"])] = previous
        observe(pending, event, when, msg)
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("DELETE FROM incidents WHERE seen < ?", (cutoff,))
        db.executemany("INSERT OR REPLACE INTO incidents VALUES(?,?,?)",
                       ((key, row["last"], json.dumps(row, ensure_ascii=False))
                        for key, row in pending.items()))
        db.execute("DELETE FROM incidents WHERE rowid IN (SELECT rowid FROM incidents "
                   "ORDER BY seen DESC LIMIT -1 OFFSET 2000)")
        if cursor:
            db.execute("INSERT OR REPLACE INTO checkpoint VALUES(?,?)", (slot, cursor))
        db.execute("COMMIT")
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


def poll(history: History) -> str:
    db = history.db
    if shutil.disk_usage(history.path.parent).free < RESERVE:
        return "Paused due to low disk space"
    prepare(db)
    now = int(time.time())
    source = os.environ.get("SERVERSHIELD_SOURCE", "journal")
    slot = {"journal": 1, "auth.log": 3, "secure": 4}.get(source, 0)
    prior = db.execute("SELECT token FROM checkpoint WHERE id=?", (slot,)).fetchone()
    if source in ("auth.log", "secure"):
        from .filelogs import batch

        entries, rotated = batch(Path("/var/log") / source, prior[0] if prior else "", now)
        ingest(db, entries, now - history.days * 86400, slot)
        return f"Reading {source}" + (" · Rotation gap possible" if rotated else "")
    if source != "journal":
        return "Unknown log source. Choose journal, auth.log or secure."
    gap = db.execute("SELECT token FROM checkpoint WHERE id=2").fetchone()
    try:
        start = int(gap[0]) + 600 if gap else now
        ingest(db, journal(prior[0] if prior else "", start), now - history.days * 86400)
    except LookupError:
        db.execute("INSERT OR REPLACE INTO checkpoint VALUES(1,?)", ("",))
        db.execute("INSERT OR REPLACE INTO checkpoint VALUES(2,?)", (str(now),))
        return "Journal cursor lost. Coverage gap detected."
    if gap:
        return "Reading journal with a previous coverage gap"
    return "Reading visible journal entries" if db.execute(
        "SELECT 1 FROM checkpoint WHERE id=1").fetchone() else "No matching journal entries visible"


def recent(db: sqlite3.Connection) -> list[dict[str, Any]]:
    prepare(db)
    results = []
    for data, in db.execute("SELECT data FROM incidents ORDER BY seen DESC LIMIT 100"):
        row = json.loads(data)
        row.pop("windows", None)
        results.append(row)
    return results
