"""Bounded file reader for hosts that write authentication logs to disk."""
import datetime as dt
import re
from pathlib import Path

from .events import Entry

LINE = re.compile(r"^(?P<time>\S+T\S+|[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) "
                  r"\S+ (?P<comm>sshd(?:-session|-auth)?|sudo|useradd)(?:\[\d+\])?:\s+(?P<msg>.*)$")


def parse_line(line: str, now: int) -> tuple[int, str, str] | None:
    match = LINE.fullmatch(line)
    if not match:
        return None
    stamp, comm, msg = match.groups()
    try:
        if stamp[0].isdigit():
            when = dt.datetime.fromisoformat(stamp)
        else:
            year = dt.datetime.fromtimestamp(now).year
            when = dt.datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
            if when.timestamp() > now + 86400:
                when = when.replace(year=year-1)
        return int(when.timestamp()), comm, msg
    except (ValueError, OSError, OverflowError):
        return None


def batch(path: Path, cursor: str, now: int) -> tuple[list[Entry], bool]:
    rows = []
    with path.open("rb") as stream:
        import os

        info = os.fstat(stream.fileno())
        prefix = f"file/{info.st_dev}/{info.st_ino}/"
        offset = int(cursor[len(prefix):]) if cursor.startswith(prefix) else -1
        rotated = bool(cursor) and not 0 <= offset <= info.st_size
        if not 0 <= offset <= info.st_size:
            offset = max(0, info.st_size - 1024 * 1024)
            stream.seek(offset)
            if offset:
                stream.readline(4096)
        else:
            stream.seek(offset)
        for _ in range(2048):
            raw = stream.readline(4096)
            if not raw or (len(raw) < 4096 and not raw.endswith(b"\n")):
                break
            data = parse_line(raw.decode("utf8", "replace").rstrip(), now)
            rows.append((prefix + str(stream.tell()), *(data or (now, "", ""))))
    return rows, rotated
