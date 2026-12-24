import math
import os
import shutil
import time
from pathlib import Path


def available_bytes(meminfo: str) -> int | None:
    for line in meminfo.splitlines():
        match line.split():
            case ["MemAvailable:", value, "kB"] if value.isdecimal() and len(value) < 16:
                return int(value) * 1024
    return None


def sample() -> dict[str, int | float | None]:
    try:
        available = available_bytes(Path("/proc/meminfo").read_text("ascii"))
    except (OSError, UnicodeError):
        available = None
    try:
        free = shutil.disk_usage("/").free
    except OSError:
        free = None
    try:
        load = os.getloadavg()[0]
    except (OSError, AttributeError):
        load = None
    return {"observed": int(time.time()), "available_bytes": available,
            "free_disk_bytes": free,
            "load_one": load if load is not None and math.isfinite(load) else None}
