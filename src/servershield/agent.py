"""Periodic, independent sampling with recoverable storage failures."""
import json
import sqlite3
import time
from typing import Any
from pathlib import Path

from . import events, health, overview, ports
from .adapters import distro
from .storage import History
from .metrics import Metrics


class Agent:
    def __init__(self, path: Path, days: int) -> None:
        if not 1 <= days <= 365:
            raise ValueError("Retention must be between 1 and 365 days")
        self.path = path
        self.days = days
        self.history: History | None = None
        self.current: dict[str, int | float | None] = {}
        self.storage = "starting"
        self.status = "unavailable"
        self.next_sample = 0.0
        self.cache: dict[str, Any] = {}
        self.refresh_at = 0.0
        self.metrics = Metrics()

    def cycle(self) -> None:
        self.metrics.refresh()
        if time.monotonic() >= self.next_sample:
            self.tick()
            self.next_sample = time.monotonic() + 60
        if self.history:
            try:
                self.status = events.poll(self.history)
            except (sqlite3.Error, OSError, AttributeError, ValueError):
                self.status = "Journal unavailable. Check systemd, permissions and storage."

    def snapshot(self) -> dict[str, Any]:
        if not self.history:
            raise OSError("History unavailable")
        db = self.history.db
        if time.monotonic() >= self.refresh_at:
            self.cache = {"ports": ports.listeners(), "overview": overview.overview(db),
                          "inventory": distro.detect(), "history": self.history.recent()[:30]}
            self.refresh_at = time.monotonic() + 30
        result = self.cache | {"latest": self.current, "journal": self.status, "metrics": self.metrics.readings,
                               "observed": int(time.time()), "incidents": events.recent(db)}
        while len(json.dumps(result)) > 245760 and result["incidents"]:
            result["incidents"] = result["incidents"][:len(result["incidents"]) // 2]
            result["truncated"] = True
        return result

    def tick(self) -> None:
        self.current = health.sample()
        try:
            if self.history is None:
                self.history = History(self.path, self.days, rows=self.days * 1440)
            self.history.record(self.current)
            self.storage = "ready"
        except (OSError, sqlite3.Error, ValueError):
            self.storage = "write_failed_check_disk_and_permissions"
            self.close()

    def close(self) -> None:
        if self.history is not None:
            self.history.close()
            self.history = None

    def read(self, peer: tuple[int, int, int], method: str,
             params: dict[str, int]) -> dict[str, object]:
        if method == "health":
            return {"latest": self.current or None, "storage": self.storage,
                    "retention_days": self.days}
        if method == "inventory":
            return distro.detect()
        if method == "sources":
            return distro.sources() | {"attack_collection": self.status}
        if method == "snapshot":
            return self.snapshot()
        if method == "history":
            if self.history is None:
                raise OSError("History unavailable")
            return {"samples": self.history.recent(params.get("before", 0))}
        raise ValueError("Unknown method")
