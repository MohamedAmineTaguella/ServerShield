"""Single-writer health history. Only the agent owns this directory."""
import shutil
import sqlite3
from pathlib import Path

RESERVE = 128 * 1024 * 1024


class History:
    def __init__(self, path: Path, days: int, rows: int = 43200) -> None:
        if not 1 <= days <= 365 or not 1 <= rows <= 525600:
            raise ValueError("Invalid history limits")
        self.path = path
        self.days = days
        self.rows = rows
        self.db = sqlite3.connect(path, timeout=0.25, autocommit=True)
        try:
            if self.db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise ValueError("Unsupported history schema")
            if self.db.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
                raise OSError("WAL unavailable")
            self.db.execute("PRAGMA wal_autocheckpoint=128")
            self.db.execute("PRAGMA journal_size_limit=1048576")
            self.db.execute("PRAGMA max_page_count=16384")
            self.db.execute("""CREATE TABLE IF NOT EXISTS samples(
                id INTEGER PRIMARY KEY AUTOINCREMENT, observed INTEGER NOT NULL,
                available_bytes INTEGER, free_disk_bytes INTEGER, load_one REAL
            ) STRICT""")
            self.db.execute("CREATE INDEX IF NOT EXISTS age ON samples(observed)")
            self.db.execute("PRAGMA user_version=1")
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        self.db.close()

    def record(self, sample: dict[str, int | float | None]) -> None:
        if shutil.disk_usage(self.path.parent).free < RESERVE:
            raise OSError("Low disk space")
        now = int(sample["observed"] or 0)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM samples WHERE observed < ?",
                            (now - 86400 * self.days,))
            self.db.execute("""INSERT INTO samples
                (observed, available_bytes, free_disk_bytes, load_one)
                VALUES (:observed,:available_bytes,:free_disk_bytes,:load_one)""", sample)
            self.db.execute("DELETE FROM samples WHERE id <= last_insert_rowid() - ?",
                            (self.rows,))
            self.db.execute("COMMIT")
        except sqlite3.Error:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def recent(self, before: int = 0) -> list[dict[str, object]]:
        cursor = self.db.execute("SELECT * FROM samples WHERE id < ? ORDER BY id DESC LIMIT 100",
                                 (before or 2**63 - 1,))
        return [dict(zip((c[0] for c in cursor.description), row)) for row in cursor]
