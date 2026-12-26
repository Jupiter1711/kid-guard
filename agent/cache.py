"""SQLite owned by the Windows service. Each transaction has its own connection."""

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from uuid import uuid4


class Store:
    def __init__(self, path):
        self.path = path
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,body TEXT NOT NULL);
            """)

    @contextmanager
    def transaction(self):
        with closing(sqlite3.connect(self.path, timeout=0.25)) as db, db:
            yield db

    def migrate(self, saved):
        with self.transaction() as db:
            db.execute("INSERT OR IGNORE INTO settings VALUES ('usage',?)", (json.dumps(saved),))

    def get(self, key, default=None):
        with self.transaction() as db:
            row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return json.loads(row[0]) if row else default

    def put(self, key, value):
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", (key, json.dumps(value)))

    def event(self, kind, detail):
        self.insert_event(self.make_event(kind, detail))

    @staticmethod
    def make_event(kind, detail):
        return {
            "event_id": str(uuid4()),
            "kind": kind,
            "occurred_at": datetime.now(UTC).isoformat(),
            "detail": detail,
        }

    def insert_event(self, event):
        with self.transaction() as db:
            db.execute(
                "INSERT OR IGNORE INTO events VALUES (?,?)", (event["event_id"], json.dumps(event))
            )

    def pending(self):
        with self.transaction() as db:
            return [
                json.loads(row[0])
                for row in db.execute("SELECT body FROM events ORDER BY rowid LIMIT 50")
            ]

    def flush(self, send):
        batch = self.pending()
        if not batch:
            return
        response = send("/events/batch", {"events": batch})
        accepted = response.get("accepted_ids")
        if not isinstance(accepted, list):
            raise ValueError("Thiếu xác nhận sự kiện")
        with self.transaction() as db:
            db.executemany(
                "DELETE FROM events WHERE id=?",
                [(e["event_id"],) for e in batch if e["event_id"] in accepted],
            )


def is_busy(error):
    code = getattr(error, "sqlite_errorcode", 0)
    return code & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
