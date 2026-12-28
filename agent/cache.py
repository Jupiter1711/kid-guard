"""SQLite owned by the Windows service. Each transaction has its own connection."""

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from uuid import UUID, uuid4


class Store:
    def __init__(self, path):
        self.path = path
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,body TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS blocks(day TEXT,label TEXT,total INTEGER,PRIMARY KEY(day,label));
                CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,body TEXT NOT NULL,state TEXT DEFAULT 'pending',message TEXT DEFAULT '');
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

    def request_resume(self):
        with self.transaction() as db:
            result = db.execute("""INSERT OR REPLACE INTO settings(key,value)
                SELECT 'resume_requested','true' FROM settings WHERE key='paused' AND value='true'""")
            return result.rowcount == 1

    def set_paused(self, paused):
        with self.transaction() as db:
            db.execute("INSERT OR REPLACE INTO settings VALUES ('paused',?)", (json.dumps(paused),))
            db.execute("DELETE FROM settings WHERE key='resume_requested'")

    def pending(self, alerts_only=False):
        with self.transaction() as db:
            if alerts_only:
                rows = db.execute("""SELECT body FROM events
                    WHERE json_extract(body,'$.kind')='tray_failure' ORDER BY rowid LIMIT 50""")
            else:
                rows = db.execute("SELECT body FROM events ORDER BY rowid LIMIT 50")
            return [json.loads(row[0]) for row in rows]

    def flush(self, send, *, paused=None):
        alerts_only = bool(paused and paused())
        batch = self.pending(alerts_only)
        if not batch or (not alerts_only and paused and paused()):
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

    def submit(self, item):
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("Thiếu mã yêu cầu")
        key = str(UUID(item["id"]))
        reason = item.get("reason")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 300:
            raise ValueError("Lý do cần từ 1 đến 300 ký tự")
        kind = item.get("kind")
        minutes = item.get("minutes")
        if kind == "extra_time":
            if type(minutes) is not int or not 1 <= minutes <= 240:
                raise ValueError("Số phút không hợp lệ")
        elif kind != "false_block" or minutes is not None:
            raise ValueError("Loại yêu cầu không hợp lệ")
        body = {"id": key, "kind": kind, "minutes": minutes, "reason": reason.strip()}
        with self.transaction() as db:
            db.execute("BEGIN IMMEDIATE")
            if (
                db.execute("SELECT COUNT(*) FROM requests WHERE state='pending'").fetchone()[0]
                >= 20
            ):
                raise ValueError("Đã đầy hàng đợi")
            db.execute(
                "INSERT OR IGNORE INTO requests(id,body) VALUES (?,?)", (key, json.dumps(body))
            )

    def requests(self):
        with self.transaction() as db:
            return [
                dict(json.loads(body), state=state, message=message)
                for body, state, message in db.execute(
                    "SELECT body,state,message FROM requests ORDER BY rowid DESC LIMIT 20"
                )
            ]

    def sync_requests(self, send):
        with self.transaction() as db:
            items = [
                json.loads(row[0])
                for row in db.execute("SELECT body FROM requests WHERE state='pending'")
            ]
        if not items:
            return
        result = send("/child-requests/sync", {"requests": items})
        sent = {item["id"] for item in items}
        with self.transaction() as db:
            for reply in result["responses"]:
                if reply["id"] in sent and reply["state"] in ("approved", "rejected"):
                    db.execute(
                        "UPDATE requests SET state=?,message=? WHERE id=? AND state='pending'",
                        (reply["state"], str(reply.get("message", ""))[:300], reply["id"]),
                    )

    def record_block(self, day, label):
        with self.transaction() as db:
            db.execute(
                """INSERT INTO blocks VALUES (?,?,1)
                       ON CONFLICT(day,label) DO UPDATE SET total=total+1""",
                (day, label),
            )
            db.execute("DELETE FROM blocks WHERE day < date(?, '-1 day')", (day,))

    def summary(self, day):
        with self.transaction() as db:
            return dict(
                db.execute(
                    "SELECT label,total FROM blocks WHERE day=? ORDER BY total DESC LIMIT 20",
                    (day,),
                )
            )


def is_busy(error):
    code = getattr(error, "sqlite_errorcode", 0)
    return code & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
