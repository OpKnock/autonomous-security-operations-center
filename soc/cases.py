import json
import sqlite3
import threading
from datetime import datetime, timezone

STATUSES = ("open", "in_progress", "resolved", "closed")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    artifact TEXT NOT NULL,
    severity TEXT NOT NULL,
    score REAL NOT NULL DEFAULT 0.0,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    owner TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    event TEXT NOT NULL,
    note TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    payload TEXT NOT NULL
);
"""


class CaseStore:
    def __init__(self, db_path=":memory:"):
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._lock = threading.RLock()
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def _now(self):
        return datetime.now(timezone.utc).isoformat()

    def create_case(self, alert, score=None, title=None, owner=None):
        now = self._now()
        score = score if score is not None else 0.0
        title = title or f"{alert.rule} on {alert.artifact}"
        severity = alert.severity
        cur = self._conn.execute(
            "INSERT INTO cases (rule, artifact, severity, score, title, status, owner, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?)",
            (alert.rule, alert.artifact, severity, score, title, owner, now, now),
        )
        case_id = cur.lastrowid
        self._conn.execute(
            "INSERT INTO timeline (case_id, timestamp, event, note) VALUES (?, ?, ?, ?)",
            (case_id, now, "created", f"case opened from alert {alert.rule} on {alert.artifact}"),
        )
        for event in getattr(alert, "events", []):
            self._conn.execute(
                "INSERT INTO events (case_id, payload) VALUES (?, ?)",
                (case_id, json.dumps(event.to_dict())),
            )
        self._conn.commit()
        return case_id

    def get_case(self, case_id):
        row = self._conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        case = dict(row)
        case["timeline"] = [
            dict(r) for r in self._conn.execute(
                "SELECT timestamp, event, note FROM timeline WHERE case_id = ? ORDER BY id",
                (case_id,),
            )
        ]
        case["events"] = [
            dict(r)["payload"]
            for r in self._conn.execute("SELECT payload FROM events WHERE case_id = ?", (case_id,))
        ]
        return case

    def add_timeline(self, case_id, event, note=None):
        self._conn.execute(
            "INSERT INTO timeline (case_id, timestamp, event, note) VALUES (?, ?, ?, ?)",
            (case_id, self._now(), event, note),
        )
        self._conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (self._now(), case_id))
        self._conn.commit()

    def assign(self, case_id, owner):
        self._conn.execute("UPDATE cases SET owner = ?, updated_at = ? WHERE id = ?", (owner, self._now(), case_id))
        self.add_timeline(case_id, "assigned", f"assigned to {owner}")
        self._conn.commit()

    def set_status(self, case_id, status, note=None):
        if status not in STATUSES:
            raise ValueError(f"invalid status: {status}")
        self._conn.execute("UPDATE cases SET status = ?, updated_at = ? WHERE id = ?", (status, self._now(), case_id))
        self.add_timeline(case_id, f"status_changed:{status}", note)
        self._conn.commit()

    def resolve(self, case_id, note=None):
        self.set_status(case_id, "resolved", note)

    def close_case(self, case_id, note=None):
        self.set_status(case_id, "closed", note)

    def list_cases(self, status=None):
        if status:
            rows = self._conn.execute("SELECT * FROM cases WHERE status = ? ORDER BY id", (status,))
        else:
            rows = self._conn.execute("SELECT * FROM cases ORDER BY id")
        return [dict(r) for r in rows]

    def close(self):
        self._conn.close()
