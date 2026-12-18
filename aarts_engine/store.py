"""SQLite transaction boundary shared by all engine entry points."""

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .wire import digest, encode

DDL = """
CREATE TABLE IF NOT EXISTS sessions(
    scope TEXT PRIMARY KEY, expires INTEGER NOT NULL, policy TEXT NOT NULL,
    status TEXT NOT NULL, state TEXT NOT NULL,
    parent TEXT REFERENCES sessions(scope) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS expires_at ON sessions(expires);
CREATE INDEX IF NOT EXISTS parents ON sessions(parent);
CREATE TABLE IF NOT EXISTS deliveries(
    scope TEXT REFERENCES sessions(scope) ON DELETE CASCADE,
    event TEXT, fingerprint TEXT NOT NULL, response BLOB NOT NULL,
    PRIMARY KEY(scope,event)
);
CREATE TABLE IF NOT EXISTS calls(
    scope TEXT REFERENCES sessions(scope) ON DELETE CASCADE,
    id TEXT, binding TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY(scope,id)
);
CREATE TABLE IF NOT EXISTS approvals(
    scope TEXT REFERENCES sessions(scope) ON DELETE CASCADE,
    id TEXT, binding TEXT NOT NULL, turn TEXT, expires INTEGER NOT NULL,
    call_id TEXT, original TEXT NOT NULL, PRIMARY KEY(scope,id)
);
CREATE TABLE IF NOT EXISTS audit(
    seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, scope TEXT NOT NULL,
    hook TEXT NOT NULL, event TEXT, call_id TEXT, outcome TEXT NOT NULL,
    category TEXT NOT NULL, severity TEXT NOT NULL, rule TEXT NOT NULL
);
PRAGMA user_version = 1;
"""


def identifier(event, field):
    return digest(event[field]) if field in event else None


class Store:
    def __init__(self, path=":memory:"):
        self.lock = threading.RLock()
        if str(path) != ":memory:":
            path = Path(path)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o600)
            try:
                if os.name == "posix" and os.fstat(fd).st_mode & 0o077:
                    raise PermissionError("Use a private database (mode 0600)")
            finally:
                os.close(fd)
        self.db = sqlite3.connect(path, timeout=3, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        try:
            if self.db.execute("PRAGMA user_version").fetchone()[0] not in (0, 1):
                raise ValueError("Unsupported database schema")
            self.db.execute("PRAGMA foreign_keys=ON")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA secure_delete=ON")
            self.db.executescript(DDL)
        except Exception:
            self.db.close()
            raise

    def close(self):
        with self.lock:
            self.db.close()

    @contextmanager
    def transaction(self):
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def recent(self, limit=50) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT ?",
                                   (max(0, min(limit, 1000)),))
            return [dict(r) for r in rows]


def audit(db, scope, event, response, now, policy, count=0):
    if response["decision"] == "allow" and count % policy.sample_allow_every:
        return
    db.execute(
        """INSERT INTO audit(at,scope,hook,event,call_id,outcome,category,severity,rule)
           VALUES(?,?,?,?,?,?,?,?,?)""",
        (now, scope, event["hook_point"], identifier(event, "event_id"),
         identifier(event, "tool_call_id"), response["decision"], response["category"],
         response["severity"], response["matched_rule_id"]),
    )
    db.execute("DELETE FROM audit WHERE seq <= (SELECT max(seq) FROM audit) - ?",
               (policy.audit_rows,))


def replay(db, scope, event_key, fingerprint):
    item = db.execute("SELECT * FROM deliveries WHERE scope=? AND event=?",
                      (scope, event_key)).fetchone()
    if item is None:
        return None
    if item["fingerprint"] != fingerprint:
        return False
    return json.loads(item["response"])


def save(db, scope, event_key, fingerprint, response):
    if event_key:
        db.execute("INSERT INTO deliveries VALUES(?,?,?,?)",
                   (scope, event_key, fingerprint, encode(response)))
