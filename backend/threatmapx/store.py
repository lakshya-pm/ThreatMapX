"""SQLite storage. One writer lock, because one small file database serves one site owner well."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from threatmapx.detector import Incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, token_hash TEXT UNIQUE, created REAL NOT NULL,
  country TEXT, last_seen REAL, agent_version TEXT, blocking TEXT, blocking_detail TEXT, applied TEXT DEFAULT '[]',
  lines INTEGER DEFAULT 0, unread_lines INTEGER DEFAULT 0, test INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, category TEXT NOT NULL, severity INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, count INTEGER NOT NULL, country TEXT, data TEXT NOT NULL,
  alerted INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS incidents_recent ON incidents(last_seen DESC);
CREATE INDEX IF NOT EXISTS incidents_ip ON incidents(ip);
CREATE TABLE IF NOT EXISTS blocks(
  id INTEGER PRIMARY KEY, ip TEXT NOT NULL, reason TEXT NOT NULL, made_by TEXT NOT NULL, incident_id INTEGER,
  created REAL NOT NULL, expires REAL, removed REAL, confirmed REAL);
CREATE TABLE IF NOT EXISTS traffic(server_id INTEGER, hour INTEGER, lines INTEGER, flagged INTEGER, PRIMARY KEY(server_id, hour));
CREATE TABLE IF NOT EXISTS known_logins(ip TEXT PRIMARY KEY, last_seen REAL);
CREATE TABLE IF NOT EXISTS batches(server_id INTEGER, batch TEXT, ts REAL, PRIMARY KEY(server_id, batch));
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, expires REAL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS totals(key TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS total_ips(ip TEXT PRIMARY KEY, attacked INTEGER DEFAULT 0, blocked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS watched_hours(hour INTEGER PRIMARY KEY);
"""

DEFAULT_POLICY = {"auto_block": False, "min_severity": 60, "hours": 24, "never_block": []}


def digest(token: str) -> str:
    """Tokens are long and random, so a plain hash is enough to keep a stolen database from being usable."""
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path: Path | str) -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.executescript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;" + SCHEMA)
        # Databases made by an earlier version lack these columns.
        for table, column in (("servers", "test INTEGER NOT NULL DEFAULT 0"), ("blocks", "confirmed REAL")):
            if column.split()[0] not in {r["name"] for r in self.db.execute(f"PRAGMA table_info({table})")}:
                self.db.execute(f"ALTER TABLE {table} ADD COLUMN {column}")

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """All or nothing: a crash half way through a batch leaves no trace of it, and the agent resends."""
        with self.lock:
            nested = self.db.in_transaction
            if not nested:
                self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
            except BaseException:
                if not nested:
                    self.db.execute("ROLLBACK")
                raise
            if not nested:
                self.db.execute("COMMIT")

    def all(self, sql: str, *args) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def one(self, sql: str, *args) -> dict | None:
        with self.lock:
            row = self.db.execute(sql, args).fetchone()
        return dict(row) if row else None

    # ── Settings ──
    def setting(self, key: str, default=None):
        row = self.one("SELECT value FROM settings WHERE key=?", key)
        return json.loads(row["value"]) if row else default

    def set_setting(self, key: str, value) -> None:
        with self.write() as db:
            db.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                       (key, json.dumps(value)))

    def policy(self) -> dict:
        return DEFAULT_POLICY | self.setting("policy", {})

    # ── Incidents ──
    def save_incident(self, incident: Incident, country: str | None) -> None:
        data = json.dumps({
            "reasons": incident.reasons, "how": sorted(incident.how), "statuses": incident.statuses,
            "users": incident.users, "evidence": incident.evidence, "exposed": incident.exposed}, ensure_ascii=False)
        with self.write() as db:
            if incident.id is None:
                cursor = db.execute(
                    "INSERT INTO incidents(server_id,ip,category,severity,first_seen,last_seen,count,country,data) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (incident.server_id, incident.ip, incident.category, incident.severity, incident.first_seen,
                     incident.last_seen, incident.count, country, data))
                incident.id = cursor.lastrowid
            else:
                # New activity reopens something marked as handled, but never a confirmed false alarm.
                db.execute(
                    "UPDATE incidents SET severity=?,first_seen=?,last_seen=?,count=?,data=?,"
                    "status=CASE status WHEN 'false_alarm' THEN 'false_alarm' ELSE 'open' END WHERE id=?",
                    (incident.severity, incident.first_seen, incident.last_seen, incident.count, data, incident.id))
        incident.dirty = False

    @staticmethod
    def to_incident(row: dict) -> Incident:
        data = json.loads(row["data"])
        return Incident(
            server_id=row["server_id"], ip=row["ip"], category=row["category"], first_seen=row["first_seen"],
            last_seen=row["last_seen"], count=row["count"], severity=row["severity"], reasons=data["reasons"],
            how=set(data["how"]), statuses=data["statuses"], users=data["users"], evidence=data["evidence"],
            exposed=data["exposed"], id=row["id"], dirty=False)

    # ── Blocks ──
    def active_blocks(self, now: float | None = None) -> list[dict]:
        return self.all("SELECT * FROM blocks WHERE removed IS NULL AND (expires IS NULL OR expires > ?) ORDER BY created DESC",
                        time.time() if now is None else now)

    def add_block(self, ip: str, reason: str, made_by: str, hours: float | None, incident_id: int | None = None) -> dict:
        now = time.time()
        with self.write() as db:
            db.execute("UPDATE blocks SET removed=? WHERE ip=? AND removed IS NULL", (now, ip))
            cursor = db.execute(
                "INSERT INTO blocks(ip,reason,made_by,incident_id,created,expires) VALUES(?,?,?,?,?,?)",
                (ip, reason, made_by, incident_id, now, now + hours * 3600 if hours else None))
        return self.one("SELECT * FROM blocks WHERE id=?", cursor.lastrowid)

    def prune(self, old: float) -> None:
        """Delete what live servers reported before this moment. Use totals.prune, which keeps the figures."""
        now = time.time()
        with self.write() as db:
            # Uploaded files are often old, so they are kept until the owner deletes them.
            db.execute("DELETE FROM incidents WHERE last_seen < ? AND server_id IN (SELECT id FROM servers WHERE kind='agent')", (old,))
            db.execute("DELETE FROM blocks WHERE COALESCE(removed, expires) < ?", (old,))
            db.execute("DELETE FROM batches WHERE ts < ?", (now - 2 * 86400,))
            db.execute("DELETE FROM sessions WHERE expires < ?", (now,))
            db.execute("DELETE FROM known_logins WHERE last_seen < ?", (now - 30 * 86400,))
            db.execute("DELETE FROM traffic WHERE hour < ? AND server_id IN (SELECT id FROM servers WHERE kind='agent')", (int(old // 3600),))
