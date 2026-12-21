"""Structured persistence for events and alerts: JSONL files plus a SQLite store.

The JSONL file is the canonical, append-only audit log (one JSON object per line,
easy to grep or ship to a SIEM). The SQLite database is a queryable mirror that
powers the dashboard's stats and "recent events" views. Both are written by the
single consumer task in :mod:`honeypot`, so no locking between writers is needed;
SQLite access still uses ``check_same_thread=False`` because the Flask request
thread reads from it concurrently.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any, Optional

from core.events import Alert, Event

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    service   TEXT NOT NULL,
    event     TEXT NOT NULL,
    src_ip    TEXT NOT NULL,
    src_port  INTEGER,
    username  TEXT,
    password  TEXT,
    command   TEXT,
    country   TEXT,
    data      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(src_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    kind     TEXT NOT NULL,
    src_ip   TEXT NOT NULL,
    detail   TEXT NOT NULL,
    count    INTEGER
);
"""


class HoneypotStore:
    """Writes events/alerts to JSONL and SQLite and answers dashboard queries."""

    def __init__(self, db_path: str, log_dir: str) -> None:
        self.db_path = db_path
        self.log_dir = log_dir
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        os.makedirs(log_dir, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # -- writes -----------------------------------------------------------------

    def _jsonl_path(self, ts: float) -> str:
        day = time.strftime("%Y%m%d", time.gmtime(ts))
        return os.path.join(self.log_dir, f"honeypot-{day}.jsonl")

    def record_event(self, event: Event) -> None:
        d = event.to_dict()
        with self._lock:
            with open(self._jsonl_path(event.ts), "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "event", **d}) + "\n")
            data = event.data or {}
            country = (event.geo or {}).get("country")
            self._conn.execute(
                "INSERT INTO events (ts, service, event, src_ip, src_port, "
                "username, password, command, country, data) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    event.ts,
                    event.service,
                    event.event,
                    event.src_ip,
                    event.src_port,
                    data.get("username"),
                    data.get("password"),
                    data.get("command"),
                    country,
                    json.dumps(d),
                ),
            )
            self._conn.commit()

    def record_alert(self, alert: Alert) -> None:
        d = alert.to_dict()
        with self._lock:
            with open(self._jsonl_path(alert.ts), "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"type": "alert", **d}) + "\n")
            self._conn.execute(
                "INSERT INTO alerts (ts, kind, src_ip, detail, count) VALUES (?,?,?,?,?)",
                (alert.ts, alert.kind, alert.src_ip, alert.detail, alert.count),
            )
            self._conn.commit()

    # -- reads (dashboard) ------------------------------------------------------

    def recent_events(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT data FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(r["data"]) for r in rows][::-1]

    def recent_alerts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, kind, src_ip, detail, count FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows][::-1]

    def stats(self) -> dict[str, Any]:
        """Aggregate counters for the dashboard's stat panels."""
        with self._lock:
            c = self._conn
            total = c.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
            unique_ips = c.execute("SELECT COUNT(DISTINCT src_ip) n FROM events").fetchone()["n"]
            per_service = {
                r["service"]: r["n"]
                for r in c.execute("SELECT service, COUNT(*) n FROM events GROUP BY service")
            }
            top_ips = self._top(c, "src_ip")
            top_users = self._top(c, "username", where="username IS NOT NULL")
            top_passwords = self._top(c, "password", where="password IS NOT NULL")
            top_commands = self._top(c, "command", where="command IS NOT NULL")
            countries = self._top(c, "country", where="country IS NOT NULL", limit=20)
            geo_points = [
                dict(r)
                for r in c.execute(
                    "SELECT DISTINCT src_ip, "
                    "json_extract(data,'$.geo.lat') lat, "
                    "json_extract(data,'$.geo.lon') lon, "
                    "json_extract(data,'$.geo.country') country "
                    "FROM events WHERE lat IS NOT NULL AND lon IS NOT NULL"
                ).fetchall()
            ]
            alert_count = c.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"]
        return {
            "total": total,
            "unique_ips": unique_ips,
            "alerts": alert_count,
            "per_service": per_service,
            "top_ips": top_ips,
            "top_usernames": top_users,
            "top_passwords": top_passwords,
            "top_commands": top_commands,
            "countries": countries,
            "geo_points": geo_points,
        }

    @staticmethod
    def _top(
        conn: sqlite3.Connection, column: str, where: Optional[str] = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        clause = f"WHERE {where} " if where else ""
        rows = conn.execute(
            f"SELECT {column} AS value, COUNT(*) AS count FROM events "
            f"{clause}GROUP BY {column} ORDER BY count DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [{"value": r["value"], "count": r["count"]} for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
