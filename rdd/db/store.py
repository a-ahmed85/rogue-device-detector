"""SQLite persistence: the device inventory plus scan history.

Tables
------
devices       one row per MAC: the current inventory (first/last seen, authorization)
scans         one row per scan run
scan_results  which devices answered in which scan (history and timelines)
alerts        written by the detection engine (rdd/detectors)
"""

from __future__ import annotations

import sqlite3
from contextlib import nullcontext
from pathlib import Path
from . import investigation

SCHEMA = """
CREATE TABLE IF NOT EXISTS collector (
    id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, mode TEXT NOT NULL,
    state TEXT NOT NULL, beat REAL NOT NULL, errors INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, kind TEXT NOT NULL, mac TEXT, ip TEXT,
    source TEXT NOT NULL, fired INTEGER NOT NULL, suppressed INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_time ON events(at);
CREATE INDEX IF NOT EXISTS events_device ON events(mac,id);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    action TEXT NOT NULL, subject TEXT NOT NULL, label TEXT, ip TEXT
);

CREATE INDEX IF NOT EXISTS trust_actions ON actions(id) WHERE action IN ('approve','revoke');
CREATE TABLE IF NOT EXISTS devices (
    mac          TEXT PRIMARY KEY,
    ip           TEXT NOT NULL,
    vendor       TEXT,
    hostname     TEXT,
    name         TEXT,
    authorized   INTEGER NOT NULL DEFAULT 0,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    seen_count   INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at     TEXT NOT NULL,
    finished_at    TEXT NOT NULL,
    subnet         TEXT NOT NULL,
    interface      TEXT,
    duration_sec   REAL NOT NULL,
    devices_found  INTEGER NOT NULL,
    unknown_found  INTEGER NOT NULL,
    new_found      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_results (
    scan_id     INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    mac         TEXT NOT NULL,
    ip          TEXT NOT NULL,
    authorized  INTEGER NOT NULL,
    is_new      INTEGER NOT NULL,
    PRIMARY KEY (scan_id, mac, ip)
);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    severity    TEXT NOT NULL,
    type        TEXT NOT NULL,
    src_mac     TEXT,
    src_ip      TEXT,
    details     TEXT,           -- JSON: {"message": ..., <rule-specific fields>}
    dedupe_key  TEXT            -- same type + key within the cooldown = not re-raised
);

CREATE INDEX IF NOT EXISTS devices_first_seen ON devices(first_seen);
CREATE INDEX IF NOT EXISTS idx_devices_authorized ON devices(authorized);
CREATE INDEX IF NOT EXISTS idx_scan_results_mac ON scan_results(mac);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at);
"""

# Runs after SCHEMA. Brings a Week 1 database up to date.
MIGRATIONS = """
CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(type, dedupe_key);
CREATE INDEX IF NOT EXISTS alerts_queue ON alerts((status='resolved'), id DESC);
CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status, id DESC);
CREATE INDEX IF NOT EXISTS events_ip_time ON events(ip,at);
CREATE TABLE IF NOT EXISTS alert_reviews (
    alert_id INTEGER PRIMARY KEY REFERENCES alerts(id),
    outcome TEXT NOT NULL CHECK(outcome IN ('false_positive','confirmed','uncertain')),
    reason TEXT NOT NULL, revision INTEGER NOT NULL
);
"""


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if str(path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")  # lets the Week 3 dashboard read while a scan writes
    init_schema(conn)
    return conn


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
    if "status" not in cols:
        conn.execute("ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'open'")
    if "dedupe_key" not in cols:  # database created by Week 1
        conn.execute("ALTER TABLE alerts ADD COLUMN dedupe_key TEXT")
    conn.executescript(MIGRATIONS + investigation.SCHEMA)
    conn.commit()


def get_device(conn: sqlite3.Connection, mac: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()


def record_scan(
    conn: sqlite3.Connection,
    *,
    started_at: str,
    finished_at: str,
    subnet: str,
    interface: str | None,
    duration_sec: float,
    devices: list[dict],
) -> tuple[int, set[str]]:
    """Save one scan in a single transaction.

    `devices` items need: mac, ip, vendor, hostname, name, authorized.
    Returns (scan_id, set of MACs that were never seen before).
    """
    new_macs: set[str] = set()
    with conn:  # one transaction: commits on success, rolls back on error
        for d in devices:
            if get_device(conn, d["mac"]) is None:
                new_macs.add(d["mac"])

        unknown = sum(1 for d in devices if not d["authorized"])
        cur = conn.execute(
            """INSERT INTO scans (started_at, finished_at, subnet, interface, duration_sec,
                                  devices_found, unknown_found, new_found)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (started_at, finished_at, subnet, interface, duration_sec,
             len(devices), unknown, len(new_macs)),
        )
        scan_id = cur.lastrowid

        for d in devices:
            conn.execute(
                """INSERT INTO devices (mac, ip, vendor, hostname, name, authorized,
                                        first_seen, last_seen, seen_count)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                   ON CONFLICT(mac) DO UPDATE SET
                       ip         = excluded.ip,
                       vendor     = COALESCE(excluded.vendor, devices.vendor),
                       hostname   = COALESCE(excluded.hostname, devices.hostname),
                       name       = excluded.name,
                       authorized = excluded.authorized,
                       last_seen  = excluded.last_seen,
                       seen_count = devices.seen_count + 1""",
                (d["mac"], d["ip"], d.get("vendor"), d.get("hostname"), d.get("name"),
                 int(bool(d["authorized"])), finished_at, finished_at),
            )
            conn.execute(
                "INSERT OR IGNORE INTO scan_results (scan_id, mac, ip, authorized, is_new) VALUES (?, ?, ?, ?, ?)",
                (scan_id, d["mac"], d["ip"], int(bool(d["authorized"])), int(d["mac"] in new_macs)),
            )
    return scan_id, new_macs


def list_devices(conn: sqlite3.Connection, unknown_only: bool = False) -> list[sqlite3.Row]:
    sql = "SELECT * FROM devices"
    if unknown_only:
        sql += " WHERE authorized = 0"
    sql += " ORDER BY authorized ASC, last_seen DESC"
    return conn.execute(sql).fetchall()


def list_scans(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    return conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def upsert_sighting(
    conn: sqlite3.Connection,
    *,
    mac: str,
    ip: str,
    vendor: str | None,
    name: str | None,
    authorized: bool,
    seen_at: str,
) -> bool:
    """Record a passive sighting (from the monitor, not a scan). Returns True if the MAC is new.

    seen_count is not incremented here: it counts scans, and incrementing it
    per packet would make it meaningless.
    """
    with nullcontext() if conn.in_transaction else conn:
        is_new = get_device(conn, mac) is None
        conn.execute(
            """INSERT INTO devices (mac, ip, vendor, name, authorized, first_seen, last_seen, seen_count)
               VALUES (?, ?, ?, ?, ?, ?, ?, 0)
               ON CONFLICT(mac) DO UPDATE SET
                   ip         = excluded.ip,
                   vendor     = COALESCE(excluded.vendor, devices.vendor),
                   name       = COALESCE(excluded.name, devices.name),
                   authorized = excluded.authorized,
                   last_seen  = excluded.last_seen""",
            (mac, ip, vendor, name, int(authorized), seen_at, seen_at),
        )
    return is_new


def insert_alert(
    conn: sqlite3.Connection,
    *,
    created_at: str,
    severity: str,
    type: str,
    src_mac: str | None,
    src_ip: str | None,
    details: str,
    dedupe_key: str = "",
) -> int:
    with nullcontext() if conn.in_transaction else conn:
        cur = conn.execute(
            """INSERT INTO alerts (created_at, severity, type, src_mac, src_ip, details, dedupe_key)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (created_at, severity, type, src_mac, src_ip, details, dedupe_key),
        )
    return cur.lastrowid


SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def list_alerts(
    conn: sqlite3.Connection,
    *,
    limit: int = 50,
    min_severity: str | None = None,
    type: str | None = None,
    since: str | None = None,
) -> list[sqlite3.Row]:
    sql = "SELECT * FROM alerts WHERE 1=1"
    params: list = []
    if min_severity:
        allowed = SEVERITY_ORDER[SEVERITY_ORDER.index(min_severity):]
        sql += f" AND severity IN ({','.join('?' * len(allowed))})"
        params.extend(allowed)
    if type:
        sql += " AND type = ?"
        params.append(type)
    if since:
        sql += " AND created_at >= ?"
        params.append(since)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return conn.execute(sql, params).fetchall()


def alert_counts(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute("SELECT severity, COUNT(*) AS n FROM alerts GROUP BY severity").fetchall()
    return {r["severity"]: r["n"] for r in rows}


def set_authorized(conn: sqlite3.Connection, mac: str, authorized: bool, name: str | None = None) -> bool:
    """Update the inventory after `rdd approve`/`rdd revoke`. Returns False if the MAC isn't in the DB yet."""
    with conn:
        cur = conn.execute(
            "UPDATE devices SET authorized = ?, name = COALESCE(?, name) WHERE mac = ?",
            (int(authorized), name, mac),
        )
    return cur.rowcount > 0
