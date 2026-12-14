"""SQLite connection handling and schema.

All SQL elsewhere in the project uses bound parameters (never string
formatting of user input), so uploaded log content cannot alter queries.
"""
from __future__ import annotations

import contextlib
import sqlite3
from pathlib import Path
from typing import Iterator, Optional

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS datasets (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    source           TEXT NOT NULL CHECK (source IN ('sample', 'upload')),
    filename         TEXT,
    fmt              TEXT,
    description      TEXT,
    created_at       TEXT NOT NULL,
    total_records    INTEGER NOT NULL DEFAULT 0,
    valid_records    INTEGER NOT NULL DEFAULT 0,
    rejected_records INTEGER NOT NULL DEFAULT 0,
    report           TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset_id    INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    ts            TEXT NOT NULL,
    event_id      INTEGER NOT NULL,
    username      TEXT,
    target_user   TEXT,
    source_ip     TEXT,
    hostname      TEXT,
    event_type    TEXT,
    process_name  TEXT,
    parent_process TEXT,
    command_line  TEXT,
    status        TEXT,
    group_name    TEXT,
    base_severity TEXT NOT NULL DEFAULT 'info',
    severity      TEXT NOT NULL DEFAULT 'info',
    raw           TEXT NOT NULL,
    source_row    INTEGER
);
CREATE INDEX IF NOT EXISTS idx_events_ds_ts   ON events(dataset_id, ts);
CREATE INDEX IF NOT EXISTS idx_events_ds_eid  ON events(dataset_id, event_id);
CREATE INDEX IF NOT EXISTS idx_events_ds_user ON events(dataset_id, username);
CREATE INDEX IF NOT EXISTS idx_events_ds_ip   ON events(dataset_id, source_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset_id       INTEGER NOT NULL REFERENCES datasets(id) ON DELETE CASCADE,
    fingerprint      TEXT NOT NULL,
    rule_id          TEXT NOT NULL,
    rule_name        TEXT NOT NULL,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL,
    severity_reason  TEXT NOT NULL,
    first_ts         TEXT NOT NULL,
    last_ts          TEXT NOT NULL,
    username         TEXT,
    hostname         TEXT,
    source_ip        TEXT,
    entities         TEXT NOT NULL DEFAULT '{}',
    event_ids        TEXT NOT NULL DEFAULT '[]',
    evidence         TEXT NOT NULL DEFAULT '[]',
    metrics          TEXT NOT NULL DEFAULT '{}',
    explanation      TEXT NOT NULL DEFAULT '',
    recommendations  TEXT NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL DEFAULT 'new'
                     CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive')),
    notes            TEXT NOT NULL DEFAULT '',
    stale            INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (dataset_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_alerts_ds ON alerts(dataset_id, first_ts);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_initialised: set[str] = set()


def connect(path: Optional[Path | str] = None) -> sqlite3.Connection:
    """Open a connection (creating the file/schema on first use)."""
    target = str(path) if path is not None else str(config.db_path())
    if target != ":memory:":
        Path(target).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(target, check_same_thread=False, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if target == ":memory:" or target not in _initialised:
        conn.executescript(SCHEMA)
        if target != ":memory:":
            try:
                conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.DatabaseError:
                pass
            _initialised.add(target)
    return conn


@contextlib.contextmanager
def session(path: Optional[Path | str] = None) -> Iterator[sqlite3.Connection]:
    """Connection that commits on success, rolls back on error, always closes."""
    conn = connect(path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
