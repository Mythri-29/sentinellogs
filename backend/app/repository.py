"""Database operations for datasets, events and settings (all SQL is parameterised)."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Optional

from .detection.config import DetectionConfig, config_from_dict

EVENT_COLUMNS = ("ts", "event_id", "username", "target_user", "source_ip", "hostname", "event_type", "process_name",
                 "parent_process", "command_line", "status", "group_name", "base_severity", "severity", "raw",
                 "source_row")
LIST_COLUMNS = ", ".join(c for c in ("id", "dataset_id") + EVENT_COLUMNS if c != "raw")
_SEV_CASE = "CASE severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
SORT_COLUMNS = {
    "ts": "ts", "event_id": "event_id", "username": "username", "source_ip": "source_ip",
    "hostname": "hostname", "event_type": "event_type", "severity": _SEV_CASE, "status": "status",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----------------------------------------------------------------- datasets --
def create_dataset(conn: sqlite3.Connection, *, name: str, source: str, filename: Optional[str], fmt: str,
                   description: str, report: dict, events: list[dict]) -> int:
    cur = conn.execute(
        "INSERT INTO datasets (name, source, filename, fmt, description, created_at, total_records, valid_records, "
        "rejected_records, report) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (name, source, filename, fmt, description, utcnow(), report["total_records"], report["valid_records"],
         report["rejected_records"], json.dumps(report)))
    dataset_id = int(cur.lastrowid)
    placeholders = ",".join("?" * (len(EVENT_COLUMNS) + 1))
    conn.executemany(
        f"INSERT INTO events (dataset_id, {', '.join(EVENT_COLUMNS)}) VALUES ({placeholders})",
        [(dataset_id, *(e[c] for c in EVENT_COLUMNS)) for e in events])
    return dataset_id


def _dataset_row(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    d["report"] = json.loads(d.get("report") or "{}")
    return d


def list_datasets(conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT d.*, (SELECT COUNT(*) FROM events e WHERE e.dataset_id = d.id) AS event_count, "
        "(SELECT COUNT(*) FROM alerts a WHERE a.dataset_id = d.id) AS alert_count "
        "FROM datasets d ORDER BY d.id DESC").fetchall()
    return [_dataset_row(r) for r in rows]


def get_dataset(conn: sqlite3.Connection, dataset_id: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM datasets WHERE id = ?", (dataset_id,)).fetchone()
    return _dataset_row(row) if row else None


def resolve_dataset_id(conn: sqlite3.Connection, dataset_id: Optional[int]) -> Optional[int]:
    """Use the given dataset, or the most recent one when none is specified."""
    if dataset_id is not None:
        return dataset_id if get_dataset(conn, dataset_id) else None
    row = conn.execute("SELECT id FROM datasets ORDER BY id DESC LIMIT 1").fetchone()
    return int(row["id"]) if row else None


def find_sample_dataset(conn: sqlite3.Connection, filename: str) -> Optional[int]:
    row = conn.execute("SELECT id FROM datasets WHERE source = 'sample' AND filename = ?", (filename,)).fetchone()
    return int(row["id"]) if row else None


def delete_dataset(conn: sqlite3.Connection, dataset_id: int) -> bool:
    cur = conn.execute("DELETE FROM datasets WHERE id = ?", (dataset_id,))
    return cur.rowcount > 0


# ------------------------------------------------------------------- events --
def load_events_for_detection(conn: sqlite3.Connection, dataset_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT id, ts, event_id, username, target_user, source_ip, hostname, event_type, process_name, "
        "parent_process, command_line, status, group_name, base_severity, severity "
        "FROM events WHERE dataset_id = ? ORDER BY ts, id", (dataset_id,)).fetchall()
    return [dict(r) for r in rows]


def _like(value: str) -> str:
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _date_bound(value: str, end: bool) -> str:
    v = value.strip()
    if len(v) == 10:  # YYYY-MM-DD
        return v + ("T23:59:59.999Z" if end else "T00:00:00.000Z")
    return v if v.endswith("Z") else v + "Z"


def _event_where(dataset_id: int, f: dict[str, Any]) -> tuple[str, list[Any]]:
    where = ["dataset_id = ?"]
    params: list[Any] = [dataset_id]
    if f.get("q"):
        like = _like(f["q"])
        cols = ("username", "target_user", "source_ip", "hostname", "event_type", "process_name",
                "command_line", "group_name", "raw")
        where.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols) + ")")
        params += [like] * len(cols)
    if f.get("event_id") is not None:
        where.append("event_id = ?")
        params.append(f["event_id"])
    for col in ("username", "source_ip", "hostname", "event_type", "severity", "status"):
        if f.get(col):
            if col in ("username", "source_ip", "hostname"):
                where.append(f"{col} LIKE ? ESCAPE '\\'")
                params.append(_like(f[col]))
            else:
                where.append(f"{col} = ?")
                params.append(f[col])
    if f.get("date_from"):
        where.append("ts >= ?")
        params.append(_date_bound(f["date_from"], False))
    if f.get("date_to"):
        where.append("ts <= ?")
        params.append(_date_bound(f["date_to"], True))
    return " AND ".join(where), params


def query_events(conn: sqlite3.Connection, dataset_id: int, filters: dict[str, Any], page: int = 1,
                 page_size: int = 50, sort: str = "ts", order: str = "desc") -> dict[str, Any]:
    page = max(1, page)
    page_size = max(1, min(200, page_size))
    where, params = _event_where(dataset_id, filters)
    total = conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]
    sort_expr = SORT_COLUMNS.get(sort, "ts")
    direction = "ASC" if order.lower() == "asc" else "DESC"
    rows = conn.execute(
        f"SELECT {LIST_COLUMNS} FROM events WHERE {where} ORDER BY {sort_expr} {direction}, id {direction} "
        "LIMIT ? OFFSET ?", params + [page_size, (page - 1) * page_size]).fetchall()
    return {"items": [dict(r) for r in rows], "total": total, "page": page, "page_size": page_size,
            "pages": max(1, -(-total // page_size))}


def get_event(conn: sqlite3.Connection, event_pk: int) -> Optional[dict]:
    row = conn.execute("SELECT * FROM events WHERE id = ?", (event_pk,)).fetchone()
    if not row:
        return None
    d = dict(row)
    try:
        d["raw_parsed"] = json.loads(d["raw"])
    except (json.JSONDecodeError, TypeError):
        d["raw_parsed"] = None
    return d


def event_facets(conn: sqlite3.Connection, dataset_id: int) -> dict[str, Any]:
    def col(sql: str) -> list:
        return [r[0] for r in conn.execute(sql, (dataset_id,)).fetchall()]

    return {
        "event_ids": [{"event_id": r["event_id"], "event_type": r["event_type"], "count": r["c"]} for r in conn.execute(
            "SELECT event_id, MIN(event_type) AS event_type, COUNT(*) AS c FROM events WHERE dataset_id = ? "
            "GROUP BY event_id ORDER BY event_id", (dataset_id,)).fetchall()],
        "event_types": col("SELECT DISTINCT event_type FROM events WHERE dataset_id = ? AND event_type IS NOT NULL ORDER BY 1"),
        "hostnames": col("SELECT DISTINCT hostname FROM events WHERE dataset_id = ? AND hostname IS NOT NULL ORDER BY 1"),
        "time_range": dict(zip(("first", "last"), conn.execute(
            "SELECT MIN(ts), MAX(ts) FROM events WHERE dataset_id = ?", (dataset_id,)).fetchone())),
    }


# ----------------------------------------------------------------- settings --
def get_detection_config(conn: sqlite3.Connection) -> DetectionConfig:
    row = conn.execute("SELECT value FROM settings WHERE key = 'detection_config'").fetchone()
    if not row:
        return DetectionConfig()
    try:
        return config_from_dict(json.loads(row["value"]))
    except (ValueError, json.JSONDecodeError):
        return DetectionConfig()


def save_detection_config(conn: sqlite3.Connection, cfg: DetectionConfig) -> None:
    conn.execute("INSERT INTO settings (key, value) VALUES ('detection_config', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (json.dumps(cfg.to_dict()),))


def reset_detection_config(conn: sqlite3.Connection) -> None:
    conn.execute("DELETE FROM settings WHERE key = 'detection_config'")
