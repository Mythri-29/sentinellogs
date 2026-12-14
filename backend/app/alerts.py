"""Alert management: persistence, de-duplication across re-runs, status/notes, investigation detail."""
from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from typing import Any, Optional

from .describe import describe_event
from .detection.rules import RULES_BY_ID
from .normalisation import SEVERITY_RANK, format_utc, parse_utc
from .repository import LIST_COLUMNS, utcnow

STATUSES = ("new", "investigating", "resolved", "false_positive")
MAX_NOTES = 5000
CONTEXT_MINUTES = 5
MAX_CONTEXT_EVENTS = 150
_SEV_CASE = "CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"

_JSON_FIELDS = ("entities", "event_ids", "evidence", "metrics", "recommendations")


class AlertError(ValueError):
    pass


def _alert_row(row: sqlite3.Row) -> dict[str, Any]:
    d = dict(row)
    for f in _JSON_FIELDS:
        d[f] = json.loads(d[f]) if d.get(f) else ([] if f != "entities" and f != "metrics" else {})
    d["stale"] = bool(d["stale"])
    d["event_count"] = len(d["event_ids"])
    return d


def persist_alerts(conn: sqlite3.Connection, dataset_id: int, drafts: list[dict]) -> dict[str, int]:
    """Insert new alerts, refresh existing ones (keeping status and notes), retire stale ones.

    The ``(dataset_id, fingerprint)`` UNIQUE constraint plus this upsert is what
    guarantees that re-running detection never creates duplicate alerts.
    """
    now = utcnow()
    existing = {r["fingerprint"]: r for r in conn.execute(
        "SELECT id, fingerprint, status, notes FROM alerts WHERE dataset_id = ?", (dataset_id,))}
    created = updated = removed = stale = 0
    seen: set[str] = set()
    for d in drafts:
        fp = d["fingerprint"]
        if fp in seen:
            continue
        seen.add(fp)
        values = (d["title"], d["severity"], d["severity_reason"], d["first_ts"], d["last_ts"], d["username"],
                  d["hostname"], d["source_ip"], json.dumps(d["entities"]), json.dumps(d["event_ids"]),
                  json.dumps(d["evidence"]), json.dumps(d["metrics"]), d["explanation"],
                  json.dumps(d["recommendations"]))
        if fp in existing:
            conn.execute(
                "UPDATE alerts SET title=?, severity=?, severity_reason=?, first_ts=?, last_ts=?, username=?, "
                "hostname=?, source_ip=?, entities=?, event_ids=?, evidence=?, metrics=?, explanation=?, "
                "recommendations=?, stale=0, updated_at=? WHERE id=?", values + (now, existing[fp]["id"]))
            updated += 1
        else:
            conn.execute(
                "INSERT INTO alerts (dataset_id, fingerprint, rule_id, rule_name, title, severity, severity_reason, "
                "first_ts, last_ts, username, hostname, source_ip, entities, event_ids, evidence, metrics, "
                "explanation, recommendations, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (dataset_id, fp, d["rule_id"], d["rule_name"]) + values + (now, now))
            created += 1
    for fp, row in existing.items():
        if fp in seen:
            continue
        if row["status"] == "new" and not row["notes"]:
            conn.execute("DELETE FROM alerts WHERE id = ?", (row["id"],))
            removed += 1
        else:  # analyst already worked on it: keep, but flag as no longer produced
            conn.execute("UPDATE alerts SET stale = 1 WHERE id = ?", (row["id"],))
            stale += 1
    apply_event_severity(conn, dataset_id)
    return {"created": created, "updated": updated, "removed": removed, "stale": stale, "total": len(seen)}


def apply_event_severity(conn: sqlite3.Connection, dataset_id: int) -> None:
    """Event severity = catalogue severity, raised to the highest severity of any alert it triggered."""
    conn.execute("UPDATE events SET severity = base_severity WHERE dataset_id = ?", (dataset_id,))
    best: dict[int, str] = {}
    for r in conn.execute("SELECT severity, event_ids FROM alerts WHERE dataset_id = ? AND stale = 0", (dataset_id,)):
        for eid in json.loads(r["event_ids"]):
            if SEVERITY_RANK[r["severity"]] > SEVERITY_RANK.get(best.get(eid, "info"), 0):
                best[eid] = r["severity"]
    rank_sql = "CASE severity WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
    conn.executemany(
        f"UPDATE events SET severity = ? WHERE id = ? AND {rank_sql} < ?",
        [(sev, eid, SEVERITY_RANK[sev]) for eid, sev in best.items()])


def list_alerts(conn: sqlite3.Connection, dataset_id: int, *, severity: Optional[str] = None,
                status: Optional[str] = None, rule_id: Optional[str] = None, q: Optional[str] = None,
                page: int = 1, page_size: int = 50) -> dict[str, Any]:
    where, params = ["dataset_id = ?"], [dataset_id]
    for col, val in (("severity", severity), ("status", status), ("rule_id", rule_id)):
        if val:
            where.append(f"{col} = ?")
            params.append(val)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        where.append("(title LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR source_ip LIKE ? ESCAPE '\\' "
                     "OR hostname LIKE ? ESCAPE '\\')")
        params += [like] * 4
    w = " AND ".join(where)
    page, page_size = max(1, page), max(1, min(200, page_size))
    total = conn.execute(f"SELECT COUNT(*) FROM alerts WHERE {w}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM alerts WHERE {w} ORDER BY {_SEV_CASE} DESC, first_ts DESC, id DESC LIMIT ? OFFSET ?",
        params + [page_size, (page - 1) * page_size]).fetchall()
    items = []
    for r in rows:
        a = _alert_row(r)
        for heavy in ("event_ids", "evidence", "recommendations", "explanation"):
            a.pop(heavy, None)
        a["event_count"] = len(json.loads(r["event_ids"]))
        items.append(a)
    return {"items": items, "total": total, "page": page, "page_size": page_size,
            "pages": max(1, -(-total // page_size))}


def _context_filter(alert: dict) -> tuple[str, list[Any]]:
    ents = alert["entities"]
    keys = ents.get("context_keys", ["usernames", "source_ips"])
    clauses: list[str] = []
    params: list[Any] = []
    for key, cols in (("usernames", ("username", "target_user")), ("source_ips", ("source_ip",)),
                      ("hostnames", ("hostname",))):
        vals = ents.get(key) or []
        if key in keys and vals:
            ph = ",".join("?" * len(vals))
            for c in cols:
                clauses.append(f"{c} IN ({ph})")
                params += vals
    return (" OR ".join(clauses), params) if clauses else ("0", [])


def get_alert_detail(conn: sqlite3.Connection, alert_id: int) -> Optional[dict[str, Any]]:
    row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        return None
    alert = _alert_row(row)
    ids = alert["event_ids"]
    trigger_rows: list[dict] = []
    for i in range(0, len(ids), 500):  # stay below SQLite's variable limit
        chunk = ids[i:i + 500]
        trigger_rows += [dict(r) for r in conn.execute(
            f"SELECT * FROM events WHERE id IN ({','.join('?' * len(chunk))})", chunk)]
    trigger_rows.sort(key=lambda e: (e["ts"], e["id"]))
    trigger_ids = {e["id"] for e in trigger_rows}

    # Context: other events for the same entities shortly before/after the alert.
    t0 = format_utc(parse_utc(alert["first_ts"]) - timedelta(minutes=CONTEXT_MINUTES))
    t1 = format_utc(parse_utc(alert["last_ts"]) + timedelta(minutes=CONTEXT_MINUTES))
    cond, cparams = _context_filter(alert)
    context_rows = [dict(r) for r in conn.execute(
        f"SELECT {LIST_COLUMNS} FROM events WHERE dataset_id = ? AND ts BETWEEN ? AND ? AND ({cond}) "
        "ORDER BY ts, id LIMIT ?", [alert["dataset_id"], t0, t1] + cparams + [MAX_CONTEXT_EVENTS + len(ids)])]
    timeline_rows = {e["id"]: {**e, "is_trigger": True} for e in trigger_rows}
    extra = 0
    for e in context_rows:
        if e["id"] not in trigger_ids and extra < MAX_CONTEXT_EVENTS:
            timeline_rows[e["id"]] = {**e, "is_trigger": False}
            extra += 1
    timeline = []
    for e in sorted(timeline_rows.values(), key=lambda x: (x["ts"], x["id"])):
        timeline.append({"id": e["id"], "ts": e["ts"], "event_id": e["event_id"], "event_type": e["event_type"],
                         "username": e["username"], "source_ip": e["source_ip"], "hostname": e["hostname"],
                         "severity": e["severity"], "is_trigger": e["is_trigger"], "summary": describe_event(e)})
    return {"alert": alert, "rule": RULES_BY_ID.get(alert["rule_id"]), "events": trigger_rows, "timeline": timeline,
            "context_minutes": CONTEXT_MINUTES}


def update_alert(conn: sqlite3.Connection, alert_id: int, status: Optional[str] = None,
                 notes: Optional[str] = None) -> Optional[dict]:
    row = conn.execute("SELECT id FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if not row:
        return None
    if status is not None and status not in STATUSES:
        raise AlertError(f"Invalid status '{status}'. Use one of: {', '.join(STATUSES)}.")
    if notes is not None and len(notes) > MAX_NOTES:
        raise AlertError(f"Notes are limited to {MAX_NOTES} characters.")
    sets, params = [], []
    if status is not None:
        sets.append("status = ?")
        params.append(status)
    if notes is not None:
        sets.append("notes = ?")
        params.append(notes)
    if sets:
        sets.append("updated_at = ?")
        params += [utcnow(), alert_id]
        conn.execute(f"UPDATE alerts SET {', '.join(sets)} WHERE id = ?", params)
    return _alert_row(conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())


def rule_statistics(conn: sqlite3.Connection, dataset_id: int) -> list[dict]:
    stats = {r["id"]: {"rule_id": r["id"], "name": r["name"], "alerts": 0, "high": 0, "medium": 0, "low": 0, "open": 0}
             for r in RULES_BY_ID.values()}
    for r in conn.execute("SELECT rule_id, severity, status FROM alerts WHERE dataset_id = ?", (dataset_id,)):
        s = stats.get(r["rule_id"])
        if s is None:
            continue
        s["alerts"] += 1
        s[r["severity"]] = s.get(r["severity"], 0) + 1
        if r["status"] in ("new", "investigating"):
            s["open"] += 1
    return list(stats.values())
