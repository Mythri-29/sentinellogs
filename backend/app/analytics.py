"""Analytics: statistics computed from the stored events and alerts (nothing hard-coded)."""
from __future__ import annotations

import sqlite3
from typing import Any

import pandas as pd

from . import alerts as alert_store
from . import repository
from .normalisation import SEVERITIES

MAX_BUCKETS = 600


def _load_df(conn: sqlite3.Connection, dataset_id: int) -> pd.DataFrame:
    df = pd.read_sql_query(
        "SELECT id, ts, event_id, username, source_ip, hostname, event_type, process_name, status, severity "
        "FROM events WHERE dataset_id = ?", conn, params=(dataset_id,))
    if not df.empty:
        df["dt"] = pd.to_datetime(df["ts"], utc=True, format="ISO8601")
    return df


def choose_bucket(first: pd.Timestamp, last: pd.Timestamp) -> tuple[str, str]:
    """Pick a chart bucket size from the time span: returns (pandas freq, label)."""
    span = last - first
    if span <= pd.Timedelta(minutes=90):
        return "5min", "5 minutes"
    if span <= pd.Timedelta(hours=12):
        return "15min", "15 minutes"
    if span <= pd.Timedelta(days=3):
        return "60min", "hour"
    return "1D", "day"


def _series(df: pd.DataFrame, mask_map: dict[str, pd.Series]) -> dict[str, Any]:
    first, last = df["dt"].min(), df["dt"].max()
    freq, label = choose_bucket(first, last)
    buckets = df["dt"].dt.floor(freq)
    index = pd.date_range(buckets.min(), buckets.max(), freq=freq)
    if len(index) > MAX_BUCKETS:
        index = index[-MAX_BUCKETS:]
    out = pd.DataFrame(index=index)
    out["total"] = buckets.value_counts().reindex(index, fill_value=0)
    for name, mask in mask_map.items():
        out[name] = buckets[mask].value_counts().reindex(index, fill_value=0)
    rows = []
    for t, r in out.iterrows():
        rows.append({"t": t.strftime("%Y-%m-%dT%H:%M:%SZ"), **{k: int(v) for k, v in r.items()}})
    return {"bucket": label, "points": rows}


def _top(df: pd.DataFrame, col: str, n: int = 8) -> list[dict]:
    s = df[col].dropna().value_counts().head(n)
    return [{"name": str(k), "count": int(v)} for k, v in s.items()]


def overview(conn: sqlite3.Connection, dataset_id: int) -> dict[str, Any]:
    dataset = repository.get_dataset(conn, dataset_id)
    df = _load_df(conn, dataset_id)
    alert_rows = conn.execute("SELECT severity, status FROM alerts WHERE dataset_id = ?", (dataset_id,)).fetchall()
    high = sum(1 for r in alert_rows if r["severity"] == "high")
    triaged = sum(1 for r in alert_rows if r["status"] != "new")
    sev_counts = df["severity"].value_counts().to_dict() if not df.empty else {}
    alert_sev = {s: sum(1 for r in alert_rows if r["severity"] == s) for s in SEVERITIES}
    recent = alert_store.list_alerts(conn, dataset_id, page_size=8)["items"]
    recent.sort(key=lambda a: a["first_ts"], reverse=True)

    return {
        "dataset": {k: dataset[k] for k in ("id", "name", "source", "filename", "created_at", "description")},
        "totals": {
            "events": int(len(df)), "alerts": len(alert_rows), "high_alerts": high, "alerts_triaged": triaged,
            "hosts": int(df["hostname"].nunique()) if not df.empty else 0,
            "users": int(df["username"].nunique()) if not df.empty else 0,
        },
        "severity_distribution": [{"severity": s, "count": int(sev_counts.get(s, 0))} for s in SEVERITIES],
        "alerts_by_severity": [{"severity": s, "count": alert_sev[s]} for s in SEVERITIES if s != "info"],
        "activity": _series(df, {"failures": df["event_id"] == 4625}) if not df.empty else {"bucket": "hour", "points": []},
        "top_event_types": _top(df, "event_type", 8) if not df.empty else [],
        "recent_alerts": recent[:6],
        "rule_stats": alert_store.rule_statistics(conn, dataset_id),
    }


def patterns(conn: sqlite3.Connection, dataset_id: int) -> dict[str, Any]:
    df = _load_df(conn, dataset_id)
    if df.empty:
        return {"logon_activity": {"bucket": "hour", "points": []}, "top_failed_users": [], "top_failed_sources": [],
                "events_by_hour": [], "top_hosts": [], "top_processes": [], "event_id_counts": [],
                "logon_summary": {"success": 0, "failure": 0, "failure_rate": None}}
    fail = df["event_id"] == 4625
    ok = df["event_id"] == 4624
    n_fail, n_ok = int(fail.sum()), int(ok.sum())
    by_hour = df["dt"].dt.hour.value_counts().reindex(range(24), fill_value=0)
    proc_mask = df["event_type"] == "Process Creation"
    return {
        "logon_activity": _series(df, {"failures": fail, "successes": ok}),
        "logon_summary": {"success": n_ok, "failure": n_fail,
                          "failure_rate": round(100 * n_fail / (n_fail + n_ok), 1) if (n_fail + n_ok) else None},
        "top_failed_users": _top(df[fail], "username"),
        "top_failed_sources": _top(df[fail], "source_ip"),
        "events_by_hour": [{"hour": int(h), "count": int(c)} for h, c in by_hour.items()],
        "top_hosts": _top(df, "hostname"),
        "top_processes": _top(df[proc_mask], "process_name"),
        "event_id_counts": [{"name": str(k), "count": int(v)} for k, v in df["event_id"].value_counts().head(12).items()],
    }
