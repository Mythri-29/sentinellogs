"""Persistence, status tracking, duplicate handling across runs, and the sample datasets."""
import json

import pytest

from app import alerts as alert_store
from app import analytics, pipeline, repository
from app.detection import config_from_dict
from app.ingestion import IngestError


def load(conn, key="full_demo"):
    res = pipeline.load_sample(conn, key)
    return res["dataset"]["id"], res


def alert_by(conn, ds, rule=None, title_part=None, user=None, sev=None):
    items = alert_store.list_alerts(conn, ds, rule_id=rule, severity=sev, page_size=200)["items"]
    if title_part:
        items = [a for a in items if title_part in a["title"]]
    if user:
        items = [a for a in items if a["username"] and user in a["username"]]
    return items


# ---- detection rules work against the sample datasets -------------------- #
def test_full_demo_detects_every_scenario(conn):
    ds, res = load(conn)
    assert res["dataset"]["rejected_records"] == 0
    stats = res["detection"]
    assert stats["by_rule"] == {"R001": 4, "R002": 3, "R003": 7, "R004": 3}
    assert stats["by_severity"] == {"high": 8, "medium": 7, "low": 2}

    (brute,) = alert_by(conn, ds, "R001", user="jsmith")
    assert brute["severity"] == "high" and brute["source_ip"] == "203.0.113.45" and brute["event_count"] == 9
    (mp,) = alert_by(conn, ds, "R001", user="mpatel")
    assert mp["severity"] == "medium" and mp["event_count"] == 6
    spray = [a for a in alert_by(conn, ds, "R001") if "Multiple Accounts" in a["title"]]
    assert len(spray) == 1 and spray[0]["source_ip"] == "203.0.113.99" and spray[0]["severity"] == "high"

    r2 = {a["username"]: a["severity"] for a in alert_by(conn, ds, "R002")}
    assert sorted(r2.values()) == ["high", "high", "medium"]  # jsmith (same IP), spray success, bwong (other IP)

    r3 = {a["title"].split(": ")[1]: a["severity"] for a in alert_by(conn, ds, "R003")}
    assert r3 == {"powershell.exe": "high", "vssadmin.exe": "high", "certutil.exe": "medium", "mimikatz.exe": "medium",
                  "net.exe": "medium", "PsExec.exe": "low", "schtasks.exe": "low"}

    r4 = {a["title"]: a["severity"] for a in alert_by(conn, ds, "R004")}
    assert r4 == {"New User Account Created": "medium", "Member Added to Privileged Group": "high",
                  "New Account Added to Privileged Group": "high"}


def test_no_false_positives_on_normal_background(conn):
    ds, _ = load(conn)
    users = {u for a in alert_store.list_alerts(conn, ds, page_size=200)["items"] for u in (a["username"] or "").split(", ")}
    assert "adoe" in users  # only via the spray, never via its own typos
    typo_alerts = [a for a in alert_by(conn, ds, "R001") if a["username"] == "adoe"]
    assert typo_alerts == []
    assert not [a for a in alert_by(conn, ds, "R003") if "chrome" in a["title"].lower()]


@pytest.mark.parametrize("key,expected", [
    ("windows_security", {"R001": 4, "R002": 3, "R003": 1, "R004": 3}),
    ("sysmon", {"R003": 7}),
])
def test_individual_sample_files(conn, key, expected):
    _, res = load(conn, key)
    assert res["detection"]["by_rule"] == expected


def test_sample_data_is_labelled_synthetic(conn):
    ds, res = load(conn)
    assert res["dataset"]["source"] == "sample" and res["dataset"]["name"].startswith("[SAMPLE]")
    raw = json.loads(repository.query_events(conn, ds, {})["items"][0].get("raw", "{}")) if False else None
    ev = repository.get_event(conn, 1)
    assert ev["raw_parsed"]["DataOrigin"] == "SYNTHETIC"


def test_loading_same_sample_twice_does_not_duplicate(conn):
    a, _ = load(conn)
    res = pipeline.load_sample(conn, "full_demo")
    assert res["already_loaded"] and res["dataset"]["id"] == a
    assert len(repository.list_datasets(conn)) == 1


def test_unknown_sample_key_rejected(conn):
    with pytest.raises(IngestError):
        pipeline.load_sample(conn, "../../etc/passwd")


# ---- duplicate alert handling -------------------------------------------- #
def test_rerunning_detection_does_not_duplicate_alerts(conn):
    ds, res = load(conn)
    before = alert_store.list_alerts(conn, ds, page_size=200)["total"]
    again = pipeline.run_detection_for_dataset(conn, ds)
    assert again["persisted"]["created"] == 0 and again["persisted"]["updated"] == before
    assert alert_store.list_alerts(conn, ds, page_size=200)["total"] == before


def test_unique_constraint_blocks_duplicate_fingerprints(conn):
    import sqlite3
    ds, _ = load(conn)
    row = conn.execute("SELECT * FROM alerts LIMIT 1").fetchone()
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO alerts (dataset_id, fingerprint, rule_id, rule_name, title, severity, severity_reason, first_ts, "
            "last_ts, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (ds, row["fingerprint"], "R001", "x", "x", "low", "x", "t", "t", "t", "t"))


# ---- status + notes persistence ------------------------------------------ #
def test_status_and_notes_persist_across_connections_and_reruns(conn, tmp_path):
    ds, _ = load(conn)
    a = alert_by(conn, ds, "R001", user="jsmith")[0]
    updated = alert_store.update_alert(conn, a["id"], "investigating", "Checked with the user; looks hostile.")
    conn.commit()
    assert updated["status"] == "investigating"
    pipeline.run_detection_for_dataset(conn, ds)
    conn.commit()
    from app import db
    c2 = db.connect(tmp_path / "test.db")
    row = c2.execute("SELECT status, notes FROM alerts WHERE id = ?", (a["id"],)).fetchone()
    assert (row["status"], row["notes"]) == ("investigating", "Checked with the user; looks hostile.")
    c2.close()


def test_all_four_statuses_accepted_and_invalid_rejected(conn):
    ds, _ = load(conn)
    aid = alert_store.list_alerts(conn, ds)["items"][0]["id"]
    for s in ("new", "investigating", "resolved", "false_positive"):
        assert alert_store.update_alert(conn, aid, s)["status"] == s
    with pytest.raises(alert_store.AlertError):
        alert_store.update_alert(conn, aid, "closed")
    with pytest.raises(alert_store.AlertError):
        alert_store.update_alert(conn, aid, notes="x" * 6000)
    assert alert_store.update_alert(conn, 99999, "new") is None


def test_changed_settings_retire_untouched_alerts_but_keep_worked_ones(conn):
    ds, _ = load(conn)
    worked = alert_by(conn, ds, "R001", user="mpatel")[0]
    alert_store.update_alert(conn, worked["id"], "resolved", "benign lockout")
    repository.save_detection_config(conn, config_from_dict({"failed_login_threshold": 7, "failed_login_high_count": 9}))
    res = pipeline.run_detection_for_dataset(conn, ds)
    assert res["persisted"]["removed"] >= 1 and res["persisted"]["stale"] == 1
    kept = alert_store.get_alert_detail(conn, worked["id"])["alert"]
    assert kept["stale"] is True and kept["status"] == "resolved"


# ---- investigation detail ------------------------------------------------ #
def test_alert_detail_has_everything_needed_for_investigation(conn):
    ds, _ = load(conn)
    a = alert_by(conn, ds, "R002", user="jsmith")[0]
    d = alert_store.get_alert_detail(conn, a["id"])
    assert d["rule"]["id"] == "R002" and len(d["events"]) == 10
    assert all(e["raw"] for e in d["events"])
    trig = [t for t in d["timeline"] if t["is_trigger"]]
    assert len(trig) == 10 and [t["ts"] for t in d["timeline"]] == sorted(t["ts"] for t in d["timeline"])
    assert d["alert"]["recommendations"] and d["alert"]["evidence"] and d["alert"]["explanation"]
    assert any(not t["is_trigger"] for t in d["timeline"])  # context from the same user/IP


def test_event_severity_is_raised_by_alerts(conn):
    ds, _ = load(conn)
    brute = alert_by(conn, ds, "R001", user="jsmith")[0]
    ids = alert_store.get_alert_detail(conn, brute["id"])["alert"]["event_ids"]
    sevs = {conn.execute("SELECT severity FROM events WHERE id=?", (i,)).fetchone()[0] for i in ids}
    assert sevs == {"high"}
    dist = {r["severity"]: r["count"] for r in analytics.overview(conn, ds)["severity_distribution"]}
    assert dist["high"] > 0 and dist["info"] > 0


# ---- event explorer queries ---------------------------------------------- #
def test_event_filters_and_pagination(conn):
    ds, _ = load(conn)
    q = lambda **f: repository.query_events(conn, ds, f, page_size=25)  # noqa: E731
    total = q()["total"]
    assert total == 590 and q()["pages"] == 24 and len(q()["items"]) == 25
    assert q(event_id=4625)["total"] == 7 + 9 + 6 + 6 + 12
    assert q(username="jsmith", event_id=4625)["total"] == 9 + 1 + 2
    assert q(source_ip="203.0.113.45")["total"] == 10
    assert q(event_type="Account Created")["total"] == 2
    assert q(q="mimikatz")["total"] >= 1
    assert q(date_from="2026-03-14", date_to="2026-03-14")["total"] == total
    assert q(date_from="2026-03-15")["total"] == 0
    assert q(date_from="2026-03-14T10:42:00", date_to="2026-03-14T10:46:00", event_id=4625)["total"] == 9
    assert q(severity="high")["total"] > 0
    # LIKE wildcards in user input are escaped, not interpreted
    assert q(q="%")["total"] == 0 and q(username="%")["total"] == 0
    # bad sort column falls back safely instead of reaching SQL
    assert len(repository.query_events(conn, ds, {}, sort="id; DROP TABLE events")["items"]) == 50
    asc = repository.query_events(conn, ds, {}, sort="ts", order="asc")["items"]
    assert asc[0]["ts"] <= asc[-1]["ts"]
    assert repository.query_events(conn, ds, {}, page=3, page_size=25)["page"] == 3


def test_sql_injection_attempt_is_treated_as_text(conn):
    ds, _ = load(conn)
    assert repository.query_events(conn, ds, {"q": "'; DROP TABLE events;--"})["total"] == 0
    assert repository.query_events(conn, ds, {})["total"] == 590


def test_facets(conn):
    ds, _ = load(conn)
    f = repository.event_facets(conn, ds)
    assert {x["event_id"] for x in f["event_ids"]} >= {4624, 4625, 4720, 4732, 1}
    assert f["time_range"]["first"] < f["time_range"]["last"]


# ---- analytics ------------------------------------------------------------ #
def test_overview_numbers_come_from_data(conn):
    ds, _ = load(conn)
    o = analytics.overview(conn, ds)
    assert o["totals"]["events"] == 590 and o["totals"]["alerts"] == 17 and o["totals"]["high_alerts"] == 8
    assert o["dataset"]["source"] == "sample"
    assert sum(p["total"] for p in o["activity"]["points"]) == 590
    assert o["top_event_types"][0]["count"] >= o["top_event_types"][-1]["count"]
    assert {r["rule_id"] for r in o["rule_stats"]} == {"R001", "R002", "R003", "R004"}
    assert sum(r["alerts"] for r in o["rule_stats"]) == 17
    alert_store.update_alert(conn, o["recent_alerts"][0]["id"], "resolved")
    assert analytics.overview(conn, ds)["totals"]["alerts_triaged"] == 1


def test_patterns(conn):
    ds, _ = load(conn)
    p = analytics.patterns(conn, ds)
    assert p["logon_summary"]["failure"] == 40 and len(p["events_by_hour"]) == 24
    assert p["top_failed_sources"][0]["name"] == "203.0.113.99" or p["top_failed_sources"][0]["count"] >= 12
    assert sum(h["count"] for h in p["events_by_hour"]) == 590


def test_uploaded_data_is_distinguished_from_sample(conn):
    csv = b"Timestamp,EventID,Username,SourceIp\n2026-03-14T10:00:00Z,4625,zed,10.0.0.9\n"
    res = pipeline.ingest_bytes(conn, filename="mine.csv", data=csv, name=None)
    assert res["dataset"]["source"] == "upload" and res["dataset"]["name"] == "mine.csv"
    assert analytics.overview(conn, res["dataset"]["id"])["dataset"]["source"] == "upload"


def test_upload_with_no_valid_records_is_rejected_gracefully(conn):
    with pytest.raises(IngestError, match="No valid events"):
        pipeline.ingest_bytes(conn, filename="bad.csv", data=b"foo,bar\n1,2\n", name=None)
    assert repository.list_datasets(conn) == []


def test_delete_dataset_cascades(conn):
    ds, _ = load(conn)
    assert repository.delete_dataset(conn, ds)
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
