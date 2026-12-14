import io

from app import alerts as alert_store
from app import analytics, pipeline, repository, reporting


def _setup(conn):
    res = pipeline.load_sample(conn, "full_demo")
    ds = res["dataset"]["id"]
    return ds, repository.get_dataset(conn, ds)


def _pdf_text(data: bytes) -> str:
    """Rough text extraction: ReportLab compresses streams, so decompress them."""
    import re
    import zlib
    out = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        raw = m.group(1)
        for decode in (lambda b: zlib.decompress(b), lambda b: __import__("base64").a85decode(b.strip(), adobe=True)):
            try:
                raw = decode(raw)
                break
            except Exception:  # noqa: BLE001
                continue
        try:
            out.append(zlib.decompress(raw).decode("latin-1"))
        except Exception:  # noqa: BLE001
            out.append(raw.decode("latin-1", "ignore") if isinstance(raw, bytes) else "")
    return "\n".join(out)


def test_alert_report_is_a_valid_multipage_capable_pdf(conn):
    ds, dataset = _setup(conn)
    aid = alert_store.list_alerts(conn, ds, rule_id="R002")["items"][0]["id"]
    alert_store.update_alert(conn, aid, "investigating", "Analyst note: contacted the user.")
    detail = alert_store.get_alert_detail(conn, aid)
    pdf = reporting.build_alert_report(detail, dataset)
    assert pdf.startswith(b"%PDF") and pdf.rstrip().endswith(b"%%EOF") and len(pdf) > 3000


def test_every_alert_in_sample_data_produces_a_report(conn):
    ds, dataset = _setup(conn)
    for a in alert_store.list_alerts(conn, ds, page_size=200)["items"]:
        pdf = reporting.build_alert_report(alert_store.get_alert_detail(conn, a["id"]), dataset)
        assert pdf.startswith(b"%PDF")


def test_report_contains_required_sections(conn, monkeypatch):
    """Capture the text handed to ReportLab, so we don't depend on PDF stream encoding."""
    seen: list[str] = []
    real = reporting.Paragraph

    def spy(text, *a, **k):
        seen.append(text)
        return real(text, *a, **k)

    monkeypatch.setattr(reporting, "Paragraph", spy)
    ds, dataset = _setup(conn)
    aid = alert_store.list_alerts(conn, ds, rule_id="R001")["items"][0]["id"]
    alert_store.update_alert(conn, aid, "resolved", "Verified with account owner.")
    reporting.build_alert_report(alert_store.get_alert_detail(conn, aid), dataset)
    blob = "\n".join(seen)
    for section in ("1. Incident summary", "2. Detection rule", "3. Severity and justification",
                    "4. Relevant timestamps", "5. Associated entities", "6. Triggering log evidence",
                    "7. Investigation timeline", "8. Analyst observations", "9. Recommended remediation",
                    "10. Investigation status", "11. Dataset and analysis limitations"):
        assert section in blob, section
    assert "SYNTHETIC DATA" in blob and "Verified with account owner." in blob and "Resolved" in blob


def test_malicious_markup_in_logs_cannot_break_or_inject_into_report(conn):
    evil = ('{"TimeCreated":"2026-03-14T10:00:0%dZ","EventID":4625,"TargetUserName":"<b>x</b><font size=999>",'
            '"IpAddress":"10.0.0.1","Computer":"<para>HOST</para>"}')
    data = ("[" + ",".join(evil % i for i in range(6)) + "]").encode()
    res = pipeline.ingest_bytes(conn, filename="evil.json", data=data, name=None)
    ds = res["dataset"]["id"]
    a = alert_store.list_alerts(conn, ds)["items"][0]
    seen: list[str] = []
    real = reporting.Paragraph
    import pytest
    mp = pytest.MonkeyPatch()
    mp.setattr(reporting, "Paragraph", lambda t, *x, **k: (seen.append(t), real(t, *x, **k))[1])
    try:
        pdf = reporting.build_alert_report(alert_store.get_alert_detail(conn, a["id"]), repository.get_dataset(conn, ds))
    finally:
        mp.undo()
    assert pdf.startswith(b"%PDF")
    blob = "\n".join(seen)
    assert "<font size=999>" not in blob and "&lt;font size=999&gt;" in blob


def test_non_latin_text_does_not_crash_pdf(conn):
    csv = ("Timestamp,EventID,Username\n" + "\n".join(f"2026-03-14T10:00:0{i}Z,4625,ユーザー" for i in range(6))).encode()
    res = pipeline.ingest_bytes(conn, filename="u.csv", data=csv, name=None)
    ds = res["dataset"]["id"]
    a = alert_store.list_alerts(conn, ds)["items"][0]
    assert reporting.build_alert_report(alert_store.get_alert_detail(conn, a["id"]), repository.get_dataset(conn, ds)).startswith(b"%PDF")


def test_summary_report(conn):
    ds, dataset = _setup(conn)
    pdf = reporting.build_summary_report(
        dataset, analytics.overview(conn, ds), alert_store.list_alerts(conn, ds, page_size=200)["items"],
        analytics.patterns(conn, ds))
    assert pdf.startswith(b"%PDF") and len(pdf) > 3000


def test_summary_report_for_dataset_without_alerts(conn):
    csv = b"Timestamp,EventID,Username\n2026-03-14T10:00:00Z,4624,ok\n"
    res = pipeline.ingest_bytes(conn, filename="q.csv", data=csv, name=None)
    ds = res["dataset"]["id"]
    pdf = reporting.build_summary_report(repository.get_dataset(conn, ds), analytics.overview(conn, ds), [],
                                         analytics.patterns(conn, ds))
    assert pdf.startswith(b"%PDF")
    assert io.BytesIO(pdf).read(4) == b"%PDF"
