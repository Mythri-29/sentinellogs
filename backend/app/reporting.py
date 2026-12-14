"""PDF incident reports (ReportLab).

All text that originates from uploaded logs is escaped before it is handed to
ReportLab's mini-HTML ``Paragraph`` parser, so crafted log content cannot inject
markup into reports.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from .describe import describe_event

STATUS_LABELS = {"new": "New", "investigating": "Investigating", "resolved": "Resolved", "false_positive": "False positive"}
SEV_COLORS = {"high": colors.HexColor("#b91c1c"), "medium": colors.HexColor("#b45309"),
              "low": colors.HexColor("#15803d"), "info": colors.HexColor("#475569")}
NAVY = colors.HexColor("#0f1b33")
MAX_EVIDENCE_ROWS = 40
MAX_TIMELINE_ROWS = 80

_base = getSampleStyleSheet()
BODY = ParagraphStyle("body", parent=_base["BodyText"], fontName="Helvetica", fontSize=9.5, leading=13.5, alignment=TA_LEFT)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=7.8, leading=10)
H1 = ParagraphStyle("h1", parent=_base["Title"], fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=NAVY, alignment=TA_LEFT)
H2 = ParagraphStyle("h2", parent=_base["Heading2"], fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=NAVY,
                    spaceBefore=12, spaceAfter=4)
BANNER = ParagraphStyle("banner", parent=BODY, textColor=colors.HexColor("#92400e"), backColor=colors.HexColor("#fef3c7"),
                        borderPadding=6, spaceAfter=8)


_GLYPHS = {"→": "->", "≥": ">=", "≤": "<=", "≠": "!=", "▶": ">>", "✓": "ok"}


def _pdf_safe(s: str) -> str:
    """Helvetica only has Latin-1/WinAnsi glyphs; map common symbols, replace the rest with '?'."""
    for k, v in _GLYPHS.items():
        s = s.replace(k, v)
    return s.encode("cp1252", "replace").decode("cp1252")


def P(text: Any, style: ParagraphStyle = BODY, limit: int = 600) -> Paragraph:
    s = "" if text is None else _pdf_safe(str(text))
    if len(s) > limit:
        s = s[:limit] + "…"
    return Paragraph(escape(s).replace("\n", "<br/>"), style)


def _bullets(items: list[str]) -> list[Paragraph]:
    return [Paragraph("• " + escape(_pdf_safe(str(i)))[:700], BODY) for i in items]


def _numbered(items: list[str]) -> list[Paragraph]:
    return [Paragraph(f"{n}. " + escape(_pdf_safe(str(i)))[:700], BODY) for n, i in enumerate(items, 1)]


def _kv_table(rows: list[tuple[str, Any]]) -> Table:
    data = [[P(k, ParagraphStyle("k", parent=BODY, fontName="Helvetica-Bold")), P(v if v not in (None, "") else "—")]
            for k, v in rows]
    t = Table(data, colWidths=[42 * mm, 128 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
    return t


def _grid(header: list[str], rows: list[list[Any]], widths: list[float]) -> Table:
    data = [[P(h, ParagraphStyle("th", parent=SMALL, fontName="Helvetica-Bold", textColor=colors.white)) for h in header]]
    data += [[c if hasattr(c, "wrap") else P(c, SMALL, 300) for c in r] for r in rows]
    t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3)]))
    return t


def _sev_para(sev: str) -> Paragraph:
    c = SEV_COLORS.get(sev, colors.black).hexval()[2:]
    return Paragraph(f'<font color="#{c}"><b>{escape(sev.upper())}</b></font>', BODY)


def _footer(dataset: dict):
    label = "SYNTHETIC SAMPLE DATA" if dataset.get("source") == "sample" else "User-uploaded data"

    def draw(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(18 * mm, 10 * mm, f"SentinelLogs – generated locally – {label} – not a substitute for analyst judgement")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()
    return draw


def _limitations(dataset: dict, extra: list[str]) -> list[str]:
    rep = dataset.get("report") or {}
    items = [
        "Detections are rule-based and only reflect the events supplied; the absence of an alert does not mean the "
        "absence of malicious activity, and an alert is a lead to investigate, not proof of compromise.",
        "Process names and command-line patterns are indicators only. They do not prove malware execution.",
        "Timestamps were normalised to UTC; values without a timezone were assumed to be UTC"
        + (f" ({rep.get('warnings', {}).get('timestamp_assumed_utc', 0)} records in this dataset)." if rep else "."),
        f"Dataset coverage: {rep.get('valid_records', '?')} valid of {rep.get('total_records', '?')} records parsed; "
        f"{rep.get('rejected_records', 0)} rejected.",
        "Source IPs, usernames and hostnames come directly from the log fields; they may be spoofed, shared or missing.",
    ]
    if dataset.get("source") == "sample":
        items.insert(0, "This report was generated from SYNTHETIC sample data created for learning. No real incident occurred.")
    return items + extra


def _doc(buf: io.BytesIO, title: str) -> SimpleDocTemplate:
    return SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                             bottomMargin=18 * mm, title=title, author="SentinelLogs")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def build_alert_report(detail: dict, dataset: dict) -> bytes:
    a, rule = detail["alert"], detail.get("rule") or {}
    buf = io.BytesIO()
    doc = _doc(buf, f"Incident report – {a['title']}")
    s: list[Any] = [P("Incident Report", H1), P(a["title"], ParagraphStyle("sub", parent=BODY, fontSize=12, leading=15))]
    s.append(Spacer(1, 4))
    if dataset.get("source") == "sample":
        s.append(P("SYNTHETIC DATA – this alert was generated from a sample dataset created for learning. "
                   "It does not describe a real attack.", BANNER))

    s.append(P("1. Incident summary", H2))
    s.append(_kv_table([
        ("Alert ID", f"#{a['id']}"), ("Title", a["title"]), ("Severity", a["severity"].upper()),
        ("Status", STATUS_LABELS.get(a["status"], a["status"])), ("Dataset", dataset.get("name")),
        ("Report generated", _now()), ("Summary", a["explanation"])]))

    s.append(P("2. Detection rule", H2))
    s.append(_kv_table([("Rule", f"{a['rule_id']} – {a['rule_name']}"), ("MITRE ATT&CK reference", rule.get("mitre")),
                        ("Purpose", rule.get("description"))]))
    s.append(Spacer(1, 3))
    s.append(P("Detection logic", ParagraphStyle("b", parent=BODY, fontName="Helvetica-Bold")))
    s += _bullets(rule.get("logic", []))

    s.append(P("3. Severity and justification", H2))
    s.append(_sev_para(a["severity"]))
    s.append(P(a["severity_reason"]))
    if rule.get("severity_logic"):
        s.append(Spacer(1, 3))
        s += _bullets(["Rule severity scale: " + x for x in rule["severity_logic"]])

    s.append(P("4. Relevant timestamps (UTC)", H2))
    s.append(_kv_table([("First triggering event", a["first_ts"]), ("Last triggering event", a["last_ts"]),
                        ("Triggering events", a["event_count"]),
                        ("Alert created", a["created_at"]), ("Last updated", a["updated_at"])]))

    s.append(P("5. Associated entities", H2))
    ents = a["entities"]
    s.append(_kv_table([("Usernames", ", ".join(ents.get("usernames") or []) or None),
                        ("Source IPs", ", ".join(ents.get("source_ips") or []) or None),
                        ("Hosts", ", ".join(ents.get("hostnames") or []) or None)]
                       + ([("Groups", ", ".join(ents["groups"]))] if ents.get("groups") else [])
                       + ([("Processes", ", ".join(ents["processes"]))] if ents.get("processes") else [])))

    s.append(P("6. Triggering log evidence", H2))
    s += _bullets(a["evidence"])
    s.append(Spacer(1, 4))
    evs = detail["events"]
    rows = [[e["ts"], e["event_id"], e["hostname"], e["username"], e["source_ip"], describe_event(e)]
            for e in evs[:MAX_EVIDENCE_ROWS]]
    s.append(_grid(["Time (UTC)", "ID", "Host", "User", "Source IP", "Description"], rows, [34, 11, 24, 22, 26, 57]))
    if len(evs) > MAX_EVIDENCE_ROWS:
        s.append(P(f"Showing the first {MAX_EVIDENCE_ROWS} of {len(evs)} triggering events.", SMALL))

    s.append(P("7. Investigation timeline", H2))
    s.append(P(f"Triggering events (marked ▶) plus other activity by the same entities within "
               f"{detail['context_minutes']} minutes of the alert.", SMALL))
    tl = detail["timeline"][:MAX_TIMELINE_ROWS]
    s.append(_grid(["Time (UTC)", "", "Event"], [[t["ts"], "▶" if t["is_trigger"] else "", t["summary"]] for t in tl],
                   [36, 8, 130]))
    if len(detail["timeline"]) > MAX_TIMELINE_ROWS:
        s.append(P(f"Timeline truncated to {MAX_TIMELINE_ROWS} of {len(detail['timeline'])} entries.", SMALL))

    s.append(P("8. Analyst observations", H2))
    s.append(P(a["notes"].strip() or "No analyst notes have been recorded for this alert.", BODY, 5000))

    s.append(P("9. Recommended remediation / next steps", H2))
    s += _numbered(a["recommendations"])

    s.append(P("10. Investigation status", H2))
    s.append(P(f"{STATUS_LABELS.get(a['status'], a['status'])} (last updated {a['updated_at']})"))

    s.append(P("11. Dataset and analysis limitations", H2))
    s += _bullets(_limitations(dataset, [
        "Alert time windows and thresholds are configurable and were those active when detection last ran."]))
    doc.build(s, onFirstPage=_footer(dataset), onLaterPages=_footer(dataset))
    return buf.getvalue()


def build_summary_report(dataset: dict, overview: dict, alerts: list[dict], patterns: dict) -> bytes:
    buf = io.BytesIO()
    doc = _doc(buf, f"Analysis summary – {dataset['name']}")
    t = overview["totals"]
    s: list[Any] = [P("Security Log Analysis Summary", H1), P(dataset["name"], ParagraphStyle("sub", parent=BODY, fontSize=12, leading=15))]
    s.append(Spacer(1, 4))
    if dataset.get("source") == "sample":
        s.append(P("SYNTHETIC DATA – generated from a sample dataset for learning. No real incident is described.", BANNER))

    rep = dataset.get("report") or {}
    s.append(P("1. Dataset", H2))
    s.append(_kv_table([
        ("Source", "Synthetic sample" if dataset["source"] == "sample" else "User upload"),
        ("File", dataset.get("filename")), ("Format", dataset.get("fmt")),
        ("Records parsed / valid / rejected", f"{rep.get('total_records', '?')} / {rep.get('valid_records', '?')} / {rep.get('rejected_records', '?')}"),
        ("Time range (UTC)", f"{(rep.get('time_range') or {}).get('first', '—')} → {(rep.get('time_range') or {}).get('last', '—')}"),
        ("Report generated", _now())]))

    s.append(P("2. Key figures", H2))
    s.append(_kv_table([("Events analysed", f"{t['events']:,}"), ("Alerts generated", t["alerts"]),
                        ("High-severity alerts", t["high_alerts"]), ("Alerts triaged (status ≠ New)", t["alerts_triaged"]),
                        ("Distinct hosts / users", f"{t['hosts']} / {t['users']}")]))

    s.append(P("3. Event severity distribution", H2))
    s.append(_grid(["Severity", "Events"], [[x["severity"].upper(), f"{x['count']:,}"] for x in overview["severity_distribution"]], [40, 40]))

    s.append(P("4. Detection rule statistics", H2))
    s.append(_grid(["Rule", "Alerts", "High", "Medium", "Low", "Open"],
                   [[f"{r['rule_id']} – {r['name']}", r["alerts"], r["high"], r["medium"], r["low"], r["open"]]
                    for r in overview["rule_stats"]], [78, 16, 16, 18, 16, 16]))

    s.append(P("5. Alerts", H2))
    if alerts:
        rows = [[f"#{a['id']}", _sev_para(a["severity"]), a["title"], a["first_ts"], a["username"], a["source_ip"],
                 STATUS_LABELS.get(a["status"], a["status"])] for a in alerts[:100]]
        s.append(_grid(["ID", "Sev.", "Alert", "First seen (UTC)", "User", "Source IP", "Status"], rows, [10, 15, 50, 34, 24, 24, 17]))
        if len(alerts) > 100:
            s.append(P(f"Showing 100 of {len(alerts)} alerts.", SMALL))
    else:
        s.append(P("No alerts were generated for this dataset with the current detection settings."))

    s.append(P("6. Observations from the data", H2))
    ls = patterns.get("logon_summary", {})
    obs = []
    if ls.get("failure_rate") is not None:
        obs.append(f"{ls['failure']} failed and {ls['success']} successful logons were recorded (failure rate {ls['failure_rate']}%).")
    if patterns.get("top_failed_sources"):
        top = patterns["top_failed_sources"][0]
        obs.append(f"Most failed logons by source IP: {top['name']} ({top['count']}).")
    if patterns.get("top_failed_users"):
        top = patterns["top_failed_users"][0]
        obs.append(f"Most failed logons by account: {top['name']} ({top['count']}).")
    s += _bullets(obs or ["No logon activity statistics are available for this dataset."])

    s.append(P("7. Dataset and analysis limitations", H2))
    s += _bullets(_limitations(dataset, []))
    doc.build(s, onFirstPage=_footer(dataset), onLaterPages=_footer(dataset))
    return buf.getvalue()
