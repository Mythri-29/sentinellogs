"""Normalisation: map raw records of many shapes onto one common event schema.

Common schema (one row in the ``events`` table):

    ts              UTC timestamp, ISO-8601 with milliseconds, e.g. 2026-03-14T10:42:10.000Z
    event_id        integer Windows / Sysmon event ID (4625, 4624, 1, ...)
    username        account that performed / attempted the action (lower-case, no DOMAIN\\ prefix)
    target_user     account that was acted upon (account creation, group membership changes)
    source_ip       source IP address (validated)
    hostname        computer that recorded the event
    event_type      human-readable label derived from the event ID
    process_name    process executable name (file name only, not the full path)
    parent_process  parent process executable name
    command_line    process command line, when available
    status          outcome: 'Success' / 'Failure' when it can be determined
    group_name      group name for group membership changes
    severity        base severity from the event catalogue (may be raised by detections)
    raw             the complete original record as JSON, preserved for investigation

A record is *valid* only if it has a parseable timestamp and a numeric event ID.
Everything else is optional; missing/invalid optional values are counted in the
ingestion report rather than silently dropped.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

# --------------------------------------------------------------------------- #
# Event catalogue: event ID -> (label, base severity)
# --------------------------------------------------------------------------- #
EVENT_CATALOG: dict[int, tuple[str, str]] = {
    # Windows Security log
    4624: ("Logon Success", "info"),
    4625: ("Logon Failure", "low"),
    4634: ("Logoff", "info"),
    4647: ("User-Initiated Logoff", "info"),
    4648: ("Explicit Credential Logon", "low"),
    4672: ("Special Privileges Assigned", "info"),
    4688: ("Process Creation", "info"),
    4720: ("Account Created", "medium"),
    4722: ("Account Enabled", "low"),
    4723: ("Password Change Attempt", "low"),
    4724: ("Password Reset", "low"),
    4725: ("Account Disabled", "low"),
    4726: ("Account Deleted", "medium"),
    4728: ("Group Member Added (Global)", "medium"),
    4729: ("Group Member Removed (Global)", "low"),
    4732: ("Group Member Added (Local)", "medium"),
    4733: ("Group Member Removed (Local)", "low"),
    4738: ("Account Changed", "low"),
    4740: ("Account Locked Out", "medium"),
    4756: ("Group Member Added (Universal)", "medium"),
    7045: ("Service Installed", "medium"),
    # Sysmon
    1: ("Process Creation", "info"),
    3: ("Network Connection", "info"),
    5: ("Process Terminated", "info"),
    7: ("Image Loaded", "info"),
    8: ("CreateRemoteThread", "medium"),
    10: ("Process Access", "low"),
    11: ("File Created", "info"),
    12: ("Registry Object Created/Deleted", "info"),
    13: ("Registry Value Set", "info"),
    22: ("DNS Query", "info"),
}

LOGON_EVENTS = {4624, 4625, 4634}
ACCOUNT_EVENTS = {4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740}
GROUP_EVENTS = {4728, 4729, 4732, 4733, 4756}
SUBJECT_EVENTS = {4648, 4672, 4688}  # the 'subject' is the interesting user here

SEVERITIES = ("info", "low", "medium", "high")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# --------------------------------------------------------------------------- #
# Column-name aliases (keys are compared lower-case with punctuation removed,
# so "Source IP", "source_ip" and "SourceIp" are all "sourceip").
# --------------------------------------------------------------------------- #
TS_ALIASES = ("timestamp", "time", "timecreated", "utctime", "timegenerated", "eventtime",
              "datetime", "date", "createdat", "systemtime")
EVENT_ID_ALIASES = ("eventid", "eventcode", "eventidentifier", "winlogeventid", "evtid")
HOST_ALIASES = ("hostname", "computer", "computername", "host", "device", "machine", "nodename", "workstationname")
IP_ALIASES = ("sourceip", "srcip", "ipaddress", "sourcenetworkaddress", "clientip", "clientaddress",
              "remoteip", "ip", "sourceaddress", "sourceipaddress")
GENERIC_USER_ALIASES = ("username", "user", "accountname", "account")
PROCESS_ALIASES = ("processname", "image", "newprocessname", "process", "exe", "application")
PARENT_ALIASES = ("parentprocessname", "parentimage", "parentprocess", "creatorprocessname", "parent")
CMD_ALIASES = ("commandline", "processcommandline", "cmdline", "command", "cmd")
STATUS_ALIASES = ("status", "outcome", "result", "keywords", "auditresult")
TYPE_ALIASES = ("eventtype", "category", "taskcategory", "action")
GROUP_ALIASES = ("groupname", "group", "targetgroup")
MEMBER_ALIASES = ("membername", "member", "memberaccount")
TARGET_USER_ALIASES = ("targetusername", "targetuser", "targetaccount", "affecteduser", "newaccount")

_NULLS = {"", "-", "n/a", "na", "null", "none", "(null)", "nan", "unknown"}
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_KEY_STRIP = re.compile(r"[^a-z0-9]")


def _norm_key(key: Any) -> str:
    return _KEY_STRIP.sub("", str(key).lower())


def _text(value: Any, limit: int = 2000) -> Optional[str]:
    """Stringify a value, strip control characters, turn placeholders into None."""
    if value is None:
        return None
    if isinstance(value, (dict, list)):
        s = json.dumps(value, ensure_ascii=False, default=str)
    else:
        s = str(value)
    s = _CTRL.sub("", s).strip()
    if s.lower() in _NULLS:
        return None
    return s[:limit]


# --------------------------------------------------------------------------- #
# Timestamps
# --------------------------------------------------------------------------- #
_EPOCH_S = re.compile(r"^\d{9,10}(\.\d+)?$")
_EPOCH_MS = re.compile(r"^\d{12,13}(\.\d+)?$")
_FRAC = re.compile(r"(\.\d{6})\d+")
_TZ_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")
_MONTH_FIRST = ("%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M %p", "%m/%d/%Y %H:%M",
                "%m/%d/%Y")
_OTHER = ("%Y/%m/%d %H:%M:%S", "%d-%b-%Y %H:%M:%S", "%b %d %Y %H:%M:%S", "%d %b %Y %H:%M:%S",
          "%Y%m%d%H%M%S")
_DAY_FIRST = ("%d/%m/%Y %I:%M:%S %p", "%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y")


@dataclass
class TimestampResult:
    value: Optional[str] = None  # normalised UTC string
    note: Optional[str] = None  # 'assumed_utc' | 'ambiguous_date'
    error: Optional[str] = None  # 'missing_timestamp' | 'invalid_timestamp'


def format_utc(dt: datetime) -> str:
    dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def parse_utc(ts: str) -> datetime:
    """Parse a normalised timestamp produced by ``format_utc``."""
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def _try_formats(s: str, formats: tuple[str, ...]) -> Optional[datetime]:
    for fmt in formats:
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    return None


def normalise_timestamp(value: Any) -> TimestampResult:
    """Convert many timestamp styles to one UTC representation.

    Supported: ISO-8601 (with Z / offset / 7-digit Windows fractions), Unix epoch
    seconds or milliseconds, ``MM/DD/YYYY hh:mm:ss AM/PM`` and a few others.
    Timestamps without a timezone are *assumed to be UTC* and flagged.
    """
    if value is None or isinstance(value, bool):
        return TimestampResult(error="missing_timestamp" if value is None else "invalid_timestamp")
    s = _CTRL.sub("", str(value)).strip()
    if s.lower() in _NULLS:
        return TimestampResult(error="missing_timestamp")

    dt: Optional[datetime] = None
    note: Optional[str] = None
    try:
        if _EPOCH_S.match(s):
            dt = datetime.fromtimestamp(float(s), tz=timezone.utc)
        elif _EPOCH_MS.match(s):
            dt = datetime.fromtimestamp(float(s) / 1000.0, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return TimestampResult(error="invalid_timestamp")

    if dt is None:
        t = s
        if t[-1:] in ("Z", "z"):
            t = t[:-1] + "+00:00"
        if len(t) > 11:
            t = _TZ_NO_COLON.sub(r"\1:\2", t)
        t = _FRAC.sub(r"\1", t)  # Windows writes 7 fractional digits; Python accepts 6
        try:
            dt = datetime.fromisoformat(t)
        except ValueError:
            dt = None
        if dt is None:
            dt = _try_formats(s, _MONTH_FIRST)
            if dt is not None and dt.day <= 12 and dt.month != dt.day:
                note = "ambiguous_date"  # 03/04/2026 could be 3 April or 4 March
            if dt is None:
                dt = _try_formats(s, _OTHER)
            if dt is None:
                dt = _try_formats(s, _DAY_FIRST)
                if dt is not None:
                    note = "ambiguous_date"
        if dt is None:
            return TimestampResult(error="invalid_timestamp")
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
            note = note or "assumed_utc"

    if not 1990 <= dt.astimezone(timezone.utc).year <= 2100:
        return TimestampResult(error="invalid_timestamp")
    return TimestampResult(value=format_utc(dt), note=note)


# --------------------------------------------------------------------------- #
# Field cleaning helpers
# --------------------------------------------------------------------------- #
_CN = re.compile(r"^CN=([^,]+),", re.IGNORECASE)


def clean_username(value: Optional[str]) -> Optional[str]:
    """DOMAIN\\User -> user ; CN=svc,CN=Users,DC=lab -> svc ; SIDs are kept as-is."""
    if value is None:
        return None
    v = value.strip()
    m = _CN.match(v)
    if m:
        v = m.group(1)
    if "\\" in v:
        v = v.rsplit("\\", 1)[-1]
    if not v or v.lower() in _NULLS:
        return None
    if v.upper().startswith("S-1-"):
        return v
    return v.lower()[:256]


def clean_ip(value: Optional[str]) -> tuple[Optional[str], bool]:
    """Return (ip, was_invalid). Strips IPv4 ports and the ::ffff: prefix."""
    if value is None:
        return None, False
    v = value.strip().strip("[]")
    if v.lower().startswith("::ffff:"):
        v = v[7:]
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}:\d{1,5}", v):
        v = v.rsplit(":", 1)[0]
    try:
        return str(ipaddress.ip_address(v)), False
    except ValueError:
        return None, True


def basename(path: Optional[str]) -> Optional[str]:
    if path is None:
        return None
    name = path.replace("/", "\\").rsplit("\\", 1)[-1].strip().strip('"')
    return name[:260] or None


def derive_status(event_id: int, raw_status: Optional[str]) -> Optional[str]:
    if event_id == 4625:
        return "Failure"
    if event_id == 4624:
        return "Success"
    if raw_status is None:
        return None
    s = raw_status.lower()
    if any(w in s for w in ("fail", "denied", "error", "0xc00000")):
        return "Failure"
    if any(w in s for w in ("success", "succeed", "0x0", "allowed")):
        return "Success"
    return raw_status[:40]


# --------------------------------------------------------------------------- #
# Record normalisation
# --------------------------------------------------------------------------- #
class _Rec:
    """Case/punctuation-insensitive view over a (possibly nested) raw record."""

    def __init__(self, raw: dict):
        self.values: dict[str, tuple[str, Any]] = {}
        self.used: dict[str, str] = {}
        self._flatten(raw, 0)

    def _flatten(self, d: dict, depth: int) -> None:
        nested = []
        for k, v in d.items():
            if isinstance(v, dict) and depth < 4:
                nested.append(v)
                continue
            nk = _norm_key(k)
            if nk and nk not in self.values:
                self.values[nk] = (str(k), v)
        for n in nested:  # shallow keys win over deep ones
            self._flatten(n, depth + 1)

    def get(self, field_name: str, *aliases: str, limit: int = 2000) -> Optional[str]:
        for alias in aliases:
            hit = self.values.get(alias)
            if hit is None:
                continue
            t = _text(hit[1], limit)
            if t is not None:
                self.used.setdefault(field_name, hit[0])
                return t
        return None


@dataclass
class NormResult:
    event: Optional[dict] = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    used: dict[str, str] = field(default_factory=dict)


def _parse_event_id(s: Optional[str]) -> Optional[int]:
    if s is None:
        return None
    s = re.sub(r"\.0+$", "", s.strip())
    return int(s) if re.fullmatch(r"\d{1,6}", s) else None


def _raw_json(raw: dict) -> str:
    text = json.dumps(raw, ensure_ascii=False, default=str)
    if len(text) > 30_000:
        text = json.dumps({"_truncated": True, "preview": text[:20_000]})
    return text


def normalise_record(raw: dict, source_row: Optional[int] = None) -> NormResult:
    rec = _Rec(raw)
    res = NormResult()

    ts_raw = rec.get("timestamp", *TS_ALIASES)
    ts = normalise_timestamp(ts_raw)
    if ts.error:
        res.errors.append(ts.error)
    elif ts.note:
        res.warnings.append("timestamp_" + ts.note)

    eid_raw = rec.get("event_id", *EVENT_ID_ALIASES)
    eid = _parse_event_id(eid_raw)
    if eid_raw is None:
        res.errors.append("missing_event_id")
    elif eid is None:
        res.errors.append("invalid_event_id")

    if res.errors:
        res.used = rec.used
        return res
    assert eid is not None and ts.value is not None

    # ---- users: which field means what depends on the event type ----------
    username: Optional[str]
    target_user: Optional[str] = None
    group_name: Optional[str] = None
    if eid in GROUP_EVENTS:
        username = rec.get("username", *GENERIC_USER_ALIASES, "subjectusername")
        group_name = rec.get("group_name", *GROUP_ALIASES) or rec.get("group_name", "targetusername")
        target_user = rec.get("target_user", *MEMBER_ALIASES, "targetaccount", "targetuser")
    elif eid in ACCOUNT_EVENTS:
        username = rec.get("username", *GENERIC_USER_ALIASES, "subjectusername")
        target_user = rec.get("target_user", *TARGET_USER_ALIASES)
    elif eid in SUBJECT_EVENTS:
        username = rec.get("username", *GENERIC_USER_ALIASES, "subjectusername", "targetusername")
    else:  # logons and everything else: the *target* account is the one being authenticated
        username = rec.get("username", *GENERIC_USER_ALIASES, "targetusername", "subjectusername")

    username = clean_username(username)
    target_user = clean_username(target_user)
    group_name = clean_username(group_name)  # strips DOMAIN\ prefix, lower-cases

    ip_raw = rec.get("source_ip", *IP_ALIASES)
    source_ip, bad_ip = clean_ip(ip_raw)
    if bad_ip:
        res.warnings.append("invalid_source_ip")

    process_name = basename(rec.get("process_name", *PROCESS_ALIASES, limit=520))
    parent_process = basename(rec.get("parent_process", *PARENT_ALIASES, limit=520))
    command_line = rec.get("command_line", *CMD_ALIASES, limit=4000)
    hostname = rec.get("hostname", *HOST_ALIASES, limit=255)
    status = derive_status(eid, rec.get("status", *STATUS_ALIASES, limit=100))

    label, severity = EVENT_CATALOG.get(eid, (None, "info"))
    event_type = label or rec.get("event_type", *TYPE_ALIASES, limit=100) or f"Event {eid}"

    res.event = {
        "ts": ts.value,
        "event_id": eid,
        "username": username,
        "target_user": target_user,
        "source_ip": source_ip,
        "hostname": hostname.upper() if hostname else None,
        "event_type": event_type,
        "process_name": process_name,
        "parent_process": parent_process,
        "command_line": command_line,
        "status": status,
        "group_name": group_name,
        "base_severity": severity,
        "severity": severity,
        "raw": _raw_json(raw),
        "source_row": source_row,
    }
    res.used = rec.used
    return res


# --------------------------------------------------------------------------- #
# Whole-dataset normalisation + ingestion report
# --------------------------------------------------------------------------- #
@dataclass
class Outcome:
    events: list[dict]
    report: dict


def normalise_records(records: list[tuple[int, dict]], malformed: int = 0, notes: Optional[list[str]] = None) -> Outcome:
    events: list[dict] = []
    reject_reasons: Counter = Counter()
    reject_samples: list[dict] = []
    warnings: Counter = Counter()
    mapping: dict[str, str] = {}
    columns: list[str] = []
    seen: set[tuple] = set()
    duplicates = 0

    for row_no, raw in records:
        if not columns:
            columns = [str(k) for k in list(raw.keys())[:60]]
        res = normalise_record(raw, row_no)
        for field_name, col in res.used.items():
            mapping.setdefault(field_name, col)
        if res.event is None:
            for e in res.errors:
                reject_reasons[e] += 1
            if len(reject_samples) < 20:
                reject_samples.append({"row": row_no, "reasons": res.errors})
            continue
        for w in res.warnings:
            warnings[w] += 1
        ev = res.event
        key = (ev["ts"], ev["event_id"], ev["hostname"], ev["username"], ev["raw"])
        if key in seen:
            duplicates += 1
        seen.add(key)
        events.append(ev)

    events.sort(key=lambda e: (e["ts"], e["source_row"] or 0))

    missing = Counter()
    for ev in events:
        for f in ("username", "source_ip", "hostname"):
            if ev[f] is None:
                missing[f] += 1
        if ev["event_type"] == "Process Creation":
            if ev["process_name"] is None:
                missing["process_name"] += 1
            if ev["command_line"] is None:
                missing["command_line"] += 1

    report = {
        "total_records": len(records) + malformed,
        "valid_records": len(events),
        "rejected_records": len(records) - len(events) + malformed,
        "malformed_lines": malformed,
        "rejection_reasons": dict(reject_reasons),
        "rejected_samples": reject_samples,
        "warnings": dict(warnings),
        "missing_fields": dict(missing),
        "duplicate_records": duplicates,
        "columns_detected": columns,
        "field_mapping": mapping,
        "time_range": {"first": events[0]["ts"], "last": events[-1]["ts"]} if events else None,
        "notes": notes or [],
    }
    return Outcome(events=events, report=report)
