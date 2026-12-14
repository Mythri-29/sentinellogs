"""Detection rules.

Every rule is a plain, readable Python function: it receives normalised events
and a ``DetectionConfig`` and returns *alert drafts* (dicts). Nothing is
learned or hidden - each alert records exactly which events triggered it, the
time window, the entities involved, a severity and the reason for that severity.

Rules
-----
R001  Repeated failed login attempts          (MITRE ATT&CK T1110 Brute Force)
R002  Successful login after repeated failures (MITRE ATT&CK T1078 Valid Accounts)
R003  Suspicious process activity              (MITRE ATT&CK T1059 and related)
R004  Account creation / privilege change      (MITRE ATT&CK T1136, T1098)

MITRE references are given for learning; a rule match is evidence to review,
never proof of an attack.
"""
from __future__ import annotations

import hashlib
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Optional

from ..describe import describe_event
from ..normalisation import SEVERITY_RANK, parse_utc
from .config import DetectionConfig

# --------------------------------------------------------------------------- #
# Rule catalogue (shown on the Threat Detection page and in reports)
# --------------------------------------------------------------------------- #
RULES: list[dict[str, Any]] = [
    {
        "id": "R001",
        "name": "Repeated Failed Login Attempts",
        "mitre": "T1110 – Brute Force",
        "description": "Many failed authentication events for the same account, or from the same source IP, "
                       "within a short time window.",
        "data_required": ["Event ID 4625 (or status = Failure on a logon event)", "timestamp", "username and/or source IP"],
        "logic": [
            "Select failed logon events (Event ID 4625).",
            "Group them by account, and separately by source IP.",
            "Slide a time window (default 5 min) across each group; a window holding at least the threshold "
            "(default 5) failures is a hit. Overlapping hits merge into one cluster.",
            "If an account cluster and a source cluster contain the same events, only one alert is kept.",
        ],
        "severity_logic": [
            "HIGH – at least 8 failures in the cluster (configurable), or one source failing against 3+ accounts "
            "(password-spraying pattern).",
            "MEDIUM – threshold reached but below those levels.",
        ],
    },
    {
        "id": "R002",
        "name": "Successful Login After Repeated Failures",
        "mitre": "T1078 – Valid Accounts",
        "description": "A successful logon for an account shortly after a burst of failed logons for that account.",
        "data_required": ["Event IDs 4625 and 4624", "username", "source IP (for correlation)"],
        "logic": [
            "Take every failed-login cluster found by R001.",
            "Look for a successful logon (4624) for one of the targeted accounts, after the last failure and "
            "within the follow-up window (default 10 min).",
            "Compare the source IP of the success with the IPs that produced the failures.",
        ],
        "severity_logic": [
            "HIGH – success came from the same source IP as the failures (the guesser may have got in).",
            "MEDIUM – source differs or cannot be compared (could be the legitimate user after a lock-out).",
        ],
    },
    {
        "id": "R003",
        "name": "Suspicious Process Activity",
        "mitre": "T1059 – Command and Scripting Interpreter (and related)",
        "description": "Process creation events that match a transparent watch-list of process names, "
                       "command-line patterns or unusual parent/child pairs.",
        "data_required": ["Sysmon Event ID 1 or Security 4688", "process name", "command line (strongly recommended)",
                          "parent process (optional)"],
        "logic": [
            "Select process-creation events.",
            "Check each against: (a) watch-listed process names, (b) command-line regular expressions, "
            "(c) Office applications spawning shells/script hosts.",
            "Identical activity (same host, user, process, command line) within 10 minutes is grouped into one alert.",
            "A name match alone is only an indicator – many tools have legitimate uses and attackers rename files.",
        ],
        "severity_logic": [
            "Severity = the highest severity among the matched indicators.",
            "Raised one level (max HIGH) when two or more different indicators match the same activity.",
        ],
    },
    {
        "id": "R004",
        "name": "Account Creation or Privilege Change",
        "mitre": "T1136 – Create Account; T1098 – Account Manipulation",
        "description": "New user accounts, and users added to privileged groups (Administrators, Domain Admins, ...).",
        "data_required": ["Event IDs 4720 and 4728/4732/4756", "actor, target account, group name"],
        "logic": [
            "Account creation (4720) raises a MEDIUM alert.",
            "A member added to a group on the privileged list raises a HIGH alert. Other groups are ignored.",
            "If the same new account is added to a privileged group within 30 min of its creation, both events are "
            "combined into ONE high-severity alert and the two individual alerts are suppressed.",
        ],
        "severity_logic": [
            "HIGH – privileged group membership change, or new account promoted to a privileged group.",
            "MEDIUM – account creation on its own.",
        ],
    },
]
RULES_BY_ID = {r["id"]: r for r in RULES}

RECOMMENDATIONS: dict[str, list[str]] = {
    "R001": [
        "Review all authentication events (4624/4625) for the targeted account(s) around this time.",
        "Check whether a successful login followed the failures (see rule R002).",
        "Verify the source IP: is it internal, a known VPN/jump host, or an unexpected external address?",
        "Confirm with the account owner whether they were locked out or mistyping a password.",
        "If the activity is not legitimate: block the source, reset the account password and review MFA/lock-out policy.",
    ],
    "R002": [
        "Treat the account as potentially compromised until verified.",
        "Review what the account did after the successful logon (process creation, new logons, account changes).",
        "Verify with the account owner that they authenticated from this source at this time.",
        "If suspicious: disable or reset the account, terminate active sessions and escalate to incident response.",
        "Check other hosts for logons from the same source IP.",
    ],
    "R003": [
        "Review the full command line and the parent process – does the activity match a known admin task?",
        "Identify who ran it and whether that user would normally use this tool.",
        "Check the file's location, hash and signature in your EDR / VirusTotal-style lookup (do not upload sensitive files).",
        "Look at network connections and file creations by this process around the same time.",
        "Remember: a process name or command pattern is an indicator, not proof of malware. Escalate only with corroborating evidence.",
    ],
    "R004": [
        "Verify there is an approved change request or ticket for the new account / group change.",
        "Confirm the identity of the actor ('subject') and whether they normally perform administration.",
        "Review activity from the new or modified account after the change.",
        "If unauthorised: disable the account, remove the group membership and review how the actor's credentials were used.",
        "Check for related command-line activity (e.g. 'net user /add') on the same host (rule R003).",
    ],
}


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def prepare(events: list[dict]) -> list[dict]:
    """Attach a parsed datetime (``_dt``) to each event and sort chronologically."""
    for e in events:
        if "_dt" not in e:
            e["_dt"] = parse_utc(e["ts"])
    return sorted(events, key=lambda e: (e["_dt"], e["id"]))


def fingerprint(rule_id: str, event_ids: list[int]) -> str:
    key = f"{rule_id}:" + ",".join(str(i) for i in sorted(event_ids))
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def summarise(values: list[Optional[str]], limit: int = 3) -> Optional[str]:
    counts = Counter(v for v in values if v)
    if not counts:
        return None
    names = [n for n, _ in counts.most_common()]
    shown = ", ".join(names[:limit])
    return shown + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def distinct(values: list[Optional[str]]) -> list[str]:
    return sorted({v for v in values if v})


def _fmt_duration(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"{secs} s"
    if secs < 3600:
        return f"{secs // 60} min {secs % 60} s"
    return f"{secs // 3600} h {(secs % 3600) // 60} min"


def raise_severity(sev: str) -> str:
    return {"low": "medium", "medium": "high"}.get(sev, sev)


def max_severity(*sevs: str) -> str:
    return max(sevs, key=lambda s: SEVERITY_RANK[s])


def is_failed_logon(e: dict) -> bool:
    if e["event_id"] == 4625:
        return True
    t = (e.get("event_type") or "").lower()
    return e.get("status") == "Failure" and any(w in t for w in ("logon", "login", "authentication"))


def is_successful_logon(e: dict) -> bool:
    if e["event_id"] == 4624:
        return True
    t = (e.get("event_type") or "").lower()
    return e.get("status") == "Success" and any(w in t for w in ("logon", "login", "authentication"))


def is_process_creation(e: dict) -> bool:
    return e["event_id"] in (1, 4688) or (e.get("event_type") or "").lower() in ("process creation", "process create")


def make_alert(rule_id: str, title: str, severity: str, severity_reason: str, events: list[dict],
               entities: dict[str, list[str]], evidence: list[str], metrics: dict[str, Any],
               explanation: str, context_keys: list[str]) -> dict[str, Any]:
    events = sorted(events, key=lambda e: (e["_dt"], e["id"]))
    ids = [e["id"] for e in events]
    entities = {**entities, "context_keys": context_keys}
    return {
        "rule_id": rule_id,
        "rule_name": RULES_BY_ID[rule_id]["name"],
        "title": title,
        "severity": severity,
        "severity_reason": severity_reason,
        "first_ts": events[0]["ts"],
        "last_ts": events[-1]["ts"],
        "username": summarise(entities.get("usernames", [])) if entities.get("usernames") else None,
        "hostname": summarise(entities.get("hostnames", [])) if entities.get("hostnames") else None,
        "source_ip": summarise(entities.get("source_ips", [])) if entities.get("source_ips") else None,
        "entities": entities,
        "event_ids": ids,
        "evidence": evidence,
        "metrics": metrics,
        "explanation": explanation,
        "recommendations": RECOMMENDATIONS[rule_id],
        "fingerprint": fingerprint(rule_id, ids),
    }


# --------------------------------------------------------------------------- #
# R001 / R002 - failed logon bursts and success afterwards
# --------------------------------------------------------------------------- #
@dataclass
class FailureCluster:
    kind: str  # 'account' | 'source'
    key: str
    events: list[dict]
    peak: int  # most failures seen inside a single time window


def find_bursts(items: list[dict], window: timedelta, threshold: int) -> list[tuple[list[dict], int]]:
    """Return clusters of events where >= threshold events fall inside ``window``.

    Overlapping qualifying windows are merged, so a sustained attack is a single
    cluster. The second tuple element is the highest event count in any one window.
    """
    items = sorted(items, key=lambda e: (e["_dt"], e["id"]))
    n = len(items)
    ranges: list[list[int]] = []
    j = 0
    for i in range(n):
        j = max(j, i)
        while j + 1 < n and items[j + 1]["_dt"] - items[i]["_dt"] <= window:
            j += 1
        if j - i + 1 >= threshold:
            ranges.append([i, j, j - i + 1])
    merged: list[list[int]] = []
    for s, e, c in ranges:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
            merged[-1][2] = max(merged[-1][2], c)
        else:
            merged.append([s, e, c])
    return [(items[s:e + 1], peak) for s, e, peak in merged]


def find_failure_clusters(events: list[dict], cfg: DetectionConfig) -> list[FailureCluster]:
    """Group failed logons by account and by source IP, then drop duplicate clusters."""
    window = timedelta(minutes=cfg.failed_login_window_minutes)
    by_user: dict[str, list[dict]] = defaultdict(list)
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in events:
        if not is_failed_logon(e):
            continue
        if e["username"]:
            by_user[e["username"]].append(e)
        if e["source_ip"]:
            by_ip[e["source_ip"]].append(e)

    candidates: list[tuple[int, FailureCluster]] = []
    for key, items in by_user.items():
        for cluster, peak in find_bursts(items, window, cfg.failed_login_threshold):
            candidates.append((0, FailureCluster("account", key, cluster, peak)))
    for key, items in by_ip.items():
        for cluster, peak in find_bursts(items, window, cfg.failed_login_threshold):
            candidates.append((1, FailureCluster("source", key, cluster, peak)))

    # Duplicate handling: a cluster whose events are all contained in a bigger/equal
    # cluster is the same incident seen from another angle. Prefer the account view.
    candidates.sort(key=lambda c: (-len(c[1].events), c[0], c[1].key))
    kept: list[FailureCluster] = []
    kept_sets: list[frozenset] = []
    for _prio, cl in candidates:
        ids = frozenset(e["id"] for e in cl.events)
        if any(ids <= s for s in kept_sets):
            continue
        kept.append(cl)
        kept_sets.append(ids)
    kept.sort(key=lambda c: (c.events[0]["_dt"], c.key))
    return kept


def classify_failed_login_severity(kind: str, count: int, distinct_accounts: int, cfg: DetectionConfig) -> tuple[str, str]:
    if kind == "source" and distinct_accounts >= cfg.spray_min_accounts:
        return "high", (f"One source failed against {distinct_accounts} different accounts "
                        f"(≥ {cfg.spray_min_accounts}) – consistent with password spraying.")
    if count >= cfg.failed_login_high_count:
        return "high", f"{count} failures reached the high-severity count of {cfg.failed_login_high_count}."
    return "medium", (f"{count} failures reached the alert threshold of {cfg.failed_login_threshold} "
                      f"but not the high-severity count of {cfg.failed_login_high_count}.")


def rule_failed_logins(clusters: list[FailureCluster], cfg: DetectionConfig) -> list[dict]:
    alerts = []
    for cl in clusters:
        evs = cl.events
        count = len(evs)
        users = distinct([e["username"] for e in evs])
        ips = distinct([e["source_ip"] for e in evs])
        hosts = distinct([e["hostname"] for e in evs])
        first, last = evs[0], evs[-1]
        severity, reason = classify_failed_login_severity(cl.kind, count, len(users), cfg)
        duration = last["_dt"] - first["_dt"]

        if cl.kind == "account":
            title = "Repeated Failed Login Attempts"
            who = f"account '{cl.key}'"
            scope = f"Same account: {cl.key}"
        else:
            title = ("Repeated Failed Logins from One Source (Multiple Accounts)" if len(users) > 1
                     else "Repeated Failed Login Attempts")
            who = f"source IP {cl.key}"
            scope = f"Same source IP: {cl.key} targeting {len(users)} account(s)"
        evidence = [
            f"{count} failed login events (Event ID 4625).",
            scope + ".",
            f"Peak of {cl.peak} failures inside a {cfg.failed_login_window_minutes}-minute window "
            f"(alert threshold: {cfg.failed_login_threshold}).",
            f"Total span {_fmt_duration(duration)} ({first['ts']} → {last['ts']}).",
            "Source IP(s): " + (", ".join(ips) if ips else "not present in the data") + ".",
            "Target host(s): " + (", ".join(hosts) if hosts else "not present in the data") + ".",
        ]
        explanation = (
            f"{count} failed logons for {who} were recorded within {_fmt_duration(duration)}; at least "
            f"{cfg.failed_login_threshold} of them fell inside a {cfg.failed_login_window_minutes}-minute window. "
            "This pattern may indicate a brute-force or password-guessing attempt, but it can also be a user "
            "mistyping a password, a service with an expired credential, or a mis-configured application. "
            "Check whether a successful logon followed the failures and whether the source is expected."
        )
        alerts.append(make_alert(
            "R001", title, severity, reason, evs,
            {"usernames": users, "source_ips": ips, "hostnames": hosts},
            evidence,
            {"failed_count": count, "peak_in_window": cl.peak, "window_minutes": cfg.failed_login_window_minutes,
             "threshold": cfg.failed_login_threshold, "distinct_accounts": len(users), "grouped_by": cl.kind,
             "duration_seconds": int(duration.total_seconds())},
            explanation, ["usernames", "source_ips"]))
    return alerts


def classify_success_after_failure_severity(same_source: Optional[bool]) -> tuple[str, str]:
    if same_source is True:
        return "high", "The successful logon came from the same source IP that produced the failures."
    if same_source is False:
        return "medium", ("The successful logon came from a different source than the failures, "
                          "so it may be the legitimate user.")
    return "medium", "Source IP missing for the failures or the success, so the two could not be correlated."


def rule_success_after_failures(clusters: list[FailureCluster], events: list[dict], cfg: DetectionConfig) -> list[dict]:
    follow = timedelta(minutes=cfg.success_after_failure_minutes)
    successes = [e for e in events if is_successful_logon(e) and e["username"]]
    used_success_ids: set[int] = set()
    alerts = []
    # Account-based clusters first so the more specific view wins when both match.
    for cl in sorted(clusters, key=lambda c: (c.kind != "account", c.events[0]["_dt"])):
        last_fail = cl.events[-1]["_dt"]
        users = {e["username"] for e in cl.events if e["username"]}
        ips = {e["source_ip"] for e in cl.events if e["source_ip"]}
        cands = [s for s in successes
                 if s["username"] in users and last_fail <= s["_dt"] <= last_fail + follow
                 and s["id"] not in used_success_ids]
        if not cands:
            continue
        same_ip = [s for s in cands if s["source_ip"] and s["source_ip"] in ips]
        success = same_ip[0] if same_ip else cands[0]
        if success["source_ip"] and ips:
            same_source: Optional[bool] = success["source_ip"] in ips
        else:
            same_source = None
        used_success_ids.add(success["id"])
        severity, reason = classify_success_after_failure_severity(same_source)
        gap = success["_dt"] - last_fail
        evs = cl.events + [success]
        count = len(cl.events)
        evidence = [
            f"{count} failed logons for the account(s) {', '.join(sorted(users))} (cluster from rule R001).",
            f"Successful logon (Event ID 4624) for '{success['username']}' at {success['ts']}, "
            f"{_fmt_duration(gap)} after the last failure.",
            f"Failures came from: {', '.join(sorted(ips)) if ips else 'unknown source'}; "
            f"success came from: {success['source_ip'] or 'unknown source'}.",
            f"Follow-up window: {cfg.success_after_failure_minutes} minutes.",
        ]
        explanation = (
            f"After {count} failed logons, '{success['username']}' logged on successfully "
            f"{_fmt_duration(gap)} later. A success right after a burst of failures can mean the password was "
            "guessed or sprayed successfully – or simply that the real user eventually typed it correctly. "
            + ("The success came from the same IP as the failures, which raises the concern."
               if same_source else "The source could not be shown to match the failures, so confirm with the user.")
        )
        alerts.append(make_alert(
            "R002", "Successful Login After Repeated Failures", severity, reason, evs,
            {"usernames": sorted(users | {success["username"]}),
             "source_ips": distinct(list(ips) + [success["source_ip"]]),
             "hostnames": distinct([e["hostname"] for e in evs])},
            evidence,
            {"failed_count": count, "seconds_after_last_failure": int(gap.total_seconds()),
             "same_source": same_source, "follow_up_window_minutes": cfg.success_after_failure_minutes},
            explanation, ["usernames", "source_ips"]))
    return alerts


# --------------------------------------------------------------------------- #
# R003 - suspicious process activity
# --------------------------------------------------------------------------- #
def classify_process_severity(indicators: list[dict]) -> tuple[str, str]:
    top = max((i["severity"] for i in indicators), key=lambda s: SEVERITY_RANK[s])
    final = top
    reason = f"Highest matched indicator severity is {top.upper()}."
    if len({i["id"] for i in indicators}) >= 2 and top != "high":
        final = raise_severity(top)
        reason = (f"Highest matched indicator is {top.upper()}; raised to {final.upper()} because "
                  f"{len(indicators)} independent indicators matched the same activity.")
    elif len({i["id"] for i in indicators}) >= 2:
        reason = f"Highest matched indicator is HIGH and {len(indicators)} independent indicators matched."
    return final, reason


def _process_indicators(e: dict, cfg: DetectionConfig, patterns: list[tuple[dict, "re.Pattern"]]) -> list[dict]:
    out: list[dict] = []
    name = (e.get("process_name") or "").lower()
    cmd = e.get("command_line") or ""
    parent = (e.get("parent_process") or "").lower()
    for p in cfg.suspicious_processes:
        if name and name == p["name"]:
            out.append({"id": f"name:{p['name']}", "type": "process_name", "severity": p["severity"],
                        "label": f"Process name '{e['process_name']}' is on the watch-list",
                        "detail": p.get("description", "")})
    for p, rx in patterns:
        if cmd and rx.search(cmd):
            out.append({"id": f"cmd:{p['id']}", "type": "command_line", "severity": p["severity"],
                        "label": f"Command line matches '{p['name']}'", "detail": p.get("description", "")})
    if parent and parent in cfg.office_parents and name in cfg.shell_children:
        out.append({"id": "parent_child", "type": "parent_child", "severity": "high",
                    "label": f"Office application '{e['parent_process']}' spawned '{e['process_name']}'",
                    "detail": "Office documents running shells or script hosts is a common phishing technique, "
                              "but some legitimate macros/add-ins do this too"})
    return out


def rule_suspicious_processes(events: list[dict], cfg: DetectionConfig) -> list[dict]:
    patterns: list[tuple[dict, re.Pattern]] = []
    for p in cfg.command_patterns:
        try:
            patterns.append((p, re.compile(p["regex"], re.IGNORECASE)))
        except re.error:
            continue  # config validation prevents this; ignore defensively

    gap = timedelta(minutes=cfg.process_group_minutes)
    groups: list[dict] = []
    open_group: dict[tuple, dict] = {}
    for e in events:  # events are chronological
        if not is_process_creation(e):
            continue
        indicators = _process_indicators(e, cfg, patterns)
        if not indicators:
            continue
        key = (e["hostname"], e["username"], (e["process_name"] or "").lower(), (e["command_line"] or "").lower())
        g = open_group.get(key)
        if g and e["_dt"] - g["events"][-1]["_dt"] <= gap:
            g["events"].append(e)
        else:
            g = {"events": [e], "indicators": indicators}
            open_group[key] = g
            groups.append(g)

    alerts = []
    for g in groups:
        evs = g["events"]
        first = evs[0]
        inds = g["indicators"]
        severity, reason = classify_process_severity(inds)
        pname = first["process_name"] or "unknown process"
        evidence = [f"Process: {pname} (user: {first['username'] or 'unknown'}, host: {first['hostname'] or 'unknown'})."]
        if first.get("parent_process"):
            evidence.append(f"Parent process: {first['parent_process']}.")
        if first.get("command_line"):
            evidence.append(f"Command line: {first['command_line'][:300]}")
        evidence += [f"Indicator – {i['label']}." for i in inds]
        if len(evs) > 1:
            evidence.append(f"Repeated {len(evs)} times within {cfg.process_group_minutes}-minute gaps (grouped).")
        explanation = (
            f"'{pname}' was started on {first['hostname'] or 'an unknown host'} and matched "
            f"{len(inds)} detection indicator(s). Indicators are patterns frequently associated with malicious "
            "tooling or living-off-the-land techniques, but a process name or command line alone does NOT prove "
            "malware execution. Many of these programs have legitimate administrative uses. Review the full "
            "context, the user, and what happened before and after."
        )
        alerts.append(make_alert(
            "R003", f"Suspicious Process Activity: {pname}", severity, reason, evs,
            {"usernames": distinct([e["username"] for e in evs]), "hostnames": distinct([e["hostname"] for e in evs]),
             "source_ips": distinct([e["source_ip"] for e in evs]), "processes": [pname]},
            evidence,
            {"occurrences": len(evs), "indicators": [{"label": i["label"], "severity": i["severity"], "type": i["type"]} for i in inds]},
            explanation, ["usernames", "hostnames"]))
    return alerts


# --------------------------------------------------------------------------- #
# R004 - account creation / privilege changes
# --------------------------------------------------------------------------- #
def _is_account_created(e: dict) -> bool:
    return e["event_id"] == 4720 or (e.get("event_type") or "").lower() == "account created"


def _is_group_add(e: dict, cfg: DetectionConfig) -> bool:
    is_add = e["event_id"] in (4728, 4732, 4756) or (e.get("event_type") or "").lower().startswith("group member added")
    return is_add and bool(e.get("group_name"))


def is_privileged_group(name: Optional[str], cfg: DetectionConfig) -> bool:
    return bool(name) and name.lower() in cfg.privileged_groups


def rule_account_changes(events: list[dict], cfg: DetectionConfig) -> list[dict]:
    created = [e for e in events if _is_account_created(e)]
    priv_adds = [e for e in events if _is_group_add(e, cfg) and is_privileged_group(e["group_name"], cfg)]
    window = timedelta(minutes=cfg.account_correlation_minutes)
    consumed: set[int] = set()
    alerts = []

    for c in created:
        target = c["target_user"]
        if not target:
            continue
        matches = [a for a in priv_adds if a["target_user"] == target and c["_dt"] <= a["_dt"] <= c["_dt"] + window
                   and a["id"] not in consumed]
        if not matches:
            continue
        consumed.add(c["id"])
        consumed.update(m["id"] for m in matches)
        groups = distinct([m["group_name"] for m in matches])
        actors = distinct([c["username"]] + [m["username"] for m in matches])
        gap = matches[0]["_dt"] - c["_dt"]
        evs = [c] + matches
        evidence = [
            f"Account '{target}' created by '{c['username'] or 'unknown'}' at {c['ts']} (Event ID 4720).",
            f"Same account added to privileged group(s) {', '.join(groups)} "
            f"{_fmt_duration(gap)} after creation (Event ID {matches[0]['event_id']}).",
            f"Correlation window: {cfg.account_correlation_minutes} minutes.",
        ]
        explanation = (
            f"The new account '{target}' was added to a privileged group only {_fmt_duration(gap)} after it was "
            "created. Creating an account and immediately granting it administrative rights is a common persistence "
            "technique, but it also matches normal onboarding of a new administrator. Verify there is an approved "
            "change request."
        )
        alerts.append(make_alert(
            "R004", "New Account Added to Privileged Group", "high",
            "A newly created account received privileged group membership within the correlation window.",
            evs, {"usernames": distinct(actors + [target]), "hostnames": distinct([e["hostname"] for e in evs]),
                  "source_ips": distinct([e["source_ip"] for e in evs]), "groups": groups},
            evidence,
            {"account": target, "groups": groups, "seconds_between": int(gap.total_seconds()),
             "correlation_window_minutes": cfg.account_correlation_minutes},
            explanation, ["usernames"]))

    for c in created:
        if c["id"] in consumed:
            continue
        target = c["target_user"] or "unknown account"
        evidence = [f"Account '{target}' created by '{c['username'] or 'unknown'}' on {c['hostname'] or 'unknown host'} "
                    f"at {c['ts']} (Event ID 4720)."]
        explanation = (f"A new account '{target}' was created. Account creation is normal administration but is also "
                       "used by attackers for persistence. Check that the creation was authorised.")
        alerts.append(make_alert(
            "R004", "New User Account Created", "medium",
            "Account creation is a security-relevant change; no privileged group membership was observed afterwards.",
            [c], {"usernames": distinct([c["username"], c["target_user"]]), "hostnames": distinct([c["hostname"]]),
                  "source_ips": distinct([c["source_ip"]])},
            evidence, {"account": target}, explanation, ["usernames"]))

    for a in priv_adds:
        if a["id"] in consumed:
            continue
        target = a["target_user"] or "unknown member"
        evidence = [f"'{target}' added to privileged group '{a['group_name']}' by '{a['username'] or 'unknown'}' "
                    f"on {a['hostname'] or 'unknown host'} at {a['ts']} (Event ID {a['event_id']}).",
                    "Privileged groups monitored: " + ", ".join(cfg.privileged_groups) + "."]
        explanation = (f"'{target}' was added to the privileged group '{a['group_name']}'. Membership of such groups "
                       "grants wide control; changes should always match an approved request.")
        alerts.append(make_alert(
            "R004", "Member Added to Privileged Group", "high",
            f"'{a['group_name']}' is on the privileged-group list; additions grant elevated rights.",
            [a], {"usernames": distinct([a["username"], a["target_user"]]), "hostnames": distinct([a["hostname"]]),
                  "source_ips": distinct([a["source_ip"]]), "groups": [a["group_name"]]},
            evidence, {"account": target, "group": a["group_name"]}, explanation, ["usernames"]))
    return alerts


__all__ = [
    "RULES", "RULES_BY_ID", "prepare", "find_bursts", "find_failure_clusters", "rule_failed_logins",
    "rule_success_after_failures", "rule_suspicious_processes", "rule_account_changes",
    "classify_failed_login_severity", "classify_success_after_failure_severity", "classify_process_severity",
    "describe_event",
]
