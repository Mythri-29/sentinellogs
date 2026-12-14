"""Detection engine: runs every rule, removes duplicate alerts, orders the result."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from ..normalisation import SEVERITY_RANK
from . import rules
from .config import DetectionConfig


@dataclass
class DetectionResult:
    alerts: list[dict]
    stats: dict = field(default_factory=dict)


def dedupe_alerts(alerts: list[dict]) -> list[dict]:
    """Collapse alerts with an identical fingerprint (same rule + same triggering events)."""
    best: dict[str, dict] = {}
    for a in alerts:
        cur = best.get(a["fingerprint"])
        if cur is None or SEVERITY_RANK[a["severity"]] > SEVERITY_RANK[cur["severity"]]:
            best[a["fingerprint"]] = a
    return list(best.values())


def run_detection(events: list[dict], cfg: DetectionConfig | None = None) -> DetectionResult:
    """Run all rules over normalised events (each must have ``id`` and ``ts``)."""
    cfg = cfg or DetectionConfig()
    events = rules.prepare([dict(e) for e in events])
    clusters = rules.find_failure_clusters(events, cfg)

    found: list[dict] = []
    found += rules.rule_failed_logins(clusters, cfg)
    found += rules.rule_success_after_failures(clusters, events, cfg)
    found += rules.rule_suspicious_processes(events, cfg)
    found += rules.rule_account_changes(events, cfg)

    alerts = dedupe_alerts(found)
    alerts.sort(key=lambda a: (a["first_ts"], a["rule_id"], a["fingerprint"]))
    stats = {
        "events_analysed": len(events),
        "alerts": len(alerts),
        "by_rule": dict(Counter(a["rule_id"] for a in alerts)),
        "by_severity": dict(Counter(a["severity"] for a in alerts)),
        "duplicates_removed": len(found) - len(alerts),
    }
    return DetectionResult(alerts=alerts, stats=stats)
