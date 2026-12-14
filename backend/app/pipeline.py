"""Orchestration: upload/sample -> parse -> normalise -> store -> detect."""
from __future__ import annotations

import logging
import sqlite3
from typing import Any, Optional

from . import alerts as alert_store
from . import config, repository
from .detection import run_detection
from .ingestion import IngestError, parse_file, sanitize_filename
from .normalisation import normalise_records

# NOTE: only counts and ids are logged - never event content, usernames or IPs.
log = logging.getLogger("sentinellogs")

SAMPLES: dict[str, dict[str, str]] = {
    "full_demo": {
        "file": "full_demo_dataset.json",
        "title": "Full demo – Security + Sysmon (synthetic)",
        "description": "Combined Windows Security and Sysmon-style events with brute force, password spraying, "
                       "suspicious processes and account changes. All data is synthetic.",
    },
    "windows_security": {
        "file": "windows_security_sample.csv",
        "title": "Windows Security log (synthetic CSV)",
        "description": "Logons, failed logons, account creation and group changes in Windows Security-log style "
                       "CSV, mixed with normal background activity. All data is synthetic.",
    },
    "sysmon": {
        "file": "sysmon_sample.json",
        "title": "Sysmon process/network log (synthetic JSON)",
        "description": "Sysmon-style process creation, network, file and registry events including suspicious "
                       "command lines. All data is synthetic.",
    },
}


def list_samples(conn: sqlite3.Connection) -> list[dict]:
    out = []
    for key, s in SAMPLES.items():
        path = config.SAMPLE_DIR / s["file"]
        out.append({"key": key, "title": s["title"], "description": s["description"], "filename": s["file"],
                    "available": path.is_file(), "loaded_dataset_id": repository.find_sample_dataset(conn, s["file"])})
    return out


def run_detection_for_dataset(conn: sqlite3.Connection, dataset_id: int) -> dict[str, Any]:
    cfg = repository.get_detection_config(conn)
    events = repository.load_events_for_detection(conn, dataset_id)
    result = run_detection(events, cfg)
    persisted = alert_store.persist_alerts(conn, dataset_id, result.alerts)
    log.info("detection dataset=%s events=%d alerts=%d", dataset_id, len(events), len(result.alerts))
    return {"dataset_id": dataset_id, **result.stats, "persisted": persisted}


def ingest_bytes(conn: sqlite3.Connection, *, filename: Optional[str], data: bytes, name: Optional[str],
                 source: str = "upload", description: str = "", auto_detect: bool = True) -> dict[str, Any]:
    parsed = parse_file(filename, data)
    outcome = normalise_records(parsed.records, parsed.malformed, parsed.notes)
    if not outcome.events:
        reasons = ", ".join(f"{k} ×{v}" for k, v in outcome.report["rejection_reasons"].items()) or "no usable records"
        raise IngestError(
            "No valid events were found. Every record needs a parseable timestamp and a numeric event ID "
            f"(problems: {reasons}). See the schema on the upload page.")
    safe_name = sanitize_filename(filename)
    dataset_id = repository.create_dataset(
        conn, name=(name or safe_name)[:120], source=source, filename=safe_name, fmt=parsed.fmt,
        description=description, report=outcome.report, events=outcome.events)
    log.info("ingested dataset=%s source=%s valid=%d rejected=%d", dataset_id, source,
             outcome.report["valid_records"], outcome.report["rejected_records"])
    detection = run_detection_for_dataset(conn, dataset_id) if auto_detect else None
    return {"dataset": repository.get_dataset(conn, dataset_id), "detection": detection}


def load_sample(conn: sqlite3.Connection, key: str) -> dict[str, Any]:
    sample = SAMPLES.get(key)  # key must be in the fixed allow-list: no user-controlled paths
    if sample is None:
        raise IngestError("Unknown sample dataset.", 404)
    existing = repository.find_sample_dataset(conn, sample["file"])
    if existing:
        return {"dataset": repository.get_dataset(conn, existing), "detection": None, "already_loaded": True}
    path = config.SAMPLE_DIR / sample["file"]
    if not path.is_file():
        raise IngestError("Sample file is missing. Run sample_data/generate_samples.py to create it.", 404)
    result = ingest_bytes(conn, filename=sample["file"], data=path.read_bytes(), name="[SAMPLE] " + sample["title"],
                          source="sample", description=sample["description"])
    return {**result, "already_loaded": False}
