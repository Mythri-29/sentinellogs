"""Runtime configuration.

SentinelLogs is local-only by default: it binds to 127.0.0.1, never calls
external services, and stores everything in a local SQLite file.

Optional environment variables (set them in the terminal before starting):
    SENTINEL_DB             path of the SQLite file (default: backend/data/sentinel.db)
    SENTINEL_MAX_UPLOAD_MB  maximum upload size in MB (default 25)
    SENTINEL_MAX_EVENTS     maximum number of records per dataset (default 200000)
"""
from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "SentinelLogs"
BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BACKEND_DIR.parent
SAMPLE_DIR = PROJECT_DIR / "sample_data"
FRONTEND_DIST = PROJECT_DIR / "frontend" / "dist"

ALLOWED_EXTENSIONS = (".csv", ".json", ".jsonl", ".ndjson")
CORS_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]
BIND_HOST = "127.0.0.1"
BIND_PORT = 8000


def db_path() -> Path:
    return Path(os.environ.get("SENTINEL_DB") or (BACKEND_DIR / "data" / "sentinel.db"))


def _int_env(name: str, default: int, lo: int, hi: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        value = default
    return max(lo, min(hi, value))


def max_upload_bytes() -> int:
    return _int_env("SENTINEL_MAX_UPLOAD_MB", 25, 1, 200) * 1024 * 1024


def max_events() -> int:
    return _int_env("SENTINEL_MAX_EVENTS", 200_000, 100, 2_000_000)
