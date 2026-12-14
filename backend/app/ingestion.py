"""Log ingestion: validate and parse uploaded CSV / JSON / JSON Lines files.

Uploaded files are treated as untrusted *text*. They are held in memory,
parsed as data and never written to disk under the user-supplied name, never
executed, and never sent anywhere.

This module only turns bytes into a list of raw records (dicts). Mapping those
records onto the common event schema is the job of ``normalisation.py``.
"""
from __future__ import annotations

import csv  # noqa: F401  (documented dependency of the CSV dialect handling)
import io
import json
import os
import re
from dataclasses import dataclass, field

import pandas as pd

from . import config


class IngestError(ValueError):
    """Raised for any problem with an uploaded file. Safe to show to the user."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


@dataclass
class ParseResult:
    records: list[tuple[int, dict]]  # (row/record number, raw record)
    fmt: str  # 'csv' | 'json' | 'jsonl'
    malformed: int = 0
    encoding: str = "utf-8"
    notes: list[str] = field(default_factory=list)


_FILENAME_BAD = re.compile(r"[^A-Za-z0-9._ \-()]")

# Magic numbers of files that must never be treated as logs.
_BINARY_SIGNATURES = {
    b"MZ": "a Windows executable",
    b"\x7fELF": "a Linux executable",
    b"PK\x03\x04": "a ZIP/Office archive",
    b"%PDF": "a PDF document",
    b"\xd0\xcf\x11\xe0": "an OLE/Office document",
    b"\xcf\xfa\xed\xfe": "a macOS executable",
    b"Rar!": "a RAR archive",
    b"\x1f\x8b": "a GZIP archive",
}


def sanitize_filename(name: str | None) -> str:
    """Return a display-safe file name (no paths, no odd characters)."""
    base = (name or "upload").replace("\\", "/").split("/")[-1]
    base = _FILENAME_BAD.sub("_", base).strip(" .")
    return (base or "upload")[:100]


def validate_upload(filename: str | None, size: int) -> tuple[str, str]:
    """Check extension and size. Returns (safe_name, extension)."""
    safe = sanitize_filename(filename)
    ext = os.path.splitext(safe)[1].lower()
    if ext not in config.ALLOWED_EXTENSIONS:
        if ext == ".evtx":
            raise IngestError(
                "Native .evtx files are not supported. Export the events to CSV or JSON first "
                "(for example: Get-WinEvent -Path file.evtx | Export-Csv events.csv).",
                415,
            )
        raise IngestError(
            f"Unsupported file type '{ext or 'none'}'. Allowed types: "
            + ", ".join(config.ALLOWED_EXTENSIONS) + ".",
            415,
        )
    if size <= 0:
        raise IngestError("The uploaded file is empty.")
    limit = config.max_upload_bytes()
    if size > limit:
        raise IngestError(f"File is too large ({size / 1_048_576:.1f} MB). Limit is {limit // 1_048_576} MB.", 413)
    return safe, ext


def _check_not_binary(data: bytes) -> None:
    if data.startswith(b"ElfFile\x00"):
        raise IngestError(
            "This looks like a native Windows .evtx file, which is not supported. "
            "Export to CSV or JSON first (Get-WinEvent | Export-Csv).",
            415,
        )
    for sig, label in _BINARY_SIGNATURES.items():
        if data.startswith(sig):
            raise IngestError(f"The file content looks like {label}, not a text log. It was rejected.", 415)


def decode_text(data: bytes) -> tuple[str, str]:
    """Decode bytes to text, handling the encodings Windows tools commonly emit."""
    _check_not_binary(data)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            text, enc = data.decode("utf-16"), "utf-16"
        except UnicodeDecodeError as exc:
            raise IngestError("The file could not be decoded as UTF-16 text.") from exc
    else:
        try:
            text, enc = data.decode("utf-8-sig"), "utf-8"
        except UnicodeDecodeError:
            text, enc = data.decode("cp1252", errors="replace"), "cp1252 (fallback)"
    if "\x00" in text:
        raise IngestError("The file contains binary (NUL) data and does not look like a text log.", 415)
    if not text.strip():
        raise IngestError("The uploaded file contains no data.")
    return text, enc


def _sniff_delimiter(text: str) -> str:
    first = text.lstrip("\r\n").split("\n", 1)[0]
    counts = {d: first.count(d) for d in (",", ";", "\t", "|")}
    best = max(counts, key=counts.get)  # type: ignore[arg-type]
    return best if counts[best] > 0 else ","


def parse_csv(text: str) -> tuple[list[tuple[int, dict]], int]:
    malformed = 0

    def _skip_bad_line(_fields: list[str]):
        nonlocal malformed
        malformed += 1
        return None  # drop the line

    try:
        df = pd.read_csv(
            io.StringIO(text),
            sep=_sniff_delimiter(text),
            dtype=str,
            keep_default_na=False,
            na_filter=False,
            engine="python",
            on_bad_lines=_skip_bad_line,
            skip_blank_lines=True,
        )
    except pd.errors.EmptyDataError as exc:
        raise IngestError("The CSV file has no header row or data.") from exc
    except (pd.errors.ParserError, csv.Error) as exc:
        raise IngestError("The CSV file could not be parsed. Check the delimiter and quoting.") from exc
    if df.empty:
        raise IngestError("The CSV file has a header but no data rows.")
    df.columns = [str(c).strip() for c in df.columns]
    # Row numbers refer to the data row (header = row 1).
    records = [(i + 2, row) for i, row in enumerate(df.to_dict("records"))]
    return records, malformed


_WRAPPER_KEYS = ("events", "records", "logs", "Events", "Records", "Logs")


def parse_json(text: str) -> tuple[list[tuple[int, dict]], int, str]:
    malformed = 0
    fmt = "json"
    try:
        obj = json.loads(text)
        if isinstance(obj, list):
            items = obj
        elif isinstance(obj, dict):
            items = next((obj[k] for k in _WRAPPER_KEYS if isinstance(obj.get(k), list)), [obj])
        else:
            raise IngestError("JSON must be an object or an array of objects.")
    except json.JSONDecodeError:
        items = []
        fmt = "jsonl"
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except (json.JSONDecodeError, RecursionError):
                malformed += 1
        if not items:
            raise IngestError("The file is not valid JSON or JSON Lines.") from None
    except RecursionError as exc:
        raise IngestError("The JSON is nested too deeply to parse safely.") from exc

    records: list[tuple[int, dict]] = []
    for i, item in enumerate(items, start=1):
        if isinstance(item, dict):
            records.append((i, item))
        else:
            malformed += 1
    if not records:
        raise IngestError("The JSON file does not contain any event objects.")
    return records, malformed, fmt


def parse_file(filename: str | None, data: bytes) -> ParseResult:
    """Validate and parse an uploaded file into raw records."""
    _safe, ext = validate_upload(filename, len(data))
    text, encoding = decode_text(data)
    notes: list[str] = []
    if ext == ".csv":
        records, malformed = parse_csv(text)
        fmt = "csv"
    else:
        records, malformed, fmt = parse_json(text)
    if len(records) > config.max_events():
        raise IngestError(
            f"The file contains {len(records):,} records; the limit is {config.max_events():,}. "
            "Split the file and upload it in parts.",
            413,
        )
    if encoding.startswith("cp1252"):
        notes.append("File was not valid UTF-8; decoded as Windows-1252.")
    if malformed:
        notes.append(f"{malformed} malformed line(s)/record(s) were skipped while reading the file.")
    return ParseResult(records=records, fmt=fmt, malformed=malformed, encoding=encoding, notes=notes)
