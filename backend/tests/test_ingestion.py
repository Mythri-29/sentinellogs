import json

import pytest

from app import ingestion
from app.ingestion import IngestError, parse_file, sanitize_filename, validate_upload

CSV = (b"Timestamp,EventID,Username,SourceIp\n"
       b"2026-03-14T10:00:00Z,4625,alice,10.0.0.5\n"
       b"2026-03-14T10:00:05Z,4624,alice,10.0.0.5\n")


def test_parse_csv():
    r = parse_file("logs.csv", CSV)
    assert r.fmt == "csv" and len(r.records) == 2
    assert r.records[0][1]["EventID"] == "4625" and r.records[0][0] == 2


def test_parse_csv_semicolon_and_bom():
    data = "\ufeffTimestamp;EventID;Username\n2026-03-14T10:00:00Z;4625;bob\n".encode("utf-8")
    r = parse_file("a.csv", data)
    assert r.records[0][1]["Username"] == "bob"


def test_parse_csv_utf16():
    data = "Timestamp,EventID\n2026-03-14T10:00:00Z,4625\n".encode("utf-16")
    assert len(parse_file("a.csv", data).records) == 1


def test_csv_malformed_rows_are_skipped_and_counted():
    data = b"Timestamp,EventID,User\n2026-03-14T10:00:00Z,4625,a\n2026-03-14T10:00:01Z,4625,a,EXTRA,FIELDS\n"
    r = parse_file("a.csv", data)
    assert len(r.records) == 1 and r.malformed == 1
    assert any("malformed" in n for n in r.notes)


def test_parse_json_array_and_wrapper_and_single_object():
    arr = json.dumps([{"a": 1}, {"a": 2}]).encode()
    assert len(parse_file("a.json", arr).records) == 2
    wrapped = json.dumps({"events": [{"a": 1}]}).encode()
    assert len(parse_file("a.json", wrapped).records) == 1
    single = json.dumps({"a": 1}).encode()
    assert len(parse_file("a.json", single).records) == 1


def test_parse_jsonl_with_bad_line():
    data = b'{"a":1}\nnot json\n{"a":2}\n'
    r = parse_file("a.jsonl", data)
    assert r.fmt == "jsonl" and len(r.records) == 2 and r.malformed == 1


def test_json_non_object_items_counted_as_malformed():
    r = parse_file("a.json", b'[{"a":1}, 5, "x"]')
    assert len(r.records) == 1 and r.malformed == 2


@pytest.mark.parametrize("name", ["x.exe", "x.txt", "x", "x.csv.exe", "x.ps1"])
def test_rejects_bad_extensions(name):
    with pytest.raises(IngestError) as e:
        validate_upload(name, 10)
    assert e.value.status_code == 415


def test_evtx_gets_helpful_message():
    with pytest.raises(IngestError, match="evtx"):
        validate_upload("Security.evtx", 100)
    with pytest.raises(IngestError, match="evtx"):
        parse_file("renamed.csv", b"ElfFile\x00" + b"\x00" * 100)


def test_rejects_empty_and_oversize(monkeypatch):
    with pytest.raises(IngestError, match="empty"):
        validate_upload("a.csv", 0)
    monkeypatch.setenv("SENTINEL_MAX_UPLOAD_MB", "1")
    with pytest.raises(IngestError) as e:
        validate_upload("a.csv", 2 * 1024 * 1024)
    assert e.value.status_code == 413


@pytest.mark.parametrize("payload", [b"MZ\x90\x00" + b"A" * 50, b"\x7fELF" + b"A" * 50, b"PK\x03\x04" + b"A" * 50,
                                     b"%PDF-1.4 hello"])
def test_rejects_binary_content_disguised_as_csv(payload):
    with pytest.raises(IngestError):
        parse_file("totally_a_log.csv", payload)


def test_rejects_nul_bytes_and_empty_content():
    with pytest.raises(IngestError):
        parse_file("a.csv", b"a,b\n1,\x002\n")
    with pytest.raises(IngestError):
        parse_file("a.csv", b"   \n  \n")
    with pytest.raises(IngestError):
        parse_file("a.csv", b"Timestamp,EventID\n")
    with pytest.raises(IngestError):
        parse_file("a.json", b"[]")
    with pytest.raises(IngestError):
        parse_file("a.json", b"{broken")


def test_record_limit(monkeypatch):
    monkeypatch.setenv("SENTINEL_MAX_EVENTS", "100")
    data = b"Timestamp,EventID\n" + b"2026-03-14T10:00:00Z,4625\n" * 101
    with pytest.raises(IngestError, match="limit"):
        parse_file("a.csv", data)


def test_filename_sanitisation_blocks_paths():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("C:\\Users\\x\\logs;rm -rf.csv") == "logs_rm -rf.csv"
    assert sanitize_filename(None) == "upload"
    assert len(sanitize_filename("a" * 500 + ".csv")) <= 100


def test_deeply_nested_json_is_handled():
    payload = ("[" * 5000 + "]" * 5000).encode()
    with pytest.raises(IngestError):
        parse_file("a.json", payload)
    assert ingestion.config.ALLOWED_EXTENSIONS
