import json

import pytest

from app.normalisation import (clean_ip, clean_username, normalise_record, normalise_records,
                               normalise_timestamp)


@pytest.mark.parametrize("raw,expected", [
    ("2026-03-14T10:42:10Z", "2026-03-14T10:42:10.000Z"),
    ("2026-03-14T10:42:10.123Z", "2026-03-14T10:42:10.123Z"),
    ("2026-03-14 10:42:10.1234567", "2026-03-14T10:42:10.123Z"),  # Windows 7-digit fractions
    ("2026-03-14T10:42:10+02:00", "2026-03-14T08:42:10.000Z"),  # converted to UTC
    ("2026-03-14T10:42:10-0500", "2026-03-14T15:42:10.000Z"),  # offset without colon
    ("03/14/2026 10:42:10 AM", "2026-03-14T10:42:10.000Z"),
    ("03/14/2026 10:42:10 PM", "2026-03-14T22:42:10.000Z"),
    ("14/03/2026 22:42:10", "2026-03-14T22:42:10.000Z"),  # day-first fallback (14 cannot be a month)
    ("1773484930", "2026-03-14T10:42:10.000Z"),  # epoch seconds
    ("1773484930000", "2026-03-14T10:42:10.000Z"),  # epoch milliseconds
    (1773484930, "2026-03-14T10:42:10.000Z"),
])
def test_timestamp_formats(raw, expected):
    r = normalise_timestamp(raw)
    assert r.error is None and r.value == expected


def test_naive_timestamps_are_flagged_as_assumed_utc():
    assert normalise_timestamp("2026-03-14 10:00:00").note == "assumed_utc"
    assert normalise_timestamp("2026-03-14T10:00:00Z").note is None


def test_ambiguous_dates_are_flagged():
    assert normalise_timestamp("03/04/2026 10:00:00 AM").note == "ambiguous_date"


@pytest.mark.parametrize("raw,err", [(None, "missing_timestamp"), ("", "missing_timestamp"), ("-", "missing_timestamp"),
                                     ("not a date", "invalid_timestamp"), ("2026-13-45T99:99:99", "invalid_timestamp"),
                                     ("0001-01-01T00:00:00Z", "invalid_timestamp"), (True, "invalid_timestamp")])
def test_invalid_timestamps(raw, err):
    assert normalise_timestamp(raw).error == err


def test_timestamps_sort_lexicographically_after_normalisation():
    a = normalise_timestamp("2026-03-14T09:59:59+00:00").value
    b = normalise_timestamp("03/14/2026 10:00:00 AM").value
    assert a < b


def test_failed_logon_mapping_uses_target_account():
    r = normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": "4625", "Computer": "srv-1",
                          "SubjectUserName": "SRV-1$", "TargetUserName": "CORP\\JSmith", "IpAddress": "203.0.113.9"})
    e = r.event
    assert e["username"] == "jsmith" and e["source_ip"] == "203.0.113.9" and e["hostname"] == "SRV-1"
    assert e["event_type"] == "Logon Failure" and e["status"] == "Failure" and e["base_severity"] == "low"


def test_account_created_mapping():
    e = normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": 4720, "Computer": "DC",
                          "SubjectUserName": "administrator", "TargetUserName": "newuser"}).event
    assert e["username"] == "administrator" and e["target_user"] == "newuser" and e["event_type"] == "Account Created"


def test_group_member_added_mapping_extracts_cn_and_group():
    e = normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": 4732, "Computer": "DC",
                          "SubjectUserName": "administrator", "TargetUserName": "Administrators",
                          "MemberName": "CN=svc_backup2,CN=Users,DC=lab,DC=local"}).event
    assert e["group_name"] == "administrators" and e["target_user"] == "svc_backup2" and e["username"] == "administrator"


def test_sysmon_process_creation_mapping():
    e = normalise_record({"UtcTime": "2026-03-14 10:38:21.482", "EventID": 1, "Computer": "ws-1",
                          "User": "LAB\\jsmith", "Image": "C:\\Windows\\System32\\cmd.exe",
                          "ParentImage": "C:\\Program Files\\WINWORD.EXE", "CommandLine": "cmd.exe /c whoami"}).event
    assert (e["process_name"], e["parent_process"], e["username"]) == ("cmd.exe", "WINWORD.EXE", "jsmith")
    assert e["event_type"] == "Process Creation" and e["command_line"] == "cmd.exe /c whoami"


def test_nested_json_records_are_flattened():
    e = normalise_record({"@timestamp": "2026-03-14T10:00:00Z", "winlog": {"event_id": 4625, "computer_name": "h1",
                          "event_data": {"TargetUserName": "bob", "IpAddress": "10.1.1.1"}}}).event
    assert e["event_id"] == 4625 and e["username"] == "bob" and e["hostname"] == "H1"


def test_simple_custom_schema_and_unknown_event_ids():
    e = normalise_record({"time": "2026-03-14 10:00:00", "id": 1, "EventID": "9999", "user": "x",
                          "action": "Custom thing", "source ip": "10.0.0.1"}).event
    assert e["event_type"] == "Custom thing" and e["source_ip"] == "10.0.0.1" and e["username"] == "x"
    e2 = normalise_record({"time": "2026-03-14 10:00:00", "EventID": "9998"}).event
    assert e2["event_type"] == "Event 9998"


def test_missing_required_fields_are_rejected():
    assert normalise_record({"EventID": 4625}).errors == ["missing_timestamp"]
    assert normalise_record({"TimeCreated": "2026-03-14T10:00:00Z"}).errors == ["missing_event_id"]
    assert normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": "abc"}).errors == ["invalid_event_id"]
    assert normalise_record({"TimeCreated": "garbage", "EventID": 1}).errors == ["invalid_timestamp"]


def test_invalid_ip_is_nulled_with_warning_but_record_kept():
    r = normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": 4625, "IpAddress": "999.1.1.1"})
    assert r.event["source_ip"] is None and "invalid_source_ip" in r.warnings


@pytest.mark.parametrize("raw,expected", [("-", None), ("10.0.0.1:5555", "10.0.0.1"), ("::ffff:10.0.0.2", "10.0.0.2"),
                                          ("::1", "::1"), ("[2001:db8::1]", "2001:db8::1")])
def test_ip_cleaning(raw, expected):
    assert clean_ip(raw)[0] == expected


def test_username_cleaning():
    assert clean_username("CORP\\Admin") == "admin"
    assert clean_username("-") is None
    assert clean_username("S-1-5-21-123-500") == "S-1-5-21-123-500"
    assert clean_username("CN=Bob,CN=Users,DC=x") == "bob"


def test_original_record_is_preserved_in_raw():
    original = {"TimeCreated": "2026-03-14T10:00:00Z", "EventID": 4625, "Weird": "<script>alert(1)</script>"}
    e = normalise_record(original).event
    assert json.loads(e["raw"]) == original  # untouched; escaping is the UI's job


def test_control_characters_are_stripped_from_fields():
    e = normalise_record({"TimeCreated": "2026-03-14T10:00:00Z", "EventID": 4625, "TargetUserName": "bo\x07b"}).event
    assert e["username"] == "bob"


def test_dataset_report_counts_and_ordering():
    recs = [(2, {"TimeCreated": "2026-03-14T10:00:05Z", "EventID": 4624, "TargetUserName": "a"}),
            (3, {"TimeCreated": "bad", "EventID": 4624}),
            (4, {"TimeCreated": "2026-03-14T10:00:01Z", "EventID": 4625, "TargetUserName": "a", "IpAddress": "10.0.0.1"}),
            (5, {"TimeCreated": "2026-03-14T10:00:01Z", "EventID": 4625, "TargetUserName": "a", "IpAddress": "10.0.0.1"})]
    out = normalise_records(recs, malformed=2)
    rep = out.report
    assert rep["valid_records"] == 3 and rep["rejected_records"] == 3 and rep["total_records"] == 6
    assert rep["rejection_reasons"] == {"invalid_timestamp": 1}
    assert rep["duplicate_records"] == 1 and rep["missing_fields"]["source_ip"] == 1
    assert [e["ts"] for e in out.events] == sorted(e["ts"] for e in out.events)
    assert rep["warnings"] == {}  # all timestamps carried a Z
    assert rep["field_mapping"]["timestamp"] == "TimeCreated"
