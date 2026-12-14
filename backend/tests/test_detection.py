"""Rule logic, severity classification and duplicate handling."""
import pytest

from app.detection import DetectionConfig, config_from_dict, run_detection
from app.detection import rules as R

CFG = DetectionConfig()  # threshold 5 in 5 min, high at 8, follow-up 10 min


def alerts_for(build, rule_id=None, cfg=CFG):
    res = run_detection(build.events, cfg)
    return [a for a in res.alerts if rule_id is None or a["rule_id"] == rule_id]


# ------------------------------------------------------------- R001 -------- #
def test_below_threshold_does_not_alert(build):
    for i in range(4):
        build.fail(i * 10)
    assert alerts_for(build, "R001") == []


def test_threshold_boundary_alerts_medium(build):
    for i in range(5):
        build.fail(i * 10)
    (a,) = alerts_for(build, "R001")
    assert a["severity"] == "medium" and len(a["event_ids"]) == 5
    assert a["title"] == "Repeated Failed Login Attempts"
    assert a["username"] == "alice" and a["source_ip"] == "203.0.113.5"
    assert a["metrics"]["peak_in_window"] == 5 and a["metrics"]["window_minutes"] == 5


def test_failures_spread_beyond_window_do_not_alert(build):
    for i in range(6):
        build.fail(i * 120)  # one every 2 minutes: max 3 in any 5-minute window
    assert alerts_for(build, "R001") == []


def test_high_severity_at_high_count(build):
    for i in range(8):
        build.fail(i * 15)
    (a,) = alerts_for(build, "R001")
    assert a["severity"] == "high" and "8 failures" in a["severity_reason"]


def test_sustained_attack_is_one_merged_alert(build):
    for i in range(30):
        build.fail(i * 60)  # 30 failures over 29 minutes, always >=5 per window
    (a,) = alerts_for(build, "R001")
    assert len(a["event_ids"]) == 30


def test_two_separate_bursts_are_two_alerts(build):
    for i in range(5):
        build.fail(i * 10)
    for i in range(5):
        build.fail(7200 + i * 10)
    assert len(alerts_for(build, "R001")) == 2


def test_password_spraying_pattern_is_high(build):
    for i, user in enumerate(["a", "b", "c", "d", "e", "f"]):
        build.fail(i * 20, user=user, ip="198.51.100.9")
        build.fail(i * 20 + 5, user=user, ip="198.51.100.9")
    (a,) = alerts_for(build, "R001")
    assert a["severity"] == "high" and "password spraying" in a["severity_reason"]
    assert "Multiple Accounts" in a["title"]


def test_account_and_source_views_of_same_events_give_one_alert(build):
    """Duplicate handling: same 6 events grouped by account AND by IP -> one alert."""
    for i in range(6):
        build.fail(i * 10)
    assert len(alerts_for(build, "R001")) == 1


def test_missing_ip_still_detected_by_account(build):
    for i in range(5):
        build.fail(i * 10, ip=None)
    (a,) = alerts_for(build, "R001")
    assert a["source_ip"] is None


def test_different_accounts_each_below_threshold_from_different_ips_no_alert(build):
    for i in range(10):
        build.fail(i * 5, user=f"user{i}", ip=f"10.0.0.{i}")
    assert alerts_for(build, "R001") == []


def test_threshold_is_configurable(build):
    for i in range(3):
        build.fail(i * 10)
    assert alerts_for(build, "R001") == []
    cfg = config_from_dict({"failed_login_threshold": 3})
    assert len(alerts_for(build, "R001", cfg)) == 1


@pytest.mark.parametrize("kind,count,accounts,expected", [
    ("account", 5, 1, "medium"), ("account", 7, 1, "medium"), ("account", 8, 1, "high"),
    ("source", 5, 2, "medium"), ("source", 5, 3, "high"), ("source", 12, 1, "high")])
def test_failed_login_severity_classification(kind, count, accounts, expected):
    sev, reason = R.classify_failed_login_severity(kind, count, accounts, CFG)
    assert sev == expected and reason


# ------------------------------------------------------------- R002 -------- #
def test_success_after_failures_same_ip_is_high(build):
    for i in range(6):
        build.fail(i * 10)
    build.ok(120)
    (a,) = alerts_for(build, "R002")
    assert a["severity"] == "high" and len(a["event_ids"]) == 7
    assert a["metrics"]["same_source"] is True


def test_success_from_different_ip_is_medium(build):
    for i in range(6):
        build.fail(i * 10)
    build.ok(120, ip="192.168.1.9")
    (a,) = alerts_for(build, "R002")
    assert a["severity"] == "medium" and a["metrics"]["same_source"] is False


def test_success_without_ip_is_medium_and_uncorrelated(build):
    for i in range(6):
        build.fail(i * 10, ip=None)
    build.ok(120, ip=None)
    (a,) = alerts_for(build, "R002")
    assert a["severity"] == "medium" and a["metrics"]["same_source"] is None


def test_success_outside_followup_window_no_alert(build):
    for i in range(6):
        build.fail(i * 10)
    build.ok(50 + 11 * 60)  # 11 minutes after last failure (window is 10)
    assert alerts_for(build, "R002") == []


def test_success_before_failures_or_other_user_no_alert(build):
    build.ok(0)
    for i in range(6):
        build.fail(100 + i * 10)
    build.ok(200, user="bob")
    assert alerts_for(build, "R002") == []


def test_no_success_alert_without_failure_burst(build):
    build.fail(0)
    build.ok(30)
    assert alerts_for(build) == []


def test_each_success_only_alerts_once(build):
    for i in range(6):
        build.fail(i * 10)
    build.ok(120)
    assert len(alerts_for(build, "R002")) == 1


@pytest.mark.parametrize("same,sev", [(True, "high"), (False, "medium"), (None, "medium")])
def test_success_after_failure_severity_classification(same, sev):
    assert R.classify_success_after_failure_severity(same)[0] == sev


# ------------------------------------------------------------- R003 -------- #
def test_benign_processes_do_not_alert(build):
    build.proc(0, "chrome.exe", "chrome.exe --type=renderer")
    build.proc(5, "svchost.exe", "svchost.exe -k netsvcs -p")
    build.proc(9, "powershell.exe", "powershell.exe Get-Date", parent="explorer.exe")
    assert alerts_for(build, "R003") == []


def test_watchlist_name_only_is_medium_and_not_called_malware(build):
    build.proc(0, "Mimikatz.exe", "mimikatz.exe")
    (a,) = alerts_for(build, "R003")
    assert a["severity"] == "medium" and a["title"].endswith("Mimikatz.exe")
    assert "does NOT prove malware" in a["explanation"]


def test_low_severity_watchlist_entry(build):
    build.proc(0, "PsExec.exe", "PsExec.exe \\\\host cmd")
    assert alerts_for(build, "R003")[0]["severity"] == "low"


def test_encoded_powershell_from_office_is_high(build):
    build.proc(0, "powershell.exe", "powershell.exe -NoP -W Hidden -enc " + "A" * 40, parent="WINWORD.EXE")
    (a,) = alerts_for(build, "R003")
    assert a["severity"] == "high"
    labels = [i["label"] for i in a["metrics"]["indicators"]]
    assert any("encoded" in l.lower() for l in labels) and any("Office" in l for l in labels)


def test_two_medium_indicators_raise_to_high(build):
    build.proc(0, "powershell.exe", "powershell.exe -W Hidden -enc " + "B" * 30)
    (a,) = alerts_for(build, "R003")
    assert a["severity"] == "high" and "raised" in a["severity_reason"]


def test_single_medium_indicator_stays_medium(build):
    build.proc(0, "certutil.exe", "certutil.exe -urlcache -f http://x/a.txt a.txt")
    assert alerts_for(build, "R003")[0]["severity"] == "medium"


def test_shadow_copy_deletion_is_high(build):
    build.proc(0, "vssadmin.exe", "vssadmin.exe delete shadows /all /quiet")
    assert alerts_for(build, "R003")[0]["severity"] == "high"


def test_repeated_identical_activity_is_grouped(build):
    build.proc(0, "certutil.exe", "certutil.exe -urlcache -f http://x/a.txt a.txt")
    build.proc(60, "certutil.exe", "certutil.exe -urlcache -f http://x/a.txt a.txt")
    build.proc(3600, "certutil.exe", "certutil.exe -urlcache -f http://x/a.txt a.txt")  # outside 10-minute gap
    alerts = alerts_for(build, "R003")
    assert sorted(len(a["event_ids"]) for a in alerts) == [1, 2]


def test_custom_watchlist_and_pattern(build):
    build.proc(0, "mytool.exe", "mytool.exe --dangerous-flag")
    assert alerts_for(build, "R003") == []
    cfg = config_from_dict({"suspicious_processes": [{"name": "MyTool.exe", "severity": "high"}]})
    assert alerts_for(build, "R003", cfg)[0]["severity"] == "high"
    cfg = config_from_dict({"command_patterns": [{"regex": "--dangerous-flag", "severity": "medium", "name": "flag"}]})
    assert alerts_for(build, "R003", cfg)[0]["severity"] == "medium"


@pytest.mark.parametrize("sevs,expected", [(["low"], "low"), (["medium"], "medium"), (["high"], "high"),
                                           (["low", "medium"], "high"), (["low", "low"], "low")])
def test_process_severity_classification(sevs, expected):
    inds = [{"id": f"{s}{i}" if i else s, "severity": s} for i, s in enumerate(sevs)]
    # distinct ids -> counted as independent indicators (second 'low' gets another id)
    assert R.classify_process_severity(inds)[0] in {expected, "medium"} if sevs == ["low", "low"] else \
        R.classify_process_severity(inds)[0] == expected


# ------------------------------------------------------------- R004 -------- #
def test_account_creation_alone_is_medium(build):
    build.add(0, 4720, username="administrator", target_user="newuser", event_type="Account Created")
    (a,) = alerts_for(build, "R004")
    assert a["severity"] == "medium" and a["title"] == "New User Account Created"


def test_privileged_group_add_is_high_and_other_groups_ignored(build):
    build.add(0, 4732, username="admin", target_user="bob", group_name="administrators", event_type="Group Member Added (Local)")
    build.add(10, 4732, username="admin", target_user="carol", group_name="remote desktop users", event_type="Group Member Added (Local)")
    (a,) = alerts_for(build, "R004")
    assert a["severity"] == "high" and "bob" in a["evidence"][0]


def test_created_then_promoted_is_one_correlated_alert(build):
    build.add(0, 4720, username="admin", target_user="svc2", event_type="Account Created")
    build.add(120, 4732, username="admin", target_user="svc2", group_name="administrators", event_type="Group Member Added (Local)")
    alerts = alerts_for(build, "R004")
    assert len(alerts) == 1  # the two individual alerts are suppressed
    assert alerts[0]["title"] == "New Account Added to Privileged Group" and alerts[0]["severity"] == "high"
    assert len(alerts[0]["event_ids"]) == 2


def test_promotion_after_correlation_window_is_two_alerts(build):
    build.add(0, 4720, username="admin", target_user="svc2", event_type="Account Created")
    build.add(31 * 60, 4732, username="admin", target_user="svc2", group_name="administrators", event_type="Group Member Added (Local)")
    assert len(alerts_for(build, "R004")) == 2


# ---------------------------------------------------------- engine --------- #
def test_engine_is_deterministic_and_idempotent(build):
    for i in range(9):
        build.fail(i * 10)
    build.ok(150)
    build.proc(200, "mimikatz.exe", "mimikatz.exe")
    first = run_detection(build.events)
    second = run_detection(build.events)
    assert [a["fingerprint"] for a in first.alerts] == [a["fingerprint"] for a in second.alerts]
    assert first.stats["alerts"] == 3


def test_dedupe_alerts_collapses_identical_fingerprints_keeping_higher_severity():
    from app.detection.engine import dedupe_alerts
    a = {"fingerprint": "x", "severity": "medium"}
    b = {"fingerprint": "x", "severity": "high"}
    assert dedupe_alerts([a, b]) == [b]


def test_engine_does_not_mutate_input_events(build):
    build.fail(0)
    run_detection(build.events)
    assert "_dt" not in build.events[0]


def test_every_alert_documents_its_evidence(build):
    for i in range(6):
        build.fail(i * 10)
    build.ok(100)
    for a in run_detection(build.events).alerts:
        assert a["event_ids"] and a["evidence"] and a["severity_reason"] and a["explanation"]
        assert a["recommendations"] and a["first_ts"] <= a["last_ts"] and a["fingerprint"]


# -------------------------------------------------------- config ----------- #
def test_config_validation():
    with pytest.raises(ValueError):
        config_from_dict({"failed_login_threshold": 0})
    with pytest.raises(ValueError):
        config_from_dict({"failed_login_threshold": "5"})
    with pytest.raises(ValueError):
        config_from_dict({"failed_login_threshold": 10, "failed_login_high_count": 5})
    with pytest.raises(ValueError):
        config_from_dict({"command_patterns": [{"regex": "(unclosed", "severity": "low"}]})
    with pytest.raises(ValueError):
        config_from_dict({"command_patterns": [{"regex": "x" * 301}]})
    with pytest.raises(ValueError):
        config_from_dict({"suspicious_processes": [{"name": "a.exe", "severity": "critical"}]})
    with pytest.raises(ValueError):
        config_from_dict({"privileged_groups": "administrators"})
    assert config_from_dict({"unknown": 1}).failed_login_threshold == 5
