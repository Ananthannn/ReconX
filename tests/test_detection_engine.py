import json
from pathlib import Path

import pandas as pd
import pytest

from config import settings
from config.settings import DATA_DIR, SAMPLE_DATASET
from modules import detection_engine as de
from modules.log_processor import load_logs

GENERIC = DATA_DIR / "sample_generic_logs.csv"
DOWNLOADS = Path.home() / "Downloads"


def make_logs(rows):
    """rows: dicts with any of the standard columns; missing ones get neutral defaults."""
    defaults = dict(username="u", source_ip="1.1.1.1", device="svc", resource="", event_type="event", status="info", category="other", message="")
    df = pd.DataFrame([{**defaults, **r} for r in rows])
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df.sort_values("timestamp", kind="stable").reset_index(drop=True)


def at(minute, second=0, day=1, hour=10):
    return f"2025-01-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def failures(n, **kw):
    return [dict(timestamp=at(i), status="failed", category="failure", **kw) for i in range(n)]


def rules_of(alerts):
    return {a.rule for a in alerts}


# ---------- datasets ----------

def test_auth_sample_still_catches_the_known_patterns():
    alerts = de.detect_all(load_logs(SAMPLE_DATASET))
    by_rule = {r: {a.entity for a in alerts if a.rule == r} for r in rules_of(alerts)}
    assert {"bob", "carol"} <= by_rule["repeated_failure_burst"]
    assert "bob" in by_rule["failure_then_success"]  # carol's success is 2h later
    assert "dave" not in by_rule["failure_then_success"]
    assert {"bob", "alice"} <= by_rule["unusual_source"]  # new IP/device at 02:11 and 03:12
    assert "dave" not in by_rule["repeated_failure_burst"]  # only 4 failures, below the threshold of 5
    assert "erin" not in {a.username for a in alerts}  # benign noise stays quiet


def test_generic_sample_triggers_all_eight_rules():
    logs = load_logs(GENERIC)
    alerts, notes = de.detect_with_notes(logs)
    assert rules_of(alerts) == {
        "repeated_failure_burst", "activity_spike", "unusual_source", "failure_then_success",
        "repeated_resource_access", "unexpected_activity_time", "repeated_disconnection_restart", "event_sequence_anomaly",
    }
    assert notes == []


def test_severity_is_high_only_for_failure_then_success():
    alerts = de.detect_all(load_logs(GENERIC))
    assert {a.rule for a in alerts if a.severity == "high"} == {"failure_then_success"}


@pytest.mark.skipif(not (DOWNLOADS / "Linux_2k.log").exists(), reason="downloaded dataset not present")
def test_real_linux_log_gives_a_readable_number_of_alerts():
    alerts = de.detect_all(load_logs(DOWNLOADS / "Linux_2k.log"))
    assert "repeated_failure_burst" in rules_of(alerts)
    assert len(alerts) <= 8 * settings.MAX_ALERTS_PER_RULE


@pytest.mark.skipif(not (DOWNLOADS / "Android_2k.log").exists(), reason="downloaded dataset not present")
def test_real_android_log_finds_restarts_without_login_alerts():
    alerts, notes = de.detect_with_notes(load_logs(DOWNLOADS / "Android_2k.log"))
    assert "repeated_disconnection_restart" in rules_of(alerts)
    assert any("unexpected_activity_time skipped" in n for n in notes)


# ---------- rule 1 ----------

def test_failure_burst_fires_at_threshold_and_names_the_entity():
    (alert,) = de.detect_repeated_failure_burst(make_logs(failures(5, username="mal", source_ip="9.9.9.9", device="d")))
    assert alert.entity_type in {"username", "source_ip", "device"} and alert.evidence_total == 5
    assert len(alert.evidence) == 5 and alert.severity == "medium"


def test_failure_burst_below_threshold_or_outside_window_is_quiet():
    assert de.detect_repeated_failure_burst(make_logs(failures(4))) == []
    spread = [dict(timestamp=at(0, hour=10 + i), status="failed", category="failure") for i in range(5)]
    assert de.detect_repeated_failure_burst(make_logs(spread)) == []


def test_failure_burst_ignores_placeholder_entities_and_dedupes_overlap():
    quiet = failures(6, username="unknown", source_ip="unknown", device="unknown")
    assert de.detect_repeated_failure_burst(make_logs(quiet)) == []
    # the same six rows are visible through user, IP and device: only one alert survives
    assert len(de.detect_repeated_failure_burst(make_logs(failures(6)))) == 1


# ---------- rule 2 ----------

def spike_rows(spike_size):
    rows = [dict(timestamp=f"2025-01-01 {8 + i // 60:02d}:{i % 60:02d}:00", username="n") for i in range(60)]  # 1 event per minute
    rows += [dict(timestamp=at(30, i % 60, hour=14), username="n") for i in range(spike_size)]
    return make_logs(rows)


def test_activity_spike_detected_against_a_normal_rate():
    alerts, note = de.detect_activity_spike(spike_rows(60))
    assert note is None and any(a.entity_type == "all" and a.evidence_total >= 60 for a in alerts)


def test_small_bump_is_not_a_spike():
    assert de.detect_activity_spike(spike_rows(8))[0] == []


def test_spike_rule_is_skipped_without_enough_history():
    alerts, note = de.detect_activity_spike(make_logs([dict(timestamp=at(i)) for i in range(5)]))
    assert alerts == [] and "skipped" in note


# ---------- rule 3 ----------

def source_history(new_ip="6.6.6.6"):
    rows = [dict(timestamp=f"2025-01-0{1 + i // 3} 1{i % 3}:00:00", username="bob", source_ip="10.0.0.1") for i in range(12)]
    rows += [dict(timestamp="2025-01-06 10:00:00", username="bob", source_ip=new_ip)]
    return make_logs(rows)


def test_unusual_source_flags_a_new_ip_after_the_baseline():
    alerts, note = de.detect_unusual_source(source_history())
    assert note is None
    assert any(a.entity == "bob" and "6.6.6.6" in a.summary for a in alerts)


def test_known_source_is_not_flagged_and_short_baseline_is_skipped():
    assert [a for a in de.detect_unusual_source(source_history("10.0.0.1"))[0] if "ip" in a.summary.lower()] == []
    alerts, note = de.detect_unusual_source(make_logs([dict(timestamp=at(i, day=1 + i)) for i in range(4)]))
    assert alerts == [] and "skipped" in note


# ---------- rule 4 ----------

def test_failure_then_success_is_high_and_includes_the_success():
    rows = failures(3, username="x") + [dict(timestamp=at(10), username="x", status="success", category="success")]
    (alert,) = de.detect_failure_then_success(make_logs(rows))
    assert alert.severity == "high" and alert.evidence[-1]["status"] == "success"


def test_success_without_failures_or_too_late_is_quiet():
    assert de.detect_failure_then_success(make_logs([dict(timestamp=at(0), status="success")])) == []
    late = failures(3) + [dict(timestamp=at(0, hour=12), status="success")]
    assert de.detect_failure_then_success(make_logs(late)) == []


# ---------- rule 5 ----------

def test_repeated_resource_access_needs_many_hits_on_one_resource():
    hits = [dict(timestamp=at(i // 6, (i % 6) * 10), resource="/api/export") for i in range(20)]
    (alert, *_), note = de.detect_repeated_resource_access(make_logs(hits))
    assert note is None and "/api/export" in alert.summary
    few = [dict(timestamp=at(i), resource="/x") for i in range(5)]
    assert de.detect_repeated_resource_access(make_logs(few))[0] == []


def test_resource_rule_is_skipped_without_resources():
    alerts, note = de.detect_repeated_resource_access(make_logs([dict(timestamp=at(0))]))
    assert alerts == [] and "skipped" in note


# ---------- rule 6 ----------

def daily(hours, days=(1, 2, 3), who="amy"):
    return [dict(timestamp=f"2025-01-{d:02d} {h:02d}:{m:02d}:00", username=who, source_ip="2.2.2.2") for d in days for h in hours for m in (0, 20, 40)]


def test_activity_far_from_usual_hours_is_flagged():
    rows = daily(range(9, 17)) + [dict(timestamp="2025-01-03 03:10:00", username="amy", source_ip="2.2.2.2")]
    alerts, note = de.detect_unexpected_activity_time(make_logs(rows))
    assert note is None and any("03" in str(a.evidence[0]["timestamp"]) or a.evidence_total == 1 for a in alerts)
    assert all(a.severity == "medium" for a in alerts)


def test_usual_hours_and_short_logs_do_not_alert():
    assert de.detect_unexpected_activity_time(make_logs(daily(range(9, 17))))[0] == []
    alerts, note = de.detect_unexpected_activity_time(make_logs(daily(range(9, 17), days=(1,))))
    assert alerts == [] and "fewer than" in note


# ---------- rule 7 ----------

def test_repeated_restarts_are_detected_per_service():
    rows = [dict(timestamp=at(i), device="payments", category="crash") for i in range(3)]
    (alert,) = de.detect_repeated_disconnection_restart(make_logs(rows))
    assert alert.entity == "payments" and alert.evidence_total == 3


def test_two_restarts_or_other_categories_are_quiet():
    assert de.detect_repeated_disconnection_restart(make_logs([dict(timestamp=at(i), category="crash") for i in range(2)])) == []
    assert de.detect_repeated_disconnection_restart(make_logs([dict(timestamp=at(i), category="success") for i in range(6)])) == []


# ---------- rule 8 ----------

def test_sequence_must_happen_in_order_inside_the_window():
    in_order = [dict(timestamp=at(0), username="dave", category="denied"), dict(timestamp=at(2), username="dave", category="privilege"), dict(timestamp=at(4), username="dave", category="success")]
    assert any("denied_then_privilege" in a.summary for a in de.detect_event_sequence(make_logs(in_order)))
    wrong_order = [in_order[2], in_order[1], in_order[0]]
    for r, minute in zip(wrong_order, (0, 2, 4)):
        r["timestamp"] = at(minute)
    assert de.detect_event_sequence(make_logs(wrong_order)) == []
    too_slow = [{**in_order[0]}, {**in_order[1], "timestamp": at(0, hour=11)}, {**in_order[2], "timestamp": at(0, hour=12)}]
    assert de.detect_event_sequence(make_logs(too_slow)) == []


# ---------- incidents, serialization, edge cases ----------

def test_alerts_sharing_a_user_and_time_become_one_incident():
    alerts = de.detect_all(load_logs(GENERIC))
    incidents = de.group_incidents(alerts)
    bob = next(i for i in incidents if "user:bob" in i.entities and "failure_then_success" in i.rules)
    assert {"repeated_failure_burst", "failure_then_success"} <= set(bob.rules)
    assert bob.severity == "high" and bob.id.startswith("INC-")
    assert len(incidents) < len(alerts)


def test_unrelated_alerts_stay_separate_incidents():
    rows = failures(5, username="a", source_ip="1.1.1.1") + [{**r, "timestamp": r["timestamp"].replace("-01 10", "-05 10"), "username": "b", "source_ip": "2.2.2.2"} for r in failures(5, username="b", source_ip="2.2.2.2")]
    assert len(de.group_incidents(de.detect_all(make_logs(rows)))) == 2


def test_incidents_can_be_rebuilt_from_stored_alert_dicts():
    alerts = de.detect_all(load_logs(GENERIC))
    stored = json.loads(json.dumps([a.to_dict() for a in alerts]))
    assert [i.id for i in de.group_incidents(stored)] == [i.id for i in de.group_incidents(alerts)]


def test_old_style_stored_alerts_without_new_fields_still_group():
    old = [{"rule": "repeated_failed_logins", "severity": "medium", "username": "bob", "source_ip": "1.1.1.1", "summary": "x",
            "first_seen": "2025-01-01 10:00:00", "last_seen": "2025-01-01 10:01:00", "evidence": []}]
    assert len(de.group_incidents(old)) == 1


def test_alerts_serialize_and_empty_input_is_quiet():
    json.dumps([a.to_dict() for a in de.detect_all(load_logs(GENERIC))])
    assert de.detect_all(make_logs([dict(timestamp=at(0))]).iloc[0:0]) == []


def test_rule_with_too_many_alerts_is_capped_with_a_note(monkeypatch):
    monkeypatch.setattr(settings, "MAX_ALERTS_PER_RULE", 2)
    rows = []
    for k in range(4):  # four different attackers on four different days
        rows += [dict(timestamp=f"2025-01-0{k + 1} 10:0{i}:00", username=f"u{k}", source_ip=f"9.9.9.{k}", device=f"d{k}", status="failed", category="failure") for i in range(5)]
    alerts, notes = de.detect_with_notes(make_logs(rows))
    assert sum(a.rule == "repeated_failure_burst" for a in alerts) == 2
    assert any("repeated_failure_burst" in n and "showing the first 2" in n for n in notes)
