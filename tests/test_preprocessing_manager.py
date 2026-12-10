import pandas as pd
import pytest

from agents.data_preprocessor import PreprocessingReport
from modules import log_processor as lp
from modules import preprocessing_manager as pm

RAW = pd.DataFrame(
    {
        "timestamp": ["2025-01-01 10:00:00", "2025-01-01 10:00:05"],
        "who": ["bob", "bob"],
        "result": ["fail", "ok"],
        "weird": ["x", "y"],
    }
)


def report(**kw):
    return PreprocessingReport(log_type="test log", summary="s", **kw)


def patch_ai(monkeypatch, rep=None, exc=None):
    def fake(profile, llm=None):
        if exc:
            raise exc
        return rep

    monkeypatch.setattr(pm, "_ask_ai", fake)


def test_ai_column_choices_are_used(monkeypatch):
    patch_ai(monkeypatch, report(timestamp_column="timestamp", username_column="who", status_column="result"))
    mapping, rep, notes = pm.preprocess(RAW)
    assert (mapping["timestamp"], mapping["username"], mapping["status"]) == ("timestamp", "who", "result")
    assert rep.log_type == "test log" and notes == []


def test_invented_column_is_ignored_with_a_note(monkeypatch):
    patch_ai(monkeypatch, report(timestamp_column="timestamp", status_column="result", username_column="made_up_col"))
    mapping, _, notes = pm.preprocess(RAW)
    assert mapping["username"] is None  # the invented column was not used
    assert any("made_up_col" in n for n in notes)


def test_ai_down_falls_back_to_rule_based(monkeypatch):
    patch_ai(monkeypatch, exc=ConnectionError("refused"))
    mapping, rep, notes = pm.preprocess(RAW)
    assert rep is None and mapping["timestamp"] == "timestamp"
    assert any("unavailable" in n for n in notes)


def test_bad_ai_mapping_that_fails_validation_falls_back(monkeypatch):
    # the AI picks a non-time column as timestamp; Python validation rejects it
    patch_ai(monkeypatch, report(timestamp_column="weird", status_column="result"))
    mapping, _, notes = pm.preprocess(RAW)
    assert mapping["timestamp"] == "timestamp"
    assert any("fewer usable events" in n for n in notes)


def test_unusable_data_still_raises_when_ai_is_down(monkeypatch):
    patch_ai(monkeypatch, exc=ConnectionError("refused"))
    with pytest.raises(lp.LogError):
        pm.preprocess(pd.DataFrame({"a": ["1"], "b": ["2"]}))


def test_ai_mapping_that_makes_data_less_usable_is_rejected(monkeypatch):
    # syslog-like file: rule-based reading of the message finds failures; the AI wrongly calls EventId the status
    raw = pd.DataFrame(
        {
            "Month": ["Jun", "Jun"], "Date": ["14", "14"], "Time": ["02:10:01", "02:10:02"], "EventId": ["E16", "E16"],
            "Content": ["authentication failure; rhost=1.2.3.4 user=root", "authentication failure; rhost=1.2.3.4 user=root"],
        }
    )
    patch_ai(monkeypatch, report(status_column="EventId", message_column="Content"))
    mapping, _, notes = pm.preprocess(raw)
    assert mapping["status"] is None
    assert any("fewer usable events" in n for n in notes)
    assert lp.normalize_logs(raw, mapping)["status"].eq("failed").all()
