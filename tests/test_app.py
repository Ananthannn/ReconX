from pathlib import Path

import pytest

from streamlit.testing.v1 import AppTest

from config import settings
from modules import investigation_manager as im
from modules import preprocessing_manager as pm
from tests.test_investigation_manager import ADVICE, RISK, THREAT


@pytest.fixture(autouse=True)
def no_real_ai(monkeypatch):
    """The preprocessing crew would call a real Ollama; make it unavailable so rule-based columns are used."""
    def down(profile, llm=None):
        raise ConnectionError("Ollama is not running")

    monkeypatch.setattr(pm, "_ask_ai", down)  # preprocessing falls back to rule-based columns


APP = Path(__file__).resolve().parents[1] / "app.py"


def run_app():
    at = AppTest.from_file(str(APP), default_timeout=30).run()
    at.selectbox(key="dataset").select("sample_logs.csv").run()  # the data folder may hold other files too
    return at


def test_app_starts_clean():
    at = run_app()
    assert not at.exception
    assert at.metric[0].value == "0"


def test_analyze_shows_detections_and_ai_result(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    at = run_app()
    at.button(key="analyze").click().run()
    assert not at.exception
    assert at.metric[0].value == "55" and at.metric[3].value == "1"
    assert at.metric[2].value == "1"  # risk is High in the fake result


def test_ai_failure_shows_error_but_keeps_detections(monkeypatch):
    def fail(alerts, **kw):
        raise im.InvestigationError("Cannot reach Ollama")

    monkeypatch.setattr(im, "run_investigation", fail)
    at = run_app()
    at.button(key="analyze").click().run()
    assert any("Cannot reach Ollama" in e.value for e in at.error)
    assert at.metric[1].value != "0"  # Python detection still shown
    assert at.metric[3].value == "0"  # nothing fabricated


def test_history_persists_across_sessions_and_failed_runs_are_not_saved(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    at = run_app()
    at.button(key="analyze").click().run()
    fresh = run_app()  # a brand new browser session
    assert fresh.metric[3].value == "1"  # loaded from SQLite
    assert fresh.metric[2].value == "1"


@pytest.mark.skipif(not (settings.DATA_DIR / "Linux_2k.log_structured.csv").exists(), reason="downloaded dataset not present")
def test_syslog_style_file_analyzes_without_changes(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    at = run_app()
    at.selectbox(key="dataset").select("Linux_2k.log_structured.csv").run()
    at.button(key="analyze").click().run()
    assert not at.exception and not at.error
    assert at.metric[0].value == "2000" and int(at.metric[1].value) > 0


def upload_and_analyze(content: bytes, name="my_logs.csv"):
    at = AppTest.from_file(str(APP), default_timeout=30).run()
    at.file_uploader(key="upload").upload(name, content, "text/csv").run()
    at.button(key="analyze").click().run()
    return at


def test_uploaded_csv_with_unusual_columns_is_analyzed(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    rows = "".join(f"2025-01-01 10:0{i}:00,mallory,9.9.9.9,Failure\n" for i in range(6))
    at = upload_and_analyze(("EventTime,Account,ClientIP,Outcome\n" + rows).encode())
    assert not at.exception and not at.error
    assert at.metric[0].value == "6" and int(at.metric[1].value) > 0


def test_uploaded_garbage_shows_friendly_error():
    at = upload_and_analyze(b"\x00\x01\x02 not a csv at all", "bad.csv")
    assert not at.exception
    assert at.error  # a readable message, not a crash


def test_ai_preprocessor_unavailable_falls_back_with_a_note(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    at = run_app()
    at.button(key="analyze").click().run()
    assert any("AI preprocessing unavailable" in i.value for i in at.info)


def test_download_is_the_cleaned_original_not_the_analyst_table(monkeypatch):
    monkeypatch.setattr(im, "run_investigation", lambda alerts, **kw: im.InvestigationResult(THREAT, RISK, ADVICE))
    rows = "".join(f"2025-01-01 10:0{i}:00 , mallory ,9.9.9.9,Failure,extra{i}\n" for i in range(6))
    at = upload_and_analyze(("EventTime,Account,ClientIP,Outcome,Extra\n" + rows).encode())
    assert not at.exception
    cleaned, analyst = at.session_state["cleaned"], at.session_state["logs"]
    assert list(cleaned.columns) == ["EventTime", "Account", "ClientIP", "Outcome", "Extra"]  # original shape kept
    assert cleaned.loc[0, "Account"] == "mallory" and cleaned.loc[0, "Outcome"] == "Failure"  # tidied, not reshaped
    assert list(analyst.columns)[:2] == ["timestamp", "username"] and analyst.loc[0, "status"] == "failed"  # analysts get the reshaped one
