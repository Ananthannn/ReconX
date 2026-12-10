"""End to end: CSV -> detection -> (mocked) agents -> database -> read back."""

from modules import database_manager as db
from modules import investigation_manager as im
from modules.detection_engine import detect_all
from modules.log_processor import load_logs
from config.settings import SAMPLE_DATASET
from tests.test_investigation_manager import ADVICE, RISK, THREAT, fake_llm
from types import SimpleNamespace


def test_full_workflow(monkeypatch):
    out = SimpleNamespace(tasks_output=[SimpleNamespace(pydantic=p) for p in (THREAT, RISK, ADVICE)])
    monkeypatch.setattr(im.Crew, "kickoff", lambda self, inputs=None: out)

    logs = load_logs(SAMPLE_DATASET)
    alerts = detect_all(logs)
    result = im.run_investigation(alerts, llm=fake_llm())
    new_id = db.save_investigation(len(logs), alerts, result)

    stored = db.get_investigation(new_id)
    assert stored["logs_analyzed"] == len(logs) == 55
    assert len(stored["alerts"]) == len(alerts) > 0
    assert stored["risk"]["risk_level"] == "High"
