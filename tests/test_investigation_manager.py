from types import SimpleNamespace

import pytest

from agents.risk_analyst import RiskAssessment
from agents.security_advisor import SecurityAdvice
from agents.threat_investigator import ThreatReport
from config.settings import SAMPLE_DATASET
from modules import investigation_manager as im
from modules.detection_engine import detect_all
from modules.log_processor import load_logs

THREAT = ThreatReport(summary="Brute force on bob", attack_patterns=["brute force"], evidence=["6 failures"])
RISK = RiskAssessment(risk_level="High", reasoning="Success after failures", possible_impact="Account takeover")
ADVICE = SecurityAdvice(recommendations=["Reset bob's password"], preventive_actions=["Enable MFA"], incident_summary="Likely compromise")


@pytest.fixture
def alerts():
    return detect_all(load_logs(SAMPLE_DATASET))


def fake_llm():
    return "ollama/fake"  # crewai accepts a model string; nothing is called because kickoff is patched


def test_successful_investigation(monkeypatch, alerts):
    out = SimpleNamespace(tasks_output=[SimpleNamespace(pydantic=p) for p in (THREAT, RISK, ADVICE)])
    monkeypatch.setattr(im.Crew, "kickoff", lambda self, inputs=None: out)
    result = im.run_investigation(alerts, llm=fake_llm())
    assert result.risk.risk_level == "High"
    assert result.to_dict()["advice"]["preventive_actions"] == ["Enable MFA"]


def test_agents_run_sequentially_with_context(monkeypatch, alerts):
    seen = {}

    def fake_kickoff(self, inputs=None):
        seen["process"] = self.process
        seen["tasks"] = self.tasks
        seen["inputs"] = inputs
        return SimpleNamespace(tasks_output=[SimpleNamespace(pydantic=p) for p in (THREAT, RISK, ADVICE)])

    monkeypatch.setattr(im.Crew, "kickoff", fake_kickoff)
    im.run_investigation(alerts, llm=fake_llm())
    assert seen["process"] == im.Process.sequential
    assert len(seen["tasks"]) == 3
    assert seen["tasks"][2].context == [seen["tasks"][0], seen["tasks"][1]]
    assert "repeated_failure_burst" in seen["inputs"]["alerts"]  # evidence reaches the agents


def test_ollama_down_gives_friendly_error(monkeypatch, alerts):
    def boom(self, inputs=None):
        raise ConnectionError("Connection refused")

    monkeypatch.setattr(im.Crew, "kickoff", boom)
    with pytest.raises(im.InvestigationError, match="ollama serve"):
        im.run_investigation(alerts, llm=fake_llm())


def test_missing_model_gives_friendly_error(monkeypatch, alerts):
    def boom(self, inputs=None):
        raise RuntimeError("model 'x' not found, try pulling it first")

    monkeypatch.setattr(im.Crew, "kickoff", boom)
    with pytest.raises(im.InvestigationError, match="ollama pull"):
        im.run_investigation(alerts, llm=fake_llm())


def test_unparsed_output_is_an_error_not_fabricated(monkeypatch, alerts):
    out = SimpleNamespace(tasks_output=[SimpleNamespace(pydantic=p) for p in (THREAT, None, ADVICE)])
    monkeypatch.setattr(im.Crew, "kickoff", lambda self, inputs=None: out)
    with pytest.raises(im.InvestigationError, match="could not be read"):
        im.run_investigation(alerts, llm=fake_llm())


def test_no_alerts_is_an_error():
    with pytest.raises(im.InvestigationError, match="no alerts"):
        im.run_investigation([])


def test_invalid_risk_level_rejected():
    with pytest.raises(ValueError):
        RiskAssessment(risk_level="Critical", reasoning="x", possible_impact="y")


def test_prompt_sends_trimmed_incidents_not_raw_alerts(alerts):
    import json

    from config import settings

    text = im._alerts_for_prompt(alerts)
    note, _, body = text.partition("\n")
    assert "incidents" in note
    incidents = json.loads(body)
    assert 0 < len(incidents) <= settings.MAX_INCIDENTS_FOR_AI
    assert all(len(a["evidence"]) <= settings.MAX_EVIDENCE_ROWS_FOR_AI for inc in incidents for a in inc["alerts"])
    assert incidents[0]["severity"] == "high"  # most severe first
