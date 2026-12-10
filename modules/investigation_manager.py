"""Runs the three agents one after another and returns a combined report."""

import json
import os
from dataclasses import dataclass

from crewai import LLM, Crew, Process

from agents import risk_analyst, security_advisor, threat_investigator
from agents.risk_analyst import RiskAssessment
from agents.security_advisor import SecurityAdvice
from agents.threat_investigator import ThreatReport
from config import settings
from modules.detection_engine import Alert, group_incidents

# Stop CrewAI asking "View trace? [y/N]" in the terminal, which would stall the app.
os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")


class InvestigationError(RuntimeError):
    """Raised when the AI investigation fails. The message is safe to show to the user."""


@dataclass
class InvestigationResult:
    threat: ThreatReport
    risk: RiskAssessment
    advice: SecurityAdvice

    def to_dict(self) -> dict:
        return {k: v.model_dump() for k, v in vars(self).items()}


def build_llm() -> LLM:
    return LLM(model=f"ollama/{settings.OLLAMA_MODEL}", base_url=settings.OLLAMA_BASE_URL)


def _friendly_error(exc: Exception) -> str:
    text = str(exc).lower()
    if "connect" in text or "refused" in text:
        return f"Cannot reach Ollama at {settings.OLLAMA_BASE_URL}. Start it with 'ollama serve'."
    if "not found" in text or "pull" in text:
        return f"Model '{settings.OLLAMA_MODEL}' is unavailable. Install it with 'ollama pull {settings.OLLAMA_MODEL}'."
    return f"The AI investigation failed: {exc}"


def _alerts_for_prompt(alerts: list[Alert]) -> str:
    """Send incidents (alerts grouped into one story) to the agents, trimmed so a small local model can cope.
    Python still evaluated everything; the AI only sees the most severe incidents."""
    order = {"high": 0, "medium": 1, "low": 2}
    incidents = group_incidents(alerts)
    top = sorted(incidents, key=lambda i: (order.get(i.severity, 3), -len(i.alerts)))[: settings.MAX_INCIDENTS_FOR_AI]
    trimmed = []
    for inc in top:
        data = inc.to_dict()
        data["alert_count"] = len(data["alerts"])
        data["alerts"] = sorted(data["alerts"], key=lambda a: (order.get(a["severity"], 3), -len(a["evidence"])))[: settings.MAX_ALERTS_PER_INCIDENT_FOR_AI]
        for alert in data["alerts"]:
            alert["evidence"] = [{k: v for k, v in row.items() if v not in ("", "unknown")} for row in alert["evidence"][: settings.MAX_EVIDENCE_ROWS_FOR_AI]]
            for noisy in ("evidence_total", "entity_type", "device", "username", "source_ip"):
                alert.pop(noisy, None)
        trimmed.append(data)
    note = (f"Showing {len(top)} of {len(incidents)} incidents (most severe first). Each incident groups alerts from "
            f"different rules that involve the same user/IP at about the same time. Alerts and evidence rows are samples.\n")
    return note + json.dumps(trimmed, separators=(",", ":"))


def run_investigation(alerts: list[Alert], llm=None, data_context: str = "") -> InvestigationResult:
    """Investigate alerts with three sequential agents. Never returns made-up results."""
    if not alerts:
        raise InvestigationError("There are no alerts to investigate.")
    try:
        llm = llm or build_llm()
        investigator = threat_investigator.create_agent(llm)
        analyst = risk_analyst.create_agent(llm)
        advisor = security_advisor.create_agent(llm)
        t1 = threat_investigator.create_task(investigator)
        t2 = risk_analyst.create_task(analyst, t1)
        t3 = security_advisor.create_task(advisor, t1, t2)
        crew = Crew(agents=[investigator, analyst, advisor], tasks=[t1, t2, t3], process=Process.sequential)
        output = crew.kickoff(inputs={"alerts": _alerts_for_prompt(alerts), "data_context": data_context or "Not provided."})
    except Exception as exc:  # crewai/litellm raise many error types
        raise InvestigationError(_friendly_error(exc)) from exc

    threat, risk, advice = (t.pydantic for t in output.tasks_output)
    if not (threat and risk and advice):
        raise InvestigationError("An agent returned output that could not be read. Try running the analysis again.")
    return InvestigationResult(threat, risk, advice)
