"""Crew 1: asks an AI agent to understand the data, then Python verifies and applies its column choices."""

import os

import pandas as pd
from crewai import LLM, Crew, Process

from agents import data_preprocessor
from agents.data_preprocessor import PreprocessingReport
from config import settings
from modules import log_processor
from modules.data_profile import profile_table

os.environ.setdefault("CREWAI_TRACING_ENABLED", "false")
os.environ.setdefault("CREWAI_DISABLE_TELEMETRY", "true")

FIELD_TO_ATTR = {
    "timestamp": "timestamp_column", "username": "username_column", "source_ip": "source_ip_column",
    "event_type": "event_type_column", "status": "status_column", "device": "device_column", "message": "message_column",
    "resource": "resource_column", "level": "level_column",
}


def _ask_ai(profile: str, llm=None) -> PreprocessingReport:
    """Run the preprocessing crew. Raises on any failure (caller falls back to rule-based mapping)."""
    llm = llm or LLM(model=f"ollama/{settings.OLLAMA_MODEL}", base_url=settings.OLLAMA_BASE_URL)
    agent = data_preprocessor.create_agent(llm)
    crew = Crew(agents=[agent], tasks=[data_preprocessor.create_task(agent)], process=Process.sequential)
    report = crew.kickoff(inputs={"profile": profile}).tasks_output[0].pydantic
    if report is None:
        raise ValueError("the agent's answer could not be read")
    return report


def _merge_mapping(raw: pd.DataFrame, report: PreprocessingReport, notes: list[str]) -> dict:
    """Start from the rule-based guess; take the AI's column for a field only if that column really exists."""
    mapping = log_processor.detect_mapping(raw)
    by_lower = {c.lower(): c for c in raw.columns}
    for field, attr in FIELD_TO_ATTR.items():
        wanted = getattr(report, attr)
        if not wanted or mapping[field] == log_processor.SYSLOG:
            continue  # syslog Month/Date/Time is more reliable than any single column
        real = by_lower.get(wanted.strip().lower())
        if real is None:
            notes.append(f"AI suggested column '{wanted}' for {field}, but it does not exist. Ignored.")
        elif real != mapping[field]:
            mapping[field] = real
    return mapping


def _usable_rows(raw: pd.DataFrame, mapping: dict) -> int:
    """How many rows get a clear success/failed outcome. -1 if the mapping does not work."""
    try:
        log_processor.validate_logs(raw, mapping)
        logs = log_processor.normalize_logs(raw, mapping)
    except log_processor.LogError:
        return -1
    return int(logs["status"].isin(["failed", "success"]).sum())


def preprocess(raw: pd.DataFrame, llm=None) -> tuple[dict, PreprocessingReport | None, list[str]]:
    """Return (column mapping, AI report or None, notes). Always yields a mapping that Python has validated."""
    notes: list[str] = []
    report = None
    try:
        report = _ask_ai(profile_table(raw), llm)
    except Exception as exc:  # AI is optional here: the rule-based mapping still works
        notes.append(f"AI preprocessing unavailable ({exc}); used rule-based column detection.")
    mapping = log_processor.detect_mapping(raw)
    if report:
        proposed = _merge_mapping(raw, report, notes)
        if _usable_rows(raw, proposed) >= _usable_rows(raw, mapping):
            mapping = proposed
        else:  # objective check: the AI's columns must not make the data less usable
            notes.append("AI column choices produced fewer usable events than rule-based detection; used rule-based detection.")
    try:
        log_processor.validate_logs(raw, mapping)
    except log_processor.LogError as exc:
        if not report:
            raise
        notes.append(f"AI column choices did not validate ({exc}); used rule-based column detection.")
        mapping = log_processor.detect_mapping(raw)
        log_processor.validate_logs(raw, mapping)
    return mapping, report, notes
