"""Crew 1 agent: reads a profile of any tabular log data and tells the analysts what it is."""

from crewai import Agent, Task
from pydantic import BaseModel


class PreprocessingReport(BaseModel):
    log_type: str                      # e.g. "SSH authentication log"
    summary: str                       # plain description of the dataset for the analyst crew
    timestamp_column: str | None = None
    username_column: str | None = None
    source_ip_column: str | None = None
    event_type_column: str | None = None
    status_column: str | None = None   # success/failure outcome
    device_column: str | None = None
    resource_column: str | None = None  # file / URL path / endpoint being accessed
    level_column: str | None = None     # log level such as INFO / WARN / ERROR
    message_column: str | None = None  # free-text column to read users/IPs/outcomes from
    data_quality_notes: list[str] = []


def create_agent(llm) -> Agent:
    return Agent(
        role="Data Preprocessor",
        goal="Work out what a log dataset contains and which column holds what, so analysts can use it.",
        backstory="A data engineer who only reports what the profile shows and never invents column names.",
        llm=llm,
        allow_delegation=False,
        verbose=False,
    )


def create_task(agent: Agent) -> Task:
    return Task(
        description=(
            "Here is a profile of a dataset (any kind of log or event table):\n{profile}\n\n"
            "1. Say what kind of log it is and summarize it in 2-3 plain sentences for security analysts.\n"
            "2. For each field, give the EXACT existing column name that holds it, or null if no column does: "
            "timestamp, username, source_ip, event_type, status (success/failure outcome), device/host/service, "
            "resource (file, URL path or endpoint accessed), level (INFO/WARN/ERROR), message (free text containing details).\n"
            "3. List data quality problems you can see (missing values, mixed formats, columns that look useless).\n"
            "Only use column names that appear in the profile."
        ),
        expected_output="A structured preprocessing report.",
        agent=agent,
        output_pydantic=PreprocessingReport,
    )
