"""Agent 1: examines the alerts that Python detected."""

from crewai import Agent, Task
from pydantic import BaseModel


class ThreatReport(BaseModel):
    summary: str
    attack_patterns: list[str]
    evidence: list[str]  # quotes of the real log evidence the findings rely on


def create_agent(llm) -> Agent:
    return Agent(
        role="Threat Investigator",
        goal="Explain what the detected alerts suggest, using only the evidence provided.",
        backstory="A careful security analyst who never states anything the logs do not show.",
        llm=llm,
        allow_delegation=False,
        verbose=False,
    )


def create_task(agent: Agent) -> Task:
    return Task(
        description=(
            "Dataset context (prepared by the Data Preprocessor): {data_context}\n\n"
            "The log was analysed by deterministic Python rules. Alerts are grouped into incidents: one incident is a set of "
            "alerts from different rules about the same user/IP at about the same time. Each alert has its evidence rows.\n"
            "{alerts}\n\n"
            "Identify what each incident may be (an attack, a misconfiguration, a failing service...), explain why it is "
            "suspicious, and cite the evidence (entities, IPs, timestamps, messages). Do not invent events that are not listed."
        ),
        expected_output="A structured threat report.",
        agent=agent,
        output_pydantic=ThreatReport,
    )
