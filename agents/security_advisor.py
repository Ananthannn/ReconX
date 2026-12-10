"""Agent 3: recommends actions and writes the final incident summary."""

from crewai import Agent, Task
from pydantic import BaseModel


class SecurityAdvice(BaseModel):
    recommendations: list[str]
    preventive_actions: list[str]
    incident_summary: str


def create_agent(llm) -> Agent:
    return Agent(
        role="Security Advisor",
        goal="Recommend practical security measures and summarize the incident concisely.",
        backstory="A pragmatic security advisor who gives clear, proportionate advice.",
        llm=llm,
        allow_delegation=False,
        verbose=False,
    )


def create_task(agent: Agent, threat_task: Task, risk_task: Task) -> Task:
    return Task(
        description=(
            "Using the investigation and the risk assessment, recommend security measures, suggest "
            "preventive actions, and write a concise final incident summary. Advice only: do not "
            "claim any action has been taken."
        ),
        expected_output="A structured set of recommendations and an incident summary.",
        agent=agent,
        context=[threat_task, risk_task],
        output_pydantic=SecurityAdvice,
    )
