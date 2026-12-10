"""Agent 2: rates the risk based on the Threat Investigator's report."""

from typing import Literal

from crewai import Agent, Task
from pydantic import BaseModel


class RiskAssessment(BaseModel):
    risk_level: Literal["Low", "Medium", "High"]
    reasoning: str
    possible_impact: str


def create_agent(llm) -> Agent:
    return Agent(
        role="Risk Analyst",
        goal="Assign a Low, Medium or High risk level and justify it.",
        backstory="A cautious analyst who does not claim certainty without enough evidence.",
        llm=llm,
        allow_delegation=False,
        verbose=False,
    )


def create_task(agent: Agent, threat_task: Task) -> Task:
    return Task(
        description=(
            "Using the Threat Investigator's report, evaluate the possible impact and assign a risk "
            "level (Low, Medium or High). Explain your reasoning and say where evidence is uncertain."
        ),
        expected_output="A structured risk assessment.",
        agent=agent,
        context=[threat_task],
        output_pydantic=RiskAssessment,
    )
