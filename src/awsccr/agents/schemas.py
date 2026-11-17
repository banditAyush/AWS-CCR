"""Structured outputs every agent (or model backend) must produce (D-059).

The same models are used to validate files written by Claude Code subagents and by the
structured-mode runner for other models, and are exported as JSON Schema for prompts.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Impact = Literal["Low", "Medium", "High", "Critical"]
IMPACT_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
# Catalog severities mapped to the report tool's four impact levels.
SEVERITY_TO_IMPACT: dict[str, Impact] = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Low",
    "N/A": "Low",
}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Triage(Strict):
    """One analyst decision per check (work/triage/<CHECK-ID>.json)."""

    check_id: str = Field(pattern=r"^[A-Z0-9]+-\d{2}$")
    decision: Literal["confirm", "false_positive", "needs_info"]
    rating_condition: str | None = Field(
        default=None, description="Exact text of the chosen rating row when severity is TBD"
    )
    potential_impact: Impact
    justification: str = Field(min_length=20)
    evidence_refs: list[str] = Field(
        default_factory=list, description="Masked resource tokens or names supporting it"
    )
    false_positive_resources: list[str] = Field(default_factory=list)
    confidence: Literal["low", "medium", "high"]


class Step(Strict):
    description: str = Field(min_length=5)
    command: str | None = Field(default=None, description="Read-only AWS CLI command, or null")


class Finding(Strict):
    """One report finding (report/findings/<CHECK-ID>.json), in the report tool's fields."""

    check_id: str = Field(pattern=r"^[A-Z0-9]+-\d{2}$")
    finding_title: str = Field(min_length=5)
    potential_impact: Impact
    description: str = Field(min_length=20)
    affected_parameters: list[str] = Field(min_length=1)
    affected_resources: list[str] = Field(min_length=1)
    business_risk: str = Field(min_length=20)
    technical_risk: str = Field(min_length=20)
    remediation: str = Field(min_length=20)
    steps_to_reproduce: list[Step] = Field(min_length=1)


class QaItem(Strict):
    check_id: str
    verdict: Literal["pass", "fail"]
    issues: list[str] = Field(default_factory=list)


class QaReport(Strict):
    """QA verdicts (work/qa.json)."""

    items: list[QaItem]


class Approval(Strict):
    status: Literal["approved", "rejected"]
    rating_condition: str | None = None
    potential_impact: Impact | None = None
    note: str = ""
    triage_sha: str | None = Field(
        default=None, description="Fingerprint of the triage file this decision applies to"
    )


SCHEMAS: dict[str, type[BaseModel]] = {"triage": Triage, "finding": Finding, "qa": QaReport}
