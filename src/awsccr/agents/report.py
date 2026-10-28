"""Render findings in the internal report tool's field order (D-059)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from awsccr import engagement as eng_mod
from awsccr.agents.schemas import IMPACT_ORDER, Finding

FIELD_ORDER = (
    "Finding title",
    "Potential Impact",
    "Description",
    "Affected parameters",
    "Affected resources",
    "Business risk",
    "Technical risk",
    "Remediation",
    "Steps to reproduce",
)


def load_findings(eng: eng_mod.Engagement) -> list[Finding]:
    findings = [
        Finding.model_validate_json(p.read_text(encoding="utf-8"))
        for p in sorted((eng.path("report") / "findings").glob("*.json"))
    ]
    return sorted(findings, key=lambda f: (IMPACT_ORDER[f.potential_impact], f.check_id))


# (check ID, step number) -> the step's evidence block, or None (real view and export only).
EvidenceFor = Callable[[str, int], str | None]


def fields(f: Finding, evidence: EvidenceFor | None = None) -> list[tuple[str, str]]:
    steps = []
    for i, step in enumerate(f.steps_to_reproduce, 1):
        steps.append(f"{i}. {step.description}")
        if step.command:
            captured = evidence(f.check_id, i) if evidence else None
            steps.append(captured or f"   {step.command}")
    values = (
        f.finding_title,
        f.potential_impact,
        f.description,
        "\n".join(f"- {p}" for p in f.affected_parameters),
        "\n".join(f"- {r}" for r in f.affected_resources),
        f.business_risk,
        f.technical_risk,
        f.remediation,
        "\n".join(steps),
    )
    return list(zip(FIELD_ORDER, values, strict=True))


def render_markdown(findings: list[Finding], evidence: EvidenceFor | None = None) -> str:
    out = ["# Findings", ""]
    for f in findings:
        out += [f"## {f.finding_title} ({f.check_id})", ""]
        for label, value in fields(f, evidence):
            out += [f"**{label}:**", value, ""]
        out += ["---", ""]
    return "\n".join(out)


def render_report(eng: eng_mod.Engagement) -> Path:
    target = eng.path("report") / "findings.md"
    target.write_text(render_markdown(load_findings(eng)), encoding="utf-8")
    return target
