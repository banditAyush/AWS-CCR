"""Render findings in the internal report tool's field order (D-059)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from awsccr import engagement as eng_mod
from awsccr.agents.repro import normalize_cli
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


@dataclass(frozen=True)
class StepOutput:
    """Captured evidence for one step: a code block, or a note when it was not run."""

    code: str | None = None
    note: str | None = None


# (check ID, step number) -> the step's evidence (real-identifier view and export only).
EvidenceFor = Callable[[str, int], StepOutput | None]


def fields(f: Finding, evidence: EvidenceFor | None = None) -> list[tuple[str, str]]:
    """Plain-text field values, for copy-pasting into the report tool."""
    steps = []
    for i, step in enumerate(f.steps_to_reproduce, 1):
        steps.append(f"{i}. {step.description}")
        if step.command:
            out = evidence(f.check_id, i) if evidence else None
            if out and out.code:
                steps += ["   ```", *(f"   {line}" for line in out.code.splitlines()), "   ```"]
            elif out and out.note:
                steps.append(f"   ({out.note})")
            else:
                steps.append(f"   {normalize_cli(step.command)}")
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


MD_SPECIAL = re.compile(r"([\\`*_\[\]|#])")


def md_text(text: str) -> str:
    """Escape agent-written text so Markdown shows it literally (e.g. ``<user>``, ``a_b_c``)."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return MD_SPECIAL.sub(r"\\\1", text)


def _fence(code: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", code)), default=0)
    return "`" * max(3, longest + 1)


def _md_steps(f: Finding, evidence: EvidenceFor | None) -> list[str]:
    lines: list[str] = []
    for i, step in enumerate(f.steps_to_reproduce, 1):
        prefix = f"{i}. "
        pad = " " * len(prefix)  # continuation lines must line up with the item text
        lines.append(prefix + md_text(" ".join(step.description.split())))
        if not step.command:
            continue
        out = evidence(f.check_id, i) if evidence else None
        if out and out.note:
            lines.append(f"{pad}*{md_text(out.note)}*")
            continue
        code = out.code if out and out.code else normalize_cli(step.command)
        fence = _fence(code)
        lines += [pad + fence, *(pad + line for line in code.splitlines()), pad + fence]
    return lines


def render_markdown(findings: list[Finding], evidence: EvidenceFor | None = None) -> str:
    out = ["# Findings", ""]
    for f in findings:
        out += [f"## {md_text(f.finding_title)} ({f.check_id})", ""]
        out += ["**Finding title:**", md_text(f.finding_title), ""]
        out += ["**Potential Impact:**", f.potential_impact, ""]
        out += ["**Description:**", md_text(f.description), ""]
        out += ["**Affected parameters:**", *(f"- {md_text(p)}" for p in f.affected_parameters), ""]
        out += ["**Affected resources:**", *(f"- {md_text(r)}" for r in f.affected_resources), ""]
        out += ["**Business risk:**", md_text(f.business_risk), ""]
        out += ["**Technical risk:**", md_text(f.technical_risk), ""]
        out += ["**Remediation:**", md_text(f.remediation), ""]
        out += ["**Steps to reproduce:**", *_md_steps(f, evidence), ""]
        out += ["---", ""]
    return "\n".join(out)


def render_report(eng: eng_mod.Engagement) -> Path:
    target = eng.path("report") / "findings.md"
    target.write_text(render_markdown(load_findings(eng)), encoding="utf-8")
    return target
