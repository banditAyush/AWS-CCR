"""Masked context and prompts for structured mode (D-062).

Every prompt is built from the same sources an agent in Claude Code would read through
``./ccr``: the masked check view, rating options, approvals, triage and reproduction
commands. Nothing here reads ``runs/`` or ``vault/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from awsccr.agents.render import Role
from awsccr.agents.repro import fill, load
from awsccr.agents.schemas import SEVERITY_TO_IMPACT, Approval, Finding, Triage

MAX_RESOURCES = 150  # per prompt; anything beyond is stated, never silently dropped
MAX_REPRO_RESOURCES = 10

STRUCTURED_MODE = """\
# Structured mode
You are running without tools: you cannot run commands, read files or write files.
Everything the instructions below say you would read with ./ccr is given in the user
message, and the file you would write is your reply. Reply with exactly one JSON object
that matches the JSON Schema in the message: no prose, no Markdown, no code fences.
If a reply is rejected you will get the problems; fix them and send the whole object again.
"""


def check_view(run: Path, check_id: str, include_all: bool = False) -> dict[str, Any]:
    """The masked view of one check (what `ccr show` prints)."""
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    row = next((c for c in summary["checks"] if c["check_id"] == check_id.upper()), None)
    if row is None:
        raise KeyError(check_id)
    doc = json.loads((run / row["output_path"] / "all_resources.json").read_text("utf-8"))
    meta = doc.get("check", {})
    return {
        "check_id": row["check_id"],
        "title": row["check_title"],
        "service": row["service"],
        "status": row["status"],
        "status_reason": row.get("status_reason"),
        "severity": meta.get("severity", row.get("severity")),
        "rating_options": meta.get("rating_options", []),
        "automation": meta.get("automation"),
        "remarks": meta.get("remarks"),
        "report": meta.get("report"),
        "notes": doc.get("notes", []),
        "errors": doc.get("errors", []),
        "evidence": doc.get("evidence", []),
        "resources": [r for r in doc.get("resources", []) if include_all or not r.get("compliant")],
    }


def system_prompt(role: Role) -> str:
    return STRUCTURED_MODE + "\n" + role.instructions()


def _schema(model: type[BaseModel]) -> str:
    return json.dumps(model.model_json_schema(), indent=2)


def _view_block(view: dict[str, Any]) -> str:
    resources = view["resources"]
    shown = dict(view, resources=resources[:MAX_RESOURCES])
    text = json.dumps(shown, indent=2, default=str)
    if len(resources) > MAX_RESOURCES:
        text += (
            f"\n(Only the first {MAX_RESOURCES} of {len(resources)} resources are shown; "
            "say so in your answer if it matters.)"
        )
    return text


def impact_rule(view: dict[str, Any]) -> str:
    severity = str(view.get("severity") or "")
    if severity == "TBD":
        rows = [
            f'- "{o.get("condition")}" -> potential_impact '
            f"{SEVERITY_TO_IMPACT.get(str(o.get('severity')), 'Low')}"
            for o in view.get("rating_options", [])
        ]
        return (
            "Severity is TBD. For decision=confirm, copy exactly one of these conditions into "
            "rating_condition and use its impact:\n" + "\n".join(rows)
        )
    impact = SEVERITY_TO_IMPACT.get(severity)
    if impact:
        return f"Severity is {severity}: potential_impact must be {impact}; rating_condition null."
    return "Choose potential_impact from the evidence."


def triage_prompt(view: dict[str, Any]) -> str:
    cid = view["check_id"]
    return "\n\n".join([
        f"Task: triage check {cid}. Reply with the Triage JSON object for it.",
        f'check_id must be "{cid}". {impact_rule(view)}',
        "evidence_refs and false_positive_resources must be resource names or IDs exactly "
        "as they appear below.",
        f"Triage JSON Schema:\n{_schema(Triage)}",
        f"Masked output of ./ccr show {cid}:\n{_view_block(view)}",
    ])  # fmt: skip


def repro_commands(view: dict[str, Any], resources: list[str]) -> list[str]:
    """Allowed commands: filled for the affected resources (first few), else templates."""
    templates = load().get(view["check_id"], [])
    by_ref = {
        ref: r
        for r in view["resources"]
        for ref in (r.get("resource_name"), r.get("resource_id"))
        if ref
    }
    commands: list[str] = []
    for ref in resources[:MAX_REPRO_RESOURCES]:
        resource = by_ref.get(ref)
        if resource is None:
            continue
        region = resource.get("region")
        region = region if region and region != "global" else None
        commands += [fill(t, resource, region) for t in templates]
    commands = commands or [fill(t, None, None) for t in templates]
    return list(dict.fromkeys(commands))


def write_prompt(
    view: dict[str, Any], triage: Triage, approval: Approval, impact: str | None
) -> tuple[str, list[str]]:
    cid = view["check_id"]
    false_pos = set(triage.false_positive_resources)
    affected = [
        str(r.get("resource_name") or r.get("resource_id"))
        for r in view["resources"]
        if (r.get("resource_name") or r.get("resource_id")) not in false_pos
    ]
    commands = repro_commands(view, affected)
    text = "\n\n".join([
        f"Task: draft the report finding for check {cid}. Reply with the Finding JSON object.",
        f'check_id must be "{cid}". potential_impact must be {impact or triage.potential_impact}.',
        "affected_resources: choose from " + json.dumps(affected[:MAX_RESOURCES]),
        "steps_to_reproduce: every command must be copied exactly from this list (keep "
        "{profile} as is), one step per command, each with what to look for in the output; "
        "use command null for a step that is not a command:\n"
        + "\n".join(f"- {c}" for c in commands),
        f"Approval: {approval.model_dump_json()}",
        f"Approved triage: {triage.model_dump_json()}",
        f"Finding JSON Schema:\n{_schema(Finding)}",
        f"Masked output of ./ccr show {cid}:\n{_view_block(view)}",
    ])  # fmt: skip
    return text, commands


QA_ITEM_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["check_id", "verdict", "issues"],
    "properties": {
        "check_id": {"type": "string"},
        "verdict": {"enum": ["pass", "fail"]},
        "issues": {"type": "array", "items": {"type": "string"}},
    },
}


def qa_prompt(
    view: dict[str, Any], finding: Finding, approval: Approval | None, problems: list[str]
) -> str:
    cid = view["check_id"]
    checks = "\n".join(f"- {p}" for p in problems) or "- none"
    return "\n\n".join([
        f"Task: QA the drafted finding for check {cid}. Reply with one QA item JSON object "
        "(one element of work/qa.json items).",
        f'check_id must be "{cid}". verdict is fail if any statement is unsupported by the '
        "masked output, the impact or resources are wrong, a command is unsafe, or the "
        "deterministic checks below report problems.",
        f"Deterministic checks (./ccr validate-work) for this finding:\n{checks}",
        f"QA item JSON Schema:\n{json.dumps(QA_ITEM_SCHEMA, indent=2)}",
        f"Approval: {approval.model_dump_json() if approval else 'none'}",
        f"Drafted finding:\n{finding.model_dump_json(indent=2)}",
        f"Masked output of ./ccr show {cid}:\n{_view_block(view)}",
    ])  # fmt: skip
