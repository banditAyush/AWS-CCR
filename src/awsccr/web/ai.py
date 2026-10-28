"""AI review page logic: readiness, model runs, triage approvals, findings, export (D-063).

The page shows agent outputs (masked) and lets the user approve triage decisions, run
structured-mode stages on a model backend and export the final report with real
identifiers restored. Re-identification happens only here and in exports, on this machine.
"""

from __future__ import annotations

import json
import os
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from awsccr import engagement as eng_mod
from awsccr import evidence
from awsccr.agents.backends import BackendConfig, BackendError, load_backends
from awsccr.agents.report import EvidenceFor, StepOutput, fields, render_markdown
from awsccr.agents.runner import STAGE_ROLE, allowed_cloud_backends, backends_path
from awsccr.agents.schemas import (
    IMPACT_ORDER,
    SEVERITY_TO_IMPACT,
    Approval,
    Finding,
    QaItem,
    QaReport,
    Triage,
)
from awsccr.agents.validate import MaskedRun, load_approvals, validate_work
from awsccr.core.clock import now
from awsccr.privacy.mask import verify
from awsccr.privacy.tokens import TokenMap

STAGE_LABELS = {"triage": "Triage", "write": "Draft findings", "qa": "QA"}
STAGE_BUTTONS = {"triage": "Run triage", "write": "Draft findings", "qa": "Run QA"}


class ExportError(Exception):
    pass


@dataclass
class TriageRow:
    check_id: str
    title: str
    status: str
    severity: str
    rating_options: list[dict[str, Any]]
    triage: Triage | None
    approval: Approval | None
    problem: str | None = None

    @property
    def state(self) -> str:
        if self.problem:
            return "invalid"
        return self.approval.status if self.approval else "pending"


@dataclass
class FindingRow:
    check_id: str
    finding: Finding | None
    fields: list[tuple[str, str]] = field(default_factory=list)
    text: str = ""
    qa: QaItem | None = None
    problem: str | None = None
    evidence: dict[str, int] = field(default_factory=dict)  # status -> steps


def tokens(eng: eng_mod.Engagement) -> TokenMap:
    return TokenMap.load(eng.path("vault") / "token_map.json")


def readiness(eng: eng_mod.Engagement) -> dict[str, Any]:
    masked = eng.latest_masked()
    leaks = verify(masked, tokens(eng)) if masked else []
    return {
        "masked": masked.name if masked else None,
        "masked_ok": masked is not None and not leaks,
        "leaks": len(leaks),
        "agents": (eng.root / ".claude" / "manifest.json").is_file(),
        "launch": f"cd {eng.root} && claude",
        "problems": validate_work(eng) if masked else [],
    }


def backends(eng: eng_mod.Engagement) -> tuple[list[dict[str, Any]], dict[str, str], str | None]:
    """Backends with their permission state, stage defaults and any config error."""
    try:
        conf = load_backends(backends_path(eng))
    except BackendError as exc:
        return [], {}, str(exc)
    allowed = set(allowed_cloud_backends(eng))
    rows = []
    for name, cfg in conf.backends.items():
        rows.append({
            "name": name,
            "cfg": cfg,
            "usable": cfg.type != "claude_code"
            and (cfg.data_location == "local" or name in allowed),
            "allowed": name in allowed,
            "key_set": _key_set(cfg),
        })  # fmt: skip
    return rows, conf.defaults, None


def _key_set(cfg: BackendConfig) -> bool | None:
    """Whether the key variable is set (never its value); None when no key is needed."""
    if not cfg.api_key_env:
        return None
    return bool(os.environ.get(cfg.api_key_env, "").strip())


def set_allowed(eng: eng_mod.Engagement, name: str, allow: bool) -> None:
    conf = load_backends(backends_path(eng))
    if name not in conf.backends or conf.backends[name].data_location != "cloud":
        raise BackendError(f"{name} is not a cloud backend")
    allowed = [n for n in allowed_cloud_backends(eng) if n != name]
    if allow:
        allowed.append(name)
    eng.save_meta(allowed_cloud_backends=sorted(allowed))


# --------------------------------------------------------------------- triage


def triage_rows(eng: eng_mod.Engagement) -> list[TriageRow]:
    masked = eng.latest_masked()
    run = MaskedRun.load(masked) if masked else MaskedRun(path=Path())
    try:
        approvals = load_approvals(eng)
    except (ValidationError, ValueError):
        approvals = {}
    rows = []
    for path in sorted((eng.path("work") / "triage").glob("*.json")):
        cid = path.stem
        row = run.checks.get(cid, {})
        item = TriageRow(
            check_id=cid,
            title=str(row.get("check_title", "")),
            status=str(row.get("status", "")),
            severity=run.severity(cid),
            rating_options=run.rating_options(cid),
            triage=None,
            approval=approvals.get(cid),
        )
        try:
            item.triage = Triage.model_validate_json(path.read_text(encoding="utf-8"))
        except (ValidationError, ValueError) as exc:
            item.problem = f"not a valid triage file ({type(exc).__name__})"
        rows.append(item)
    order = {"pending": 0, "invalid": 1, "approved": 2, "rejected": 3}
    return sorted(rows, key=lambda r: (order[r.state], r.check_id))


def impact_options(row: TriageRow) -> list[tuple[str, str]]:
    """(condition, impact) choices for a TBD check's rating rows."""
    return [
        (str(o.get("condition") or ""), SEVERITY_TO_IMPACT.get(str(o.get("severity")), "Low"))
        for o in row.rating_options
    ]


def save_approval(
    eng: eng_mod.Engagement,
    check_id: str,
    status: str,
    rating_condition: str = "",
    potential_impact: str = "",
    note: str = "",
) -> None:
    triage_path = eng.path("work") / "triage" / f"{check_id}.json"
    if not triage_path.is_file():
        raise ValueError(f"no triage for {check_id}")
    approval = Approval.model_validate({
        "status": status,
        "rating_condition": rating_condition.strip() or None,
        "potential_impact": potential_impact or None,
        "note": note.strip(),
    })  # fmt: skip
    path = eng.path("work") / "approvals.json"
    data: dict[str, Any] = {}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    data[check_id] = approval.model_dump()
    path.write_text(json.dumps(dict(sorted(data.items())), indent=2) + "\n", encoding="utf-8")


def approve_all_confirms(eng: eng_mod.Engagement) -> int:
    """Approve every pending confirm decision as proposed; returns how many."""
    count = 0
    for row in triage_rows(eng):
        t = row.triage
        if row.state == "pending" and t is not None and t.decision == "confirm":
            save_approval(eng, row.check_id, "approved", t.rating_condition or "")
            count += 1
    return count


# --------------------------------------------------------------------- findings


def finding_rows(eng: eng_mod.Engagement, real: bool = False) -> list[FindingRow]:
    qa: dict[str, QaItem] = {}
    qa_path = eng.path("work") / "qa.json"
    if qa_path.is_file():
        try:
            report = QaReport.model_validate_json(qa_path.read_text(encoding="utf-8"))
            qa = {i.check_id: i for i in report.items}
        except (ValidationError, ValueError):
            qa = {}
    tm = tokens(eng) if real else None
    profile = _profile(eng) if real else None
    _, captured = evidence.latest(eng)
    rows = []
    for path in sorted((eng.path("report") / "findings").glob("*.json")):
        row = FindingRow(check_id=path.stem, finding=None, qa=qa.get(path.stem))
        try:
            row.finding = Finding.model_validate_json(path.read_text(encoding="utf-8"))
        except (ValidationError, ValueError) as exc:
            row.problem = f"not a valid finding file ({type(exc).__name__})"
            rows.append(row)
            continue
        for (cid, _step), item in captured.items():
            if cid == row.check_id:
                row.evidence[item.status] = row.evidence.get(item.status, 0) + 1
        pairs = fields(row.finding, _evidence_for(captured) if real else None)
        if tm is not None:
            pairs = [(label, _reveal(value, tm, profile)) for label, value in pairs]
        row.fields = pairs
        row.text = "\n\n".join(f"{label}:\n{value}" for label, value in pairs)
        rows.append(row)
    return sorted(
        rows,
        key=lambda r: (IMPACT_ORDER[r.finding.potential_impact] if r.finding else 9, r.check_id),
    )


def _profile(eng: eng_mod.Engagement) -> str | None:
    scope = eng.meta.get("scope") or {}
    return str(scope["profile"]) if scope.get("profile") else None


def _reveal(text: str, tm: TokenMap, profile: str | None) -> str:
    text = tm.unmask(text)
    return text.replace("{profile}", profile) if profile else text


def _evidence_for(captured: dict[tuple[str, int], evidence.StepEvidence]) -> EvidenceFor:
    def lookup(check_id: str, step: int) -> StepOutput | None:
        item = captured.get((check_id, step))
        return evidence.step_output(item) if item else None

    return lookup


def exports(eng: eng_mod.Engagement) -> list[str]:
    """Exported report files, newest first."""
    names = [p.name for p in eng.path("exports").glob("findings_*") if p.is_file()]
    return sorted(names, reverse=True)


def final_report(eng: eng_mod.Engagement, rows: list[FindingRow]) -> dict[str, Any]:
    """Numbers and links for the Final report card."""
    verdicts = [r.qa.verdict if r.qa else "pending" for r in rows if r.finding]
    folder, captured = evidence.latest(eng)
    statuses: dict[str, int] = {}
    for item in captured.values():
        statuses[item.status] = statuses.get(item.status, 0) + 1
    return {
        "findings": sum(1 for r in rows if r.finding),
        "qa_pass": verdicts.count("pass"),
        "qa_fail": verdicts.count("fail"),
        "qa_pending": verdicts.count("pending"),
        "evidence_at": folder.name if folder else None,
        "evidence": statuses,
        "with_evidence": sum(1 for r in rows if r.evidence.get("ok") or r.evidence.get("error")),
        "exports": exports(eng),
    }


def export_report(eng: eng_mod.Engagement) -> Path:
    """Validate, then write the findings with real identifiers to exports/ (zip + .md)."""
    problems = validate_work(eng)
    if problems:
        raise ExportError(f"{len(problems)} validation problem(s): fix them before exporting")
    findings = [r.finding for r in finding_rows(eng) if r.finding is not None]
    if not findings:
        raise ExportError("no findings to export yet")
    tm = tokens(eng)
    profile = _profile(eng)
    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    # The masked working copy never carries evidence (real values); the export does.
    (eng.path("report") / "findings.md").write_text(render_markdown(findings), encoding="utf-8")
    folder, captured = evidence.latest(eng)
    markdown = render_markdown(findings, _evidence_for(captured))
    md_path = eng.path("exports") / f"findings_{stamp}.md"
    md_path.write_text(_reveal(markdown, tm, profile), encoding="utf-8")
    zip_path = eng.path("exports") / f"findings_{stamp}.zip"
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("findings.md", _reveal(markdown, tm, profile))
        for f in findings:
            zf.writestr(
                f"findings/{f.check_id}.json", _reveal(f.model_dump_json(indent=2), tm, profile)
            )
        approvals = eng.path("work") / "approvals.json"
        if approvals.is_file():
            zf.write(approvals, "approvals.json")
        if folder is not None:
            for item in captured.values():
                if item.full_file and (folder / item.full_file).is_file():
                    zf.write(folder / item.full_file, f"evidence/{item.full_file}")
    return md_path


__all__ = [
    "STAGE_LABELS",
    "STAGE_ROLE",
    "ExportError",
    "FindingRow",
    "TriageRow",
    "approve_all_confirms",
    "backends",
    "export_report",
    "exports",
    "final_report",
    "finding_rows",
    "impact_options",
    "readiness",
    "save_approval",
    "set_allowed",
    "triage_rows",
]
