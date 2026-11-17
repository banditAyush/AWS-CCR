"""AI review page logic: readiness, model runs, triage approvals, findings, export (D-063).

The page shows agent outputs (masked) and lets the user approve triage decisions, run
structured-mode stages on a model backend and export the final report with real
identifiers restored. Re-identification happens only here and in exports, on this machine.
"""

from __future__ import annotations

import json
import os
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from awsccr import engagement as eng_mod
from awsccr import evidence
from awsccr.agents import claude_session, workfiles
from awsccr.agents.backends import (
    TEMPLATE_PATH,
    BackendConfig,
    BackendError,
    load_backends,
    location_problems,
    parse_backends,
)
from awsccr.agents.report import EvidenceFor, StepOutput, fields, render_markdown
from awsccr.agents.runner import (
    STAGE_ROLE,
    TRIAGE_STATUSES,
    allowed_cloud_backends,
    backends_path,
)
from awsccr.agents.schemas import (
    IMPACT_ORDER,
    SEVERITY_TO_IMPACT,
    Approval,
    Finding,
    QaItem,
    QaReport,
    Triage,
)
from awsccr.agents.validate import (
    MaskedRun,
    command_problem,
    load_approvals,
    validate_finding,
    validate_work,
)
from awsccr.core.clock import now
from awsccr.privacy.mask import (
    can_be_common_word,
    pattern_problems,
    real_values_in,
    text_problems,
    verify,
)
from awsccr.privacy.tokens import TokenMap

CHECK_ID_RE = re.compile(r"^[A-Z0-9]+-\d{2}$")


class ExportError(Exception):
    pass


class FindingEditError(Exception):
    """Why an edited finding was not saved; the list goes back to the form."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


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
    superseded: bool = False  # a decision exists, but for an earlier version of this triage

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
    problems: list[str] = field(default_factory=list)  # validation, shown with the fixes
    approved: bool = False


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
            # What the Run with lists offer: Claude Code too, for the steps it can do.
            "runnable": cfg.data_location == "local" or name in allowed,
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
    decided = workfiles.decided_ids(eng)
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
            superseded=cid in decided and cid not in approvals,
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
        "triage_sha": workfiles.triage_sha(eng, check_id),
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
    masked = eng.latest_masked()
    run = MaskedRun.load(masked) if masked else None
    try:
        approvals = load_approvals(eng)
    except (ValidationError, ValueError):
        approvals = {}
    rows = []
    for path in sorted((eng.path("report") / "findings").glob("*.json")):
        row = FindingRow(check_id=path.stem, finding=None, qa=qa.get(path.stem))
        try:
            row.finding = Finding.model_validate_json(path.read_text(encoding="utf-8"))
        except (ValidationError, ValueError) as exc:
            row.problem = f"not a valid finding file ({type(exc).__name__})"
            rows.append(row)
            continue
        approval = approvals.get(row.check_id)
        row.approved = approval is not None and approval.status == "approved"
        if run is not None:
            rel = f"report/findings/{path.name}"
            row.problems = validate_finding(row.finding, run, approvals, rel)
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


# --------------------------------------------------------------------- finding editor


def finding_path(eng: eng_mod.Engagement, check_id: str) -> Path:
    if not CHECK_ID_RE.match(check_id):
        raise ValueError("not a check ID")
    return eng.path("report") / "findings" / f"{check_id}.json"


def load_finding(eng: eng_mod.Engagement, check_id: str) -> dict[str, Any]:
    """The raw finding for the edit form; a file that no longer parses can still be fixed."""
    path = finding_path(eng, check_id)
    if not path.is_file():
        raise ValueError(f"no finding for {check_id}")
    try:
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        data = {}
    return data


def build_finding(
    check_id: str,
    text: dict[str, str],
    parameters: str,
    resources: str,
    step_descriptions: list[str],
    step_commands: list[str],
) -> dict[str, Any]:
    """The finding as the form submitted it. Blank lines and blank step rows are dropped."""
    steps = []
    for description, command in zip(step_descriptions, step_commands, strict=False):
        if description.strip() or command.strip():
            steps.append({"description": description.strip(), "command": command.strip() or None})
    return {
        **text,
        "check_id": check_id,
        "affected_parameters": [v.strip() for v in parameters.splitlines() if v.strip()],
        "affected_resources": [v.strip() for v in resources.splitlines() if v.strip()],
        "steps_to_reproduce": steps,
    }


def save_finding(eng: eng_mod.Engagement, check_id: str, data: dict[str, Any]) -> None:
    """Validate an edited finding, keep the old version in history and void its QA verdict.

    The editor works on masked text only: anything that looks like a real identifier is
    refused here, so it can never reach a model later. Nothing is echoed back.
    """
    path = finding_path(eng, check_id)
    try:
        finding = Finding.model_validate(data)
    except ValidationError as exc:
        raise FindingEditError(
            [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:10]]
        ) from exc
    masked = eng.latest_masked()
    if masked is None:
        raise FindingEditError(["no masked run: nothing to check the finding against"])
    problems = validate_finding(finding, MaskedRun.load(masked), load_approvals(eng), "finding")
    for i, step in enumerate(finding.steps_to_reproduce, 1):
        if step.command and (why := command_problem(step.command)):
            problems.append(f"step {i} command {why}")
    problems += [
        f"{p}: use the masked tokens in this editor"
        for p in text_problems(finding.model_dump_json(), tokens(eng))
    ]
    # A finding's commands repeat in every problem above, so one report of each is enough.
    problems = list(dict.fromkeys(problems))
    if problems:
        raise FindingEditError(problems)
    workfiles.archive(eng, path, "finding")
    workfiles.clear_qa(eng, check_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(finding.model_dump_json(indent=2) + "\n", encoding="utf-8")


def remove_finding(eng: eng_mod.Engagement, check_id: str) -> None:
    """Take a finding out of the report (moved to work/history, never deleted)."""
    if workfiles.archive(eng, finding_path(eng, check_id), "finding") is None:
        raise ValueError(f"no finding for {check_id}")
    workfiles.clear_qa(eng, check_id)


# --------------------------------------------------------------------- backends file


def backends_text(eng: eng_mod.Engagement) -> str:
    path = backends_path(eng)
    return (path if path.is_file() else TEMPLATE_PATH).read_text(encoding="utf-8")


def save_backends(eng: eng_mod.Engagement, text: str) -> None:
    """Replace the engagement's backends.yaml, only with a valid file (BackendError if not)."""
    text = text.replace("\r\n", "\n")
    problems = location_problems(parse_backends(text))
    if problems:
        raise BackendError(problems[0])
    path = backends_path(eng)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


# --------------------------------------------------------------------- re-runs


def error_checks(eng: eng_mod.Engagement) -> list[str]:
    """Checks that ended in ERROR in the latest masked run: the usual re-run candidates."""
    masked = eng.latest_masked()
    if masked is None:
        return []
    run = MaskedRun.load(masked)
    return sorted(c for c, row in run.checks.items() if row.get("status") == "ERROR")


def operator_notes(eng: eng_mod.Engagement) -> str:
    path = eng.path("work") / "operator.md"
    return path.read_text(encoding="utf-8") if path.is_file() else ""


# --------------------------------------------------------------------- agent team


def agent_card(eng: eng_mod.Engagement) -> dict[str, Any]:
    """What the Agent team card shows. The login state never includes the email."""
    try:
        allowed = claude_session.claude_backend(eng).name in allowed_cloud_backends(eng)
    except (BackendError, claude_session.SessionError):
        allowed = False
    try:
        pending = len(claude_session.pending_approvals(eng))
    except ValueError:
        pending = 0
    return {
        "auth": claude_session.auth_status(),
        "allowed": allowed,
        "pending": pending,
        "draft_problem": claude_session.phase_problem(eng, "draft"),
        "has_session": claude_session.saved_session(eng) is not None,
        "reply": claude_session.last_reply(eng),
        "folder_names_client": claude_session.folder_names_client(eng),
        "phases": claude_session.load_phases()["phases"],
    }


def exports(eng: eng_mod.Engagement) -> list[str]:
    """Exported report files, newest first."""
    names = [p.name for p in eng.path("exports").glob("findings_*") if p.is_file()]
    return sorted(names, reverse=True)


def _in_this_review(eng: eng_mod.Engagement, name: str) -> bool:
    """Whether an exported findings_<UTC>.* file was made during the current review."""
    return name.removeprefix("findings_")[:16] >= workfiles.review_started(eng)


def final_report(eng: eng_mod.Engagement, rows: list[FindingRow]) -> dict[str, Any]:
    """Numbers and links for the Final report card."""
    all_exports = exports(eng)
    current = [x for x in all_exports if _in_this_review(eng, x)]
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
        "exports": current,
        "earlier_exports": len(all_exports) - len(current),
    }


def group_problems(problems: list[str]) -> list[dict[str, Any]]:
    """Validation problems by what is wrong, biggest group first, so they can be read."""
    groups: dict[str, list[str]] = {}
    for problem in problems:
        where, sep, what = problem.partition(": ")
        if not sep:
            where, what = "", problem
        groups.setdefault(what, []).append(where)
    rows = [{"what": what, "where": [w for w in where if w]} for what, where in groups.items()]
    return sorted(rows, key=lambda r: -len(r["where"]))


def _scan_facts(masked: Path, run: MaskedRun) -> dict[str, Any]:
    summary = json.loads((masked / "summary.json").read_text(encoding="utf-8"))
    meta = summary.get("run") or {}
    statuses = [str(row.get("status")) for row in run.checks.values()]
    return {
        "name": masked.name,
        "services": sorted(
            {str(r.get("service")) for r in run.checks.values() if r.get("service")}
        ),
        "regions": list(meta.get("regions") or []),
        "vulnerable": statuses.count("VULNERABLE"),
        "manual": statuses.count("MANUAL_REVIEW"),
        "errors": statuses.count("ERROR"),
        "rerun": bool(meta.get("rerun")),
    }


def review_state(
    eng: eng_mod.Engagement,
    triage: list[TriageRow],
    findings: list[FindingRow],
    final: dict[str, Any],
    ready: dict[str, Any],
) -> dict[str, Any]:
    """Where this scan's review stands: the scan, the four steps and the one next thing."""
    masked = eng.latest_masked()
    if masked is None:
        return {"scan": None, "steps": [], "next": {"key": "scan"}}
    run = MaskedRun.load(masked)
    expected = sorted(
        cid
        for cid, row in run.checks.items()
        if row.get("status") in TRIAGE_STATUSES and not row.get("fully_muted")
    )
    triaged = {r.check_id for r in triage}
    untriaged = [c for c in expected if c not in triaged]
    pending = [r.check_id for r in triage if r.state in ("pending", "invalid")]
    to_draft = [
        r.check_id
        for r in triage
        if r.state == "approved" and r.triage and r.triage.decision == "confirm"
    ]
    drafted = {f.check_id for f in findings if f.finding}
    undrafted = [c for c in to_draft if c not in drafted]
    unchecked = final["qa_pending"]
    blocked = len(ready["problems"])

    if not ready["masked_ok"]:
        key = "masked"
    elif pending:  # what only you can do comes first, even if some checks are still untriaged
        key = "decide"
    elif untriaged:
        key = "triage"
    elif undrafted:
        key = "draft"
    elif drafted and (unchecked or final["qa_fail"]):
        key = "qa"
    elif blocked:
        key = "problems"
    elif drafted and not final["exports"]:
        key = "export"
    elif drafted:
        key = "done"
    else:
        key = "nothing"
    position = {"masked": 0, "triage": 0, "decide": 1, "draft": 2, "qa": 2, "problems": 3,
                "export": 3}  # fmt: skip
    finished = [
        not untriaged,
        bool(triage) and not pending,
        bool(drafted) and not undrafted and not unchecked and not final["qa_fail"],
        bool(final["exports"]),
    ]

    def state(index: int) -> str:
        if position.get(key) == index:
            return "now"
        return "done" if finished[index] else "todo"

    qa_done = final["qa_pass"] + final["qa_fail"]
    steps = [
        {"href": "#step-triage", "title": "Triage", "state": state(0),
         "detail": f"{len(expected) - len(untriaged)} of {len(expected)} checks"},
        {"href": "#triage", "title": "Your decisions", "state": state(1),
         "detail": f"{len(triage) - len(pending)} of {len(triage)} decided"},
        {"href": "#findings", "title": "Draft and QA", "state": state(2),
         "detail": f"{len(drafted)} of {len(to_draft)} drafted, {qa_done} QA'd"},
        {"href": "#final", "title": "Evidence and export", "state": state(3),
         "detail": f"{len(final['exports'])} exported file(s)" if final["exports"]
         else "not exported"},
    ]  # fmt: skip
    return {
        "scan": _scan_facts(masked, run),
        "steps": steps,
        "next": {"key": key, "untriaged": untriaged, "undrafted": undrafted, "pending": pending,
                 "unchecked": unchecked, "qa_fail": final["qa_fail"], "blocked": blocked},
        "expected": len(expected),
        "untriaged": untriaged,
        "undrafted": undrafted,
        "to_draft": len(to_draft),
        "problem_groups": group_problems(ready["problems"]),
    }  # fmt: skip


def log_warnings(eng: eng_mod.Engagement, real: bool = False) -> dict[str, Any]:
    """What the leak check finds in the agent logs, which are in no export (D-102).

    A hit is a false alarm or a value that reached the model, so it is shown, not blocking.
    Real words and their context appear only in the page's real-identifier view.
    """
    tm = tokens(eng)
    words: dict[str, dict[str, Any]] = {}
    patterns: dict[str, dict[str, list[int]]] = {}
    for path in sorted((eng.path("work") / "transcripts").glob("*")):
        if not path.is_file():
            continue
        with path.open(encoding="utf-8", errors="replace") as fh:
            for number, line in enumerate(fh, 1):
                for match in real_values_in(line, tm):
                    token = tm.forward[match.group(0)]
                    row = words.setdefault(token, {
                        "token": token, "hits": 0, "files": {},
                        "word": match.group(0) if real else "",
                        "context": line[max(0, match.start() - 60) : match.end() + 60]
                        if real else "",
                        "markable": can_be_common_word(match.group(0)),
                    })  # fmt: skip
                    row["hits"] += 1
                    lines = row["files"].setdefault(path.name, [])
                    if number not in lines:
                        lines.append(number)
                for problem in pattern_problems(line):
                    patterns.setdefault(problem, {}).setdefault(path.name, []).append(number)
    common = [
        {"token": t, "word": tm.reverse.get(t, "") if real else ""} for t in sorted(tm.common)
    ]
    return {
        "words": sorted(words.values(), key=lambda r: -int(r["hits"])),
        "patterns": [{"what": k, "files": v} for k, v in sorted(patterns.items())],
        "common": common,
    }


def set_common_word(eng: eng_mod.Engagement, token: str, common: bool) -> None:
    """Stop or resume flagging one token's value. The value stays masked either way."""
    path = eng.path("vault") / "token_map.json"
    tm = TokenMap.load(path)
    value = tm.reverse.get(token)
    if value is None:
        raise ValueError(f"{token} is not a token of this engagement")
    if common and not can_be_common_word(value):
        raise ValueError(f"{token} looks like a real identifier, so it cannot be a common word")
    if common:
        tm.common.add(token)
    else:
        tm.common.discard(token)
    tm.save(path)


def export_report(eng: eng_mod.Engagement, override_reason: str = "") -> Path:
    """Validate, then write the findings with real identifiers to exports/ (zip + .md).

    With a reason, validation problems no longer stop it; the caller records the override.
    """
    problems = validate_work(eng)
    if problems and not override_reason.strip():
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
    "CHECK_ID_RE",
    "STAGE_ROLE",
    "ExportError",
    "FindingEditError",
    "FindingRow",
    "TriageRow",
    "agent_card",
    "approve_all_confirms",
    "backends",
    "backends_text",
    "build_finding",
    "error_checks",
    "export_report",
    "exports",
    "final_report",
    "finding_path",
    "finding_rows",
    "impact_options",
    "load_finding",
    "log_warnings",
    "operator_notes",
    "readiness",
    "remove_finding",
    "review_state",
    "save_approval",
    "save_backends",
    "save_finding",
    "set_allowed",
    "set_common_word",
    "triage_rows",
    "validate_work",
]
