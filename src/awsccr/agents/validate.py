"""Deterministic checks on agent outputs before a human sees them (D-059).

Problems never echo real identifiers. Validation runs on the operator's machine, so it
may use the token map to detect leaks.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from awsccr import engagement as eng_mod
from awsccr.agents import workfiles
from awsccr.agents.schemas import (
    SEVERITY_TO_IMPACT,
    Approval,
    Finding,
    Impact,
    QaReport,
    Triage,
)
from awsccr.privacy.mask import verify
from awsccr.privacy.tokens import TokenMap

AWS_CMD_RE = re.compile(
    r"^aws\s+[a-z0-9-]+\s+(?:(?:describe|get|list|lookup|search)-[a-z0-9-]+|ls)(?:\s|$)"
)
SHELL_META = re.compile(r"[;&|`<>]|\$\(")
# Read-only operations without a read prefix (core READ_ONLY_EXCEPTIONS), in CLI form.
CLI_READ_EXCEPTIONS = re.compile(
    r"^aws\s+(?:iam\s+generate-credential-report|inspector2\s+batch-get-account-status)(?:\s|$)"
)


@dataclass
class MaskedRun:
    """What the agents were allowed to see: the latest masked run."""

    path: Path
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)  # summary rows
    docs: dict[str, dict[str, Any]] = field(default_factory=dict)  # all_resources.json

    @classmethod
    def load(cls, path: Path) -> MaskedRun:
        summary = json.loads((path / "summary.json").read_text(encoding="utf-8"))
        run = cls(path=path)
        for row in summary.get("checks", []):
            run.checks[row["check_id"]] = row
            doc = path / row["output_path"] / "all_resources.json"
            if doc.is_file():
                run.docs[row["check_id"]] = json.loads(doc.read_text(encoding="utf-8"))
        return run

    def text(self, check_id: str) -> str:
        return json.dumps(self.docs.get(check_id, {}), default=str)

    def resource_refs(self, check_id: str) -> set[str]:
        refs: set[str] = set()
        for r in self.docs.get(check_id, {}).get("resources", []):
            for key in ("resource_name", "resource_id", "resource_arn"):
                if r.get(key):
                    refs.add(str(r[key]))
        return refs

    def rating_options(self, check_id: str) -> list[dict[str, Any]]:
        return list(self.docs.get(check_id, {}).get("check", {}).get("rating_options", []))

    def severity(self, check_id: str) -> str:
        return str(self.checks.get(check_id, {}).get("severity", ""))


def expected_impact(run: MaskedRun, check_id: str, rating_condition: str | None) -> Impact | None:
    """Impact implied by the catalog severity or the chosen rating row; None if unknown."""
    severity = run.severity(check_id)
    if severity != "TBD":
        return SEVERITY_TO_IMPACT.get(severity)
    for option in run.rating_options(check_id):
        if (option.get("condition") or "").strip() == (rating_condition or "").strip():
            return SEVERITY_TO_IMPACT.get(str(option.get("severity")))
    return None


def command_problem(command: str) -> str | None:
    cmd = " ".join(command.split())
    if SHELL_META.search(cmd):
        return "contains shell operators"
    if not AWS_CMD_RE.match(cmd) and not CLI_READ_EXCEPTIONS.match(cmd):
        return "is not a read-only AWS CLI command (aws <service> describe-/get-/list-...)"
    return None


def load_approvals(eng: eng_mod.Engagement) -> dict[str, Approval]:
    path = eng.path("work") / "approvals.json"
    if not path.is_file():
        return {}
    raw = json.loads(path.read_text(encoding="utf-8"))
    approvals = {k: Approval.model_validate(v) for k, v in raw.items()}
    # A decision covers the triage it was given on: a rewritten triage needs a new one.
    return {
        k: a
        for k, a in approvals.items()
        if a.triage_sha is None or a.triage_sha == workfiles.triage_sha(eng, k)
    }


def _parse(model: type[BaseModel], path: Path, problems: list[str], rel: str) -> Any:
    try:
        return model.model_validate_json(path.read_text(encoding="utf-8"))
    except ValidationError as exc:
        for err in exc.errors()[:5]:
            loc = ".".join(str(p) for p in err["loc"]) or "(file)"
            problems.append(f"{rel}: {loc}: {err['msg']}")
    except (OSError, ValueError) as exc:
        problems.append(f"{rel}: unreadable ({type(exc).__name__})")
    return None


def validate_triage(t: Triage, run: MaskedRun, rel: str) -> list[str]:
    problems: list[str] = []
    if t.check_id not in run.checks:
        return [f"{rel}: {t.check_id} is not in the masked run"]
    if run.severity(t.check_id) == "TBD":
        conditions = [str(o.get("condition") or "").strip() for o in run.rating_options(t.check_id)]
        if t.decision == "confirm" and (t.rating_condition or "").strip() not in conditions:
            problems.append(f"{rel}: rating_condition must be one of the check's rating rows")
    expected = expected_impact(run, t.check_id, t.rating_condition)
    if t.decision == "confirm" and expected and t.potential_impact != expected:
        problems.append(f"{rel}: potential_impact {t.potential_impact} != expected {expected}")
    text = run.text(t.check_id)
    for ref in [*t.evidence_refs, *t.false_positive_resources]:
        if ref not in text:
            problems.append(f"{rel}: evidence reference '{ref}' is not in the masked output")
    return problems


def validate_finding(
    f: Finding, run: MaskedRun, approvals: dict[str, Approval], rel: str
) -> list[str]:
    problems: list[str] = []
    if f.check_id not in run.checks:
        return [f"{rel}: {f.check_id} is not in the masked run"]
    approval = approvals.get(f.check_id)
    if approval is None or approval.status != "approved":
        problems.append(f"{rel}: no approved triage for {f.check_id}; draft only approved items")
    else:
        expected = approval.potential_impact or expected_impact(
            run, f.check_id, approval.rating_condition
        )
        if expected and f.potential_impact != expected:
            problems.append(f"{rel}: potential_impact {f.potential_impact} != approved {expected}")
    refs = run.resource_refs(f.check_id)
    for res in f.affected_resources:
        if not any(res == r or res in r or r in res for r in refs):
            problems.append(f"{rel}: affected resource '{res}' is not a resource of this check")
    for i, step in enumerate(f.steps_to_reproduce, 1):
        if not step.command:
            continue
        why = command_problem(step.command)
        if why:
            problems.append(f"{rel}: step {i} command {why}")
    return problems


def validate_work(eng: eng_mod.Engagement) -> list[str]:
    """All problems in work/ and report/; an empty list means the outputs are usable."""
    masked = eng.latest_masked()
    if masked is None:
        return ["no masked run: nothing to validate against"]
    run = MaskedRun.load(masked)
    problems: list[str] = []
    for path in sorted((eng.path("work") / "triage").glob("*.json")):
        rel = str(path.relative_to(eng.root))
        t = _parse(Triage, path, problems, rel)
        if t is not None:
            if path.stem != t.check_id:
                problems.append(f"{rel}: file name must be {t.check_id}.json")
            problems += validate_triage(t, run, rel)
    approvals = load_approvals(eng)
    for path in sorted((eng.path("report") / "findings").glob("*.json")):
        rel = str(path.relative_to(eng.root))
        f = _parse(Finding, path, problems, rel)
        if f is not None:
            if path.stem != f.check_id:
                problems.append(f"{rel}: file name must be {f.check_id}.json")
            problems += validate_finding(f, run, approvals, rel)
    qa = eng.path("work") / "qa.json"
    if qa.is_file():
        _parse(QaReport, qa, problems, str(qa.relative_to(eng.root)))
    tokens = TokenMap.load(eng.path("vault") / "token_map.json")
    # Agent logs are not in any export, so they warn on the AI review page instead (D-102).
    for leak in verify(eng.path("work"), tokens, skip=("transcripts",)):
        problems.append(f"work/{leak}")
    for leak in verify(eng.path("report"), tokens):
        problems.append(f"report/{leak}")
    return problems
