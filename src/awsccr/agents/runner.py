"""Structured mode: run the triage, write and QA roles on any model backend (D-062).

For each item the runner builds the role prompt and the masked context, calls the
backend, parses the reply as JSON, validates it with the same schema and checks as
``ccr validate-work`` and retries up to twice with the problems. Only valid replies are
written, to the same files Claude Code agents write. Every call is logged to
``work/transcripts/<stage>-<ID>.jsonl`` and every stage run to ``work/ai_runs.jsonl``.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
from pydantic import BaseModel, ValidationError

from awsccr import engagement as eng_mod
from awsccr.agents import context, workfiles
from awsccr.agents.backends import (
    Backend,
    BackendConfig,
    BackendError,
    Message,
    load_backends,
    make_backend,
)
from awsccr.agents.render import Role, roles, spec_sha256
from awsccr.agents.schemas import Finding, QaItem, QaReport, Triage
from awsccr.agents.validate import (
    MaskedRun,
    command_problem,
    expected_impact,
    load_approvals,
    validate_finding,
    validate_triage,
)
from awsccr.core.clock import now
from awsccr.core.provenance import git_commit, tool_version

STAGE_ROLE = {"triage": "analyst", "write": "writer", "qa": "qa"}
TRIAGE_STATUSES = ("VULNERABLE", "MANUAL_REVIEW")
MAX_ATTEMPTS = 3  # first try plus two retries with the validation problems


class RunnerError(Exception):
    pass


@dataclass
class ItemResult:
    check_id: str
    ok: bool
    attempts: int
    path: Path | None = None
    problems: list[str] = field(default_factory=list)


@dataclass
class Item:
    check_id: str
    prompt: str
    parse: Callable[[Any], tuple[BaseModel | None, list[str]]]


# --------------------------------------------------------------------- policy


def allowed_cloud_backends(eng: eng_mod.Engagement) -> list[str]:
    return [str(n) for n in eng.meta.get("allowed_cloud_backends") or []]


def check_policy(eng: eng_mod.Engagement, cfg: BackendConfig) -> None:
    """Local backends are always allowed; cloud ones only when the engagement names them."""
    if cfg.data_location == "cloud" and cfg.name not in allowed_cloud_backends(eng):
        raise RunnerError(
            f"backend {cfg.name} sends (masked) data to a cloud provider and is not allowed "
            "for this engagement: allow it on the AI review page once the client agrees"
        )


def backends_path(eng: eng_mod.Engagement) -> Path:
    return eng.root / "backends.yaml"


# --------------------------------------------------------------------- reply parsing


def extract_json(text: str) -> Any:
    """The JSON object in a reply, tolerating code fences or a sentence around it."""
    text = text.strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("no JSON object in the reply")
    return json.loads(text[start : end + 1])


def _model_problems(exc: ValidationError) -> list[str]:
    return [
        f"{'.'.join(str(p) for p in err['loc']) or '(object)'}: {err['msg']}"
        for err in exc.errors()[:10]
    ]


def _parser(
    model: type[BaseModel], check_id: str, semantic: Callable[[Any], list[str]]
) -> Callable[[Any], tuple[BaseModel | None, list[str]]]:
    def parse(data: Any) -> tuple[BaseModel | None, list[str]]:
        try:
            obj = model.model_validate(data)
        except ValidationError as exc:
            return None, _model_problems(exc)
        if getattr(obj, "check_id", None) != check_id:
            return None, [f'check_id must be "{check_id}"']
        problems = semantic(obj)
        return (obj, []) if not problems else (None, problems)

    return parse


# --------------------------------------------------------------------- stage items


def _latest(eng: eng_mod.Engagement) -> tuple[Path, MaskedRun]:
    masked = eng.latest_masked()
    if masked is None:
        raise RunnerError("no masked run yet: a scan must finish first")
    return masked, MaskedRun.load(masked)


def triage_items(
    eng: eng_mod.Engagement, checks: list[str] | None, redo: bool, include_muted: bool = False
) -> list[Item]:
    """Pending triage items. Fully muted checks (D-077) are skipped unless included or named."""
    masked, run = _latest(eng)
    folder = eng.path("work") / "triage"
    wanted = checks or [
        cid
        for cid, row in sorted(run.checks.items())
        if row.get("status") in TRIAGE_STATUSES and (include_muted or not row.get("fully_muted"))
    ]
    items = []
    for cid in wanted:
        if cid not in run.checks:
            raise RunnerError(f"{cid} is not in the latest masked run")
        if not checks and not redo and (folder / f"{cid}.json").is_file():
            continue
        view = context.check_view(masked, cid)
        rel = f"work/triage/{cid}.json"

        def semantic(t: Triage, rel: str = rel) -> list[str]:
            return validate_triage(t, run, rel)

        items.append(Item(cid, context.triage_prompt(view), _parser(Triage, cid, semantic)))
    return items


def _load_triage(eng: eng_mod.Engagement, cid: str) -> Triage | None:
    path = eng.path("work") / "triage" / f"{cid}.json"
    try:
        return Triage.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValidationError):
        return None


def write_items(eng: eng_mod.Engagement, checks: list[str] | None, redo: bool) -> list[Item]:
    masked, run = _latest(eng)
    approvals = load_approvals(eng)
    folder = eng.path("report") / "findings"
    candidates = checks or sorted(cid for cid, a in approvals.items() if a.status == "approved")
    items = []
    for cid in candidates:
        approval = approvals.get(cid)
        triage = _load_triage(eng, cid)
        if approval is None or approval.status != "approved":
            if checks:
                raise RunnerError(f"{cid} has no approved triage; approve it first")
            continue
        if triage is None or triage.decision != "confirm":
            if checks:
                raise RunnerError(f"{cid}: the approved triage is not a valid confirm decision")
            continue
        if not checks and not redo and (folder / f"{cid}.json").is_file():
            continue
        view = context.check_view(masked, cid)
        impact = approval.potential_impact or expected_impact(run, cid, approval.rating_condition)
        prompt, commands = context.write_prompt(view, triage, approval, impact)
        allowed = {" ".join(c.split()) for c in commands}
        rel = f"report/findings/{cid}.json"

        def semantic(f: Finding, rel: str = rel, allowed: set[str] = allowed) -> list[str]:
            problems = validate_finding(f, run, approvals, rel)
            for i, step in enumerate(f.steps_to_reproduce, 1):
                if step.command and " ".join(step.command.split()) not in allowed:
                    problems.append(f"step {i} command is not one of the listed commands")
            return problems

        items.append(Item(cid, prompt, _parser(Finding, cid, semantic)))
    return items


def qa_items(eng: eng_mod.Engagement, checks: list[str] | None) -> list[Item]:
    masked, run = _latest(eng)
    approvals = load_approvals(eng)
    folder = eng.path("report") / "findings"
    paths = [folder / f"{c}.json" for c in checks] if checks else sorted(folder.glob("*.json"))
    items = []
    for path in paths:
        cid = path.stem
        try:
            finding = Finding.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValidationError) as exc:
            raise RunnerError(f"{cid}: no valid finding to QA ({type(exc).__name__})") from exc
        problems = validate_finding(finding, run, approvals, f"report/findings/{cid}.json")
        for i, step in enumerate(finding.steps_to_reproduce, 1):
            if step.command and (why := command_problem(step.command)):
                problems.append(f"step {i} command {why}")
        view = context.check_view(masked, cid)
        prompt = context.qa_prompt(view, finding, approvals.get(cid), problems)

        def semantic(q: QaItem, problems: list[str] = problems) -> list[str]:
            if problems and q.verdict == "pass":
                return ["the deterministic checks report problems: verdict must be fail"]
            if q.verdict == "fail" and not q.issues:
                return ["a fail verdict needs at least one specific issue"]
            return []

        items.append(Item(cid, prompt, _parser(QaItem, cid, semantic)))
    return items


# --------------------------------------------------------------------- running


def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")


def run_item(
    backend: Backend, stage: str, role: Role, item: Item, transcripts: Path
) -> tuple[BaseModel | None, ItemResult]:
    system = context.system_prompt(role)
    system_sha = hashlib.sha256(system.encode()).hexdigest()
    messages = [Message("user", item.prompt)]
    problems: list[str] = []
    for attempt in range(1, MAX_ATTEMPTS + 1):
        started = time.monotonic()
        record: dict[str, Any] = {
            "at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stage": stage,
            "check_id": item.check_id,
            "backend": backend.config.name,
            "attempt": attempt,
            "role": role.name,
            "system_sha256": system_sha,
            "request": messages[-1].content,
        }
        try:
            completion = backend.complete(system, messages)
        except BackendError as exc:
            record |= {"error": str(exc), "latency_ms": int((time.monotonic() - started) * 1000)}
            _append_jsonl(transcripts / f"{stage}-{item.check_id}.jsonl", record)
            return None, ItemResult(item.check_id, False, attempt, problems=[str(exc)])
        try:
            obj, problems = item.parse(extract_json(completion.text))
        except ValueError as exc:
            obj, problems = None, [f"reply is not a JSON object ({exc})"]
        record |= {
            "model": completion.model,
            "response": completion.text,
            "usage": completion.usage,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "problems": problems,
        }
        _append_jsonl(transcripts / f"{stage}-{item.check_id}.jsonl", record)
        if obj is not None:
            return obj, ItemResult(item.check_id, True, attempt)
        messages += [
            Message("assistant", completion.text),
            Message(
                "user",
                "Your reply was rejected:\n"
                + "\n".join(f"- {p}" for p in problems)
                + "\nSend the corrected, complete JSON object only.",
            ),
        ]
    return None, ItemResult(item.check_id, False, MAX_ATTEMPTS, problems=problems)


def _write(path: Path, obj: BaseModel) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(obj.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def run_stage(
    eng: eng_mod.Engagement,
    stage: str,
    backend_name: str | None = None,
    checks: list[str] | None = None,
    redo: bool = False,
    transport: httpx.BaseTransport | None = None,
    on_item: Callable[[ItemResult, int, int], None] | None = None,
    include_muted: bool = False,
) -> list[ItemResult]:
    """Run one stage on a backend; returns one result per item.

    Triage skips checks whose vulnerable resources are all accepted risks (``fully_muted``
    in the summary, D-077) unless ``include_muted`` is set or the check is named.
    """
    if stage not in STAGE_ROLE:
        raise RunnerError(f"stage must be one of {', '.join(STAGE_ROLE)}")
    workfiles.sync_review(eng)
    cfg = load_backends(backends_path(eng)).get(backend_name, stage)
    check_policy(eng, cfg)
    backend = make_backend(cfg, transport=transport)
    role = next(r for r in roles() if r.name == STAGE_ROLE[stage])
    checks = [c.strip().upper() for c in checks or [] if c.strip()] or None
    if stage == "triage":
        items = triage_items(eng, checks, redo, include_muted)
    elif stage == "write":
        items = write_items(eng, checks, redo)
    else:
        items = qa_items(eng, checks)
    started = now().strftime("%Y-%m-%dT%H:%M:%SZ")
    transcripts = eng.path("work") / "transcripts"
    results: list[ItemResult] = []
    qa_done: dict[str, QaItem] = {}
    for n, item in enumerate(items, 1):
        obj, result = run_item(backend, stage, role, item, transcripts)
        if isinstance(obj, Triage):
            target = eng.path("work") / "triage" / f"{obj.check_id}.json"
            workfiles.archive(eng, target, "triage")
            workfiles.clear_approval(eng, obj.check_id)  # it approved the old decision
            result.path = _write(target, obj)
        elif isinstance(obj, Finding):
            target = eng.path("report") / "findings" / f"{obj.check_id}.json"
            workfiles.archive(eng, target, "finding")
            workfiles.clear_qa(eng, obj.check_id)  # it judged the old text
            result.path = _write(target, obj)
        elif isinstance(obj, QaItem):
            qa_done[obj.check_id] = obj
        results.append(result)
        if on_item:
            on_item(result, n, len(items))
    if stage == "qa" and qa_done:
        path = eng.path("work") / "qa.json"
        previous: dict[str, QaItem] = {}
        if path.is_file() and checks:
            try:
                previous = {i.check_id: i for i in QaReport.model_validate_json(
                    path.read_text(encoding="utf-8")).items}  # fmt: skip
            except ValidationError:
                previous = {}
        merged = previous | qa_done
        report = QaReport(items=[merged[k] for k in sorted(merged)])
        _write(path, report)
        for r in results:
            if r.ok:
                r.path = path
    _append_jsonl(
        eng.path("work") / "ai_runs.jsonl",
        {
            "started_at": started,
            "finished_at": now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "stage": stage,
            "backend": cfg.name,
            "type": cfg.type,
            "model": cfg.model,
            "data_location": cfg.data_location,
            "items": len(results),
            "succeeded": sum(r.ok for r in results),
            "failed": [r.check_id for r in results if not r.ok],
            "tool_version": tool_version(),
            "git_commit": git_commit(),
            "spec_sha256": spec_sha256(),
        },
    )
    return results
