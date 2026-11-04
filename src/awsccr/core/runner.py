"""Plans and executes (check, account, region) tasks and aggregates the results."""

from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from awsccr.core.aws_helpers import (
    CALL_LOG,
    RECORDER,
    AwsCallError,
    RecordedOperation,
    call_account,
)
from awsccr.core.base_check import CheckContext
from awsccr.core.catalog import CatalogEntry
from awsccr.core.collector import CollectorCache
from awsccr.core.config import ChecksConfig
from awsccr.core.models import CheckError, CheckResult, Scope, Status
from awsccr.core.postprocess import PostContext, PostOptions
from awsccr.core.postprocess import apply as apply_postprocess
from awsccr.core.provenance import provenance
from awsccr.core.redact import scrub_text
from awsccr.core.registry import RegisteredCheck
from awsccr.core.session import AccountSession
from awsccr.core.status import aggregate
from awsccr.rating import Rating, resolve

log = logging.getLogger(__name__)
MAX_EXCEPTION_MESSAGE = 200


@dataclass(frozen=True)
class AccountTarget:
    """A session plus the regions resolved for it."""

    session: AccountSession
    regions: list[str]
    skipped_regions: list[str] = field(default_factory=list)
    organization: str | None = None  # the organization target this account came from (D-078)


@dataclass(frozen=True)
class Task:
    registered: RegisteredCheck
    target: AccountTarget
    region: str | None


@dataclass
class CheckOutcome:
    entry: CatalogEntry
    rating: Rating
    status: Status
    reason: str
    results: list[CheckResult]
    started_at: str
    ended_at: str

    @property
    def resources(self) -> list[Any]:
        return [r for res in self.results for r in res.resources]

    @property
    def vulnerable_resources(self) -> list[Any]:
        return [r for res in self.results for r in res.vulnerable_resources]

    @property
    def errors(self) -> list[CheckError]:
        return [e for res in self.results for e in res.errors]


@dataclass
class RunInfo:
    client: str
    accounts: list[dict[str, Any]]
    regions: list[str]
    global_home_region: str
    started_at: str
    ended_at: str = ""
    disabled_checks: list[str] = field(default_factory=list)
    provenance: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    info: RunInfo
    outcomes: list[CheckOutcome]
    operations: list[RecordedOperation] = field(default_factory=list)
    # Filled by post-process steps (D-074): run-level documents written next to
    # summary.json as <name>.json (+ <name>.csv when they hold a "resources"
    # list), top-level summary fields, and per-check summary fields.
    artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)
    summary_extras: dict[str, Any] = field(default_factory=dict)
    check_extras: dict[str, dict[str, Any]] = field(default_factory=dict)
    # Every AWS call attempt made by this process for the run (D-084).
    api_calls: list[dict[str, Any]] = field(default_factory=list)


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def plan(checks: Sequence[RegisteredCheck], targets: Sequence[AccountTarget]) -> list[Task]:
    """Global checks run once per account; regional checks once per region.

    A regional check with ``global_pass`` also gets one ``region=None`` task
    per account (D-005).
    """
    tasks: list[Task] = []
    for reg in checks:
        scope = reg.check.effective_scope(reg.entry)
        for target in targets:
            if scope is Scope.GLOBAL:
                tasks.append(Task(reg, target, None))
                continue
            tasks.extend(Task(reg, target, region) for region in target.regions)
            if reg.check.global_pass:
                tasks.append(Task(reg, target, None))
    return tasks


def _safe_account_id(session: AccountSession) -> str:
    try:
        return session.account_id
    except AwsCallError:
        return ""


def run_task(task: Task, config: ChecksConfig, collectors: CollectorCache) -> CheckResult:
    """Run one task. Never raises: failures become ERROR results."""
    entry = task.registered.entry
    session = task.target.session
    ctx = CheckContext(
        session=session, entry=entry, region=task.region, config=config, collectors=collectors
    )
    try:
        result = task.registered.check.run(ctx)
    except AwsCallError as exc:
        account_id = _safe_account_id(session)
        result = CheckResult(check_id=entry.check_id, status=Status.ERROR)
        result.errors.append(exc.to_check_error(account_id, task.region))
    except Exception as exc:
        log.exception("check %s failed", entry.check_id)
        message = scrub_text(f"{type(exc).__name__}: {exc}")[:MAX_EXCEPTION_MESSAGE]
        result = CheckResult(check_id=entry.check_id, status=Status.ERROR)
        result.errors.append(
            CheckError(
                error_type="CheckException",
                message=message,
                account_id=_safe_account_id(session),
                region=task.region,
            )
        )
    result.check_id = entry.check_id
    result.account_id = result.account_id or _safe_account_id(session)
    result.region = task.region
    return result


def execute(
    checks: Sequence[RegisteredCheck],
    targets: Sequence[AccountTarget],
    *,
    client: str,
    config: ChecksConfig | None = None,
    concurrency: int = 8,
    global_home_region: str = "us-east-1",
    progress: Callable[[Task, CheckResult], None] | None = None,
    post: PostOptions | None = None,
) -> RunResult:
    config = config or ChecksConfig()
    enabled = [c for c in checks if c.entry.check_id not in config.disabled]
    disabled = [c.entry.check_id for c in checks if c.entry.check_id in config.disabled]
    info = RunInfo(
        client=client,
        accounts=[
            {
                "name": t.session.name,
                "account_id": _safe_account_id(t.session),
                "regions": t.regions,
                "skipped_regions": t.skipped_regions,
                **({"organization": t.organization} if t.organization else {}),
            }
            for t in targets
        ],
        regions=sorted({r for t in targets for r in t.regions}),
        global_home_region=global_home_region,
        started_at=now(),
        disabled_checks=disabled,
        provenance=provenance(config),
    )
    tasks = plan(enabled, targets)
    collectors = CollectorCache()
    by_check: dict[str, list[CheckResult]] = defaultdict(list)
    started: dict[str, str] = {}
    ended: dict[str, str] = {}

    def work(task: Task) -> tuple[Task, CheckResult, str, str]:
        t0 = now()
        session = task.target.session
        account = _safe_account_id(session)
        with call_account(account, getattr(session, "principal_arn", "") if account else ""):
            res = run_task(task, config, collectors)
        return task, res, t0, now()

    # Progress is reported as tasks finish, so one slow task (e.g. a large IAM
    # download) never makes the scan look stuck. Results are then gathered in plan
    # order so the output does not depend on timing.
    finished: dict[int, tuple[Task, CheckResult, str, str]] = {}
    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(work, task): i for i, task in enumerate(tasks)}
        for future in as_completed(futures):
            finished[futures[future]] = item = future.result()
            if progress:
                progress(item[0], item[1])
    for i in range(len(tasks)):
        task, res, t0, t1 = finished[i]
        cid = task.registered.entry.check_id
        by_check[cid].append(res)
        started[cid] = min(started.get(cid, t0), t0)
        ended[cid] = max(ended.get(cid, t1), t1)

    outcomes: list[CheckOutcome] = []
    for reg in enabled:
        cid = reg.entry.check_id
        results = by_check.get(cid, [])
        if not results:
            status, reason = (
                Status.NOT_APPLICABLE,
                ("No tasks were planned (no regions selected for a regional check)."),
            )
        else:
            status, reason = aggregate(results, reg.entry.automation)
        outcomes.append(
            CheckOutcome(
                entry=reg.entry,
                rating=resolve(reg.entry, config),
                status=status,
                reason=reason,
                results=results,
                started_at=started.get(cid, info.started_at),
                ended_at=ended.get(cid, info.started_at),
            )
        )
    run = RunResult(info=info, outcomes=outcomes)
    apply_postprocess(run, PostContext(collectors, config, post or PostOptions()))
    info.ended_at = now()
    run.operations = RECORDER.operations()
    run.api_calls, dropped = CALL_LOG.take()
    _fill_owner(run.api_calls, targets)
    run.summary_extras["api_calls"] = api_call_stats(run.api_calls, dropped)
    return run


def _fill_owner(calls: list[dict[str, Any]], targets: Sequence[AccountTarget]) -> None:
    """Setup calls made before any task (region lookup, identity) carry no account.

    With one target their owner is certain, so fill it in (D-095); with several it is
    left blank rather than guessed.
    """
    if len(targets) != 1:
        return
    session = targets[0].session
    account = _safe_account_id(session)
    principal = str(getattr(session, "principal_arn", "") or "") if account else ""
    for c in calls:
        if not c.get("account_id"):
            c["account_id"] = account
        if "principal_arn" in c and not c["principal_arn"]:
            c["principal_arn"] = principal


def api_call_stats(calls: Sequence[dict[str, Any]], dropped: int = 0) -> dict[str, Any]:
    """Counts for summary.json: total calls, errors, refusals and non read-only calls sent."""
    return {
        "total": len(calls),
        "errors": sum(1 for c in calls if c["outcome"] not in ("ok", "refused", "retried")),
        "retried": sum(1 for c in calls if c["outcome"] == "retried"),
        "refused": sum(1 for c in calls if c["outcome"] == "refused"),
        "mutating_calls_sent": sum(
            1 for c in calls if not c["read_only"] and c["outcome"] != "refused"
        ),
        "not_logged": dropped,
        "file": "api_calls.json",
    }
