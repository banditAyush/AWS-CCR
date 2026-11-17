"""Re-run chosen checks and merge them into a complete run (D-096).

Agents and the review pages always read the newest masked run, so that run must hold every
check. A run with only the re-run checks would make every other triage and finding fail
validation. The result is therefore a new run folder: a copy of the latest full run with the
chosen checks replaced. The earlier run is left untouched.

The run-level artifacts (exposure, attack paths, IAM analysis) stay as the full scan wrote
them, since they need every check's data; ``summary.json`` records what was re-run.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.agents import workfiles
from awsccr.core.catalog import default_catalog
from awsccr.core.models import CheckResult
from awsccr.core.registry import discover
from awsccr.core.runner import AccountTarget, CheckOutcome, Task, api_call_stats, execute
from awsccr.core.session import AccountSession
from awsccr.privacy.mask import mask_run
from awsccr.reporting.csv_writer import render
from awsccr.reporting.files import write_atomic
from awsccr.reporting.json_writer import write_json
from awsccr.reporting.output import SUMMARY_COLUMNS, write_api_calls, write_run

STAMP = "%Y%m%dT%H%M%SZ"


class RerunError(Exception):
    """A re-run could not start or finish. Messages name no client identifiers."""


@dataclass
class RerunResult:
    run_dir: Path
    masked_dir: Path
    outcomes: list[CheckOutcome]


def _free_name(parent: Path, name: str) -> str:
    """``name``, moved forward a second at a time if a run of that second exists."""
    moment = datetime.strptime(name, STAMP).replace(tzinfo=UTC)
    while (parent / moment.strftime(STAMP)).exists():
        moment += timedelta(seconds=1)
    return moment.strftime(STAMP)


def _load(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def merge_run(base: Path, partial: Path) -> Path:
    """A new run beside ``base``: its copy with ``partial``'s checks replaced."""
    target = base.parent / _free_name(base.parent, max(partial.name, base.name))
    shutil.copytree(base, target)
    summary = _load(target / "summary.json")
    fresh = _load(partial / "summary.json")
    rows = {row["check_id"]: row for row in summary.get("checks", [])}
    for row in fresh.get("checks", []):
        old = rows.get(row["check_id"])
        if old is not None:
            shutil.rmtree(target / old["output_path"], ignore_errors=True)
        source = partial / row["output_path"]
        if source.is_dir():
            shutil.copytree(source, target / row["output_path"])
        rows[row["check_id"]] = row
    # Keep the catalog order of the full run; a check it did not have goes at the end.
    order = [row["check_id"] for row in summary.get("checks", [])]
    order += [cid for cid in rows if cid not in order]
    summary["checks"] = [rows[cid] for cid in order]
    summary["status_counts"] = dict(sorted(Counter(r["status"] for r in rows.values()).items()))
    summary.setdefault("run", {})["rerun"] = {
        "of": base.name,
        "checks": sorted(r["check_id"] for r in fresh.get("checks", [])),
    }
    # Every request stays in the call log (D-095), from both runs.
    calls = [
        *_load(target / "api_calls.json").get("calls", []),
        *_load(partial / "api_calls.json").get("calls", []),
    ]
    dropped = sum(int((s.get("api_calls") or {}).get("not_logged") or 0) for s in (summary, fresh))
    summary["api_calls"] = api_call_stats(calls, dropped)
    write_api_calls(target, calls)
    operations = {
        json.dumps(op, sort_keys=True): op
        for doc in (_load(target / "operations.json"), _load(partial / "operations.json"))
        for op in doc.get("operations", [])
    }
    write_json(target / "operations.json", {"operations": list(operations.values())})
    write_json(target / "summary.json", summary)
    write_atomic(
        target / "summary.csv",
        render([{k: r.get(k, "") for k in SUMMARY_COLUMNS} for r in summary["checks"]],
               SUMMARY_COLUMNS),
    )  # fmt: skip
    return target


def rerun_checks(
    eng: eng_mod.Engagement,
    session: AccountSession,
    check_ids: Iterable[str],
    progress: Callable[[Task, CheckResult], None] | None = None,
) -> RerunResult:
    """Run the checks with the confirmed scope, merge, mask and verify."""
    scope = eng.meta.get("scope") or {}
    if not scope.get("account_id"):
        raise RerunError("no confirmed scope: run the first scan from the UI")
    if session.account_id != str(scope["account_id"]):
        raise RerunError("the credentials now point at a different account: refusing")
    wanted = {c.strip().upper() for c in check_ids if c.strip()}
    if not wanted:
        raise RerunError("no check IDs given")
    selected = [r for r in discover(default_catalog()) if r.entry.check_id in wanted]
    unknown = wanted - {r.entry.check_id for r in selected}
    if unknown:
        raise RerunError(f"unknown check IDs: {', '.join(sorted(unknown))}")
    regions, skipped = session.resolve_regions(scope.get("regions") or "all")
    result = execute(
        selected,
        [AccountTarget(session, regions, skipped)],
        client=eng.client,
        config=eng.checks_config(),
        global_home_region=session.home_region,
        progress=progress,
        post=eng.post_options(),
    )
    base = eng.latest_run()
    if base is None:
        run_dir = write_run(result, eng.path("runs"))
    else:
        # Real data: staged in an owner-only folder inside the engagement, then removed.
        staging = Path(tempfile.mkdtemp(dir=eng.root, prefix=".rerun-"))
        try:
            run_dir = merge_run(base, write_run(result, staging))
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    masked = mask_run(run_dir, eng.path("masked"), eng.path("vault") / "token_map.json")
    if masked.problems:
        raise RerunError("masking verification failed: do not use agents on this run")
    workfiles.sync_review(eng)
    return RerunResult(run_dir, masked.masked_dir, list(result.outcomes))
