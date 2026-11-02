"""In-memory state of the local web UI: who is connected, and the running scan.

Nothing here is written to disk. Credentials live only in ``Access.target`` for the
lifetime of the server process (D-056).
"""

from __future__ import annotations

import threading
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.core.catalog import default_catalog
from awsccr.core.config import Target
from awsccr.core.models import CheckResult, Scope
from awsccr.core.registry import RegisteredCheck, discover
from awsccr.core.runner import AccountTarget, Task, execute, plan
from awsccr.core.session import AccountSession
from awsccr.reporting.output import write_run


@dataclass
class Access:
    target: Target
    session: AccountSession
    identity: dict[str, Any]
    confirmed: bool = False


@dataclass
class Job:
    total: int = 0
    done: int = 0
    status: str = "running"  # running | done | failed
    events: list[str] = field(default_factory=list)
    run_dir: Path | None = None
    masked_dir: Path | None = None
    mask_problems: list[str] = field(default_factory=list)
    error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def log(self, line: str) -> None:
        with self.lock:
            self.events.append(line)


@dataclass
class AppState:
    engagements_dir: Path
    csrf_token: str
    access: dict[str, Access] = field(default_factory=dict)
    jobs: dict[str, Job] = field(default_factory=dict)
    ai_jobs: dict[str, Job] = field(default_factory=dict)
    _registered: list[RegisteredCheck] | None = None

    def registered(self) -> list[RegisteredCheck]:
        if self._registered is None:
            self._registered = discover(default_catalog())
        return self._registered


def select(registered: list[RegisteredCheck], services: list[str]) -> list[RegisteredCheck]:
    if not services:
        return list(registered)
    wanted = {s.lower() for s in services}
    return [r for r in registered if r.entry.service_slug in wanted]


def start_scan(
    state: AppState,
    slug: str,
    eng: eng_mod.Engagement,
    services: list[str],
    regions: list[str] | str,
) -> Job:
    """Run the selected checks in a background thread; returns the job immediately."""
    access = state.access[slug]
    job = Job()
    state.jobs[slug] = job
    selected = select(state.registered(), services)
    needs_regions = any(r.check.effective_scope(r.entry) is Scope.REGIONAL for r in selected)

    def work() -> None:
        try:
            post = eng.post_options()
            if post.mutelist_path is not None:  # an invalid mutelist fails before AWS calls
                from awsccr.core.mutelist import load_mutelist

                load_mutelist(post.mutelist_path)
            resolved, skipped = (
                access.session.resolve_regions(regions) if needs_regions else ([], [])
            )
            if skipped:
                job.log(f"Regions not enabled, skipped: {', '.join(skipped)}")
            targets = [AccountTarget(access.session, resolved, skipped)]
            job.total = len(plan(selected, targets))
            job.log(f"Running {len(selected)} checks ({job.total} tasks)...")

            def progress(task: Task, result: CheckResult) -> None:
                job.done += 1
                where = task.region or "global"
                errors = f", {len(result.errors)} error(s)" if result.errors else ""
                vuln = len(result.vulnerable_resources)
                job.log(f"{task.registered.entry.check_id} {where}: {vuln} vulnerable{errors}")

            config = eng.checks_config()
            result = execute(
                selected,
                targets,
                client=eng.client,
                config=config,
                global_home_region=access.session.home_region,
                progress=progress,
                post=post,
            )
            job.run_dir = write_run(result, eng.path("runs"))
            job.log(f"Output written: {job.run_dir.relative_to(eng.root)}")
            if eng.meta.get("masking", True):
                from awsccr.privacy.mask import mask_run

                masked = mask_run(
                    job.run_dir, eng.path("masked"), eng.path("vault") / "token_map.json"
                )
                job.masked_dir = masked.masked_dir
                job.mask_problems = masked.problems
                job.log(
                    "Masked copy verified for AI agents."
                    if not masked.problems
                    else f"Masking verification FAILED ({len(masked.problems)} problem(s))."
                )
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Scan failed: " + job.error)
            job.log(traceback.format_exc(limit=3).splitlines()[-1])
            job.status = "failed"

    threading.Thread(target=work, name=f"scan-{slug}", daemon=True).start()
    return job


def start_ai_job(
    state: AppState, slug: str, eng: eng_mod.Engagement, stage: str, backend: str
) -> Job:
    """Run one structured-mode stage in a background thread (D-063)."""
    from awsccr.agents.runner import ItemResult, run_stage

    job = Job()
    state.ai_jobs[slug] = job
    job.log(f"{stage}: starting on backend {backend}...")

    def progress(result: ItemResult, n: int, total: int) -> None:
        job.total, job.done = total, n
        state_text = "ok" if result.ok else "FAILED"
        job.log(f"[{n}/{total}] {result.check_id}: {state_text} ({result.attempts} attempt(s))")
        for problem in result.problems:
            job.log(f"    {problem}")

    def work() -> None:
        try:
            results = run_stage(eng, stage, backend, on_item=progress)
            failed = sum(not r.ok for r in results)
            job.log(
                "Nothing to do for this stage."
                if not results
                else f"Done: {len(results) - failed} written, {failed} failed."
            )
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"

    threading.Thread(target=work, name=f"ai-{slug}", daemon=True).start()
    return job


def start_evidence_job(state: AppState, slug: str, eng: eng_mod.Engagement) -> Job:
    """Capture PoC evidence with the connected, confirmed session (D-065)."""
    from awsccr import evidence

    access = state.access[slug]
    job = Job()
    state.ai_jobs[slug] = job
    job.log("Capturing evidence: running each finding's read-only commands...")

    def progress(item: evidence.StepEvidence, n: int, total: int) -> None:
        job.total, job.done = total, n
        detail = f"exit {item.exit_code}" if item.exit_code is not None else item.note
        job.log(f"[{n}/{total}] {item.check_id} step {item.step}: {item.status} ({detail})")

    def work() -> None:
        try:
            creds = access.session.boto_session.get_credentials()
            if creds is None:
                raise evidence.EvidenceError("the connected session has no credentials")
            frozen = creds.get_frozen_credentials()
            env = evidence.cli_env(
                frozen.access_key, frozen.secret_key, frozen.token, access.session.home_region
            )
            result = evidence.capture(
                eng, env, str(access.identity.get("Account", "")), on_step=progress
            )
            counts = ", ".join(f"{v} {k}" for k, v in sorted(result.counts().items()))
            job.log(f"Done: {counts or 'no commands to run'}.")
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"

    threading.Thread(target=work, name=f"evidence-{slug}", daemon=True).start()
    return job
