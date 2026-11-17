"""In-memory state of the local web UI: who is connected, and the running scan.

Nothing here is written to disk. Credentials live only in ``Access.target`` for the
lifetime of the server process (D-056).
"""

from __future__ import annotations

import dataclasses
import threading
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from awsccr import engagement as eng_mod
from awsccr.agents import workfiles
from awsccr.core import auditlog
from awsccr.core.catalog import default_catalog
from awsccr.core.config import Target
from awsccr.core.models import CheckResult, Scope
from awsccr.core.org import OrgListing
from awsccr.core.registry import RegisteredCheck, discover
from awsccr.core.runner import Task, execute, plan
from awsccr.core.session import AccountSession
from awsccr.core.targets import apply_expansion, expand_targets
from awsccr.reporting.output import write_run


@dataclass
class Access:
    """A connected identity. For an organization, ``session`` is the org reader (D-080)."""

    target: Target
    session: AccountSession
    identity: dict[str, Any]
    confirmed: bool = False
    org: OrgListing | None = None
    org_accounts: list[str] = field(default_factory=list)  # account IDs the user confirmed

    @property
    def method(self) -> str:
        if self.target.organization is not None:
            return "organization"
        if self.target.credentials:
            return "keys"
        return "role" if self.target.role_arn else "profile"

    def scan_target(self) -> Target:
        """The target to expand. For an organization only the confirmed accounts run.

        Accounts the user unticked are added to ``exclude_accounts``; when no
        ``include_accounts`` were given, the include list becomes every account
        listed at confirmation, so an account that joins the organization later
        is skipped rather than scanned without confirmation.
        """
        org = self.target.organization
        if org is None or self.org is None:
            return self.target
        listed = [a.id for a in self.org.selected] + [a.id for a in self.org.skipped]
        unticked = [a.id for a in self.org.selected if a.id not in self.org_accounts]
        source = dataclasses.replace(
            org,
            include_accounts=org.include_accounts or tuple(listed),
            exclude_accounts=tuple(dict.fromkeys([*org.exclude_accounts, *unticked])),
        )
        return dataclasses.replace(self.target, organization=source)


@dataclass
class Job:
    total: int = 0
    done: int = 0
    status: str = "running"  # running | done | failed | stopped
    events: list[str] = field(default_factory=list)
    run_dir: Path | None = None
    masked_dir: Path | None = None
    mask_problems: list[str] = field(default_factory=list)
    error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)
    cancel: Callable[[], None] | None = None  # set by jobs that can be stopped
    label: str = ""  # what the job is, in words
    scan: str = ""  # the masked scan it worked on; a job from an earlier scan is not shown
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    outcome: str = ""  # one line for the job card
    missing: list[str] = field(default_factory=list)  # checks expected but not written

    def log(self, line: str) -> None:
        with self.lock:
            self.events.append(line)

    def save_log(self, path: Path) -> None:
        """Persist the job's progress lines (D-084). Never raises."""
        with self.lock:
            text = "".join(f"{line}\n" for line in self.events)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError:
            pass


def finish_job(
    job: Job, eng: eng_mod.Engagement, kind: str, command: list[str], started: float
) -> None:
    """Save the job log next to its run (or in runs/) and add a command-log entry."""
    job.finished_at = time.time()
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(started))
    log_path = (
        job.run_dir / f"{kind}.log" if job.run_dir else eng.path("runs") / f"{kind}-{stamp}.log"
    )
    job.save_log(log_path)
    auditlog.record(
        eng.path("runs") / auditlog.LOG_NAME,
        source="web",
        command=command,
        started=started,
        exit_code=0 if job.status == "done" else 1,
        error=job.error or "",
        extra={"job_log": str(log_path.relative_to(eng.root))},
    )


def _scan_name(eng: eng_mod.Engagement) -> str:
    masked = eng.latest_masked()
    return masked.name if masked else ""


@dataclass
class AppState:
    engagements_dir: Path
    csrf_token: str
    access: dict[str, Access] = field(default_factory=dict)
    jobs: dict[str, Job] = field(default_factory=dict)
    ai_jobs: dict[str, Job] = field(default_factory=dict)
    sweep_jobs: dict[str, Job] = field(default_factory=dict)  # secrets sweeps (D-105)
    _registered: list[RegisteredCheck] | None = None

    def stop_jobs(self) -> None:
        """Stop what can be stopped, so no agent outlives the server."""
        for job in self.ai_jobs.values():
            if job.cancel is not None:
                job.cancel()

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

    started = time.time()
    command = ["web", "scan", f"services={','.join(services) or 'all'}", f"regions={regions}"]

    def work() -> None:
        try:
            post = eng.post_options()
            # Invalid optional files fail before any AWS call (D-076, D-077).
            if post.context_path is not None:
                from awsccr.rating.context import load_context

                load_context(post.context_path)
            if post.mutelist_path is not None:
                from awsccr.core.mutelist import load_mutelist

                load_mutelist(post.mutelist_path)
            # Plain and organization access both go through expand_targets (D-078).
            # The opener hands back the session opened on the Access page, so MFA is
            # never asked twice and nothing is re-read from disk.
            expanded = expand_targets(
                [access.scan_target()],
                home_region=access.session.home_region,
                region_request=regions if needs_regions else None,
                max_attempts=access.session.max_attempts,
                token_prompt=lambda _serial: "",
                opener=lambda *_args, **_kwargs: access.session,
            )
            for note in expanded.notes:
                job.log(note)
            targets = expanded.account_targets
            if not targets:
                detail = "; ".join(f"{f.name}: {f.message}" for f in expanded.failures)
                raise RuntimeError(
                    "no accounts could be opened" + (f" ({detail})" if detail else "")
                )
            if access.org is not None:
                job.log(f"Accounts to scan: {len(targets)}")
            job.total = len(plan(selected, targets))
            job.log(f"Running {len(selected)} checks ({job.total} tasks)...")
            many = len(targets) > 1

            def progress(task: Task, result: CheckResult) -> None:
                job.done += 1
                where = task.region or "global"
                if many:
                    where = f"{task.target.session.name} {where}"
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
            if expanded.organizations or expanded.failures or expanded.skipped:
                apply_expansion(result, expanded)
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
                ai_job = state.ai_jobs.get(slug)
                if not (ai_job and ai_job.status == "running"):
                    workfiles.sync_review(eng)  # else the AI review page does it when that ends
            for failure in expanded.failures:
                job.log(
                    f"ACCOUNT NOT SCANNED: {failure.name} ({failure.account_id or 'unknown'}): "
                    f"{failure.error_type}: {failure.message}"
                )
            if expanded.failures:
                job.log(
                    f"{len(expanded.failures)} account(s) could not be scanned; they are listed "
                    "as ERROR in the results (accounts_status)."
                )
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Scan failed: " + job.error)
            job.log(traceback.format_exc(limit=3).splitlines()[-1])
            job.status = "failed"
        finally:
            finish_job(job, eng, "scan", command, started)

    threading.Thread(target=work, name=f"scan-{slug}", daemon=True).start()
    return job


def start_ai_job(
    state: AppState,
    slug: str,
    eng: eng_mod.Engagement,
    stage: str,
    backend: str,
    checks: list[str] | None = None,
    include_muted: bool = False,
    then_qa: bool = False,
) -> Job:
    """Run one structured-mode stage in a background thread (D-063), optionally then QA."""
    from awsccr.agents.runner import ItemResult, run_stage

    what = f" for {', '.join(checks)}" if checks else ""
    names = {"triage": "Triage", "write": "Draft findings", "qa": "QA"}
    label = f"{'Draft findings and QA' if then_qa else names.get(stage, stage)}{what}"
    job = Job(label=f"{label} on {backend}", scan=_scan_name(eng))
    state.ai_jobs[slug] = job
    job.log(f"{stage}: starting on backend {backend}{what}...")

    def progress(result: ItemResult, n: int, total: int) -> None:
        job.total, job.done = total, n
        state_text = "ok" if result.ok else "FAILED"
        job.log(f"[{n}/{total}] {result.check_id}: {state_text} ({result.attempts} attempt(s))")
        for problem in result.problems:
            job.log(f"    {problem}")

    started = time.time()

    def work() -> None:
        try:
            # Named checks are always redone (the runner skips only unnamed ones).
            results = run_stage(
                eng, stage, backend, checks=checks, on_item=progress, include_muted=include_muted
            )
            failed = sum(not r.ok for r in results)
            job.outcome = (
                "Nothing to do for this stage."
                if not results
                else f"Done: {len(results) - failed} written, {failed} failed."
            )
            job.missing = [r.check_id for r in results if not r.ok]
            job.done = len(results) - failed  # written, not merely attempted
            job.log(job.outcome)
            if then_qa:
                job.log("qa: starting...")
                reviewed = run_stage(eng, "qa", backend, on_item=progress)
                failed_qa = sum(not r.ok for r in reviewed)
                job.outcome += f" QA: {len(reviewed) - failed_qa} checked, {failed_qa} failed."
                job.missing += [r.check_id for r in reviewed if not r.ok]
                job.done = len(reviewed) - failed_qa
                job.log(job.outcome)
            job.status = "failed" if job.missing else "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"
        finally:
            finish_job(job, eng, f"ai-{stage}", ["web", "ai", stage, backend], started)

    threading.Thread(target=work, name=f"ai-{slug}", daemon=True).start()
    return job


def start_agent_job(
    state: AppState, slug: str, eng: eng_mod.Engagement, phase: str, prompt: str
) -> Job:
    """Run the Claude Code team for one phase or one reply from the user (D-096)."""
    from awsccr.agents import claude_session as cs
    from awsccr.agents.render import render

    workfiles.sync_review(eng)
    expected = cs.expected_outputs(eng, phase)
    phases = cs.load_phases()["phases"]
    label = phases[phase]["label"] if phase in phases else "Reply to the agent"
    job = Job(total=len(expected), label=f"{label} on Claude Code", scan=_scan_name(eng))
    state.ai_jobs[slug] = job
    job.log(f"Claude Code: {phase}...")

    def present() -> int:
        return sum((eng.root / rel).is_file() for rel in expected)

    def written(count: int) -> None:
        # Against the files the phase owes, not a raw count of writes (an agent can rewrite a
        # file). A phase with no fixed list, such as a reply, just counts what it wrote.
        job.done = present() if expected else count

    job.done = present()

    started = time.time()

    def session_for(resume: str | None) -> cs.ClaudeSession:
        session = cs.ClaudeSession(eng, prompt, phase, resume, on_line=job.log, on_written=written)
        job.cancel = session.stop
        return session

    def work() -> None:
        try:
            render(eng)  # always the shipped guardrails, whatever happened to the folder
            resume = cs.saved_session(eng)
            result = session_for(resume).run()
            if result.resume_failed:
                job.log("The earlier session is gone; starting a new one. The files hold the work.")
                result = session_for(None).run()
            if result.reply:
                job.log("")
                job.log(result.reply)
            job.done = present() if expected else len(result.written)
            job.missing = [Path(rel).stem for rel in expected if not (eng.root / rel).is_file()]
            if result.status == "done":
                job.outcome = (
                    f"{job.done} of {job.total} written."
                    if expected
                    else f"{job.done} file(s) written."
                )
                job.log(f"Done: {len(result.written)} file(s) written.")
            else:
                job.outcome = result.message
                job.log(result.message)
            job.status = (
                "done"
                if result.status == "done"
                else ("stopped" if result.status == "stopped" else "failed")
            )
            if job.status == "failed":
                job.error = result.message
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"
        finally:
            job.cancel = None
            finish_job(job, eng, f"agent-{phase}", ["web", "agent", phase], started)

    threading.Thread(target=work, name=f"agent-{slug}", daemon=True).start()
    return job


def start_rerun_job(
    state: AppState, slug: str, eng: eng_mod.Engagement, check_ids: list[str]
) -> Job:
    """Re-run chosen checks with the confirmed session; no model is involved (D-096)."""
    from awsccr.rerun import rerun_checks

    access = state.access[slug]
    job = Job(total=len(check_ids), label=f"Re-run {', '.join(check_ids)}", scan=_scan_name(eng))
    state.ai_jobs[slug] = job
    job.log(f"Re-running {', '.join(check_ids)}...")

    def progress(task: Task, result: CheckResult) -> None:
        job.done += 1
        job.total = max(job.total, job.done)
        where = task.region or "global"
        errors = f", {len(result.errors)} error(s)" if result.errors else ""
        vuln = len(result.vulnerable_resources)
        job.log(f"{task.registered.entry.check_id} {where}: {vuln} vulnerable{errors}")

    started = time.time()

    def work() -> None:
        try:
            result = rerun_checks(eng, access.session, check_ids, progress=progress)
            job.run_dir = result.run_dir
            job.masked_dir = result.masked_dir
            job.scan = result.masked_dir.name
            job.outcome = (
                "Merged into a new full run. Earlier decisions on these checks no longer apply."
            )
            for outcome in result.outcomes:
                job.log(f"{outcome.entry.check_id}: {outcome.status.value}")
            job.log(f"Merged into a new full run: {result.run_dir.name}. Masked and verified.")
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"
        finally:
            finish_job(job, eng, "rerun", ["web", "rerun", ",".join(check_ids)], started)

    threading.Thread(target=work, name=f"rerun-{slug}", daemon=True).start()
    return job


def start_evidence_job(state: AppState, slug: str, eng: eng_mod.Engagement) -> Job:
    """Capture PoC evidence with the connected, confirmed session (D-065)."""
    from awsccr import evidence

    access = state.access[slug]
    job = Job(label="Capture evidence", scan=_scan_name(eng))
    state.ai_jobs[slug] = job
    job.log("Capturing evidence: running each finding's read-only commands...")

    def progress(item: evidence.StepEvidence, n: int, total: int) -> None:
        job.total, job.done = total, n
        detail = f"exit {item.exit_code}" if item.exit_code is not None else item.note
        job.log(f"[{n}/{total}] {item.check_id} step {item.step}: {item.status} ({detail})")

    started = time.time()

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
            job.outcome = f"Done: {counts or 'no commands to run'}."
            job.log(job.outcome)
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"
        finally:
            finish_job(job, eng, "evidence", ["web", "evidence"], started)

    threading.Thread(target=work, name=f"evidence-{slug}", daemon=True).start()
    return job


def start_sweep_job(
    state: AppState,
    slug: str,
    eng: eng_mod.Engagement,
    regions: list[str] | str,
    sources: list[str],
) -> Job:
    """Run a manual secrets sweep with the connected, confirmed session (D-105).

    Raw values go only to ``<engagement>/secrets/``; the job log shows counts, never values.
    """
    from awsccr import secrets_sweep

    access = state.access[slug]
    job = Job()
    state.sweep_jobs[slug] = job
    job.log("Secrets sweep: extracting raw values (read-only) into the quarantined folder...")
    started = time.time()

    def progress(res: secrets_sweep.SourceResult, n: int, total: int) -> None:
        job.total, job.done = total, n
        counts = f"{res.resources} resource(s), {res.values} value(s), {res.files} file(s)"
        job.log(f"[{n}/{total}] {res.source} {res.region}: {res.status}, {counts}")

    def work() -> None:
        try:
            result = secrets_sweep.run_sweep(
                eng, access.session, regions, sources or None, on_progress=progress
            )
            m = result.manifest
            job.log(
                f"{m['status']}: {m['total_values']} value(s), {m['total_files']} file(s), "
                f"{len(m['errors'])} error(s). Folder: {result.folder}"
            )
            job.status = "done"
        except Exception as exc:  # the UI must show any failure
            job.error = f"{type(exc).__name__}: {exc}"
            job.log("Failed: " + str(exc))
            job.status = "failed"
        finally:
            finish_job(job, eng, "secrets-sweep", ["web", "secrets-sweep", f"regions={regions}",
                       f"sources={','.join(sources) or 'all'}"], started)  # fmt: skip

    threading.Thread(target=work, name=f"sweep-{slug}", daemon=True).start()
    return job
