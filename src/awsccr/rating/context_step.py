"""Post-process step: resolve TBD severities from the optional client context (D-076).

Off unless a context file is given. Only checks whose catalog severity is
``TBD`` (and not overridden in ``checks.yaml``) are touched. Each vulnerable
resource gets a severity when exactly one decision is safe (see
``conditions.select``); the check gets the highest of them only when every
vulnerable resource resolved and the check is ``VULNERABLE``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from awsccr.core.models import Status
from awsccr.core.postprocess import PostContext, step
from awsccr.rating.conditions import SEVERITY_RANK, parse_rows, resource_facts, select
from awsccr.rating.context import load_context
from awsccr.rating.severity import Rating

if TYPE_CHECKING:
    from awsccr.core.runner import RunResult

SOURCE = "context"


@step(10)
def apply_context(run: RunResult, ctx: PostContext) -> None:
    path = ctx.options.context_path
    if path is None:
        return
    context = load_context(path)
    resolved: list[str] = []
    unresolved: list[str] = []
    notes: list[str] = []
    for outcome in run.outcomes:
        cid = outcome.entry.check_id
        if (
            not outcome.rating.is_tbd
            or outcome.rating.source != "catalog"
            or cid in ctx.config.severity_overrides
        ):
            continue
        vulnerable = [r for r in outcome.vulnerable_resources if r.severity is None]
        if not vulnerable:
            continue
        rows = parse_rows(outcome.entry)
        if rows is None:
            unresolved.append(cid)
            notes.append(f"{cid}: rating conditions are not machine-readable; severity stays TBD.")
            continue
        severities: list[str] = []
        for resource in vulnerable:
            facts = resource_facts(cid, rows, resource.details, context.critical_for(resource))
            row = select(rows, facts)
            if row is not None and row.severity:
                resource.severity = row.severity
                resource.severity_source = SOURCE
                severities.append(row.severity)
        missing = len(vulnerable) - len(severities)
        run.check_extras.setdefault(cid, {})["context_severity"] = {
            "resolved_resources": len(severities),
            "unresolved_resources": missing,
        }
        if missing or outcome.status is not Status.VULNERABLE:
            unresolved.append(cid)
            continue
        top = max(severities, key=lambda s: SEVERITY_RANK[s])
        outcome.rating = Rating(
            severity=top, source=SOURCE, rating_options=outcome.rating.rating_options
        )
        resolved.append(cid)
    run.summary_extras["context"] = {
        **context.summary(),
        "resolved_checks": sorted(resolved),
        "unresolved_checks": sorted(unresolved),
        "notes": notes,
    }
