"""JSON output: full detail, nested fields allowed."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from awsccr.core.models import Resource
from awsccr.core.runner import CheckOutcome, RunInfo
from awsccr.core.status import aggregate
from awsccr.reporting.files import write_atomic


def resource_sort_key(r: Resource) -> tuple[str, str, str, str, str]:
    return (r.account_id, r.region or "", r.resource_type, r.id, r.name)


def check_metadata(outcome: CheckOutcome) -> dict[str, Any]:
    e = outcome.entry
    return {
        "check_id": e.check_id,
        "title": e.title,
        "service": e.service,
        "service_slug": e.service_slug,
        "module_name": e.module_name,
        "scope": e.scope.value,
        "automation": e.automation,
        "report": e.report,
        "remarks": e.remarks,
        "cis_reference": e.cis_reference,
        "owner_check_id": e.owner_check_id,
        **outcome.rating.as_dict(),
    }


def check_document(
    outcome: CheckOutcome, info: RunInfo, resources: list[Resource]
) -> dict[str, Any]:
    tasks = [
        {
            "account_id": r.account_id,
            "region": r.region,
            "status": aggregate([r], outcome.entry.automation)[0].value,
            "resources_evaluated": len(r.resources),
            "resources_vulnerable": len(r.vulnerable_resources),
            "errors": len(r.errors),
        }
        for r in sorted(outcome.results, key=lambda r: (r.account_id, r.region or ""))
    ]
    evidence = [
        {"account_id": r.account_id, "region": r.region, "evidence": r.evidence}
        for r in sorted(outcome.results, key=lambda r: (r.account_id, r.region or ""))
        if r.evidence
    ]
    notes = sorted({n for r in outcome.results for n in r.notes})
    return {
        "check": check_metadata(outcome),
        "run": {
            "client": info.client,
            "accounts": info.accounts,
            "regions": info.regions,
            "global_home_region": info.global_home_region,
            "run_started_at": info.started_at,
            "check_started_at": outcome.started_at,
            "check_ended_at": outcome.ended_at,
        },
        "status": outcome.status.value,
        "status_reason": outcome.reason,
        "report": outcome.entry.report,
        "counts": {
            "resources_evaluated": len(outcome.resources),
            "resources_vulnerable": len(outcome.vulnerable_resources),
            "errors": len(outcome.errors),
        },
        "errors": [
            e.as_dict()
            for e in sorted(
                outcome.errors, key=lambda e: (e.account_id, e.region or "", e.operation, e.message)
            )
        ],
        "notes": notes,
        "tasks": tasks,
        "evidence": evidence,
        "resources": [r.as_dict() for r in sorted(resources, key=resource_sort_key)],
    }


def dumps(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False, default=str) + "\n"


def write_json(path: Path, data: Any) -> None:
    write_atomic(path, dumps(data))
