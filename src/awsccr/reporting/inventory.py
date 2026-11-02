"""Resource inventory: every resource the checks evaluated, deduplicated, per service.

Built only from a finished run's ``all_resources.json`` files, so it makes no AWS
calls and works on old runs. A resource is identified by account, region, type
and ARN (or ID when there is no ARN); one resource evaluated by several checks
appears once, with every check that looked at it.

Coverage is explicit: the inventory only holds what the checks collected. A
service whose checks ended in ERROR may be missing resources, and that is
reported per service, never shown as an empty, clean list.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from awsccr.reporting.runio import LoadedRun

CSV_COLUMNS = [
    "service", "resource_type", "resource_name", "resource_id", "resource_arn",
    "account_id", "region", "checks", "vulnerable_checks",
]  # fmt: skip


def _key(service: str, r: dict[str, Any]) -> tuple[str, ...]:
    ident = str(r.get("resource_arn") or r.get("resource_id") or r.get("resource_name") or "")
    return (
        service,
        str(r.get("account_id") or ""),
        str(r.get("region") or ""),
        str(r.get("resource_type") or ""),
        ident,
    )


def build_inventory(run: LoadedRun) -> dict[str, Any]:
    items: dict[tuple[str, ...], dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    for check in sorted(run.checks.values(), key=lambda c: c.check_id):
        service = str(check.row.get("service") or "")
        svc = services.setdefault(
            service,
            {"service": service, "checks": 0, "checks_error": [], "checks_no_file": []},
        )
        svc["checks"] += 1
        if check.status == "ERROR":
            svc["checks_error"].append(check.check_id)
        if not (check.path / "all_resources.json").is_file():
            svc["checks_no_file"].append(check.check_id)
            continue
        for r in check.resources():
            item = items.setdefault(
                _key(service, r),
                {
                    "service": service,
                    "resource_type": str(r.get("resource_type") or ""),
                    "resource_name": str(r.get("resource_name") or ""),
                    "resource_id": str(r.get("resource_id") or ""),
                    "resource_arn": str(r.get("resource_arn") or ""),
                    "account_id": str(r.get("account_id") or ""),
                    "region": str(r.get("region") or ""),
                    "checks": [],
                    "vulnerable_checks": [],
                },
            )
            if check.check_id not in item["checks"]:
                item["checks"].append(check.check_id)
            if not r.get("compliant", True) and check.check_id not in item["vulnerable_checks"]:
                item["vulnerable_checks"].append(check.check_id)
    resources = sorted(
        items.values(),
        key=lambda i: (
            i["service"], i["resource_type"], i["account_id"], i["region"],
            i["resource_name"] or i["resource_id"],
        ),
    )  # fmt: skip
    per_service = Counter(i["service"] for i in resources)
    vulnerable = Counter(i["service"] for i in resources if i["vulnerable_checks"])
    types: dict[str, set[str]] = {}
    for i in resources:
        types.setdefault(i["service"], set()).add(i["resource_type"])
    service_rows = [
        {
            **svc,
            "resources": per_service[name],
            "vulnerable": vulnerable[name],
            "types": sorted(types.get(name, set())),
        }
        for name, svc in sorted(services.items())
    ]
    return {
        "resources": resources,
        "services": service_rows,
        "total": len(resources),
        "vulnerable": sum(1 for i in resources if i["vulnerable_checks"]),
        "types": len({(i["service"], i["resource_type"]) for i in resources}),
    }


def csv_rows(resources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            **r,
            "checks": ";".join(r["checks"]),
            "vulnerable_checks": ";".join(r["vulnerable_checks"]),
        }
        for r in resources
    ]
