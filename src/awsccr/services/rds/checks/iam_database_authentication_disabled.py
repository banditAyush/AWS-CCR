"""RDS-12: IAM Database Authentication Disabled (engines that support it)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import (
    Verdict,
    engine_family,
    evaluate_each,
    instances_and_clusters,
    name_of,
    no_resources,
)

SUPPORTED = {"mysql", "mariadb", "postgres", "aurora", "aurora-mysql", "aurora-postgresql"}


def verdict(item: dict[str, Any]) -> Verdict:
    on = bool(item.get("IAMDatabaseAuthenticationEnabled"))
    details = {"iam_database_authentication": on}
    return on, f"IAM database authentication is {'enabled' if on else 'disabled'}.", details


class IamDatabaseAuthenticationDisabled(Check):
    id = "RDS-12"

    def run(self, ctx: CheckContext) -> CheckResult:
        items = instances_and_clusters(ctx)
        supported = [i for i in items if engine_family(i.get("Engine")) in SUPPORTED]
        result = evaluate_each(ctx, ctx.result(), supported, verdict)
        skipped = sorted(name_of(i) for i in items if i not in supported)
        if skipped:
            result.note(f"Engines without IAM authentication skipped: {', '.join(skipped)}.")
        no_resources(result, "RDS DB instances or clusters with IAM-auth capable engines")
        return result
