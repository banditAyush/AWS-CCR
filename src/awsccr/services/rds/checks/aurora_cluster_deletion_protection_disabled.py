"""RDS-05: Aurora Cluster Deletion Protection Disabled (all RDS DB clusters)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import Verdict, clusters, evaluate_each, no_resources


def verdict(cluster: dict[str, Any]) -> Verdict:
    on = bool(cluster.get("DeletionProtection"))
    details = {"deletion_protection": on}
    return on, f"Deletion protection is {'enabled' if on else 'disabled'}.", details


class AuroraClusterDeletionProtectionDisabled(Check):
    id = "RDS-05"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), clusters(ctx), verdict)
        no_resources(result, "RDS DB clusters")
        return result
