"""RDS-06: RDS Instance Deletion Protection Disabled (cluster members: see RDS-05)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.checks.aurora_cluster_deletion_protection_disabled import verdict
from awsccr.services.rds.common import evaluate_each, no_resources, standalone_instances


class RdsInstanceDeletionProtectionDisabled(Check):
    id = "RDS-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), standalone_instances(ctx), verdict)
        result.note("Instances in a cluster use the cluster's deletion protection (RDS-05).")
        no_resources(result, "standalone RDS DB instances")
        return result
