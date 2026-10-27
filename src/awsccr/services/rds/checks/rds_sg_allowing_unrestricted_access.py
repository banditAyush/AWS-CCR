"""RDS-02: RDS SG allowing unrestricted access (owner EC2-08: shared/sg_resource_check.py)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import Verdict, evaluate_each, instances, no_resources
from awsccr.shared.sg_resource_check import group_exposure


class RdsSgAllowingUnrestrictedAccess(Check):
    id = "RDS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(inst: dict[str, Any]) -> Verdict:
            ids = [g["VpcSecurityGroupId"] for g in inst.get("VpcSecurityGroups", [])]
            compliant, reason, details = group_exposure(ctx, ids)
            details["publicly_accessible"] = bool(inst.get("PubliclyAccessible"))
            return compliant, reason, details

        result = evaluate_each(ctx, ctx.result(), instances(ctx), evaluate)
        no_resources(result)
        return result
