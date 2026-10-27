"""RDS-01: RDS Instance Publicly Accessible."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import Verdict, evaluate_each, instances, no_resources


def verdict(inst: dict[str, Any]) -> Verdict:
    public = bool(inst.get("PubliclyAccessible"))
    endpoint = inst.get("Endpoint") or {}
    details = {"publicly_accessible": public, "endpoint": endpoint.get("Address")}
    if public:
        return False, "Instance is publicly accessible (has a public DNS endpoint).", details
    return True, "Instance is not publicly accessible.", details


class RdsInstancePubliclyAccessible(Check):
    id = "RDS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), instances(ctx), verdict)
        no_resources(result)
        return result
