"""ELBV2-01: ELB Deletion Protection Disabled (v2 load balancers; Classic has none)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import Verdict, evaluate_lbs, load_balancers


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict:
    on = elb.v2_attributes(lb.arn).get("deletion_protection.enabled", "false").lower() == "true"
    return (
        on,
        f"Deletion protection is {'enabled' if on else 'disabled'}.",
        {"deletion_protection": on},
    )


class ElbDeletionProtectionDisabled(Check):
    id = "ELBV2-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        items = [lb for lb in load_balancers(ctx) if lb.kind != "classic"]
        return evaluate_lbs(ctx, ctx.result(), items, verdict, "ELBv2 load balancers")
