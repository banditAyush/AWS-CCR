"""ELBV2-02: Drop Invalid Header Fields Disabled for ALBs."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import Verdict, evaluate_lbs, load_balancers

ATTRIBUTE = "routing.http.drop_invalid_header_fields.enabled"


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict:
    on = elb.v2_attributes(lb.arn).get(ATTRIBUTE, "false").lower() == "true"
    return (
        on,
        f"Invalid header fields are {'dropped' if on else 'not dropped'}.",
        {"drop_invalid_header_fields": on},
    )


class DropInvalidHeaderFieldsDisabledForAlbs(Check):
    id = "ELBV2-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        items = [lb for lb in load_balancers(ctx) if lb.kind == "application"]
        return evaluate_lbs(ctx, ctx.result(), items, verdict, "Application Load Balancers")
