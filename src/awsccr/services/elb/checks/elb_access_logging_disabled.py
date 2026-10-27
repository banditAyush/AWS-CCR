"""ELB-01: ELB Access Logging Disabled (owner; shared/elb_logging.py reused by EB-01).

Classic, Application and Network load balancers; Gateway LBs have no access logs.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import Verdict, evaluate_lbs, load_balancers
from awsccr.shared.elb_logging import access_logging


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict | None:
    if lb.kind == "gateway":
        return None
    enabled, details = access_logging(elb, lb)
    if enabled:
        return True, f"Access logs delivered to {details.get('s3_bucket')}.", details
    return False, "Access logging is disabled.", details


class ElbAccessLoggingDisabled(Check):
    id = "ELB-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_lbs(ctx, ctx.result(), load_balancers(ctx), verdict)
