"""EB-01: Access Logging Disabled for Beanstalk ALB (owner ELB-01: shared/elb_logging.py).

Every load balancer of a Beanstalk environment (Classic, Application, Network;
the title says ALB but the risk is the same for the others).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.eb.common import Verdict, evaluate_environment_lbs
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.shared.elb_logging import access_logging


def verdict(elb: ElbCollector, lb: LoadBalancer) -> Verdict | None:
    if lb.kind == "gateway":
        return None
    enabled, details = access_logging(elb, lb)
    if enabled:
        return True, f"Access logs delivered to {details.get('s3_bucket')}.", details
    return False, "Access logging is disabled.", details


class AccessLoggingDisabledForBeanstalkAlb(Check):
    id = "EB-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_environment_lbs(ctx, ctx.result(), verdict)
