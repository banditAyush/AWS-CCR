"""ELB-02: Review ELB security groups for unrestricted access (owner EC2-08).

Internet-facing load balancers exist to accept public traffic, so the check
reports any rule open to the internet and records the scheme; the reviewer
decides whether the listener ports justify it (severity TBD in the tracker).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.elb.collector import ElbCollector, LoadBalancer
from awsccr.services.elb.common import Verdict, evaluate_lbs, load_balancers
from awsccr.shared.sg_resource_check import group_exposure


class ReviewElbSecurityGroupsForUnrestrictedAccess(Check):
    id = "ELB-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(elb: ElbCollector, lb: LoadBalancer) -> Verdict | None:
            if lb.kind == "gateway" or (lb.kind == "network" and not lb.security_groups):
                return None  # no security groups to review
            return group_exposure(ctx, lb.security_groups)

        result = evaluate_lbs(ctx, ctx.result(), load_balancers(ctx), evaluate)
        result.note("Internet-facing load balancers may need public listener ports; review.")
        return result
