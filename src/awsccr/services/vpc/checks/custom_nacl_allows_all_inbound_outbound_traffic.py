"""VPC-01: Custom NACL allows all inbound/outbound traffic."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.services.vpc.common import acl_resource
from awsccr.services.vpc.nacl import allows_all


class CustomNaclAllowsAllInboundOutboundTraffic(Check):
    id = "VPC-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        custom = [a for a in ctx.collector(VpcCollector).network_acls() if not a.get("IsDefault")]
        if not custom:
            result.note("No custom network ACLs in this region.")
        result.note(
            "Rating condition (security groups restrictive or not) is left to the reviewer."
        )
        for acl in custom:
            found = {
                "inbound": [r.describe() for r in allows_all(acl, egress=False)],
                "outbound": [r.describe() for r in allows_all(acl, egress=True)],
            }
            open_dirs = [d for d, rules in found.items() if rules]
            reason = (
                f"Allows all {' and '.join(open_dirs)} traffic from/to anywhere."
                if open_dirs
                else "No allow-all rule for 0.0.0.0/0 or ::/0."
            )
            result.add(acl_resource(ctx, acl, not open_dirs, reason, {"allow_all_rules": found}))
        return result
