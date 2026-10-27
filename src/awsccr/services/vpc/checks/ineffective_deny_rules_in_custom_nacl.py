"""VPC-04: Ineffective Deny Rules in Custom NACL.

A deny rule is ineffective when a lower-numbered allow rule already matches
all of its traffic (same direction, protocol, port range and a covering CIDR).
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.services.vpc.common import acl_resource
from awsccr.services.vpc.nacl import shadowed_denies


class IneffectiveDenyRulesInCustomNacl(Check):
    id = "VPC-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        custom = [a for a in ctx.collector(VpcCollector).network_acls() if not a.get("IsDefault")]
        if not custom:
            result.note("No custom network ACLs in this region.")
        for acl in custom:
            pairs = shadowed_denies(acl)
            shadowed = [f"{d.describe()} shadowed by {a.describe()}" for d, a in pairs]
            reason = (
                "Ineffective deny rule(s): " + "; ".join(shadowed) + "."
                if shadowed
                else "Every deny rule is evaluated before any allow rule that covers it."
            )
            result.add(acl_resource(ctx, acl, not shadowed, reason, {"shadowed_denies": shadowed}))
        return result
