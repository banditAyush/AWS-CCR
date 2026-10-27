"""VPC-07: Default NACLs in use as it is.

Vulnerable when a default network ACL is associated with at least one subnet
and still has only the AWS default entries (allow all, then deny all).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.vpc.collector import VpcCollector
from awsccr.services.vpc.common import acl_resource
from awsccr.services.vpc.nacl import ALL_PROTOCOLS, associated_subnets, rules

DEFAULT_ENTRIES = {
    (100, True, "0.0.0.0/0"),
    (101, True, "::/0"),
    (32767, False, "0.0.0.0/0"),
    (32768, False, "::/0"),
}


def unchanged(acl: dict[str, Any]) -> bool:
    return all(
        r.protocol == ALL_PROTOCOLS and (r.number, r.allow, r.cidr) in DEFAULT_ENTRIES
        for r in rules(acl)
    )


class DefaultNaclsInUseAsItIs(Check):
    id = "VPC-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        defaults = [a for a in ctx.collector(VpcCollector).network_acls() if a.get("IsDefault")]
        if not defaults:
            result.note("No default network ACLs in this region.")
        for acl in defaults:
            in_use = bool(associated_subnets(acl))
            is_default_rules = unchanged(acl)
            vulnerable = in_use and is_default_rules
            if vulnerable:
                reason = "Default NACL with unchanged rules (allow all) is used by subnets."
            elif not in_use:
                reason = "Default NACL is not associated with any subnet."
            else:
                reason = "Default NACL rules have been customised."
            result.add(
                acl_resource(
                    ctx, acl, not vulnerable, reason, {"default_rules_unchanged": is_default_rules}
                )
            )
        return result
