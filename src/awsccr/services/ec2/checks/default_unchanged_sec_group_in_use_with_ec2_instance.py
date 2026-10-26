"""EC2-07: Default unchanged Sec Group in Use with EC2 instance."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.security_groups import attachments_by_group, display_name, group_details


def _is_default_ingress(group: dict[str, Any]) -> bool:
    """AWS default: one all-traffic rule from the group itself."""
    perms = group.get("IpPermissions", [])
    if len(perms) != 1:
        return False
    p = perms[0]
    pairs = p.get("UserIdGroupPairs", [])
    return (
        p.get("IpProtocol") == "-1"
        and not p.get("IpRanges")
        and not p.get("Ipv6Ranges")
        and not p.get("PrefixListIds")
        and len(pairs) == 1
        and pairs[0].get("GroupId") == group.get("GroupId")
    )


def _is_default_egress(group: dict[str, Any]) -> bool:
    """AWS default: all traffic to 0.0.0.0/0 (plus ::/0 in IPv6 VPCs)."""
    perms = group.get("IpPermissionsEgress", [])
    if not 1 <= len(perms) <= 2:
        return False
    for p in perms:
        v4 = [r.get("CidrIp") for r in p.get("IpRanges", [])]
        v6 = [r.get("CidrIpv6") for r in p.get("Ipv6Ranges", [])]
        if p.get("IpProtocol") != "-1" or p.get("UserIdGroupPairs") or p.get("PrefixListIds"):
            return False
        if v4 not in ([], ["0.0.0.0/0"]) or v6 not in ([], ["::/0"]):
            return False
    return True


class DefaultUnchangedSecGroupInUseWithEc2Instance(Check):
    id = "EC2-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        ec2 = ctx.collector(Ec2Collector)
        defaults = [g for g in ec2.security_groups() if g.get("GroupName") == "default"]
        if not defaults:
            result.note("No default security groups in this region.")
            return result
        attached = attachments_by_group(ec2.network_interfaces())
        for group in defaults:
            gid = group["GroupId"]
            atts = attached.get(gid, [])
            has_rules = bool(group.get("IpPermissions") or group.get("IpPermissionsEgress"))
            unchanged = _is_default_ingress(group) and _is_default_egress(group)
            vulnerable = bool(atts) and has_rules
            if vulnerable:
                state = "unchanged from the AWS default" if unchanged else "modified but not empty"
                reason = (
                    f"Default security group is in use by {len(atts)} network interface(s) and "
                    f"still allows traffic ({state})."
                )
            elif atts:
                reason = "Default security group is in use but has no rules (restricted)."
            else:
                reason = "Default security group is not attached to any network interface."
            result.add(
                ctx.resource(
                    "security-group",
                    name=display_name(group),
                    id=gid,
                    arn=group.get("SecurityGroupArn") or ctx.arn("ec2", f"security-group/{gid}"),
                    compliant=not vulnerable,
                    reason=reason,
                    details={
                        **group_details(group, atts),
                        "unchanged_from_default": unchanged,
                        "ingress_rules": group.get("IpPermissions", []),
                        "egress_rules": group.get("IpPermissionsEgress", []),
                    },
                )
            )
        return result
