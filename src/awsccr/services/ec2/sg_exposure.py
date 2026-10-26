"""EC2 adapter over ``shared.security_groups`` for EC2-08 and EC2-09."""

from __future__ import annotations

from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.security_groups import (
    attachments_by_group,
    describe_exposures,
    display_name,
    exposed_ports,
    group_details,
)


def evaluate_port_exposure(ctx: CheckContext, ports: list[int], label: str) -> CheckResult:
    """One resource per security group; vulnerable if any listed port is open to the internet.

    Unattached groups are still reported (D-027): they can be attached at any time.
    """
    result = ctx.result()
    ec2 = ctx.collector(Ec2Collector)
    groups = ec2.security_groups()
    result.evidence[f"{label}_ports"] = sorted(ports)
    if not groups:
        result.note("No security groups in this region.")
        return result
    attached = attachments_by_group(ec2.network_interfaces())
    for group in groups:
        gid = group["GroupId"]
        exposures = exposed_ports(group, ports)
        atts = attached.get(gid, [])
        if exposures:
            reason = f"Open to the internet on {label} ports: {describe_exposures(exposures)}."
            if not atts:
                reason += " Not currently attached to any network interface."
        else:
            reason = f"No {label} ports open to 0.0.0.0/0 or ::/0."
        result.add(
            ctx.resource(
                "security-group",
                name=display_name(group),
                id=gid,
                arn=group.get("SecurityGroupArn") or ctx.arn("ec2", f"security-group/{gid}"),
                compliant=not exposures,
                reason=reason,
                details={
                    **group_details(group, atts),
                    "exposures": [e.as_dict() for e in exposures],
                },
            )
        )
    return result
