"""Security-group exposure of a non-EC2 resource (owner: EC2-08).

Used by RDS-02, EKS-02, ELB-02 and REDSHIFT-03: a resource is vulnerable when
any attached security group has an ingress rule open to 0.0.0.0/0 or ::/0 on
any port (D-041).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.services.ec2.collector import Ec2Collector
from awsccr.shared.security_groups import describe_exposures, display_name, open_ingress


def group_exposure(ctx: CheckContext, group_ids: list[str]) -> tuple[bool, str, dict[str, Any]]:
    """(compliant, reason, details) for the groups attached to one resource.

    Raises AwsCallError if the security groups cannot be read.
    """
    groups = {g["GroupId"]: g for g in ctx.collector(Ec2Collector).security_groups()}
    per_group: list[dict[str, Any]] = []
    open_parts: list[str] = []
    missing = [gid for gid in group_ids if gid not in groups]
    for gid in group_ids:
        group = groups.get(gid)
        if group is None:
            continue
        exposures = open_ingress(group)
        per_group.append(
            {
                "group_id": gid,
                "group_name": group.get("GroupName"),
                "exposures": [e.as_dict() for e in exposures],
            }
        )
        if exposures:
            open_parts.append(f"{display_name(group)} ({gid}): {describe_exposures(exposures)}")
    details: dict[str, Any] = {"security_groups": per_group, "missing_security_groups": missing}
    if open_parts:
        return False, "Open to the internet: " + "; ".join(open_parts) + ".", details
    if not group_ids:
        return True, "No security groups attached.", details
    if missing:
        # Not found in this account/region: cannot be shown to be restricted.
        return False, f"Security group(s) not found: {', '.join(missing)}.", details
    return True, "No ingress rule open to 0.0.0.0/0 or ::/0.", details
