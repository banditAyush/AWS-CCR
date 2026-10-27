"""Public exposure of a data cluster (owner: REDSHIFT-02; reused by EMR-01).

A cluster is vulnerable when it has a public endpoint (Redshift
PubliclyAccessible, EMR master public DNS). The attached security groups are
evaluated with EC2-08's logic and reported alongside, so the reason shows
whether the public endpoint is also open to the internet (D-049).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.shared.sg_resource_check import group_exposure


def public_cluster(
    ctx: CheckContext, *, public_endpoint: str | None, group_ids: list[str]
) -> tuple[bool, str, dict[str, Any]]:
    """(compliant, reason, details). Raises AwsCallError if security groups cannot be read."""
    sg_ok, sg_reason, sg_details = group_exposure(ctx, group_ids)
    details: dict[str, Any] = {
        "public_endpoint": public_endpoint,
        "security_groups_restricted": sg_ok,
        **sg_details,
    }
    if not public_endpoint:
        return True, "No public endpoint.", details
    if sg_ok:
        return (
            False,
            f"Publicly accessible ({public_endpoint}); security groups restrict it.",
            details,
        )
    return False, f"Publicly accessible ({public_endpoint}). {sg_reason}", details
