"""Helpers shared by the VPC checks."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import CheckContext
from awsccr.core.models import Resource
from awsccr.services.vpc.nacl import acl_name, associated_subnets


def acl_resource(
    ctx: CheckContext, acl: dict[str, Any], compliant: bool, reason: str, details: dict[str, Any]
) -> Resource:
    aid = acl["NetworkAclId"]
    subnets = associated_subnets(acl)
    if not compliant and not subnets:
        reason += " (not associated with any subnet)"
    return ctx.resource(
        "network-acl",
        name=acl_name(acl),
        id=aid,
        arn=ctx.arn("ec2", f"network-acl/{aid}"),
        compliant=compliant,
        reason=reason,
        details={
            "vpc_id": acl.get("VpcId"),
            "is_default": bool(acl.get("IsDefault")),
            "associated_subnets": subnets,
            **details,
        },
    )
