"""ECS-06: ECS services should not have public IP addresses assigned to them automatically.

Fails a service whose ``awsvpcConfiguration.assignPublicIp`` is ENABLED.
Services without awsvpc networking do not assign task IPs and pass.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import Verdict, each_service


def evaluate(svc: dict[str, Any]) -> Verdict:
    vpc = (svc.get("networkConfiguration") or {}).get("awsvpcConfiguration") or {}
    assign = vpc.get("assignPublicIp")
    details = {"assign_public_ip": assign, "subnets": vpc.get("subnets") or []}
    if assign == "ENABLED":
        return False, "assignPublicIp is ENABLED: tasks get public IP addresses.", details
    if not vpc:
        return True, "No awsvpc network configuration; ECS assigns no public IP.", details
    return True, f"assignPublicIp is {assign or 'DISABLED (default)'}.", details


class EcsServicesShouldNotHavePublicIpAddressesAssignedToThemAutomatically(Check):
    id = "ECS-06"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_service(ctx, ctx.result(), evaluate)
