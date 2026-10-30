"""ECS-02: Check for Amazon ECS Service Placement Strategy.

Applies to REPLICA services that place tasks on EC2 capacity (Fargate places
tasks itself; DAEMON services run one task per instance). Fails when no
``placementStrategy`` is set, so tasks can concentrate on one instance or AZ.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import Verdict, each_service, uses_fargate


def evaluate(svc: dict[str, Any]) -> Verdict | None:
    if uses_fargate(svc) or svc.get("launchType") == "EXTERNAL":
        return None
    if svc.get("schedulingStrategy") == "DAEMON":
        return None
    strategy = svc.get("placementStrategy") or []
    details = {
        "placement_strategy": strategy,
        "placement_constraints": svc.get("placementConstraints") or [],
    }
    if not strategy:
        return False, "No placement strategy on an EC2-backed service.", details
    kinds = ", ".join(f"{s.get('type')}({s.get('field', '')})" for s in strategy)
    return True, f"Placement strategy: {kinds}.", details


class CheckForAmazonEcsServicePlacementStrategy(Check):
    id = "ECS-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_service(ctx, ctx.result(), evaluate, "EC2-backed REPLICA")
