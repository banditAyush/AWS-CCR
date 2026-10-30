"""ECS-01: Amazon ECS Task Log Driver not in use.

A container with no ``logConfiguration.logDriver`` sends its logs nowhere
that outlives the task.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import container_rule


def rule(td: dict[str, Any], container: dict[str, Any]) -> str | None:
    driver = (container.get("logConfiguration") or {}).get("logDriver")
    return None if driver else "no log driver configured"


class AmazonEcsTaskLogDriverNotInUse(Check):
    id = "ECS-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        return container_rule(ctx, ctx.result(), rule)
