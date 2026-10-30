"""ECS-07: ECS task definitions should not share the host's process namespace."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import Verdict, each_task_definition


def evaluate(td: dict[str, Any]) -> Verdict:
    mode = td.get("pidMode")
    details = {"pid_mode": mode}
    if mode == "host":
        return False, "pidMode is host: containers share the host's process namespace.", details
    return True, f"pidMode is {mode or 'not set (task)'}.", details


class EcsTaskDefinitionsShouldNotShareTheHostSProcessNamespace(Check):
    id = "ECS-07"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_task_definition(ctx, ctx.result(), evaluate)
