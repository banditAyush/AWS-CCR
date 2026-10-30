"""ECS-11: ECS task definitions should not use host network mode."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import Verdict, each_task_definition


def evaluate(td: dict[str, Any]) -> Verdict:
    mode = td.get("networkMode")
    if mode == "host":
        return False, "networkMode is host: containers use the host's network stack.", {}
    return True, f"networkMode is {mode or 'not set (bridge default)'}.", {}


class EcsTaskDefinitionsShouldNotUseHostNetworkMode(Check):
    id = "ECS-11"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_task_definition(ctx, ctx.result(), evaluate)
