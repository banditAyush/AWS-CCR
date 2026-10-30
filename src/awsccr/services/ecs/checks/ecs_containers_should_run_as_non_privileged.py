"""ECS-08: ECS containers should run as non-privileged."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import container_rule


def rule(td: dict[str, Any], container: dict[str, Any]) -> str | None:
    return "privileged: true" if container.get("privileged") is True else None


class EcsContainersShouldRunAsNonPrivileged(Check):
    id = "ECS-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        return container_rule(ctx, ctx.result(), rule)
