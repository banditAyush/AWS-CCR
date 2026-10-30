"""ECS-13: ECS Task Definitions should configure non-administrator users in Windows
container definitions.

Applies to task definitions whose ``runtimePlatform`` names a Windows family.
A missing ``user`` may run as ContainerAdministrator (image default) and fails.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import (
    Verdict,
    each_task_definition,
    evaluate_containers,
    is_windows,
)

ADMIN = "containeradministrator"


def rule(td: dict[str, Any], container: dict[str, Any]) -> str | None:
    user = str(container.get("user") or "").strip()
    if not user:
        return "user not set (image default, may be ContainerAdministrator)"
    if user.lower() == ADMIN or user.lower().endswith("\\" + ADMIN):
        return f"user is {user}"
    return None


def evaluate(td: dict[str, Any]) -> Verdict | None:
    return evaluate_containers(td, rule) if is_windows(td) else None


class EcsTaskDefinitionsShouldConfigureNonAdministratorUsersInWindowsContainerDefinitions(Check):
    id = "ECS-13"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_task_definition(ctx, ctx.result(), evaluate)
