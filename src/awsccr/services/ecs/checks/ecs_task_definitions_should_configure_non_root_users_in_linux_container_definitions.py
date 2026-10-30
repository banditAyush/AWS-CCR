"""ECS-12: ECS Task Definitions should configure non-root users in Linux container definitions.

Applies to every task definition that is not Windows (no ``runtimePlatform``
means Linux). A missing ``user`` runs as the image default, usually root, and
fails (D-073).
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

ROOT = {"root", "0"}


def rule(td: dict[str, Any], container: dict[str, Any]) -> str | None:
    user = str(container.get("user") or "").strip()
    if not user:
        return "user not set (image default, usually root)"
    if user.split(":", 1)[0].lower() in ROOT:
        return f"user is {user}"
    return None


def evaluate(td: dict[str, Any]) -> Verdict | None:
    return None if is_windows(td) else evaluate_containers(td, rule)


class EcsTaskDefinitionsShouldConfigureNonRootUsersInLinuxContainerDefinitions(Check):
    id = "ECS-12"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_task_definition(ctx, ctx.result(), evaluate)
