"""ECS-09: ECS task definitions should configure containers to be limited to read-only
access to root filesystems.

A missing ``readonlyRootFilesystem`` is the writable default and fails.
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import container_rule


def rule(td: dict[str, Any], container: dict[str, Any]) -> str | None:
    value = container.get("readonlyRootFilesystem")
    if value is True:
        return None
    return (
        "readonlyRootFilesystem not set (writable)"
        if value is None
        else "readonlyRootFilesystem: false"
    )


class EcsTaskDefinitionsShouldConfigureContainersToBeLimitedToReadOnlyAccessToRootFilesystems(
    Check
):
    id = "ECS-09"

    def run(self, ctx: CheckContext) -> CheckResult:
        return container_rule(ctx, ctx.result(), rule)
