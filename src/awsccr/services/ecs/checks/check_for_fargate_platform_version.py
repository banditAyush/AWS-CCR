"""ECS-04: Check for Fargate Platform Version.

Applies to Fargate services. LATEST (or unset, which means LATEST) passes; a
pinned version older than the baseline for its platform family fails.
Baselines: ``ecs_fargate_min_platform_version`` (Linux, default 1.4.0) and
``ecs_fargate_min_windows_platform_version`` (default 1.0.0) (D-073).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ecs.common import Verdict, each_service, uses_fargate, version_key


class CheckForFargatePlatformVersion(Check):
    id = "ECS-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        linux = str(ctx.threshold("ecs_fargate_min_platform_version", "1.4.0"))
        windows = str(ctx.threshold("ecs_fargate_min_windows_platform_version", "1.0.0"))

        def evaluate(svc: dict[str, Any]) -> Verdict | None:
            if not uses_fargate(svc):
                return None
            version = str(svc.get("platformVersion") or "LATEST")
            family = str(svc.get("platformFamily") or "Linux")
            baseline = windows if family.upper().startswith("WINDOWS") else linux
            details = {"platform_version": version, "platform_family": family, "baseline": baseline}
            if version.upper() == "LATEST":
                return True, "Platform version is LATEST.", details
            if version_key(version) < version_key(baseline):
                return False, f"Platform version {version} is older than {baseline}.", details
            return True, f"Platform version {version} meets the {baseline} baseline.", details

        return each_service(ctx, ctx.result(), evaluate, "Fargate")
