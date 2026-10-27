"""RDS-08: RDS Auto Minor Version Upgrade Disabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.rds.common import Verdict, evaluate_each, instances, no_resources


def verdict(inst: dict[str, Any]) -> Verdict:
    on = bool(inst.get("AutoMinorVersionUpgrade"))
    details = {"auto_minor_version_upgrade": on, "engine_version": inst.get("EngineVersion")}
    return on, f"Auto minor version upgrade is {'enabled' if on else 'disabled'}.", details


class RdsAutoMinorVersionUpgradeDisabled(Check):
    id = "RDS-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), instances(ctx), verdict)
        no_resources(result)
        return result
