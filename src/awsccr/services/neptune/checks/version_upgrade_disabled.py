"""NEPTUNE-02: Version Upgrade Disabled (instance AutoMinorVersionUpgrade)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.neptune.common import instances
from awsccr.services.rds.checks.rds_auto_minor_version_upgrade_disabled import verdict
from awsccr.services.rds.common import evaluate_each


class VersionUpgradeDisabled(Check):
    id = "NEPTUNE-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), instances(ctx), verdict)
        if not result.resources and not result.errors:
            result.note("No Neptune instances in this region.")
        return result
