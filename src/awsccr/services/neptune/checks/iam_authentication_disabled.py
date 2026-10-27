"""NEPTUNE-01: IAM Authentication Disabled (cluster setting)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.neptune.common import clusters
from awsccr.services.rds.checks.iam_database_authentication_disabled import verdict
from awsccr.services.rds.common import evaluate_each


class IamAuthenticationDisabled(Check):
    id = "NEPTUNE-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_each(ctx, ctx.result(), clusters(ctx), verdict)
        if not result.resources and not result.errors:
            result.note("No Neptune clusters in this region.")
        return result
