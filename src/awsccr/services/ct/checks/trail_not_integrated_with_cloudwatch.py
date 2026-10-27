"""CT-05: Trail not integrated with CloudWatch (catalog report=false: runs, flagged)."""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails


def verdict(_: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
    group = trail.get("CloudWatchLogsLogGroupArn")
    details = {"cloudwatch_logs_log_group": group}
    if group:
        return True, "Delivers to CloudWatch Logs.", details
    return False, "Not integrated with CloudWatch Logs.", details


class TrailNotIntegratedWithCloudwatch(Check):
    id = "CT-05"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_trails(ctx, ctx.result(), verdict)
        result.note("Rating condition: confirm whether an external logging service is used.")
        return result
