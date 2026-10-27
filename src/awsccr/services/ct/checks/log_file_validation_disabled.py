"""CT-01: Log file validation disabled."""

from __future__ import annotations

from typing import Any, ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult, Scope
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.services.ct.common import Verdict, evaluate_trails


def verdict(_: CloudTrailCollector, trail: dict[str, Any]) -> Verdict:
    on = bool(trail.get("LogFileValidationEnabled"))
    details = {"log_file_validation": on}
    return on, f"Log file validation is {'enabled' if on else 'disabled'}.", details


class LogFileValidationDisabled(Check):
    id = "CT-01"
    scope: ClassVar[Scope | None] = Scope.GLOBAL  # per trail, once per account (D-044)

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_trails(ctx, ctx.result(), verdict)
