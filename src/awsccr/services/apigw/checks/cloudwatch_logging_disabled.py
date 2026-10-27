"""APIGW-02: CloudWatch logging disabled (REST stage execution logging, */* setting)."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.apigw.common import Verdict, each_stage, method_setting


def verdict(_: dict[str, Any], stage: dict[str, Any]) -> Verdict:
    level = method_setting(stage, "loggingLevel") or "OFF"
    details = {"logging_level": level}
    if str(level).upper() in ("INFO", "ERROR"):
        return True, f"Execution logging at {level}.", details
    return False, "Execution logging to CloudWatch is off.", details


class CloudwatchLoggingDisabled(Check):
    id = "APIGW-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        return each_stage(ctx, ctx.result(), verdict)
