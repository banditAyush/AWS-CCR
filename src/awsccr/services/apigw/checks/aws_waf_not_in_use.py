"""APIGW-01: AWS WAF not in use (owner WAF-01: shared/waf.py)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.shared.waf import evaluate_api_stages


class AwsWafNotInUse(Check):
    id = "APIGW-01"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        evaluate_api_stages(ctx, result)
        if not result.resources and not result.errors:
            result.note("No API Gateway REST stages in this region.")
        return result
