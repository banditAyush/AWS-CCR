"""WAF-01: WAF is not in use (owner; shared/waf.py reused by APIGW-01 and CF-02).

Regional tasks cover Application Load Balancers and API Gateway REST stages;
the global pass covers CloudFront distributions.
"""

from __future__ import annotations

from typing import ClassVar

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.shared.waf import evaluate_albs, evaluate_api_stages, evaluate_distributions


class WafIsNotInUse(Check):
    id = "WAF-01"
    global_pass: ClassVar[bool] = True

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        if ctx.region is None:
            evaluate_distributions(ctx, result)
            kind = "CloudFront distributions"
        else:
            evaluate_albs(ctx, result)
            evaluate_api_stages(ctx, result)
            kind = "Application Load Balancers or API Gateway REST stages in this region"
        if not result.resources and not result.errors:
            result.note(f"No {kind}.")
        return result
