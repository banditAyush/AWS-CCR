"""CF-02: Distribution Not integrated with WAF (owner WAF-01: shared/waf.py)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.shared.waf import evaluate_distributions


class DistributionNotIntegratedWithWaf(Check):
    id = "CF-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        evaluate_distributions(ctx, result)
        if not result.resources:
            result.note("No CloudFront distributions.")
        return result
