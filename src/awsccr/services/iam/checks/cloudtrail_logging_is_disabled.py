"""IAM-17: Cloudtrail Logging is disabled (owner CT-04, logic in shared/cloudtrail.py)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.shared.cloudtrail_check import evaluate_trail_logging


class CloudtrailLoggingIsDisabled(Check):
    id = "IAM-17"

    def run(self, ctx: CheckContext) -> CheckResult:
        return evaluate_trail_logging(ctx)
