"""CT-04: Trail disabled (owner of shared/cloudtrail.py; IAM-17 reuses it).

Regional: the region is vulnerable when no trail applying to it is logging
management events; trails homed in the region that are stopped are listed.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.shared.cloudtrail_check import evaluate_trail_logging


class TrailDisabled(Check):
    id = "CT-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = evaluate_trail_logging(ctx)
        result.note("Rating condition: confirm whether an external logging service is used.")
        return result
