"""CF-03: CloudFront logging disabled.

Enabled means legacy standard logging (DistributionConfig.Logging) or a
CloudWatch Logs delivery source for the distribution (standard logging v2).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector
from awsccr.services.cf.common import Verdict, each_distribution


class CloudfrontLoggingDisabled(Check):
    id = "CF-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        def evaluate(cf: CloudFrontCollector, dist: dict[str, Any]) -> Verdict:
            legacy = cf.distribution_config(dist["Id"]).get("Logging") or {}
            v2 = str(dist.get("ARN")) in cf.log_delivery_resources()
            details = {
                "standard_logging_legacy": bool(legacy.get("Enabled")),
                "legacy_bucket": legacy.get("Bucket") or None,
                "standard_logging_v2": v2,
            }
            if legacy.get("Enabled") or v2:
                return True, "Access logging is enabled.", details
            return False, "Access logging is disabled.", details

        return each_distribution(ctx, ctx.result(), evaluate)
