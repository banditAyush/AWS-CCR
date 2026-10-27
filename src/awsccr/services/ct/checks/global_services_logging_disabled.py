"""CT-02: Global Services Logging Disabled.

Global service events (IAM, STS, CloudFront) are delivered to trails with
IncludeGlobalServiceEvents. Compliant when at least one such trail is logging
and records management events.
"""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.shared.cloudtrail import global_service_trails


class GlobalServicesLoggingDisabled(Check):
    id = "CT-02"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        states = global_service_trails(ctx.collector(CloudTrailCollector))
        for s in states:
            if s.error:
                ctx.record_error(result, s.error)
        effective = [s.name for s in states if s.effective]
        result.add(
            ctx.resource(
                "cloudtrail-global-service-events",
                name="CloudTrail global service events",
                id=f"{ctx.account_id}:cloudtrail-global-service-events",
                compliant=bool(effective),
                reason=(
                    f"Global service events logged by: {', '.join(effective)}."
                    if effective
                    else "No logging trail records global service events (IAM, STS, CloudFront)."
                ),
                details={
                    "trails_with_global_events": [
                        {"name": s.name, "arn": s.arn, **s.details()} for s in states
                    ],
                    "effective_trails": effective,
                },
            )
        )
        return result
