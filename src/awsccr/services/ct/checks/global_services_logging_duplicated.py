"""CT-03: Global Services logging duplicated (remark: two or more trails)."""

from __future__ import annotations

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.shared.cloudtrail import global_service_trails


class GlobalServicesLoggingDuplicated(Check):
    id = "CT-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        states = global_service_trails(ctx.collector(CloudTrailCollector))
        for s in states:
            if s.error:
                ctx.record_error(result, s.error)
        logging = [s.name for s in states if s.is_logging]
        duplicated = len(logging) >= 2
        result.add(
            ctx.resource(
                "cloudtrail-global-service-events",
                name="CloudTrail global service events",
                id=f"{ctx.account_id}:cloudtrail-global-service-events",
                compliant=not duplicated,
                reason=(
                    f"{len(logging)} logging trails record global service events: "
                    f"{', '.join(logging)}."
                    if duplicated
                    else f"{len(logging)} logging trail(s) record global service events."
                ),
                details={"logging_trails_with_global_events": logging},
            )
        )
        return result
