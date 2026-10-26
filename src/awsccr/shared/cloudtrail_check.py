"""Result building for the CloudTrail logging check (CT-04 owner, IAM-17 member)."""

from __future__ import annotations

from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ct.collector import CloudTrailCollector
from awsccr.shared.cloudtrail import region_coverage


def evaluate_trail_logging(ctx: CheckContext) -> CheckResult:
    """One region-coverage resource plus one resource per trail homed in the region.

    The region is vulnerable when no trail applying to it is logging management
    events. A trail homed here that is not logging (or not recording management
    events) is vulnerable on its own.
    """
    result = ctx.result()
    region = ctx.api_region
    cov = region_coverage(ctx.collector(CloudTrailCollector), region)
    for exc in cov.errors:
        ctx.record_error(result, exc)

    covering = [t.name for t in cov.covering]
    if cov.covered:
        reason = f"Logging trail(s) with management events cover the region: {', '.join(covering)}."
    elif cov.trails:
        reason = "Trails apply to this region but none is logging management events."
    else:
        reason = "No CloudTrail trail applies to this region."
    result.add(
        ctx.resource(
            "cloudtrail-region-coverage",
            name=f"CloudTrail coverage ({region})",
            id=f"{ctx.account_id}:{region}:cloudtrail",
            compliant=cov.covered,
            reason=reason,
            details={
                "trails_applying": [
                    {"name": t.name, "arn": t.arn, **t.details()} for t in cov.trails
                ],
                "covering_trails": covering,
            },
        )
    )
    for t in cov.trails:
        if t.home_region != region or t.error is not None:
            continue
        problems = []
        if not t.is_logging:
            problems.append("logging is stopped")
        if not t.management_events:
            problems.append("management events are not recorded")
        result.add(
            ctx.resource(
                "cloudtrail-trail",
                name=t.name,
                id=t.arn,
                arn=t.arn,
                compliant=not problems,
                reason="Trail " + " and ".join(problems) + "." if problems else "Trail is logging.",
                details=t.details(),
            )
        )
    return result
