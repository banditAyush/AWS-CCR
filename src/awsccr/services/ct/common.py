"""Helpers shared by the per-trail CloudTrail checks.

Per-trail checks run once per account (scope global, D-044): every trail is
evaluated exactly once, in its home region, whichever regions the run covers.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.ct.collector import CloudTrailCollector

# (compliant, reason, details) for one trail.
Verdict = tuple[bool, str, dict[str, Any]]


def trail_summary(trail: dict[str, Any]) -> dict[str, Any]:
    return {
        "home_region": trail.get("HomeRegion"),
        "is_multi_region": trail.get("IsMultiRegionTrail"),
        "is_organization_trail": trail.get("IsOrganizationTrail"),
        "s3_bucket": trail.get("S3BucketName"),
    }


def evaluate_trails(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[CloudTrailCollector, dict[str, Any]], Verdict],
) -> CheckResult:
    """Run ``evaluate`` on every trail; a failed trail is an error, never compliant."""
    ct = ctx.collector(CloudTrailCollector)
    trails = ct.all_trails()
    if not trails:
        result.note("No CloudTrail trails in the account (see CT-04 for region coverage).")
    for trail in trails:
        arn = str(trail.get("TrailARN", ""))
        try:
            compliant, reason, details = evaluate(ct, trail)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "cloudtrail-trail",
                name=str(trail.get("Name", arn)),
                id=arn,
                arn=arn,
                region=str(trail.get("HomeRegion") or ""),
                compliant=compliant,
                reason=reason,
                details={**trail_summary(trail), **details},
            )
        )
    return result
