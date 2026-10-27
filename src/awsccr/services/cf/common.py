"""Helpers shared by the CloudFront checks (global, once per account)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.cf.collector import CloudFrontCollector

# (compliant, reason, details) for one distribution.
Verdict = tuple[bool, str, dict[str, Any]]


def behaviors(dist: dict[str, Any]) -> list[dict[str, Any]]:
    """Default cache behavior first, then the path-pattern behaviors."""
    out = [{"PathPattern": "Default (*)", **(dist.get("DefaultCacheBehavior") or {})}]
    out += list((dist.get("CacheBehaviors") or {}).get("Items") or [])
    return out


def origins(dist: dict[str, Any]) -> list[dict[str, Any]]:
    return list((dist.get("Origins") or {}).get("Items") or [])


def each_distribution(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[CloudFrontCollector, dict[str, Any]], Verdict | None],
) -> CheckResult:
    """Per distribution; ``None`` skips it; a failure is an error, never compliant."""
    cf = ctx.collector(CloudFrontCollector)
    dists = cf.distributions()
    if not dists:
        result.note("No CloudFront distributions.")
    for dist in dists:
        try:
            verdict = evaluate(cf, dist)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        if verdict is None:
            continue
        compliant, reason, details = verdict
        result.add(
            ctx.resource(
                "cloudfront-distribution",
                name=f"{dist['Id']} ({dist.get('DomainName')})",
                id=str(dist.get("ARN") or dist["Id"]),
                arn=str(dist.get("ARN", "")),
                compliant=compliant,
                reason=reason,
                details={"enabled": dist.get("Enabled"), **details},
            )
        )
    return result
