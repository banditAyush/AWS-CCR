"""Helpers shared by the S3 checks: the bucket loop and per-bucket error handling."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from awsccr.core.aws_helpers import AwsCallError
from awsccr.core.base_check import CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.shared.s3 import bucket_arn, public_access

# (compliant, reason, details) for one bucket.
Verdict = tuple[bool, str, dict[str, Any]]


def account_block(ctx: CheckContext, result: CheckResult) -> dict[str, Any] | None:
    """Account-level Block Public Access; unreadable counts as off and is an error."""
    try:
        return ctx.collector(S3Collector).account_public_access_block()
    except AwsCallError as exc:
        ctx.record_error(result, exc)
        result.note("Account-level Block Public Access could not be read; treated as off.")
        return None


def bucket_public(
    ctx: CheckContext, bucket: dict[str, Any], block: dict[str, Any] | None
) -> bool | None:
    """Public or not, for rating conditions only; None when it cannot be determined."""
    try:
        return public_access(ctx.collector(S3Collector), bucket, block).is_public
    except AwsCallError:
        return None


def evaluate_buckets(
    ctx: CheckContext,
    result: CheckResult,
    evaluate: Callable[[S3Collector, dict[str, Any]], Verdict],
) -> CheckResult:
    """Run ``evaluate`` on every bucket; a failed bucket is an error, never compliant."""
    s3 = ctx.collector(S3Collector)
    buckets = s3.buckets()
    if not buckets:
        result.note("No S3 buckets.")
    for bucket in buckets:
        name = bucket["Name"]
        try:
            compliant, reason, details = evaluate(s3, bucket)
            region = s3.bucket_region(bucket)
        except AwsCallError as exc:
            ctx.record_error(result, exc)
            continue
        result.add(
            ctx.resource(
                "s3-bucket",
                name=name,
                id=name,
                arn=bucket_arn(ctx.partition, name),
                region=region,
                compliant=compliant,
                reason=reason,
                details=details,
            )
        )
    return result
