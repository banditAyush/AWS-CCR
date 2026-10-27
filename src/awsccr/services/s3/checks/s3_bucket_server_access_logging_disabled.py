"""S3-03: S3 Bucket Server Access Logging Disabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, account_block, bucket_public, evaluate_buckets


class S3BucketServerAccessLoggingDisabled(Check):
    id = "S3-03"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        block = account_block(ctx, result)

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            logging = s3.logging(bucket).get("LoggingEnabled")
            details: dict[str, Any] = {
                "logging_enabled": bool(logging),
                "target_bucket": (logging or {}).get("TargetBucket"),
                "target_prefix": (logging or {}).get("TargetPrefix"),
                "bucket_is_public": bucket_public(ctx, bucket, block),  # rating condition
            }
            if logging:
                return True, f"Server access logging to {logging.get('TargetBucket')}.", details
            return False, "Server access logging is disabled.", details

        return evaluate_buckets(ctx, result, evaluate)
