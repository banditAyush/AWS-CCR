"""S3-08: Secure Transport Disabled.

Compliant when the bucket policy denies every principal all S3 actions when
aws:SecureTransport is false (Bool or BoolIfExists).
"""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, account_block, bucket_public, evaluate_buckets
from awsccr.shared.s3 import denies_insecure_transport, parse_policy


class SecureTransportDisabled(Check):
    id = "S3-08"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()
        block = account_block(ctx, result)

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            text = s3.policy(bucket)
            enforced = denies_insecure_transport(parse_policy(text))
            details = {
                "has_bucket_policy": text is not None,
                "denies_insecure_transport": enforced,
                "bucket_is_public": bucket_public(ctx, bucket, block),  # rating condition
            }
            if enforced:
                return True, "Bucket policy denies requests without TLS.", details
            if text is None:
                return False, "No bucket policy; HTTP (non-TLS) requests are not denied.", details
            return False, "Bucket policy does not deny aws:SecureTransport=false.", details

        return evaluate_buckets(ctx, result, evaluate)
