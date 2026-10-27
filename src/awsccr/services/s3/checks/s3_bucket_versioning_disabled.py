"""S3-04: S3 Bucket Versioning Disabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, evaluate_buckets


class S3BucketVersioningDisabled(Check):
    id = "S3-04"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            status = str(s3.versioning(bucket).get("Status") or "Disabled")
            details = {"versioning": status}
            if status == "Enabled":
                return True, "Versioning is enabled.", details
            return False, f"Versioning is {status.lower()}.", details

        return evaluate_buckets(ctx, result, evaluate)
