"""S3-09: Object Lock Disabled."""

from __future__ import annotations

from typing import Any

from awsccr.core.base_check import Check, CheckContext
from awsccr.core.models import CheckResult
from awsccr.services.s3.collector import S3Collector
from awsccr.services.s3.common import Verdict, evaluate_buckets


class ObjectLockDisabled(Check):
    id = "S3-09"

    def run(self, ctx: CheckContext) -> CheckResult:
        result = ctx.result()

        def evaluate(s3: S3Collector, bucket: dict[str, Any]) -> Verdict:
            config = s3.object_lock(bucket)
            enabled = (config or {}).get("ObjectLockEnabled") == "Enabled"
            rule = (config or {}).get("Rule", {}).get("DefaultRetention")
            details = {"object_lock_enabled": enabled, "default_retention": rule}
            if enabled:
                return True, "Object Lock is enabled.", details
            return False, "Object Lock is not enabled.", details

        return evaluate_buckets(ctx, result, evaluate)
